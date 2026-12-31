"""Durable, fixed-fixture browser proof. This is not a general browser worker.

Chrome remains a host process without per-request egress enforcement. This
pipeline accepts only the disposable loopback target and the fixed same-origin
canary from ``client_side``. The request reservation is a conservative envelope;
the actual fixture traffic count is reported separately.
"""

from __future__ import annotations

import asyncio
import base64
from dataclasses import dataclass
from decimal import Decimal
import json
import os
from pathlib import Path
import secrets
from urllib.parse import parse_qs, urlsplit
from uuid import uuid4

from .client_side import (
    ClientHuntResult, ClientStep, ClientVerificationResult, find_chrome,
    hunt_stored_xss, make_local_client_ticket, verify_stored_xss,
)
from .client_target import BrowserExchange, LocalBrowserTarget, start_browser_target
from .contracts import Candidate, CandidateStatus, EngagementPolicy, MissionTicket, TicketStatus
from .coordination import FailureDisposition, Lease, WorkerResult, WorkerVerdict
from .secure_artifacts import SecureArtifactStore
from .storage import PostgresStore, StoredTicket, migrate


REQUEST_ENVELOPE = 20
HUNTER_WORKER = "local-browser-hunter"
VERIFIER_WORKER = "independent-local-browser-verifier"


@dataclass(frozen=True, slots=True)
class ClientPipelineResult:
    schema: str
    engagement_id: str
    hunter_ticket_id: str
    hunter_status: TicketStatus
    candidate_status: CandidateStatus | None
    verifier_ticket_id: str | None
    report_path: Path | None
    requests_reserved: int
    request_limit: int
    target_requests_observed: int
    cleanup_confirmed: bool


class _RecordingArtifacts:
    """Encrypt and bind every captured byte string to its producing lease."""

    def __init__(self, store: PostgresStore, artifacts: SecureArtifactStore, lease: Lease):
        self.store, self.artifacts, self.lease = store, artifacts, lease
        self.mission_ticket_id = lease.ticket.id

    def put(self, data: bytes) -> str:
        digest = self.artifacts.put(data)
        content_type = "application/json" if data.lstrip().startswith(b"{") else "text/html"
        self.store.record_artifact(
            digest, len(data), content_type, str(self.artifacts.objects / digest), False,
            producer_lease=self.lease,
        )
        return digest


def _write_private(path: Path, data: bytes) -> None:
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as handle:
        handle.write(data)
        handle.flush()
        os.fsync(handle.fileno())


def _stored_candidate(store: PostgresStore, ticket_id: str) -> Candidate | None:
    with store._connection() as conn:
        row = conn.execute(
            "SELECT * FROM candidates WHERE engagement_id=%s AND ticket_id=%s",
            (store.engagement_id, ticket_id),
        ).fetchone()
    if row is None:
        return None
    return Candidate(
        engagement_id=row["engagement_id"], ticket_id=row["ticket_id"],
        protected_effect=row["protected_effect"],
        baseline_artifacts=tuple(row["baseline_artifacts"]),
        control_artifacts=tuple(row["control_artifacts"]),
        proof_artifacts=tuple(row["proof_artifacts"]),
        owner_persona=row["owner_persona"], attacker_persona=row["attacker_persona"],
        candidate_id=row["candidate_id"],
    )


def _steps(result: ClientHuntResult | ClientVerificationResult) -> dict[str, str]:
    return {step.name: step.artifact_sha256 for step in result.steps}


def _stored_message_id(steps: tuple[ClientStep, ...], artifacts: SecureArtifactStore) -> str:
    refs = {step.name: step.artifact_sha256 for step in steps}
    try:
        exchange = json.loads(artifacts.get(refs["store_message"]))
        response = json.loads(base64.b64decode(exchange["response_body_b64"], validate=True))
        message_id = response["id"]
    except (OSError, KeyError, TypeError, ValueError, UnicodeDecodeError) as exc:
        raise ValueError("stored message ID evidence is unreadable") from exc
    if not isinstance(message_id, str) or not message_id:
        raise ValueError("stored message ID evidence is invalid")
    return message_id


def _audit_fixture_traffic(
    exchanges: tuple[BrowserExchange, ...], *, nonce: str, message_id: str | None,
) -> None:
    """Reject unexpected requests captured by the controlled target.

    This is a retrospective fixture check. It cannot observe or block Chrome
    requests to destinations outside the fixture's HTTP server.
    """

    allowed = {
        ("POST", "/login"), ("POST", "/api/messages"),
        ("GET", "/inbox"), ("GET", "/inbox/safe"),
        ("GET", "/favicon.ico"), ("GET", "/missing-image"),
    }
    seen: set[tuple[str, str]] = set()
    for exchange in exchanges:
        parsed = urlsplit(exchange.path)
        route = (exchange.method, parsed.path)
        if route == ("GET", "/browser-login"):
            query = parse_qs(parsed.query, keep_blank_values=True)
            if query not in (
                {"persona": ["alice"], "next": ["/inbox"]},
                {"persona": ["alice"], "next": ["/inbox/safe"]},
            ):
                raise ValueError("browser login route escaped the fixed fixture contract")
        elif route == ("GET", "/__canary"):
            if parse_qs(parsed.query, keep_blank_values=True) != {"nonce": [nonce]}:
                raise ValueError("browser canary route used another nonce")
        elif parsed.path.startswith("/api/messages/"):
            if route != ("DELETE", "/api/messages/" + (message_id or "")) or parsed.query:
                raise ValueError("browser cleanup route escaped the fixed message")
        elif route not in allowed or parsed.query:
            raise ValueError("browser target traffic escaped the fixed route set")
        seen.add(route)
    required = {
        ("POST", "/login"), ("POST", "/api/messages"),
        ("GET", "/inbox"), ("GET", "/inbox/safe"),
    }
    if not required.issubset(seen) or ("DELETE", "/api/messages/" + (message_id or "")) not in seen:
        raise ValueError("browser fixture traffic is missing a required proof or cleanup route")


def _canary_ref(steps: tuple[ClientStep, ...], artifacts: SecureArtifactStore, nonce: str) -> str:
    matches: list[str] = []
    for step in steps:
        if not step.name.startswith("vulnerable_http_"):
            continue
        try:
            exchange = json.loads(artifacts.get(step.artifact_sha256))
            parsed = urlsplit(exchange["path"])
            if parsed.path != "/__canary":
                continue
            if parse_qs(parsed.query).get("nonce") != [nonce] or exchange["status"] != 200:
                continue
            response = json.loads(base64.b64decode(exchange["response_body_b64"], validate=True))
            if response != {"received": nonce, "viewer": "alice"}:
                continue
            if not any(name.lower() == "cookie" for name, _ in exchange["request_headers"]):
                continue
        except (OSError, KeyError, TypeError, ValueError, UnicodeDecodeError):
            continue
        matches.append(step.artifact_sha256)
    if len(matches) != 1:
        raise ValueError("exact authenticated canary exchange is absent or ambiguous")
    return matches[0]


def _protected_view_ref(
    steps: tuple[ClientStep, ...], artifacts: SecureArtifactStore, message_id: str,
) -> str:
    """Use the safe route's HTTP exchange when both DOMs have equal bytes."""

    if not message_id:
        raise ValueError("protected browser view lacks the controlled message ID")
    matches: list[str] = []
    for step in steps:
        if not step.name.startswith("protected_http_"):
            continue
        try:
            exchange = json.loads(artifacts.get(step.artifact_sha256))
            body = base64.b64decode(exchange["response_body_b64"], validate=True)
            if (
                exchange.get("method") == "GET"
                and urlsplit(exchange["path"]).path == "/inbox/safe"
                and exchange.get("status") == 200
                and b'data-user="alice"' in body
                and message_id.encode() in body
            ):
                matches.append(step.artifact_sha256)
        except (OSError, KeyError, TypeError, ValueError, UnicodeDecodeError):
            continue
    if len(matches) != 1:
        raise ValueError("exact protected browser view exchange is absent or ambiguous")
    return matches[0]


def _hunter_nonce(candidate: Candidate, artifacts: SecureArtifactStore) -> str:
    nonces: list[str] = []
    for ref in candidate.proof_artifacts:
        try:
            exchange = json.loads(artifacts.get(ref))
            parsed = urlsplit(exchange["path"])
            if parsed.path != "/__canary" or exchange["status"] != 200:
                continue
            nonce = parse_qs(parsed.query).get("nonce", [""])[0]
            response = json.loads(base64.b64decode(exchange["response_body_b64"], validate=True))
            if not nonce or response != {"received": nonce, "viewer": "alice"}:
                continue
            if not any(name.lower() == "cookie" for name, _ in exchange["request_headers"]):
                continue
        except (OSError, KeyError, TypeError, ValueError, UnicodeDecodeError):
            continue
        nonces.append(nonce)
    if len(nonces) != 1:
        raise ValueError("hunter canary exchange is absent or ambiguous")
    return nonces[0]


def _verification_roles(
    verified: ClientVerificationResult, artifacts: SecureArtifactStore,
) -> tuple[tuple[str, ...], tuple[str, ...], tuple[str, ...]]:
    refs = _steps(verified)
    required = {
        "login_bob", "store_message", "unauthenticated_dom", "protected_dom",
        "vulnerable_dom", "cleanup", "cleanup_readback",
    }
    if not required.issubset(refs):
        raise ValueError("independent browser proof lacks required evidence steps")
    canary = _canary_ref(verified.steps, artifacts, verified.verifier_nonce)
    baseline = (refs["login_bob"], refs["store_message"])
    controls = (refs["unauthenticated_dom"], refs["protected_dom"])
    proof = (refs["vulnerable_dom"], canary, refs["cleanup"], refs["cleanup_readback"])
    if len(set(baseline + controls + proof)) != len(baseline + controls + proof):
        raise ValueError("browser evidence roles reuse an artifact")
    return baseline, proof, controls


def render_persisted_client_report(
    store: PostgresStore, candidate: Candidate, verified: ClientVerificationResult,
    run_id: str, artifacts: SecureArtifactStore,
) -> str:
    """Re-read encrypted verifier bytes and require the durable proof gate."""

    if verified.status is not CandidateStatus.VERIFIED or not verified.cleanup_confirmed:
        raise ValueError("client report requires independently verified proof and cleanup")
    if (candidate.owner_persona, candidate.attacker_persona) != ("alice", "bob"):
        raise ValueError("candidate persona binding differs from the fixture")
    if _hunter_nonce(candidate, artifacts) == verified.verifier_nonce:
        raise ValueError("hunter and verifier canary nonces are not fresh")
    baseline, proof, controls = _verification_roles(verified, artifacts)
    store.require_verified_run(
        candidate.candidate_id, run_id, verified.verifier_ticket_id,
        baseline_artifacts=baseline, proof_artifacts=proof, control_artifacts=controls,
    )
    refs = _steps(verified)
    try:
        stored = json.loads(artifacts.get(refs["store_message"]))
        stored_response = json.loads(base64.b64decode(stored["response_body_b64"], validate=True))
        cleanup = json.loads(artifacts.get(refs["cleanup"]))
        absence = json.loads(artifacts.get(refs["cleanup_readback"]))
        unauth = artifacts.get(refs["unauthenticated_dom"]).decode()
        safe = artifacts.get(refs["protected_dom"]).decode()
        vulnerable = artifacts.get(refs["vulnerable_dom"]).decode()
    except (OSError, KeyError, TypeError, ValueError, UnicodeDecodeError) as exc:
        raise ValueError("persisted browser evidence cannot be decoded") from exc
    message_id = stored_response.get("id")
    if (
        stored.get("method") != "POST" or stored.get("status") != 201
        or not isinstance(message_id, str) or not message_id
        or stored_response.get("sender") != "bob" or stored_response.get("recipient") != "alice"
        or 'data-user="alice"' in unauth
        or 'data-user="alice"' not in safe or message_id not in safe
        or 'data-user="alice"' not in vulnerable or message_id not in vulnerable
        or cleanup.get("method") != "DELETE" or cleanup.get("status") != 200
        or absence != {
            "message_id": message_id, "authoritative_absence": True,
            "source": "local_browser_target_state",
        }
    ):
        raise ValueError("persisted browser control or cleanup disagrees")
    _canary_ref(verified.steps, artifacts, verified.verifier_nonce)
    return "\n".join((
        "# Local stored-XSS browser fixture",
        "",
        "## Summary",
        "Bob's stored message executed JavaScript in Alice's authenticated inbox and made one same-origin canary request as Alice. A fresh independent browser session reproduced the effect.",
        "",
        "## Impact",
        "This proves script execution in another authenticated user's browser on the disposable local fixture. No credential theft, account takeover, or external target impact is claimed.",
        "",
        "## Steps to reproduce",
        "From the repository root with Chrome installed, run the disposable fixture proof:",
        "```bash",
        "PYTHONPATH=src python3 - <<'PY'",
        "import tempfile",
        "from swarm_harness.artifacts import ArtifactStore",
        "from swarm_harness.client_side import hunt_stored_xss, verify_stored_xss",
        "from swarm_harness.client_target import start_browser_target",
        "from swarm_harness.contracts import EngagementPolicy, CandidateStatus",
        "with start_browser_target() as target, tempfile.TemporaryDirectory() as root:",
        "    policy = EngagementPolicy('repro', (target.base_url,), ('alice','bob','unauthenticated'),",
        "        ('authenticate','send_message','browse','cleanup'), allowed_ip_networks=('127.0.0.1/32',),",
        "        max_requests=40, allow_mutations=True)",
        "    hunt = hunt_stored_xss(target, policy, ArtifactStore(root + '/hunter'))",
        "    assert hunt.status == CandidateStatus.CANDIDATE and hunt.candidate",
        "    proof = verify_stored_xss(target, policy, hunt.candidate, hunt.hunter_ticket,",
        "        ArtifactStore(root + '/verifier'))",
        "    assert proof.status == CandidateStatus.VERIFIED and proof.cleanup_confirmed",
        "    print(proof.status, proof.verifier_nonce, len(target.state.callbacks_for(proof.verifier_nonce)))",
        "PY",
        "```",
        "",
        "## Proof and controls",
        f"- Candidate `{candidate.candidate_id}`; verifier `{verified.verifier_ticket_id}`; run `{run_id}`.",
        f"- Verifier canary nonce `{verified.verifier_nonce}`; authenticated callback artifact `{proof[1]}`.",
        f"- Unauthenticated view `{controls[0]}` lacked Alice's inbox; safe view `{controls[1]}` rendered the message without a canary effect.",
        f"- Vulnerable browser DOM `{proof[0]}` rendered the stored message in Alice's context; cleanup HTTP `{proof[2]}` and target-state read-back `{proof[3]}` confirmed removal.",
        "- Hunter and verifier used independent tickets, fresh Chrome profiles, and different random canary nonces.",
        "",
        "## Remediation",
        "Render stored message content as text or sanitize it with a context-appropriate allowlist; do not insert untrusted HTML with executable event handlers into the inbox.",
        "",
        "## Limitations",
        "The browser process is not under the general worker egress boundary. This report is limited to the fixed, disposable loopback fixture.",
        "",
    ))


def run_local_client_pipeline(
    dsn: str, output_dir: str | Path, *, schema: str | None = None,
    protected_renderer: bool = False, renderer_fixed_after_hunt: bool = False,
) -> ClientPipelineResult:
    """Persist one bounded local hunter/verifier cycle; report only proven effect."""

    schema = schema or "client_" + uuid4().hex
    migrate(dsn, schema)
    output = Path(output_dir) / schema
    output.mkdir(parents=True, mode=0o700, exist_ok=False)
    with start_browser_target() as target:
        target.state.disable_vulnerable_render = protected_renderer
        engagement_id = str(uuid4())
        policy = EngagementPolicy(
            engagement_id=engagement_id, allowed_origins=(target.base_url,),
            allowed_personas=("alice", "bob", "unauthenticated"),
            allowed_actions=("authenticate", "send_message", "browse", "cleanup"),
            allowed_ip_networks=("127.0.0.1/32",),
            max_requests=REQUEST_ENVELOPE * 2, max_concurrency=1, allow_mutations=True,
        )
        key = os.urandom(32)
        _write_private(output / "artifact-key.bin", key)
        artifacts = SecureArtifactStore(
            output / "artifacts", key=key, retention_days=policy.artifact_retention_days,
        )
        store = PostgresStore(dsn, engagement_id, schema, artifact_reader=artifacts.get)
        store.admit_engagement(policy)
        mission = make_local_client_ticket(
            target, policy, ticket_id="client-hunt-" + secrets.token_hex(8),
            idempotency_key=str(uuid4()),
        )
        store.admit_ticket(StoredTicket.from_mission(
            mission, timeout_seconds=120, max_attempts=1, replay_safe=False,
            max_cost_usd=Decimal("0"),
        ))
        lease = asyncio.run(store.try_lease(mission.ticket_id, HUNTER_WORKER, 120))
        if lease is None:
            raise RuntimeError("local browser hunter could not be leased")
        observed = 0
        cleanup_confirmed = False
        report_path: Path | None = None
        verifier_ticket_id: str | None = None
        candidate_status: CandidateStatus | None = None
        try:
            if find_chrome() is None:
                raise RuntimeError("headless Chrome is required for the local browser proof")
            store.reserve_requests(lease, REQUEST_ENVELOPE, "local-browser-envelope")
            before = len(target.state.traffic)
            hunted = hunt_stored_xss(
                target, policy, _RecordingArtifacts(store, artifacts, lease), mission=mission,
            )
            captured = target.state.traffic_since(before)
            observed += len(captured)
            if observed > REQUEST_ENVELOPE:
                raise RuntimeError("local browser hunter exceeded its reserved request envelope")
            if hunted.cleanup_confirmed:
                _audit_fixture_traffic(captured, nonce=hunted.nonce, message_id=hunted.message_id)
            cleanup_confirmed = hunted.cleanup_confirmed
            evidence = tuple(step.artifact_sha256 for step in hunted.steps)
            if hunted.candidate is not None and hunted.status is CandidateStatus.CANDIDATE:
                result = WorkerResult(
                    mission.ticket_id, WorkerVerdict.CANDIDATE, evidence,
                    detail=hunted.reason, candidate=hunted.candidate,
                )
            elif hunted.status is CandidateStatus.REJECTED and (
                "canary effect was not observed" in hunted.reason and hunted.cleanup_confirmed
            ):
                refs = _steps(hunted)
                absent = json.loads(artifacts.get(refs["canary_absence_readback"]))
                if absent != {
                    "nonce": hunted.nonce, "callbacks": [], "canary_exchange_count": 0,
                    "source": "local_browser_target_state",
                }:
                    raise ValueError("negative browser canary absence read-back disagreed")
                baseline = (refs["login_bob"],)
                control = (
                    refs["unauthenticated_dom"],
                    _protected_view_ref(hunted.steps, artifacts, hunted.message_id or ""),
                )
                tested = (
                    refs["vulnerable_dom"], refs["canary_absence_readback"],
                    refs["cleanup_readback"],
                )
                store.record_negative_proof(
                    lease, baseline_artifacts=baseline,
                    control_artifacts=control, tested_artifacts=tested,
                )
                result = WorkerResult(
                    mission.ticket_id, WorkerVerdict.TESTED_NEGATIVE, evidence,
                    detail=hunted.reason,
                )
            else:
                result = WorkerResult(
                    mission.ticket_id, WorkerVerdict.BLOCKED, evidence,
                    detail=hunted.reason,
                )
            asyncio.run(store.record_result(lease, result))
        except Exception as exc:
            asyncio.run(store.record_failure(
                lease, FailureDisposition.INCOMPLETE,
                f"browser hunter outcome uncertain: {type(exc).__name__}: {exc}",
            ))
            store.stop("local browser hunter outcome or cleanup is uncertain")
            raise

        candidate = _stored_candidate(store, mission.ticket_id)
        if candidate is not None:
            candidate_status = store.submit_candidate(candidate, HUNTER_WORKER)
            if renderer_fixed_after_hunt:
                target.state.disable_vulnerable_render = True
            verifier_ticket = make_local_client_ticket(
                target, policy, ticket_id="client-verify-" + secrets.token_hex(8),
                idempotency_key=str(uuid4()),
            )
            verifier_ticket_id = verifier_ticket.ticket_id
            store.admit_verifier_ticket(
                candidate.candidate_id,
                StoredTicket.from_mission(
                    verifier_ticket, timeout_seconds=120, max_attempts=1,
                    replay_safe=False,
                ),
                VERIFIER_WORKER,
            )
            verifier_lease = asyncio.run(store.try_lease(
                verifier_ticket_id, VERIFIER_WORKER, 120,
            ))
            if verifier_lease is None:
                raise RuntimeError("local browser verifier could not be leased")
            try:
                store.reserve_requests(verifier_lease, REQUEST_ENVELOPE, "local-browser-envelope")
                before = len(target.state.traffic)
                verified = verify_stored_xss(
                    target, policy, candidate, hunted.hunter_ticket,
                    _RecordingArtifacts(store, artifacts, verifier_lease),
                    verifier_ticket=verifier_ticket,
                )
                verifier_captured = target.state.traffic_since(before)
                verifier_observed = len(verifier_captured)
                observed += verifier_observed
                if verifier_observed > REQUEST_ENVELOPE:
                    raise RuntimeError("local browser verifier exceeded its reserved request envelope")
                if verified.cleanup_confirmed:
                    _audit_fixture_traffic(
                        verifier_captured, nonce=verified.verifier_nonce,
                        message_id=_stored_message_id(verified.steps, artifacts),
                    )
                cleanup_confirmed = cleanup_confirmed and verified.cleanup_confirmed
                if not verified.cleanup_confirmed:
                    raise RuntimeError("independent browser cleanup is unconfirmed")
                if verified.verifier_nonce == hunted.nonce:
                    raise RuntimeError("independent browser reused the hunter nonce")
                if verified.status is CandidateStatus.VERIFIED:
                    baseline, proof, controls = _verification_roles(verified, artifacts)
                else:
                    verifier_refs = _steps(verified)
                    baseline = tuple(verifier_refs[name] for name in (
                        "login_bob", "store_message",
                    ) if name in verifier_refs)
                    proof = tuple(verifier_refs[name] for name in (
                        "vulnerable_dom", "canary_absence_readback", "cleanup",
                    ) if name in verifier_refs)
                    controls = tuple(verifier_refs[name] for name in (
                        "unauthenticated_dom", "protected_dom", "cleanup_readback",
                    ) if name in verifier_refs)
                run_id = store.record_verification(
                    candidate.candidate_id, VERIFIER_WORKER, verified.status,
                    baseline_artifacts=baseline, proof_artifacts=proof,
                    control_artifacts=controls, detail=verified.reason,
                    verifier_lease=verifier_lease,
                )
                candidate_status = store.candidate_status(candidate.candidate_id)
                if verified.status is CandidateStatus.VERIFIED:
                    report = render_persisted_client_report(
                        store, candidate, verified, run_id, artifacts,
                    )
                    for digest in set(
                        candidate.baseline_artifacts + candidate.proof_artifacts
                        + candidate.control_artifacts + baseline + proof + controls
                    ):
                        artifacts.label(digest, reference_ids=(f"report:{candidate.candidate_id}",))
                    report_path = output / "report.md"
                    _write_private(report_path, report.encode())
            except Exception as exc:
                asyncio.run(store.record_failure(
                    verifier_lease, FailureDisposition.INCOMPLETE,
                    f"browser verifier outcome uncertain: {type(exc).__name__}: {exc}",
                ))
                store.stop("local browser verifier outcome or cleanup is uncertain")
                raise
        reserved, limit = store.request_usage()
        return ClientPipelineResult(
            schema, engagement_id, mission.ticket_id, store.ticket_status(mission.ticket_id),
            candidate_status, verifier_ticket_id, report_path,
            reserved, limit, observed, cleanup_confirmed,
        )
