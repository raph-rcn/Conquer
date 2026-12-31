"""Real-browser stored-XSS proof on the controlled loopback fixture.

This module intentionally accepts ``LocalBrowserTarget`` rather than an
arbitrary URL.  Chrome CLI has no general policy-enforced network proxy here;
the fixture is loopback-only and serves a same-origin payload.  A production
browser adapter must enforce scope on every browser request before using this
technique against a live engagement.
"""

from __future__ import annotations

import ipaddress
import json
import secrets
import shutil
import subprocess
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlencode, urlsplit

from .artifacts import ArtifactStore
from .client_target import BrowserExchange, LocalBrowserTarget
from .contracts import Candidate, CandidateStatus, EngagementPolicy, MissionTicket
from .http_executor import HttpExecutor
from .policy import PolicyBlocked, PolicyEnforcer


_MAC_CHROME = Path("/Applications/Google Chrome.app/Contents/MacOS/Google Chrome")


def find_chrome() -> str | None:
    for candidate in (shutil.which("google-chrome"), shutil.which("chromium"), str(_MAC_CHROME)):
        if candidate and Path(candidate).is_file():
            return candidate
    return None


@dataclass(frozen=True, slots=True)
class BrowserVisit:
    path: str
    dom: str = field(repr=False)
    dom_artifact: str
    exchanges: tuple[BrowserExchange, ...] = field(repr=False)
    exchange_artifacts: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class ClientStep:
    name: str
    artifact_sha256: str


@dataclass(frozen=True, slots=True)
class ClientHuntResult:
    status: CandidateStatus
    reason: str
    hunter_ticket: MissionTicket
    candidate: Candidate | None
    nonce: str
    message_id: str | None
    steps: tuple[ClientStep, ...]
    cleanup_confirmed: bool


@dataclass(frozen=True, slots=True)
class ClientVerificationResult:
    candidate_id: str
    verifier_ticket_id: str
    status: CandidateStatus
    reason: str
    verifier_nonce: str
    steps: tuple[ClientStep, ...]
    cleanup_confirmed: bool


class _Reject(Exception):
    pass


class _Block(Exception):
    pass


def _browser_url(target: LocalBrowserTarget, path: str, authenticate: bool) -> str:
    if path not in {"/inbox", "/inbox/safe"}:
        raise ValueError("unsupported controlled browser route")
    if authenticate:
        return target.base_url + "/browser-login?" + urlencode({"persona": "alice", "next": path})
    return target.base_url + path


class _ChromeBrowser:
    def __init__(
        self, target: LocalBrowserTarget, policy: EngagementPolicy,
        artifacts: ArtifactStore, chrome_binary: str, mission: MissionTicket,
    ) -> None:
        parsed = urlsplit(target.base_url)
        if parsed.scheme != "http" or not parsed.hostname or not ipaddress.ip_address(parsed.hostname).is_loopback:
            raise PolicyBlocked("controlled Chrome proof requires a loopback HTTP target")
        self.target = target
        self.policy = PolicyEnforcer(policy)
        self.artifacts = artifacts
        self.chrome_binary = chrome_binary
        self.mission = mission

    def visit(self, path: str, *, authenticate: bool) -> BrowserVisit:
        if (
            self.mission.engagement_id != self.policy.policy.engagement_id
            or self.mission.target_url != self.target.base_url + "/api/messages"
            or "browse" not in self.mission.permitted_actions
            or "headless_chrome" not in self.mission.permitted_tools
            or getattr(self.artifacts, "mission_ticket_id", self.mission.ticket_id)
               != self.mission.ticket_id
        ):
            raise PolicyBlocked("browser visit is not bound to the local mission and artifact lease")
        url = _browser_url(self.target, path, authenticate)
        ticket = MissionTicket(
            engagement_id=self.policy.policy.engagement_id,
            target_url=url,
            persona="alice" if authenticate else "unauthenticated",
            hypothesis="controlled browser rendering and JS execution check",
            permitted_tools=("headless_chrome",),
            permitted_actions=("browse",),
            expected_evidence=("browser_dom", "raw_http_exchange", "same_origin_callback"),
            success_criterion="observe exact authenticated viewer and canary effect",
            stop_criterion="browser or scope control disagreement",
            request_budget=12,
        )
        self.policy.check_ticket(ticket)
        self.policy.check_url(url)
        before = len(self.target.state.traffic_since(0))
        with tempfile.TemporaryDirectory(prefix="swarm-browser-") as profile:
            command = [
                self.chrome_binary,
                "--headless=new",
                "--disable-gpu",
                "--disable-background-networking",
                "--disable-sync",
                "--no-first-run",
                "--no-default-browser-check",
                "--virtual-time-budget=2000",
                f"--user-data-dir={profile}",
                "--dump-dom",
                url,
            ]
            try:
                completed = subprocess.run(command, capture_output=True, timeout=20, check=False)
            except subprocess.TimeoutExpired as exc:
                raise _Block("headless browser timed out") from exc
        if completed.returncode != 0:
            raise _Block(f"headless browser failed with exit {completed.returncode}")
        dom = completed.stdout.decode("utf-8", errors="replace")
        if not dom.strip():
            raise _Block("headless browser produced no DOM")
        exchanges = self.target.state.traffic_since(before)
        if not exchanges:
            raise _Block("browser made no captured target requests")
        return BrowserVisit(
            path, dom, self.artifacts.put(completed.stdout), exchanges,
            tuple(self.artifacts.put(exchange.artifact_bytes()) for exchange in exchanges),
        )


def _artifact_steps(name: str, visit: BrowserVisit) -> list[ClientStep]:
    steps = [ClientStep(name + "_dom", visit.dom_artifact)]
    steps.extend(
        ClientStep(name + "_http_" + str(index), artifact)
        for index, artifact in enumerate(visit.exchange_artifacts)
    )
    return steps


def _json_object(raw: bytes, step: str) -> dict[str, object]:
    try:
        value = json.loads(raw)
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise _Reject(f"{step}: invalid JSON") from exc
    if not isinstance(value, dict):
        raise _Reject(f"{step}: expected JSON object")
    return value


def _message_payload(nonce: str) -> str:
    return f'<img src="/missing-image" onerror="fetch(\'/__canary?nonce={nonce}\')">'


@dataclass(frozen=True, slots=True)
class _Proof:
    status: CandidateStatus
    reason: str
    nonce: str
    message_id: str | None
    ticket: MissionTicket
    steps: tuple[ClientStep, ...]
    baseline_artifacts: tuple[str, ...]
    control_artifacts: tuple[str, ...]
    proof_artifacts: tuple[str, ...]
    cleanup_confirmed: bool


def make_local_client_ticket(
    target: LocalBrowserTarget, policy: EngagementPolicy, *,
    ticket_id: str, idempotency_key: str,
) -> MissionTicket:
    """The fixed, loopback-only browser mission admitted before local dispatch."""

    base = target.base_url
    return MissionTicket(
        engagement_id=policy.engagement_id,
        target_url=base + "/api/messages",
        persona="bob",
        hypothesis="Bob's stored message executes JavaScript in Alice's authenticated inbox",
        permitted_tools=("http_executor", "headless_chrome"),
        permitted_actions=("authenticate", "send_message", "browse", "cleanup"),
        expected_evidence=("raw_http_exchange", "browser_dom", "same_origin_callback"),
        success_criterion="exact canary callback from Alice browser only on vulnerable view",
        stop_criterion="any identity, callback, or protected-view control disagreement",
        request_budget=20,
        request_allowlist=(("POST", base + "/login"), ("POST", base + "/api/messages")),
        persistent_action=True,
        resource_locks=("account:bob", "inbox:alice"),
        ticket_id=ticket_id,
        idempotency_key=idempotency_key,
    )


def _execute_local_proof(
    target: LocalBrowserTarget,
    policy: EngagementPolicy,
    artifacts: ArtifactStore,
    *,
    chrome_binary: str | None,
    ticket_prefix: str,
    mission: MissionTicket | None = None,
) -> _Proof:
    nonce = secrets.token_hex(16)
    payload = _message_payload(nonce)
    base = target.base_url
    steps: list[ClientStep] = []
    baseline: list[str] = []
    controls: list[str] = []
    proofs: list[str] = []
    message_id: str | None = None
    bob_token: str | None = None
    cleanup_confirmed = False
    status = CandidateStatus.BLOCKED
    reason = "proof did not run"
    ticket = mission or make_local_client_ticket(
        target, policy, ticket_id=ticket_prefix + "-hunter",
        idempotency_key=secrets.token_urlsafe(16),
    )
    if ticket != make_local_client_ticket(
        target, policy, ticket_id=ticket.ticket_id,
        idempotency_key=ticket.idempotency_key,
    ):
        raise ValueError("local browser mission differs from the fixed proof contract")
    binary = chrome_binary or find_chrome()
    if binary is None:
        return _Proof(status, "no headless Chrome binary available", nonce, None, ticket, (), (), (), (), False)
    try:
        browser = _ChromeBrowser(target, policy, artifacts, binary, ticket)
        executor = HttpExecutor(PolicyEnforcer(policy))
        login = executor.request(
            ticket, method="POST", url=base + "/login", action="authenticate",
            headers={"Content-Type": "application/json"},
            body=json.dumps({"username": "bob", "password": target.credentials.bob_password}).encode(),
        )
        login_artifact = artifacts.put(login.artifact_bytes())
        steps.append(ClientStep("login_bob", login_artifact))
        baseline.append(login_artifact)
        if login.status != 200:
            raise _Block(f"Bob authentication failed ({login.status})")
        login_body = _json_object(login.response_body, "login_bob")
        bob_token = login_body.get("access_token")
        if login_body.get("user") != "bob" or login_body.get("token_type") != "Bearer" or not isinstance(bob_token, str) or not bob_token:
            raise _Block("Bob authentication context was incomplete")
        create = executor.request(
            ticket, method="POST", url=base + "/api/messages", action="send_message",
            headers={"Authorization": f"Bearer {bob_token}", "Content-Type": "application/json", "Idempotency-Key": ticket.idempotency_key},
            body=json.dumps({"recipient": "alice", "body": payload}).encode(),
        )
        create_artifact = artifacts.put(create.artifact_bytes())
        steps.append(ClientStep("store_message", create_artifact))
        baseline.append(create_artifact)
        if create.status != 201:
            raise _Reject(f"message storage failed ({create.status})")
        message_id_value = _json_object(create.response_body, "store_message").get("id")
        if not isinstance(message_id_value, str) or not message_id_value:
            raise _Reject("stored message ID missing")
        message_id = message_id_value
        stored = target.state.messages.get(message_id)
        if not stored or (stored.get("sender"), stored.get("recipient"), stored.get("body")) != ("bob", "alice", payload):
            raise _Reject("authoritative stored message did not match")
        if target.state.callbacks_for(nonce):
            raise _Reject("canary callback existed before browser view")

        unauth = browser.visit("/inbox", authenticate=False)
        steps.extend(_artifact_steps("unauthenticated", unauth))
        controls.extend([unauth.dom_artifact, *unauth.exchange_artifacts])
        if any(exchange.path.startswith("/__canary") for exchange in unauth.exchanges) or target.state.callbacks_for(nonce):
            raise _Reject("unauthenticated control triggered the canary")
        if any('data-user="alice"' in unauth.dom for _ in (0,)):
            raise _Reject("unauthenticated control showed Alice's inbox")

        safe = browser.visit("/inbox/safe", authenticate=True)
        steps.extend(_artifact_steps("protected", safe))
        controls.extend([safe.dom_artifact, *safe.exchange_artifacts])
        if 'id="viewer" data-user="alice"' not in safe.dom:
            raise _Block("protected view lacked Alice identity read-back")
        if message_id not in safe.dom:
            raise _Reject("protected view did not render the controlled message")
        if target.state.callbacks_for(nonce):
            raise _Reject("protected view triggered the canary callback")

        vulnerable = browser.visit("/inbox", authenticate=True)
        steps.extend(_artifact_steps("vulnerable", vulnerable))
        proofs.extend([vulnerable.dom_artifact, *vulnerable.exchange_artifacts])
        if 'id="viewer" data-user="alice"' not in vulnerable.dom or message_id not in vulnerable.dom:
            raise _Block("vulnerable view lacked authenticated Alice/message context")
        callbacks = target.state.callbacks_for(nonce)
        callback_exchange = [
            exchange for exchange in vulnerable.exchanges
            if urlsplit(exchange.path).path == "/__canary"
            and nonce in exchange.path
            and exchange.status == 200
        ]
        if not callbacks and not callback_exchange:
            absence = json.dumps({
                "nonce": nonce, "callbacks": [], "canary_exchange_count": 0,
                "source": "local_browser_target_state",
            }, sort_keys=True).encode()
            steps.append(ClientStep("canary_absence_readback", artifacts.put(absence)))
            raise _Reject("exact authenticated browser canary effect was not observed")
        if len(callbacks) != 1 or callbacks[0] != {"nonce": nonce, "viewer": "alice"} or len(callback_exchange) != 1:
            raise _Reject("authenticated browser canary control disagreed")
        wrong_nonce = ("f" if nonce[0] != "f" else "e") + nonce[1:]
        if target.state.callbacks_for(wrong_nonce):
            raise _Reject("wrong-nonce callback control disagreed")
        status = CandidateStatus.CANDIDATE
        reason = "Alice's real browser executed Bob's stored payload; independent verification required"
    except PolicyBlocked as exc:
        status, reason = CandidateStatus.BLOCKED, str(exc)
    except (OSError, TimeoutError, _Block) as exc:
        status, reason = CandidateStatus.BLOCKED, str(exc)
    except _Reject as exc:
        status, reason = CandidateStatus.REJECTED, str(exc)

    if message_id is not None and bob_token is not None:
        cleanup_url = base + "/api/messages/" + message_id
        cleanup_ticket = MissionTicket(
            engagement_id=policy.engagement_id,
            target_url=cleanup_url,
            persona="bob",
            hypothesis="remove controlled stored canary after proof",
            permitted_tools=("http_executor",),
            permitted_actions=("cleanup",),
            expected_evidence=("raw_http_exchange", "authoritative_absence"),
            success_criterion="message deleted and absent from target state",
            stop_criterion="cleanup fails or target state disagrees",
            request_budget=1,
            request_allowlist=(("DELETE", cleanup_url),),
            persistent_action=True,
            resource_locks=("account:bob", "inbox:alice"),
            ticket_id=ticket_prefix + "-cleanup",
        )
        try:
            cleanup = HttpExecutor(PolicyEnforcer(policy)).request(
                cleanup_ticket, method="DELETE", url=cleanup_url, action="cleanup",
                headers={"Authorization": f"Bearer {bob_token}"},
            )
            steps.append(ClientStep("cleanup", artifacts.put(cleanup.artifact_bytes())))
            cleanup_confirmed = cleanup.status == 200 and message_id not in target.state.messages
            if cleanup_confirmed:
                readback = json.dumps({
                    "message_id": message_id,
                    "authoritative_absence": True,
                    "source": "local_browser_target_state",
                }, sort_keys=True).encode()
                steps.append(ClientStep("cleanup_readback", artifacts.put(readback)))
            if not cleanup_confirmed:
                status, reason = CandidateStatus.BLOCKED, "test message cleanup was not confirmed"
        except (PolicyBlocked, OSError, TimeoutError) as exc:
            status, reason = CandidateStatus.BLOCKED, f"test message cleanup blocked: {exc}"
    return _Proof(
        status, reason, nonce, message_id, ticket, tuple(steps),
        tuple(baseline), tuple(controls), tuple(proofs), cleanup_confirmed,
    )


def hunt_stored_xss(
    target: LocalBrowserTarget,
    policy: EngagementPolicy,
    artifacts: ArtifactStore,
    *, chrome_binary: str | None = None, mission: MissionTicket | None = None,
) -> ClientHuntResult:
    proof = _execute_local_proof(
        target, policy, artifacts, chrome_binary=chrome_binary,
        ticket_prefix="hunter-" + secrets.token_hex(8),
        mission=mission,
    )
    candidate = None
    if proof.status == CandidateStatus.CANDIDATE and proof.cleanup_confirmed:
        candidate = Candidate(
            engagement_id=policy.engagement_id,
            ticket_id=proof.ticket.ticket_id,
            protected_effect="Bob's stored message executed JavaScript in Alice's authenticated browser",
            proof_artifacts=proof.proof_artifacts,
            control_artifacts=proof.control_artifacts,
            baseline_artifacts=proof.baseline_artifacts,
            owner_persona="alice",
            attacker_persona="bob",
        )
    return ClientHuntResult(
        proof.status, proof.reason, proof.ticket, candidate, proof.nonce,
        proof.message_id, proof.steps, proof.cleanup_confirmed,
    )


def verify_stored_xss(
    target: LocalBrowserTarget,
    policy: EngagementPolicy,
    candidate: Candidate,
    hunter_ticket: MissionTicket,
    artifacts: ArtifactStore,
    *, chrome_binary: str | None = None,
    verifier_ticket: MissionTicket | None = None,
) -> ClientVerificationResult:
    verifier_id = verifier_ticket.ticket_id if verifier_ticket is not None else "verifier-" + secrets.token_hex(10)

    def early(status: CandidateStatus, reason: str) -> ClientVerificationResult:
        return ClientVerificationResult(candidate.candidate_id, verifier_id, status, reason, "", (), False)

    if candidate.engagement_id != policy.engagement_id or hunter_ticket.engagement_id != policy.engagement_id:
        return early(CandidateStatus.REJECTED, "engagement binding mismatch")
    if candidate.ticket_id != hunter_ticket.ticket_id or hunter_ticket.persona != "bob":
        return early(CandidateStatus.REJECTED, "hunter ticket or persona binding mismatch")
    if hunter_ticket.target_url != target.base_url + "/api/messages":
        return early(CandidateStatus.REJECTED, "hunter message route differs from controlled target")
    if (candidate.owner_persona, candidate.attacker_persona) != ("alice", "bob"):
        return early(CandidateStatus.REJECTED, "candidate personas do not match controlled roles")
    if not candidate.proof_artifacts or not candidate.control_artifacts or not candidate.baseline_artifacts:
        return early(CandidateStatus.REJECTED, "candidate lacks hunter evidence references")

    proof = _execute_local_proof(
        target, policy, artifacts, chrome_binary=chrome_binary,
        ticket_prefix=verifier_id,
        mission=verifier_ticket,
    )
    if proof.status == CandidateStatus.CANDIDATE and proof.cleanup_confirmed:
        status = CandidateStatus.VERIFIED
        reason = "fresh browser session executed a new stored canary as Alice; controls and cleanup agreed"
    else:
        status = proof.status
        reason = proof.reason
    return ClientVerificationResult(
        candidate.candidate_id, verifier_id, status, reason,
        proof.nonce, proof.steps, proof.cleanup_confirmed,
    )
