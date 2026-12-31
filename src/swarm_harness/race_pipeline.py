"""Durable, local-only proof of the credit fixture's check/use race.

This pipeline is deliberately bound to ``race_target``'s canary routes. A
single concurrent pair is not a generic negative race test. Any incomplete
pair, failed read-back, or uncertain cleanup quarantines its PostgreSQL
resource lock and cannot become a verified finding.
"""

from __future__ import annotations

import asyncio
import base64
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field, replace
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
from threading import Barrier, Lock
from typing import Mapping
from urllib.parse import urlsplit
from uuid import uuid4

from .contracts import Candidate, CandidateStatus, EngagementPolicy, MissionTicket, TicketStatus
from .coordination import FailureDisposition, Lease, WorkerResult, WorkerVerdict
from .http_executor import CapturedExchange, HttpExecutor
from .policy import PolicyEnforcer
from .race_testing import RacePlan
from .race_target import start_race_target
from .secure_artifacts import SecureArtifactStore
from .storage import PostgresStore, StoredTicket, migrate


_ZERO = {"balance": 0, "protected_claims": 0, "vulnerable_claims": 0}
_AFTER_CONTROL = {"balance": 25, "protected_claims": 1, "vulnerable_claims": 0}
_AFTER_RACE = {"balance": 75, "protected_claims": 1, "vulnerable_claims": 2}
_CANDIDATE_PATH = "/api/redeem/vulnerable"
_ROUTES = (
    ("POST", "/login"),
    ("GET", "/api/me"),
    ("GET", "/api/claims"),
    ("POST", "/api/redeem/protected"),
    ("POST", _CANDIDATE_PATH),
    ("POST", "/__test__/reset"),
)


class RaceUncertain(RuntimeError):
    """The local test did not meet an exact proof or cleanup precondition."""


@dataclass(frozen=True, slots=True)
class RacePipelineResult:
    hunter_ticket_id: str
    verifier_ticket_id: str | None
    candidate_id: str | None
    candidate_status: CandidateStatus | None
    hunter_status: TicketStatus
    verifier_status: TicketStatus | None
    hunter_requests: int
    verifier_requests: int
    verifier_run_id: str | None
    fresh_verifier_session: bool
    reason: str


@dataclass(frozen=True, slots=True)
class LocalRaceDemoResult:
    schema: str
    engagement_id: str
    output_dir: Path
    artifact_key_path: Path
    report_path: Path | None
    pipeline: RacePipelineResult
    final_state: Mapping[str, int]


@dataclass(frozen=True, slots=True)
class _PhaseResult:
    proved: bool
    reason: str
    evidence_ids: tuple[str, ...]
    named: Mapping[str, str]
    request_count: int
    session_digest: str | None
    cleanup_confirmed: bool


def _validate_plan(plan: RacePlan) -> str:
    if plan.candidate_path != _CANDIDATE_PATH:
        raise ValueError("durable race pipeline is limited to the local credit canary route")
    base = plan.base_url.rstrip("/")
    parsed = urlsplit(base)
    try:
        port = parsed.port
    except ValueError as exc:
        raise ValueError("durable race pipeline requires the loopback race fixture") from exc
    if (parsed.scheme != "http" or parsed.hostname != "127.0.0.1" or not port
            or parsed.username is not None or parsed.password is not None
            or parsed.path not in {"", "/"} or parsed.query or parsed.fragment):
        raise ValueError("durable race pipeline requires the loopback race fixture")
    return base


def _mission(policy: EngagementPolicy, plan: RacePlan, *, verifier: bool,
             hunter_ticket_id: str | None = None) -> MissionTicket:
    base = _validate_plan(plan)
    return MissionTicket(
        engagement_id=policy.engagement_id,
        target_url=base + _CANDIDATE_PATH,
        persona="alice",
        hypothesis=("Independently reproduce the local one-time credit race"
                    if verifier else "Concurrent local claims may bypass one-time credit gate"),
        permitted_tools=("http_executor",),
        permitted_actions=("authenticate", "read", "redeem", "cleanup"),
        expected_evidence=("raw_http", "paired_control", "authoritative_balance", "cleanup"),
        success_criterion="Two concurrent canary grants add exactly 50 credits after a one-grant control",
        stop_criterion="Any control, state, reservation, or cleanup disagreement",
        request_budget=12 if verifier else 11,
        request_allowlist=tuple((method, base + path) for method, path in _ROUTES),
        prerequisites=(hunter_ticket_id,) if verifier and hunter_ticket_id else (),
        resource_locks=(f"race-fixture:{base}", "account:alice", "entitlement:one-time-credit"),
        persistent_action=True,
    )


def build_race_hunter_mission(policy: EngagementPolicy, plan: RacePlan) -> MissionTicket:
    """Exact local canary mission with 11 reserved HTTP attempts."""

    return _mission(policy, plan, verifier=False)


def build_race_verifier_mission(
    policy: EngagementPolicy, plan: RacePlan, hunter: MissionTicket,
) -> MissionTicket:
    """Distinct verifier mission with fresh-session and unauthenticated control."""

    if hunter.engagement_id != policy.engagement_id or hunter.target_url != _validate_plan(plan) + _CANDIDATE_PATH:
        raise ValueError("hunter mission does not match local race plan")
    return _mission(policy, plan, verifier=True, hunter_ticket_id=hunter.ticket_id)


def _json_object(exchange: CapturedExchange, label: str) -> dict[str, object]:
    try:
        payload = json.loads(exchange.response_body)
    except (ValueError, UnicodeDecodeError) as exc:
        raise RaceUncertain(f"{label} returned invalid JSON") from exc
    if not isinstance(payload, dict):
        raise RaceUncertain(f"{label} did not return an object")
    return payload


def _snapshot(exchange: CapturedExchange, label: str) -> dict[str, int]:
    if exchange.status != 200:
        raise RaceUncertain(f"{label} read-back returned {exchange.status}")
    payload = _json_object(exchange, label)
    if set(payload) != set(_ZERO) or any(type(value) is not int for value in payload.values()):
        raise RaceUncertain(f"{label} state shape disagreed")
    return payload  # type: ignore[return-value]


class _Runner:
    def __init__(self, store: PostgresStore, policy: EngagementPolicy, plan: RacePlan,
                 mission: MissionTicket, lease: Lease, artifacts: SecureArtifactStore) -> None:
        self.store = store
        self.policy = policy
        self.plan = plan
        self.mission = mission
        self.lease = lease
        self.artifacts = artifacts
        self.base = _validate_plan(plan)
        self.named: dict[str, str] = {}
        self.evidence_ids: list[str] = []
        self.request_count = 0
        self._count_lock = Lock()
        self.mutation_attempted = False
        self.token: str | None = None
        self.session_digest: str | None = None
        self.client = self._client()

    def _reserve(self, ticket: MissionTicket, method: str, url: str, action: str) -> None:
        if (ticket.ticket_id != self.mission.ticket_id
                or (method, url) not in self.mission.request_allowlist
                or action not in self.mission.permitted_actions):
            raise RaceUncertain("request differs from admitted race mission")
        self.store.reserve_requests(self.lease, 1, str(uuid4()))
        with self._count_lock:
            self.request_count += 1

    def _client(self) -> HttpExecutor:
        return HttpExecutor(PolicyEnforcer(self.policy), reserve_request=self._reserve)

    def keep(self, name: str, exchange: CapturedExchange) -> CapturedExchange:
        if name in self.named:
            raise ValueError("duplicate race evidence role")
        raw = exchange.artifact_bytes()
        digest = self.artifacts.put(raw)
        self.store.record_artifact(
            digest, len(raw), "application/json", str(self.artifacts.objects / digest), False,
            producer_lease=self.lease,
        )
        self.named[name] = digest
        self.evidence_ids.append(digest)
        return exchange

    def send(self, name: str, method: str, path: str, action: str,
             headers: Mapping[str, str] | None = None, body: bytes = b"") -> CapturedExchange:
        exchange = self.client.request(
            self.mission, method=method, url=self.base + path, action=action,
            headers=headers, body=body,
        )
        return self.keep(name, exchange)

    def authenticate(self) -> str:
        raw = json.dumps({"username": "alice", "password": self.plan.password}).encode()
        login = self.send("login", "POST", "/login", "authenticate",
                          {"Content-Type": "application/json"}, raw)
        payload = _json_object(login, "login")
        if (login.status != 200 or payload.get("user") != "alice"
                or payload.get("tenant") != "tenant-a" or payload.get("token_type") != "Bearer"):
            raise RaceUncertain("fresh login identity disagreed")
        token = payload.get("access_token")
        if not isinstance(token, str) or not token:
            raise RaceUncertain("fresh login token missing")
        self.token = token
        self.session_digest = hashlib.sha256(token.encode()).hexdigest()
        identity = self.send("identity", "GET", "/api/me", "read",
                             {"Authorization": f"Bearer {token}"})
        if identity.status != 200 or _json_object(identity, "identity") != {"user": "alice", "tenant": "tenant-a"}:
            raise RaceUncertain("fresh identity read-back disagreed")
        return token

    def claims(self, name: str, token: str) -> dict[str, int]:
        exchange = self.send(name, "GET", "/api/claims", "read",
                             {"Authorization": f"Bearer {token}",
                              "X-Local-Readback-Phase": name})
        return _snapshot(exchange, name)

    def pair(self, name: str, path: str, token: str) -> tuple[CapturedExchange, CapturedExchange]:
        self.mutation_attempted = True
        start = Barrier(2, timeout=5)

        def dispatch(index: int) -> CapturedExchange:
            start.wait(timeout=5)
            return self._client().request(
                self.mission, method="POST", url=self.base + path, action="redeem",
                headers={
                    "Authorization": f"Bearer {token}",
                    "Content-Type": "application/json",
                    "Idempotency-Key": f"local-race-{index}-{secrets.token_hex(8)}",
                },
                body=b"{}",
            )

        outcomes: list[CapturedExchange | None] = [None, None]
        failed = False
        with ThreadPoolExecutor(max_workers=2) as pool:
            futures = [pool.submit(dispatch, index) for index in range(2)]
            for index, future in enumerate(futures):
                try:
                    outcomes[index] = self.keep(f"{name}_{index}", future.result(timeout=12))
                except Exception:
                    failed = True
        if failed or outcomes[0] is None or outcomes[1] is None:
            raise RaceUncertain(f"{name} pair did not complete with two captured responses")
        return outcomes[0], outcomes[1]

    def cleanup(self) -> tuple[bool, str]:
        if not self.mutation_attempted:
            return False, "test stopped before a controlled mutation"
        reset_ok = False
        readback_ok = False
        try:
            reset = self.send(
                "cleanup_reset", "POST", "/__test__/reset", "cleanup",
                {"X-Fixture-Token": self.plan.fixture_token, "Content-Type": "application/json"}, b"{}",
            )
            reset_ok = _snapshot(reset, "cleanup reset") == _ZERO
        except Exception:
            pass
        if self.token is not None:
            try:
                readback_ok = self.claims("cleanup_state", self.token) == _ZERO
            except Exception:
                pass
        if reset_ok and readback_ok:
            return True, "cleanup reset and independent read-back confirmed zero state"
        return False, "cleanup response or authoritative state read-back disagreed"

    def outcome(self, proved: bool, reason: str, cleanup_confirmed: bool) -> _PhaseResult:
        return _PhaseResult(
            proved=proved and cleanup_confirmed,
            reason=reason,
            evidence_ids=tuple(self.evidence_ids),
            named=dict(self.named),
            request_count=self.request_count,
            session_digest=self.session_digest,
            cleanup_confirmed=cleanup_confirmed,
        )


def _hunt_phase(runner: _Runner) -> _PhaseResult:
    proved = False
    reason = "local race proof incomplete"
    try:
        token = runner.authenticate()
        if runner.claims("initial", token) != _ZERO:
            raise RaceUncertain("initial entitlement state was not clean")
        protected = runner.pair("protected", "/api/redeem/protected", token)
        statuses = sorted(exchange.status for exchange in protected)
        if statuses != [200, 409]:
            raise RaceUncertain("protected concurrent control did not grant exactly once")
        accepted = next(exchange for exchange in protected if exchange.status == 200)
        denied = next(exchange for exchange in protected if exchange.status == 409)
        if (_json_object(accepted, "protected grant") != {"credit_granted": 25, "balance": 25}
                or _json_object(denied, "protected denial") != {"error": "already claimed"}):
            raise RaceUncertain("protected pair response values disagreed")
        if runner.claims("after_protected", token) != _AFTER_CONTROL:
            raise RaceUncertain("protected control state did not add exactly one grant")
        vulnerable = runner.pair("candidate", _CANDIDATE_PATH, token)
        if [exchange.status for exchange in vulnerable] != [200, 200]:
            raise RaceUncertain("candidate pair did not both receive a grant")
        grants = [_json_object(exchange, "candidate grant") for exchange in vulnerable]
        if (any(grant.get("credit_granted") != 25 for grant in grants)
                or sorted(grant.get("balance") for grant in grants) != [50, 75]):
            raise RaceUncertain("candidate response credit values disagreed")
        if runner.claims("final", token) != _AFTER_RACE:
            raise RaceUncertain("authoritative balance did not reflect two candidate grants")
        proved = True
        reason = "local canary credited twice: protected pair added 25, vulnerable pair added 50"
    except Exception as exc:
        reason = str(exc) if isinstance(exc, RaceUncertain) else f"{type(exc).__name__} during hunter phase"
    cleanup_ok, cleanup_reason = runner.cleanup()
    if not cleanup_ok:
        reason = f"{reason}; {cleanup_reason}"
    return runner.outcome(proved, reason, cleanup_ok)


def _verify_phase(runner: _Runner) -> _PhaseResult:
    """Fresh verifier path with its own unauthenticated falsifying control."""

    proved = False
    reason = "independent local race proof incomplete"
    try:
        token = runner.authenticate()
        before = runner.claims("initial", token)
        if before != _ZERO:
            raise RaceUncertain("verifier did not begin with a clean entitlement")
        runner.mutation_attempted = True
        unauth = runner.send(
            "unauth", "POST", _CANDIDATE_PATH, "redeem",
            {"Content-Type": "application/json"}, b"{}",
        )
        if unauth.status != 401 or _json_object(unauth, "unauthenticated control") != {
            "error": "authentication required",
        }:
            raise RaceUncertain("unauthenticated verifier control disagreed")

        protected = runner.pair("protected", "/api/redeem/protected", token)
        accepted = [item for item in protected if item.status == 200]
        denied = [item for item in protected if item.status == 409]
        if len(accepted) != 1 or len(denied) != 1:
            raise RaceUncertain("verifier protected pair was not one grant and one denial")
        if (_json_object(accepted[0], "verifier protected grant").get("credit_granted") != 25
                or _json_object(denied[0], "verifier protected denial") != {"error": "already claimed"}):
            raise RaceUncertain("verifier protected response control disagreed")
        controlled = runner.claims("after_protected", token)
        if (controlled["balance"] - before["balance"] != 25
                or controlled["protected_claims"] - before["protected_claims"] != 1
                or controlled["vulnerable_claims"] != 0):
            raise RaceUncertain("verifier protected state delta disagreed")

        candidate = runner.pair("candidate", _CANDIDATE_PATH, token)
        if any(item.status != 200 for item in candidate):
            raise RaceUncertain("verifier candidate pair was not two grants")
        payloads = [_json_object(item, "verifier candidate grant") for item in candidate]
        final = runner.claims("final", token)
        if (any(payload.get("credit_granted") != 25 for payload in payloads)
                or sorted(payload.get("balance") for payload in payloads) != [50, 75]
                or final["balance"] - controlled["balance"] != 50
                or final["vulnerable_claims"] - controlled["vulnerable_claims"] != 2
                or final["protected_claims"] != 1):
            raise RaceUncertain("verifier candidate state delta or full-value response disagreed")
        proved = True
        reason = "fresh verifier session reproduced two extra canary credits with protected and unauthenticated controls"
    except Exception as exc:
        reason = str(exc) if isinstance(exc, RaceUncertain) else f"{type(exc).__name__} during verifier phase"
    cleanup_ok, cleanup_reason = runner.cleanup()
    if not cleanup_ok:
        reason = f"{reason}; {cleanup_reason}"
    return runner.outcome(proved, reason, cleanup_ok)


async def _incomplete(store: PostgresStore, lease: Lease, phase: _PhaseResult, reason: str) -> None:
    result = WorkerResult(
        ticket_id=lease.ticket.id, verdict=WorkerVerdict.INCOMPLETE,
        evidence_ids=phase.evidence_ids, detail=reason,
    )
    try:
        await store.record_result(lease, result)
    except Exception:
        # If evidence admission itself failed, the resource must still be held
        # for manual recovery of any in-flight persistent target effect.
        await store.record_failure(lease, FailureDisposition.INCOMPLETE, reason)


async def _phase_or_quarantine(store: PostgresStore, lease: Lease, runner: _Runner,
                               phase_fn) -> _PhaseResult:
    try:
        return await asyncio.to_thread(phase_fn, runner)
    except BaseException:
        await asyncio.shield(store.record_failure(
            lease, FailureDisposition.INCOMPLETE, "local race phase interrupted before authoritative read-back",
        ))
        raise


async def run_local_race_pipeline(
    store: PostgresStore,
    policy: EngagementPolicy,
    plan: RacePlan,
    artifacts: SecureArtifactStore,
    *,
    hunter_mission: MissionTicket | None = None,
    verifier_plan: RacePlan | None = None,
    hunter_worker: str = "local-race-hunter",
    verifier_worker: str = "independent-race-verifier",
    lease_seconds: float = 30.0,
) -> RacePipelineResult:
    """Run one local fixture hunt and an admitted, independent verification.

    The caller may retain ``hunter_mission`` across a restart. This one-shot
    runner does not silently replay a completed or uncertain persistent action.
    """

    if not hunter_worker or not verifier_worker or hunter_worker == verifier_worker:
        raise ValueError("hunter and verifier workers must have distinct identities")
    if store.engagement_id != policy.engagement_id or lease_seconds <= 0:
        raise ValueError("store, engagement or lease duration disagreed")
    if not isinstance(artifacts, SecureArtifactStore) or store.artifact_reader is None:
        raise ValueError("encrypted artifacts and an authenticated PostgreSQL artifact reader are required")
    base = _validate_plan(plan)
    verifier_plan = verifier_plan or plan
    if _validate_plan(verifier_plan) != base:
        raise ValueError("verifier plan must use the same local race fixture")
    hunter = hunter_mission or build_race_hunter_mission(policy, plan)
    expected = replace(build_race_hunter_mission(policy, plan),
                       ticket_id=hunter.ticket_id, idempotency_key=hunter.idempotency_key)
    if hunter != expected:
        raise ValueError("hunter mission differs from exact local race contract")
    store.admit_engagement(policy)
    stored_hunter = StoredTicket.from_mission(hunter, timeout_seconds=lease_seconds,
                                             max_attempts=1, replay_safe=False)
    store.admit_ticket(stored_hunter)
    hunter_lease = await store.try_lease(hunter.ticket_id, hunter_worker, lease_seconds)
    if hunter_lease is None:
        raise RaceUncertain("hunter mission could not acquire its durable lease")
    hunter_runner = _Runner(store, policy, plan, hunter, hunter_lease, artifacts)
    hunt = await _phase_or_quarantine(store, hunter_lease, hunter_runner, _hunt_phase)
    if not hunt.proved:
        await _incomplete(store, hunter_lease, hunt, hunt.reason)
        return RacePipelineResult(
            hunter.ticket_id, None, None, None, store.ticket_status(hunter.ticket_id), None,
            hunt.request_count, 0, None, False, hunt.reason,
        )
    candidate = Candidate(
        engagement_id=policy.engagement_id, ticket_id=hunter.ticket_id,
        protected_effect="Loopback one-time credit entitlement adds 50 credits for two concurrent claims",
        baseline_artifacts=(hunt.named["login"], hunt.named["identity"], hunt.named["initial"]),
        proof_artifacts=(hunt.named["candidate_0"], hunt.named["candidate_1"], hunt.named["final"]),
        control_artifacts=(
            hunt.named["protected_0"], hunt.named["protected_1"], hunt.named["after_protected"],
            hunt.named["cleanup_reset"], hunt.named["cleanup_state"],
        ),
        owner_persona="alice", attacker_persona="alice",
    )
    try:
        await store.record_result(hunter_lease, WorkerResult(
            ticket_id=hunter.ticket_id, verdict=WorkerVerdict.CANDIDATE,
            evidence_ids=hunt.evidence_ids, detail=hunt.reason, candidate=candidate,
        ))
    except BaseException:
        await asyncio.shield(store.record_failure(
            hunter_lease, FailureDisposition.INCOMPLETE, "candidate admission interrupted",
        ))
        raise
    if store.submit_candidate(candidate, hunter_worker) is not CandidateStatus.NEEDS_VERIFICATION:
        raise RaceUncertain("hunter candidate did not enter independent verification state")

    verifier = build_race_verifier_mission(policy, verifier_plan, hunter)
    store.admit_verifier_ticket(
        candidate.candidate_id,
        StoredTicket.from_mission(verifier, timeout_seconds=lease_seconds,
                                  max_attempts=1, replay_safe=False),
        verifier_worker,
    )
    verifier_lease = await store.try_lease(verifier.ticket_id, verifier_worker, lease_seconds)
    if verifier_lease is None:
        raise RaceUncertain("independent verifier mission could not acquire its durable lease")
    verify_runner = _Runner(store, policy, verifier_plan, verifier, verifier_lease, artifacts)
    verify = await _phase_or_quarantine(store, verifier_lease, verify_runner, _verify_phase)
    fresh = bool(verify.session_digest and hunt.session_digest
                 and verify.session_digest != hunt.session_digest)
    if not verify.proved or not fresh:
        reason = verify.reason if not verify.proved else "verifier reused hunter session"
        await _incomplete(store, verifier_lease, verify, reason)
        return RacePipelineResult(
            hunter.ticket_id, verifier.ticket_id, candidate.candidate_id,
            store.candidate_status(candidate.candidate_id), store.ticket_status(hunter.ticket_id),
            store.ticket_status(verifier.ticket_id), hunt.request_count, verify.request_count,
            None, fresh, reason,
        )

    try:
        run_id = await asyncio.to_thread(
            store.record_verification,
            candidate.candidate_id, verifier_worker, CandidateStatus.VERIFIED,
            baseline_artifacts=(verify.named["login"], verify.named["identity"], verify.named["initial"]),
            proof_artifacts=(verify.named["candidate_0"], verify.named["candidate_1"], verify.named["final"]),
            control_artifacts=(
                verify.named["unauth"], verify.named["protected_0"], verify.named["protected_1"],
                verify.named["after_protected"], verify.named["cleanup_reset"],
                verify.named["cleanup_state"],
            ),
            detail=verify.reason, verifier_lease=verifier_lease,
        )
    except BaseException:
        await asyncio.shield(store.record_failure(
            verifier_lease, FailureDisposition.INCOMPLETE, "verifier proof commit interrupted",
        ))
        raise
    return RacePipelineResult(
        hunter.ticket_id, verifier.ticket_id, candidate.candidate_id,
        store.candidate_status(candidate.candidate_id), store.ticket_status(hunter.ticket_id),
        store.ticket_status(verifier.ticket_id), hunt.request_count, verify.request_count,
        run_id, fresh, verify.reason,
    )


def _write_private(path: Path, data: bytes) -> None:
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    fd = os.open(path, flags, 0o600)
    with os.fdopen(fd, "wb") as handle:
        os.fchmod(handle.fileno(), 0o600)
        handle.write(data)
        handle.flush()
        os.fsync(handle.fileno())


def _recorded_exchange(artifacts: SecureArtifactStore, digest: str) -> CapturedExchange:
    raw = artifacts.get(digest)
    try:
        value = json.loads(raw)
        if not isinstance(value, dict) or set(value) != {
            "method", "url", "request_headers", "request_body_b64", "status",
            "response_headers", "response_body_b64", "pinned_ip",
        }:
            raise ValueError("capture fields disagree")
        headers = []
        for field in ("request_headers", "response_headers"):
            pairs = value[field]
            if not isinstance(pairs, list) or any(
                not isinstance(pair, list) or len(pair) != 2
                or not all(isinstance(item, str) for item in pair)
                for pair in pairs
            ):
                raise ValueError("capture headers disagree")
            headers.append(tuple((name, header_value) for name, header_value in pairs))
        if (not isinstance(value["method"], str) or not isinstance(value["url"], str)
                or type(value["status"]) is not int or not isinstance(value["pinned_ip"], str)):
            raise ValueError("capture types disagree")
        exchange = CapturedExchange(
            method=value["method"], url=value["url"],
            request_headers=headers[0],
            request_body=base64.b64decode(value["request_body_b64"], validate=True),
            status=value["status"], response_headers=headers[1],
            response_body=base64.b64decode(value["response_body_b64"], validate=True),
            pinned_ip=value["pinned_ip"],
        )
    except (TypeError, KeyError, ValueError, UnicodeDecodeError) as exc:
        raise ValueError("persisted race exchange is malformed") from exc
    if hashlib.sha256(exchange.artifact_bytes()).hexdigest() != digest:
        raise ValueError("persisted race exchange digest disagreed")
    return exchange


def _header(exchange: CapturedExchange, name: str) -> str | None:
    values = [value for key, value in exchange.request_headers if key.lower() == name.lower()]
    if len(values) > 1:
        raise ValueError("ambiguous persisted request header")
    return values[0] if values else None


def _report_phase(
    artifacts: SecureArtifactStore, base: str,
    baseline: tuple[str, ...], proof: tuple[str, ...], controls: tuple[str, ...],
    *, verifier: bool,
) -> dict[str, tuple[str, CapturedExchange]]:
    baseline_names = ("login", "identity", "initial")
    proof_names = ("candidate_0", "candidate_1", "final")
    control_names = (("unauth",) if verifier else ()) + (
        "protected_0", "protected_1", "after_protected", "cleanup_reset", "cleanup_state",
    )
    if (len(baseline) != len(baseline_names) or len(proof) != len(proof_names)
            or len(controls) != len(control_names)):
        raise ValueError("persisted race proof roles disagree")
    steps = {
        name: (digest, _recorded_exchange(artifacts, digest))
        for name, digest in zip(
            baseline_names + proof_names + control_names,
            baseline + proof + controls,
            strict=True,
        )
    }
    routes = {
        "login": ("POST", "/login", 200),
        "identity": ("GET", "/api/me", 200),
        "initial": ("GET", "/api/claims", 200),
        "after_protected": ("GET", "/api/claims", 200),
        "candidate_0": ("POST", _CANDIDATE_PATH, 200),
        "candidate_1": ("POST", _CANDIDATE_PATH, 200),
        "final": ("GET", "/api/claims", 200),
        "cleanup_reset": ("POST", "/__test__/reset", 200),
        "cleanup_state": ("GET", "/api/claims", 200),
    }
    if verifier:
        routes["unauth"] = ("POST", _CANDIDATE_PATH, 401)
    for name, (method, path, status) in routes.items():
        exchange = steps[name][1]
        if (exchange.method, exchange.url, exchange.status) != (method, base + path, status):
            raise ValueError(f"persisted {name} route or status disagreed")
    protected = [steps[f"protected_{index}"][1] for index in range(2)]
    if sorted(exchange.status for exchange in protected) != [200, 409] or any(
        exchange.url != base + "/api/redeem/protected" or exchange.method != "POST"
        for exchange in protected
    ):
        raise ValueError("persisted protected paired control disagreed")
    accepted = next(exchange for exchange in protected if exchange.status == 200)
    denied = next(exchange for exchange in protected if exchange.status == 409)
    if (_json_object(accepted, "protected") != {"credit_granted": 25, "balance": 25}
            or _json_object(denied, "protected") != {"error": "already claimed"}):
        raise ValueError("persisted protected response values disagreed")
    if any(_snapshot(steps[name][1], name) != expected for name, expected in (
        ("initial", _ZERO), ("after_protected", _AFTER_CONTROL),
        ("final", _AFTER_RACE), ("cleanup_reset", _ZERO), ("cleanup_state", _ZERO),
    )):
        raise ValueError("persisted authoritative state read-backs disagreed")
    if _json_object(steps["identity"][1], "identity") != {"user": "alice", "tenant": "tenant-a"}:
        raise ValueError("persisted identity disagreed")
    candidate_payloads = [_json_object(steps[f"candidate_{index}"][1], "candidate") for index in range(2)]
    if (any(payload.get("credit_granted") != 25 for payload in candidate_payloads)
            or sorted(payload.get("balance") for payload in candidate_payloads) != [50, 75]):
        raise ValueError("persisted candidate grants disagreed")
    for index in range(2):
        for role in ("protected", "candidate"):
            exchange = steps[f"{role}_{index}"][1]
            if exchange.request_body != b"{}" or not _header(exchange, "Idempotency-Key"):
                raise ValueError("persisted paired request input disagreed")
    if verifier:
        unauth = steps["unauth"][1]
        if (_header(unauth, "Authorization") is not None
                or _json_object(unauth, "unauth") != {"error": "authentication required"}):
            raise ValueError("persisted unauthenticated control disagreed")
    login = steps["login"][1]
    login_body = _json_object(login, "login")
    token = login_body.get("access_token")
    if (not isinstance(token, str) or not token or login_body.get("user") != "alice"
            or login_body.get("tenant") != "tenant-a" or login_body.get("token_type") != "Bearer"
            or _header(steps["identity"][1], "Authorization") != f"Bearer {token}"):
        raise ValueError("persisted fresh-session binding disagreed")
    return steps


def render_persisted_local_race_report(
    store: PostgresStore, artifacts: SecureArtifactStore,
    candidate_id: str, verifier_run_id: str, verifier_ticket_id: str,
) -> str:
    """Render only an independently verified, still-readable local proof."""

    with store._connection() as conn:
        candidate = conn.execute(
            "SELECT * FROM candidates WHERE candidate_id=%s AND engagement_id=%s",
            (candidate_id, store.engagement_id),
        ).fetchone()
        run = conn.execute(
            "SELECT * FROM verification_runs WHERE run_id=%s AND candidate_id=%s",
            (verifier_run_id, candidate_id),
        ).fetchone()
        hunter_ticket = conn.execute(
            "SELECT payload FROM tickets WHERE ticket_id=%s AND engagement_id=%s",
            (candidate["ticket_id"], store.engagement_id),
        ).fetchone() if candidate else None
    if (candidate is None or run is None or hunter_ticket is None
            or candidate["status"] != CandidateStatus.VERIFIED
            or candidate["protected_effect"] !=
            "Loopback one-time credit entitlement adds 50 credits for two concurrent claims"):
        raise ValueError("race report requires a matching verified local candidate")
    baseline = tuple(run["baseline_artifacts"])
    proof = tuple(run["proof_artifacts"])
    controls = tuple(run["control_artifacts"])
    store.require_verified_run(
        candidate_id, verifier_run_id, verifier_ticket_id,
        baseline_artifacts=baseline, proof_artifacts=proof, control_artifacts=controls,
    )
    parsed = urlsplit(hunter_ticket["payload"]["target_url"])
    base = f"{parsed.scheme}://{parsed.netloc}"
    if _validate_plan(RacePlan(base, "redacted", "redacted")) != base:
        raise ValueError("race report source is not the local fixture")
    hunter_steps = _report_phase(
        artifacts, base, tuple(candidate["baseline_artifacts"]),
        tuple(candidate["proof_artifacts"]), tuple(candidate["control_artifacts"]),
        verifier=False,
    )
    verifier_steps = _report_phase(artifacts, base, baseline, proof, controls, verifier=True)
    hunter_login = _json_object(hunter_steps["login"][1], "hunter login")
    verifier_login = _json_object(verifier_steps["login"][1], "verifier login")
    if hunter_login["access_token"] == verifier_login["access_token"]:
        raise ValueError("verifier reused hunter session")

    def evidence(steps: dict[str, tuple[str, CapturedExchange]], name: str, actor: str) -> str:
        digest, exchange = steps[name]
        path = urlsplit(exchange.url).path
        return f"- {actor} `{name}`: `{exchange.method} {path}` → `{exchange.status}`; SHA-256 `{digest}`"

    return "\n".join((
        "# Local one-time credit race", "",
        "## Summary", "",
        "Two concurrent authenticated claims each granted 25 credits for one local entitlement. The controlled balance rose from 25 to 75 after a protected paired control granted only once.",
        "", "## Impact", "",
        "The local fixture demonstrates a one-time entitlement bypass worth 25 extra canary credits. It does not establish impact on a production service.",
        "", "## Steps to reproduce", "",
        "1. Start the isolated loopback fixture and sign in as its Alice test account; confirm `GET /api/me` identifies Alice in tenant A.",
        "2. Read `GET /api/claims`; require balance 0 and zero protected and vulnerable claims.",
        "3. Send two concurrent `POST /api/redeem/protected` requests with body `{}` and distinct request keys. Require one HTTP 200, one HTTP 409, and balance 25 with one protected claim.",
        "4. Send two concurrent `POST /api/redeem/vulnerable` requests with body `{}` and distinct request keys. Require two HTTP 200 responses with 25 credits each and balances 50 and 75.",
        "5. Read `GET /api/claims`; require balance 75, one protected claim, and two vulnerable claims. Reset the fixture and read back zero state.",
        "6. Repeat with a separately admitted verifier ticket, a different worker and fresh login. Require an unauthenticated HTTP 401 control before the paired tests.",
        "", "## Proof", "",
        f"Candidate `{candidate_id}` was VERIFIED by durable run `{verifier_run_id}` on verifier ticket `{verifier_ticket_id}`.",
        "Hunter and verifier authoritative state read-backs: `(0,0,0) → (25,1,0) → (75,1,2) → (0,0,0)` as `(balance, protected_claims, vulnerable_claims)`.",
        "Verifier unauthenticated control: HTTP 401; protected pair: HTTP 200 and 409; candidate pair: HTTP 200 and 200 with balances 50 and 75.",
        *(evidence(hunter_steps, name, "Hunter") for name in (
            "initial", "protected_0", "protected_1", "after_protected",
            "candidate_0", "candidate_1", "final", "cleanup_state",
        )),
        *(evidence(verifier_steps, name, "Verifier") for name in (
            "initial", "unauth", "protected_0", "protected_1", "after_protected",
            "candidate_0", "candidate_1", "final", "cleanup_state",
        )),
        "", "## Runnable local PoC", "",
        "Set `DATABASE_URL` to a disposable PostgreSQL database, then run from the repository root. This starts a new loopback fixture; it does not contact the stopped fixture from this report.",
        "", "```bash",
        "PYTHONPATH=src .venv/bin/python - <<'PY'",
        "import os",
        "from swarm_harness.contracts import CandidateStatus",
        "from swarm_harness.race_pipeline import run_local_race_demo",
        "result = run_local_race_demo(os.environ['DATABASE_URL'], '/tmp/local-race-evidence')",
        "assert result.pipeline.candidate_status is CandidateStatus.VERIFIED",
        "assert result.final_state == {'balance': 0, 'protected_claims': 0, 'vulnerable_claims': 0}",
        "print(result.pipeline.reason, result.pipeline.hunter_requests, result.pipeline.verifier_requests)",
        "PY", "```",
        "", "## Remediation", "",
        "Make the one-time entitlement check and credit update one atomic server-side transaction keyed to the authenticated account and entitlement. Test concurrent requests with distinct request keys.",
        "", "## Coverage limit", "",
        "This proves one check/use race in the isolated credit fixture. It does not establish coverage of other race or state transitions.",
        "",
    ))


def run_local_race_demo(
    dsn: str, output_dir: str | Path, *, schema: str | None = None,
    invalid_cleanup_token: bool = False,
    invalid_verifier_cleanup_token: bool = False,
) -> LocalRaceDemoResult:
    """CLI-ready, fresh fixture and schema with encrypted private evidence.

    The disposable AES key is a separate 0600 file beside the 0700 artifact
    directory. The caller owns cleanup of the PostgreSQL schema and output.
    """

    schema = schema or f"race_{uuid4().hex}"
    if re.fullmatch(r"[a-z][a-z0-9_]{0,62}", schema) is None:
        raise ValueError("schema must be a simple lowercase PostgreSQL identifier")
    output = Path(output_dir).expanduser().absolute()
    if output.is_symlink():
        raise ValueError("output directory cannot be a symlink")
    output.mkdir(parents=True, exist_ok=True, mode=0o700)
    output.chmod(0o700)
    run_dir = output / schema
    run_dir.mkdir(mode=0o700, exist_ok=False)
    run_dir.chmod(0o700)
    migrate(dsn, schema)

    key_path = run_dir / "artifact-key.bin"
    key = os.urandom(32)
    _write_private(key_path, key)
    artifacts = SecureArtifactStore(run_dir / "artifacts", key=key)
    with start_race_target() as target:
        engagement_id = str(uuid4())
        policy = EngagementPolicy(
            engagement_id=engagement_id,
            allowed_origins=(target.base_url,),
            allowed_personas=("alice",),
            allowed_actions=("authenticate", "read", "redeem", "cleanup"),
            allowed_ip_networks=("127.0.0.1/32",),
            max_requests=30,
            max_concurrency=2,
            allow_mutations=True,
        )
        plan = RacePlan(
            target.base_url, target.state.password,
            "invalid-fixture-token" if invalid_cleanup_token else target.state.fixture_token,
        )
        store = PostgresStore(dsn, engagement_id, schema, artifact_reader=artifacts.get)
        verifier_plan = (replace(plan, fixture_token="invalid-verifier-fixture-token")
                         if invalid_verifier_cleanup_token else None)
        pipeline = asyncio.run(run_local_race_pipeline(
            store, policy, plan, artifacts, verifier_plan=verifier_plan,
        ))
        final_state = target.state.snapshot()
        report_path: Path | None = None
        if (pipeline.candidate_status is CandidateStatus.VERIFIED
                and pipeline.candidate_id and pipeline.verifier_run_id
                and pipeline.verifier_ticket_id):
            report = render_persisted_local_race_report(
                store, artifacts, pipeline.candidate_id,
                pipeline.verifier_run_id, pipeline.verifier_ticket_id,
            )
            report_path = run_dir / "report.md"
            _write_private(report_path, report.encode())
    return LocalRaceDemoResult(
        schema, engagement_id, run_dir, key_path, report_path, pipeline, final_state,
    )
