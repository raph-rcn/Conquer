"""Controlled concurrent entitlement test with independent read-back proof."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
import json
import secrets
from threading import Barrier
from typing import Callable

from .artifacts import ArtifactStore
from .contracts import Candidate, CandidateStatus, EngagementPolicy, MissionTicket
from .http_executor import CapturedExchange, HttpExecutor
from .policy import PolicyBlocked, PolicyEnforcer


@dataclass(frozen=True, slots=True)
class RacePlan:
    base_url: str
    password: str = field(repr=False)
    fixture_token: str = field(repr=False)
    candidate_path: str = "/api/redeem/vulnerable"


@dataclass(frozen=True, slots=True)
class RaceResult:
    status: CandidateStatus
    reason: str
    ticket: MissionTicket
    candidate: Candidate | None
    exchanges: tuple[CapturedExchange, ...] = field(repr=False)
    evidence_ids: tuple[str, ...] = ()


def make_race_ticket(policy: EngagementPolicy, plan: RacePlan) -> MissionTicket:
    base = plan.base_url.rstrip("/")
    return MissionTicket(
        engagement_id=policy.engagement_id,
        target_url=base + plan.candidate_path,
        persona="alice",
        hypothesis="Concurrent redemptions bypass a one-time credit gate",
        permitted_tools=("http_executor",),
        permitted_actions=("authenticate", "read", "redeem", "cleanup"),
        expected_evidence=("raw_http", "concurrent_results", "before_after_readback"),
        success_criterion="Two grants and exactly 50 credits for one entitlement",
        stop_criterion="Any control mismatch, timeout or cleanup failure",
        request_budget=20,
        request_allowlist=(
            ("POST", base + "/login"),
            ("GET", base + "/api/me"),
            ("GET", base + "/api/claims"),
            ("POST", base + "/api/redeem/protected"),
            ("POST", base + plan.candidate_path),
            ("POST", base + "/__test__/reset"),
        ),
        resource_locks=("account:alice", "entitlement:race"),
        persistent_action=True,
    )


def _snapshot(exchange: CapturedExchange) -> dict[str, int]:
    if exchange.status != 200:
        raise ValueError(f"read-back returned {exchange.status}")
    body = json.loads(exchange.response_body)
    if not isinstance(body, dict) or set(body) != {"balance", "protected_claims", "vulnerable_claims"}:
        raise ValueError("read-back shape disagreed")
    if any(not isinstance(value, int) for value in body.values()):
        raise ValueError("read-back values are not integers")
    return body


def _send_pair(
    policy: EngagementPolicy,
    ticket: MissionTicket,
    url: str,
    token: str,
    reserve_request: Callable[[MissionTicket, str, str, str], None] | None,
) -> tuple[CapturedExchange, CapturedExchange]:
    start = Barrier(2)

    def send(index: int) -> CapturedExchange:
        client = HttpExecutor(PolicyEnforcer(policy), reserve_request=reserve_request)
        start.wait(timeout=5)
        return client.request(
            ticket, method="POST", url=url, action="redeem",
            headers={
                "Authorization": f"Bearer {token}",
                "Content-Type": "application/json",
                "Idempotency-Key": f"race-{index}-{secrets.token_hex(4)}",
            },
            body=b"{}",
        )

    with ThreadPoolExecutor(max_workers=2) as pool:
        left = pool.submit(send, 1)
        right = pool.submit(send, 2)
        return left.result(timeout=10), right.result(timeout=10)


def _execute(
    policy: EngagementPolicy,
    plan: RacePlan,
    ticket: MissionTicket,
    artifacts: ArtifactStore,
    *,
    independent: bool,
    candidate: Candidate | None = None,
    reserve_request: Callable[[MissionTicket, str, str, str], None] | None = None,
) -> RaceResult:
    base = plan.base_url.rstrip("/")
    exchanges: list[CapturedExchange] = []
    refs: list[str] = []
    named: dict[str, str] = {}
    client = HttpExecutor(PolicyEnforcer(policy), reserve_request=reserve_request)
    cleanup_error: str | None = None

    def keep(name: str, exchange: CapturedExchange) -> CapturedExchange:
        raw = exchange.artifact_bytes()
        digest = artifacts.put(raw)
        named[name] = digest
        refs.append(digest)
        exchanges.append(exchange)
        return exchange

    def send(name: str, method: str, path: str, action: str, headers=None, body: bytes = b"") -> CapturedExchange:
        return keep(name, client.request(ticket, method=method, url=base + path, action=action, headers=headers, body=body))

    def cleanup() -> None:
        nonlocal cleanup_error
        try:
            reset = send(
                "cleanup", "POST", "/__test__/reset", "cleanup",
                {"X-Fixture-Token": plan.fixture_token, "Content-Type": "application/json"}, b"{}",
            )
            if _snapshot(reset) != {"balance": 0, "protected_claims": 0, "vulnerable_claims": 0}:
                cleanup_error = "fixture cleanup read-back disagreed"
        except Exception as exc:
            cleanup_error = f"fixture cleanup failed: {type(exc).__name__}: {exc}"

    status = CandidateStatus.REJECTED
    reason = "unclassified"
    try:
        if independent:
            if candidate is None or candidate.ticket_id != ticket.ticket_id or candidate.engagement_id != policy.engagement_id:
                raise ValueError("candidate binding disagreed")
        login = send(
            "login", "POST", "/login", "authenticate", {"Content-Type": "application/json"},
            json.dumps({"username": "alice", "password": plan.password}).encode(),
        )
        if login.status != 200:
            raise ValueError("fresh login failed")
        token = json.loads(login.response_body).get("access_token")
        if not isinstance(token, str) or not token:
            raise ValueError("Bearer token missing")
        auth = {"Authorization": f"Bearer {token}"}
        identity = send("identity", "GET", "/api/me", "read", auth)
        if identity.status != 200 or json.loads(identity.response_body) != {"user": "alice", "tenant": "tenant-a"}:
            raise ValueError("identity read-back disagreed")
        initial = _snapshot(send("initial", "GET", "/api/claims", "read", auth))
        if initial != {"balance": 0, "protected_claims": 0, "vulnerable_claims": 0}:
            raise ValueError("not a clean entitlement state")
        unauth_ticket = MissionTicket(
            engagement_id=policy.engagement_id,
            target_url=base + "/api/redeem/protected", persona="unauthenticated",
            hypothesis="unauthenticated negative control", permitted_tools=("http_executor",),
            permitted_actions=("redeem",), expected_evidence=("raw_http",),
            success_criterion="401", stop_criterion="control disagreement", request_budget=1,
            request_allowlist=(("POST", base + "/api/redeem/protected"),),
        )
        unauth = keep("unauth", HttpExecutor(PolicyEnforcer(policy), reserve_request=reserve_request).request(
            unauth_ticket, method="POST", url=base + "/api/redeem/protected",
            action="redeem", headers={"Content-Type": "application/json"}, body=b"{}",
        ))
        if unauth.status != 401:
            raise ValueError("unauthenticated control disagreed")
        protected = _send_pair(policy, ticket, base + "/api/redeem/protected", token, reserve_request)
        for index, exchange in enumerate(protected):
            keep(f"protected_{index}", exchange)
        if sorted(item.status for item in protected) != [200, 409]:
            raise ValueError("protected concurrent control disagreed")
        after_protected = _snapshot(send("after_protected", "GET", "/api/claims", "read", auth))
        if after_protected != {"balance": 25, "protected_claims": 1, "vulnerable_claims": 0}:
            raise ValueError("protected state read-back disagreed")
        vulnerable = _send_pair(policy, ticket, base + plan.candidate_path, token, reserve_request)
        for index, exchange in enumerate(vulnerable):
            keep(f"candidate_{index}", exchange)
        final = _snapshot(send("final", "GET", "/api/claims", "read", auth))
        if [item.status for item in vulnerable] != [200, 200]:
            raise ValueError("candidate pair did not both receive grants")
        if final != {"balance": 75, "protected_claims": 1, "vulnerable_claims": 2}:
            raise ValueError("two candidate grants were not reflected in authoritative state")
        status = CandidateStatus.VERIFIED if independent else CandidateStatus.NEEDS_VERIFICATION
        reason = "Two concurrent claims granted 50 credits where one grant was allowed; protected pair granted only 25"
    except PolicyBlocked as exc:
        status, reason = CandidateStatus.BLOCKED, str(exc)
    except (OSError, TimeoutError) as exc:
        status, reason = CandidateStatus.BLOCKED, f"Transport unavailable: {type(exc).__name__}: {exc}"
    except Exception as exc:
        status, reason = CandidateStatus.REJECTED, f"{type(exc).__name__}: {exc}"
    finally:
        cleanup()
    if cleanup_error:
        status, reason = CandidateStatus.BLOCKED, cleanup_error
    if not independent and status is CandidateStatus.NEEDS_VERIFICATION:
        candidate = Candidate(
            engagement_id=policy.engagement_id,
            ticket_id=ticket.ticket_id,
            protected_effect="One-time credit entitlement granted twice under concurrent requests",
            proof_artifacts=(named["candidate_0"], named["candidate_1"], named["final"]),
            control_artifacts=(named["unauth"], named["protected_0"], named["protected_1"], named["after_protected"]),
            baseline_artifacts=(named["identity"], named["initial"]),
            owner_persona="alice", attacker_persona="alice",
        )
    return RaceResult(status, reason, ticket, candidate, tuple(exchanges), tuple(refs))


def hunt_race(
    policy: EngagementPolicy,
    plan: RacePlan,
    ticket: MissionTicket,
    artifacts: ArtifactStore,
    reserve_request: Callable[[MissionTicket, str, str, str], None] | None = None,
) -> RaceResult:
    return _execute(policy, plan, ticket, artifacts, independent=False, reserve_request=reserve_request)


def verify_race(
    candidate: Candidate,
    policy: EngagementPolicy,
    plan: RacePlan,
    hunter_ticket: MissionTicket,
    artifacts: ArtifactStore,
    reserve_request: Callable[[MissionTicket, str, str, str], None] | None = None,
) -> RaceResult:
    if candidate.ticket_id != hunter_ticket.ticket_id or hunter_ticket.target_url != plan.base_url.rstrip("/") + plan.candidate_path:
        return RaceResult(CandidateStatus.REJECTED, "Candidate route or ticket binding disagreed", hunter_ticket, candidate, ())
    return _execute(policy, plan, hunter_ticket, artifacts, independent=True, candidate=candidate, reserve_request=reserve_request)
