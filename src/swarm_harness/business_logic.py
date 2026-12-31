"""Controlled one-time credit bypass hunting and independent verification.

This module targets only the isolated local entitlement fixture. A hunter may
submit a candidate after a measured value change. A separate verifier creates
fresh HTTP and authentication contexts, reruns the controls, and verifies
cleanup before a finding can be marked verified.
"""

from __future__ import annotations

from dataclasses import dataclass, field
import hashlib
import json
import secrets

from .contracts import Candidate, CandidateStatus, EngagementPolicy, MissionTicket
from .http_executor import CapturedExchange, HttpExecutor
from .policy import PolicyBlocked, PolicyEnforcer


class _Reject(Exception):
    pass


@dataclass(frozen=True, slots=True)
class CreditReplayPlan:
    base_url: str
    persona: str
    tenant: str
    password: str = field(repr=False)
    cleanup_token: str = field(repr=False)
    expected_start_balance: int = 0
    credit_amount: int = 25
    promo_code: str = "WELCOME25"
    protected_route: str = "/api/credits/claim"
    candidate_route: str = "/api/credits/claim/vulnerable"

    def __post_init__(self) -> None:
        if not all((self.base_url, self.persona, self.tenant, self.password, self.cleanup_token, self.promo_code)):
            raise ValueError("credit verification plan has a missing field")
        if self.expected_start_balance < 0 or self.credit_amount < 1:
            raise ValueError("invalid controlled credit values")
        for route in (self.protected_route, self.candidate_route):
            if not route.startswith("/") or "?" in route or "#" in route or ".." in route or "://" in route:
                raise ValueError("credit routes must be absolute URL paths")

    def url(self, path: str) -> str:
        return self.base_url.rstrip("/") + path


@dataclass(frozen=True, slots=True)
class CreditStep:
    name: str
    exchange: CapturedExchange = field(repr=False)

    @property
    def artifact_sha256(self) -> str:
        return hashlib.sha256(self.exchange.artifact_bytes()).hexdigest()


@dataclass(frozen=True, slots=True)
class CreditHuntResult:
    status: CandidateStatus
    reason: str
    candidate: Candidate | None
    before_balance: int | None
    after_balance: int | None
    cleanup_verified: bool
    steps: tuple[CreditStep, ...] = field(repr=False)

    @property
    def exchanges(self) -> tuple[CapturedExchange, ...]:
        return tuple(step.exchange for step in self.steps)


@dataclass(frozen=True, slots=True)
class CreditVerificationResult:
    candidate_id: str
    verifier_ticket_id: str
    status: CandidateStatus
    reason: str
    before_balance: int | None
    after_balance: int | None
    cleanup_verified: bool
    steps: tuple[CreditStep, ...] = field(repr=False)

    @property
    def exchanges(self) -> tuple[CapturedExchange, ...]:
        return tuple(step.exchange for step in self.steps)


def _request_allowlist(plan: CreditReplayPlan) -> tuple[tuple[str, str], ...]:
    return (
        ("POST", plan.url("/login")),
        ("GET", plan.url("/api/me")),
        ("GET", plan.url("/api/credits")),
        ("POST", plan.url(plan.protected_route)),
        ("POST", plan.url(plan.candidate_route)),
    )


def make_credit_hunter_ticket(policy: EngagementPolicy, plan: CreditReplayPlan) -> MissionTicket:
    """Produce a bounded, exact-route ticket for the controlled credit test."""
    return MissionTicket(
        engagement_id=policy.engagement_id,
        target_url=plan.url(plan.candidate_route),
        persona=plan.persona,
        hypothesis="A changed request key may bypass a one-time credit entitlement",
        permitted_tools=("http_executor",),
        permitted_actions=("authenticate", "read", "claim"),
        expected_evidence=("before_after_credit_readback", "protected_route_control", "raw_http_exchange"),
        success_criterion="a second credit grant survives exact balance read-back",
        stop_criterion="control disagreement, budget, or cleanup failure",
        request_budget=13,
        request_allowlist=_request_allowlist(plan),
        resource_locks=(f"credit:{plan.persona}",),
        persistent_action=True,
    )


def _verifier_ticket(policy: EngagementPolicy, plan: CreditReplayPlan) -> MissionTicket:
    return MissionTicket(
        engagement_id=policy.engagement_id,
        target_url=plan.url(plan.candidate_route),
        persona=plan.persona,
        hypothesis="independent one-time credit bypass verification",
        permitted_tools=("http_executor",),
        permitted_actions=("authenticate", "read", "claim"),
        expected_evidence=("fresh_auth", "before_after_credit_readback", "controls", "cleanup"),
        success_criterion="two credit grants with exact read-back and cleanup",
        stop_criterion="any control disagreement or cleanup failure",
        request_budget=13,
        request_allowlist=_request_allowlist(plan),
        resource_locks=(f"credit:{plan.persona}",),
        persistent_action=True,
    )


class _Session:
    """Low-level captured HTTP calls; proof decisions live in caller functions."""

    def __init__(self, policy: EngagementPolicy, plan: CreditReplayPlan, ticket: MissionTicket):
        self.plan = plan
        self.ticket = ticket
        self.executor = HttpExecutor(PolicyEnforcer(policy))
        self.steps: list[CreditStep] = []
        self.token: str | None = None
        self.mutation_attempted = False
        self.cleanup_ticket = MissionTicket(
            engagement_id=policy.engagement_id,
            target_url=plan.url("/__test__/reset-credits"),
            persona="fixture-controller",
            hypothesis="reset the isolated credit fixture after a test",
            permitted_tools=("http_executor",),
            permitted_actions=("cleanup",),
            expected_evidence=("reset_response", "zero_balance_readback"),
            success_criterion="fixture balance and claim state return to zero",
            stop_criterion="cleanup fails",
            request_budget=13,
            request_allowlist=(("POST", plan.url("/__test__/reset-credits")),),
            resource_locks=(f"credit:{plan.persona}",),
            persistent_action=True,
        )

    def send(
        self,
        name: str,
        method: str,
        path: str,
        action: str,
        *,
        payload: dict[str, object] | None = None,
        ticket: MissionTicket | None = None,
        token: str | None = None,
        extra_headers: dict[str, str] | None = None,
    ) -> CapturedExchange:
        body = json.dumps(payload, sort_keys=True).encode() if payload is not None else b""
        headers = {"Content-Type": "application/json"} if payload is not None else {}
        if token:
            headers["Authorization"] = f"Bearer {token}"
        if extra_headers:
            headers.update(extra_headers)
        if action in {"claim", "cleanup"}:
            self.mutation_attempted = True
        exchange = self.executor.request(
            ticket or self.ticket,
            method=method,
            url=self.plan.url(path),
            action=action,
            headers=headers,
            body=body,
        )
        self.steps.append(CreditStep(name, exchange))
        return exchange

    def login(self) -> None:
        exchange = self.send(
            "login", "POST", "/login", "authenticate",
            payload={"username": self.plan.persona, "password": self.plan.password},
        )
        body = _json(exchange, "login")
        token = body.get("access_token")
        if exchange.status != 200 or body.get("user") != self.plan.persona or body.get("tenant") != self.plan.tenant or body.get("token_type") != "Bearer" or not isinstance(token, str) or not token:
            raise _Reject("Fresh login did not establish the expected persona and tenant")
        self.token = token

    def identity(self) -> None:
        exchange = self.send("identity", "GET", "/api/me", "read", token=self.token)
        body = _json(exchange, "identity")
        if exchange.status != 200 or body.get("user") != self.plan.persona or body.get("tenant") != self.plan.tenant:
            raise _Reject("Authenticated identity read-back disagreed")

    def state(self, name: str) -> dict[str, object]:
        exchange = self.send(name, "GET", "/api/credits", "read", token=self.token)
        body = _json(exchange, name)
        if exchange.status != 200 or body.get("user") != self.plan.persona or body.get("tenant") != self.plan.tenant or type(body.get("balance")) is not int or type(body.get("promo_claimed")) is not bool:
            raise _Reject(f"{name}: invalid authoritative credit read-back")
        return body

    def claim(self, name: str, route: str, request_key: str) -> CapturedExchange:
        return self.send(
            name, "POST", route, "claim", token=self.token,
            payload={"code": self.plan.promo_code, "request_key": request_key},
        )

    def cleanup(self) -> tuple[bool, str]:
        try:
            exchange = self.send(
                "cleanup", "POST", "/__test__/reset-credits", "cleanup",
                payload={"username": self.plan.persona}, ticket=self.cleanup_ticket,
                extra_headers={"X-Local-Test-Control": self.plan.cleanup_token},
            )
            body = _json(exchange, "cleanup")
            if exchange.status != 200 or body.get("user") != self.plan.persona or body.get("balance") != 0 or body.get("promo_claimed") is not False:
                return False, "Fixture cleanup response did not confirm reset"
            readback = self.state("cleanup_readback")
            if readback["balance"] != 0 or readback["promo_claimed"] is not False:
                return False, "Fixture cleanup read-back was not zero"
            return True, "Fixture reset and read-back confirmed"
        except (PolicyBlocked, _Reject, OSError, TimeoutError, ValueError) as exc:
            return False, f"Fixture cleanup failed: {type(exc).__name__}: {exc}"


def _json(exchange: CapturedExchange, name: str) -> dict[str, object]:
    try:
        value = json.loads(exchange.response_body)
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise _Reject(f"{name}: response was not JSON") from exc
    if not isinstance(value, dict):
        raise _Reject(f"{name}: response was not a JSON object")
    return value


def _check_grant(exchange: CapturedExchange, name: str, *, balance: int, amount: int, persona: str, tenant: str) -> None:
    body = _json(exchange, name)
    if exchange.status != 201 or body.get("user") != persona or body.get("tenant") != tenant or body.get("balance") != balance or body.get("credited") != amount or body.get("promo_claimed") is not True:
        raise _Reject(f"{name}: grant response did not match expected value and identity")


def _check_state(body: dict[str, object], name: str, *, balance: int, claimed: bool) -> None:
    if body["balance"] != balance or body["promo_claimed"] is not claimed:
        raise _Reject(f"{name}: balance or entitlement state disagreed")


def _validate_hunter_ticket(policy: EngagementPolicy, plan: CreditReplayPlan, ticket: MissionTicket) -> None:
    if ticket.engagement_id != policy.engagement_id or ticket.persona != plan.persona or ticket.target_url != plan.url(plan.candidate_route):
        raise _Reject("Hunter ticket is not bound to the candidate route and persona")


def hunt_credit_replay(
    policy: EngagementPolicy, plan: CreditReplayPlan, hunter_ticket: MissionTicket,
) -> CreditHuntResult:
    """Observe a controlled duplicate grant and submit an unverified candidate."""
    session = _Session(policy, plan, hunter_ticket)
    status = CandidateStatus.NEEDS_VERIFICATION
    reason = "Observed duplicate grant; independent verification required"
    candidate: Candidate | None = None
    before_balance: int | None = None
    after_balance: int | None = None
    cleanup_verified = False
    try:
        _validate_hunter_ticket(policy, plan, hunter_ticket)
        session.login()
        session.identity()
        before = session.state("before")
        before_balance = before["balance"]
        if before_balance != plan.expected_start_balance or before["promo_claimed"] is not False:
            raise PolicyBlocked("Controlled credit fixture was not at its expected baseline")
        first = session.claim("protected_first", plan.protected_route, f"hunter-first-{secrets.token_hex(8)}")
        _check_grant(first, "protected_first", balance=before_balance + plan.credit_amount,
                     amount=plan.credit_amount, persona=plan.persona, tenant=plan.tenant)
        first_state = session.state("after_protected_first")
        _check_state(first_state, "after_protected_first", balance=before_balance + plan.credit_amount, claimed=True)

        second_key = f"hunter-second-{secrets.token_hex(8)}"
        control = session.claim("protected_replay_control", plan.protected_route, second_key)
        if control.status != 409:
            raise _Reject(f"Protected replay control expected 409, got {control.status}")
        control_state = session.state("after_protected_replay")
        _check_state(control_state, "after_protected_replay", balance=before_balance + plan.credit_amount, claimed=True)

        candidate_exchange = session.claim("candidate_replay", plan.candidate_route, second_key)
        _check_grant(candidate_exchange, "candidate_replay",
                     balance=before_balance + 2 * plan.credit_amount,
                     amount=plan.credit_amount, persona=plan.persona, tenant=plan.tenant)
        after = session.state("after_candidate")
        _check_state(after, "after_candidate", balance=before_balance + 2 * plan.credit_amount, claimed=True)
        after_balance = after["balance"]
        steps = {step.name: step for step in session.steps}
        candidate = Candidate(
            engagement_id=policy.engagement_id,
            ticket_id=hunter_ticket.ticket_id,
            protected_effect=(
                f"One-time {plan.credit_amount}-credit entitlement granted twice; "
                f"controlled balance rose from {before_balance} to {after_balance}"
            ),
            proof_artifacts=(steps["candidate_replay"].artifact_sha256, steps["after_candidate"].artifact_sha256),
            control_artifacts=(steps["protected_replay_control"].artifact_sha256,
                               steps["after_protected_replay"].artifact_sha256),
            baseline_artifacts=(steps["before"].artifact_sha256,
                                steps["after_protected_first"].artifact_sha256),
            owner_persona=plan.persona,
            attacker_persona=plan.persona,
        )
    except PolicyBlocked as exc:
        status, reason = CandidateStatus.BLOCKED, str(exc)
    except (_Reject, ValueError) as exc:
        status, reason = CandidateStatus.REJECTED, str(exc)
    except (OSError, TimeoutError) as exc:
        status, reason = CandidateStatus.BLOCKED, f"Transport unavailable: {type(exc).__name__}"
    if session.mutation_attempted:
        cleanup_verified, cleanup_reason = session.cleanup()
        if not cleanup_verified:
            status, reason, candidate = CandidateStatus.BLOCKED, cleanup_reason, None
    return CreditHuntResult(status, reason, candidate, before_balance, after_balance,
                            cleanup_verified, tuple(session.steps))


def verify_credit_replay(
    candidate: Candidate, policy: EngagementPolicy, plan: CreditReplayPlan,
    hunter_ticket: MissionTicket,
) -> CreditVerificationResult:
    """Independently reproduce and falsify a one-time entitlement bypass.

    The verifier ignores the hunter's response bodies, uses a new executor and
    login, exercises fresh request keys, verifies unauthenticated denial and
    the protected route, then confirms exact balance via a separate read-back.
    """
    verifier_ticket = _verifier_ticket(policy, plan)
    session = _Session(policy, plan, verifier_ticket)
    status = CandidateStatus.VERIFIED
    reason = "Fresh verifier reproduced a second grant with all controls agreeing"
    before_balance: int | None = None
    after_balance: int | None = None
    cleanup_verified = False
    try:
        _validate_hunter_ticket(policy, plan, hunter_ticket)
        if candidate.engagement_id != policy.engagement_id or candidate.ticket_id != hunter_ticket.ticket_id:
            raise _Reject("Candidate is not bound to the hunter ticket")
        if candidate.owner_persona != plan.persona or candidate.attacker_persona != plan.persona:
            raise _Reject("Candidate persona does not match the controlled account")
        if verifier_ticket.ticket_id == hunter_ticket.ticket_id:
            raise _Reject("Verifier did not receive an independent ticket")
        if policy.max_requests < 13:
            raise PolicyBlocked("Independent proof requires a budget of thirteen requests")

        session.login()
        session.identity()
        before = session.state("verifier_before")
        before_balance = before["balance"]
        if before_balance != plan.expected_start_balance or before["promo_claimed"] is not False:
            raise PolicyBlocked("Controlled credit fixture was not reset before independent verification")

        unauth_ticket = MissionTicket(
            engagement_id=policy.engagement_id,
            target_url=plan.url(plan.candidate_route),
            persona="unauthenticated",
            hypothesis="unauthenticated grant denial control",
            permitted_tools=("http_executor",),
            permitted_actions=("claim",),
            expected_evidence=("raw_http_exchange",),
            success_criterion="unauthenticated claim denied",
            stop_criterion="unauthenticated state change",
            request_budget=13,
            request_allowlist=(("POST", plan.url(plan.candidate_route)),),
            persistent_action=True,
        )
        unauth = session.send(
            "unauthenticated_control", "POST", plan.candidate_route, "claim",
            ticket=unauth_ticket,
            payload={"code": plan.promo_code, "request_key": f"unauth-{secrets.token_hex(8)}"},
        )
        if unauth.status != 401:
            raise _Reject(f"Unauthenticated claim control expected 401, got {unauth.status}")
        if session.state("after_unauthenticated_control")["balance"] != before_balance:
            raise _Reject("Unauthenticated control changed the controlled balance")

        first_key = f"verifier-first-{secrets.token_hex(8)}"
        first = session.claim("verifier_protected_first", plan.protected_route, first_key)
        _check_grant(first, "verifier_protected_first", balance=before_balance + plan.credit_amount,
                     amount=plan.credit_amount, persona=plan.persona, tenant=plan.tenant)
        _check_state(session.state("verifier_after_first"), "verifier_after_first",
                     balance=before_balance + plan.credit_amount, claimed=True)

        second_key = f"verifier-second-{secrets.token_hex(8)}"
        protected = session.claim("verifier_protected_replay", plan.protected_route, second_key)
        if protected.status != 409:
            raise _Reject(f"Protected one-time control expected 409, got {protected.status}")
        _check_state(session.state("verifier_after_protected_replay"), "verifier_after_protected_replay",
                     balance=before_balance + plan.credit_amount, claimed=True)

        candidate_exchange = session.claim("verifier_candidate_replay", plan.candidate_route, second_key)
        _check_grant(candidate_exchange, "verifier_candidate_replay",
                     balance=before_balance + 2 * plan.credit_amount,
                     amount=plan.credit_amount, persona=plan.persona, tenant=plan.tenant)
        after = session.state("verifier_after_candidate")
        _check_state(after, "verifier_after_candidate",
                     balance=before_balance + 2 * plan.credit_amount, claimed=True)
        after_balance = after["balance"]
    except PolicyBlocked as exc:
        status, reason = CandidateStatus.BLOCKED, str(exc)
    except (_Reject, ValueError) as exc:
        status, reason = CandidateStatus.REJECTED, str(exc)
    except (OSError, TimeoutError) as exc:
        status, reason = CandidateStatus.BLOCKED, f"Transport unavailable: {type(exc).__name__}"
    if session.mutation_attempted:
        cleanup_verified, cleanup_reason = session.cleanup()
        if not cleanup_verified:
            status, reason = CandidateStatus.BLOCKED, cleanup_reason
    if status == CandidateStatus.VERIFIED and not cleanup_verified:
        status, reason = CandidateStatus.BLOCKED, "Independent proof did not verify cleanup"
    return CreditVerificationResult(candidate.candidate_id, verifier_ticket.ticket_id, status, reason,
                                    before_balance, after_balance, cleanup_verified, tuple(session.steps))
