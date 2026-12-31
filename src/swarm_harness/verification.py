"""Independent, controlled verification of a cross-tenant read candidate.

The verifier creates its own HTTP executor and obtains fresh sessions. It does
not consume the hunter's response or accept a status code alone as proof.
Only a controlled local canary and matching ownership read-back can verify the
protected effect. Other vulnerability classes need their own control plans.
"""

from __future__ import annotations

from dataclasses import dataclass, field
import hashlib
import json
import secrets
from typing import Callable, Mapping, Protocol
from urllib.parse import quote

from .contracts import Candidate, CandidateStatus, EngagementPolicy, MissionTicket
from .http_executor import CapturedExchange, HttpExecutor
from .policy import PolicyBlocked, PolicyEnforcer
from .proxied_http import ProxyTransportError


@dataclass(frozen=True, slots=True)
class CrossTenantReadPlan:
    base_url: str
    owner_persona: str
    attacker_persona: str
    owner_tenant: str
    attacker_tenant: str
    owner_object_id: str
    attacker_object_id: str
    expected_owner_canary: str
    owner_password: str = field(repr=False)
    attacker_password: str = field(repr=False)
    owner_route: str = "/api/projects/{object_id}"
    candidate_route: str = "/api/projects/{object_id}/vulnerable"
    wrong_object_id: str | None = None

    def __post_init__(self) -> None:
        for value in (
            self.base_url, self.owner_persona, self.attacker_persona,
            self.owner_tenant, self.attacker_tenant, self.owner_object_id,
            self.attacker_object_id, self.expected_owner_canary,
            self.owner_password, self.attacker_password,
        ):
            if not isinstance(value, str) or not value:
                raise ValueError("verification plan has a missing field")
        if self.owner_persona == self.attacker_persona or self.owner_tenant == self.attacker_tenant:
            raise ValueError("verification requires distinct users and tenants")
        if self.owner_object_id == self.attacker_object_id:
            raise ValueError("verification requires distinct controlled objects")
        if self.wrong_object_id in {self.owner_object_id, self.attacker_object_id}:
            raise ValueError("wrong object control must be distinct")
        for route in (self.owner_route, self.candidate_route):
            if not route.startswith("/") or route.count("{object_id}") != 1:
                raise ValueError("route must be an absolute path with one {object_id}")
            if any(part in route for part in ("?", "#", "..", "://")):
                raise ValueError("route contains unsupported syntax")


@dataclass(frozen=True, slots=True)
class VerificationStep:
    name: str
    exchange: CapturedExchange = field(repr=False)


@dataclass(frozen=True, slots=True)
class VerificationResult:
    candidate_id: str
    verifier_ticket_id: str
    status: CandidateStatus
    reason: str
    steps: tuple[VerificationStep, ...] = field(repr=False)
    protected_canary: str | None = field(default=None, repr=False)

    @property
    def exchanges(self) -> tuple[CapturedExchange, ...]:
        return tuple(step.exchange for step in self.steps)


class _Reject(Exception):
    pass


class VerificationTransport(Protocol):
    """Ticket-aware request transport; a strict relay can replace direct HTTP."""

    def request(
        self, ticket: MissionTicket, *, method: str, url: str, action: str,
        headers: Mapping[str, str] | None = None, body: bytes = b"",
    ) -> CapturedExchange: ...


def _json_object(exchange: CapturedExchange, step: str) -> dict[str, object]:
    try:
        body = json.loads(exchange.response_body)
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise _Reject(f"{step}: response is not valid JSON") from exc
    if not isinstance(body, dict):
        raise _Reject(f"{step}: response is not a JSON object")
    return body


def _require_identity(body: dict[str, object], persona: str, tenant: str, step: str) -> None:
    if body.get("user") != persona or body.get("tenant") != tenant:
        raise _Reject(f"{step}: authenticated identity or tenant did not match")


def _object_path(route: str, object_id: str) -> str:
    return route.replace("{object_id}", quote(object_id, safe=""))


def build_cross_tenant_verifier_mission(
    policy: EngagementPolicy,
    plan: CrossTenantReadPlan,
    hunter_ticket: MissionTicket,
    *,
    ticket_id: str | None = None,
) -> MissionTicket:
    """Admit the independent verifier's bounded request set before it runs."""

    if plan.wrong_object_id is None:
        raise ValueError("a durable verifier mission needs a fixed wrong-object control")
    base = plan.base_url.rstrip("/")
    owner_path = _object_path(plan.owner_route, plan.owner_object_id)
    attacker_path = _object_path(plan.owner_route, plan.attacker_object_id)
    candidate_path = _object_path(plan.candidate_route, plan.owner_object_id)
    wrong_path = _object_path(plan.candidate_route, plan.wrong_object_id)
    if hunter_ticket.target_url != base + candidate_path:
        raise ValueError("verifier target differs from hunter ticket")
    return MissionTicket(
        engagement_id=policy.engagement_id,
        target_url=hunter_ticket.target_url,
        persona=plan.attacker_persona,
        hypothesis="Independently verify exact cross-tenant read with fresh identities and controls",
        permitted_tools=("http_executor",),
        permitted_actions=("authenticate", "read"),
        expected_evidence=("raw_http", "identity", "ownership", "controls"),
        success_criterion="Fresh attacker session reads the owner's exact canary after falsifying controls",
        stop_criterion="Any control disagreement, scope denial, or budget exhaustion",
        request_budget=10,
        request_allowlist=tuple(dict.fromkeys((
            ("POST", base + "/login"),
            ("GET", base + "/api/me"),
            ("GET", base + owner_path),
            ("GET", base + attacker_path),
            ("GET", base + wrong_path),
            ("GET", base + candidate_path),
        ))),
        prerequisites=(hunter_ticket.ticket_id,),
        resource_locks=(
            f"account:{plan.owner_persona}",
            f"account:{plan.attacker_persona}",
            f"object:{plan.owner_object_id}",
        ),
        ticket_id=ticket_id or f"verifier-{secrets.token_hex(12)}",
    )


def verify_cross_tenant_read(
    candidate: Candidate,
    policy: EngagementPolicy,
    plan: CrossTenantReadPlan,
    hunter_ticket: MissionTicket,
    reserve_request: Callable[[MissionTicket, str, str, str], None] | None = None,
    *,
    verifier_ticket_id: str | None = None,
    prior_session_fingerprints: Mapping[str, str] | None = None,
    transport: VerificationTransport | None = None,
) -> VerificationResult:
    """Reproduce the candidate with a new executor and independent controls.

    The sequence requires fresh logins, ``/api/me`` identity read-backs, Alice's
    protected baseline, Bob's own object baseline, a wrong-object negative,
    unauthenticated negative, protected-route negative, and an exact Bob read of
    Alice's canary through the candidate route. Every completed request is
    returned, including requests before a rejection or policy blocker.
    """
    verifier_ticket_id = verifier_ticket_id or f"verifier-{secrets.token_hex(12)}"
    steps: list[VerificationStep] = []

    def outcome(status: CandidateStatus, reason: str, canary: str | None = None) -> VerificationResult:
        return VerificationResult(
            candidate_id=candidate.candidate_id,
            verifier_ticket_id=verifier_ticket_id,
            status=status,
            reason=reason,
            steps=tuple(steps),
            protected_canary=canary,
        )

    if candidate.engagement_id != policy.engagement_id:
        return outcome(CandidateStatus.REJECTED, "Candidate belongs to another engagement")
    if (candidate.owner_persona, candidate.attacker_persona) != (
        plan.owner_persona, plan.attacker_persona
    ):
        return outcome(CandidateStatus.REJECTED, "Candidate personas do not match verification plan")
    if hunter_ticket.ticket_id != candidate.ticket_id or hunter_ticket.engagement_id != policy.engagement_id:
        return outcome(CandidateStatus.REJECTED, "Candidate is not bound to the supplied hunter ticket")
    if hunter_ticket.persona != plan.attacker_persona:
        return outcome(CandidateStatus.REJECTED, "Hunter ticket does not use attacker persona")
    if policy.max_requests < 10:
        return outcome(CandidateStatus.BLOCKED, "Verification needs a budget of at least ten HTTP requests")
    if prior_session_fingerprints is not None and set(prior_session_fingerprints) != {
        plan.owner_persona, plan.attacker_persona,
    }:
        return outcome(CandidateStatus.BLOCKED, "Prior owner and attacker session fingerprints are required")

    base = plan.base_url.rstrip("/")
    owner_path = _object_path(plan.owner_route, plan.owner_object_id)
    attacker_path = _object_path(plan.owner_route, plan.attacker_object_id)
    candidate_path = _object_path(plan.candidate_route, plan.owner_object_id)
    wrong_id = plan.wrong_object_id or f"missing-{secrets.token_hex(12)}"
    wrong_path = _object_path(plan.candidate_route, wrong_id)
    if hunter_ticket.target_url != base + candidate_path:
        return outcome(CandidateStatus.REJECTED, "Verification route differs from hunter ticket target")

    owner_ticket = MissionTicket(
        engagement_id=policy.engagement_id,
        target_url=plan.base_url,
        persona=plan.owner_persona,
        hypothesis="independent owner baseline and identity control",
        permitted_tools=("http_executor",),
        permitted_actions=("authenticate", "read"),
        expected_evidence=("raw_http_exchange",),
        success_criterion="owner identity and controlled object read back",
        stop_criterion="identity or object mismatch",
        request_budget=10,
        request_allowlist=(
            ("POST", base + "/login"),
            ("GET", base + "/api/me"),
            ("GET", base + owner_path),
        ),
        ticket_id=verifier_ticket_id + "-owner",
    )
    attacker_ticket = MissionTicket(
        engagement_id=policy.engagement_id,
        target_url=plan.base_url,
        persona=plan.attacker_persona,
        hypothesis="independent cross-tenant read verification",
        permitted_tools=("http_executor",),
        permitted_actions=("authenticate", "read"),
        expected_evidence=("raw_http_exchange",),
        success_criterion="attacker receives exact owner canary with owner identity",
        stop_criterion="any control disagreement",
        request_budget=10,
        request_allowlist=(
            ("POST", base + "/login"),
            ("GET", base + "/api/me"),
            ("GET", base + attacker_path),
            ("GET", base + wrong_path),
            ("GET", base + owner_path),
            ("GET", base + candidate_path),
        ),
        ticket_id=verifier_ticket_id + "-attacker",
    )
    unauth_ticket = MissionTicket(
        engagement_id=policy.engagement_id,
        target_url=plan.base_url,
        persona="unauthenticated",
        hypothesis="unauthenticated negative control",
        permitted_tools=("http_executor",),
        permitted_actions=("read",),
        expected_evidence=("raw_http_exchange",),
        success_criterion="unauthenticated read denied",
        stop_criterion="control disagreement",
        request_budget=10,
        request_allowlist=(("GET", base + candidate_path),),
        ticket_id=verifier_ticket_id + "-unauthenticated",
    )
    executor = transport if transport is not None else HttpExecutor(
        PolicyEnforcer(policy), reserve_request=reserve_request,
    )

    def send(
        name: str, ticket: MissionTicket, method: str, path: str,
        *, token: str | None = None, body: bytes = b"",
    ) -> CapturedExchange:
        headers = {"Content-Type": "application/json"} if body else {}
        if token:
            headers["Authorization"] = f"Bearer {token}"
        exchange = executor.request(
            ticket,
            method=method,
            url=base + path,
            action="authenticate" if name.startswith("login_") else "read",
            headers=headers,
            body=body,
        )
        steps.append(VerificationStep(name, exchange))
        return exchange

    def login(ticket: MissionTicket, persona: str, password: str) -> str:
        payload = json.dumps({"username": persona, "password": password}).encode()
        response = send(f"login_{persona}", ticket, "POST", "/login", body=payload)
        if response.status != 200:
            raise _Reject(f"login_{persona}: fresh authentication failed ({response.status})")
        body = _json_object(response, f"login_{persona}")
        _require_identity(body, persona, plan.owner_tenant if persona == plan.owner_persona else plan.attacker_tenant, f"login_{persona}")
        token = body.get("access_token")
        if body.get("token_type") != "Bearer" or not isinstance(token, str) or not token:
            raise _Reject(f"login_{persona}: no usable Bearer token")
        return token

    try:
        owner_token = login(owner_ticket, plan.owner_persona, plan.owner_password)
        attacker_token = login(attacker_ticket, plan.attacker_persona, plan.attacker_password)
        if owner_token == attacker_token:
            raise _Reject("Fresh owner and attacker tokens were identical")
        if prior_session_fingerprints is not None:
            for persona, token in (
                (plan.owner_persona, owner_token),
                (plan.attacker_persona, attacker_token),
            ):
                if hashlib.sha256(token.encode()).hexdigest() == prior_session_fingerprints[persona]:
                    return outcome(
                        CandidateStatus.BLOCKED,
                        f"Verifier {persona} login reused the prior authenticated session",
                    )

        for persona, tenant, ticket, token in (
            (plan.owner_persona, plan.owner_tenant, owner_ticket, owner_token),
            (plan.attacker_persona, plan.attacker_tenant, attacker_ticket, attacker_token),
        ):
            response = send(f"identity_{persona}", ticket, "GET", "/api/me", token=token)
            if response.status != 200:
                raise _Reject(f"identity_{persona}: identity read-back failed ({response.status})")
            _require_identity(_json_object(response, f"identity_{persona}"), persona, tenant, f"identity_{persona}")

        owner_baseline = send("owner_baseline", owner_ticket, "GET", owner_path, token=owner_token)
        if owner_baseline.status != 200:
            raise _Reject(f"owner_baseline: owner read failed ({owner_baseline.status})")
        owner_body = _json_object(owner_baseline, "owner_baseline")
        if owner_body.get("id") != plan.owner_object_id or owner_body.get("owner") != plan.owner_persona or owner_body.get("tenant") != plan.owner_tenant:
            raise _Reject("owner_baseline: ownership or tenant read-back disagreed")
        if owner_body.get("secret") != plan.expected_owner_canary:
            raise _Reject("owner_baseline: controlled canary did not match")

        attacker_baseline = send("attacker_baseline", attacker_ticket, "GET", attacker_path, token=attacker_token)
        if attacker_baseline.status != 200:
            raise _Reject(f"attacker_baseline: own-object read failed ({attacker_baseline.status})")
        attacker_body = _json_object(attacker_baseline, "attacker_baseline")
        if attacker_body.get("id") != plan.attacker_object_id or attacker_body.get("owner") != plan.attacker_persona or attacker_body.get("tenant") != plan.attacker_tenant:
            raise _Reject("attacker_baseline: ownership or tenant read-back disagreed")
        if attacker_body.get("secret") == plan.expected_owner_canary:
            raise _Reject("attacker_baseline: canary is not owner-specific")

        wrong_response = send("wrong_object_control", attacker_ticket, "GET", wrong_path, token=attacker_token)
        if wrong_response.status != 404:
            raise _Reject(f"wrong_object_control: expected 404, got {wrong_response.status}")

        unauth_response = send("unauthenticated_control", unauth_ticket, "GET", candidate_path)
        if unauth_response.status != 401:
            raise _Reject(f"unauthenticated_control: expected 401, got {unauth_response.status}")

        protected_response = send("protected_route_control", attacker_ticket, "GET", owner_path, token=attacker_token)
        if protected_response.status != 403:
            raise _Reject(f"protected_route_control: expected 403, got {protected_response.status}")

        candidate_response = send("candidate_read", attacker_ticket, "GET", candidate_path, token=attacker_token)
        if candidate_response.status != 200:
            raise _Reject(f"candidate_read: expected 200, got {candidate_response.status}")
        candidate_body = _json_object(candidate_response, "candidate_read")
        if candidate_body.get("id") != plan.owner_object_id or candidate_body.get("owner") != plan.owner_persona or candidate_body.get("tenant") != plan.owner_tenant:
            raise _Reject("candidate_read: returned object ownership does not match owner's baseline")
        if candidate_body.get("secret") != plan.expected_owner_canary or candidate_body.get("secret") != owner_body.get("secret"):
            raise _Reject("candidate_read: exact owner canary did not match")
        return outcome(CandidateStatus.VERIFIED, "Attacker read the owner's exact controlled canary with ownership and all controls agreeing", plan.expected_owner_canary)
    except PolicyBlocked as exc:
        return outcome(CandidateStatus.BLOCKED, str(exc))
    except (OSError, TimeoutError, ProxyTransportError) as exc:
        return outcome(CandidateStatus.BLOCKED, f"Transport unavailable: {type(exc).__name__}")
    except _Reject as exc:
        return outcome(CandidateStatus.REJECTED, str(exc))
