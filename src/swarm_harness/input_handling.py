"""Controlled SQL input-handling hunt and fresh-context verification.

This module demonstrates one input-handling class on ``input_target``.  A
candidate is only a hunter claim; verification performs new authentication,
matched true/false/wrong-value probes, a parameterized-route control, and an
exact synthetic canary comparison before returning VERIFIED.
"""

from __future__ import annotations

import json
import re
import secrets
from dataclasses import dataclass, field
from urllib.parse import urlencode

from .artifacts import ArtifactStore
from .contracts import Candidate, CandidateStatus, EngagementPolicy, MissionTicket
from .http_executor import CapturedExchange, HttpExecutor
from .policy import PolicyBlocked, PolicyEnforcer


_SAFE_VALUE = re.compile(r"^[A-Za-z0-9_-]+$")


@dataclass(frozen=True, slots=True)
class InputSearchPlan:
    base_url: str
    owner_persona: str
    attacker_persona: str
    owner_tenant: str
    attacker_tenant: str
    owner_record_id: str
    attacker_record_id: str
    expected_owner_canary: str
    owner_password: str = field(repr=False)
    attacker_password: str = field(repr=False)
    candidate_route: str = "/api/search/vulnerable"
    protected_route: str = "/api/search"
    record_route_prefix: str = "/api/records"

    def __post_init__(self) -> None:
        values = (
            self.base_url, self.owner_persona, self.attacker_persona,
            self.owner_tenant, self.attacker_tenant, self.owner_record_id,
            self.attacker_record_id, self.expected_owner_canary,
            self.owner_password, self.attacker_password,
        )
        if any(not isinstance(value, str) or not value for value in values):
            raise ValueError("input verification plan has a missing field")
        if self.owner_persona == self.attacker_persona or self.owner_tenant == self.attacker_tenant:
            raise ValueError("proof requires distinct users and tenants")
        if self.owner_record_id == self.attacker_record_id:
            raise ValueError("proof requires distinct controlled records")
        if not all(_SAFE_VALUE.fullmatch(value) for value in (self.owner_record_id, self.attacker_record_id, self.expected_owner_canary)):
            raise ValueError("controlled predicate values must be simple identifiers")
        for route in (self.candidate_route, self.protected_route, self.record_route_prefix):
            if (not route.startswith("/") or route.startswith("//") or route.endswith("/")
                    or any(part in route for part in ("?", "#", "..", "://"))):
                raise ValueError("search routes must be fixed paths")


@dataclass(frozen=True, slots=True)
class InputStep:
    name: str
    artifact_sha256: str
    exchange: CapturedExchange = field(repr=False)


@dataclass(frozen=True, slots=True)
class InputHuntResult:
    status: CandidateStatus
    reason: str
    hunter_ticket: MissionTicket
    candidate: Candidate | None
    steps: tuple[InputStep, ...] = field(repr=False)


@dataclass(frozen=True, slots=True)
class InputVerificationResult:
    candidate_id: str
    verifier_ticket_id: str
    status: CandidateStatus
    reason: str
    steps: tuple[InputStep, ...] = field(repr=False)
    protected_canary: str | None = field(default=None, repr=False)


class _Reject(Exception):
    pass


class _Block(Exception):
    pass


def _wrong_value(value: str) -> str:
    return ("z" if value[0] != "z" else "y") + value[1:]


def _predicate_query(record_id: str, canary: str) -> str:
    return f"match-none' OR (id = '{record_id}' AND secret = '{canary}') -- "


def _urls(plan: InputSearchPlan) -> dict[str, str]:
    base = plan.base_url.rstrip("/")
    queries = {
        "true": _predicate_query(plan.owner_record_id, plan.expected_owner_canary),
        "false": _predicate_query(plan.owner_record_id, _wrong_value(plan.expected_owner_canary)),
        "wrong": _predicate_query(_wrong_value(plan.owner_record_id), plan.expected_owner_canary),
    }
    return {
        "login": base + "/login",
        "me": base + "/api/me",
        "owner_record": base + plan.record_route_prefix + "/" + plan.owner_record_id,
        "attacker_record": base + plan.record_route_prefix + "/" + plan.attacker_record_id,
        "true": base + plan.candidate_route + "?" + urlencode({"q": queries["true"]}),
        "false": base + plan.candidate_route + "?" + urlencode({"q": queries["false"]}),
        "wrong": base + plan.candidate_route + "?" + urlencode({"q": queries["wrong"]}),
        "protected": base + plan.protected_route + "?" + urlencode({"q": queries["true"]}),
    }


def _tickets(
    policy: EngagementPolicy, plan: InputSearchPlan, prefix: str
) -> tuple[MissionTicket, MissionTicket, MissionTicket, dict[str, str]]:
    urls = _urls(plan)
    common = dict(
        engagement_id=policy.engagement_id,
        permitted_tools=("http_executor",),
        expected_evidence=("raw_http_exchange",),
        stop_criterion="abort on any auth, baseline, or control disagreement",
        request_budget=11,
    )
    owner = MissionTicket(
        **common,
        target_url=plan.base_url,
        persona=plan.owner_persona,
        hypothesis="owner controlled record baseline",
        permitted_actions=("authenticate", "read"),
        success_criterion="owner identity and exact canary established",
        request_allowlist=(("POST", urls["login"]), ("GET", urls["me"]), ("GET", urls["owner_record"])),
        ticket_id=prefix + "-owner",
    )
    attacker = MissionTicket(
        **common,
        target_url=urls["true"],
        persona=plan.attacker_persona,
        hypothesis="attacker can read owner canary through unparameterized search",
        permitted_actions=("authenticate", "read"),
        success_criterion="exact owner canary read while matched controls stay empty",
        request_allowlist=(
            ("POST", urls["login"]), ("GET", urls["me"]),
            ("GET", urls["attacker_record"]), ("GET", urls["true"]),
            ("GET", urls["false"]), ("GET", urls["wrong"]),
            ("GET", urls["protected"]),
        ),
        ticket_id=prefix + "-attacker",
    )
    unauth = MissionTicket(
        **common,
        target_url=urls["true"],
        persona="unauthenticated",
        hypothesis="unauthenticated search control",
        permitted_actions=("read",),
        success_criterion="unauthenticated search denied",
        request_allowlist=(("GET", urls["true"]),),
        ticket_id=prefix + "-unauthenticated",
    )
    return owner, attacker, unauth, urls


class _Probe:
    def __init__(self, policy: EngagementPolicy, artifacts: ArtifactStore):
        self.executor = HttpExecutor(PolicyEnforcer(policy))
        self.artifacts = artifacts
        self.steps: list[InputStep] = []

    def send(
        self, name: str, ticket: MissionTicket, method: str, url: str,
        *, token: str | None = None, payload: dict[str, str] | None = None,
    ) -> CapturedExchange:
        headers = {"Content-Type": "application/json"} if payload else {}
        if token:
            headers["Authorization"] = f"Bearer {token}"
        exchange = self.executor.request(
            ticket,
            method=method,
            url=url,
            action="authenticate" if method == "POST" else "read",
            headers=headers,
            body=json.dumps(payload).encode() if payload else b"",
        )
        self.steps.append(InputStep(name, self.artifacts.put(exchange.artifact_bytes()), exchange))
        return exchange


def _object(exchange: CapturedExchange, name: str) -> dict[str, object]:
    try:
        value = json.loads(exchange.response_body)
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise _Reject(f"{name}: invalid JSON") from exc
    if not isinstance(value, dict):
        raise _Reject(f"{name}: expected JSON object")
    return value


def _array(exchange: CapturedExchange, name: str) -> list[dict[str, object]]:
    try:
        value = json.loads(exchange.response_body)
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise _Reject(f"{name}: invalid JSON") from exc
    if not isinstance(value, list) or any(not isinstance(item, dict) for item in value):
        raise _Reject(f"{name}: expected JSON record array")
    return value


def _login(probe: _Probe, ticket: MissionTicket, url: str, persona: str, password: str, tenant: str) -> str:
    exchange = probe.send(f"login_{persona}", ticket, "POST", url, payload={"username": persona, "password": password})
    if exchange.status != 200:
        raise _Block(f"login_{persona}: fresh authentication failed ({exchange.status})")
    body = _object(exchange, f"login_{persona}")
    token = body.get("access_token")
    if body.get("user") != persona or body.get("tenant") != tenant or body.get("token_type") != "Bearer":
        raise _Block(f"login_{persona}: identity or token type mismatch")
    if not isinstance(token, str) or not token:
        raise _Block(f"login_{persona}: missing Bearer token")
    return token


def _identity(probe: _Probe, ticket: MissionTicket, url: str, persona: str, tenant: str, token: str) -> None:
    exchange = probe.send(f"identity_{persona}", ticket, "GET", url, token=token)
    if exchange.status != 200:
        raise _Block(f"identity_{persona}: identity read-back failed ({exchange.status})")
    body = _object(exchange, f"identity_{persona}")
    if body.get("user") != persona or body.get("tenant") != tenant:
        raise _Block(f"identity_{persona}: authenticated identity or tenant mismatch")


def _baseline(exchange: CapturedExchange, name: str, record_id: str, owner: str, tenant: str) -> dict[str, object]:
    if exchange.status != 200:
        raise _Block(f"{name}: controlled record read failed ({exchange.status})")
    body = _object(exchange, name)
    if (body.get("id"), body.get("owner"), body.get("tenant")) != (record_id, owner, tenant):
        raise _Reject(f"{name}: record identity or ownership mismatch")
    return body


def _expect_empty(exchange: CapturedExchange, name: str) -> None:
    if exchange.status != 200 or _array(exchange, name):
        raise _Reject(f"{name}: matched negative control disagreed")


def _expect_canary(exchange: CapturedExchange, plan: InputSearchPlan, owner_secret: object) -> None:
    if exchange.status != 200:
        raise _Reject(f"candidate_read: expected 200, got {exchange.status}")
    rows = _array(exchange, "candidate_read")
    if len(rows) != 1:
        raise _Reject("candidate_read: expected exactly one controlled record")
    row = rows[0]
    if (row.get("id"), row.get("owner"), row.get("tenant")) != (
        plan.owner_record_id, plan.owner_persona, plan.owner_tenant
    ):
        raise _Reject("candidate_read: ownership does not match owner's baseline")
    if row.get("secret") != plan.expected_owner_canary or row.get("secret") != owner_secret:
        raise _Reject("candidate_read: exact owner canary did not match")


def hunt_input_search(
    policy: EngagementPolicy, plan: InputSearchPlan, artifacts: ArtifactStore
) -> InputHuntResult:
    """Produce a CANDIDATE, never a self-verified finding."""

    owner, attacker, unauth, urls = _tickets(policy, plan, "hunter-" + secrets.token_hex(8))
    probe = _Probe(policy, artifacts)

    def result(status: CandidateStatus, reason: str, candidate: Candidate | None = None) -> InputHuntResult:
        return InputHuntResult(status, reason, attacker, candidate, tuple(probe.steps))

    if policy.max_requests < 11:
        return result(CandidateStatus.BLOCKED, "proof requires at least eleven requests")
    try:
        alice_token = _login(probe, owner, urls["login"], plan.owner_persona, plan.owner_password, plan.owner_tenant)
        bob_token = _login(probe, attacker, urls["login"], plan.attacker_persona, plan.attacker_password, plan.attacker_tenant)
        if alice_token == bob_token:
            raise _Block("owner and attacker sessions are identical")
        _identity(probe, owner, urls["me"], plan.owner_persona, plan.owner_tenant, alice_token)
        _identity(probe, attacker, urls["me"], plan.attacker_persona, plan.attacker_tenant, bob_token)
        owner_body = _baseline(
            probe.send("owner_baseline", owner, "GET", urls["owner_record"], token=alice_token),
            "owner_baseline", plan.owner_record_id, plan.owner_persona, plan.owner_tenant,
        )
        if owner_body.get("secret") != plan.expected_owner_canary:
            raise _Reject("owner_baseline: controlled canary did not match")
        attacker_body = _baseline(
            probe.send("attacker_baseline", attacker, "GET", urls["attacker_record"], token=bob_token),
            "attacker_baseline", plan.attacker_record_id, plan.attacker_persona, plan.attacker_tenant,
        )
        if attacker_body.get("secret") == owner_body.get("secret"):
            raise _Reject("attacker_baseline: owner canary is not distinct")
        unauth_exchange = probe.send("unauthenticated_control", unauth, "GET", urls["true"])
        if unauth_exchange.status != 401:
            raise _Reject("unauthenticated_control: search was not denied")
        _expect_empty(probe.send("protected_route_control", attacker, "GET", urls["protected"], token=bob_token), "protected_route_control")
        _expect_empty(probe.send("false_predicate_control", attacker, "GET", urls["false"], token=bob_token), "false_predicate_control")
        _expect_empty(probe.send("wrong_value_control", attacker, "GET", urls["wrong"], token=bob_token), "wrong_value_control")
        _expect_canary(probe.send("candidate_read", attacker, "GET", urls["true"], token=bob_token), plan, owner_body.get("secret"))
        by_name = {step.name: step.artifact_sha256 for step in probe.steps}
        candidate = Candidate(
            engagement_id=policy.engagement_id,
            ticket_id=attacker.ticket_id,
            protected_effect="Attacker read another tenant's exact private record canary via SQL input handling",
            proof_artifacts=(by_name["candidate_read"],),
            control_artifacts=tuple(by_name[name] for name in (
                "unauthenticated_control", "protected_route_control", "false_predicate_control", "wrong_value_control"
            )),
            baseline_artifacts=tuple(by_name[name] for name in (
                "identity_" + plan.owner_persona, "identity_" + plan.attacker_persona,
                "owner_baseline", "attacker_baseline"
            )),
            owner_persona=plan.owner_persona,
            attacker_persona=plan.attacker_persona,
        )
        return result(CandidateStatus.CANDIDATE, "exact owner canary read with matched controls; independent verification required", candidate)
    except PolicyBlocked as exc:
        return result(CandidateStatus.BLOCKED, str(exc))
    except (OSError, TimeoutError) as exc:
        return result(CandidateStatus.BLOCKED, f"Transport unavailable: {type(exc).__name__}")
    except _Block as exc:
        return result(CandidateStatus.BLOCKED, str(exc))
    except _Reject as exc:
        return result(CandidateStatus.REJECTED, str(exc))


def verify_input_search(
    candidate: Candidate,
    hunter_ticket: MissionTicket,
    policy: EngagementPolicy,
    plan: InputSearchPlan,
    artifacts: ArtifactStore,
) -> InputVerificationResult:
    """Fresh executor and fresh sessions; never consumes hunter response bytes."""

    verifier_id = "verifier-" + secrets.token_hex(10)
    probe = _Probe(policy, artifacts)

    def result(status: CandidateStatus, reason: str, canary: str | None = None) -> InputVerificationResult:
        return InputVerificationResult(candidate.candidate_id, verifier_id, status, reason, tuple(probe.steps), canary)

    urls = _urls(plan)
    if candidate.engagement_id != policy.engagement_id or hunter_ticket.engagement_id != policy.engagement_id:
        return result(CandidateStatus.REJECTED, "engagement binding mismatch")
    if candidate.ticket_id != hunter_ticket.ticket_id or hunter_ticket.persona != plan.attacker_persona:
        return result(CandidateStatus.REJECTED, "hunter ticket or persona binding mismatch")
    if (candidate.owner_persona, candidate.attacker_persona) != (plan.owner_persona, plan.attacker_persona):
        return result(CandidateStatus.REJECTED, "candidate persona binding mismatch")
    if hunter_ticket.target_url != urls["true"]:
        return result(CandidateStatus.REJECTED, "candidate route or predicate differs from hunter ticket")
    if not candidate.control_artifacts or not candidate.baseline_artifacts or not candidate.proof_artifacts:
        return result(CandidateStatus.REJECTED, "candidate lacks hunter evidence references")
    if policy.max_requests < 11:
        return result(CandidateStatus.BLOCKED, "proof requires at least eleven requests")

    owner, attacker, unauth, _ = _tickets(policy, plan, verifier_id)
    try:
        owner_token = _login(probe, owner, urls["login"], plan.owner_persona, plan.owner_password, plan.owner_tenant)
        attacker_token = _login(probe, attacker, urls["login"], plan.attacker_persona, plan.attacker_password, plan.attacker_tenant)
        if owner_token == attacker_token:
            raise _Block("fresh owner and attacker sessions were identical")
        _identity(probe, owner, urls["me"], plan.owner_persona, plan.owner_tenant, owner_token)
        _identity(probe, attacker, urls["me"], plan.attacker_persona, plan.attacker_tenant, attacker_token)
        owner_exchange = probe.send("owner_baseline", owner, "GET", urls["owner_record"], token=owner_token)
        owner_body = _baseline(owner_exchange, "owner_baseline", plan.owner_record_id, plan.owner_persona, plan.owner_tenant)
        if owner_body.get("secret") != plan.expected_owner_canary:
            raise _Reject("owner_baseline: expected canary did not match authoritative record")
        attacker_exchange = probe.send("attacker_baseline", attacker, "GET", urls["attacker_record"], token=attacker_token)
        attacker_body = _baseline(attacker_exchange, "attacker_baseline", plan.attacker_record_id, plan.attacker_persona, plan.attacker_tenant)
        if attacker_body.get("secret") == owner_body.get("secret"):
            raise _Reject("attacker_baseline: owner canary is not unique")

        # Falsify the claimed predicate before requesting its true form.
        false_exchange = probe.send("false_predicate_control", attacker, "GET", urls["false"], token=attacker_token)
        _expect_empty(false_exchange, "false_predicate_control")
        wrong_exchange = probe.send("wrong_value_control", attacker, "GET", urls["wrong"], token=attacker_token)
        _expect_empty(wrong_exchange, "wrong_value_control")
        protected_exchange = probe.send("protected_route_control", attacker, "GET", urls["protected"], token=attacker_token)
        _expect_empty(protected_exchange, "protected_route_control")
        unauth_exchange = probe.send("unauthenticated_control", unauth, "GET", urls["true"])
        if unauth_exchange.status != 401:
            raise _Reject("unauthenticated_control: unauthenticated read was not denied")
        true_exchange = probe.send("candidate_read", attacker, "GET", urls["true"], token=attacker_token)
        if true_exchange.status != 200:
            raise _Reject(f"candidate_read: expected 200, got {true_exchange.status}")
        # Deliberately validate the verifier's protected effect independently
        # of the hunter's _expect_canary predicate.
        try:
            verified_rows = json.loads(true_exchange.response_body)
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise _Reject("candidate_read: invalid verifier response JSON") from exc
        if not isinstance(verified_rows, list) or len(verified_rows) != 1:
            raise _Reject("candidate_read: verifier expected one controlled record")
        verified_record = verified_rows[0]
        if not isinstance(verified_record, dict):
            raise _Reject("candidate_read: verifier record is not an object")
        exact_fields = (
            verified_record.get("id") == plan.owner_record_id,
            verified_record.get("owner") == plan.owner_persona,
            verified_record.get("tenant") == plan.owner_tenant,
            verified_record.get("secret") == owner_body.get("secret"),
            verified_record.get("secret") == plan.expected_owner_canary,
        )
        if not all(exact_fields):
            raise _Reject("candidate_read: verifier's exact owner record equality failed")
        return result(CandidateStatus.VERIFIED, "fresh attacker session read exact owner canary; all matched controls agreed", plan.expected_owner_canary)
    except PolicyBlocked as exc:
        return result(CandidateStatus.BLOCKED, str(exc))
    except (OSError, TimeoutError) as exc:
        return result(CandidateStatus.BLOCKED, f"Transport unavailable: {type(exc).__name__}")
    except _Block as exc:
        return result(CandidateStatus.BLOCKED, str(exc))
    except _Reject as exc:
        return result(CandidateStatus.REJECTED, str(exc))
