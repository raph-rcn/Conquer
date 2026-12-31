"""Controlled SSE tenant-boundary hunt and independent fresh-session proof.

This demonstrates one local per-message authorization failure. It does not
claim coverage of WebSockets, HTTP desync, or other protocol behaviors.
"""

from __future__ import annotations

from dataclasses import dataclass, field
import json
import secrets
from typing import Callable
from urllib.parse import parse_qs, urlencode, urlsplit

from .artifacts import ArtifactStore
from .contracts import Candidate, CandidateStatus, EngagementPolicy, MissionTicket
from .http_executor import CapturedExchange, HttpExecutor
from .policy import PolicyBlocked, PolicyEnforcer


@dataclass(frozen=True, slots=True)
class ProtocolPlan:
    base_url: str
    owner_persona: str
    attacker_persona: str
    owner_tenant: str
    attacker_tenant: str
    owner_channel: str
    attacker_channel: str
    expected_owner_canary: str
    owner_password: str = field(repr=False)
    attacker_password: str = field(repr=False)

    def __post_init__(self) -> None:
        values = (
            self.base_url, self.owner_persona, self.attacker_persona,
            self.owner_tenant, self.attacker_tenant, self.owner_channel,
            self.attacker_channel, self.expected_owner_canary,
            self.owner_password, self.attacker_password,
        )
        if any(not isinstance(value, str) or not value for value in values):
            raise ValueError("protocol plan has a missing field")
        if self.owner_persona == self.attacker_persona or self.owner_tenant == self.attacker_tenant:
            raise ValueError("two distinct controlled identities and tenants are required")
        if self.owner_channel == self.attacker_channel:
            raise ValueError("control and candidate channels must differ")


@dataclass(frozen=True, slots=True)
class SseEvent:
    event: str
    event_id: str
    data: dict[str, object]
    raw_frame: bytes = field(repr=False)


@dataclass(frozen=True, slots=True)
class ProtocolStep:
    name: str
    artifact_sha256: str
    exchange: CapturedExchange = field(repr=False)


@dataclass(frozen=True, slots=True)
class ProtocolHuntResult:
    status: CandidateStatus
    reason: str
    hunter_ticket: MissionTicket
    candidate: Candidate | None
    steps: tuple[ProtocolStep, ...] = field(repr=False)


@dataclass(frozen=True, slots=True)
class ProtocolVerificationResult:
    candidate_id: str
    verifier_ticket_id: str
    status: CandidateStatus
    reason: str
    steps: tuple[ProtocolStep, ...] = field(repr=False)
    protected_canary: str | None = field(default=None, repr=False)


class _Reject(Exception):
    pass


class _Block(Exception):
    pass


def parse_sse_event(exchange: CapturedExchange, expected_nonce: str) -> SseEvent:
    """Parse one complete event frame, refusing a status-only or malformed proof."""

    if exchange.status != 200:
        raise ValueError(f"SSE status was {exchange.status}")
    content_types = [value for name, value in exchange.response_headers if name.lower() == "content-type"]
    if len(content_types) != 1 or not content_types[0].lower().startswith("text/event-stream"):
        raise ValueError("response was not an SSE event stream")
    raw = exchange.response_body
    if len(raw) > 4096 or not raw.endswith(b"\n\n") or raw.count(b"\n\n") != 1:
        raise ValueError("expected exactly one complete bounded SSE frame")
    try:
        lines = raw[:-2].decode("utf-8").split("\n")
    except UnicodeDecodeError as exc:
        raise ValueError("SSE frame was not UTF-8") from exc
    fields: dict[str, str] = {}
    for line in lines:
        if ": " not in line:
            raise ValueError("malformed SSE field")
        key, value = line.split(": ", 1)
        if key not in {"event", "id", "data"} or key in fields:
            raise ValueError("unexpected or repeated SSE field")
        fields[key] = value
    if fields.get("event") != "channel-message" or fields.get("id") != expected_nonce:
        raise ValueError("SSE event type or nonce disagreed")
    try:
        data = json.loads(fields["data"])
    except (KeyError, json.JSONDecodeError) as exc:
        raise ValueError("SSE data was not JSON") from exc
    if not isinstance(data, dict):
        raise ValueError("SSE data was not an object")
    return SseEvent(fields["event"], fields["id"], data, raw)


def _event_url(base: str, route: str, channel: str, nonce: str) -> str:
    return base + route + "?" + urlencode({"channel": channel, "nonce": nonce})


def _ticket_set(policy: EngagementPolicy, plan: ProtocolPlan, prefix: str) -> tuple[MissionTicket, MissionTicket, MissionTicket, dict[str, tuple[str, str]]]:
    base = plan.base_url.rstrip("/")
    nonce = lambda: secrets.token_urlsafe(12)
    urls = {
        "owner_event": (_event_url(base, "/events/protected", plan.owner_channel, nonce()), ""),
        "attacker_event": (_event_url(base, "/events/protected", plan.attacker_channel, nonce()), ""),
        "wrong_event": (_event_url(base, "/events/vulnerable", "missing-control", nonce()), ""),
        "unauth_event": (_event_url(base, "/events/vulnerable", plan.owner_channel, nonce()), ""),
        "protected_event": (_event_url(base, "/events/protected", plan.owner_channel, nonce()), ""),
        "candidate_event": (_event_url(base, "/events/vulnerable", plan.owner_channel, nonce()), ""),
    }
    # Keep nonce beside each URL to verify the event frame, not only its HTTP response.
    urls = {key: (url, parse_qs(urlsplit(url).query)["nonce"][0]) for key, (url, _) in urls.items()}
    common = dict(
        engagement_id=policy.engagement_id, permitted_tools=("http_executor",),
        expected_evidence=("raw_http_exchange", "raw_sse_frame"),
        stop_criterion="abort on any identity, baseline, or control disagreement",
        request_budget=16,
    )
    owner = MissionTicket(
        **common, target_url=base, persona=plan.owner_persona,
        hypothesis="owner channel baseline", permitted_actions=("authenticate", "read"),
        success_criterion="owner identity and exact channel canary read back",
        request_allowlist=(
            ("POST", base + "/login"), ("GET", base + "/api/me"),
            ("GET", base + "/api/channels/" + plan.owner_channel),
            ("GET", urls["owner_event"][0]),
        ), ticket_id=prefix + "-owner",
    )
    attacker = MissionTicket(
        **common, target_url=urls["candidate_event"][0], persona=plan.attacker_persona,
        hypothesis="attacker can receive another tenant's SSE channel message",
        permitted_actions=("authenticate", "read"),
        success_criterion="foreign canary bytes received in an SSE data frame",
        request_allowlist=(
            ("POST", base + "/login"), ("GET", base + "/api/me"),
            ("GET", base + "/api/channels/" + plan.attacker_channel),
            ("GET", urls["attacker_event"][0]), ("GET", urls["wrong_event"][0]),
            ("GET", urls["protected_event"][0]), ("GET", urls["candidate_event"][0]),
        ), ticket_id=prefix + "-attacker",
    )
    unauth = MissionTicket(
        **common, target_url=urls["unauth_event"][0], persona="unauthenticated",
        hypothesis="unauthenticated SSE control", permitted_actions=("read",),
        success_criterion="unauthenticated event subscription is denied",
        request_allowlist=(("GET", urls["unauth_event"][0]),),
        ticket_id=prefix + "-unauthenticated",
    )
    return owner, attacker, unauth, urls


class _Probe:
    def __init__(self, policy: EngagementPolicy, artifacts: ArtifactStore,
                 reserve_request: Callable[[MissionTicket, str, str, str], None] | None):
        self.executor = HttpExecutor(PolicyEnforcer(policy), reserve_request=reserve_request)
        self.artifacts = artifacts
        self.steps: list[ProtocolStep] = []

    def send(self, name: str, ticket: MissionTicket, method: str, url: str,
             *, token: str | None = None, payload: dict[str, str] | None = None) -> CapturedExchange:
        headers = {"Content-Type": "application/json"} if payload else {}
        if token:
            headers["Authorization"] = f"Bearer {token}"
        exchange = self.executor.request(
            ticket, method=method, url=url,
            action="authenticate" if method == "POST" else "read", headers=headers,
            body=json.dumps(payload).encode() if payload else b"",
        )
        self.steps.append(ProtocolStep(name, self.artifacts.put(exchange.artifact_bytes()), exchange))
        return exchange


def _object(exchange: CapturedExchange, name: str) -> dict[str, object]:
    try:
        data = json.loads(exchange.response_body)
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise _Reject(f"{name}: invalid JSON") from exc
    if not isinstance(data, dict):
        raise _Reject(f"{name}: expected JSON object")
    return data


def _login(probe: _Probe, ticket: MissionTicket, plan: ProtocolPlan,
           persona: str, password: str, tenant: str) -> str:
    exchange = probe.send(f"login_{persona}", ticket, "POST", plan.base_url.rstrip("/") + "/login",
                          payload={"username": persona, "password": password})
    if exchange.status != 200:
        raise _Block(f"login_{persona}: fresh authentication failed ({exchange.status})")
    data = _object(exchange, f"login_{persona}")
    token = data.get("access_token")
    if (data.get("user"), data.get("tenant"), data.get("token_type")) != (persona, tenant, "Bearer"):
        raise _Block(f"login_{persona}: identity or token type mismatch")
    if not isinstance(token, str) or not token:
        raise _Block(f"login_{persona}: missing Bearer token")
    return token


def _identity(probe: _Probe, ticket: MissionTicket, url: str,
              persona: str, tenant: str, token: str) -> None:
    exchange = probe.send(f"identity_{persona}", ticket, "GET", url, token=token)
    if exchange.status != 200 or _object(exchange, f"identity_{persona}") != {"user": persona, "tenant": tenant}:
        raise _Block(f"identity_{persona}: identity read-back disagreed")


def _event(probe: _Probe, name: str, ticket: MissionTicket, url_nonce: tuple[str, str],
           token: str | None) -> tuple[SseEvent, ProtocolStep]:
    url, nonce = url_nonce
    exchange = probe.send(name, ticket, "GET", url, token=token)
    try:
        event = parse_sse_event(exchange, nonce)
    except ValueError as exc:
        raise _Reject(f"{name}: {exc}") from exc
    return event, probe.steps[-1]


def _expect_event(event: SseEvent, *, channel: str, owner: str, tenant: str, secret: str | None = None) -> None:
    data = event.data
    if (data.get("channel"), data.get("owner"), data.get("tenant")) != (channel, owner, tenant):
        raise _Reject("SSE frame channel ownership or tenant disagreed")
    if not isinstance(data.get("secret"), str) or (secret is not None and data["secret"] != secret):
        raise _Reject("SSE frame exact canary disagreed")


def hunt_protocol_tenant_read(
    policy: EngagementPolicy, plan: ProtocolPlan, artifacts: ArtifactStore,
    reserve_request: Callable[[MissionTicket, str, str, str], None] | None = None,
) -> ProtocolHuntResult:
    """Submit only a controlled candidate; the hunter cannot verify itself."""

    owner_ticket, attacker_ticket, unauth_ticket, urls = _ticket_set(
        policy, plan, "sse-hunter-" + secrets.token_hex(8)
    )
    del owner_ticket
    probe = _Probe(policy, artifacts, reserve_request)

    def outcome(status: CandidateStatus, reason: str, candidate: Candidate | None = None) -> ProtocolHuntResult:
        return ProtocolHuntResult(status, reason, attacker_ticket, candidate, tuple(probe.steps))

    base = plan.base_url.rstrip("/")
    try:
        token = _login(probe, attacker_ticket, plan, plan.attacker_persona,
                       plan.attacker_password, plan.attacker_tenant)
        _identity(probe, attacker_ticket, base + "/api/me", plan.attacker_persona,
                  plan.attacker_tenant, token)
        own, own_step = _event(probe, "attacker_own_event", attacker_ticket, urls["attacker_event"], token)
        _expect_event(own, channel=plan.attacker_channel, owner=plan.attacker_persona,
                      tenant=plan.attacker_tenant)
        if own.data["secret"] == plan.expected_owner_canary:
            raise _Reject("attacker own channel contains owner canary")
        wrong = probe.send("wrong_channel_control", attacker_ticket, "GET", urls["wrong_event"][0], token=token)
        unauth = probe.send("unauthenticated_control", unauth_ticket, "GET", urls["unauth_event"][0])
        protected = probe.send("protected_channel_control", attacker_ticket, "GET", urls["protected_event"][0], token=token)
        if (wrong.status, unauth.status, protected.status) != (404, 401, 403):
            raise _Reject("wrong-channel, unauthenticated, or protected-channel control disagreed")
        foreign, foreign_step = _event(probe, "foreign_channel_event", attacker_ticket, urls["candidate_event"], token)
        _expect_event(foreign, channel=plan.owner_channel, owner=plan.owner_persona,
                      tenant=plan.owner_tenant, secret=plan.expected_owner_canary)
        candidate = Candidate(
            engagement_id=policy.engagement_id, ticket_id=attacker_ticket.ticket_id,
            protected_effect="Attacker receives another tenant's private SSE channel message",
            baseline_artifacts=(probe.steps[1].artifact_sha256, own_step.artifact_sha256),
            control_artifacts=tuple(step.artifact_sha256 for step in probe.steps[-4:-1]),
            proof_artifacts=(foreign_step.artifact_sha256,),
            owner_persona=plan.owner_persona, attacker_persona=plan.attacker_persona,
        )
        return outcome(CandidateStatus.CANDIDATE, "Foreign canary arrived in an SSE data frame; independent verification required", candidate)
    except PolicyBlocked as exc:
        return outcome(CandidateStatus.BLOCKED, str(exc))
    except (OSError, TimeoutError, _Block) as exc:
        return outcome(CandidateStatus.BLOCKED, str(exc))
    except _Reject as exc:
        return outcome(CandidateStatus.REJECTED, str(exc))


def verify_protocol_tenant_read(
    candidate: Candidate, hunter_ticket: MissionTicket, policy: EngagementPolicy,
    plan: ProtocolPlan, artifacts: ArtifactStore,
    reserve_request: Callable[[MissionTicket, str, str, str], None] | None = None,
) -> ProtocolVerificationResult:
    """Use fresh Alice and Bob sessions and independently establish the event effect."""

    verifier_id = "sse-verifier-" + secrets.token_hex(8)
    owner_ticket, attacker_ticket, unauth_ticket, urls = _ticket_set(policy, plan, verifier_id)
    probe = _Probe(policy, artifacts, reserve_request)

    def outcome(status: CandidateStatus, reason: str, canary: str | None = None) -> ProtocolVerificationResult:
        return ProtocolVerificationResult(candidate.candidate_id, verifier_id, status, reason,
                                          tuple(probe.steps), canary)

    base = plan.base_url.rstrip("/")
    if candidate.engagement_id != policy.engagement_id or candidate.ticket_id != hunter_ticket.ticket_id:
        return outcome(CandidateStatus.REJECTED, "Candidate and hunter ticket binding disagreed")
    if (candidate.owner_persona, candidate.attacker_persona, hunter_ticket.persona) != (
        plan.owner_persona, plan.attacker_persona, plan.attacker_persona
    ):
        return outcome(CandidateStatus.REJECTED, "Candidate personas disagreed")
    hunter_url = urlsplit(hunter_ticket.target_url)
    if hunter_url.path != "/events/vulnerable" or parse_qs(hunter_url.query).get("channel") != [plan.owner_channel]:
        return outcome(CandidateStatus.REJECTED, "Hunter target was not this owner SSE channel")
    try:
        owner_token = _login(probe, owner_ticket, plan, plan.owner_persona,
                             plan.owner_password, plan.owner_tenant)
        attacker_token = _login(probe, attacker_ticket, plan, plan.attacker_persona,
                                plan.attacker_password, plan.attacker_tenant)
        if owner_token == attacker_token:
            raise _Reject("fresh sessions returned identical tokens")
        _identity(probe, owner_ticket, base + "/api/me", plan.owner_persona, plan.owner_tenant, owner_token)
        _identity(probe, attacker_ticket, base + "/api/me", plan.attacker_persona, plan.attacker_tenant, attacker_token)

        owner_meta = probe.send("owner_channel_metadata", owner_ticket, "GET",
                                base + "/api/channels/" + plan.owner_channel, token=owner_token)
        if owner_meta.status != 200:
            raise _Block(f"owner_channel_metadata: baseline unavailable ({owner_meta.status})")
        metadata = _object(owner_meta, "owner_channel_metadata")
        if (metadata.get("channel"), metadata.get("owner"), metadata.get("tenant"), metadata.get("secret")) != (
            plan.owner_channel, plan.owner_persona, plan.owner_tenant, plan.expected_owner_canary
        ):
            raise _Reject("owner channel metadata did not establish exact controlled canary")
        owner_event, _ = _event(probe, "owner_event", owner_ticket, urls["owner_event"], owner_token)
        _expect_event(owner_event, channel=plan.owner_channel, owner=plan.owner_persona,
                      tenant=plan.owner_tenant, secret=plan.expected_owner_canary)

        own_event, _ = _event(probe, "attacker_own_event", attacker_ticket, urls["attacker_event"], attacker_token)
        _expect_event(own_event, channel=plan.attacker_channel, owner=plan.attacker_persona,
                      tenant=plan.attacker_tenant)
        if own_event.data["secret"] == owner_event.data["secret"]:
            raise _Reject("owner and attacker channel canaries are not distinct")
        wrong = probe.send("wrong_channel_control", attacker_ticket, "GET", urls["wrong_event"][0], token=attacker_token)
        unauth = probe.send("unauthenticated_control", unauth_ticket, "GET", urls["unauth_event"][0])
        protected = probe.send("protected_channel_control", attacker_ticket, "GET", urls["protected_event"][0], token=attacker_token)
        if (wrong.status, unauth.status, protected.status) != (404, 401, 403):
            raise _Reject("falsifying channel or identity controls disagreed")
        foreign_event, _ = _event(probe, "foreign_channel_event", attacker_ticket, urls["candidate_event"], attacker_token)
        _expect_event(foreign_event, channel=plan.owner_channel, owner=plan.owner_persona,
                      tenant=plan.owner_tenant, secret=plan.expected_owner_canary)
        if foreign_event.data != owner_event.data or foreign_event.data != metadata:
            raise _Reject("foreign SSE frame did not equal owner-authoritative channel state")
        return outcome(CandidateStatus.VERIFIED,
                       "Fresh attacker session received exact owner-authoritative SSE data with all controls agreeing",
                       plan.expected_owner_canary)
    except PolicyBlocked as exc:
        return outcome(CandidateStatus.BLOCKED, str(exc))
    except (OSError, TimeoutError, _Block) as exc:
        return outcome(CandidateStatus.BLOCKED, str(exc))
    except _Reject as exc:
        return outcome(CandidateStatus.REJECTED, str(exc))
