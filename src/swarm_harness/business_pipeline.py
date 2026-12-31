"""Durable, controlled one-time credit bypass proof on the loopback fixture.

This pipeline connects the local business-logic hypothesis to PostgreSQL ticket
admission, request reservations, lease-produced encrypted artifacts, an
independent verifier ticket, a persisted report gate, and fixture cleanup.
It is a narrow fixture capability, not generic business-logic coverage.
"""

from __future__ import annotations

import asyncio
import base64
import binascii
from dataclasses import dataclass, field, replace
from decimal import Decimal
import hashlib
import json
import os
from pathlib import Path
import secrets
from typing import Callable
from urllib.parse import urlsplit
from uuid import uuid4

from .business_logic import CreditReplayPlan
from .contracts import Candidate, CandidateStatus, EngagementPolicy, MissionTicket, TicketStatus
from .coordination import (
    DynamicCoordinator, FailureDisposition, Lease, RunSummary, WorkerResult, WorkerVerdict,
)
from .http_executor import CapturedExchange, HttpExecutor
from .local_target import start_test_server
from .policy import PolicyBlocked, PolicyEnforcer
from .secure_artifacts import SecureArtifactStore
from .storage import PostgresStore, StaleLeaseError, StoredTicket, migrate


class _Reject(Exception):
    pass


@dataclass(frozen=True, slots=True)
class CreditEvidenceStep:
    name: str
    exchange: CapturedExchange = field(repr=False)
    digest: str


@dataclass(frozen=True, slots=True)
class BusinessVerification:
    candidate_id: str
    verifier_ticket_id: str
    status: CandidateStatus
    reason: str
    before_balance: int | None
    after_balance: int | None
    cleanup_verified: bool
    steps: tuple[CreditEvidenceStep, ...] = field(repr=False)


@dataclass(frozen=True, slots=True)
class BusinessPipelineResult:
    schema: str
    engagement_id: str
    hunter_ticket_id: str
    hunter_status: TicketStatus
    candidate_status: CandidateStatus | None
    verifier_ticket_id: str | None
    report_path: Path | None
    requests_reserved: int
    request_limit: int
    final_balance: int
    final_promo_claimed: bool
    summary: RunSummary


def _read_json(exchange: CapturedExchange, name: str) -> dict[str, object]:
    try:
        value = json.loads(exchange.response_body)
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise _Reject(f"{name}: response was not JSON") from exc
    if not isinstance(value, dict):
        raise _Reject(f"{name}: response was not a JSON object")
    return value


def _require_balance(
    body: dict[str, object], name: str, plan: CreditReplayPlan,
    balance: int, claimed: bool,
) -> None:
    if (
        body.get("user") != plan.persona or body.get("tenant") != plan.tenant
        or type(body.get("balance")) is not int or body.get("balance") != balance
        or body.get("promo_claimed") is not claimed
    ):
        raise _Reject(f"{name}: identity, balance, or entitlement read-back disagreed")


def _allowlist(plan: CreditReplayPlan) -> tuple[tuple[str, str], ...]:
    state_reads = tuple(
        ("GET", plan.url(f"/api/credits?stage={name}"))
        for name in (
            "before", "after_first", "after_protected_replay", "after_candidate",
            "verifier_before", "after_unauthenticated_control", "verifier_after_first",
            "verifier_after_protected_replay", "verifier_after_candidate",
            "cleanup_readback",
        )
    )
    return tuple(dict.fromkeys((
        ("POST", plan.url("/login")),
        ("GET", plan.url("/api/me")),
        ("POST", plan.url(plan.protected_route)),
        ("POST", plan.url(plan.candidate_route)),
        ("POST", plan.url("/__test__/reset-credits")),
    ) + state_reads))


def make_business_ticket(
    policy: EngagementPolicy, plan: CreditReplayPlan,
    *, verifier: bool = False,
) -> MissionTicket:
    """Use a same-account lock and exact routes for every possible mutation."""

    return MissionTicket(
        engagement_id=policy.engagement_id,
        target_url=plan.url(plan.candidate_route),
        persona=plan.persona,
        hypothesis=("Independently verify one-time credit replay" if verifier else
                    "A changed request key may bypass a one-time credit entitlement"),
        permitted_tools=("http_executor",),
        permitted_actions=("authenticate", "read", "claim", "cleanup"),
        expected_evidence=("raw_http", "identity", "before_after_credit", "falsifying_controls", "cleanup"),
        success_criterion="A second credit grant survives exact balance read-back and cleanup",
        stop_criterion="Any control disagreement, budget exhaustion, or cleanup failure",
        request_budget=13,
        request_allowlist=_allowlist(plan),
        resource_locks=(f"credit:{plan.persona}",),
        persistent_action=True,
        priority=8 if verifier else 9,
    )


class _CreditSession:
    def __init__(
        self, policy: EngagementPolicy, plan: CreditReplayPlan,
        mission: MissionTicket, lease: Lease, store: PostgresStore,
        artifacts: SecureArtifactStore, *, renew_verifier_lease: bool = False,
    ):
        self.policy = policy
        self.plan = plan
        self.mission = mission
        self.lease = lease
        self.store = store
        self.artifacts = artifacts
        self.steps: list[CreditEvidenceStep] = []
        self.token: str | None = None
        self.mutation_attempted = False
        self.renew_verifier_lease = renew_verifier_lease

        def reserve(ticket: MissionTicket, method: str, url: str, action: str) -> None:
            if (method, url) not in mission.request_allowlist or action not in mission.permitted_actions:
                raise PolicyBlocked("request absent from the durable credit ticket")
            if ticket == self.mission:
                allowed = (
                    ticket.persona == plan.persona
                    and (method, url, action) in {
                        ("POST", plan.url("/login"), "authenticate"),
                        ("POST", plan.url(plan.protected_route), "claim"),
                        ("POST", plan.url(plan.candidate_route), "claim"),
                        ("GET", plan.url("/api/me"), "read"),
                        *(("GET", state_url, "read") for state_method, state_url in _allowlist(plan)
                          if state_method == "GET"),
                    }
                )
            elif ticket == self.cleanup_ticket:
                allowed = (
                    ticket.persona == "fixture-controller"
                    and (method, url, action) == (
                        "POST", plan.url("/__test__/reset-credits"), "cleanup",
                    )
                )
            elif ticket == self.unauth_ticket:
                allowed = (
                    ticket.persona == "unauthenticated"
                    and (method, url, action) == (
                        "POST", plan.url(plan.candidate_route), "claim",
                    )
                )
            else:
                allowed = False
            if not allowed:
                raise PolicyBlocked("credit persona, action, or route is not admitted for this lease")
            if self.renew_verifier_lease:
                try:
                    confirmed = asyncio.run(store.heartbeat(lease, 30))
                except Exception as exc:
                    raise StaleLeaseError("independent credit verifier could not confirm its lease") from exc
                if not confirmed:
                    raise StaleLeaseError("independent credit verifier lost its lease before dispatch")
            store.reserve_requests(lease, 1, str(uuid4()))

        self.executor = HttpExecutor(PolicyEnforcer(policy), reserve_request=reserve)
        self.cleanup_ticket = MissionTicket(
            engagement_id=policy.engagement_id,
            target_url=plan.url("/__test__/reset-credits"),
            persona="fixture-controller",
            hypothesis="Reset the isolated credit fixture after a controlled proof",
            permitted_tools=("http_executor",),
            permitted_actions=("cleanup",),
            expected_evidence=("reset_response", "zero_balance_readback"),
            success_criterion="Fixture balance and entitlement return to zero",
            stop_criterion="Reset or read-back fails",
            request_budget=13,
            request_allowlist=(("POST", plan.url("/__test__/reset-credits")),),
            resource_locks=mission.resource_locks,
            persistent_action=True,
        )
        self.unauth_ticket = MissionTicket(
            engagement_id=policy.engagement_id,
            target_url=plan.url(plan.candidate_route),
            persona="unauthenticated",
            hypothesis="Unauthenticated claim denial control",
            permitted_tools=("http_executor",),
            permitted_actions=("claim",),
            expected_evidence=("401_no_state_change",),
            success_criterion="Unauthenticated claim is denied",
            stop_criterion="Any state change",
            request_budget=13,
            request_allowlist=(("POST", plan.url(plan.candidate_route)),),
            persistent_action=True,
        )

    def send(
        self, name: str, method: str, path: str, action: str,
        *, payload: dict[str, object] | None = None,
        token: str | None = None, ticket: MissionTicket | None = None,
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
            ticket or self.mission, method=method, url=self.plan.url(path),
            action=action, headers=headers, body=body,
        )
        raw = exchange.artifact_bytes()
        digest = self.artifacts.put(raw)
        self.store.record_artifact(
            digest, len(raw), "application/json", str(self.artifacts.objects / digest), False,
            producer_lease=self.lease,
        )
        self.steps.append(CreditEvidenceStep(name, exchange, digest))
        return exchange

    def login(self) -> None:
        exchange = self.send(
            "login", "POST", "/login", "authenticate",
            payload={"username": self.plan.persona, "password": self.plan.password},
        )
        body = _read_json(exchange, "login")
        token = body.get("access_token")
        if (
            exchange.status != 200 or body.get("user") != self.plan.persona
            or body.get("tenant") != self.plan.tenant or body.get("token_type") != "Bearer"
            or not isinstance(token, str) or not token
        ):
            raise _Reject("Fresh credit login identity disagreed")
        self.token = token

    def identity(self) -> None:
        exchange = self.send("identity", "GET", "/api/me", "read", token=self.token)
        body = _read_json(exchange, "identity")
        if exchange.status != 200 or body != {"user": self.plan.persona, "tenant": self.plan.tenant}:
            raise _Reject("Credit account identity read-back disagreed")

    def state(self, name: str) -> dict[str, object]:
        if not name.replace("_", "").isalnum():
            raise ValueError("unsafe credit state label")
        exchange = self.send(
            name, "GET", f"/api/credits?stage={name}", "read", token=self.token,
        )
        if exchange.status != 200:
            raise _Reject(f"{name}: credit state endpoint returned {exchange.status}")
        body = _read_json(exchange, name)
        if (
            body.get("user") != self.plan.persona or body.get("tenant") != self.plan.tenant
            or type(body.get("balance")) is not int
            or type(body.get("promo_claimed")) is not bool
        ):
            raise _Reject(f"{name}: credit state shape or identity disagreed")
        return body

    def claim(self, name: str, route: str, key: str) -> CapturedExchange:
        return self.send(
            name, "POST", route, "claim", token=self.token,
            payload={"code": self.plan.promo_code, "request_key": key},
        )

    def cleanup(self) -> tuple[bool, str]:
        try:
            response = self.send(
                "cleanup", "POST", "/__test__/reset-credits", "cleanup",
                payload={"username": self.plan.persona}, ticket=self.cleanup_ticket,
                extra_headers={"X-Local-Test-Control": self.plan.cleanup_token},
            )
            body = _read_json(response, "cleanup")
            if (
                response.status != 200 or body.get("user") != self.plan.persona
                or body.get("balance") != 0 or body.get("promo_claimed") is not False
            ):
                return False, "fixture reset response did not confirm zero balance"
            readback = self.state("cleanup_readback")
            _require_balance(readback, "cleanup_readback", self.plan, 0, False)
            return True, "fixture reset and authoritative zero-balance read-back confirmed"
        except Exception as exc:
            return False, f"fixture cleanup failed: {type(exc).__name__}: {exc}"

    def evidence(self) -> tuple[str, ...]:
        return tuple(step.digest for step in self.steps)

    def by_name(self) -> dict[str, CreditEvidenceStep]:
        return {step.name: step for step in self.steps}


class CreditHunterWorker:
    """Submit a same-account business-logic candidate only after cleanup."""

    def __init__(
        self, policy: EngagementPolicy, plan: CreditReplayPlan,
        mission: MissionTicket, store: PostgresStore, artifacts: SecureArtifactStore,
    ):
        self.policy = policy
        self.plan = plan
        self.mission = mission
        self.store = store
        self.artifacts = artifacts
        self.candidate: Candidate | None = None

    async def execute(self, lease: Lease) -> WorkerResult:
        return await asyncio.to_thread(self._execute_sync, lease)

    def _execute_sync(self, lease: Lease) -> WorkerResult:
        if lease.ticket.id != self.mission.ticket_id:
            raise ValueError("unknown credit hunter ticket")
        session = _CreditSession(self.policy, self.plan, self.mission, lease, self.store, self.artifacts)
        outcome = "blocked"
        reason = "credit controls did not establish the claim"
        try:
            session.login()
            session.identity()
            before = session.state("before")
            _require_balance(before, "before", self.plan, self.plan.expected_start_balance, False)
            first = session.claim("protected_first", self.plan.protected_route, f"hunter-first-{secrets.token_hex(8)}")
            first_body = _read_json(first, "protected_first")
            if first.status != 201 or first_body.get("credited") != self.plan.credit_amount:
                raise _Reject("protected first claim did not grant one expected credit")
            _require_balance(first_body, "protected_first", self.plan, self.plan.credit_amount, True)
            _require_balance(session.state("after_first"), "after_first", self.plan, self.plan.credit_amount, True)
            second_key = f"hunter-second-{secrets.token_hex(8)}"
            protected = session.claim("protected_replay", self.plan.protected_route, second_key)
            if protected.status != 409:
                raise _Reject("protected route accepted a second one-time claim")
            _require_balance(session.state("after_protected_replay"), "after_protected_replay", self.plan, self.plan.credit_amount, True)
            candidate_key = (second_key if self.plan.candidate_route != self.plan.protected_route
                             else f"negative-third-{secrets.token_hex(8)}")
            candidate_response = session.claim("candidate_replay", self.plan.candidate_route, candidate_key)
            after = session.state("after_candidate")
            if candidate_response.status == 409:
                _require_balance(after, "after_candidate", self.plan, self.plan.credit_amount, True)
                outcome = "negative"
                reason = "candidate route denied duplicate claim; balance remained one credit"
            else:
                body = _read_json(candidate_response, "candidate_replay")
                if candidate_response.status != 201 or body.get("credited") != self.plan.credit_amount:
                    raise _Reject("candidate claim did not return the expected second grant")
                _require_balance(body, "candidate_replay", self.plan, 2 * self.plan.credit_amount, True)
                _require_balance(after, "after_candidate", self.plan, 2 * self.plan.credit_amount, True)
                outcome = "candidate"
                reason = "controlled balance rose from zero to two credits; independent proof required"
        except Exception as exc:
            reason = f"{type(exc).__name__}: {exc}"

        if session.mutation_attempted:
            cleaned, cleanup_reason = session.cleanup()
            if not cleaned:
                # An uncertain persistent effect is not safe to complete or retry.
                # The coordinator marks the ticket INCOMPLETE and quarantines its lock.
                raise OSError(cleanup_reason)
        steps = session.by_name()
        if outcome == "negative":
            self.store.record_negative_proof(
                lease,
                baseline_artifacts=(steps["before"].digest, steps["after_first"].digest),
                control_artifacts=(steps["protected_replay"].digest, steps["after_protected_replay"].digest),
                tested_artifacts=(steps["candidate_replay"].digest, steps["after_candidate"].digest),
            )
            return WorkerResult(self.mission.ticket_id, WorkerVerdict.TESTED_NEGATIVE,
                                session.evidence(), detail=reason)
        if outcome != "candidate":
            return WorkerResult(self.mission.ticket_id, WorkerVerdict.BLOCKED,
                                session.evidence(), detail=reason)
        candidate = Candidate(
            engagement_id=self.policy.engagement_id,
            ticket_id=self.mission.ticket_id,
            protected_effect="One-time 25-credit entitlement granted twice; balance rose from 0 to 50",
            baseline_artifacts=(steps["login"].digest, steps["before"].digest,
                                steps["after_first"].digest),
            control_artifacts=(steps["protected_replay"].digest, steps["after_protected_replay"].digest),
            proof_artifacts=(steps["candidate_replay"].digest, steps["after_candidate"].digest,
                             steps["cleanup"].digest, steps["cleanup_readback"].digest),
            owner_persona=self.plan.persona, attacker_persona=self.plan.persona,
        )
        self.candidate = candidate
        return WorkerResult(
            self.mission.ticket_id, WorkerVerdict.CANDIDATE,
            session.evidence(), detail=reason, candidate=candidate,
        )


def _verify_credit(
    candidate: Candidate, policy: EngagementPolicy, plan: CreditReplayPlan,
    mission: MissionTicket, lease: Lease, store: PostgresStore,
    artifacts: SecureArtifactStore,
) -> BusinessVerification:
    session = _CreditSession(
        policy, plan, mission, lease, store, artifacts, renew_verifier_lease=True,
    )
    status = CandidateStatus.REJECTED
    reason = "independent credit controls disagreed"
    before_balance: int | None = None
    after_balance: int | None = None
    try:
        if (candidate.engagement_id != policy.engagement_id
                or candidate.owner_persona != plan.persona
                or candidate.attacker_persona != plan.persona):
            raise _Reject("candidate identity disagreed with controlled account")
        session.login()
        session.identity()
        before = session.state("verifier_before")
        before_balance = before["balance"]
        _require_balance(before, "verifier_before", plan, plan.expected_start_balance, False)
        unauth = session.send(
            "unauthenticated_control", "POST", plan.candidate_route, "claim",
            ticket=session.unauth_ticket,
            payload={"code": plan.promo_code, "request_key": f"unauth-{secrets.token_hex(8)}"},
        )
        if unauth.status != 401:
            raise _Reject("unauthenticated claim was not denied")
        _require_balance(session.state("after_unauthenticated_control"),
                         "after_unauthenticated_control", plan, 0, False)
        first = session.claim("verifier_protected_first", plan.protected_route,
                              f"verifier-first-{secrets.token_hex(8)}")
        first_body = _read_json(first, "verifier_protected_first")
        if first.status != 201 or first_body.get("credited") != plan.credit_amount:
            raise _Reject("fresh protected first claim had a wrong credit value")
        _require_balance(first_body, "verifier_protected_first", plan, plan.credit_amount, True)
        _require_balance(session.state("verifier_after_first"), "verifier_after_first",
                         plan, plan.credit_amount, True)
        second_key = f"verifier-second-{secrets.token_hex(8)}"
        protected = session.claim("verifier_protected_replay", plan.protected_route, second_key)
        if protected.status != 409:
            raise _Reject("fresh protected replay control disagreed")
        _require_balance(session.state("verifier_after_protected_replay"),
                         "verifier_after_protected_replay", plan, plan.credit_amount, True)
        replay = session.claim("verifier_candidate_replay", plan.candidate_route, second_key)
        replay_body = _read_json(replay, "verifier_candidate_replay")
        if replay.status != 201 or replay_body.get("credited") != plan.credit_amount:
            raise _Reject("fresh candidate replay did not grant the expected credit")
        _require_balance(replay_body, "verifier_candidate_replay", plan, 2 * plan.credit_amount, True)
        after = session.state("verifier_after_candidate")
        _require_balance(after, "verifier_after_candidate", plan, 2 * plan.credit_amount, True)
        after_balance = after["balance"]
        status = CandidateStatus.VERIFIED
        reason = "fresh session reproduced a second credit grant with exact before/after values and controls"
    except (PolicyBlocked, StaleLeaseError, OSError, TimeoutError) as exc:
        status, reason = CandidateStatus.BLOCKED, f"{type(exc).__name__}: {exc}"
    except (_Reject, ValueError) as exc:
        status, reason = CandidateStatus.REJECTED, str(exc)
    except Exception as exc:
        status, reason = CandidateStatus.BLOCKED, f"{type(exc).__name__}: {exc}"
    cleaned = False
    if session.mutation_attempted:
        cleaned, cleanup_reason = session.cleanup()
        if not cleaned:
            status, reason = CandidateStatus.BLOCKED, cleanup_reason
    if status is CandidateStatus.VERIFIED and not cleaned:
        status, reason = CandidateStatus.BLOCKED, "independent proof lacks cleanup read-back"
    return BusinessVerification(
        candidate.candidate_id, mission.ticket_id, status, reason,
        before_balance, after_balance, cleaned, tuple(session.steps),
    )


def _verification_refs(result: BusinessVerification) -> tuple[tuple[str, ...], tuple[str, ...], tuple[str, ...]]:
    refs = {step.name: step.digest for step in result.steps}
    baseline = tuple(refs[name] for name in (
        "login", "identity", "verifier_before",
        "verifier_protected_first", "verifier_after_first",
    ) if name in refs)
    proof = tuple(refs[name] for name in (
        "verifier_candidate_replay", "verifier_after_candidate", "cleanup", "cleanup_readback",
    ) if name in refs)
    controls = tuple(refs[name] for name in (
        "unauthenticated_control", "after_unauthenticated_control",
        "verifier_protected_replay", "verifier_after_protected_replay",
    ) if name in refs)
    return baseline, proof, controls


def _recorded_login_digest(
    reader: Callable[[str], bytes], digest: str,
) -> tuple[str, str]:
    """Read an encrypted login exchange without returning its bearer token."""

    try:
        raw = reader(digest)
        if hashlib.sha256(raw).hexdigest() != digest:
            raise ValueError("login artifact digest disagreed")
        saved = json.loads(raw)
        if not isinstance(saved, dict) or not isinstance(saved.get("url"), str):
            raise ValueError("login artifact structure disagreed")
        login_url = saved.get("url")
        parsed = urlsplit(login_url)
        if (saved.get("method") != "POST" or saved.get("status") != 200
                or parsed.path != "/login" or parsed.query or parsed.fragment
                or parsed.scheme != "http" or parsed.hostname != "127.0.0.1"):
            raise ValueError("login artifact route or status disagreed")
        body = json.loads(base64.b64decode(saved["response_body_b64"], validate=True))
        if not isinstance(body, dict):
            raise ValueError("login response was not a JSON object")
        token = body.get("access_token")
        if (body.get("user") != "alice" or body.get("tenant") != "tenant-a"
                or body.get("token_type") != "Bearer"
                or not isinstance(token, str) or not token):
            raise ValueError("login artifact does not establish Alice's session")
        return login_url, hashlib.sha256(token.encode()).hexdigest()
    except (KeyError, TypeError, UnicodeDecodeError, json.JSONDecodeError, binascii.Error,
            ValueError) as exc:
        raise ValueError("recorded credit login cannot establish a distinct session") from exc


def _independent_credit_session(
    reader: Callable[[str], bytes], candidate: Candidate,
    verified: BusinessVerification,
) -> bool:
    """Require two lease-produced Alice login artifacts with different tokens."""

    if len(candidate.baseline_artifacts) != 3:
        return False
    steps = {step.name: step for step in verified.steps}
    login = steps.get("login")
    if login is None:
        return False
    try:
        hunter = _recorded_login_digest(reader, candidate.baseline_artifacts[0])
        verifier = _recorded_login_digest(reader, login.digest)
    except (OSError, ValueError):
        return False
    return hunter[0] == verifier[0] and hunter[1] != verifier[1]


def _local_poc_lines(first_key: str, second_key: str, promo_code: str) -> tuple[str, ...]:
    """A complete fresh-fixture replay using the verifier's recorded inputs."""

    return (
        "```bash",
        "PYTHONPATH=src python3 - <<'PY'",
        "import json",
        "from urllib.error import HTTPError",
        "from urllib.request import Request, ProxyHandler, build_opener",
        "from swarm_harness.local_target import start_test_server",
        f"FIRST_KEY = {json.dumps(first_key)}",
        f"SECOND_KEY = {json.dumps(second_key)}",
        f"PROMO_CODE = {json.dumps(promo_code)}",
        "opener = build_opener(ProxyHandler({}))",
        "with start_test_server() as target:",
        "    base = target.base_url",
        "    def send(method, path, payload=None, token=None, control=None):",
        "        body = json.dumps(payload).encode() if payload is not None else None",
        "        headers = {'Content-Type': 'application/json'} if body is not None else {}",
        "        if token: headers['Authorization'] = 'Bearer ' + token",
        "        if control: headers['X-Local-Test-Control'] = control",
        "        request = Request(base + path, data=body, headers=headers, method=method)",
        "        try:",
        "            with opener.open(request, timeout=5) as response:",
        "                return response.status, json.loads(response.read())",
        "        except HTTPError as error:",
        "            return error.code, json.loads(error.read())",
        "    token = None",
        "    try:",
        "        status, login = send('POST', '/login', {'username':'alice', 'password':target.credentials.alice_password})",
        "        assert status == 200 and login['user'] == 'alice' and login['tenant'] == 'tenant-a'",
        "        token = login['access_token']",
        "        status, identity = send('GET', '/api/me', token=token)",
        "        assert status == 200 and identity == {'user':'alice', 'tenant':'tenant-a'}",
        "        status, before = send('GET', '/api/credits', token=token)",
        "        assert status == 200 and before['balance'] == 0 and before['promo_claimed'] is False",
        "        status, denied = send('POST', '/api/credits/claim/vulnerable', {'code':PROMO_CODE, 'request_key':'unauth-control'})",
        "        assert status == 401",
        "        status, first = send('POST', '/api/credits/claim', {'code':PROMO_CODE, 'request_key':FIRST_KEY}, token)",
        "        assert status == 201 and first['credited'] == 25 and first['balance'] == 25",
        "        status, state_one = send('GET', '/api/credits', token=token)",
        "        assert status == 200 and state_one['balance'] == 25",
        "        status, protected = send('POST', '/api/credits/claim', {'code':PROMO_CODE, 'request_key':SECOND_KEY}, token)",
        "        assert status == 409",
        "        status, state_control = send('GET', '/api/credits', token=token)",
        "        assert status == 200 and state_control['balance'] == 25",
        "        status, replay = send('POST', '/api/credits/claim/vulnerable', {'code':PROMO_CODE, 'request_key':SECOND_KEY}, token)",
        "        assert status == 201 and replay['credited'] == 25 and replay['balance'] == 50",
        "        status, after = send('GET', '/api/credits', token=token)",
        "        assert status == 200 and after['balance'] == 50 and after['promo_claimed'] is True",
        "        print(json.dumps({'unauth_status':401, 'protected_replay_status':409, 'before':0, 'after_first':25, 'after_replay':50}))",
        "    finally:",
        "        reset_status, reset = send('POST', '/__test__/reset-credits', {'username':'alice'}, control=target.state.cleanup_token)",
        "        assert reset_status == 200 and reset['balance'] == 0",
        "        if token:",
        "            state_status, cleaned = send('GET', '/api/credits', token=token)",
        "            assert state_status == 200 and cleaned['balance'] == 0 and cleaned['promo_claimed'] is False",
        "PY",
        "```",
    )


def render_persisted_business_report(
    store: PostgresStore, candidate: Candidate, result: BusinessVerification,
    run_id: str,
) -> str:
    """Reject any report lacking the durable verifier and exact balance proof."""

    baseline, proof, controls = _verification_refs(result)
    store.require_verified_run(
        candidate.candidate_id, run_id, result.verifier_ticket_id,
        baseline_artifacts=baseline, proof_artifacts=proof,
        control_artifacts=controls,
    )
    if result.status is not CandidateStatus.VERIFIED or not result.cleanup_verified:
        raise ValueError("business report requires independent proof and cleanup")
    if store.artifact_reader is None or not _independent_credit_session(
        store.artifact_reader, candidate, result,
    ):
        raise ValueError("business report requires a distinct verifier session")
    if (result.before_balance, result.after_balance) != (0, 50):
        raise ValueError("business report balance effect disagreed")
    steps = {step.name: step for step in result.steps}
    expected_status = {
        "login": 200, "identity": 200, "verifier_before": 200,
        "unauthenticated_control": 401, "after_unauthenticated_control": 200,
        "verifier_protected_first": 201, "verifier_after_first": 200,
        "verifier_protected_replay": 409, "verifier_after_protected_replay": 200,
        "verifier_candidate_replay": 201, "verifier_after_candidate": 200,
        "cleanup": 200, "cleanup_readback": 200,
    }
    if not set(expected_status).issubset(steps) or any(
        steps[name].exchange.status != status for name, status in expected_status.items()
    ):
        raise ValueError("business report control statuses disagreed")
    if any(
        hashlib.sha256(step.exchange.artifact_bytes()).hexdigest() != step.digest
        for step in steps.values()
    ):
        raise ValueError("business report exchange bytes disagree with persisted digest")
    identity = _read_json(steps["identity"].exchange, "identity")
    before = _read_json(steps["verifier_before"].exchange, "verifier_before")
    first = _read_json(steps["verifier_after_first"].exchange, "verifier_after_first")
    protected = _read_json(steps["verifier_after_protected_replay"].exchange, "verifier_after_protected_replay")
    after = _read_json(steps["verifier_after_candidate"].exchange, "verifier_after_candidate")
    reset = _read_json(steps["cleanup_readback"].exchange, "cleanup_readback")
    if identity != {"user": "alice", "tenant": "tenant-a"}:
        raise ValueError("business report identity read-back disagreed")
    if [item.get("balance") for item in (before, first, protected, after, reset)] != [0, 25, 25, 50, 0]:
        raise ValueError("business report authoritative read-backs disagreed")
    if any(item.get("user") != "alice" or item.get("tenant") != "tenant-a"
           for item in (before, first, protected, after, reset)):
        raise ValueError("business report account identity disagreed")
    if [item.get("promo_claimed") for item in (before, first, protected, after, reset)] != [
        False, True, True, True, False,
    ]:
        raise ValueError("business report entitlement state disagreed")
    first_grant = _read_json(steps["verifier_protected_first"].exchange, "verifier_protected_first")
    second_grant = _read_json(steps["verifier_candidate_replay"].exchange, "verifier_candidate_replay")
    cleanup_response = _read_json(steps["cleanup"].exchange, "cleanup")
    if (first_grant.get("credited"), second_grant.get("credited")) != (25, 25):
        raise ValueError("business report credit amount disagreed")
    if cleanup_response.get("balance") != 0 or cleanup_response.get("promo_claimed") is not False:
        raise ValueError("business report cleanup response disagreed")
    try:
        first_request = json.loads(steps["verifier_protected_first"].exchange.request_body)
        protected_request = json.loads(steps["verifier_protected_replay"].exchange.request_body)
        replay_request = json.loads(steps["verifier_candidate_replay"].exchange.request_body)
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError("business report request payload is invalid") from exc
    first_key = first_request.get("request_key") if isinstance(first_request, dict) else None
    second_key = protected_request.get("request_key") if isinstance(protected_request, dict) else None
    if (
        not isinstance(first_key, str) or not first_key
        or not isinstance(second_key, str) or not second_key or first_key == second_key
        or first_request.get("code") != "WELCOME25"
        or protected_request.get("code") != "WELCOME25"
        or replay_request != protected_request
    ):
        raise ValueError("business report claim keys or bodies disagree with verifier proof")

    def evidence(name: str) -> str:
        step = steps[name]
        exchange = step.exchange
        return f"- `{name}`: `{exchange.method} {exchange.url}` → `{exchange.status}`; SHA-256 `{step.digest}`"

    return "\n".join((
        "# One-time credit replay on isolated local target", "",
        "## Summary", "",
        "An authenticated test user can claim a one-time 25-credit entitlement twice by changing the request key, increasing the controlled balance from 0 to 50.",
        "", "## Impact", "",
        "The duplicate grant bypasses the intended entitlement limit in this local fixture. It does not establish financial impact on a production service.",
        "", "## Steps to reproduce", "",
        "1. Sign in as the authorized Alice test account and confirm `GET /api/me` identifies Alice in tenant A.",
        "2. Read `GET /api/credits`; confirm balance 0 and no claimed promotion.",
        "3. Send `POST /api/credits/claim` with `code=WELCOME25` and a fresh `request_key=A`; read balance 25.",
        "4. Repeat the protected route with a different `request_key=B`; confirm HTTP 409 and balance still 25.",
        "5. Send the same `request_key=B` to `POST /api/credits/claim/vulnerable`; confirm HTTP 201 and a separate read-back of balance 50.",
        "6. Reset the isolated fixture and confirm balance 0 and no claimed promotion.",
        "", "## Proof", "",
        "Fresh verifier read-backs: 0 → 25 → 50; fixture cleanup read-back: 0.",
        *(evidence(name) for name in (
            "verifier_before", "verifier_after_first", "verifier_protected_replay",
            "verifier_after_protected_replay", "verifier_candidate_replay",
            "verifier_after_candidate", "cleanup", "cleanup_readback",
        )),
        "", "## Runnable local PoC", "",
        "Run from the repository root. This starts a new disposable loopback fixture and obtains its test credentials; it does not contact the stopped fixture from this report or a live service.",
        "",
        *_local_poc_lines(first_key, second_key, "WELCOME25"),
        "", "## Remediation", "",
        "Enforce the one-time entitlement against the authenticated account and promotion in one atomic server-side transaction. Treat request keys only as retry identifiers, and test the limit across distinct keys and both route variants.",
        "", "## Coverage limit", "",
        "This proves one controlled credit replay in the local fixture. Other business workflows need their own target and controls.",
        "",
    ))


def _write_private(path: Path, data: bytes) -> None:
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as handle:
        handle.write(data)
        handle.flush()
        os.fsync(handle.fileno())


def _durable_candidate(store: PostgresStore, ticket_id: str) -> Candidate | None:
    """Resume the proof from the atomic worker result, not worker memory."""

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


def run_business_pipeline(
    dsn: str, output_dir: str | Path, *, schema: str | None = None,
    candidate_route: str = "/api/credits/claim/vulnerable",
    verifier_credit_amount: int | None = None,
    invalid_cleanup_token: bool = False,
) -> BusinessPipelineResult:
    """Run the credit proof with a fresh local target and leave auditable state."""

    schema = schema or f"business_{uuid4().hex}"
    migrate(dsn, schema)
    output = Path(output_dir) / schema
    output.mkdir(parents=True, mode=0o700, exist_ok=False)
    with start_test_server() as target:
        base = target.base_url
        engagement_id = str(uuid4())
        policy = EngagementPolicy(
            engagement_id=engagement_id,
            allowed_origins=(base,),
            allowed_personas=("alice", "unauthenticated", "fixture-controller"),
            allowed_actions=("authenticate", "read", "claim", "cleanup"),
            allowed_ip_networks=("127.0.0.1/32",),
            max_requests=30, max_concurrency=1, allow_mutations=True,
        )
        key = os.urandom(32)
        _write_private(output / "artifact-key.bin", key)
        artifacts = SecureArtifactStore(
            output / "artifacts", key=key,
            retention_days=policy.artifact_retention_days,
        )
        store = PostgresStore(dsn, engagement_id, schema, artifact_reader=artifacts.get)
        store.admit_engagement(policy)
        plan = CreditReplayPlan(
            base_url=base, persona="alice", tenant="tenant-a",
            password=target.credentials.alice_password,
            cleanup_token=("invalid-fixture-token" if invalid_cleanup_token else target.state.cleanup_token),
            candidate_route=candidate_route,
        )
        mission = make_business_ticket(policy, plan)
        store.admit_ticket(StoredTicket.from_mission(mission, replay_safe=False, max_attempts=1))
        hunter = CreditHunterWorker(policy, plan, mission, store, artifacts)
        summary = asyncio.run(DynamicCoordinator(
            store, hunter, owner="credit-hunter", max_workers=1,
            max_spend_usd=Decimal("0"), lease_seconds=20,
        ).run_until_idle())
        candidate = _durable_candidate(store, mission.ticket_id)
        verifier_ticket_id: str | None = None
        report_path: Path | None = None
        candidate_status: CandidateStatus | None = None
        if candidate is not None:
            candidate_status = store.submit_candidate(candidate, "credit-hunter")
            verifier_plan = (replace(plan, credit_amount=verifier_credit_amount)
                             if verifier_credit_amount is not None else plan)
            verifier_mission = make_business_ticket(policy, verifier_plan, verifier=True)
            verifier_ticket_id = verifier_mission.ticket_id
            verifier_worker_id = "independent-credit-verifier"
            store.admit_verifier_ticket(
                candidate.candidate_id,
                StoredTicket.from_mission(verifier_mission, replay_safe=False, max_attempts=1),
                verifier_worker_id,
            )
            lease = asyncio.run(store.try_lease(verifier_mission.ticket_id, verifier_worker_id, 30))
            if lease is None:
                raise RuntimeError("independent credit verifier ticket could not be leased")
            verified = _verify_credit(
                candidate, policy, verifier_plan, verifier_mission, lease, store, artifacts,
            )
            if (verified.status is CandidateStatus.VERIFIED
                    and not _independent_credit_session(
                        artifacts.get, candidate, verified,
                    )):
                verified = replace(
                    verified, status=CandidateStatus.BLOCKED,
                    reason=("credit effect observed, but verifier reused the hunter session "
                            "or its fresh login evidence was unavailable"),
                )
            if verified.status is CandidateStatus.BLOCKED and not verified.cleanup_verified:
                # The verifier may have changed balance before cleanup failed.
                # Preserve the resource lock until a separate recovery decision.
                asyncio.run(store.record_failure(
                    lease, FailureDisposition.INCOMPLETE, verified.reason,
                ))
                store.stop("independent credit verification cleanup is uncertain")
            else:
                baseline, proof, controls = _verification_refs(verified)
                try:
                    run_id = store.record_verification(
                        candidate.candidate_id, verifier_worker_id, verified.status,
                        baseline_artifacts=baseline, proof_artifacts=proof,
                        control_artifacts=controls, detail=verified.reason,
                        verifier_lease=lease,
                    )
                except Exception as exc:
                    # A lost commit acknowledgement must never become a report.
                    asyncio.run(store.record_failure(
                        lease, FailureDisposition.INCOMPLETE,
                        f"verification commit uncertain: {type(exc).__name__}",
                    ))
                    store.stop("independent credit verification commit is uncertain")
                    candidate_status = store.candidate_status(candidate.candidate_id)
                else:
                    candidate_status = store.candidate_status(candidate.candidate_id)
                    if verified.status is CandidateStatus.VERIFIED:
                        for digest in set(candidate.baseline_artifacts + candidate.proof_artifacts
                                          + candidate.control_artifacts + baseline + proof + controls):
                            artifacts.label(digest, reference_ids=(f"report:{candidate.candidate_id}",))
                        report = render_persisted_business_report(store, candidate, verified, run_id)
                        report_path = output / "report.md"
                        _write_private(report_path, report.encode())
        requests_used, request_limit = store.request_usage()
        final_balance = target.state.balances["alice"]
        final_claimed = "alice" in target.state.claimed_promos
        return BusinessPipelineResult(
            schema, engagement_id, mission.ticket_id, store.ticket_status(mission.ticket_id),
            candidate_status, verifier_ticket_id, report_path,
            requests_used, request_limit, final_balance, final_claimed, summary,
        )
