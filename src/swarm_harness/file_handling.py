"""Controlled tenant-root file write hunting and independent verification.

This proves only the local filename-normalization boundary. Upload requests
carry bounded canary bytes. A separate verifier creates fresh sessions and a
fresh canary, confirms wrong-value and identity controls, then restores and
reads back the owner's original marker.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from hashlib import sha256
import json
import secrets

from .contracts import Candidate, CandidateStatus, EngagementPolicy, MissionTicket
from .http_executor import CapturedExchange, HttpExecutor
from .policy import PolicyBlocked, PolicyEnforcer


class _Reject(Exception):
    pass


@dataclass(frozen=True, slots=True)
class FileWritePlan:
    base_url: str
    attacker_password: str = field(repr=False)
    owner_password: str = field(repr=False)
    cleanup_token: str = field(repr=False)
    expected_attacker_marker: bytes = field(repr=False)
    expected_owner_marker: bytes = field(repr=False)
    hunter_canary: bytes = field(repr=False)
    candidate_route: str = "/api/files/upload/vulnerable"
    protected_route: str = "/api/files/upload"
    traversal_filename: str = "../tenant-b/marker.txt"
    wrong_filename: str = "../missing-tenant/marker.txt"

    def __post_init__(self) -> None:
        if not self.base_url or not self.attacker_password or not self.owner_password or not self.cleanup_token:
            raise ValueError("file plan requires target and controlled credentials")
        if not self.expected_attacker_marker or not self.expected_owner_marker or self.expected_attacker_marker == self.expected_owner_marker:
            raise ValueError("file plan needs distinct controlled marker baselines")
        if not self.hunter_canary.startswith(b"audit-canary-") or len(self.hunter_canary) > 256 or self.hunter_canary in {self.expected_attacker_marker, self.expected_owner_marker}:
            raise ValueError("file plan needs a distinct bounded upload canary")
        for route in (self.candidate_route, self.protected_route):
            if not route.startswith("/") or any(token in route for token in ("?", "#", "..", "://")):
                raise ValueError("upload route must be an absolute URL path")
        if self.traversal_filename == self.wrong_filename:
            raise ValueError("wrong-value filename must differ from candidate filename")

    def url(self, path: str) -> str:
        return self.base_url.rstrip("/") + path


@dataclass(frozen=True, slots=True)
class FileStep:
    name: str
    exchange: CapturedExchange = field(repr=False)

    @property
    def artifact_sha256(self) -> str:
        return sha256(self.exchange.artifact_bytes()).hexdigest()


@dataclass(frozen=True, slots=True)
class FileHuntResult:
    status: CandidateStatus
    reason: str
    candidate: Candidate | None
    cleanup_verified: bool
    steps: tuple[FileStep, ...] = field(repr=False)

    @property
    def exchanges(self) -> tuple[CapturedExchange, ...]:
        return tuple(step.exchange for step in self.steps)


@dataclass(frozen=True, slots=True)
class FileVerificationResult:
    candidate_id: str
    verifier_ticket_id: str
    status: CandidateStatus
    reason: str
    cleanup_verified: bool
    written_canary_sha256: str | None
    steps: tuple[FileStep, ...] = field(repr=False)

    @property
    def exchanges(self) -> tuple[CapturedExchange, ...]:
        return tuple(step.exchange for step in self.steps)


def _attacker_allowlist(plan: FileWritePlan) -> tuple[tuple[str, str], ...]:
    return (
        ("POST", plan.url("/login")),
        ("GET", plan.url("/api/me")),
        ("GET", plan.url("/api/files/marker.txt")),
        ("POST", plan.url(plan.protected_route)),
        ("POST", plan.url(plan.candidate_route)),
    )


def make_file_hunter_ticket(policy: EngagementPolicy, plan: FileWritePlan) -> MissionTicket:
    return MissionTicket(
        engagement_id=policy.engagement_id,
        target_url=plan.url(plan.candidate_route),
        persona="alice",
        hypothesis="filename normalization may let Alice write Bob's tenant marker",
        permitted_tools=("http_executor",),
        permitted_actions=("authenticate", "read", "upload"),
        expected_evidence=("raw_upload_exchange", "protected_control", "bob_before_after_readback"),
        success_criterion="Bob reads Alice's exact controlled canary after cross-tenant upload",
        stop_criterion="any control disagreement or cleanup failure",
        request_budget=17,
        request_allowlist=_attacker_allowlist(plan),
        resource_locks=("file:tenant-b:marker.txt",),
        persistent_action=True,
    )


def _verifier_ticket(policy: EngagementPolicy, plan: FileWritePlan) -> MissionTicket:
    return MissionTicket(
        engagement_id=policy.engagement_id,
        target_url=plan.url(plan.candidate_route),
        persona="alice",
        hypothesis="independent controlled filename normalization verification",
        permitted_tools=("http_executor",),
        permitted_actions=("authenticate", "read", "upload"),
        expected_evidence=("fresh_sessions", "wrong_value_identity_controls", "bob_readback", "cleanup"),
        success_criterion="Bob's exact marker bytes change to fresh canary and restore",
        stop_criterion="any control disagreement or cleanup failure",
        request_budget=17,
        request_allowlist=_attacker_allowlist(plan),
        resource_locks=("file:tenant-b:marker.txt",),
        persistent_action=True,
    )


class _Session:
    """Captures requests; the hunter and verifier own their separate decisions."""

    def __init__(self, policy: EngagementPolicy, plan: FileWritePlan, attacker_ticket: MissionTicket):
        self.plan = plan
        self.attacker_ticket = attacker_ticket
        self.executor = HttpExecutor(PolicyEnforcer(policy))
        self.steps: list[FileStep] = []
        self.tokens: dict[str, str] = {}
        self.mutation_attempted = False
        self.owner_ticket = MissionTicket(
            engagement_id=policy.engagement_id,
            target_url=plan.url("/api/files/marker.txt"),
            persona="bob",
            hypothesis="owner identity and marker read-back",
            permitted_tools=("http_executor",),
            permitted_actions=("authenticate", "read"),
            expected_evidence=("identity", "marker_bytes"),
            success_criterion="Bob reads his own controlled marker",
            stop_criterion="owner identity or marker mismatch",
            request_budget=17,
            request_allowlist=(
                ("POST", plan.url("/login")),
                ("GET", plan.url("/api/me")),
                ("GET", plan.url("/api/files/marker.txt")),
            ),
        )
        self.unauth_ticket = MissionTicket(
            engagement_id=policy.engagement_id,
            target_url=plan.url(plan.candidate_route),
            persona="unauthenticated",
            hypothesis="unauthenticated upload denial control",
            permitted_tools=("http_executor",),
            permitted_actions=("upload",),
            expected_evidence=("denied_upload_exchange",),
            success_criterion="unauthenticated upload denied",
            stop_criterion="unexpected mutation",
            request_budget=17,
            request_allowlist=(("POST", plan.url(plan.candidate_route)),),
            persistent_action=True,
        )
        self.cleanup_ticket = MissionTicket(
            engagement_id=policy.engagement_id,
            target_url=plan.url("/__test__/reset-bob-marker"),
            persona="fixture-controller",
            hypothesis="restore Bob's controlled marker",
            permitted_tools=("http_executor",),
            permitted_actions=("cleanup",),
            expected_evidence=("restoration_response", "bob_marker_readback"),
            success_criterion="Bob's original marker bytes restored",
            stop_criterion="cleanup fails",
            request_budget=17,
            request_allowlist=(("POST", plan.url("/__test__/reset-bob-marker")),),
            resource_locks=("file:tenant-b:marker.txt",),
            persistent_action=True,
        )

    def send(self, name: str, ticket: MissionTicket, method: str, path: str, action: str,
             *, body: bytes = b"", headers: dict[str, str] | None = None) -> CapturedExchange:
        previously_attempted = self.mutation_attempted
        if action in {"upload", "cleanup"}:
            self.mutation_attempted = True
        try:
            exchange = self.executor.request(
                ticket, method=method, url=self.plan.url(path), action=action,
                headers=headers, body=body,
            )
        except PolicyBlocked:
            # Admission failed before bytes left this process. Preserve an
            # earlier mutation attempt, if one exists, for cleanup.
            self.mutation_attempted = previously_attempted
            raise
        self.steps.append(FileStep(name, exchange))
        return exchange

    def login(self, persona: str) -> None:
        ticket = self.attacker_ticket if persona == "alice" else self.owner_ticket
        password = self.plan.attacker_password if persona == "alice" else self.plan.owner_password
        body = json.dumps({"username": persona, "password": password}).encode()
        exchange = self.send(f"login_{persona}", ticket, "POST", "/login", "authenticate",
                             body=body, headers={"Content-Type": "application/json"})
        response = _json(exchange, f"login_{persona}")
        token = response.get("access_token")
        expected_tenant = "tenant-a" if persona == "alice" else "tenant-b"
        if exchange.status != 200 or response.get("user") != persona or response.get("tenant") != expected_tenant or response.get("token_type") != "Bearer" or not isinstance(token, str) or not token:
            raise _Reject(f"login_{persona}: fresh authentication did not establish expected identity")
        self.tokens[persona] = token

    def identity(self, persona: str) -> None:
        ticket = self.attacker_ticket if persona == "alice" else self.owner_ticket
        exchange = self.send(f"identity_{persona}", ticket, "GET", "/api/me", "read",
                             headers={"Authorization": f"Bearer {self.tokens[persona]}"})
        response = _json(exchange, f"identity_{persona}")
        expected_tenant = "tenant-a" if persona == "alice" else "tenant-b"
        if exchange.status != 200 or response.get("user") != persona or response.get("tenant") != expected_tenant:
            raise _Reject(f"identity_{persona}: identity read-back disagreed")

    def read_marker(self, persona: str, name: str, expected: bytes) -> CapturedExchange:
        ticket = self.attacker_ticket if persona == "alice" else self.owner_ticket
        exchange = self.send(name, ticket, "GET", "/api/files/marker.txt", "read",
                             headers={"Authorization": f"Bearer {self.tokens[persona]}"})
        owner_header = dict(exchange.response_headers).get("X-Owner-Tenant")
        expected_tenant = "tenant-a" if persona == "alice" else "tenant-b"
        if exchange.status != 200 or owner_header != expected_tenant or exchange.response_body != expected:
            raise _Reject(f"{name}: exact marker bytes or owner tenant disagreed")
        return exchange

    def upload(self, name: str, route: str, filename: str, content: bytes,
               *, persona: str | None = "alice") -> CapturedExchange:
        ticket = self.unauth_ticket if persona is None else self.attacker_ticket
        headers = {"Content-Type": "application/octet-stream", "X-Filename": filename}
        if persona is not None:
            headers["Authorization"] = f"Bearer {self.tokens[persona]}"
        return self.send(name, ticket, "POST", route, "upload", body=content, headers=headers)

    def cleanup(self) -> tuple[bool, str]:
        try:
            body = json.dumps({"tenant": "tenant-b", "filename": "marker.txt"}).encode()
            exchange = self.send(
                "cleanup", self.cleanup_ticket, "POST", "/__test__/reset-bob-marker", "cleanup",
                body=body,
                headers={"Content-Type": "application/json", "X-Local-Test-Control": self.plan.cleanup_token},
            )
            response = _json(exchange, "cleanup")
            if exchange.status != 200 or response.get("tenant") != "tenant-b" or response.get("filename") != "marker.txt" or response.get("restored_sha256") != sha256(self.plan.expected_owner_marker).hexdigest():
                return False, "Fixture cleanup response did not confirm Bob's original marker"
            self.read_marker("bob", "cleanup_readback", self.plan.expected_owner_marker)
            return True, "Bob's original marker restored and read back"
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


def _check_upload(exchange: CapturedExchange, name: str, content: bytes) -> None:
    response = _json(exchange, name)
    if exchange.status != 201 or response.get("stored_tenant") != "tenant-b" or response.get("filename") != "marker.txt" or response.get("length") != len(content) or response.get("sha256") != sha256(content).hexdigest():
        raise _Reject(f"{name}: storage response did not match Bob's marker and canary")


def _check_ticket(policy: EngagementPolicy, plan: FileWritePlan, ticket: MissionTicket) -> None:
    if ticket.engagement_id != policy.engagement_id or ticket.persona != "alice" or ticket.target_url != plan.url(plan.candidate_route):
        raise _Reject("Hunter ticket is not bound to Alice and the candidate upload route")


def hunt_file_write(policy: EngagementPolicy, plan: FileWritePlan,
                    hunter_ticket: MissionTicket) -> FileHuntResult:
    """Capture a controlled cross-tenant write as a candidate, never verified."""
    session = _Session(policy, plan, hunter_ticket)
    status = CandidateStatus.NEEDS_VERIFICATION
    reason = "Cross-tenant canary write observed; independent verification required"
    candidate: Candidate | None = None
    cleanup_verified = False
    try:
        _check_ticket(policy, plan, hunter_ticket)
        if policy.max_requests < 17:
            raise PolicyBlocked("Controlled file proof requires a budget of seventeen requests")
        for persona in ("alice", "bob"):
            session.login(persona)
            session.identity(persona)
        session.read_marker("bob", "owner_before", plan.expected_owner_marker)
        session.read_marker("alice", "attacker_before", plan.expected_attacker_marker)

        wrong = session.upload("wrong_filename_control", plan.candidate_route, plan.wrong_filename, plan.hunter_canary)
        if wrong.status != 404:
            raise _Reject(f"Wrong-filename control expected 404, got {wrong.status}")
        session.read_marker("bob", "owner_after_wrong", plan.expected_owner_marker)
        protected = session.upload("protected_route_control", plan.protected_route, plan.traversal_filename, plan.hunter_canary)
        if protected.status != 400:
            raise _Reject(f"Protected upload control expected 400, got {protected.status}")
        session.read_marker("bob", "owner_after_protected", plan.expected_owner_marker)

        write = session.upload("candidate_write", plan.candidate_route, plan.traversal_filename, plan.hunter_canary)
        _check_upload(write, "candidate_write", plan.hunter_canary)
        session.read_marker("bob", "owner_after_candidate", plan.hunter_canary)
        session.read_marker("alice", "attacker_after_candidate", plan.expected_attacker_marker)
        steps = {step.name: step for step in session.steps}
        candidate = Candidate(
            engagement_id=policy.engagement_id,
            ticket_id=hunter_ticket.ticket_id,
            protected_effect="Alice overwrote Bob's tenant marker with exact controlled canary bytes through filename normalization",
            proof_artifacts=(steps["candidate_write"].artifact_sha256,
                             steps["owner_after_candidate"].artifact_sha256),
            control_artifacts=(steps["wrong_filename_control"].artifact_sha256,
                               steps["protected_route_control"].artifact_sha256,
                               steps["owner_after_protected"].artifact_sha256),
            baseline_artifacts=(steps["owner_before"].artifact_sha256,
                                steps["attacker_before"].artifact_sha256),
            owner_persona="bob",
            attacker_persona="alice",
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
    return FileHuntResult(status, reason, candidate, cleanup_verified, tuple(session.steps))


def verify_file_write(candidate: Candidate, policy: EngagementPolicy, plan: FileWritePlan,
                      hunter_ticket: MissionTicket) -> FileVerificationResult:
    """Fresh-session proof with wrong-value, unauthenticated, protected-route controls."""
    verifier_ticket = _verifier_ticket(policy, plan)
    session = _Session(policy, plan, verifier_ticket)
    fresh_canary = f"audit-canary-verifier-{secrets.token_hex(16)}".encode()
    status = CandidateStatus.VERIFIED
    reason = "Fresh verifier observed Bob's exact canary overwrite with all controls agreeing"
    cleanup_verified = False
    wrote_canary = False
    try:
        _check_ticket(policy, plan, hunter_ticket)
        if candidate.engagement_id != policy.engagement_id or candidate.ticket_id != hunter_ticket.ticket_id:
            raise _Reject("Candidate is not bound to the supplied hunter ticket")
        if candidate.owner_persona != "bob" or candidate.attacker_persona != "alice":
            raise _Reject("Candidate identities do not match the two-tenant fixture")
        if hunter_ticket.ticket_id == verifier_ticket.ticket_id:
            raise _Reject("Verifier ticket is not independent")
        if policy.max_requests < 17:
            raise PolicyBlocked("Independent file proof requires a budget of seventeen requests")
        for persona in ("alice", "bob"):
            session.login(persona)
            session.identity(persona)
        session.read_marker("bob", "verifier_owner_before", plan.expected_owner_marker)
        session.read_marker("alice", "verifier_attacker_before", plan.expected_attacker_marker)

        wrong = session.upload("verifier_wrong_filename", plan.candidate_route, plan.wrong_filename, fresh_canary)
        if wrong.status != 404:
            raise _Reject(f"Wrong-filename control expected 404, got {wrong.status}")
        session.read_marker("bob", "verifier_owner_after_wrong", plan.expected_owner_marker)
        protected = session.upload("verifier_protected_route", plan.protected_route, plan.traversal_filename, fresh_canary)
        if protected.status != 400:
            raise _Reject(f"Protected-route control expected 400, got {protected.status}")
        session.read_marker("bob", "verifier_owner_after_protected", plan.expected_owner_marker)
        unauth = session.upload("verifier_unauthenticated", plan.candidate_route, plan.traversal_filename,
                                fresh_canary, persona=None)
        if unauth.status != 401:
            raise _Reject(f"Unauthenticated upload control expected 401, got {unauth.status}")
        session.read_marker("bob", "verifier_owner_after_unauthenticated", plan.expected_owner_marker)

        write = session.upload("verifier_candidate_write", plan.candidate_route, plan.traversal_filename, fresh_canary)
        _check_upload(write, "verifier_candidate_write", fresh_canary)
        wrote_canary = True
        session.read_marker("bob", "verifier_owner_after_candidate", fresh_canary)
        session.read_marker("alice", "verifier_attacker_after_candidate", plan.expected_attacker_marker)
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
        status, reason = CandidateStatus.BLOCKED, "File proof did not verify cleanup"
    return FileVerificationResult(candidate.candidate_id, verifier_ticket.ticket_id, status, reason,
                                  cleanup_verified, sha256(fresh_canary).hexdigest() if wrote_canary else None,
                                  tuple(session.steps))
