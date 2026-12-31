"""One bounded local JSON signup -> mail OTP -> fresh identity acquisition.

Every target request is an exact, durable ticket through a strict relay.
Receiving mail or an HTTP 200 is never interpreted as an authenticated account.
This is a controller-owned integration slice, not a generic signup crawler.
"""

from __future__ import annotations

import asyncio
import base64
from dataclasses import dataclass, field, replace
from datetime import datetime, timedelta, timezone
from decimal import Decimal
from enum import StrEnum
import fcntl
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import stat
import time
from typing import Callable
from urllib.parse import urlsplit
from uuid import NAMESPACE_URL, uuid5

from .artifacts import ArtifactStore
from .brokered_http import BrokeredAuthenticationError, BrokeredHttpAdapter, ExecutorFactory
from .contracts import EngagementPolicy, MissionTicket, TicketStatus
from .coordination import (
    DynamicCoordinator, Lease, Worker, WorkerResult, WorkerVerdict,
    safe_failure_category,
)
from .mailbox_prerequisites import (
    ChallengeKind, ChallengeRequest, ChallengeStatus, MailChallengeController,
    MailboxBlocked, ManualReason, SecretReference,
)
from .mapping import WorkflowMapper
from .http_executor import CapturedExchange
from .policy import PolicyBlocked, PolicyEnforcer, canonical_origin
from .proxied_http import ProxiedHttpExecutor
from .storage import PostgresStore, StoredTicket
from .workflow_capture import WorkflowRecorder


_EMAIL = re.compile(r"([A-Za-z0-9._-]{1,64})@([A-Za-z0-9.-]{1,253})\Z")
_ALIAS = re.compile(
    r"[A-Za-z0-9._-]{1,64}\+[a-z][a-z0-9-]{1,20}[1-3]@[A-Za-z0-9.-]{1,253}\Z"
)
_TAG = re.compile(r"[a-z][a-z0-9-]{1,20}\Z")


def _write_all(fd: int, data: bytes) -> None:
    pending = memoryview(data)
    while pending:
        written = os.write(fd, pending)
        if written < 1:
            raise OSError("private record write made no progress")
        pending = pending[written:]


def _fsync_directory(directory: Path) -> None:
    fd = os.open(directory, os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


class AccountState(StrEnum):
    AUTHENTICATED = "AUTHENTICATED"
    MANUAL_REQUIRED = "MANUAL_REQUIRED"
    BLOCKED = "BLOCKED"
    INCOMPLETE = "INCOMPLETE"


class BootstrapState(StrEnum):
    READY = "READY"
    BLOCKED = "BLOCKED"
    MANUAL_REQUIRED = "MANUAL_REQUIRED"


@dataclass(frozen=True, slots=True)
class BootstrapReadiness:
    state: BootstrapState
    reason: str
    required_artifacts: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True)
class LocalRegistrationRecipe:
    register_url: str
    verify_url: str
    login_url: str
    identity_url: str
    sender_address: str
    expected_tenant: str
    manual_gate: ManualReason | None = None

    def __post_init__(self) -> None:
        urls = (self.register_url, self.verify_url, self.login_url, self.identity_url)
        origins = {canonical_origin(url) for url in urls}
        if (len(origins) != 1 or len(set(urls)) != 4
                or any(urlsplit(url).query or urlsplit(url).fragment for url in urls)
                or _EMAIL.fullmatch(self.sender_address) is None
                or not self.expected_tenant
                or (self.manual_gate is not None
                    and not isinstance(self.manual_gate, ManualReason))):
            raise ValueError("local JSON recipe needs four exact same-origin URLs")


@dataclass(frozen=True, slots=True)
class AccountRpcContext:
    """One transient local account phase; mailbox and vault stay with the host."""

    recipe: LocalRegistrationRecipe
    phase: str
    alias: str = field(repr=False)
    otp: str = field(default="", repr=False)

    def __post_init__(self) -> None:
        if (self.phase not in {"register", "verify", "identity"}
                or not isinstance(self.recipe, LocalRegistrationRecipe)
                or self.recipe.manual_gate is not None
                or _ALIAS.fullmatch(self.alias) is None
                or (self.phase == "verify" and re.fullmatch(r"[0-9]{4,12}", self.otp) is None)
                or (self.phase != "verify" and self.otp)):
            raise ValueError("account RPC context needs one exact local phase")


def assess_account_bootstrap(
    policy: EngagementPolicy, recipe: LocalRegistrationRecipe | None,
) -> BootstrapReadiness:
    """Future CLI admission interface: unknown signup contracts stay blocked."""

    if recipe is None:
        return BootstrapReadiness(
            BootstrapState.BLOCKED, "no exact reviewed registration recipe",
            ("captured signup request/response and field contract",
             "OTP delivery and submission contract",
             "fresh login and identity read-back contract",
             "operator disposition for legal and browser challenges"),
        )
    if recipe.manual_gate is not None:
        return BootstrapReadiness(
            BootstrapState.MANUAL_REQUIRED, recipe.manual_gate.value.lower(),
            ("operator-completed browser gate and reviewed session capture",),
        )
    try:
        enforcer = PolicyEnforcer(policy)
        for url in (recipe.register_url, recipe.verify_url,
                    recipe.login_url, recipe.identity_url):
            enforcer.check_url(url)
        if (not policy.allow_mutations
                or not {"GET", "POST"}.issubset(policy.allowed_methods)
                or not {"register", "verify", "authenticate", "read"}.issubset(
                    policy.allowed_actions)):
            raise PolicyBlocked("exact registration actions or methods are not authorized")
    except PolicyBlocked:
        return BootstrapReadiness(
            BootstrapState.BLOCKED, "recipe is outside authorized policy",
            ("revised reviewed engagement policy or in-scope exact recipe",),
        )
    hostname = urlsplit(recipe.register_url).hostname or ""
    try:
        local = ipaddress.ip_address(hostname).is_loopback
    except ValueError:
        local = False
    if not local:
        return BootstrapReadiness(
            BootstrapState.BLOCKED, "live registration adapter is not implemented",
            ("reviewed target signup and OTP captures",
             "isolated live credential-broker integration",
             "target-specific login and identity read-back proof"),
        )
    return BootstrapReadiness(BootstrapState.READY, "exact local JSON recipe admitted")


@dataclass(frozen=True, slots=True)
class AccountIntent:
    persona: str
    operator_mailbox: str = field(repr=False)
    alias_tag: str
    password_ref: SecretReference | None = None
    max_accounts: int = 3

    def __post_init__(self) -> None:
        if (_EMAIL.fullmatch(self.operator_mailbox) is None
                or _TAG.fullmatch(self.alias_tag) is None
                or not self.persona or not 1 <= self.max_accounts <= 3):
            raise ValueError("account intent needs an owned mailbox and cap of 1–3")


@dataclass(frozen=True, slots=True)
class AccountAcquisitionResult:
    state: AccountState
    persona: str
    alias: str = field(repr=False)
    register_ticket_id: str | None = None
    verify_ticket_id: str | None = None
    identity_ticket_id: str | None = None
    identity_artifact_id: str | None = None
    reason: str = ""
    credential_ref: SecretReference | None = field(default=None, repr=False)


class GeneratedCredentialVault:
    """Owner-only, no-follow per-persona secrets outside the source tree."""

    def __init__(self, directory: str | Path):
        supplied = Path(directory).expanduser()
        if supplied.is_symlink():
            raise ValueError("credential directory cannot be a symlink")
        self.root = supplied.resolve()
        project_root = Path(__file__).resolve().parents[2]
        if self.root.is_relative_to(project_root) or self.root.is_symlink():
            raise ValueError("generated credentials must live outside the repository")
        self.root.mkdir(parents=True, exist_ok=True, mode=0o700)
        self.root.chmod(0o700)

    def issue(self, engagement_id: str, persona: str) -> SecretReference:
        if not engagement_id or not persona:
            raise ValueError("generated credential needs engagement and persona")
        digest = hashlib.sha256(f"{engagement_id}\0{persona}".encode()).hexdigest()
        ref = SecretReference("generated-account:" + digest)
        path = self.root / digest
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
        if hasattr(os, "O_NOFOLLOW"):
            flags |= os.O_NOFOLLOW
        try:
            fd = os.open(path, flags, 0o600)
        except FileExistsError:
            self.resolve(ref)  # Existing file must still satisfy ownership bounds.
            return ref
        try:
            os.fchmod(fd, 0o600)
            secret = secrets.token_urlsafe(32).encode("ascii")
            _write_all(fd, secret)
            os.fsync(fd)
        finally:
            os.close(fd)
        _fsync_directory(self.root)
        return ref

    def resolve(self, reference: SecretReference) -> str:
        match = re.fullmatch(r"generated-account:([0-9a-f]{64})", reference.name)
        if match is None:
            raise ValueError("credential reference is not from this vault")
        flags = os.O_RDONLY
        if hasattr(os, "O_NOFOLLOW"):
            flags |= os.O_NOFOLLOW
        fd = os.open(self.root / match.group(1), flags)
        try:
            info = os.fstat(fd)
            if (not stat.S_ISREG(info.st_mode)
                    or stat.S_IMODE(info.st_mode) != 0o600
                    or info.st_uid != os.getuid()):
                raise ValueError("credential file is not a private regular file")
            value = os.read(fd, 129)
            if len(value) != 43 or re.fullmatch(rb"[A-Za-z0-9_-]{43}", value) is None:
                raise ValueError("generated credential file is malformed")
            return value.decode("ascii")
        finally:
            os.close(fd)

    def env_binding(self, reference: SecretReference) -> dict[str, str]:
        """Controller-only handoff to a separately reviewed read-only live config."""
        value = self.resolve(reference)
        digest = reference.name.rsplit(":", 1)[-1]
        return {"CONQUER_ACCOUNT_" + digest[:24].upper(): value}


class AliasLedger:
    """Reserve plus aliases under a hard per-engagement cap, without email on disk."""

    def __init__(self, directory: str | Path):
        self.root = Path(directory)
        if self.root.is_symlink():
            raise ValueError("alias ledger directory cannot be a symlink")
        self.root.mkdir(parents=True, exist_ok=True, mode=0o700)
        self.root.chmod(0o700)

    def reserve(self, engagement_id: str, intent: AccountIntent) -> str:
        if not engagement_id or len(engagement_id) > 160:
            raise ValueError("engagement ID is invalid")
        match = _EMAIL.fullmatch(intent.operator_mailbox)
        assert match is not None
        local, domain = match.groups()
        key = hashlib.sha256(engagement_id.encode()).hexdigest()
        path = self.root / (key + ".json")
        flags = os.O_RDWR | os.O_CREAT
        if hasattr(os, "O_NOFOLLOW"):
            flags |= os.O_NOFOLLOW
        fd = os.open(path, flags, 0o600)
        try:
            os.fchmod(fd, 0o600)
            fcntl.flock(fd, fcntl.LOCK_EX)
            try:
                raw = os.read(fd, 16 * 1024 + 1)
                if len(raw) > 16 * 1024:
                    raise ValueError("alias ledger exceeds bound")
                state = json.loads(raw) if raw else {"mailbox_sha256": hashlib.sha256(
                    intent.operator_mailbox.lower().encode()).hexdigest(),
                    "tag": intent.alias_tag, "allocations": [],
                }
                if (state.get("mailbox_sha256") != hashlib.sha256(
                    intent.operator_mailbox.lower().encode()).hexdigest()
                        or state.get("tag") != intent.alias_tag
                        or not isinstance(state.get("allocations"), list)):
                    raise ValueError("alias ledger changed mailbox or tag")
                allocations = state["allocations"]
                if (len(allocations) > 3 or any(
                    not isinstance(row, dict)
                    or not isinstance(row.get("persona"), str)
                    or not isinstance(row.get("index"), int)
                    or isinstance(row.get("index"), bool)
                    or row["index"] not in {1, 2, 3}
                    for row in allocations
                ) or len({row["index"] for row in allocations}) != len(allocations)
                    or len({row["persona"] for row in allocations}) != len(allocations)):
                    raise ValueError("alias ledger allocation is malformed")
                prior = next((row for row in allocations
                              if row.get("persona") == intent.persona), None)
                if prior is not None:
                    index = prior["index"]
                else:
                    if len(allocations) >= intent.max_accounts:
                        raise ValueError("account cap reached for engagement")
                    index = len(allocations) + 1
                    allocations.append({"persona": intent.persona, "index": index})
                    data = json.dumps(state, sort_keys=True, separators=(",", ":")).encode()
                    os.lseek(fd, 0, os.SEEK_SET)
                    os.ftruncate(fd, 0)
                    _write_all(fd, data)
                    os.fsync(fd)
            finally:
                fcntl.flock(fd, fcntl.LOCK_UN)
        finally:
            os.close(fd)
        return f"{local}+{intent.alias_tag}{index}@{domain}"


class AccountProvenance:
    """Private non-secret outcome file; durable tickets carry raw provenance."""

    def __init__(self, directory: str | Path):
        self.root = Path(directory)
        if self.root.is_symlink():
            raise ValueError("account provenance directory cannot be a symlink")
        self.root.mkdir(parents=True, exist_ok=True, mode=0o700)
        self.root.chmod(0o700)
        self.path = self.root / "account-results.jsonl"

    def record(self, policy: EngagementPolicy, result: AccountAcquisitionResult) -> None:
        payload = {
            "engagement_id": policy.engagement_id, "persona": result.persona,
            "state": result.state.value,
            "alias_sha256": hashlib.sha256(result.alias.lower().encode()).hexdigest(),
            "register_ticket_id": result.register_ticket_id,
            "verify_ticket_id": result.verify_ticket_id,
            "identity_ticket_id": result.identity_ticket_id,
            "identity_artifact_id": result.identity_artifact_id,
            "credential_ref_sha256": (
                hashlib.sha256(result.credential_ref.name.encode()).hexdigest()
                if result.credential_ref is not None else None
            ),
            "reason": result.reason,
            "recorded_at": datetime.now(timezone.utc).isoformat(),
        }
        data = (json.dumps(payload, sort_keys=True, separators=(",", ":")) + "\n").encode()
        flags = os.O_WRONLY | os.O_CREAT | os.O_APPEND
        if hasattr(os, "O_NOFOLLOW"):
            flags |= os.O_NOFOLLOW
        fd = os.open(self.path, flags, 0o600)
        try:
            os.fchmod(fd, 0o600)
            fcntl.flock(fd, fcntl.LOCK_EX)
            try:
                _write_all(fd, data)
                os.fsync(fd)
            finally:
                fcntl.flock(fd, fcntl.LOCK_UN)
        finally:
            os.close(fd)


def _ticket(policy: EngagementPolicy, persona: str, url: str, phase: str,
            prerequisites: tuple[str, ...], recipe: LocalRegistrationRecipe) -> StoredTicket:
    operations = {
        "register": (("POST", recipe.register_url),),
        "verify": (("POST", recipe.verify_url),),
        "identity": (("POST", recipe.login_url), ("GET", recipe.identity_url)),
    }[phase]
    actions = ("authenticate", "read") if phase == "identity" else (phase,)
    identifier = str(uuid5(NAMESPACE_URL,
                           f"local-account-v1:{policy.engagement_id}:{persona}:{phase}:{url}"))
    mission = MissionTicket(
        engagement_id=policy.engagement_id, target_url=url, persona=persona,
        hypothesis=f"Local JSON account {phase} for authorized persona",
        permitted_tools=("proxied_http",), permitted_actions=actions,
        expected_evidence=("raw_http", "identity" if phase == "identity" else phase),
        success_criterion="Exact exchange captured with lease provenance",
        stop_criterion="Stop on scope, response, session, or budget disagreement",
        request_budget=2 if phase == "identity" else 1,
        request_allowlist=operations, prerequisites=prerequisites,
        resource_locks=(f"account:{persona}",),
        persistent_action=phase in {"register", "verify"},
        idempotency_key=identifier, ticket_id=identifier,
    )
    PolicyEnforcer(policy).check_ticket(mission)
    return StoredTicket.from_mission(mission, max_attempts=1,
                                     replay_safe=phase == "identity")


class _PhaseWorker:
    def __init__(self, policy: EngagementPolicy, recipe: LocalRegistrationRecipe,
                 artifacts: ArtifactStore, store: PostgresStore, phase: str,
                 executor_for_lease: Callable[[Lease], ExecutorFactory],
                 *, expected_ticket: StoredTicket, alias: str, password: str,
                 otp: str = "", isolated_transport: bool = False):
        self.enforcer = PolicyEnforcer(policy)
        self.recipe = recipe
        self.artifacts = artifacts
        self.store = store
        self.phase = phase
        self.executor_for_lease = executor_for_lease
        self.expected_ticket = expected_ticket
        self.alias = alias
        self.password = password
        self.otp = otp
        self.isolated_transport = isolated_transport

    async def execute(self, lease: Lease) -> WorkerResult:
        return await asyncio.to_thread(self._execute_sync, lease)

    def _execute_sync(self, lease: Lease) -> WorkerResult:
        mission = lease.ticket.mission
        expected_url = {"register": self.recipe.register_url,
                        "verify": self.recipe.verify_url,
                        "identity": self.recipe.identity_url}[self.phase]
        try:
            self.enforcer.check_ticket(mission)
            if (lease.ticket != self.expected_ticket
                    or mission.target_url != expected_url
                    or set(mission.permitted_tools) != {"proxied_http"}
                    or mission.request_allowlist != {
                        "register": (("POST", self.recipe.register_url),),
                        "verify": (("POST", self.recipe.verify_url),),
                        "identity": (("POST", self.recipe.login_url),
                                     ("GET", self.recipe.identity_url)),
                    }[self.phase]):
                raise PolicyBlocked("account ticket disagrees with exact recipe")
        except PolicyBlocked as exc:
            return WorkerResult(mission.ticket_id, WorkerVerdict.BLOCKED,
                                detail=f"Account phase blocked ({safe_failure_category(exc)})")
        sequence = 0
        def reserve(_ticket: MissionTicket, method: str, url: str, action: str) -> None:
            nonlocal sequence
            key = hashlib.sha256(
                f"{lease.lease_id}:{sequence}:{method}:{url}:{action}".encode(),
            ).hexdigest()
            sequence += 1
            self.store.reserve_requests(lease, 1, key)

        def register_artifact(digest: str, size: int) -> None:
            objects = getattr(self.artifacts, "objects", None)
            location = objects / digest if objects is not None else self.artifacts.root / digest
            self.store.record_artifact(digest, size, "application/json", str(location),
                                       True, producer_lease=lease)

        recorder = WorkflowRecorder(
            self.artifacts, WorkflowMapper(), register_artifact,
            lambda row: self.store.record_workflow_capture(lease, row),
        )
        evidence: list[str] = []
        def capture(action: str, exchange) -> None:
            redacted = self._redact_exchange(exchange, action, mission.persona)
            mapped = recorder.record(
                redacted, persona_id=mission.persona,
                tenant_id=self.recipe.expected_tenant,
                session_id="account-" + lease.lease_id,
                action_id=action, source="brokered_http",
            )
            evidence.append(mapped.evidence_hash)

        try:
            supplied_factory = self.executor_for_lease(lease)
            def strict_factory(enforcer, reserve_request, guard):
                executor = supplied_factory(enforcer, reserve_request, guard)
                if self.isolated_transport:
                    # Loaded only inside the isolated worker. The local
                    # controller path retains its exact strict-proxy check.
                    from .isolated_rpc_worker import ReservedRelayExecutor
                    if not isinstance(executor, ReservedRelayExecutor):
                        raise PolicyBlocked("account step requires isolated RPC grants")
                elif (not isinstance(executor, ProxiedHttpExecutor)
                      or not executor.proxy.requires_grant):
                    raise PolicyBlocked("account step requires the strict grant relay")
                return executor
            if self.phase == "identity":
                adapter = BrokeredHttpAdapter(
                    self.enforcer.policy, reserve_request=reserve,
                    executor_factory=strict_factory,
                )
                login = adapter.authenticate(
                    mission, session_id="account-" + lease.lease_id,
                    expected_tenant=self.recipe.expected_tenant,
                    password=self.password, login_url=self.recipe.login_url,
                    identity_url=self.recipe.identity_url,
                )
                capture("fresh_login", login.login_exchange)
                capture("fresh_identity_readback", login.identity_exchange)
                adapter.close_session(login.key)
                return WorkerResult(mission.ticket_id, WorkerVerdict.OBSERVED,
                                    tuple(evidence), detail="Fresh authenticated identity read-back captured")
            def no_credential(_ticket, headers, _url):
                if any(name.lower() in {"authorization", "cookie"} for name in headers):
                    raise PolicyBlocked("registration and OTP steps cannot carry a session credential")
            executor = strict_factory(self.enforcer, reserve, no_credential)
            if self.phase == "register":
                payload = {"username": mission.persona,
                           "email": self.alias, "password": self.password}
                url, action = self.recipe.register_url, "register"
            else:
                payload = {"email": self.alias, "code": self.otp}
                url, action = self.recipe.verify_url, "verify"
            exchange = executor.request(
                mission, method="POST", url=url, action=action,
                headers={"Content-Type": "application/json"},
                body=json.dumps(payload, separators=(",", ":")).encode(),
            )
            capture(action, exchange)
            try:
                body = json.loads(exchange.response_body)
            except (UnicodeDecodeError, json.JSONDecodeError):
                body = None
            expected = ({"registration": "pending_verification", "user": mission.persona}
                        if self.phase == "register" else
                        {"verification": "accepted", "user": mission.persona})
            status = 201 if self.phase == "register" else 200
            if (exchange.status != status or not isinstance(body, dict)
                    or any(body.get(key) != value for key, value in expected.items())):
                return WorkerResult(mission.ticket_id, WorkerVerdict.BLOCKED,
                                    tuple(evidence), detail=f"{action} response did not confirm expected local step")
            return WorkerResult(mission.ticket_id, WorkerVerdict.OBSERVED,
                                tuple(evidence), detail=f"{action} exchange observed; session not yet established")
        except BrokeredAuthenticationError as exc:
            for exchange in exc.exchanges:
                capture("identity_auth_failed", exchange)
            verdict = WorkerVerdict.INCOMPLETE if exc.transport_uncertain else WorkerVerdict.BLOCKED
            return WorkerResult(mission.ticket_id, verdict, tuple(evidence),
                                detail="Fresh account authentication failed")
        except (PolicyBlocked, OSError, TimeoutError) as exc:
            return WorkerResult(mission.ticket_id, WorkerVerdict.BLOCKED,
                                tuple(evidence), detail=f"Account phase blocked: {type(exc).__name__}")

    def _redact_exchange(self, exchange: CapturedExchange, action: str,
                         persona: str) -> CapturedExchange:
        def masked(headers: tuple[tuple[str, str], ...]) -> tuple[tuple[str, str], ...]:
            return tuple((name, "[REDACTED]") for name, _value in headers)

        response_body = b"[REDACTED]" if exchange.response_body else b""
        if action == "fresh_identity_readback" and exchange.status == 200:
            try:
                body = json.loads(exchange.response_body)
                if (isinstance(body, dict) and body.get("user") == persona
                        and body.get("tenant") == self.recipe.expected_tenant):
                    response_body = json.dumps({
                        "user": body["user"], "tenant": body["tenant"],
                    }, sort_keys=True).encode()
            except (UnicodeDecodeError, json.JSONDecodeError):
                pass
        return replace(
            exchange, request_headers=masked(exchange.request_headers),
            request_body=b"[REDACTED]" if exchange.request_body else b"",
            response_headers=masked(exchange.response_headers),
            response_body=response_body,
        )


@dataclass(frozen=True, slots=True)
class _SelectedAccountTicketStore:
    """Keep one account phase from leasing another persona's ready ticket."""

    store: PostgresStore
    ticket_id: str

    async def list_ready(self):
        return tuple(ticket for ticket in await self.store.list_ready()
                     if ticket.id == self.ticket_id)

    async def list_unfinished(self):
        return tuple(ticket_id for ticket_id in await self.store.list_unfinished()
                     if ticket_id == self.ticket_id)

    def __getattr__(self, name: str):
        return getattr(self.store, name)


class LocalAccountAcquisition:
    """Controller sequence for one explicit local JSON registration recipe."""

    def __init__(self, policy: EngagementPolicy, recipe: LocalRegistrationRecipe,
                 store: PostgresStore, artifacts: ArtifactStore,
                 mailbox: MailChallengeController, aliases: AliasLedger,
                 provenance: AccountProvenance, credentials: GeneratedCredentialVault,
                 resolve_secret: Callable[[SecretReference], str],
                 executor_for_lease: Callable[[Lease], ExecutorFactory] | None = None,
                 *, sleep: Callable[[float], None] = time.sleep,
                 isolated_phase_worker: Callable[[StoredTicket, AccountRpcContext, str], Worker] | None = None):
        self.policy = policy
        self.recipe = recipe
        self.store = store
        self.artifacts = artifacts
        self.mailbox = mailbox
        self.aliases = aliases
        self.provenance = provenance
        self.credentials = credentials
        self.resolve_secret = resolve_secret
        self.executor_for_lease = executor_for_lease
        self.isolated_phase_worker = isolated_phase_worker
        self.sleep = sleep

    def _phase_worker(self, ticket: StoredTicket, phase: str, alias: str,
                      password: str, otp: str = "") -> Worker:
        context = AccountRpcContext(self.recipe, phase, alias, otp)
        if self.isolated_phase_worker is not None:
            return self.isolated_phase_worker(ticket, context, password)
        if self.executor_for_lease is None:
            raise ValueError("account phase has no strict executor")
        return _PhaseWorker(
            self.policy, self.recipe, self.artifacts, self.store, phase,
            self.executor_for_lease, expected_ticket=ticket, alias=alias,
            password=password, otp=otp,
        )

    def _accepted_ref(self, ticket_id: str, action: str) -> str | None:
        try:
            snapshot = self.store.planning_snapshot((ticket_id,), limit=50)
        except KeyError:
            return None
        if snapshot.tickets[0].status is not TicketStatus.OBSERVED:
            return None
        refs = set(snapshot.tickets[0].result_evidence_ids)
        matches = [row.evidence_hash for row in snapshot.captures
                   if row.action_id == action and row.evidence_hash in refs]
        return matches[0] if len(matches) == 1 else None

    def _status(self, ticket_id: str) -> TicketStatus | None:
        try:
            return self.store.ticket_status(ticket_id)
        except KeyError:
            return None

    def _accepted_identity_ref(self, ticket_id: str, persona: str) -> str | None:
        ref = self._accepted_ref(ticket_id, "fresh_identity_readback")
        if ref is None:
            return None
        try:
            captured = json.loads(self.artifacts.get(ref))
            body = json.loads(base64.b64decode(captured["response_body_b64"], validate=True))
            if (captured["method"] != "GET"
                    or captured["url"] != self.recipe.identity_url
                    or captured["status"] != 200
                    or body != {"user": persona, "tenant": self.recipe.expected_tenant}):
                return None
        except (KeyError, OSError, TypeError, ValueError):
            return None
        return ref

    def _run_ticket(self, ticket: StoredTicket, worker: Worker,
                    source_ticket: str | None = None, source_ref: str | None = None,
                    *, already_admitted: bool = False) -> None:
        if not already_admitted:
            if source_ticket is None:
                self.store.admit_ticket(ticket)
            else:
                assert source_ref is not None
                self.store.admit_evidence_derived_ticket(
                    ticket, {source_ticket: (source_ref,)},
                )
        if self.store.ticket_status(ticket.id) is not TicketStatus.READY:
            return
        asyncio.run(DynamicCoordinator(
            _SelectedAccountTicketStore(self.store, ticket.id), worker,
            owner="local-account-acquisition", max_workers=1,
            max_spend_usd=Decimal("0"), lease_seconds=60,
            heartbeat_interval_seconds=5, deadline_seconds=20,
            max_processed_tickets=1,
        ).run_until_idle())

    def acquire(self, intent: AccountIntent) -> AccountAcquisitionResult:
        readiness = assess_account_bootstrap(self.policy, self.recipe)
        if readiness.state is BootstrapState.BLOCKED:
            raise PolicyBlocked(readiness.reason)
        if intent.persona not in self.policy.allowed_personas:
            raise PolicyBlocked("account persona is outside engagement scope")
        if not self.policy.allow_mutations or not {"register", "verify", "authenticate", "read"}.issubset(
            self.policy.allowed_actions
        ):
            raise PolicyBlocked("registration and verification need explicit policy actions")
        enforcer = PolicyEnforcer(self.policy)
        enforcer.check_window()
        for url in (self.recipe.register_url, self.recipe.verify_url,
                    self.recipe.login_url, self.recipe.identity_url):
            enforcer.check_url(url)
        alias = self.aliases.reserve(self.policy.engagement_id, intent)

        def challenge(issued_at: datetime) -> ChallengeRequest:
            return ChallengeRequest(
                challenge_id=str(uuid5(NAMESPACE_URL,
                                       f"account-mail:{self.policy.engagement_id}:{intent.persona}")),
                engagement_id=self.policy.engagement_id, persona=intent.persona,
                expected_recipient=alias,
                allowed_sender_addresses=(self.recipe.sender_address,),
                allowed_sender_domains=(self.recipe.sender_address.rsplit("@", 1)[1],),
                action_origin=canonical_origin(self.recipe.verify_url),
                action_path_prefixes=(urlsplit(self.recipe.verify_url).path,),
                kind=ChallengeKind.OTP, issued_at=issued_at,
            )

        def finish(state: AccountState, reason: str, reg=None, verify=None,
                   identity=None, identity_ref=None,
                   credential_ref=None) -> AccountAcquisitionResult:
            result = AccountAcquisitionResult(state, intent.persona, alias,
                                              reg, verify, identity, identity_ref,
                                              reason, credential_ref)
            self.provenance.record(self.policy, result)
            return result

        if self.recipe.manual_gate is not None:
            self.mailbox.require_manual(challenge(datetime.now(timezone.utc)),
                                        self.recipe.manual_gate)
            return finish(AccountState.MANUAL_REQUIRED,
                          self.recipe.manual_gate.value.lower())
        credential_ref = intent.password_ref
        try:
            credential_ref = credential_ref or self.credentials.issue(
                self.policy.engagement_id, intent.persona,
            )
            password = (self.credentials.resolve(credential_ref)
                        if intent.password_ref is None else self.resolve_secret(credential_ref))
        except Exception:
            return finish(AccountState.INCOMPLETE, "credential_unavailable",
                          credential_ref=credential_ref)
        if not isinstance(password, str) or not password:
            return finish(AccountState.INCOMPLETE, "credential_unavailable",
                          credential_ref=credential_ref)
        # Reconcile expired leases before reading phase status. PostgreSQL
        # releases replay-safe identity work but quarantines uncertain
        # registration or OTP mutations; this call dispatches no ticket.
        asyncio.run(self.store.list_ready())
        reg = _ticket(self.policy, intent.persona, self.recipe.register_url,
                      "register", (), self.recipe)
        self._run_ticket(reg, self._phase_worker(reg, "register", alias, password))
        reg_ref = self._accepted_ref(reg.id, "register")
        if reg_ref is None:
            status = self._status(reg.id)
            uncertain = status in {TicketStatus.READY, TicketStatus.LEASED,
                                   TicketStatus.OBSERVED, TicketStatus.INCOMPLETE}
            return finish(AccountState.INCOMPLETE if uncertain else AccountState.BLOCKED,
                          "registration_uncertain" if uncertain else "registration_not_observed",
                          reg.id,
                          credential_ref=credential_ref)
        try:
            admitted_at = self.store.ticket_admitted_at(reg.id)
        except ValueError:
            return finish(AccountState.INCOMPLETE, "registration_admission_unavailable",
                          reg.id, credential_ref=credential_ref)
        verify = _ticket(self.policy, intent.persona, self.recipe.verify_url,
                         "verify", (reg.id,), self.recipe)
        verify_ref = self._accepted_ref(verify.id, "verify")
        if verify_ref is None:
            status = self._status(verify.id)
            if status not in {None, TicketStatus.READY}:
                uncertain = status in {TicketStatus.LEASED, TicketStatus.OBSERVED,
                                       TicketStatus.INCOMPLETE}
                return finish(AccountState.INCOMPLETE if uncertain else AccountState.BLOCKED,
                              "verification_uncertain" if uncertain else "verification_not_observed",
                              reg.id, verify.id, credential_ref=credential_ref)
            request = challenge(admitted_at)
            if self.mailbox.now() > (
                request.issued_at + timedelta(seconds=request.max_age_seconds)
            ):
                return finish(AccountState.INCOMPLETE, "mail_challenge_window_expired",
                              reg.id, credential_ref=credential_ref)
            try:
                receipt = self.mailbox.collect(request)
                for _ in range(request.max_polls - 1):
                    if receipt.status is not ChallengeStatus.NOT_FOUND:
                        break
                    self.sleep(request.min_poll_interval_seconds)
                    receipt = self.mailbox.collect(request)
            except MailboxBlocked:
                return finish(AccountState.INCOMPLETE, "mail_read_blocked", reg.id,
                              credential_ref=credential_ref)
            if receipt.status is not ChallengeStatus.READY:
                return finish(AccountState.INCOMPLETE,
                              "mail_" + receipt.status.value.lower(), reg.id,
                              credential_ref=credential_ref)
            # Recheck the immutable source even when a prior process admitted
            # the READY ticket before crashing. An existing ticket ID alone is
            # not evidence that its registration basis still agrees.
            self.store.admit_evidence_derived_ticket(verify, {reg.id: (reg_ref,)})
            otp = self.mailbox.consume_for_controller(
                receipt, engagement_id=self.policy.engagement_id,
                persona=intent.persona, kind=ChallengeKind.OTP,
            )
            self._run_ticket(
                verify, self._phase_worker(verify, "verify", alias, password, otp),
                already_admitted=True,
            )
            verify_ref = self._accepted_ref(verify.id, "verify")
        if verify_ref is None:
            status = self._status(verify.id)
            uncertain = status in {TicketStatus.READY, TicketStatus.LEASED,
                                   TicketStatus.OBSERVED, TicketStatus.INCOMPLETE}
            return finish(AccountState.INCOMPLETE if uncertain else AccountState.BLOCKED,
                          "verification_uncertain" if uncertain else "verification_not_observed",
                          reg.id, verify.id, credential_ref=credential_ref)
        identity = _ticket(self.policy, intent.persona, self.recipe.identity_url,
                           "identity", (verify.id,), self.recipe)
        identity_ref = self._accepted_identity_ref(identity.id, intent.persona)
        if identity_ref is None and self._status(identity.id) in {None, TicketStatus.READY}:
            self._run_ticket(
                identity, self._phase_worker(identity, "identity", alias, password),
                verify.id, verify_ref,
            )
            identity_ref = self._accepted_identity_ref(identity.id, intent.persona)
        if identity_ref is None:
            status = self._status(identity.id)
            uncertain = status in {TicketStatus.READY, TicketStatus.LEASED,
                                   TicketStatus.OBSERVED, TicketStatus.INCOMPLETE}
            return finish(AccountState.INCOMPLETE if uncertain else AccountState.BLOCKED,
                          "identity_evidence_unavailable" if status is TicketStatus.OBSERVED
                          else "identity_readback_not_observed",
                          reg.id, verify.id, identity.id,
                          credential_ref=credential_ref)
        return finish(AccountState.AUTHENTICATED, "fresh_identity_readback",
                      reg.id, verify.id, identity.id, identity_ref,
                      credential_ref=credential_ref)
