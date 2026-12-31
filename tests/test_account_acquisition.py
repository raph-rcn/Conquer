"""Local-only registration, OTP, and fresh identity through strict relay."""

from __future__ import annotations

import asyncio
from contextlib import contextmanager
from dataclasses import replace
from datetime import datetime, timedelta, timezone
from email.message import EmailMessage
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import stat
from threading import Thread
from uuid import uuid4

import psycopg
from psycopg import sql
import pytest

from swarm_harness.account_acquisition import (
    AccountIntent, AccountProvenance, AccountState, AliasLedger,
    BootstrapState, GeneratedCredentialVault, LocalAccountAcquisition,
    LocalRegistrationRecipe, _PhaseWorker, _ticket, assess_account_bootstrap,
)
from swarm_harness.artifacts import ArtifactStore
from swarm_harness.contracts import EngagementPolicy, TicketStatus
from swarm_harness.coordination import Lease, WorkerVerdict
from swarm_harness.egress_proxy import EgressLimits, start_egress_proxy
from swarm_harness.mailbox_prerequisites import (
    JsonlMailboxAudit, MailboxMessage, MailChallengeController,
    ManualReason, SecretReference,
)
from swarm_harness.proxied_http import ProxiedHttpExecutor
from swarm_harness.policy import PolicyBlocked, PolicyEnforcer
from swarm_harness.secure_artifacts import SecureArtifactStore
from swarm_harness.storage import PostgresStore, migrate


class FakeMailbox:
    def __init__(self) -> None:
        self.messages: list[MailboxMessage] = []

    def fetch_recent(self, since, limit):
        return tuple(self.messages[-limit:])

    def deliver(self, alias: str, code: str) -> None:
        msg = EmailMessage()
        msg["From"] = "Local verification <verify@target.example>"
        msg["To"] = alias
        msg["Subject"] = "Test registration"
        msg.set_content(f"Your verification code is {code}.")
        self.messages.append(MailboxMessage(
            str(len(self.messages) + 1), datetime.now(timezone.utc), msg.as_bytes(),
        ))


@contextmanager
def _target(mailbox: FakeMailbox, *, wrong_identity: bool = False,
            expired_owner_identity: bool = False):
    accounts: dict[str, dict] = {}
    sessions: dict[str, str] = {}
    trace: list[tuple[str, str]] = []

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, _format, *_args):
            pass

        def send_json(self, status: int, payload: dict):
            body = json.dumps(payload).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_POST(self):  # noqa: N802
            trace.append(("POST", self.path))
            try:
                body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            except (ValueError, KeyError):
                self.send_json(400, {"error": "malformed"})
                return
            if self.path == "/register":
                if set(body) != {"username", "email", "password"}:
                    self.send_json(400, {"error": "fields"})
                    return
                accounts[body["email"]] = {
                    "user": body["username"], "password": body["password"],
                    "code": "731642", "verified": False,
                }
                mailbox.deliver(body["email"], "731642")
                self.send_json(201, {"registration": "pending_verification",
                                     "user": body["username"]})
            elif self.path == "/verify":
                account = accounts.get(body.get("email"))
                if account is None or body.get("code") != account["code"]:
                    self.send_json(403, {"verification": "rejected"})
                    return
                account["verified"] = True
                self.send_json(200, {"verification": "accepted",
                                     "user": account["user"]})
            elif self.path == "/login":
                account = next((row for row in accounts.values()
                                if row["user"] == body.get("username")
                                and row["password"] == body.get("password")
                                and row["verified"]), None)
                if account is None:
                    self.send_json(401, {"error": "authentication"})
                    return
                token = "local-session-" + account["user"]
                sessions[token] = account["user"]
                self.send_json(200, {"user": account["user"],
                                     "tenant": f"tenant-{account['user']}", "token_type": "Bearer",
                                     "access_token": token})
            else:
                self.send_json(404, {"error": "missing"})

        def do_GET(self):  # noqa: N802
            trace.append(("GET", self.path))
            if self.path != "/api/me":
                self.send_json(404, {"error": "missing"})
                return
            token = self.headers.get("Authorization", "").removeprefix("Bearer ")
            user = sessions.get(token)
            if user is None:
                self.send_json(401, {"error": "session"})
                return
            if expired_owner_identity and user == "owner":
                self.send_json(401, {"error": "expired"})
                return
            self.send_json(200, {"user": user,
                                 "tenant": "wrong-tenant" if wrong_identity else f"tenant-{user}"})

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    server.daemon_threads = True
    thread = Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{server.server_port}", trace
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=3)


def _policy(base: str) -> EngagementPolicy:
    return EngagementPolicy(
        engagement_id=str(uuid4()), allowed_origins=(base,),
        allowed_personas=("owner", "peer"),
        allowed_actions=("register", "verify", "authenticate", "read"),
        allowed_methods=("GET", "POST"),
        allowed_ip_networks=("127.0.0.1/32",),
        max_requests=16, max_concurrency=1, allow_mutations=True,
    )


def _recipe(base: str, manual: ManualReason | None = None,
            tenant: str = "tenant-owner") -> LocalRegistrationRecipe:
    return LocalRegistrationRecipe(
        base + "/register", base + "/verify",
        base + "/login", base + "/api/me",
        "verify@target.example", tenant, manual,
    )


@pytest.mark.parametrize("wrong_identity", [False, True])
def test_local_account_flow_needs_fresh_identity_not_just_otp_200(
    tmp_path: Path, wrong_identity: bool,
) -> None:
    dsn = os.environ.get("TEST_DATABASE_URL")
    if not dsn:
        pytest.skip("set TEST_DATABASE_URL for PostgreSQL integration test")
    schema = "account_flow_" + uuid4().hex
    migrate(dsn, schema)
    try:
        fake_mailbox = FakeMailbox()
        with _target(fake_mailbox, wrong_identity=wrong_identity) as (base, trace):
            policy = _policy(base)
            recipe = _recipe(base)
            artifacts = SecureArtifactStore(tmp_path / "artifacts", key=os.urandom(32))
            store = PostgresStore(dsn, policy.engagement_id, schema,
                                  artifact_reader=artifacts.get)
            assert store.admit_engagement(policy)
            mailbox_audit = JsonlMailboxAudit(tmp_path / "mail-audit")
            mailbox = MailChallengeController(policy, fake_mailbox, mailbox_audit)
            aliases = AliasLedger(tmp_path / "aliases")
            provenance = AccountProvenance(tmp_path / "account-audit")
            credentials = GeneratedCredentialVault(tmp_path / "credentials")
            with start_egress_proxy(
                policy,
                EgressLimits(allowed_methods=("GET", "POST"),
                             max_requests=policy.max_requests,
                             requests_per_second=100, burst=policy.max_requests),
                strict_grants=True,
                ticket_admission=lambda ticket: store.current_lease_id(ticket.ticket_id, ticket) is not None,
                grant_active=lambda ticket_id: store.current_lease_id(ticket_id),
            ) as proxy:
                def executor_for_lease(lease):
                    mission = lease.ticket.mission
                    grant = proxy.issue_grant(
                        mission, expires_at=datetime.now(timezone.utc) + timedelta(seconds=50),
                        lease_id=lease.lease_id,
                    )
                    def factory(enforcer, reserve, guard):
                        return ProxiedHttpExecutor(
                            enforcer, proxy, reserve_request=reserve,
                            grant_for_ticket=lambda ticket: grant if ticket == mission else "",
                            auth_guard=guard,
                        )
                    return factory

                flow = LocalAccountAcquisition(
                    policy, recipe, store, artifacts, mailbox, aliases,
                    provenance, credentials,
                    lambda _ref: pytest.fail("generated password must use local vault"),
                    executor_for_lease,
                )
                result = flow.acquire(AccountIntent(
                    "owner", "operator@research.example", "conquer",
                ))
                assert result.credential_ref is not None
                generated_password = credentials.resolve(result.credential_ref)
                env_binding = credentials.env_binding(result.credential_ref)
                assert next(iter(env_binding)).startswith("CONQUER_ACCOUNT_")
                assert next(iter(env_binding.values())) == generated_password
                credential_files = list((tmp_path / "credentials").iterdir())
                assert len(credential_files) == 1
                assert stat.S_IMODE(credential_files[0].stat().st_mode) == 0o600
                assert stat.S_IMODE((tmp_path / "credentials").stat().st_mode) == 0o700
            assert result.alias == "operator+conquer1@research.example"
            assert result.state is (
                AccountState.BLOCKED if wrong_identity else AccountState.AUTHENTICATED
            )
            assert trace == [
                ("POST", "/register"), ("POST", "/verify"),
                ("POST", "/login"), ("GET", "/api/me"),
            ]
            assert store.planning_snapshot((result.register_ticket_id,), limit=50).tickets[0].status is TicketStatus.OBSERVED
            assert store.planning_snapshot((result.verify_ticket_id,), limit=50).tickets[0].status is TicketStatus.OBSERVED
            identity_status = store.planning_snapshot((result.identity_ticket_id,), limit=50).tickets[0].status
            assert identity_status is (TicketStatus.BLOCKED if wrong_identity else TicketStatus.OBSERVED)
            assert bool(result.identity_artifact_id) is not wrong_identity
            events = store.events()
            assert len([row for row in events if row["event_type"] == "TICKET_EVIDENCE_DERIVED"]) == 2
            public_logs = (mailbox_audit.path.read_text() + provenance.path.read_text()
                           + json.dumps(events, default=str)
                           + next((tmp_path / "aliases").glob("*.json")).read_text())
            for secret in ("operator@research.example", result.alias,
                           generated_password, "731642", "local-session-owner"):
                assert secret not in public_logs
                assert all(secret.encode() not in artifacts.get(path.name)
                           for path in artifacts.objects.iterdir())
    finally:
        with psycopg.connect(dsn, autocommit=True) as conn:
            conn.execute(sql.SQL("DROP SCHEMA IF EXISTS {} CASCADE").format(sql.Identifier(schema)))


def test_manual_gate_stops_before_registration(tmp_path: Path) -> None:
    fake_mailbox = FakeMailbox()
    base = "http://127.0.0.1:8000"
    policy = _policy(base)
    recipe = _recipe(base, ManualReason.LEGAL_ACCEPTANCE)
    mailbox_audit = JsonlMailboxAudit(tmp_path / "mail-audit")
    mailbox = MailChallengeController(policy, fake_mailbox, mailbox_audit)
    provenance = AccountProvenance(tmp_path / "account-audit")
    flow = LocalAccountAcquisition(
        policy, recipe, object(), object(), mailbox,
        AliasLedger(tmp_path / "aliases"), provenance,
        GeneratedCredentialVault(tmp_path / "credentials"),
        lambda _ref: pytest.fail("manual gate must not resolve account password"),
        lambda _lease: pytest.fail("manual gate must not create relay executor"),
    )
    result = flow.acquire(AccountIntent(
        "owner", "operator@research.example", "conquer",
    ))
    assert result.state is AccountState.MANUAL_REQUIRED
    assert result.register_ticket_id is None
    assert "legal_acceptance" in mailbox_audit.path.read_text()
    assert not fake_mailbox.messages
    assert not list((tmp_path / "credentials").iterdir())


def test_missing_credential_is_typed_incomplete_without_target_request(
    tmp_path: Path,
) -> None:
    base = "http://127.0.0.1:8000"
    policy = _policy(base)
    flow = LocalAccountAcquisition(
        policy, _recipe(base), object(), object(),
        MailChallengeController(
            policy, FakeMailbox(), JsonlMailboxAudit(tmp_path / "mail-audit"),
        ), AliasLedger(tmp_path / "aliases"),
        AccountProvenance(tmp_path / "account-audit"),
        GeneratedCredentialVault(tmp_path / "credentials"),
        lambda _ref: (_ for _ in ()).throw(RuntimeError("private-secret-error")),
        lambda _lease: pytest.fail("missing credential must not request target"),
    )
    result = flow.acquire(AccountIntent(
        "owner", "operator@research.example", "conquer",
        password_ref=SecretReference("missing-private-credential"),
    ))
    assert result.state is AccountState.INCOMPLETE
    assert result.reason == "credential_unavailable"
    assert "private-secret-error" not in repr(result)


def test_unknown_signup_contract_is_structured_blocked() -> None:
    policy = _policy("http://127.0.0.1:8000")
    missing = assess_account_bootstrap(policy, None)
    assert missing.state is BootstrapState.BLOCKED
    assert "signup request/response" in missing.required_artifacts[0]
    assert assess_account_bootstrap(
        policy, _recipe("http://127.0.0.1:8000", ManualReason.CAPTCHA),
    ).state is BootstrapState.MANUAL_REQUIRED
    assert assess_account_bootstrap(
        policy, _recipe("http://127.0.0.1:8000"),
    ).state is BootstrapState.READY
    external_policy = replace(
        policy, allowed_origins=("https://live.example",),
        allowed_ip_networks=(),
    )
    assert assess_account_bootstrap(
        external_policy, _recipe("https://live.example"),
    ).state is BootstrapState.BLOCKED


def test_account_phase_result_does_not_persist_policy_exception_text(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    base = "http://127.0.0.1:8000"
    policy = _policy(base)
    recipe = _recipe(base)
    ticket = _ticket(policy, "owner", recipe.register_url, "register", (), recipe)
    worker = _PhaseWorker(
        policy, recipe, ArtifactStore(tmp_path / "artifacts"), object(), "register",
        lambda _lease: None, expected_ticket=ticket,
        alias="owner@example.invalid", password="unused-password",
    )
    secret = "https://user:password@target.invalid/?token=hidden"

    def deny_with_secret(*_args, **_kwargs) -> None:
        raise PolicyBlocked(secret)

    monkeypatch.setattr(PolicyEnforcer, "check_ticket", deny_with_secret)
    result = worker._execute_sync(Lease(
        ticket, "private-detail-lease", "local-owner", 1, 100, None,
    ))
    assert result.verdict is WorkerVerdict.BLOCKED
    assert result.detail == "Account phase blocked (PolicyBlocked)"
    assert secret not in result.detail


def test_account_phase_rejects_another_persona_ticket_before_secret_use(
    tmp_path: Path,
) -> None:
    base = "http://127.0.0.1:8000"
    policy = _policy(base)
    recipe = _recipe(base)
    owner = _ticket(policy, "owner", recipe.register_url, "register", (), recipe)
    peer = _ticket(policy, "peer", recipe.register_url, "register", (), recipe)
    worker = _PhaseWorker(
        policy, recipe, ArtifactStore(tmp_path / "artifacts"), object(), "register",
        lambda _lease: pytest.fail("mismatched ticket must not resolve an executor"),
        expected_ticket=owner, alias="owned@example.invalid", password="private-unused",
    )
    result = worker._execute_sync(Lease(peer, "peer-lease", "peer-worker", 1, 100, None))
    assert result.verdict is WorkerVerdict.BLOCKED
    assert "private-unused" not in result.detail


def test_generated_credential_vault_rejects_repo_path_and_symlink(tmp_path: Path) -> None:
    with pytest.raises(ValueError):
        GeneratedCredentialVault(Path(__file__).resolve().parents[1] / "unsafe-credential-dir")
    vault = GeneratedCredentialVault(tmp_path / "credentials")
    reference = vault.issue("engagement-1", "owner")
    assert reference == vault.issue("engagement-1", "owner")
    assert len(vault.resolve(reference)) == 43
    path = next(vault.root.iterdir())
    path.unlink()
    target = tmp_path / "decoy"
    target.write_text("decoy")
    path.symlink_to(target)
    with pytest.raises(OSError):
        vault.resolve(reference)


def test_expired_owner_identity_does_not_stop_independent_peer(tmp_path: Path) -> None:
    dsn = os.environ.get("TEST_DATABASE_URL")
    if not dsn:
        pytest.skip("set TEST_DATABASE_URL for PostgreSQL integration test")
    schema = "account_expired_" + uuid4().hex
    migrate(dsn, schema)
    try:
        fake_mailbox = FakeMailbox()
        with _target(fake_mailbox, expired_owner_identity=True) as (base, trace):
            policy = _policy(base)
            artifacts = SecureArtifactStore(tmp_path / "artifacts", key=os.urandom(32))
            store = PostgresStore(dsn, policy.engagement_id, schema,
                                  artifact_reader=artifacts.get)
            assert store.admit_engagement(policy)
            peer_recipe = _recipe(base, tenant="tenant-peer")
            peer_register = _ticket(
                policy, "peer", peer_recipe.register_url, "register", (), peer_recipe,
            )
            assert store.admit_ticket(peer_register)
            mailbox = MailChallengeController(
                policy, fake_mailbox, JsonlMailboxAudit(tmp_path / "mail-audit"),
            )
            aliases = AliasLedger(tmp_path / "aliases")
            provenance = AccountProvenance(tmp_path / "account-audit")
            credentials = GeneratedCredentialVault(tmp_path / "credentials")
            with start_egress_proxy(
                policy,
                EgressLimits(allowed_methods=("GET", "POST"),
                             max_requests=policy.max_requests,
                             requests_per_second=100, burst=policy.max_requests),
                strict_grants=True,
                ticket_admission=lambda ticket: store.current_lease_id(ticket.ticket_id, ticket) is not None,
                grant_active=lambda ticket_id: store.current_lease_id(ticket_id),
            ) as proxy:
                def executor_for_lease(lease):
                    mission = lease.ticket.mission
                    grant = proxy.issue_grant(
                        mission, expires_at=datetime.now(timezone.utc) + timedelta(seconds=50),
                        lease_id=lease.lease_id,
                    )
                    def factory(enforcer, reserve, guard):
                        return ProxiedHttpExecutor(
                            enforcer, proxy, reserve_request=reserve,
                            grant_for_ticket=lambda ticket: grant if ticket == mission else "",
                            auth_guard=guard,
                        )
                    return factory

                def acquire(persona: str):
                    flow = LocalAccountAcquisition(
                        policy, _recipe(base, tenant=f"tenant-{persona}"),
                        store, artifacts, mailbox, aliases, provenance,
                        credentials,
                        lambda _ref: pytest.fail("generated password must use vault"),
                        executor_for_lease,
                    )
                    return flow.acquire(AccountIntent(
                        persona, "operator@research.example", "conquer",
                    ))

                owner = acquire("owner")
                assert owner.state is AccountState.BLOCKED
                assert owner.reason == "identity_readback_not_observed"
                assert store.ticket_status(peer_register.id) is TicketStatus.READY
                peer = acquire("peer")
                assert peer.state is AccountState.AUTHENTICATED
                assert peer.alias == "operator+conquer2@research.example"
            assert trace == [
                ("POST", "/register"), ("POST", "/verify"),
                ("POST", "/login"), ("GET", "/api/me"),
                ("POST", "/register"), ("POST", "/verify"),
                ("POST", "/login"), ("GET", "/api/me"),
            ]
            assert store.planning_snapshot((owner.identity_ticket_id,), limit=50).tickets[0].status is TicketStatus.BLOCKED
            assert store.planning_snapshot((peer.identity_ticket_id,), limit=50).tickets[0].status is TicketStatus.OBSERVED
    finally:
        with psycopg.connect(dsn, autocommit=True) as conn:
            conn.execute(sql.SQL("DROP SCHEMA IF EXISTS {} CASCADE").format(sql.Identifier(schema)))


@pytest.mark.parametrize("interrupt_phase", ["register", "verify", "identity"])
def test_account_acquisition_resumes_only_accepted_steps_after_controller_crash(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, interrupt_phase: str,
) -> None:
    dsn = os.environ.get("TEST_DATABASE_URL")
    if not dsn:
        pytest.skip("set TEST_DATABASE_URL for PostgreSQL restart proof")
    schema = "account_restart_" + uuid4().hex
    migrate(dsn, schema)
    try:
        fake_mailbox = FakeMailbox()
        with _target(fake_mailbox) as (base, trace):
            policy = _policy(base)
            recipe = _recipe(base)
            artifacts = SecureArtifactStore(tmp_path / "artifacts", key=os.urandom(32))
            store = PostgresStore(dsn, policy.engagement_id, schema,
                                  artifact_reader=artifacts.get)
            assert store.admit_engagement(policy)
            aliases = AliasLedger(tmp_path / "aliases")
            provenance = AccountProvenance(tmp_path / "account-audit")
            credentials = GeneratedCredentialVault(tmp_path / "credentials")
            audit = JsonlMailboxAudit(tmp_path / "mail-audit")
            with start_egress_proxy(
                policy,
                EgressLimits(allowed_methods=("GET", "POST"),
                             max_requests=policy.max_requests,
                             requests_per_second=100, burst=policy.max_requests),
                strict_grants=True,
                ticket_admission=lambda ticket: store.current_lease_id(ticket.ticket_id, ticket) is not None,
                grant_active=lambda ticket_id: store.current_lease_id(ticket_id),
            ) as proxy:
                def executor_for_lease(lease):
                    mission = lease.ticket.mission
                    grant = proxy.issue_grant(
                        mission, expires_at=datetime.now(timezone.utc) + timedelta(seconds=50),
                        lease_id=lease.lease_id,
                    )
                    def factory(enforcer, reserve, guard):
                        return ProxiedHttpExecutor(
                            enforcer, proxy, reserve_request=reserve,
                            grant_for_ticket=lambda ticket: grant if ticket == mission else "",
                            auth_guard=guard,
                        )
                    return factory

                def flow():
                    return LocalAccountAcquisition(
                        policy, recipe, store, artifacts,
                        MailChallengeController(policy, fake_mailbox, audit),
                        aliases, provenance, credentials,
                        lambda _ref: pytest.fail("generated password must use vault"),
                        executor_for_lease,
                    )

                intent = AccountIntent("owner", "operator@research.example", "conquer")
                first = flow()
                original = first._run_ticket

                def crash_after_commit(ticket, worker, *args, **kwargs):
                    original(ticket, worker, *args, **kwargs)
                    if worker.phase == interrupt_phase:
                        raise RuntimeError("synthetic-controller-crash-after-commit")

                monkeypatch.setattr(first, "_run_ticket", crash_after_commit)
                with pytest.raises(RuntimeError, match="synthetic-controller-crash-after-commit"):
                    first.acquire(intent)
                register = _ticket(policy, "owner", recipe.register_url,
                                   "register", (), recipe)
                admitted_at = store.ticket_admitted_at(register.id)
                assert admitted_at <= datetime.now(timezone.utc)
                if interrupt_phase != "register":
                    monkeypatch.setattr(
                        fake_mailbox, "fetch_recent",
                        lambda *_args: pytest.fail("accepted verification must not reread mail"),
                    )
                resumed = flow().acquire(intent)
                assert resumed.state is AccountState.AUTHENTICATED
                assert resumed.identity_artifact_id is not None
                assert store.ticket_admitted_at(register.id) == admitted_at
                assert trace == [
                    ("POST", "/register"), ("POST", "/verify"),
                    ("POST", "/login"), ("GET", "/api/me"),
                ]
                assert proxy.request_count == 4
                assert all(store.ticket_status(ticket_id) is TicketStatus.OBSERVED
                           for ticket_id in (resumed.register_ticket_id,
                                             resumed.verify_ticket_id,
                                             resumed.identity_ticket_id))
                if interrupt_phase == "identity":
                    (artifacts.objects / resumed.identity_artifact_id).unlink()
                    unavailable = flow().acquire(intent)
                    assert unavailable.state is AccountState.INCOMPLETE
                    assert unavailable.reason == "identity_evidence_unavailable"
                    assert proxy.request_count == 4 and len(trace) == 4
    finally:
        with psycopg.connect(dsn, autocommit=True) as conn:
            conn.execute(sql.SQL("DROP SCHEMA IF EXISTS {} CASCADE").format(sql.Identifier(schema)))


def test_in_flight_registration_is_incomplete_and_never_replayed(tmp_path: Path) -> None:
    dsn = os.environ.get("TEST_DATABASE_URL")
    if not dsn:
        pytest.skip("set TEST_DATABASE_URL for PostgreSQL lease proof")
    schema = "account_uncertain_" + uuid4().hex
    migrate(dsn, schema)
    try:
        fake_mailbox = FakeMailbox()
        with _target(fake_mailbox) as (base, trace):
            policy = _policy(base)
            recipe = _recipe(base)
            store = PostgresStore(dsn, policy.engagement_id, schema)
            assert store.admit_engagement(policy)
            ticket = _ticket(policy, "owner", recipe.register_url,
                             "register", (), recipe)
            assert store.admit_ticket(ticket)
            lease = asyncio.run(store.try_lease(ticket.id, "crashed-worker", 60))
            assert lease is not None
            flow = LocalAccountAcquisition(
                policy, recipe, store, ArtifactStore(tmp_path / "artifacts"),
                MailChallengeController(
                    policy, fake_mailbox, JsonlMailboxAudit(tmp_path / "mail-audit"),
                ), AliasLedger(tmp_path / "aliases"),
                AccountProvenance(tmp_path / "account-audit"),
                GeneratedCredentialVault(tmp_path / "credentials"),
                lambda _ref: pytest.fail("generated password must use vault"),
                lambda _lease: pytest.fail("uncertain persistent phase must not dispatch"),
            )
            result = flow.acquire(AccountIntent(
                "owner", "operator@research.example", "conquer",
            ))
            assert result.state is AccountState.INCOMPLETE
            assert result.reason == "registration_uncertain"
            assert store.ticket_status(ticket.id) is TicketStatus.LEASED
            assert trace == [] and not fake_mailbox.messages
            assert len([row for row in store.events()
                        if row["event_type"] == "TICKET_ADMITTED"
                        and row["ticket_id"] == ticket.id]) == 1
    finally:
        with psycopg.connect(dsn, autocommit=True) as conn:
            conn.execute(sql.SQL("DROP SCHEMA IF EXISTS {} CASCADE").format(sql.Identifier(schema)))
