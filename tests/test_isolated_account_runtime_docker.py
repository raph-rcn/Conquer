"""Disposable three-phase account bootstrap through the real isolated RPC worker."""

from __future__ import annotations

import base64
from contextlib import ExitStack
import json
import os
from pathlib import Path
import shutil
import subprocess
from threading import Thread
from types import SimpleNamespace
from uuid import uuid4

import psycopg
from psycopg import sql
import pytest

from swarm_harness.account_acquisition import (
    AccountIntent, AccountProvenance, AccountState, AliasLedger,
    GeneratedCredentialVault, LocalAccountAcquisition,
    _ticket,
)
from swarm_harness.contracts import TicketStatus
from swarm_harness.egress_proxy import EgressLimits, start_egress_proxy
from swarm_harness.isolated_account_runtime import IsolatedLocalAccountPhaseFactory
from swarm_harness.isolated_coordination import DockerComposeBoundary
from swarm_harness.isolated_rpc_controller import (
    LeaseRpcAuthority, LeaseRpcDenied, LeaseRpcServer,
    _validate_account_redaction,
)
from swarm_harness.isolated_worker_lab import _BridgeServer, _bridge_type
from swarm_harness.mailbox_prerequisites import JsonlMailboxAudit, MailChallengeController
from swarm_harness.secure_artifacts import SecureArtifactStore
from swarm_harness.storage import PostgresStore, migrate

from test_account_acquisition import FakeMailbox, _policy, _recipe, _target
from test_isolated_rpc_adapter_docker import (
    COMPOSE, _fixture_containers, _pinned_image, _run,
)


def test_account_rpc_artifact_gate_rejects_encoded_secret_and_header_name() -> None:
    base = "http://127.0.0.1:8000"
    policy = _policy(base)
    recipe = _recipe(base)
    ticket = _ticket(policy, "owner", recipe.register_url, "register", (), recipe)
    session = SimpleNamespace(
        mode="account_register", lease=SimpleNamespace(ticket=ticket),
        tenant="tenant-owner",
    )
    record = {
        "method": "POST", "url": recipe.register_url,
        "headers": [["Content-Type", "[REDACTED]"]],
        "body_b64": base64.b64encode(b"[REDACTED]").decode(),
    }
    _validate_account_redaction(json.dumps(record).encode(), session)
    record["body_b64"] = base64.b64encode(b"private-password").decode()
    with pytest.raises(LeaseRpcDenied):
        _validate_account_redaction(json.dumps(record).encode(), session)
    record["body_b64"] = base64.b64encode(b"[REDACTED]").decode()
    record["headers"] = [["private-password", "[REDACTED]"]]
    with pytest.raises(LeaseRpcDenied):
        _validate_account_redaction(json.dumps(record).encode(), session)


def test_isolated_local_account_phases_resume_after_accepted_registration(
    tmp_path: Path,
) -> None:
    if shutil.which("docker") is None or subprocess.run(
        ["docker", "info"], capture_output=True, timeout=15,
    ).returncode:
        pytest.skip("Docker daemon is unavailable")
    for image in ("registry:2", "postgres:17-alpine", "python:3.12-slim"):
        if subprocess.run(["docker", "image", "inspect", image],
                          capture_output=True, timeout=15).returncode:
            pytest.skip("Local disposable Docker images are unavailable")

    project = "swarmaccount" + uuid4().hex[:10]
    with _fixture_containers() as (dsn, registry, database_port, _database_ip):
        pinned = _pinned_image(registry, project)
        try:
            fake_mailbox = FakeMailbox()
            with _target(fake_mailbox) as (base, trace):
                policy = _policy(base)
                recipe = _recipe(base)
                schema = "isolated_account_" + uuid4().hex
                migrate(dsn, schema)
                try:
                    artifacts = SecureArtifactStore(
                        tmp_path / "artifacts", key=os.urandom(32),
                    )
                    store = PostgresStore(
                        dsn, policy.engagement_id, schema,
                        artifact_reader=artifacts.get,
                    )
                    store.admit_engagement(policy)
                    aliases = AliasLedger(tmp_path / "aliases")
                    credentials = GeneratedCredentialVault(tmp_path / "credentials")
                    provenance = AccountProvenance(tmp_path / "account-audit")
                    mailbox_audit = JsonlMailboxAudit(tmp_path / "mail-audit")
                    with ExitStack() as stack:
                        proxy = stack.enter_context(start_egress_proxy(
                            policy,
                            EgressLimits(
                                allowed_methods=("GET", "POST"),
                                max_requests=policy.max_requests,
                                requests_per_second=100.0,
                                burst=policy.max_requests,
                            ), strict_grants=True,
                            ticket_admission=lambda ticket: store.current_lease_id(
                                ticket.ticket_id, ticket,
                            ) is not None,
                            grant_active=lambda ticket_id: store.current_lease_id(ticket_id),
                        ))
                        bridge = _BridgeServer(("127.0.0.1", 0), _bridge_type(proxy.url))
                        bridge_thread = Thread(target=bridge.serve_forever, daemon=True)
                        bridge_thread.start()
                        stack.callback(lambda: (
                            bridge.shutdown(), bridge.server_close(),
                            bridge_thread.join(timeout=3),
                        ))
                        authority = LeaseRpcAuthority(store, policy, proxy, artifacts)
                        stack.enter_context(LeaseRpcServer(authority))
                        compose_env = {
                            **os.environ,
                            "ISOLATED_PINNED_IMAGE": pinned,
                            "ISOLATED_HOST_RELAY_PORT": str(bridge.server_address[1]),
                            "ISOLATED_HOST_RPC_PORT": "8082",
                        }
                        stack.callback(lambda: subprocess.run(
                            ["docker", "compose", "-f", str(COMPOSE), "-p", project,
                             "down", "--volumes", "--remove-orphans"],
                            capture_output=True, env=compose_env, timeout=60, check=False,
                        ))
                        boundary = DockerComposeBoundary(
                            COMPOSE, project, environment=compose_env,
                        )
                        assert boundary.verify(rpc_worker=True) == pinned
                        command = ("docker", "compose", "-f", str(COMPOSE), "-p", project)
                        _run(*command, "up", "--detach", "--no-build", "--pull", "never",
                             "relay", env=compose_env, timeout=90)
                        _image, render = boundary.verified_snapshot(rpc_worker=True)
                        folder, snapshot = boundary.private_snapshot_file(render)
                        stack.callback(folder.cleanup)
                        boundary.attest_running_relay(snapshot)
                        # The same worker network used for account phases has
                        # no direct target, database, or mailbox service path.
                        probe = f"""import json, os, socket
def reach(host, port):
    try:
        socket.create_connection((host, port), timeout=1)
        return True
    except OSError:
        return False
print(json.dumps({{
    'target': reach('127.0.0.1', {int(base.rsplit(':', 1)[1])}),
    'db': reach('127.0.0.1', {database_port}),
    'mail_env': any('MAIL' in key.upper() or 'PASSWORD' in key.upper()
                    for key in os.environ),
}}))"""
                        isolated = json.loads(_run(
                            *command, "run", "--no-deps", "--rm", "--pull", "never",
                            "-T", "--entrypoint", "python", "worker", "-c", probe,
                            env=compose_env, timeout=60,
                        ))
                        assert isolated == {"target": False, "db": False, "mail_env": False}
                        factory = IsolatedLocalAccountPhaseFactory(
                            policy, store, boundary, authority,
                        )

                        def flow() -> LocalAccountAcquisition:
                            return LocalAccountAcquisition(
                                policy, recipe, store, artifacts,
                                MailChallengeController(
                                    policy, fake_mailbox, mailbox_audit,
                                ), aliases, provenance, credentials,
                                lambda _ref: pytest.fail("generated password must use vault"),
                                isolated_phase_worker=factory,
                            )

                        intent = AccountIntent(
                            "owner", "operator@research.example", "conquer",
                        )
                        first = flow()
                        run_ticket = first._run_ticket

                        def crash_after_registration(ticket, worker, *args, **kwargs):
                            run_ticket(ticket, worker, *args, **kwargs)
                            if ticket.mission.target_url == recipe.register_url:
                                assert trace == [("POST", "/register")]
                                assert store.ticket_status(ticket.id) is TicketStatus.OBSERVED
                                raise RuntimeError("synthetic controller crash after accepted registration")

                        first._run_ticket = crash_after_registration
                        with pytest.raises(RuntimeError, match="after accepted registration"):
                            first.acquire(intent)
                        result = flow().acquire(intent)
                        assert result.state is AccountState.AUTHENTICATED
                        assert trace == [
                            ("POST", "/register"), ("POST", "/verify"),
                            ("POST", "/login"), ("GET", "/api/me"),
                        ]
                        assert not authority._sessions
                        password = credentials.resolve(result.credential_ref)
                        public = json.dumps(store.events(), default=str)
                        public += provenance.path.read_text() + mailbox_audit.path.read_text()
                        for secret in (
                            result.alias, password, "731642", "local-session-owner",
                        ):
                            assert secret not in public
                            assert all(secret.encode() not in artifacts.get(path.name)
                                       for path in artifacts.objects.iterdir())
                finally:
                    with psycopg.connect(dsn) as conn:
                        conn.execute(sql.SQL("DROP SCHEMA {} CASCADE").format(
                            sql.Identifier(schema),
                        ))
        finally:
            subprocess.run(
                ["docker", "image", "rm", registry + "/swarm/lease:" + project,
                 "swarm-adapter-image-" + project],
                capture_output=True, timeout=30, check=False,
            )
