"""Disposable proof of the digest-pinned per-lease production adapter.

The host test owns the target, database, artifact key, and lease authority. A
local registry provides a real manifest digest; neither relay nor worker has a
Docker socket. This proves one discovery lease, not a deployment topology.
"""

from __future__ import annotations

import asyncio
from contextlib import ExitStack, contextmanager
from datetime import datetime, timedelta, timezone
from decimal import Decimal
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import socket
import subprocess
from threading import Thread
import time
from typing import Iterator
from uuid import uuid4

import psycopg
import pytest
from psycopg import sql

from swarm_harness.auth_discovery import AuthPlan, derive_observed_objects, discovery_seed
from swarm_harness.authz_verifier import ObservedReadVerifier
from swarm_harness.authz_worker import build_observed_read_ticket
from swarm_harness.contracts import EngagementPolicy
from swarm_harness.egress_proxy import EgressLimits, start_egress_proxy
from swarm_harness.heldout_target import HeldoutCase, start_heldout_target
from swarm_harness.heldout_runner import _all_ticket_ids, _source_evidence
from swarm_harness.isolated_coordination import (
    DockerComposeBoundary, DockerComposeRpcLeaseWorker, IsolationUnavailable, RpcTicketModes,
    run_isolated_coordinator,
)
from swarm_harness.isolated_rpc_controller import LeaseRpcAuthority, LeaseRpcServer
from swarm_harness.isolated_worker_lab import _BridgeServer, _bridge_type
from swarm_harness.secure_artifacts import SecureArtifactStore
from swarm_harness.storage import PostgresStore, migrate
from swarm_harness.verifier_followup import FollowupState, VerifierFollowupController


ROOT = Path(__file__).resolve().parents[1]
COMPOSE = ROOT / "compose.isolated-rpc-adapter-lab.yaml"


def _run(*command: str, timeout: int = 120, env: dict[str, str] | None = None) -> str:
    result = subprocess.run(command, capture_output=True, text=True, timeout=timeout, env=env)
    assert result.returncode == 0, ("Command failed: " + " ".join(command[:5])
                                    + "\n" + result.stderr[-2500:])
    return result.stdout


def _mapped_port(container: str, port: str) -> int:
    output = _run("docker", "port", container, port, timeout=15).strip()
    assert re.fullmatch(r"127\.0\.0\.1:[0-9]+", output), output
    return int(output.rsplit(":", 1)[1])


def _drop_schema(dsn: str, schema: str) -> None:
    with psycopg.connect(dsn) as connection:
        connection.execute(
            sql.SQL("DROP SCHEMA {} CASCADE").format(sql.Identifier(schema))
        )


@contextmanager
def _fixture_containers() -> Iterator[tuple[str, str, int, str]]:
    unique = uuid4().hex[:12]
    registry = "swarm-adapter-registry-" + unique
    database = "swarm-adapter-postgres-" + unique
    password = secrets.token_urlsafe(24)
    # Docker Desktop's daemon reaches its own host-network namespace at
    # 127.0.0.1; the macOS host may have an unrelated listener on this port.
    registry_port = 20000 + secrets.randbelow(20000)
    try:
        _run("docker", "run", "--detach", "--rm", "--pull", "never",
             "--name", registry, "--network", "host",
             "--env", f"REGISTRY_HTTP_ADDR=0.0.0.0:{registry_port}", "registry:2")
        deadline = time.monotonic() + 20
        while True:
            logs = subprocess.run(["docker", "logs", registry], capture_output=True,
                                  text=True, timeout=10, check=True)
            if f"listening on [::]:{registry_port}" in logs.stdout + logs.stderr:
                break
            assert time.monotonic() < deadline, "Disposable Docker registry did not start"
            time.sleep(0.1)
        assert _run("docker", "inspect", "--format", "{{.State.Running}}",
                    registry, timeout=15).strip() == "true"
        _run("docker", "run", "--detach", "--rm", "--pull", "never",
             "--name", database, "--publish", "127.0.0.1::5432",
             "--env", "POSTGRES_PASSWORD=" + password,
             "--env", "POSTGRES_DB=adapter_lab", "postgres:17-alpine")
        database_port = _mapped_port(database, "5432/tcp")
        database_ip = _run(
            "docker", "inspect", "--format",
            "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}",
            database, timeout=15,
        ).strip()
        assert re.fullmatch(r"[0-9.]+", database_ip)
        dsn = (f"postgresql://postgres:{password}@127.0.0.1:"
               f"{database_port}/adapter_lab")
        deadline = time.monotonic() + 40
        while True:
            try:
                with psycopg.connect(dsn, connect_timeout=2):
                    break
            except psycopg.OperationalError:
                if time.monotonic() >= deadline:
                    raise AssertionError("Disposable PostgreSQL did not become ready")
                time.sleep(0.25)
        yield (dsn, f"127.0.0.1:{registry_port}", database_port, database_ip)
    finally:
        subprocess.run(["docker", "rm", "--force", database, registry],
                       capture_output=True, timeout=30, check=False)


def _pinned_image(registry: str, tag: str) -> str:
    local = "swarm-adapter-image-" + tag
    repository = registry + "/swarm/lease"
    tagged = repository + ":" + tag
    try:
        _run("docker", "build", "--pull=false", "--tag", local, str(ROOT), timeout=180)
        _run("docker", "tag", local, tagged, timeout=20)
        output = _run("docker", "push", tagged, timeout=120)
        match = re.search(r"digest: (sha256:[0-9a-f]{64})", output)
        assert match is not None, "Local registry did not return a manifest digest"
        pinned = repository + "@" + match.group(1)
        _run("docker", "image", "inspect", pinned, timeout=20)
        return pinned
    except BaseException:
        subprocess.run(["docker", "image", "rm", tagged, local],
                       capture_output=True, timeout=30, check=False)
        raise


def test_real_digest_pinned_adapter_discovery_and_worker_network_denials(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    if shutil.which("docker") is None or subprocess.run(
        ["docker", "info"], capture_output=True, timeout=15,
    ).returncode:
        pytest.skip("Docker daemon is unavailable")
    for image in ("registry:2", "postgres:17-alpine", "python:3.12-slim"):
        if subprocess.run(["docker", "image", "inspect", image],
                          capture_output=True, timeout=15).returncode:
            pytest.skip("Local disposable Docker images are unavailable")

    # A stable random seed makes this topology regression reproducible. The
    # broader held-out evaluator covers fresh seeds and multiple behaviors.
    case = HeldoutCase.fresh(31)
    project = "swarmadapter" + uuid4().hex[:10]
    with _fixture_containers() as (dsn, registry, database_port, database_ip):
        pinned = _pinned_image(registry, project)
        try:
            _exercise_adapter(tmp_path, monkeypatch, case, project, dsn, pinned,
                              database_port, database_ip)
        finally:
            repository = registry + "/swarm/lease"
            subprocess.run(["docker", "image", "rm", repository + ":" + project,
                            "swarm-adapter-image-" + project],
                           capture_output=True, timeout=30, check=False)


def _exercise_adapter(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, case: HeldoutCase,
    project: str, dsn: str, pinned: str, database_port: int, database_ip: str,
) -> None:
    with start_heldout_target(case) as target:
        # Only the trusted host relay resolves this synthetic target name.
        # The worker must fail to resolve it or connect to its loopback IP.
        target_port = int(target.access.base_url.rsplit(":", 1)[1])
        base = f"http://target.invalid:{target_port}"
        original_resolver = socket.getaddrinfo

        def local_target_resolver(host: str, port: object, *args: object, **kwargs: object):
            if host == "target.invalid":
                return original_resolver("127.0.0.1", port, *args, **kwargs)
            return original_resolver(host, port, *args, **kwargs)

        monkeypatch.setattr(socket, "getaddrinfo", local_target_resolver)
        accounts = {account.username: account for account in case.accounts
                    if account.username in {"owner", "peer"}}
        now = datetime.now(timezone.utc)
        policy = EngagementPolicy(
            engagement_id=str(uuid4()), allowed_origins=(base,),
            allowed_personas=("owner", "peer", "unauthenticated"),
            allowed_actions=("authenticate", "read"),
            allowed_ip_networks=("127.0.0.1/32",), max_requests=80,
            max_concurrency=2, allow_mutations=True,
            ends_at=now + timedelta(seconds=360),
        )
        schema = "adapter_lab_" + uuid4().hex
        migrate(dsn, schema)
        artifacts = SecureArtifactStore(tmp_path / "artifacts", key=os.urandom(32))
        store = PostgresStore(dsn, policy.engagement_id, schema,
                              artifact_reader=artifacts.get)
        store.admit_engagement(policy)
        plan = AuthPlan(
            login_url=base + "/session", identity_url=base + "/api/me",
            tenant_by_persona={persona: account.tenant
                               for persona, account in accounts.items()},
            password_for_persona=lambda persona: accounts[persona].password,
        )
        seeds = tuple(discovery_seed(policy, plan, persona)
                      for persona in ("owner", "peer"))
        for seed in seeds:
            store.admit_ticket(seed)
        with ExitStack() as stack:
            stack.callback(_drop_schema, dsn, schema)
            proxy = stack.enter_context(start_egress_proxy(
                policy, EgressLimits(
                    allowed_methods=("GET", "POST"), max_requests=80,
                    requests_per_second=100.0, burst=80,
                ), strict_grants=True,
                ticket_admission=lambda ticket: store.current_lease_id(
                    ticket.ticket_id, ticket,
                ) is not None,
                grant_active=lambda ticket_id: store.current_lease_id(ticket_id),
            ))
            host_bridge = _BridgeServer(("0.0.0.0", 0), _bridge_type(proxy.url))
            bridge_thread = Thread(target=host_bridge.serve_forever, daemon=True)
            bridge_thread.start()
            stack.callback(lambda: (host_bridge.shutdown(), host_bridge.server_close(),
                                    bridge_thread.join(timeout=3)))
            authority = LeaseRpcAuthority(store, policy, proxy, artifacts)
            stack.enter_context(LeaseRpcServer(authority))
            compose_env = {
                **os.environ,
                "ISOLATED_PINNED_IMAGE": pinned,
                "ISOLATED_HOST_RELAY_PORT": str(host_bridge.server_address[1]),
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
            deadline = time.monotonic() + 20
            while "ISOLATED_RPC_GATEWAY_READY" not in _run(
                *command, "logs", "relay", env=compose_env, timeout=10,
            ):
                assert time.monotonic() < deadline, "Disposable relay did not start"
                time.sleep(0.1)
            _image, render = boundary.verified_snapshot(rpc_worker=True)
            snapshot_folder, snapshot = boundary.private_snapshot_file(render)
            stack.callback(snapshot_folder.cleanup)
            boundary.attest_running_relay(snapshot)
            drift_network = project + "_drift"
            relay_id = _run(*command, "ps", "--all", "-q", "relay",
                            env=compose_env, timeout=20).strip()
            _run("docker", "network", "create", drift_network, timeout=20)
            try:
                _run("docker", "network", "connect", drift_network, relay_id, timeout=20)
                with pytest.raises(IsolationUnavailable, match="network membership drifted"):
                    boundary.attest_running_relay(snapshot)
            finally:
                subprocess.run(["docker", "network", "disconnect", "--force",
                                drift_network, relay_id], capture_output=True,
                               timeout=20, check=False)
                subprocess.run(["docker", "network", "rm", drift_network],
                               capture_output=True, timeout=20, check=False)
            boundary.attest_running_relay(snapshot)
            host_ip = _run(
                *command, "exec", "-T", "relay", "python", "-c",
                "import socket; print(socket.gethostbyname('host.docker.internal'))",
                env=compose_env, timeout=20,
            ).strip()
            assert re.fullmatch(r"[0-9.]+", host_ip)
            probe = r'''
import json, socket
import os
def reachable(host, port):
    try:
        with socket.create_connection((host, port), timeout=1):
            return True
    except OSError:
        return False
def resolves(host):
    try:
        socket.getaddrinfo(host, 80)
        return True
    except OSError:
        return False
print(json.dumps({
    "relay_rpc": reachable("relay", 8082),
    "target_dns": resolves("target.invalid"),
    "postgres_dns": resolves("postgres"),
    "host_dns": resolves("host.docker.internal"),
    "target_ip": reachable("127.0.0.1", TARGET_PORT),
    "database_ip": reachable("127.0.0.1", DATABASE_PORT),
    "database_container_ip": reachable("DATABASE_CONTAINER_IP", 5432),
    "host_target_ip": reachable("HOST_IP", TARGET_PORT),
    "host_database_ip": reachable("HOST_IP", DATABASE_PORT),
    "host_rpc_ip": reachable("HOST_IP", 8082),
    "host_relay_ip": reachable("HOST_IP", HOST_RELAY_PORT),
    "public_ip": reachable("1.1.1.1", 80),
    "forbidden_env": sorted(name for name in os.environ if any(
        token in name.upper() for token in ("POSTGRES", "DATABASE", "ARTIFACT", "PASSWORD", "DOCKER_HOST")
    )),
}))
'''.replace("TARGET_PORT", str(target_port)).replace(
                "DATABASE_PORT", str(database_port),
            ).replace("DATABASE_CONTAINER_IP", database_ip).replace(
                "HOST_RELAY_PORT", str(host_bridge.server_address[1]),
            ).replace(
                "HOST_IP", host_ip,
            )
            output = _run(
                *command, "run", "--no-deps", "--rm", "--pull", "never",
                "-T", "--entrypoint", "python", "worker", "-c", probe,
                env=compose_env, timeout=60,
            )
            status = json.loads(output.strip())
            assert status == {
                "relay_rpc": True, "target_dns": False,
                "postgres_dns": False, "host_dns": False,
                "target_ip": False, "database_ip": False,
                "database_container_ip": False,
                "host_target_ip": False, "host_database_ip": False,
                "host_rpc_ip": False, "host_relay_ip": False,
                "public_ip": False,
                "forbidden_env": [],
            }
            adapter = DockerComposeRpcLeaseWorker(
                store, boundary, authority, plan,
                RpcTicketModes(tuple(seed.id for seed in seeds)),
            )
            summary = asyncio.run(run_isolated_coordinator(
                store, adapter, owner="adapter-lab", max_workers=1,
                max_spend_usd=Decimal("0"), max_processed_tickets=1,
                deadline_seconds=90, stop_check_interval_seconds=0.25,
            ))
            assert summary.observed == 1, summary
            assert summary.processed == 1 and summary.incomplete == 0
            assert store.request_usage()[0] == 2
            assert any(event["event_type"] == "TICKET_ADMITTED"
                       and event["payload"].get("proposer_ticket_id") in {
                           seed.id for seed in seeds
                       }
                       for event in store.events())
            assert not authority._sessions
            assert all(account.password not in repr(summary)
                       for account in accounts.values())

            discovery = asyncio.run(run_isolated_coordinator(
                store, adapter, owner="adapter-lab", max_workers=2,
                max_spend_usd=Decimal("0"), max_processed_tickets=32,
                deadline_seconds=180, stop_check_interval_seconds=0.25,
            ))
            terminal = [event for event in store.events()
                        if event["event_type"] in {"WORKER_FAILURE", "WORKER_RESULT"}
                        and event["payload"].get("status") in {"BLOCKED", "INCOMPLETE"}]
            with store._connection() as conn:
                routes = {row["ticket_id"]: row["payload"]["target_url"]
                          for row in conn.execute(
                              "SELECT ticket_id,payload FROM tickets WHERE engagement_id=%s",
                              (store.engagement_id,),
                          ).fetchall()}
            reasons = [(routes.get(event["ticket_id"], "unknown route"), event["event_type"],
                        str(event["payload"].get("reason", event["payload"].get("detail", "")))[:240])
                       for event in terminal]
            for account in accounts.values():
                reasons = [(ticket_id, event_type, reason.replace(account.password, "[REDACTED]"))
                           for ticket_id, event_type, reason in reasons]
            print("ISOLATED_PINNED_DISCOVERY_DIAGNOSTIC", json.dumps({
                "observed": discovery.observed, "processed": discovery.processed,
                "blocked": discovery.blocked, "incomplete": discovery.incomplete,
                "requests_reserved": store.request_usage()[0], "terminal": reasons,
            }, sort_keys=True))
            assert (discovery.blocked == 0 and discovery.incomplete == 0
                    and discovery.retries == 0), (discovery, reasons)
            descriptors = derive_observed_objects(
                store, artifacts.get, _all_ticket_ids(store),
                owner_persona="owner", owner_tenant=accounts["owner"].tenant,
                attacker_persona="peer", attacker_tenant=accounts["peer"].tenant,
                policy=policy,
            )
            assert descriptors, "Pinned discovery produced no accepted observed route"
            selected = {}
            seen = set()
            read_summaries = []
            for descriptor in descriptors:
                route = (descriptor.owner_object_id, descriptor.candidate_url)
                if route in seen:
                    continue
                seen.add(route)
                read_ticket = build_observed_read_ticket(policy, plan, descriptor)
                store.admit_evidence_derived_ticket(
                    read_ticket, _source_evidence(store, descriptor),
                )
                adapter.modes.admit_read(read_ticket.id, descriptor)
                read = asyncio.run(run_isolated_coordinator(
                    store, adapter, owner="adapter-lab", max_workers=1,
                    max_spend_usd=Decimal("0"), max_processed_tickets=1,
                    deadline_seconds=90, stop_check_interval_seconds=0.25,
                ))
                read_summaries.append(read)
                if read.incomplete:
                    failures = [event["payload"].get(
                        "reason", event["payload"].get("detail", ""),
                    )
                                for event in store.events()
                                if event["ticket_id"] == read_ticket.id
                                and event["event_type"] in {
                                    "WORKER_FAILURE", "WORKER_RESULT",
                                }]
                    recent = failures[-1] if failures else "no durable failure reason"
                    for account in accounts.values():
                        recent = recent.replace(account.password, "[REDACTED]")
                    pytest.fail(f"Pinned observed-read ticket incomplete: {recent[:240]}")
                selected[read_ticket.id] = descriptor
                if read.candidates:
                    break
            assert read.candidates == 1, "No observed route yielded a proof candidate"
            verifier = ObservedReadVerifier(
                policy, plan, selected, store, artifacts,
                lambda digest: str(artifacts.objects / digest),
                target.access.protected_access,
            )
            outcomes = asyncio.run(VerifierFollowupController(
                store, (verifier.registration(),), lease_seconds=90,
            ).run_ready(limit=1))
            assert len(outcomes) == 1 and outcomes[0].state is FollowupState.VERIFIED
            assert store.request_usage()[0] <= 80
            assert not authority._sessions
            print("ISOLATED_PINNED_ADAPTER_RESULT " + json.dumps({
                "initial_observed": summary.observed,
                "discovery_processed": discovery.processed,
                "discovery_observed": discovery.observed,
                "observed_descriptors": len(descriptors),
                "read_attempts": len(read_summaries),
                "read_negatives": sum(item.negatives for item in read_summaries),
                "read_candidates": sum(item.candidates for item in read_summaries),
                "verified": sum(item.state is FollowupState.VERIFIED for item in outcomes),
                "requests_reserved": store.request_usage()[0],
                "request_cap": 80,
            }, sort_keys=True))
