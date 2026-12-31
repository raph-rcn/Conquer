"""Per-lease RPC container adapter and fail-closed one-shot dispatcher."""

from __future__ import annotations

import asyncio
from copy import deepcopy
from dataclasses import asdict
from decimal import Decimal
import hashlib
import json
import os
from pathlib import Path
import secrets
import shutil
import stat
import subprocess
import time
from types import SimpleNamespace

import pytest
from uuid import uuid4

from swarm_harness.auth_discovery import AuthPlan, ObservedProtectedObject
from swarm_harness.authz_assessment import ProtectedAccessExpectation
from swarm_harness.contracts import EngagementPolicy, MissionTicket
from swarm_harness.coordination import Lease, WorkerResult, WorkerVerdict
from swarm_harness.isolated_coordination import (
    DockerComposeBoundary, DockerComposeRpcLeaseWorker, IsolationUnavailable,
    RpcTicketModes, make_isolated_coordinator, run_isolated_coordinator,
)
import swarm_harness.isolated_coordination as isolation
import swarm_harness.isolated_rpc_dispatcher as dispatcher
import swarm_harness.isolated_rpc_worker as rpc_worker
from swarm_harness.isolated_rpc_dispatcher_lab import _dispatch_lease, _publish_private_file
from swarm_harness.isolated_rpc_controller import LeaseRpcAuthority
from swarm_harness.isolated_rpc_worker import LeaseRpcClient, WorkerRpcError
from swarm_harness.isolated_verifier_controller import (
    IsolatedObservedJsonPathController, IsolatedObservedReadVerifier,
)
from swarm_harness.heldout_target import ExportBehavior, HeldoutCase
from swarm_harness.storage import PostgresStore, StoredTicket


def _lease() -> Lease:
    mission = MissionTicket(
        engagement_id="rpc-production-test", target_url="http://target:8080/api/me",
        persona="owner", hypothesis="Observe an admitted owner identity",
        permitted_tools=("proxied_http",), permitted_actions=("authenticate", "read"),
        expected_evidence=("raw_http",), success_criterion="exact owner response",
        stop_criterion="scope mismatch", request_budget=2,
        request_allowlist=(("POST", "http://target:8080/session"),
                           ("GET", "http://target:8080/api/me")),
    )
    ticket = StoredTicket.from_mission(mission)
    return Lease(ticket, "lease-1", "controller", 1, time.monotonic() + 30,
                 mission.idempotency_key)


def test_lease_rpc_reuses_one_connection_and_resets_before_bridge_idle_deadline(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    connections: list[object] = []

    class Response:
        status = 200

        def read(self, _limit: int) -> bytes:
            return b'{"result":{}}'

    class Connection:
        def __init__(self, _host: str, _port: int, *, timeout: int) -> None:
            assert timeout == 20
            self.open = False
            self.opens = 0
            self.closes = 0
            connections.append(self)

        def request(self, *_args: object, **_kwargs: object) -> None:
            if not self.open:
                self.open = True
                self.opens += 1

        def getresponse(self) -> Response:
            return Response()

        def close(self) -> None:
            self.open = False
            self.closes += 1

    monkeypatch.setattr(rpc_worker.http.client, "HTTPConnection", Connection)
    client = LeaseRpcClient("ticket", "lease", "A" * 43)
    # Cover every operation used by discovery, read, verifier and anonymous
    # workers when the per-lease transport allowlist changes.
    for operation in (
        "context", "reserve", "artifact_put", "artifact_assert",
        "artifact_get_parent", "ancestor_depth", "workflow_record",
        "negative_proof", "bootstrap_redacted_put",
    ):
        assert client.call(operation) == {}
    connection = connections[0]
    assert len(connections) == 1 and connection.opens == 1
    client._last_success_at = time.monotonic() - 21
    assert client.call("context") == {}
    assert connection.opens == 2 and connection.closes == 1
    client.close()
    assert connection.closes == 2


def test_lease_rpc_timeout_fails_without_replaying_operation(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    attempts = 0

    class TimeoutConnection:
        def __init__(self, *_args: object, **_kwargs: object) -> None:
            pass

        def request(self, *_args: object, **_kwargs: object) -> None:
            nonlocal attempts
            attempts += 1
            raise TimeoutError("synthetic transport stall")

        def close(self) -> None:
            pass

    monkeypatch.setattr(rpc_worker.http.client, "HTTPConnection", TimeoutConnection)
    client = LeaseRpcClient("ticket", "lease", "A" * 43)
    with pytest.raises(WorkerRpcError) as caught:
        client.call("artifact_put", {"body_b64": ""})
    assert caught.value.code == "rpc_timeout_artifact_put"
    assert attempts == 1


def test_private_job_publication_is_atomic_and_mode_0600(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    path = tmp_path / "job.json"
    data = b'{"ready":true}\n'
    replace = os.replace

    def inspect_replace(source: str, destination: str | Path) -> None:
        assert Path(destination) == path
        assert not path.exists()
        assert Path(source).read_bytes() == data
        assert stat.S_IMODE(Path(source).stat().st_mode) == 0o600
        replace(source, destination)

    monkeypatch.setattr(os, "replace", inspect_replace)
    _publish_private_file(path, data)
    assert path.read_bytes() == data
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    with pytest.raises(FileExistsError):
        _publish_private_file(path, data)


def test_failed_private_publication_does_not_expose_partial_job(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    path = tmp_path / "job.json"

    def fail_replace(_source: str, _destination: str | Path) -> None:
        raise OSError("synthetic publication failure")

    monkeypatch.setattr(os, "replace", fail_replace)
    with pytest.raises(OSError, match="synthetic publication failure"):
        _publish_private_file(path, b"partial")
    assert not list(tmp_path.iterdir())


def _adapter(tmp_path: Path, lease: Lease) -> DockerComposeRpcLeaseWorker:
    compose = tmp_path / "compose.yaml"
    compose.write_text("services: {}\n")
    store = PostgresStore("postgresql://unused", lease.ticket.mission.engagement_id)
    policy = EngagementPolicy(
        engagement_id=lease.ticket.mission.engagement_id,
        allowed_origins=("http://target:8080",),
        allowed_personas=("owner",), allowed_actions=("authenticate", "read"),
        allowed_ip_networks=("127.0.0.1/32",), max_requests=10, allow_mutations=True,
    )
    proxy = SimpleNamespace(requires_grant=True, revoke_grant=lambda _grant: True)
    authority = LeaseRpcAuthority(store, policy, proxy, object())
    plan = AuthPlan(
        login_url="http://target:8080/session", identity_url="http://target:8080/api/me",
        tenant_by_persona={"owner": "tenant-one"},
        password_for_persona=lambda _persona: "fixture-secret",
    )
    return DockerComposeRpcLeaseWorker(
        store, DockerComposeBoundary(compose, "rpcadapter"), authority, plan,
        RpcTicketModes((lease.ticket.id,)),
    )


def test_observed_proof_has_no_unpinned_or_host_verifier_fallback(tmp_path: Path) -> None:
    adapter = _adapter(tmp_path, _lease())
    contract = ProtectedAccessExpectation("synthetic owner-only contract")
    controller = IsolatedObservedJsonPathController(
        adapter.store, adapter.authority.policy, adapter.plan,
        object(), lambda _digest: "unused", contract, object(),
        "owner", "tenant-one", "peer", "tenant-two",
    )
    with pytest.raises(IsolationUnavailable, match="pinned Bearer RPC"):
        asyncio.run(controller.run(("source",)))
    adjudicator = IsolatedObservedReadVerifier(
        adapter.authority.policy, adapter.plan, {}, adapter.store,
        object(), lambda _digest: "unused", contract, None,
    )
    with pytest.raises(IsolationUnavailable, match="pinned RPC capture worker"):
        adjudicator.registration()


def _config() -> dict:
    return {
        "services": {
            "worker": {
                "image": "registry.invalid/swarm/worker@sha256:" + "a" * 64,
                "networks": {"worker_net": None}, "read_only": True,
                "cap_drop": ["ALL"], "security_opt": ["no-new-privileges:true"],
                "user": "10001:10001", "environment": {},
            },
            "relay": {
                "image": "registry.invalid/swarm/relay@sha256:" + "b" * 64,
                "networks": {"worker_net": None, "target_net": None},
            },
            "target": {"networks": {"target_net": None}},
        },
        "networks": {
            "worker_net": {"internal": True, "driver": "bridge", "driver_opts": {
                "com.docker.network.bridge.gateway_mode_ipv4": "isolated",
            }},
            "target_net": {"internal": True},
        },
    }


def test_rpc_boundary_requires_pinned_mountless_worker() -> None:
    assert DockerComposeBoundary.validate_config(_config(), rpc_worker=True).endswith("a" * 64)
    for edit in (
        lambda value: value["services"]["worker"].update(image="swarm-worker:latest"),
        lambda value: value["services"]["worker"].update(environment={"PASSWORD": "fixture"}),
        lambda value: value["services"]["worker"].update(volumes=[{
            "type": "volume", "source": "fixture", "target": "/run/secrets", "read_only": True,
        }]),
        lambda value: value["services"]["worker"].update(secrets=["fixture"]),
        lambda value: value["services"]["worker"].update(env_file=["fixture.env"]),
        lambda value: value["services"]["worker"].update(networks={"worker_net": None, "target_net": None}),
    ):
        changed = deepcopy(_config())
        edit(changed)
        with pytest.raises(IsolationUnavailable):
            DockerComposeBoundary.validate_config(changed, rpc_worker=True)


def test_running_relay_attestation_rejects_replaced_command(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    compose = tmp_path / "compose.json"
    image_ref = "registry.invalid/swarm/relay@sha256:" + "a" * 64
    topology = {
        "services": {"relay": {
            "image": image_ref, "read_only": True, "cap_drop": ["ALL"],
            "security_opt": ["no-new-privileges:true"], "user": "10001:10001",
            "entrypoint": ["python"], "command": None,
            "environment": {"ISOLATED_HOST_RELAY_PORT": "18081"},
            "networks": {"worker_net": None, "host_net": None},
        }},
        "networks": {"worker_net": {"name": "rpcunit_worker_net"},
                     "host_net": {"name": "rpcunit_host_net"}},
    }
    compose.write_text(json.dumps(topology))
    image = {"Id": "sha256:" + "b" * 64, "Config": {
        "Env": ["PATH=/usr/bin"], "Cmd": ["-m", "swarm_harness.isolated_rpc_gateway_lab"],
    }}
    running = {
        "State": {"Running": True, "Paused": False, "Restarting": False},
        "Image": image["Id"],
        "Config": {
            "Image": image_ref, "Labels": {
                "com.docker.compose.project": "rpcunit",
                "com.docker.compose.service": "relay",
                "com.docker.compose.config-hash": "c" * 64,
            },
            "User": "10001:10001", "Entrypoint": ["python"],
            "Cmd": ["-m", "swarm_harness.replacement"],
            "Env": ["PATH=/usr/bin", "ISOLATED_HOST_RELAY_PORT=18081"],
        },
        "NetworkSettings": {"Networks": {
            "rpcunit_worker_net": {}, "rpcunit_host_net": {},
        }},
        "HostConfig": {
            "Binds": None, "Mounts": [], "Privileged": False,
            "PortBindings": {}, "Devices": [], "CapAdd": None,
            "CapDrop": ["ALL"], "SecurityOpt": ["no-new-privileges:true"],
            "ReadonlyRootfs": True, "NetworkMode": "rpcunit_worker_net",
            "Tmpfs": {},
        },
        "Mounts": [],
    }

    def fake_run(command, **_kwargs):
        if command[-4:] == ["ps", "--all", "-q", "relay"]:
            output = "d" * 64 + "\n"
        elif command[-3:] == ["config", "--hash", "relay"]:
            output = "relay " + "c" * 64 + "\n"
        elif command[:3] == ["docker", "image", "inspect"]:
            output = json.dumps([image])
        elif command[:3] == ["docker", "inspect", "--type"]:
            output = json.dumps([running])
        else:
            raise AssertionError("unexpected Docker inspection command")
        return subprocess.CompletedProcess(command, 0, stdout=output)

    monkeypatch.setattr(subprocess, "run", fake_run)
    monkeypatch.setattr(DockerComposeBoundary, "_environment",
                        lambda _self: {"PATH": "/usr/bin"})
    boundary = DockerComposeBoundary(compose, "rpcunit")
    with pytest.raises(IsolationUnavailable, match="command or network mode drifted"):
        boundary.attest_running_relay(compose)


def test_typed_modes_recover_only_admitted_discovery_children() -> None:
    modes = RpcTicketModes(("seed",))
    edges = [
        {"event_id": 3, "ticket_id": "grandchild", "proposer_ticket_id": "child"},
        {"event_id": 2, "ticket_id": "child", "proposer_ticket_id": "seed"},
        {"event_id": 4, "ticket_id": "unknown", "proposer_ticket_id": "untyped"},
    ]
    store = SimpleNamespace(admission_edges=lambda *, after_event_id, limit: tuple(
        item for item in sorted(edges, key=lambda row: row["event_id"])
        if item["event_id"] > after_event_id
    )[:limit])
    with pytest.raises(IsolationUnavailable, match="durable admission"):
        modes.register_committed(SimpleNamespace(ticket=SimpleNamespace(id="seed")),
                                 WorkerResult("seed", WorkerVerdict.BLOCKED,
                                              evidence_ids=("a" * 64,),
                                              new_tickets=(SimpleNamespace(id="missing"),)), store)
    assert modes.mode_for("child") == "authenticated_discovery"
    assert modes.mode_for("grandchild") == "authenticated_discovery"
    with pytest.raises(IsolationUnavailable, match="no controller-owned"):
        modes.mode_for("unknown")
    with pytest.raises(IsolationUnavailable, match="typed observed descriptor"):
        modes.admit_read("read", object())
    descriptor = ObservedProtectedObject(
        owner_persona="owner", owner_tenant="tenant-a",
        attacker_persona="peer", attacker_tenant="tenant-b",
        owner_object_id="owned", attacker_object_id="peer-owned",
        owner_object_url="http://target/owned", attacker_object_url="http://target/peer-owned",
        candidate_url="http://target/owned/export",
        attacker_candidate_url="http://target/peer-owned/export",
        protected_value="controller-only",
    )
    modes.admit_read("read", descriptor)
    assert modes.mode_for("read") == "observed_read"
    assert modes.descriptor_for("read") is descriptor
    with pytest.raises(IsolationUnavailable, match="conflicts"):
        modes.admit_read("child", descriptor)


def test_typed_mode_restart_recovery_pages_only_admission_edges() -> None:
    edges = tuple({
        "event_id": index + 1, "ticket_id": f"child-{index}",
        "proposer_ticket_id": "seed",
    } for index in range(600))
    calls: list[tuple[int, int]] = []

    def page(*, after_event_id: int, limit: int):
        calls.append((after_event_id, limit))
        return tuple(item for item in edges if item["event_id"] > after_event_id)[:limit]

    modes = RpcTicketModes(("seed",))
    modes.recover_from_store(SimpleNamespace(admission_edges=page))
    assert modes.mode_for("child-599") == "authenticated_discovery"
    assert calls == [(0, 256), (256, 256), (512, 256)]
    modes.recover_from_store(SimpleNamespace(admission_edges=page))
    assert calls[-1] == (600, 256)


def test_rpc_adapter_launches_pinned_one_shot_dispatcher_and_revokes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    lease = _lease()
    adapter = _adapter(tmp_path, lease)
    calls: dict[str, object] = {}
    monkeypatch.setattr(PostgresStore, "current_lease_id", lambda *_args: lease.lease_id)

    def verified(_self, *, rpc_worker=False):
        calls["rpc_worker"] = rpc_worker
        # A concurrent change to the original file must not affect launch.
        adapter.boundary.compose_file.write_text(
            "services:\n  worker:\n    image: unpinned-attacker:latest\n",
        )
        return ("registry.invalid/worker@sha256:" + "a" * 64,
                json.dumps(_config()).encode())

    monkeypatch.setattr(DockerComposeBoundary, "verified_snapshot", verified)
    def attest(_self, snapshot):
        calls["relay_attested"] = snapshot.exists()
    monkeypatch.setattr(DockerComposeBoundary, "attest_running_relay", attest)
    payload = {
        "ticket_id": lease.ticket.id, "lease_id": lease.lease_id,
        "verdict": "OBSERVED", "evidence_ids": ["a" * 64],
        "cost_usd": "0", "detail": "fixture", "new_tickets": [],
        "help_requests": [], "candidate": None,
    }

    async def fake_spawn(*args, **_kwargs):
        calls["command"] = args
        snapshot = Path(args[3])
        calls["snapshot_path"] = snapshot
        calls["snapshot_mode"] = stat.S_IMODE(snapshot.stat().st_mode)
        calls["snapshot_worker"] = json.loads(snapshot.read_text())["services"]["worker"]
        return SimpleNamespace(returncode=0)

    async def fake_stdio(_process, envelope: bytes):
        calls["envelope"] = json.loads(envelope)
        return ("SWARM_WORKER_RESULT_V1 " + json.dumps(payload)).encode(), 0

    monkeypatch.setattr(asyncio, "create_subprocess_exec", fake_spawn)
    monkeypatch.setattr(isolation, "_bounded_communicate", fake_stdio)
    result = asyncio.run(adapter.execute(lease))
    assert result.verdict is WorkerVerdict.OBSERVED
    assert calls["rpc_worker"] is True
    assert calls["relay_attested"] is True
    assert calls["snapshot_path"] != adapter.boundary.compose_file
    assert calls["snapshot_mode"] == 0o600
    assert calls["snapshot_worker"]["image"].endswith("a" * 64)
    assert not calls["snapshot_path"].exists()
    assert "--entrypoint" in calls["command"]
    assert calls["command"][-3:] == ("worker", "-m", "swarm_harness.isolated_rpc_dispatcher")
    envelope = calls["envelope"]
    assert envelope["ticket_id"] == lease.ticket.id
    assert envelope["lease_id"] == lease.lease_id
    assert envelope["mode"] == "authenticated_discovery"
    canonical = json.dumps(lease.ticket.mission.to_record(), sort_keys=True,
                           separators=(",", ":")).encode()
    assert envelope["mission_sha256"] == hashlib.sha256(canonical).hexdigest()
    assert envelope["capability"] != "fixture-secret"
    assert adapter.authority._sessions == {}


def test_rpc_entry_rejects_unmapped_ready_ticket_before_leasing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    lease = _lease()
    adapter = _adapter(tmp_path, lease)
    adapter.modes._modes.clear()
    monkeypatch.setattr(DockerComposeBoundary, "verify", lambda _self, **_kwargs: "pinned")
    monkeypatch.setattr(PostgresStore, "admission_edges", lambda _self, **_kwargs: ())

    async def ready(_self):
        return (lease.ticket,)

    async def forbidden_lease(*_args):
        raise AssertionError("Unmapped ticket was leased")

    monkeypatch.setattr(PostgresStore, "list_ready", ready)
    monkeypatch.setattr(PostgresStore, "try_lease", forbidden_lease)
    with pytest.raises(IsolationUnavailable, match="no controller-owned"):
        asyncio.run(run_isolated_coordinator(
            adapter.store, adapter, owner="controller", max_workers=1,
            max_spend_usd=Decimal("0"),
        ))


def test_rpc_adapter_cancellation_revokes_before_container_cleanup(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    lease = _lease()
    adapter = _adapter(tmp_path, lease)
    monkeypatch.setattr(PostgresStore, "current_lease_id", lambda *_args: lease.lease_id)
    monkeypatch.setattr(DockerComposeBoundary, "verified_snapshot",
                        lambda _self, **_kwargs: ("pinned", json.dumps(_config()).encode()))
    monkeypatch.setattr(DockerComposeBoundary, "attest_running_relay",
                        lambda _self, _snapshot: None)
    started = asyncio.Event()
    cleanup: list[str] = []
    snapshots: list[Path] = []

    async def fake_spawn(*args, **_kwargs):
        snapshots.append(Path(args[3]))
        return SimpleNamespace(returncode=None)

    async def blocked_stdio(_process, _envelope):
        started.set()
        await asyncio.Event().wait()

    def fake_run(command, **_kwargs):
        assert adapter.authority._sessions == {}
        cleanup.extend(command)
        return subprocess.CompletedProcess(command, 0)

    monkeypatch.setattr(asyncio, "create_subprocess_exec", fake_spawn)
    monkeypatch.setattr(isolation, "_bounded_communicate", blocked_stdio)
    monkeypatch.setattr(subprocess, "run", fake_run)

    async def cancel() -> None:
        task = asyncio.create_task(adapter.execute(lease))
        await asyncio.wait_for(started.wait(), timeout=2)
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task

    asyncio.run(cancel())
    assert cleanup[:3] == ["docker", "rm", "-f"]
    assert adapter.authority._sessions == {}
    assert len(snapshots) == 1 and not snapshots[0].exists()


def test_dispatcher_rejects_context_mismatch_before_real_worker(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    mission = {"ticket_id": "ticket-1", "persona": "owner"}
    digest = hashlib.sha256(json.dumps(mission, sort_keys=True,
                                       separators=(",", ":")).encode()).hexdigest()
    row = {
        "protocol": "swarm-rpc-worker-v1", "ticket_id": "ticket-1",
        "lease_id": "lease-1", "mode": "authenticated_discovery",
        "capability": "A" * 43, "mission_sha256": digest,
    }
    context = {"ticket": {"mission": mission}, "lease_id": "lease-1",
               "mode": "authenticated_discovery"}
    monkeypatch.setattr(dispatcher, "LeaseRpcClient",
                        lambda *_args: SimpleNamespace(call=lambda _operation: context,
                                                       close=lambda: None))
    monkeypatch.setattr(dispatcher, "execute_job",
                        lambda ticket_id, lease_id, _capability: {
                            "ticket_id": ticket_id, "lease_id": lease_id,
                        })
    assert dispatcher.dispatch(json.dumps(row).encode() + b"\n") == {
        "ticket_id": "ticket-1", "lease_id": "lease-1",
    }
    with pytest.raises(WorkerRpcError, match="context differs"):
        dispatcher.dispatch(json.dumps({**row, "mission_sha256": "0" * 64}).encode() + b"\n")
    with pytest.raises(WorkerRpcError, match="bounded"):
        dispatcher.dispatch(json.dumps(row).encode() + b"\n" + b"extra\n")


def test_rpc_adapter_bounds_untrusted_container_output() -> None:
    class Stdin:
        def write(self, _body):
            pass

        async def drain(self):
            pass

        def close(self):
            pass

    async def oversized() -> None:
        stdout, stderr = asyncio.StreamReader(), asyncio.StreamReader()
        stdout.feed_data(b"x" * (1024 * 1024 + 1))
        stdout.feed_eof()
        stderr.feed_eof()

        async def done():
            return 0

        process = SimpleNamespace(stdin=Stdin(), stdout=stdout, stderr=stderr, wait=done)
        with pytest.raises(IsolationUnavailable, match="byte limit"):
            await isolation._bounded_communicate(process, b"job\n")

    asyncio.run(oversized())

    async def failed() -> None:
        stdout, stderr = asyncio.StreamReader(), asyncio.StreamReader()
        stdout.feed_eof()
        stderr.feed_data(b"ISOLATED_RPC_JOB_FAILURE WorkerRpcError\npassword=secret\n")
        stderr.feed_eof()

        async def done():
            return 1

        process = SimpleNamespace(stdin=Stdin(), stdout=stdout, stderr=stderr, wait=done)
        with pytest.raises(IsolationUnavailable, match=r"\(WorkerRpcError\)") as caught:
            await isolation._bounded_communicate(process, b"job\n")
        assert "secret" not in str(caught.value)

    asyncio.run(failed())


def test_disposable_job_capability_file_is_private_and_revoked(tmp_path: Path) -> None:
    lease = _lease()
    payload = {
        "ticket_id": lease.ticket.id, "lease_id": lease.lease_id,
        "verdict": "BLOCKED", "evidence_ids": [], "cost_usd": "0",
        "detail": "fixture", "new_tickets": [], "help_requests": [], "candidate": None,
    }
    (tmp_path / "worker-result.txt").write_text(
        "SWARM_WORKER_RESULT_V1 " + json.dumps(payload) + "\n",
    )
    observed: list[str] = []

    class Store:
        def current_lease_id(self, _ticket_id, _mission):
            assert stat.S_IMODE((tmp_path / "job.json").stat().st_mode) == 0o600
            observed.append("private-before-commit")
            return lease.lease_id

        async def record_result(self, _lease, _result):
            observed.append("committed")

    class Authority:
        def register(self, *_args, **_kwargs):
            return "A" * 43

        def revoke(self, lease_id):
            assert lease_id == lease.lease_id
            observed.append("revoked")

    plan = SimpleNamespace(
        password_for_persona=lambda _persona: "fixture-secret",
        tenant_by_persona={"owner": "tenant-one"},
        login_url="http://target:8080/session", identity_url="http://target:8080/api/me",
        mode="bearer_json",
    )
    result = _dispatch_lease(Authority(), Store(), plan, lease, tmp_path,
                             mode="authenticated_discovery")
    assert result.verdict is WorkerVerdict.BLOCKED
    assert observed == ["private-before-commit", "committed", "revoked"]
    assert not (tmp_path / "job.json").exists()


def test_rpc_entry_rejects_in_process_worker_even_with_rpc_types(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    lease = _lease()
    adapter = _adapter(tmp_path, lease)
    monkeypatch.setattr(DockerComposeBoundary, "verify", lambda _self, **_kwargs: "pinned")
    monkeypatch.setattr(PostgresStore, "admission_edges", lambda _self, **_kwargs: ())
    assert make_isolated_coordinator(
        adapter.store, adapter, owner="controller", max_workers=1,
        max_spend_usd=Decimal("0"),
    ).worker is adapter
    with pytest.raises(IsolationUnavailable, match="container lease worker"):
        make_isolated_coordinator(
            adapter.store, object(), owner="controller", max_workers=1,
            max_spend_usd=Decimal("0"),
        )


def test_rpc_coordinator_registers_child_mode_after_committed_result(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    lease = _lease()
    adapter = _adapter(tmp_path, lease)
    edge = {"event_id": 9, "ticket_id": "admitted-child",
            "proposer_ticket_id": lease.ticket.id}
    visible = {"committed": False}
    monkeypatch.setattr(DockerComposeBoundary, "verify", lambda _self, **_kwargs: "pinned")
    monkeypatch.setattr(PostgresStore, "admission_edges",
                        lambda _self, *, after_event_id, limit: (
                            (edge,) if visible["committed"] and after_event_id < 9 else ()
                        ))
    observed: list[str] = []

    async def planner(_lease, _result):
        observed.append(adapter.modes.mode_for("admitted-child"))

    coordinator = make_isolated_coordinator(
        adapter.store, adapter, owner="controller", max_workers=1,
        max_spend_usd=Decimal("0"), on_committed_result=planner,
    )
    with pytest.raises(IsolationUnavailable, match="no controller-owned"):
        adapter.modes.mode_for("admitted-child")
    result = WorkerResult(
        lease.ticket.id, WorkerVerdict.OBSERVED, evidence_ids=("a" * 64,),
        new_tickets=(SimpleNamespace(id="admitted-child"),),
    )
    assert coordinator.on_committed_result is not None
    visible["committed"] = True
    asyncio.run(coordinator.on_committed_result(lease, result))
    assert observed == ["authenticated_discovery"]


def test_real_one_shot_dispatcher_uses_lease_rpc_in_relay_only_docker(
    tmp_path: Path,
) -> None:
    if shutil.which("docker") is None:
        pytest.skip("Docker CLI is not installed")
    if subprocess.run(["docker", "info"], capture_output=True, timeout=15).returncode:
        pytest.skip("Docker daemon is not available")
    case = HeldoutCase.fresh(secrets.randbelow(1_000_000), ExportBehavior.VULNERABLE)
    target_dir, controller_dir, output_dir = (
        tmp_path / "target", tmp_path / "controller", tmp_path / "output",
    )
    for path in (target_dir, controller_dir, output_dir):
        path.mkdir(mode=0o700)
    (target_dir / "case.json").write_text(json.dumps(asdict(case)))
    (controller_dir / "access.json").write_text(json.dumps({
        "accounts": [asdict(item) for item in case.accounts if item.username == "owner"],
    }))
    (controller_dir / "artifact.key").write_bytes(secrets.token_bytes(32))
    compose = Path(__file__).resolve().parents[1] / "compose.isolated-rpc-dispatcher.yaml"
    command = ["docker", "compose", "-f", str(compose), "-p", "swarmjob" + uuid4().hex[:8]]
    env = {
        **os.environ,
        "ISOLATED_TARGET_DIR": str(target_dir),
        "ISOLATED_CONTROLLER_DIR": str(controller_dir),
        "ISOLATED_OUTPUT_DIR": str(output_dir),
    }
    try:
        rendered = subprocess.run([*command, "config", "--format", "json"],
                                  capture_output=True, text=True, env=env,
                                  check=True, timeout=20)
        services = json.loads(rendered.stdout)["services"]
        assert set(services["worker"]["networks"]) == {"worker_net"}
        assert set(services["relay"]["networks"]) == {"worker_net", "target_net"}
        assert not services["worker"].get("environment")
        assert not services["worker"].get("volumes")
        assert all("ports" not in item for item in services.values())
        start = subprocess.run([*command, "up", "--build", "-d", "postgres", "target", "relay"],
                               capture_output=True, text=True, env=env, timeout=120)
        assert start.returncode == 0, start.stderr[-3000:]
        job = output_dir / "job.json"
        deadline = time.monotonic() + 35
        while not job.exists() and time.monotonic() < deadline:
            time.sleep(0.1)
        assert job.exists(), subprocess.run([*command, "logs", "relay"], capture_output=True,
                                            text=True, env=env).stdout[-3000:]
        assert stat.S_IMODE(job.stat().st_mode) == 0o600
        envelope = job.read_text()
        worker = subprocess.run([
            *command, "run", "--no-deps", "--rm", "--pull", "never", "-T", "worker",
        ], input=envelope, capture_output=True, text=True, env=env, timeout=90)
        assert worker.returncode == 0, worker.stderr[-3000:]
        assert "ISOLATED_RPC_BOUNDARY relay_only" in worker.stdout
        assert "SWARM_WORKER_RESULT_V1 " in worker.stdout
        _publish_private_file(output_dir / "worker-result.txt", worker.stdout.encode())
        deadline = time.monotonic() + 30
        logs = ""
        while "ISOLATED_RPC_JOB_RESULT " not in logs and time.monotonic() < deadline:
            logs = subprocess.run([*command, "logs", "relay"], capture_output=True,
                                  text=True, env=env, timeout=10).stdout
            time.sleep(0.1)
        markers = [line.split("ISOLATED_RPC_JOB_RESULT ", 1)[1] for line in logs.splitlines()
                   if "ISOLATED_RPC_JOB_RESULT " in line]
        assert len(markers) == 1, logs[-3000:]
        outcome = json.loads(markers[0])
        assert outcome["fixture_only"]
        assert outcome["verdict"] == "OBSERVED"
        assert outcome["evidence_count"] >= 1
        assert outcome["requests_reserved"] > 0
        assert outcome["new_tickets"] >= 1
        assert all(account.password not in worker.stdout + worker.stderr + logs
                   for account in case.accounts)
    finally:
        subprocess.run([*command, "down", "--volumes", "--remove-orphans"],
                       capture_output=True, text=True, env=env, timeout=60)


@pytest.mark.parametrize(
    ("behavior", "expected_verified", "expected_rejected"),
    ((ExportBehavior.VULNERABLE, 1, 0), (ExportBehavior.TRANSIENT, 0, 1)),
)
def test_real_per_lease_discovery_to_observed_read_and_independent_verification(
    tmp_path: Path, behavior: ExportBehavior,
    expected_verified: int, expected_rejected: int,
) -> None:
    if shutil.which("docker") is None:
        pytest.skip("Docker CLI is not installed")
    if subprocess.run(["docker", "info"], capture_output=True, timeout=15).returncode:
        pytest.skip("Docker daemon is not available")
    case = HeldoutCase.fresh(secrets.randbelow(1_000_000), behavior)
    target_dir, controller_dir, output_dir = (
        tmp_path / "target", tmp_path / "controller", tmp_path / "output",
    )
    for path in (target_dir, controller_dir, output_dir):
        path.mkdir(mode=0o700)
    (target_dir / "case.json").write_text(json.dumps(asdict(case)))
    (controller_dir / "access.json").write_text(json.dumps({
        "accounts": [asdict(item) for item in case.accounts
                     if item.username in {"owner", "peer"}],
        "protected_access": asdict(ProtectedAccessExpectation(
            source="operator-provided disposable held-out authorization contract",
        )),
    }))
    (controller_dir / "artifact.key").write_bytes(secrets.token_bytes(32))
    compose = Path(__file__).resolve().parents[1] / "compose.isolated-rpc-dispatcher.yaml"
    command = ["docker", "compose", "-f", str(compose), "-p", "swarmroute" + uuid4().hex[:8]]
    env = {
        **os.environ,
        "ISOLATED_TARGET_DIR": str(target_dir),
        "ISOLATED_CONTROLLER_DIR": str(controller_dir),
        "ISOLATED_OUTPUT_DIR": str(output_dir),
        "ISOLATED_FULL_ROUTE": "1",
    }
    outputs: list[str] = []
    try:
        rendered = subprocess.run([*command, "config", "--format", "json"],
                                  capture_output=True, text=True, env=env,
                                  check=True, timeout=20)
        services = json.loads(rendered.stdout)["services"]
        assert set(services["worker"]["networks"]) == {"worker_net"}
        assert not services["worker"].get("environment")
        assert not services["worker"].get("volumes")
        assert all("ports" not in item for item in services.values())
        start = subprocess.run([*command, "up", "--build", "-d", "postgres", "target", "relay"],
                               capture_output=True, text=True, env=env, timeout=120)
        assert start.returncode == 0, start.stderr[-3000:]
        deadline = time.monotonic() + 210
        index = 0
        logs = ""
        while time.monotonic() < deadline:
            job = output_dir / f"job-{index:03d}.json"
            if job.exists():
                assert stat.S_IMODE(job.stat().st_mode) == 0o600
                envelope = job.read_text()
                worker = subprocess.run([
                    *command, "run", "--no-deps", "--rm", "--pull", "never", "-T", "worker",
                ], input=envelope, capture_output=True, text=True, env=env, timeout=90)
                if worker.returncode:
                    relay_logs = subprocess.run(
                        [*command, "logs", "relay"], capture_output=True,
                        text=True, env=env, timeout=10,
                    )
                    diagnostic = (worker.stdout + worker.stderr
                                  + relay_logs.stdout + relay_logs.stderr)[-6000:]
                    for account in case.accounts:
                        diagnostic = diagnostic.replace(account.password, "[REDACTED]")
                    diagnostic = diagnostic.replace(
                        json.loads(envelope)["capability"], "[REDACTED]",
                    )
                    pytest.fail("isolated worker failed with redacted relay diagnostics:\n"
                                + diagnostic)
                assert "ISOLATED_RPC_BOUNDARY relay_only" in worker.stdout
                assert "SWARM_WORKER_RESULT_V1 " in worker.stdout
                outputs.append(worker.stdout + worker.stderr)
                result_file = output_dir / f"worker-result-{index:03d}.txt"
                _publish_private_file(result_file, worker.stdout.encode())
                assert stat.S_IMODE(result_file.stat().st_mode) == 0o600
                index += 1
                continue
            logs = subprocess.run([*command, "logs", "relay"], capture_output=True,
                                  text=True, env=env, timeout=10).stdout
            if "ISOLATED_RPC_JOB_RESULT " in logs:
                break
            time.sleep(0.1)
        markers = [line.split("ISOLATED_RPC_JOB_RESULT ", 1)[1] for line in logs.splitlines()
                   if "ISOLATED_RPC_JOB_RESULT " in line]
        assert len(markers) == 1, logs[-6000:]
        outcome = json.loads(markers[0])
        assert outcome["fixture_only"]
        assert outcome["mode_counts"]["authenticated_discovery"] >= 2
        assert outcome["mode_counts"]["observed_read"] >= 1
        assert outcome["observed_descriptors"] >= 1
        assert "CANDIDATE" in outcome["read_verdicts"]
        assert outcome["verified_candidates"] == expected_verified, json.dumps(outcome, sort_keys=True)
        assert outcome["rejected_proofs"] == expected_rejected, json.dumps(outcome, sort_keys=True)
        assert 0 < outcome["requests_reserved"] <= outcome["request_cap"]
        assert index == sum(outcome["mode_counts"].values())
        assert all(account.password not in logs + "".join(outputs)
                   for account in case.accounts)
    finally:
        subprocess.run([*command, "down", "--volumes", "--remove-orphans"],
                       capture_output=True, text=True, env=env, timeout=60)
