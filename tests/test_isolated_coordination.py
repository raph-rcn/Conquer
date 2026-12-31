"""Fail-closed production entry point and typed container result checks."""

from __future__ import annotations

import asyncio
from copy import deepcopy
from decimal import Decimal
import json
from pathlib import Path
import os
import shutil
import subprocess
import time
from types import SimpleNamespace

import pytest

from swarm_harness.auth_discovery import AuthPlan
from swarm_harness.contracts import EngagementPolicy, MissionTicket
from swarm_harness.coordination import DynamicCoordinator, Lease, SpecialistRegistration, WorkerResult, WorkerVerdict
from swarm_harness.isolated_coordination import (
    DockerComposeBoundary, DockerComposeLeaseWorker, DockerComposeRpcLeaseWorker,
    IsolationUnavailable, RpcTicketModes,
    _result_from_wire, make_isolated_coordinator, run_isolated_coordinator,
)
from swarm_harness.isolated_rpc_controller import LeaseRpcAuthority
from swarm_harness.isolated_read_verifier import VERIFIER_ROLES
from swarm_harness.storage import PostgresStore, StoredTicket


def _config() -> dict:
    return {
        "services": {
            "worker": {
                "image": "registry.invalid/swarm/worker@sha256:" + "a" * 64,
                "networks": {"worker_net": None}, "read_only": True,
                "cap_drop": ["ALL"], "security_opt": ["no-new-privileges:true"],
                "user": "10001:10001", "environment": {},
                "volumes": [
                    {"type": "volume", "source": "fixture", "target": "/run/secrets", "read_only": True},
                    {"type": "volume", "source": "exchange", "target": "/exchange", "read_only": False},
                ],
            },
            "relay": {"networks": {"worker_net": None, "target_net": None},
                      "image": "registry.invalid/swarm/relay@sha256:" + "b" * 64},
            "target": {"networks": {"target_net": None}},
            "postgres": {"networks": {"target_net": None}},
        },
        "networks": {
            "worker_net": {"internal": True, "driver": "bridge", "driver_opts": {
                "com.docker.network.bridge.gateway_mode_ipv4": "isolated",
            }},
            "target_net": {"internal": True},
        },
    }


def _ticket() -> StoredTicket:
    mission = MissionTicket(
        engagement_id="eng", target_url="http://target:8080/health", persona="tester",
        hypothesis="Observe an admitted local route", permitted_tools=("proxied_http",),
        permitted_actions=("read",), expected_evidence=("raw_http",),
        success_criterion="exact response", stop_criterion="scope mismatch",
        request_budget=1,
    )
    return StoredTicket.from_mission(mission)


def _lease() -> Lease:
    return Lease(_ticket(), "lease-1", "controller", 1, time.monotonic() + 10, "key")


def _boundary(tmp_path: Path) -> DockerComposeBoundary:
    compose = tmp_path / "compose.yaml"
    compose.write_text("services: {}\n")
    return DockerComposeBoundary(compose, "swarmtest")


def _rpc_adapter(store: PostgresStore, boundary: DockerComposeBoundary,
                 ticket_id: str = "ticket-1") -> DockerComposeRpcLeaseWorker:
    policy = EngagementPolicy(
        engagement_id=store.engagement_id, allowed_origins=("http://target:8080",),
        allowed_personas=("tester",), allowed_actions=("authenticate", "read"),
        allowed_ip_networks=("127.0.0.1/32",), max_requests=10,
        allow_mutations=True,
    )
    authority = LeaseRpcAuthority(
        store, policy, SimpleNamespace(requires_grant=True), object(),
    )
    plan = AuthPlan(
        login_url="http://target:8080/session", identity_url="http://target:8080/api/me",
        tenant_by_persona={"tester": "tenant-one"},
        password_for_persona=lambda _persona: "fixture-secret",
    )
    return DockerComposeRpcLeaseWorker(
        store, boundary, authority, plan, RpcTicketModes((ticket_id,)),
    )


def test_boundary_accepts_only_pinned_relay_topology() -> None:
    assert DockerComposeBoundary.validate_config(_config()).endswith("a" * 64)
    changes = [
        lambda c: c["services"]["worker"].update(image="swarm-worker:latest"),
        lambda c: c["services"]["relay"].update(image="swarm-relay:latest"),
        lambda c: c["services"]["worker"]["networks"].update(target_net=None),
        lambda c: c["networks"]["worker_net"].update(internal=False),
        lambda c: c["services"]["target"]["networks"].update(worker_net=None),
        lambda c: c["services"]["worker"].update(read_only=False),
        lambda c: c["services"]["worker"].update(cap_add=["NET_ADMIN"]),
        lambda c: c["services"]["worker"].update(
            security_opt=["no-new-privileges:true", "seccomp:unconfined"]),
        lambda c: c["services"]["worker"].update(
            security_opt=["no-new-privileges:true", "apparmor:unconfined"]),
        lambda c: c["services"]["worker"].update(
            security_opt=["no-new-privileges:true", "label:disable"]),
        lambda c: c["services"]["worker"].update(user="0:0"),
        lambda c: c["services"]["worker"].update(volumes_from=["relay:rw"]),
        lambda c: c["services"]["worker"].update(extra_hosts=["host.docker.internal:host-gateway"]),
        lambda c: c["services"]["worker"].update(ports=["8080:8080"]),
        lambda c: c["services"]["worker"].update(pid="service:relay"),
        lambda c: c["services"]["worker"].update(ipc="service:relay"),
        lambda c: c["services"]["worker"].update(uts="host"),
        lambda c: c["services"]["worker"].update(userns_mode="host"),
        lambda c: c["services"]["worker"].update(cgroup="host"),
        lambda c: c["services"]["worker"]["environment"].update(DATABASE_URL="postgres://db"),
        lambda c: c["services"]["worker"]["volumes"].append(
            {"type": "bind", "source": "/var/run/docker.sock", "target": "/var/run/docker.sock", "read_only": True}),
        lambda c: c["services"]["worker"]["volumes"].append(
            {"type": "volume", "source": "other", "target": "/other", "read_only": False}),
        lambda c: c["services"]["worker"]["volumes"].append(
            {"type": "volume", "source": "other", "target": "/other", "read_only": True}),
    ]
    for change in changes:
        config = deepcopy(_config())
        change(config)
        with pytest.raises(IsolationUnavailable):
            DockerComposeBoundary.validate_config(config)


def test_normalized_compose_cannot_inherit_relay_mounts() -> None:
    if shutil.which("docker") is None:
        pytest.skip("Docker Compose CLI is unavailable")
    source = """\
services:
  worker:
    image: registry.invalid/swarm/worker@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
    networks: [worker_net]
    read_only: true
    cap_drop: [ALL]
    security_opt: [no-new-privileges:true]
    user: '10001:10001'
    volumes_from: [relay:rw]
  relay:
    image: registry.invalid/swarm/relay@sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb
    networks: [worker_net, target_net]
    volumes: [relay_secret:/run/secrets:rw]
  target:
    image: alpine:3.20
    networks: [target_net]
networks:
  worker_net:
    internal: true
    driver: bridge
    driver_opts:
      com.docker.network.bridge.gateway_mode_ipv4: isolated
  target_net:
    internal: true
volumes:
  relay_secret: {}
"""
    def normalized(compose: str) -> dict:
        rendered = subprocess.run(
            ["docker", "compose", "-f", "-", "config", "--format", "json"],
            input=compose, capture_output=True, text=True, timeout=20,
        )
        assert rendered.returncode == 0, rendered.stderr
        return json.loads(rendered.stdout)

    config = normalized(source)
    assert config["services"]["worker"]["volumes_from"] == ["relay:rw"]
    baseline = normalized(source.replace("    volumes_from: [relay:rw]\n", ""))
    assert DockerComposeBoundary.validate_config(baseline, rpc_worker=True).endswith("a" * 64)
    with pytest.raises(IsolationUnavailable, match="inherited mounts"):
        DockerComposeBoundary.validate_config(config, rpc_worker=True)
    unknown = deepcopy(baseline)
    unknown["services"]["worker"]["device_cgroup_rules"] = ["a *:* rwm"]
    with pytest.raises(IsolationUnavailable, match="unapproved Compose fields"):
        DockerComposeBoundary.validate_config(unknown, rpc_worker=True)


def test_boundary_preflight_inspects_both_pinned_images(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    boundary = _boundary(tmp_path)
    commands = []

    def fake_run(command, **_kwargs):
        commands.append(command)
        if command[-3:] == ["config", "--format", "json"]:
            return subprocess.CompletedProcess(command, 0, stdout=json.dumps(_config()))
        return subprocess.CompletedProcess(command, 0, stdout="[]")

    monkeypatch.setattr(subprocess, "run", fake_run)
    assert boundary.verify().endswith("a" * 64)
    assert commands[1][0:3] == ["docker", "image", "inspect"]
    assert commands[1][-2].endswith("a" * 64)
    assert commands[1][-1].endswith("b" * 64)


def test_private_normalized_snapshot_replays_same_compose_worker(tmp_path: Path) -> None:
    if shutil.which("docker") is None:
        pytest.skip("Docker Compose CLI is unavailable")
    source = Path(__file__).resolve().parents[1] / "compose.isolated-rpc-dispatcher.yaml"
    boundary = DockerComposeBoundary(source, "snapshotcheck")
    env = {
        **os.environ,
        "ISOLATED_TARGET_DIR": str(tmp_path / "target"),
        "ISOLATED_CONTROLLER_DIR": str(tmp_path / "controller"),
        "ISOLATED_OUTPUT_DIR": str(tmp_path / "output"),
    }
    rendered = subprocess.run([*boundary._command(), "config", "--format", "json"],
                              capture_output=True, text=True, env=env, check=True, timeout=20)
    folder, snapshot = boundary.private_snapshot_file(rendered.stdout.encode())
    try:
        replayed = subprocess.run([
            "docker", "compose", "-f", str(snapshot), "-p", boundary.project,
            "config", "--format", "json",
        ], capture_output=True, text=True, env=env, check=True, timeout=20)
        before, after = json.loads(rendered.stdout), json.loads(replayed.stdout)
        assert before["services"]["worker"] == after["services"]["worker"]
        assert before["networks"] == after["networks"]
    finally:
        folder.cleanup()
    assert not snapshot.exists()


class _RawWorker:
    called = False

    async def execute(self, lease: Lease) -> WorkerResult:
        self.called = True
        return WorkerResult(lease.ticket.id, WorkerVerdict.BLOCKED)


def test_entry_point_rejects_in_process_generic_worker_before_leasing() -> None:
    store = PostgresStore("postgresql://unused", "eng")
    raw = _RawWorker()
    with pytest.raises(IsolationUnavailable, match="container lease worker"):
        make_isolated_coordinator(
            store, raw, owner="controller", max_workers=1, max_spend_usd=Decimal("0"),
        )
    assert not raw.called


def test_entry_point_rejects_in_process_specialist(tmp_path: Path) -> None:
    raw = _RawWorker()
    registration = SpecialistRegistration("review_v1", raw, request_budget=1)
    store = PostgresStore("postgresql://unused", "eng", specialists={"review_v1": registration})
    container = _rpc_adapter(store, _boundary(tmp_path))
    with pytest.raises(IsolationUnavailable, match="Every specialist"):
        make_isolated_coordinator(
            store, container, owner="controller", max_workers=1, max_spend_usd=Decimal("0"),
        )
    assert not raw.called


def test_entry_point_accepts_only_verified_rpc_adapter(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    store = PostgresStore("postgresql://unused", "eng")
    boundary = _boundary(tmp_path)
    verified = []
    monkeypatch.setattr(DockerComposeBoundary, "verify", lambda self, **kwargs: verified.append((self.project, kwargs)))
    monkeypatch.setattr(PostgresStore, "admission_edges", lambda _self, **_kwargs: ())
    adapter = _rpc_adapter(store, boundary)
    coordinator = make_isolated_coordinator(
        store, adapter, owner="controller", max_workers=1, max_spend_usd=Decimal("0"),
    )
    assert isinstance(coordinator, DynamicCoordinator)
    assert verified == [("swarmtest", {"rpc_worker": True})]


def test_legacy_relay_secret_source_is_rejected_by_production_gate(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    config = _config()
    config["services"]["worker"]["volumes"][0]["source"] = "relay_secret"
    config["services"]["relay"]["volumes"] = [
        {"type": "volume", "source": "relay_secret",
         "target": "/run/controller", "read_only": False},
    ]
    # This normalized legacy configuration shares the relay's secret volume.
    # Its local validator permits it; the production entry points must not.
    assert DockerComposeBoundary.validate_config(config).endswith("a" * 64)
    with pytest.raises(IsolationUnavailable, match="RPC worker must receive no"):
        DockerComposeBoundary.validate_config(config, rpc_worker=True)
    store = PostgresStore("postgresql://unused", "eng")
    adapter = DockerComposeLeaseWorker(
        store, _boundary(tmp_path), {"ticket-1": "authenticated_discovery"},
    )
    verified = []
    monkeypatch.setattr(DockerComposeBoundary, "verify", lambda *_args, **_kwargs: verified.append(True))
    with pytest.raises(IsolationUnavailable, match="fixture-only"):
        make_isolated_coordinator(
            store, adapter, owner="controller", max_workers=1,
            max_spend_usd=Decimal("0"),
        )
    with pytest.raises(IsolationUnavailable, match="fixture-only"):
        asyncio.run(run_isolated_coordinator(
            store, adapter, owner="controller", max_workers=1,
            max_spend_usd=Decimal("0"),
        ))
    assert verified == []


def test_unmapped_ticket_fails_closed_without_a_db_or_container_call(tmp_path: Path) -> None:
    store = PostgresStore("postgresql://unused", "eng")
    adapter = DockerComposeLeaseWorker(store, _boundary(tmp_path), {"other": "authenticated_discovery"})
    with pytest.raises(IsolationUnavailable, match="no admitted isolated worker mode"):
        asyncio.run(adapter.execute(_lease()))


def test_run_entry_point_rejects_unmapped_ready_ticket_before_leasing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    store = PostgresStore("postgresql://unused", "eng")
    adapter = _rpc_adapter(store, _boundary(tmp_path), "other")
    monkeypatch.setattr(DockerComposeBoundary, "verify", lambda _self, **_kwargs: "pinned")
    monkeypatch.setattr(PostgresStore, "admission_edges", lambda _self, **_kwargs: ())

    async def ready(_self):
        return (_ticket(),)

    async def forbidden_lease(*_args):
        raise AssertionError("unmapped work was leased")

    monkeypatch.setattr(PostgresStore, "list_ready", ready)
    monkeypatch.setattr(PostgresStore, "try_lease", forbidden_lease)
    with pytest.raises(IsolationUnavailable, match="no controller-owned"):
        asyncio.run(run_isolated_coordinator(
            store, adapter, owner="controller", max_workers=1, max_spend_usd=Decimal("0"),
        ))


def test_adapter_launches_named_container_with_canonical_stdin_envelope(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    lease = _lease()
    store = PostgresStore("postgresql://unused", "eng")
    boundary = _boundary(tmp_path)
    adapter = DockerComposeLeaseWorker(
        store, boundary, {lease.ticket.id: "authenticated_discovery"},
    )
    monkeypatch.setattr(PostgresStore, "current_lease_id", lambda *_args: lease.lease_id)
    def verified(_self):
        boundary.compose_file.write_text("services:\n  worker:\n    image: unpinned:latest\n")
        return "pinned", json.dumps(_config()).encode()

    monkeypatch.setattr(DockerComposeBoundary, "verified_snapshot", verified)
    captured = {}
    payload = {
        "ticket_id": lease.ticket.id, "lease_id": lease.lease_id,
        "verdict": "OBSERVED", "evidence_ids": ["a" * 64],
        "cost_usd": "0", "detail": "fixture", "new_tickets": [],
        "help_requests": [], "candidate": None,
    }

    class _Process:
        returncode = 0

        async def communicate(self, stdin: bytes):
            captured["stdin"] = stdin
            return ("SWARM_WORKER_RESULT_V1 " + json.dumps(payload)).encode(), b""

    async def fake_spawn(*args, **_kwargs):
        captured["command"] = args
        captured["snapshot_path"] = Path(args[3])
        captured["snapshot_worker"] = json.loads(Path(args[3]).read_text())["services"]["worker"]
        return _Process()

    monkeypatch.setattr(asyncio, "create_subprocess_exec", fake_spawn)
    result = asyncio.run(adapter.execute(lease))
    assert result.verdict is WorkerVerdict.OBSERVED
    assert ("run", "--no-deps", "--rm", "--pull", "never", "-T") == captured["command"][6:12]
    assert captured["command"][-1] == "authenticated_discovery"
    assert captured["snapshot_worker"]["image"].endswith("a" * 64)
    assert captured["snapshot_path"] != boundary.compose_file
    assert not captured["snapshot_path"].exists()
    envelope = json.loads(captured["stdin"])
    assert envelope["ticket"] == json.loads(json.dumps(lease.ticket.mission.to_record()))
    assert envelope["lease_id"] == lease.lease_id


def test_container_result_is_bound_to_exact_lease() -> None:
    lease = _lease()
    payload = {
        "ticket_id": lease.ticket.id, "lease_id": lease.lease_id,
        "verdict": "OBSERVED", "evidence_ids": ["a" * 64],
        "cost_usd": "0", "detail": "https://user:secret@target.invalid/private?token=secret",
        "new_tickets": [], "help_requests": [], "candidate": None,
    }
    raw = ("SWARM_WORKER_RESULT_V1 " + json.dumps(payload)).encode()
    result = _result_from_wire(raw, lease)
    assert result.verdict is WorkerVerdict.OBSERVED
    assert result.evidence_ids == ("a" * 64,)
    assert result.detail == "Isolated worker observed admitted action; inspect evidence"
    assert "secret" not in result.detail
    planned = _result_from_wire(("SWARM_WORKER_RESULT_V1 " + json.dumps({
        **payload, "verdict": "PLANNED",
    })).encode(), lease)
    assert planned.verdict is WorkerVerdict.PLANNED
    assert planned.detail == "Isolated worker proposed bounded work; controller admission required"
    for changed in ({**payload, "lease_id": "wrong"}, {**payload, "evidence_ids": ["bad"]},
                    {**payload, "verdict": "VERIFIED"}):
        with pytest.raises(IsolationUnavailable):
            _result_from_wire(("SWARM_WORKER_RESULT_V1 " + json.dumps(changed)).encode(), lease)
    with pytest.raises(IsolationUnavailable, match="unique"):
        _result_from_wire(raw + b"\n" + raw, lease)


def test_verifier_wire_retains_only_typed_digest_roles_for_finalization() -> None:
    lease = _lease()
    refs = {role: f"{index:064x}" for index, role in enumerate(VERIFIER_ROLES, 1)}
    payload = {
        "ticket_id": lease.ticket.id, "lease_id": lease.lease_id,
        "verdict": "OBSERVED", "evidence_ids": list(refs.values()),
        "cost_usd": "0", "detail": json.dumps({"verifier_refs": refs}),
        "new_tickets": [], "help_requests": [], "candidate": None,
    }

    def parse(row: dict) -> WorkerResult:
        return _result_from_wire(
            ("SWARM_WORKER_RESULT_V1 " + json.dumps(row)).encode(),
            lease, mode="observed_read_verifier",
        )

    result = parse(payload)
    assert result.verdict is WorkerVerdict.OBSERVED
    assert json.loads(result.detail) == {"verifier_refs": refs}
    assert result.evidence_ids == tuple(refs.values())
    assert "secret" not in result.detail
    failed_auth = parse({
        **payload, "verdict": "BLOCKED", "evidence_ids": [refs["owner_login"]],
        "detail": json.dumps({"verifier_refs": {"failed_auth_0": refs["owner_login"]}}),
    })
    assert json.loads(failed_auth.detail) == {
        "verifier_refs": {"failed_auth_0": refs["owner_login"]},
    }

    for detail in (
        {"verifier_refs": refs, "rationale": "private secret"},
        {"verifier_refs": {**refs, "other": "a" * 64}},
        {"verifier_refs": {**refs, "candidate": "private secret"}},
        {"verifier_refs": {**refs, "candidate": refs["owner_login"]}},
        {"verifier_refs": {"failed_auth_8": refs["owner_login"]}},
    ):
        with pytest.raises(IsolationUnavailable, match="typed lease validation"):
            parse({**payload, "detail": json.dumps(detail)})
    with pytest.raises(IsolationUnavailable, match="typed lease validation"):
        parse({**payload, "detail": '{"verifier_refs":{},"verifier_refs":{}}'})
    with pytest.raises(IsolationUnavailable, match="typed lease validation"):
        parse({**payload, "evidence_ids": payload["evidence_ids"][:-1]})


def test_typed_verifier_result_reaches_existing_finalization_path(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from swarm_harness.authz_assessment import ProtectedAccessExpectation
    from swarm_harness.contracts import CandidateStatus
    from swarm_harness.authz_verifier import ObservedReadVerifier
    from swarm_harness.isolated_verifier_controller import IsolatedObservedReadVerifier
    import swarm_harness.isolated_verifier_controller as verifier_controller

    lease = _lease()
    digest = "a" * 64
    wire = {
        "ticket_id": lease.ticket.id, "lease_id": lease.lease_id,
        "verdict": "BLOCKED", "evidence_ids": [digest], "cost_usd": "0",
        "detail": json.dumps({"verifier_refs": {"failed_auth_0": digest}}),
        "new_tickets": [], "help_requests": [], "candidate": None,
    }
    result = _result_from_wire(
        ("SWARM_WORKER_RESULT_V1 " + json.dumps(wire)).encode(),
        lease, mode="observed_read_verifier",
    )
    descriptor = SimpleNamespace(
        candidate_href_relation="export_href", protected_kind="private_export",
        owner_persona="owner", owner_tenant="tenant-one",
        attacker_persona="peer", attacker_tenant="tenant-two",
        owner_login_ref="b" * 64, owner_identity_ref="c" * 64,
        attacker_login_ref="d" * 64, attacker_identity_ref="e" * 64,
    )
    urls = SimpleNamespace(
        owner_export_url="https://local.invalid/owner/export",
        peer_export_url="https://local.invalid/peer/export",
        wrong_object_url="https://local.invalid/wrong/export",
        owner_object_url="https://local.invalid/owner",
    )
    monkeypatch.setattr(verifier_controller, "read_control_plan", lambda *_args: urls)
    monkeypatch.setattr(ObservedReadVerifier, "_source_sessions",
                        lambda *_args: ("owner-source", "peer-source", ("f" * 64, "1" * 64)))

    class Store:
        def __init__(self) -> None:
            self.recorded: list[dict] = []

        def record_verification(self, *args, **kwargs):
            self.recorded.append({"args": args, "kwargs": kwargs})
            return "blocked-run"

    store = Store()
    contract = ProtectedAccessExpectation("synthetic owner-only contract")
    adjudicator = IsolatedObservedReadVerifier(
        object(), SimpleNamespace(mode="bearer_json", login_url="https://local.invalid/login",
                                  identity_url="https://local.invalid/identity"),
        {"hunter-ticket": descriptor}, store, object(), lambda _digest: "unused",
        contract, None,
    )
    adjudicator.finalize_capture(
        lease, SimpleNamespace(candidate_id="candidate-one", hunter_ticket_id="hunter-ticket"),
        result,
    )
    assert store.recorded[0]["args"][2] is CandidateStatus.BLOCKED
    assert store.recorded[0]["kwargs"]["baseline_artifacts"] == ()


def test_container_launch_failure_does_not_expose_os_error_text(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    lease = _lease()
    store = PostgresStore("postgresql://unused", "eng")
    boundary = _boundary(tmp_path)
    adapter = DockerComposeLeaseWorker(
        store, boundary, {lease.ticket.id: "authenticated_discovery"},
    )
    monkeypatch.setattr(PostgresStore, "current_lease_id", lambda *_args: lease.lease_id)
    monkeypatch.setattr(
        DockerComposeBoundary, "verified_snapshot",
        lambda _self: ("pinned", json.dumps(_config()).encode()),
    )
    secret = "https://user:password@target.invalid/?token=hidden"

    async def fail_spawn(*_args, **_kwargs):
        raise OSError(secret)

    monkeypatch.setattr(asyncio, "create_subprocess_exec", fail_spawn)
    with pytest.raises(IsolationUnavailable, match="Container launch or I/O unavailable") as error:
        asyncio.run(adapter.execute(lease))
    assert secret not in str(error.value)
