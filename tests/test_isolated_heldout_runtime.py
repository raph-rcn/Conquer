"""Randomized disposable target with real discovery/read workers in Docker."""

from __future__ import annotations

from dataclasses import asdict
import asyncio
import json
import os
from pathlib import Path
import secrets
import shutil
import subprocess
from threading import Event
from types import SimpleNamespace
from uuid import uuid4

import pytest

from swarm_harness.heldout_target import ExportBehavior, HeldoutCase
from swarm_harness.authz_assessment import ProtectedAccessExpectation
from swarm_harness.isolated_heldout_runtime import RemoteServiceRouter, TypedDispatchRegistry
from swarm_harness.isolated_rpc_worker import LeaseRpcClient, WorkerRpcError


COMPOSE = Path(__file__).resolve().parents[1] / "compose.isolated-heldout.yaml"


def test_dispatch_registry_recovers_only_children_of_typed_discovery_parents() -> None:
    registry = TypedDispatchRegistry(("root",))
    registry.recover_children([
        {"event_id": 4, "event_type": "TICKET_ADMITTED", "ticket_id": "grandchild",
         "payload": {"proposer_ticket_id": "child"}},
        {"event_id": 2, "event_type": "TICKET_ADMITTED", "ticket_id": "child",
         "payload": {"proposer_ticket_id": "root"}},
        {"event_id": 3, "event_type": "TICKET_ADMITTED", "ticket_id": "unrelated",
         "payload": {"proposer_ticket_id": "unknown"}},
    ])
    assert registry.mode_for("child") == "authenticated_discovery"
    assert registry.mode_for("grandchild") == "authenticated_discovery"
    with pytest.raises(RuntimeError, match="no controller-owned"):
        registry.mode_for("unrelated")


def test_missing_controller_rpc_fails_closed() -> None:
    client = LeaseRpcClient("ticket", "lease", "A" * 43, host="127.0.0.1", port=1)
    with pytest.raises(WorkerRpcError, match="unavailable"):
        client.call("context")


def test_cancelled_remote_dispatch_revokes_lease_before_worker_thread_returns() -> None:
    started, release = Event(), Event()

    class Authority:
        def __init__(self) -> None:
            self.revoked: list[str] = []

        def register(self, *_args, **_kwargs) -> str:
            return "lease-capability"

        def revoke(self, lease_id: str) -> None:
            self.revoked.append(lease_id)

    authority = Authority()
    plan = SimpleNamespace(
        password_for_persona=lambda _persona: "synthetic-password",
        tenant_by_persona={"owner": "tenant-one"},
        login_url="http://target/login", identity_url="http://target/me",
        mode="bearer_json",
    )
    lease = SimpleNamespace(
        lease_id="lease-cancelled",
        ticket=SimpleNamespace(id="seed", mission=SimpleNamespace(persona="owner")),
    )
    router = RemoteServiceRouter(authority, plan, TypedDispatchRegistry(("seed",)), {})

    def blocked_worker(_lease, _token):
        started.set()
        release.wait(timeout=5)
        raise OSError("abandoned worker call")

    router._execute_sync = blocked_worker

    async def cancel() -> None:
        task = asyncio.create_task(router.execute(lease))
        try:
            assert await asyncio.to_thread(started.wait, 2)
            task.cancel()
            with pytest.raises(asyncio.CancelledError):
                await task
            assert authority.revoked == [lease.lease_id]
        finally:
            release.set()

    try:
        asyncio.run(cancel())
    finally:
        release.set()


@pytest.mark.parametrize("behavior", (ExportBehavior.VULNERABLE, ExportBehavior.TRANSIENT))
def test_isolated_workers_reach_independent_heldout_verification(
    tmp_path: Path, behavior: ExportBehavior,
) -> None:
    if shutil.which("docker") is None:
        pytest.skip("Docker CLI is not installed")
    if subprocess.run(["docker", "info"], capture_output=True, timeout=15).returncode:
        pytest.skip("Docker daemon is not available")
    case = HeldoutCase.fresh(secrets.randbelow(1_000_000), behavior)
    target_dir = tmp_path / "target"
    controller_dir = tmp_path / "controller"
    output_dir = tmp_path / "output"
    for path in (target_dir, controller_dir, output_dir):
        path.mkdir(mode=0o700)
    (target_dir / "case.json").write_text(json.dumps(asdict(case)))
    (controller_dir / "access.json").write_text(json.dumps({
        "accounts": [asdict(item) for item in case.accounts if item.username in {"owner", "peer"}],
        "protected_access": asdict(ProtectedAccessExpectation(
            source="operator-provided disposable held-out authorization contract",
        )),
    }))
    (controller_dir / "artifact.key").write_bytes(secrets.token_bytes(32))
    project = "swarmrpc" + uuid4().hex[:8]
    command = ["docker", "compose", "-f", str(COMPOSE), "-p", project]
    env = {
        **os.environ,
        "ISOLATED_TARGET_DIR": str(target_dir),
        "ISOLATED_CONTROLLER_DIR": str(controller_dir),
        "ISOLATED_OUTPUT_DIR": str(output_dir),
        "ISOLATED_REQUEST_CAP": "120",
    }
    try:
        config = subprocess.run([*command, "config", "--format", "json"],
                                capture_output=True, text=True, env=env, check=True, timeout=20)
        services = json.loads(config.stdout)["services"]
        assert set(services["worker"]["networks"]) == {"worker_net"}
        assert set(services["target"]["networks"]) == {"target_net"}
        assert set(services["controller"]["networks"]) == {"target_net", "worker_net"}
        assert "ISOLATED_DATABASE_URL" not in services["worker"].get("environment", {})
        assert "ISOLATED_ARTIFACT_KEY_PATH" not in services["worker"].get("environment", {})
        assert services["worker"].get("volumes", []) == []
        assert all("ports" not in item for item in services.values())
        assert services["worker"]["read_only"] is True
        result = subprocess.run([
            *command, "up", "--build", "--abort-on-container-exit",
            "--exit-code-from", "controller",
        ], capture_output=True, text=True, env=env, timeout=240)
        if result.returncode:
            output = result.stdout + result.stderr
            for account in case.accounts:
                output = output.replace(account.password, "[REDACTED FIXTURE PASSWORD]")
            pytest.fail("isolated held-out run failed:\n" + output[-6000:])
        markers = [line.split("ISOLATED_HELDOUT_RESULT ", 1)[1]
                   for line in result.stdout.splitlines()
                   if "ISOLATED_HELDOUT_RESULT " in line]
        assert len(markers) == 1
        record = json.loads(markers[0])
        assert record["fixture_only"] and record["isolated_discovery_and_read"]
        assert record["evaluation_comparable"] is False
        assert record["discovery_state"] == "DRAINED"
        assert record["selected_reads"] >= 1, result.stdout[-4000:]
        assert record["selected_reads"] == record["observed_descriptors"]
        assert record["untested_observed_routes"] == 0
        assert record["overall_state"] == "DRAINED"
        assert record["requests_reserved"] <= record["request_cap"]
        assert record["requests_reserved"] > 0
        assert "ISOLATED_RPC_BOUNDARY relay_only" in result.stdout
        if behavior is ExportBehavior.VULNERABLE:
            assert record["verified_reports"] == 1
            assert record["rejected_proofs"] == 0
        else:
            assert record["verified_reports"] == 0
            assert record["rejected_proofs"] >= 1
        all_output = result.stdout + result.stderr
        assert all(account.password not in all_output for account in case.accounts)
        assert (output_dir / "result.json").exists()
    finally:
        subprocess.run([*command, "down", "--volumes", "--remove-orphans"],
                       capture_output=True, text=True, env=env, timeout=60)
