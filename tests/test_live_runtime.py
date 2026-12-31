"""Local bridge lifecycle checks; no external target or Docker execution."""

from __future__ import annotations

import asyncio
from datetime import datetime, timedelta, timezone
from decimal import Decimal
import json
import os
from pathlib import Path
import shutil
import subprocess
from uuid import uuid4

import psycopg
from psycopg import sql
import pytest

import swarm_harness.live_runtime as live_runtime
import swarm_harness.live_engagement as live_engagement
from swarm_harness.isolated_coordination import DockerComposeBoundary, IsolationUnavailable
from swarm_harness.isolated_coordination import run_isolated_coordinator
from swarm_harness.heldout_target import HeldoutCase, start_heldout_target
from swarm_harness.live_engagement import load_live_config, review_live_engagement
from swarm_harness.program_brief import BriefGateDenied
from swarm_harness.secure_artifacts import SecureArtifactStore
from swarm_harness.storage import PostgresStore, migrate


ROOT = Path(__file__).resolve().parents[1]
PINNED = "local.test/swarm/lease@sha256:" + "a" * 64


def _config(tmp_path: Path, base: str = "http://127.0.0.1:8000",
            tenants: dict[str, str] | None = None):
    now = datetime.now(timezone.utc)
    tenants = tenants or {"owner": "tenant-owner", "peer": "tenant-peer"}
    document = {
        "version": 1,
        "program_brief": {"source_url": "https://example.test/brief", "sha256": "b" * 64},
        "policy": {
            "engagement_id": "runtime-" + uuid4().hex,
            "allowed_origins": [base], "allowed_personas": ["owner", "peer"],
            "allowed_actions": ["authenticate", "read"],
            "allowed_methods": ["GET", "POST"],
            "required_request_headers": {"X-Bug-Bounty": "SyntheticPilot"},
            "allowed_ip_networks": ["127.0.0.1/32"],
            "starts_at": (now - timedelta(minutes=1)).isoformat(),
            "ends_at": (now + timedelta(minutes=20)).isoformat(),
            "max_requests": 20, "max_model_cost_usd": 0,
            "max_concurrency": 2, "max_requests_per_second": 1.0,
            "max_request_burst": 1, "allow_mutations": False,
            "artifact_retention_days": 7, "max_tickets": 30,
            "max_ticket_depth": 8,
        },
        "authentication": {
            "mode": "bearer_json", "login_url": base + "/session",
            "identity_url": base + "/api/me",
            "personas": {
                "owner": {"tenant": tenants["owner"], "password_env": "RUNTIME_OWNER_PASSWORD"},
                "peer": {"tenant": tenants["peer"], "password_env": "RUNTIME_PEER_PASSWORD"},
            },
        },
        "cleanup": {"persistent_effects": "forbidden"},
    }
    path = tmp_path / "live.json"
    path.write_text(json.dumps(document))
    return load_live_config(path)


def _local_review(config, monkeypatch: pytest.MonkeyPatch):
    """A test-only reviewed loopback profile; no public program is contacted."""

    class LoopbackProfile:
        source_url = config.program_brief.source_url
        sha256 = config.program_brief.sha256

        @staticmethod
        def select_exact_origins(origins):
            if len(origins) != 1 or not origins[0].startswith("http://127.0.0.1:"):
                raise BriefGateDenied("test review accepts loopback only")
            return origins

        @staticmethod
        def check_researcher_header(headers, _username):
            if headers != {"X-Bug-Bounty": "SyntheticPilot"}:
                raise BriefGateDenied("test marker differs")

        @staticmethod
        def check_pilot_bounds(**bounds):
            if bounds["allow_mutations"] or bounds["max_requests"] > 20:
                raise BriefGateDenied("test bounds exceeded")

    monkeypatch.setattr(
        live_engagement, "load_trusted_skinclub_profile", lambda _path: LoopbackProfile(),
    )
    return review_live_engagement(config, "synthetic-loopback-test-profile")


def test_external_artifact_key_requires_owner_only_raw_file(tmp_path: Path) -> None:
    key_path = tmp_path / "external-key.bin"
    key = os.urandom(32)
    key_path.write_bytes(key)
    key_path.chmod(0o600)
    assert live_runtime.read_external_artifact_key(key_path) == key
    key_path.chmod(0o644)
    with pytest.raises(IsolationUnavailable, match="owner-only"):
        live_runtime.read_external_artifact_key(key_path)
    key_path.chmod(0o600)
    key_path.write_bytes(b"short")
    with pytest.raises(IsolationUnavailable, match="32-byte"):
        live_runtime.read_external_artifact_key(key_path)
    link = tmp_path / "link.bin"
    link.symlink_to(key_path)
    with pytest.raises(IsolationUnavailable, match="unavailable"):
        live_runtime.read_external_artifact_key(link)


def test_runtime_rejects_missing_review_before_bridge(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    config = _config(tmp_path)
    plan = config.auth_plan({
        "RUNTIME_OWNER_PASSWORD": "private-owner",
        "RUNTIME_PEER_PASSWORD": "private-peer",
    })
    store = PostgresStore("postgresql://unused.invalid/none", config.policy.engagement_id, "public")
    artifacts = SecureArtifactStore(tmp_path / "artifacts", key=os.urandom(32))
    monkeypatch.setattr(live_runtime, "start_egress_proxy",
                        lambda *_a, **_kw: pytest.fail("relay must not start"))
    with pytest.raises(BriefGateDenied, match="review is required"):
        with live_runtime.provision_local_live_runtime(
            config, store, artifacts, plan, review=None,
            compose_file=ROOT / "compose.local-live.yaml",
            project="liveruntimetest", pinned_image=PINNED,
        ):
            pass


def test_reviewed_runtime_requires_private_relay_journal_before_bridge(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    config = _config(tmp_path)
    review = _local_review(config, monkeypatch)
    plan = config.auth_plan({
        "RUNTIME_OWNER_PASSWORD": "private-owner",
        "RUNTIME_PEER_PASSWORD": "private-peer",
    })
    store = PostgresStore("postgresql://unused.invalid/none", config.policy.engagement_id, "public")
    artifacts = SecureArtifactStore(tmp_path / "artifacts", key=os.urandom(32))
    monkeypatch.setattr(live_runtime, "start_egress_proxy",
                        lambda *_a, **_kw: pytest.fail("relay must not start"))
    with pytest.raises(IsolationUnavailable, match="relay journal key"):
        with live_runtime.provision_local_live_runtime(
            config, store, artifacts, plan, review=review,
            compose_file=ROOT / "compose.local-live.yaml",
            project="liveruntimetest", pinned_image=PINNED,
        ):
            pass
    (artifacts.root / "relay-digest.sqlite3").symlink_to(tmp_path / "outside")
    with pytest.raises(IsolationUnavailable, match="relay digest journal"):
        with live_runtime.provision_local_live_runtime(
            config, store, artifacts, plan, review=review,
            compose_file=ROOT / "compose.local-live.yaml",
            project="liveruntimetest", pinned_image=PINNED,
            relay_journal_key=b"local-test-relay-key".ljust(32, b"!"),
        ):
            pass


def test_relay_key_derivation_is_stable_and_domain_separated() -> None:
    first = live_runtime.derive_relay_journal_key(b"a" * 32)
    assert len(first) == 32 and first != b"a" * 32
    assert first == live_runtime.derive_relay_journal_key(b"a" * 32)
    assert first != live_runtime.derive_relay_journal_key(b"b" * 32)


def test_local_runtime_starts_attests_and_tears_down_without_target_io(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    config = _config(tmp_path)
    review = _local_review(config, monkeypatch)
    plan = config.auth_plan({
        "RUNTIME_OWNER_PASSWORD": "private-owner",
        "RUNTIME_PEER_PASSWORD": "private-peer",
    })
    store = PostgresStore("postgresql://unused.invalid/none", config.policy.engagement_id, "public")
    artifacts = SecureArtifactStore(tmp_path / "artifacts", key=os.urandom(32))
    calls: list[tuple[str, ...]] = []
    monkeypatch.setattr(DockerComposeBoundary, "verify", lambda self, **_kw: PINNED)
    monkeypatch.setattr(DockerComposeBoundary, "verified_snapshot",
                        lambda self, **_kw: (PINNED, b"{}"))
    monkeypatch.setattr(DockerComposeBoundary, "attest_running_relay",
                        lambda self, _path: calls.append(("attest",)))

    def docker(command: list[str], _environment: dict[str, str], *, timeout: float) -> str:
        calls.append(tuple(command))
        return "ISOLATED_RPC_GATEWAY_READY" if "logs" in command else ""

    monkeypatch.setattr(live_runtime, "_docker", docker)
    with live_runtime.provision_local_live_runtime(
        config, store, artifacts, plan, review=review,
        compose_file=ROOT / "compose.local-live.yaml",
        project="liveruntimetest", pinned_image=PINNED,
        relay_journal_key=b"local-test-relay-key".ljust(32, b"!"),
    ) as runtime:
        assert runtime.worker.store is store
        assert runtime.authority.store is store
        assert runtime.proxy.requires_grant
        assert runtime.proxy.digest_journal is runtime.authority.relay_journal
        assert runtime.relay_port > 0 and runtime.rpc_port > 0
        assert runtime.relay_bind_host == "127.0.0.1"
        assert runtime.rpc_bind_host == "127.0.0.1"
        assert runtime.worker.modes.mode_for(config.seed_tickets(plan)[0].id) == "authenticated_discovery"
    assert any("up" in command for command in calls)
    assert ("attest",) in calls
    assert any("down" in command for command in calls)


def test_unpinned_image_fails_before_network_or_docker(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    config = _config(tmp_path)
    review = _local_review(config, monkeypatch)
    plan = config.auth_plan({
        "RUNTIME_OWNER_PASSWORD": "private-owner",
        "RUNTIME_PEER_PASSWORD": "private-peer",
    })
    store = PostgresStore("postgresql://unused.invalid/none", config.policy.engagement_id, "public")
    artifacts = SecureArtifactStore(tmp_path / "artifacts", key=os.urandom(32))
    monkeypatch.setattr(live_runtime, "start_egress_proxy",
                        lambda *_a, **_kw: pytest.fail("relay must not start"))
    with pytest.raises(IsolationUnavailable, match="manifest-digest"):
        with live_runtime.provision_local_live_runtime(
            config, store, artifacts, plan, review=review,
            compose_file=ROOT / "compose.local-live.yaml",
            project="liveruntimetest", pinned_image="unpinned:latest",
        ):
            pass


def test_real_local_runtime_dispatches_one_isolated_discovery_lease(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The host factory, pinned relay and worker run against a fresh local app."""

    if shutil.which("docker") is None or subprocess.run(
        ["docker", "info"], capture_output=True, timeout=15,
    ).returncode:
        pytest.skip("Docker daemon is unavailable")
    for image in ("registry:2", "postgres:17-alpine", "python:3.12-slim"):
        if subprocess.run(["docker", "image", "inspect", image],
                          capture_output=True, timeout=15).returncode:
            pytest.skip("Local disposable Docker images are unavailable")
    from test_isolated_rpc_adapter_docker import _fixture_containers, _pinned_image

    case = HeldoutCase.fresh(401)
    project = "liveruntime" + uuid4().hex[:10]
    with _fixture_containers() as (dsn, registry, _database_port, _database_ip):
        pinned = _pinned_image(registry, project)
        with start_heldout_target(case) as target:
            accounts = {row.username: row for row in case.accounts}
            config = _config(
                tmp_path, target.access.base_url,
                {name: accounts[name].tenant for name in ("owner", "peer")},
            )
            review = _local_review(config, monkeypatch)
            plan = config.auth_plan({
                "RUNTIME_OWNER_PASSWORD": accounts["owner"].password,
                "RUNTIME_PEER_PASSWORD": accounts["peer"].password,
            })
            schema = "live_runtime_" + uuid4().hex
            migrate(dsn, schema)
            artifacts = SecureArtifactStore(tmp_path / "artifacts", key=os.urandom(32))
            store = PostgresStore(dsn, config.policy.engagement_id, schema,
                                  artifact_reader=artifacts.get)
            store.admit_engagement(config.policy)
            for seed in config.seed_tickets(plan):
                store.admit_ticket(seed)
            try:
                with live_runtime.provision_local_live_runtime(
                    config, store, artifacts, plan, review=review,
                    compose_file=ROOT / "compose.local-live.yaml",
                    project=project, pinned_image=pinned,
                    relay_journal_key=b"local-test-relay-key".ljust(32, b"!"),
                ) as runtime:
                    assert runtime.relay_bind_host == runtime.rpc_bind_host == "127.0.0.1"
                    summary = asyncio.run(run_isolated_coordinator(
                        store, runtime.worker, owner="live-runtime-test",
                        max_workers=1, max_spend_usd=Decimal("0"),
                        max_processed_tickets=1, deadline_seconds=90,
                        stop_check_interval_seconds=0.25,
                    ))
                    failures = [
                        (event["event_type"],
                         str(event["payload"].get("reason", event["payload"].get("detail", "")))[:160])
                        for event in store.events()
                        if event["event_type"] in {"WORKER_FAILURE", "WORKER_RESULT"}
                    ]
                    assert summary.observed == 1 and summary.incomplete == 0, (summary, failures)
                    assert runtime.proxy.request_count == 2
                    assert not runtime.authority._sessions
                    assert all(row.password not in repr(summary) for row in accounts.values())
                assert store.request_usage()[0] == 2
            finally:
                with psycopg.connect(dsn) as connection:
                    connection.execute(sql.SQL("DROP SCHEMA {} CASCADE").format(sql.Identifier(schema)))
