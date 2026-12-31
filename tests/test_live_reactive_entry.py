"""Reviewed opt-in admits only the supported owner-only JSON read contract."""

from __future__ import annotations

from copy import deepcopy
import asyncio
import json
import os
from pathlib import Path
import shutil
import subprocess
from types import SimpleNamespace
from uuid import uuid4

import psycopg
from psycopg import sql
import pytest

import swarm_harness.live_engagement as live_engagement
from swarm_harness.heldout_target import HeldoutCase, start_heldout_target
from swarm_harness.isolated_coordination import (
    DockerComposeBoundary, DockerComposeRpcLeaseWorker, IsolationUnavailable,
    RpcTicketModes,
)
from swarm_harness.isolated_rpc_controller import LeaseRpcAuthority
from swarm_harness.live_engagement import (
    LiveConfigError, load_live_config, review_live_engagement,
    run_prepared_engagement,
)
from swarm_harness.live_runtime import provision_local_live_runtime
from swarm_harness.program_brief import BriefGateDenied
from swarm_harness.secure_artifacts import SecureArtifactStore
from swarm_harness.storage import PostgresStore, migrate
from swarm_harness.verifier_followup import VerifierFollowupController
import swarm_harness.live_runtime as live_runtime

from test_live_engagement import _document, _write
from test_live_runtime import ROOT, _config
from test_isolated_rpc_adapter_docker import _fixture_containers, _pinned_image


def _read_document() -> dict:
    document = _document()
    document["policy"]["allowed_personas"] = ["owner", "peer", "unauthenticated"]
    document["observed_json_read"] = {
        "owner_persona": "owner", "attacker_persona": "peer",
        "authorization_source": "Synthetic owner-only private-export contract",
        "href_relation": "export_href", "resource_kind": "private_export",
        "access_rule": "OWNER_ONLY", "max_reads": 2,
    }
    return document


def _local_read_review(config, monkeypatch: pytest.MonkeyPatch):
    class Profile:
        source_url = config.program_brief.source_url
        sha256 = config.program_brief.sha256

        @staticmethod
        def select_exact_origins(origins):
            if origins != config.policy.allowed_origins or not origins[0].startswith("http://127.0.0.1:"):
                raise BriefGateDenied("Synthetic review accepts one loopback origin")
            return origins

        @staticmethod
        def check_researcher_header(headers, _username):
            if headers != {"X-Bug-Bounty": "SyntheticPilot"}:
                raise BriefGateDenied("Synthetic marker differs")

        @staticmethod
        def check_pilot_bounds(**bounds):
            if (bounds["max_requests"] > 120 or bounds["allow_mutations"]
                    or set(bounds["actions"]) != {"authenticate", "read"}):
                raise BriefGateDenied("Synthetic bounds differ")

    monkeypatch.setattr(live_engagement, "load_trusted_skinclub_profile", lambda _path: Profile())
    return review_live_engagement(config, "synthetic-loopback-profile")


def test_observed_read_is_explicit_reviewed_config_only(tmp_path) -> None:
    original = _document()
    assert load_live_config(_write(tmp_path / "ordinary.json", original)).observed_json_read is None
    document = _read_document()
    config = load_live_config(_write(tmp_path / "read.json", document))
    assert config.observed_json_read is not None
    assert config.observed_json_read.access_contract.resource_kind == "private_export"
    assert config.observed_json_read.max_reads == 2
    assert config.config_sha256 != load_live_config(
        _write(tmp_path / "ordinary.json", original)
    ).config_sha256


@pytest.mark.parametrize("change", [
    lambda row: row["observed_json_read"].update(href_relation="preview_href"),
    lambda row: row["observed_json_read"].update(access_rule="PUBLIC"),
    lambda row: row["observed_json_read"].update(resource_kind="unknown"),
    lambda row: row["observed_json_read"].update(attacker_persona="owner"),
    lambda row: row["observed_json_read"].update(attacker_persona="unauthenticated"),
    lambda row: row["policy"].update(allowed_personas=["owner", "peer"]),
    lambda row: row["authentication"]["personas"].update(unauthenticated={
        "tenant": "none", "password_env": "UNAUTH_PASSWORD",
    }),
    lambda row: row["observed_json_read"].update(max_reads=5),
    lambda row: row["observed_json_read"].update(max_reads=True),
    lambda row: row["authentication"]["personas"]["peer"].update(tenant="tenant-owner"),
    lambda row: row["policy"].update(max_requests=29),
    lambda row: row["observed_json_read"].update(authorization_source="bad\nsource"),
    lambda row: row["authentication"].update(mode="cookie_form", form_recipe={
        "username_field": "username", "password_field": "password",
        "session_cookie_name": "session_cookie",
    }),
])
def test_observed_read_rejects_unsupported_or_underbudgeted_contract(tmp_path, change) -> None:
    document = deepcopy(_read_document())
    change(document)
    with pytest.raises(LiveConfigError):
        load_live_config(_write(tmp_path / "denied.json", document))


@pytest.mark.parametrize("observed_read,expected_floor", [(False, 0), (True, 10)])
def test_local_runtime_selects_only_reviewed_floor(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
    observed_read: bool, expected_floor: int,
) -> None:
    document = _read_document() if observed_read else _document()
    config = load_live_config(_write(tmp_path / "live.json", document))
    review = _local_read_review(config, monkeypatch)
    passwords = {"PILOT_OWNER_PASSWORD": "owner-secret", "PILOT_PEER_PASSWORD": "peer-secret"}
    plan = config.auth_plan(passwords)
    artifacts = SecureArtifactStore(tmp_path / "artifacts", key=os.urandom(32))
    store = PostgresStore(
        "postgresql://unused.invalid/none", config.policy.engagement_id, "public",
        artifact_reader=artifacts.get,
    )
    captured: list[int] = []

    def capture_authority(*_args, observed_read_verifier_floor: int, **_kwargs):
        captured.append(observed_read_verifier_floor)
        raise RuntimeError("captured authority configuration")

    monkeypatch.setattr(live_runtime, "LeaseRpcAuthority", capture_authority)
    with pytest.raises(RuntimeError, match="captured authority configuration"):
        with provision_local_live_runtime(
            config, store, artifacts, plan, review=review,
            compose_file=ROOT / "compose.local-live.yaml", project="floorconfig",
            pinned_image="local.test/swarm/lease@sha256:" + "a" * 64,
            relay_journal_key=b"local-read-journal".ljust(32, b"!"),
        ):
            pytest.fail("factory must stop at intercepted authority")
    assert captured == [expected_floor]


def test_observed_read_rejects_runtime_without_proof_floor(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    config = load_live_config(_write(tmp_path / "read.json", _read_document()))
    review = _local_read_review(config, monkeypatch)
    passwords = {"PILOT_OWNER_PASSWORD": "owner-secret", "PILOT_PEER_PASSWORD": "peer-secret"}
    plan = config.auth_plan(passwords)
    artifacts = SecureArtifactStore(tmp_path / "artifacts", key=os.urandom(32))
    store = PostgresStore(
        "postgresql://unused.invalid/none", config.policy.engagement_id, "public",
        artifact_reader=artifacts.get,
    )
    journal = object()
    proxy = SimpleNamespace(digest_journal=journal, requires_grant=True)
    authority = LeaseRpcAuthority(store, config.policy, proxy, artifacts, relay_journal=journal)
    modes = RpcTicketModes(tuple(ticket.id for ticket in config.seed_tickets(plan)))
    worker = DockerComposeRpcLeaseWorker(
        store, DockerComposeBoundary(ROOT / "compose.local-live.yaml", "floorpreflight"),
        authority, plan, modes,
    )
    with pytest.raises(IsolationUnavailable, match="exact observed-read proof allowance"):
        asyncio.run(run_prepared_engagement(
            config, store, plan, worker, owner="test-controller", review=review,
            credential_environ=passwords,
        ))


def test_reviewed_isolated_read_recovers_candidate_before_verifier(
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

    project = "liveread" + uuid4().hex[:10]
    with _fixture_containers() as (dsn, registry, _database_port, _database_ip):
        pinned = _pinned_image(registry, project)
        try:
            with start_heldout_target(HeldoutCase.fresh(727)) as target:
                base = target.access.base_url
                accounts = {row.username: row for row in target.access.accounts}
                _config(tmp_path, base, {
                    "owner": accounts["owner"].tenant,
                    "peer": accounts["peer"].tenant,
                })
                path = tmp_path / "live.json"
                document = json.loads(path.read_text())
                document["policy"].update(
                    max_requests=80, max_tickets=80,
                    max_requests_per_second=10.0, max_request_burst=10,
                    allowed_personas=["owner", "peer", "unauthenticated"],
                )
                document["observed_json_read"] = {
                    "owner_persona": "owner", "attacker_persona": "peer",
                    "authorization_source": target.access.protected_access.source,
                    "href_relation": "export_href", "resource_kind": "private_export",
                    "access_rule": "OWNER_ONLY", "max_reads": 2,
                }
                path.write_text(json.dumps(document))
                config = load_live_config(path)
                review = _local_read_review(config, monkeypatch)
                secrets = {
                    "RUNTIME_OWNER_PASSWORD": accounts["owner"].password,
                    "RUNTIME_PEER_PASSWORD": accounts["peer"].password,
                }
                plan = config.auth_plan(secrets)
                schema = "live_read_entry_" + uuid4().hex
                migrate(dsn, schema)
                artifacts = SecureArtifactStore(tmp_path / "artifacts", key=os.urandom(32))
                store = PostgresStore(
                    dsn, config.policy.engagement_id, schema,
                    artifact_reader=artifacts.get,
                )
                try:
                    with provision_local_live_runtime(
                        config, store, artifacts, plan, review=review,
                        compose_file=ROOT / "compose.local-live.yaml",
                        project=project, pinned_image=pinned,
                        relay_journal_key=b"local-read-journal".ljust(32, b"!"),
                    ) as runtime:
                        verifier_calls = 0

                        async def crash_before_verifier(_self, **_kwargs):
                            nonlocal verifier_calls
                            verifier_calls += 1
                            if verifier_calls == 1:
                                # The candidate callback intentionally misses
                                # its verifier dispatch. Crash only after the
                                # main coordinator has drained, so the test
                                # does not create unrelated quarantined locks.
                                return ()
                            raise RuntimeError("synthetic controller crash before verification")

                        with monkeypatch.context() as patch:
                            patch.setattr(VerifierFollowupController, "run_ready",
                                          crash_before_verifier)
                            with pytest.raises(RuntimeError, match="synthetic controller crash"):
                                asyncio.run(run_prepared_engagement(
                                    config, store, plan, runtime.worker,
                                    owner="local-read-first", review=review,
                                    credential_environ=secrets,
                                ))
                        admissions = store.observed_read_admissions()
                        assert admissions, "live planner admitted no evidence-derived read"
                        pending = store.list_candidates_ready_for_verification(limit=8)
                        assert pending
                        assert verifier_calls == 2

                        fresh_modes = RpcTicketModes(
                            tuple(seed.id for seed in config.seed_tickets(plan)),
                        )
                        recovered_worker = DockerComposeRpcLeaseWorker(
                            store, runtime.boundary, runtime.authority, plan,
                            fresh_modes,
                        )
                        resumed = asyncio.run(run_prepared_engagement(
                            config, store, plan, recovered_worker,
                            owner="local-read-restart", review=review,
                            credential_environ=secrets,
                        ))
                        assert resumed.incomplete == 0, (resumed, store.request_usage())
                        assert not store.list_candidates_ready_for_verification(limit=8), (
                            resumed.state.value, resumed.reason, store.request_usage(),
                            tuple(store.candidate_status(row.candidate_id).value
                                  for row in pending),
                        )
                        assert any(store.candidate_status(row.candidate_id).value == "VERIFIED"
                                   for row in pending)
                        assert all(fresh_modes.mode_for(row["ticket"].id) == "observed_read"
                                   for row in admissions)
                        assert not runtime.authority._sessions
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
