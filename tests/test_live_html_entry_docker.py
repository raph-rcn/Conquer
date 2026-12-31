"""Reviewed live entry drives the real isolated HTML route loop locally."""

from __future__ import annotations

import asyncio
import json
import os
from pathlib import Path
import shutil
import subprocess
from uuid import uuid4

import psycopg
from psycopg import sql
import pytest

import swarm_harness.live_engagement as live_engagement
from swarm_harness.autonomous_html import AutonomousHtmlRouteController
from swarm_harness.html_discovery import RouteTier
from swarm_harness.isolated_coordination import DockerComposeRpcLeaseWorker, RpcTicketModes
from swarm_harness.live_engagement import (
    admit_live_engagement, load_live_config, review_live_engagement,
    run_prepared_engagement,
)
from swarm_harness.live_runtime import provision_local_live_runtime
from swarm_harness.program_brief import BriefGateDenied
from swarm_harness.secure_artifacts import SecureArtifactStore
from swarm_harness.storage import PostgresStore, migrate

from test_html_discovery import _html_target
from test_isolated_rpc_adapter_docker import _fixture_containers, _pinned_image
from test_live_runtime import ROOT, _config


def _local_review(config, monkeypatch: pytest.MonkeyPatch):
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
            if (bounds["max_requests"] > 80 or bounds["allow_mutations"]
                    or set(bounds["actions"]) != {"authenticate", "read"}):
                raise BriefGateDenied("Synthetic bounds differ")

    monkeypatch.setattr(live_engagement, "load_trusted_skinclub_profile", lambda _path: Profile())
    return review_live_engagement(config, "synthetic-loopback-profile")


def test_reviewed_live_entry_runs_html_rpc_and_recovers_routes(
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

    project = "livehtml" + uuid4().hex[:10]
    with _fixture_containers() as (dsn, registry, _database_port, _database_ip):
        pinned = _pinned_image(registry, project)
        with _html_target() as (base, requests):
            _config(tmp_path, base, {"owner": "tenant-owner", "peer": "tenant-peer"})
            path = tmp_path / "live.json"
            document = json.loads(path.read_text())
            document["policy"].update(
                max_requests=80, max_tickets=30,
                excluded_path_prefixes=["/excluded"],
            )
            document["html_discovery"] = {
                "seeds": [{"persona": "owner", "url": base + "/home"}],
                "allowed_followup_prefixes": ["/api/", "/static/"],
            }
            path.write_text(json.dumps(document))
            config = load_live_config(path)
            review = _local_review(config, monkeypatch)
            secrets = {
                "RUNTIME_OWNER_PASSWORD": "local-owner-password",
                "RUNTIME_PEER_PASSWORD": "local-peer-password",
            }
            plan = config.auth_plan(secrets)
            schema = "live_html_entry_" + uuid4().hex
            migrate(dsn, schema)
            artifacts = SecureArtifactStore(tmp_path / "artifacts", key=os.urandom(32))
            store = PostgresStore(dsn, config.policy.engagement_id, schema,
                                  artifact_reader=artifacts.get)
            original_run = live_engagement.run_isolated_coordinator
            terminal_failures: list[str] = []

            async def checked_run(*args, **kwargs):
                assert callable(kwargs.get("on_committed_result"))
                assert callable(kwargs.get("on_committed_failure"))
                original_failure = kwargs["on_committed_failure"]

                async def tracked_failure(lease, disposition):
                    terminal_failures.append(lease.ticket.id)
                    await original_failure(lease, disposition)

                kwargs["on_committed_failure"] = tracked_failure
                return await original_run(*args, **kwargs)

            monkeypatch.setattr(live_engagement, "run_isolated_coordinator", checked_run)
            try:
                admit_live_engagement(config, store, review=review)
                with provision_local_live_runtime(
                    config, store, artifacts, plan, review=review,
                    compose_file=ROOT / "compose.local-live.yaml",
                    project=project, pinned_image=pinned,
                    relay_journal_key=b"local-test-relay-key".ljust(32, b"!"),
                ) as runtime:
                    seed = config.html_seed_tickets(plan)[0]
                    assert runtime.worker.modes.mode_for(seed.id) == "html_resource_capture"
                    peer_seed_id = next(item.id for item in config.seed_tickets(plan)
                                        if item.mission.persona == "peer")
                    original_execute = DockerComposeRpcLeaseWorker.execute

                    async def crash_peer(self, lease):
                        if lease.ticket.id == peer_seed_id:
                            # Leave the peer unfinished while owner HTML commits;
                            # the terminal failure must wake deferred route work.
                            await asyncio.sleep(18)
                            raise ValueError("synthetic pre-request peer worker crash")
                        return await original_execute(self, lease)

                    monkeypatch.setattr(DockerComposeRpcLeaseWorker, "execute", crash_peer)
                    summary = asyncio.run(run_prepared_engagement(
                        config, store, plan, runtime.worker, owner="local-html-entry",
                        review=review, credential_environ=secrets,
                    ))
                    failures = [
                        (event["event_type"], event["ticket_id"],
                         event["payload"].get("reason", event["payload"].get("detail")))
                        for event in store.events()
                        if event["event_type"] in {"WORKER_FAILURE", "WORKER_RESULT"}
                    ]
                    assert summary.incomplete == 1 and summary.blocked == 0, (summary, failures)
                    assert summary.observed >= 4, (summary, failures)
                    assert terminal_failures == [peer_seed_id]
                    durable = store.events()
                    html_result_event = next(event["event_id"] for event in durable
                                             if event["ticket_id"] == seed.id
                                             and event["event_type"] == "WORKER_RESULT")
                    peer_failure_event = next(event["event_id"] for event in durable
                                              if event["ticket_id"] == peer_seed_id
                                              and event["event_type"] == "WORKER_FAILURE")
                    assert html_result_event < peer_failure_event
                    assert not runtime.authority._sessions
                    recovered_modes = RpcTicketModes(
                        tuple(item.id for item in config.seed_tickets(plan)),
                        html_seed_ids=(seed.id,),
                    )
                    recovered_modes.recover_from_store(store)
                    recovered = AutonomousHtmlRouteController(
                        store, artifacts.get, config.policy, plan, (seed,),
                        allowed_path_prefixes=config.html_followup_prefixes,
                    )
                    assert recovered.admissions
                    assert all(recovered_modes.mode_for(item.ticket_id) == "html_resource_capture"
                               for item in recovered.admissions)
                    assert any(item.tier is RouteTier.INFERRED_JS
                               for item in recovered.admissions)
                assert ("owner", "/home") in requests
                assert ("owner", "/static/app.js") in requests
                assert ("owner", "/api/internal") in requests
                assert not any(persona == "peer" for persona, _path in requests)
                assert not any(path.startswith(("/excluded", "/api/signed", "/api/secret"))
                               for _persona, path in requests)
                assert 0 < store.request_usage()[0] <= 80
            finally:
                with psycopg.connect(dsn) as connection:
                    connection.execute(sql.SQL("DROP SCHEMA {} CASCADE").format(sql.Identifier(schema)))
