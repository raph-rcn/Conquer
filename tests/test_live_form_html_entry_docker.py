"""Reviewed live entry admits form-cookie HTML follow-up on a local Docker fixture."""

from __future__ import annotations

import asyncio
from dataclasses import asdict
import json
import os
from pathlib import Path
import shutil
import subprocess
from uuid import uuid4

import psycopg
from psycopg import sql
import pytest

from swarm_harness.autonomous_html import AutonomousHtmlRouteController
from swarm_harness.form_target import FormCase, start_form_target
from swarm_harness.isolated_coordination import RpcTicketModes
from swarm_harness.live_engagement import (
    admit_live_engagement, load_live_config, run_prepared_engagement,
)
from swarm_harness.live_runtime import provision_local_live_runtime
from swarm_harness.secure_artifacts import SecureArtifactStore
from swarm_harness.storage import PostgresStore, migrate

from test_isolated_rpc_adapter_docker import _fixture_containers, _pinned_image
from test_live_html_entry_docker import _local_review
from test_live_runtime import ROOT, _config


def test_reviewed_form_html_route_survives_combined_live_entry(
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

    project = "liveformhtml" + uuid4().hex[:8]
    with _fixture_containers() as (dsn, registry, _database_port, _database_ip):
        pinned = _pinned_image(registry, project)
        try:
            with start_form_target(FormCase.fresh(707, advertise_html=True)) as target:
                access = target.access
                _config(tmp_path, access.base_url)
                path = tmp_path / "live.json"
                document = json.loads(path.read_text())
                document["policy"].update(
                    allowed_personas=["alice", "bob"], max_requests=80,
                    max_tickets=30, max_requests_per_second=10.0,
                    max_request_burst=10,
                )
                document["authentication"].update(
                    mode="cookie_form", login_url=access.login_url,
                    identity_url=access.identity_url,
                    personas={
                        "alice": {"tenant": access.owner_tenant,
                                  "password_env": "RUNTIME_OWNER_PASSWORD"},
                        "bob": {"tenant": access.peer_tenant,
                                "password_env": "RUNTIME_PEER_PASSWORD"},
                    },
                    form_recipe=asdict(access.recipe),
                )
                document["html_discovery"] = {
                    "seeds": [{"persona": "bob", "url": access.base_url + "/home"}],
                    "allowed_followup_prefixes": ["/api/", "/static/"],
                }
                path.write_text(json.dumps(document))
                config = load_live_config(path)
                review = _local_review(config, monkeypatch)
                credentials = {
                    "RUNTIME_OWNER_PASSWORD": access.owner_password,
                    "RUNTIME_PEER_PASSWORD": access.peer_password,
                }
                plan = config.auth_plan(credentials)
                schema = "live_form_html_" + uuid4().hex
                migrate(dsn, schema)
                artifacts = SecureArtifactStore(tmp_path / "artifacts", key=os.urandom(32))
                store = PostgresStore(dsn, config.policy.engagement_id, schema,
                                      artifact_reader=artifacts.get)
                try:
                    admit_live_engagement(config, store, review=review)
                    with provision_local_live_runtime(
                        config, store, artifacts, plan, review=review,
                        compose_file=ROOT / "compose.local-live.yaml",
                        project=project, pinned_image=pinned,
                        relay_journal_key=b"local-form-html-relay-key".ljust(32, b"!"),
                    ) as runtime:
                        seed, = config.html_seed_tickets(plan)
                        assert not seed.replay_safe and seed.max_attempts == 1
                        assert runtime.worker.modes.mode_for(seed.id) == "html_resource_capture"
                        summary = asyncio.run(run_prepared_engagement(
                            config, store, plan, runtime.worker,
                            owner="local-form-html-entry", review=review,
                            credential_environ=credentials,
                        ))
                        assert summary.observed >= 3, summary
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
                        assert all(recovered_modes.mode_for(item.ticket_id)
                                   == "html_resource_capture"
                                   for item in recovered.admissions)
                    observed = [(row.persona, row.path, row.status)
                                for row in target.state.requests]
                    assert ("bob", "/home", 200) in observed
                    assert ("bob", "/static/app.js", 200) in observed
                    assert ("bob", "/api/home", 200) in observed
                    assert 0 < store.request_usage()[0] <= 80
                finally:
                    with psycopg.connect(dsn) as connection:
                        connection.execute(sql.SQL("DROP SCHEMA {} CASCADE").format(
                            sql.Identifier(schema),
                        ))
        finally:
            subprocess.run(
                ["docker", "image", "rm", registry + "/swarm/lease:" + project,
                 "swarm-adapter-image-" + project],
                capture_output=True, timeout=30, check=False,
            )
