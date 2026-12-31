"""One disposable local Docker/HTTP proof of the anonymous RPC mode.

No public target, program account, or live credential is involved.
"""

from __future__ import annotations

import asyncio
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
import json
import os
from pathlib import Path
import shutil
import subprocess
from threading import Thread
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from uuid import uuid4

import psycopg
from psycopg import sql
import pytest

import swarm_harness.bootstrap_entry as bootstrap_entry
from swarm_harness.bootstrap_entry import (
    admit_bootstrap, load_bootstrap_config, review_bootstrap, run_prepared_bootstrap,
)
from swarm_harness.live_runtime import provision_local_live_runtime
from swarm_harness.program_brief import BriefGateDenied
from swarm_harness.secure_artifacts import SecureArtifactStore
from swarm_harness.storage import PostgresStore, migrate


ROOT = Path(__file__).resolve().parents[1]


@contextmanager
def _local_public_entry(*, redirect: bool = False):
    requests: list[tuple[str, str, str | None]] = []

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            requests.append((self.command, self.path, self.headers.get("X-Bug-Bounty")))
            body = (b"private redirect response" if redirect else
                    b'<a href="/signup">Sign up</a>'
                    b'<form method="post" action="/login"></form>'
                    b'<a href="https://steamcommunity.com/login">Third party</a>'
                    b'<a href="/auth?token=private">Query</a>')
            self.send_response(308 if redirect else 200)
            if redirect:
                self.send_header("Location", "/en")
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Set-Cookie", "session=synthetic-private")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, _format, *_args):
            return

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield "http://127.0.0.1:" + str(server.server_port), requests
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=3)


def _fixture_review(config, monkeypatch: pytest.MonkeyPatch):
    class Profile:
        source_url = config.profile_source_url
        sha256 = config.profile_sha256

        @staticmethod
        def select_exact_origins(origins):
            if origins != (config.origin,) or not config.origin.startswith("http://127.0.0.1:"):
                raise BriefGateDenied("Synthetic review accepts loopback only")
            return origins

        @staticmethod
        def check_researcher_header(headers, _username):
            if headers != {"X-Bug-Bounty": "SyntheticPilot"}:
                raise BriefGateDenied("Synthetic marker differs")

        @staticmethod
        def check_pilot_bounds(**bounds):
            if (bounds["actions"] != ("read",) or bounds["methods"] != ("GET",)
                    or bounds["max_requests"] != 1 or bounds["allow_mutations"]):
                raise BriefGateDenied("Synthetic bootstrap bounds differ")

    monkeypatch.setattr(bootstrap_entry, "load_trusted_skinclub_profile", lambda _path: Profile())
    return review_bootstrap(config, "synthetic-loopback-profile")


@pytest.mark.parametrize("redirect", [False, True])
def test_real_local_anonymous_bootstrap_one_get_redacted_artifact(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
    redirect: bool,
) -> None:
    if shutil.which("docker") is None or subprocess.run(
        ["docker", "info"], capture_output=True, timeout=15,
    ).returncode:
        pytest.skip("Docker daemon is unavailable")
    for image in ("registry:2", "postgres:17-alpine", "python:3.12-slim"):
        if subprocess.run(["docker", "image", "inspect", image],
                          capture_output=True, timeout=15).returncode:
            pytest.skip("Local disposable Docker images are unavailable")

    from test_isolated_rpc_adapter_docker import _fixture_containers, _pinned_image

    project = "anonbootstrap" + uuid4().hex[:10]
    with _fixture_containers() as (dsn, registry, _database_port, _database_ip):
        pinned = _pinned_image(registry, project)
        with _local_public_entry(redirect=redirect) as (origin, requests):
            now = datetime.now(timezone.utc)
            row = {
                "version": 1,
                "engagement_id": "anonymous-docker-" + uuid4().hex,
                "origin": origin, "pinned_ips": ["127.0.0.1"],
                "starts_at": (now - timedelta(minutes=1)).isoformat(),
                "ends_at": (now + timedelta(minutes=10)).isoformat(),
                "max_requests_per_second": 0.5,
                "researcher_marker": "SyntheticPilot",
                "program_brief": {
                    "source_url": "https://example.test/authorized-synthetic-brief",
                    "sha256": "a" * 64,
                },
            }
            config_path = tmp_path / "bootstrap.json"
            config_path.write_text(json.dumps(row))
            config = load_bootstrap_config(config_path, allow_loopback_fixture=True)
            review = _fixture_review(config, monkeypatch)
            schema = "anonymous_bootstrap_" + uuid4().hex
            migrate(dsn, schema)
            artifacts = SecureArtifactStore(tmp_path / "artifacts", key=os.urandom(32))
            store = PostgresStore(dsn, config.policy.engagement_id, schema,
                                  artifact_reader=artifacts.get)
            try:
                admit_bootstrap(config, store, review=review)
                with provision_local_live_runtime(
                    config, store, artifacts, None, review=review,
                    compose_file=ROOT / "compose.local-live.yaml",
                    project=project, pinned_image=pinned,
                ) as runtime:
                    assert runtime.worker.modes.mode_for(config.seed.id) == "anonymous_bootstrap"
                    summary = asyncio.run(run_prepared_bootstrap(
                        config, store, runtime.worker, review=review, owner="local-anonymous-test",
                    ))
                    failures = [event for event in store.events()
                                if event["event_type"] == "WORKER_FAILURE"]
                    assert summary.observed == 1 and summary.incomplete == 0, (summary, failures)
                    assert runtime.proxy.request_count == 1
                    assert not runtime.authority._sessions
                assert requests == [("GET", "/", "SyntheticPilot")]
                assert store.request_usage() == (1, 1)
                with psycopg.connect(dsn) as connection:
                    row = connection.execute(sql.SQL(
                        "SELECT sha256,redacted FROM {}.artifacts WHERE engagement_id=%s"
                    ).format(sql.Identifier(schema)), (config.policy.engagement_id,)).fetchone()
                    assert row is not None and row[1] is True
                    raw = artifacts.get(row[0])
                    payload = json.loads(raw)
                    assert payload["redirect_location_state"] == (
                        "safe_path" if redirect else "not_redirect"
                    )
                    assert payload["redirect_path_hint"] == ("/en" if redirect else None)
                    if redirect:
                        assert payload["route_hints"] == []
                        assert b"private redirect response" not in raw
                    else:
                        assert payload["route_hints"] == [
                            {"method": "GET", "path": "/signup", "source": "a", "tier": "HTML_ADVERTISED"},
                            {"method": "POST", "path": "/login", "source": "form", "tier": "HTML_ADVERTISED"},
                        ]
                    assert b"session=synthetic-private" not in raw
                    assert b"steamcommunity" not in raw and b"token=private" not in raw
            finally:
                with psycopg.connect(dsn) as connection:
                    connection.execute(sql.SQL("DROP SCHEMA {} CASCADE").format(sql.Identifier(schema)))
