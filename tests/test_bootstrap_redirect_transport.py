"""Local strict-relay redirect metadata gate for the exact anonymous seed."""

from __future__ import annotations

from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
from threading import Thread
from uuid import uuid4

import pytest

from swarm_harness.bootstrap_entry import load_bootstrap_config
from swarm_harness.egress_proxy import EgressLimits, start_egress_proxy
from swarm_harness.policy import PolicyEnforcer
from swarm_harness.proxied_http import ProxyBlocked
from swarm_harness.remote_relay import RemoteRelayExecutor


@contextmanager
def _target(location: str):
    hits: list[str] = []

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            hits.append(self.path)
            body = b"redirect body omitted from artifact"
            self.send_response(308 if self.path == "/" else 200)
            if self.path == "/":
                self.send_header("Location", location)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, _format, *_args):
            return

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield "http://127.0.0.1:" + str(server.server_port), hits
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=3)


def _config(tmp_path: Path, origin: str):
    now = datetime.now(timezone.utc)
    path = tmp_path / (uuid4().hex + ".json")
    path.write_text(json.dumps({
        "version": 1,
        "engagement_id": "redirect-" + uuid4().hex,
        "origin": origin, "pinned_ips": ["127.0.0.1"],
        "starts_at": (now - timedelta(minutes=1)).isoformat(),
        "ends_at": (now + timedelta(minutes=10)).isoformat(),
        "max_requests_per_second": 0.5,
        "researcher_marker": "SyntheticPilot",
        "program_brief": {
            "source_url": "https://example.test/authorized-synthetic-brief",
            "sha256": "a" * 64,
        },
    }))
    return load_bootstrap_config(path, allow_loopback_fixture=True)


@pytest.mark.parametrize("location,allow,expected", [
    ("/login", True, "captured"),
    ("/login", False, "Redirect requires"),
    ("https://outside.example/steal", True, "SCOPE_REDIRECT_BLOCKED"),
])
def test_only_exact_bootstrap_can_capture_scoped_redirect_without_following(
    tmp_path: Path, location: str, allow: bool, expected: str,
) -> None:
    with _target(location) as (origin, hits):
        config = _config(tmp_path, origin)
        seed = config.seed
        policy = PolicyEnforcer(config.policy)
        with start_egress_proxy(
            config.policy,
            EgressLimits(allowed_methods=("GET",), max_requests=1,
                         requests_per_second=0.5, burst=1),
            strict_grants=True,
            ticket_admission=lambda mission: mission == seed.mission,
        ) as proxy:
            grant = proxy.issue_grant(
                seed.mission, expires_at=datetime.now(timezone.utc) + timedelta(minutes=1),
                max_requests=1, operation=("GET", seed.mission.target_url),
            )
            calls: list[str] = []
            client = RemoteRelayExecutor(
                policy, proxy.url, grant,
                reserve_request=lambda _ticket, _method, url, _action: calls.append(url),
                capture_scoped_redirect=allow,
            )
            if expected == "captured":
                exchange = client.request(
                    seed.mission, method="GET", url=seed.mission.target_url, action="read",
                )
                assert exchange.status == 308
                assert exchange.pinned_ip == "127.0.0.1"
                assert ("Location", "/login") in exchange.response_headers
            else:
                with pytest.raises(ProxyBlocked, match=expected):
                    client.request(
                        seed.mission, method="GET", url=seed.mission.target_url, action="read",
                    )
            assert calls == [seed.mission.target_url]
            assert hits == ["/"]
            assert proxy.request_count == 1
