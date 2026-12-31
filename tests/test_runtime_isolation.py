"""Disposable integration checks for actual worker and Chromium isolation."""

from __future__ import annotations

import json
import os
from pathlib import Path
import secrets
import shutil
import socketserver
import subprocess
from threading import Thread
from uuid import uuid4

import pytest

from swarm_harness.contracts import EngagementPolicy, MissionTicket
from swarm_harness.policy import PolicyBlocked, PolicyEnforcer
from swarm_harness.remote_relay import RemoteRelayExecutor
from swarm_harness.runtime_isolation import _browser_request_headers, _browser_response_headers


ROOT = Path(__file__).resolve().parents[1]
COMPOSE = ROOT / "compose.runtime-isolation.yaml"


def test_browser_proxy_preserves_security_and_duplicate_cookie_headers() -> None:
    headers = (
        ("Content-Type", "text/html"),
        ("Set-Cookie", "sid=one; HttpOnly; SameSite=Lax"),
        ("Content-Security-Policy", "script-src 'none'"),
        ("Set-Cookie", "preference=two; SameSite=Strict"),
        ("Content-Encoding", "gzip"),
        ("Connection", "close, X-Hop-Only"),
        ("X-Hop-Only", "discard"),
        ("Transfer-Encoding", "chunked"),
        ("Content-Length", "123"),
        ("X-Swarm-Egress-Pinned-IP", "192.0.2.1"),
    )
    assert _browser_response_headers(headers) == headers[:5]


def test_browser_proxy_preserves_session_and_app_headers_without_controls() -> None:
    headers = (
        ("Host", "target:8080"),
        ("Cookie", "runtime_a=fixture_a; runtime_b=fixture_b"),
        ("Authorization", "Bearer synthetic"),
        ("X-CSRF-Token", "synthetic-csrf"),
        ("Accept-Language", "en-US"),
        ("Connection", "keep-alive, X-Remove-Me"),
        ("X-Remove-Me", "discard"),
        ("Proxy-Authorization", "Basic internal"),
        ("X-Swarm-Egress-Grant", "attacker-supplied"),
        ("X-Forwarded-For", "127.0.0.1"),
        ("Content-Length", "0"),
    )
    assert _browser_request_headers(headers) == headers[1:5]
    with pytest.raises(ValueError, match="ambiguous browser request headers"):
        _browser_request_headers((("Cookie", "first=1"), ("cookie", "second=2")))


def test_remote_relay_requires_explicit_capability() -> None:
    with pytest.raises(ValueError, match="grant"):
        RemoteRelayExecutor(None, "http://relay:8081", "", reserve_request=lambda *_: None)
    with pytest.raises(ValueError, match="relay"):
        RemoteRelayExecutor(None, "http://relay/extra", "A" * 43,
                            reserve_request=lambda *_: None)


def test_remote_relay_denies_off_ticket_url_before_reservation() -> None:
    policy = EngagementPolicy(
        engagement_id="local-fixture", allowed_origins=("http://target:8080",),
        allowed_personas=("tester",), allowed_actions=("read",),
    )
    ticket = MissionTicket(
        engagement_id="local-fixture", target_url="http://target:8080/allowed",
        persona="tester", hypothesis="Read one fixture route", permitted_tools=("proxied_http",),
        permitted_actions=("read",), expected_evidence=("raw_http",),
        success_criterion="exact response", stop_criterion="scope disagreement",
        request_budget=1, request_allowlist=(("GET", "http://target:8080/allowed"),),
    )
    reservations: list[tuple] = []
    executor = RemoteRelayExecutor(
        PolicyEnforcer(policy), "http://relay:8081", "A" * 43,
        reserve_request=lambda *args: reservations.append(args),
    )
    with pytest.raises(PolicyBlocked, match="Request is not permitted"):
        executor.request(ticket, method="GET", url="http://target:8080/other", action="read")
    assert reservations == []


class _HostProbe(socketserver.BaseRequestHandler):
    def handle(self) -> None:
        self.request.sendall(b"host-gateway-positive-control")


class _ProbeServer(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


def test_real_worker_and_chromium_are_relay_bound(tmp_path: Path) -> None:
    if shutil.which("docker") is None:
        pytest.skip("Docker CLI is not installed")
    if subprocess.run(["docker", "info"], capture_output=True, timeout=15).returncode:
        pytest.skip("Docker daemon is not available")

    secrets_dir = tmp_path / "secrets"
    exchange_dir = tmp_path / "exchange"
    secrets_dir.mkdir(mode=0o700)
    exchange_dir.mkdir(mode=0o700)
    fixture = {
        "alice_password": secrets.token_urlsafe(24),
        "bob_password": secrets.token_urlsafe(24),
    }
    (secrets_dir / "fixture.json").write_text(json.dumps(fixture))
    (secrets_dir / "artifact.key").write_bytes(secrets.token_bytes(32))
    host_probe = _ProbeServer(("0.0.0.0", 0), _HostProbe)
    probe_thread = Thread(target=host_probe.serve_forever, daemon=True)
    probe_thread.start()
    project = "swarmruntime" + uuid4().hex[:8]
    command = ["docker", "compose", "-f", str(COMPOSE), "-p", project]
    env = {
        **os.environ,
        "RUNTIME_SECRET_DIR": str(secrets_dir),
        "RUNTIME_EXCHANGE_DIR": str(exchange_dir),
        "RUNTIME_HOST_PROBE_PORT": str(host_probe.server_address[1]),
    }

    def redacted(output: str) -> str:
        for value in fixture.values():
            output = output.replace(value, "[REDACTED FIXTURE PASSWORD]")
        return output

    try:
        config = subprocess.run([*command, "config", "--format", "json"],
                                capture_output=True, text=True, env=env, check=True, timeout=20)
        services = json.loads(config.stdout)["services"]
        assert set(services["worker"]["networks"]) == {"worker_net"}
        assert set(services["target"]["networks"]) == {"target_net"}
        assert set(services["postgres"]["networks"]) == {"target_net"}
        assert set(services["relay"]["networks"]) == {"target_net", "worker_net"}
        assert all("ports" not in item and item.get("read_only", True) for item in services.values())
        assert "RUNTIME_DATABASE_URL" not in services["worker"].get("environment", {})

        subprocess.run([*command, "up", "-d", "--build", "postgres", "target", "relay"],
                       capture_output=True, text=True, env=env, check=True, timeout=90)
        worker = subprocess.run([*command, "run", "--no-deps", "--rm", "worker"],
                                capture_output=True, text=True, env=env, timeout=90)
        if worker.returncode:
            relay_logs = subprocess.run([*command, "logs", "relay"], capture_output=True,
                                        text=True, env=env, timeout=15)
            pytest.fail(f"isolated worker failed:\n{redacted(worker.stdout[-3000:])}\n"
                        f"{redacted(worker.stderr[-3000:])}\nrelay:\n"
                        f"{redacted(relay_logs.stdout[-3000:])}"
                        f"{redacted(relay_logs.stderr[-3000:])}")
        marker = [line.split("RUNTIME_ISOLATION_RESULT ", 1)[1]
                  for line in worker.stdout.splitlines()
                  if "RUNTIME_ISOLATION_RESULT " in line]
        assert len(marker) == 1
        result = json.loads(marker[0])
        assert result["fixture_only"] and result["real_worker"] and result["real_browser"]
        assert all(result["network_checks"].values())
        assert result["browser_controls"]["connect_denied"] >= 1
        assert result["browser_controls"]["upgrade_denied"] >= 1
        assert result["browser_controls"]["subresource_denied"] >= 1
        assert result["browser_controls"]["forwarded"] >= 2
        assert result["redirect_denied"]
        assert result["direct_browser_denied"]
        assert result["csp_script_blocked"]
        assert result["session_cookie_forwarded"]
        assert result["postcommit_browser_lease_denied"]
        assert result["postcommit_upstream_requests_unchanged"]
        assert result["browser_controls"]["framing_denied"] >= 1
        assert result["browser_controls"]["header_denied"] >= 1
        assert result["artifact_count"] == 6
        assert result["statuses"] == ["OBSERVED", "OBSERVED"]
        assert fixture["bob_password"] not in worker.stdout
        assert fixture["alice_password"] not in worker.stdout
        logs = subprocess.run([*command, "logs", "relay", "target"],
                              capture_output=True, text=True, env=env, timeout=15)
        assert all(value not in logs.stdout + logs.stderr for value in fixture.values())
        assert not (ROOT / "src" / "swarm_harness" / "fixture.json").exists()
    finally:
        subprocess.run([*command, "down", "--volumes", "--remove-orphans"],
                       capture_output=True, text=True, env=env, timeout=60)
        host_probe.shutdown()
        host_probe.server_close()
