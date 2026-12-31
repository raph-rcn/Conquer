"""One disposable Docker run checking tested direct paths and an admitted relay path."""

from __future__ import annotations

from copy import deepcopy
import hashlib
import json
import os
from pathlib import Path
import shutil
import socketserver
import subprocess
from threading import Thread
from uuid import uuid4

import pytest

from swarm_harness.isolated_worker_lab import (
    ALICE_IDENTITY, BOB_IDENTITY, BOB_OBJECT, CANARY, OWNER_OBJECT, PROFILE,
    _json_bytes, _mission_operations, _read_grant, _read_verifier_grants,
    _verifier_manifest, _verifier_tickets,
)


COMPOSE = Path(__file__).resolve().parents[1] / "compose.isolation.yaml"


def test_worker_rejects_manifest_operations_outside_its_read_contract(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    manifest = {
        "grant": "A" * 43, "target_ip": "127.0.0.1",
        "engagement_id": "local-fixture", "ticket_id": "ticket-1", "request_budget": 2,
        "request_allowlist": [["GET", "http://target:8080/canary"],
                              ["GET", "http://target:8080/profile"]],
        "operations": _mission_operations(),
    }
    path = tmp_path / "grant.json"
    monkeypatch.setenv("ISOLATION_GRANT_PATH", str(path))
    path.write_text(json.dumps(manifest))
    token, address, operations = _read_grant()
    assert token == "A" * 43 and address == "127.0.0.1" and len(operations) == 2
    cases = []
    outside = deepcopy(manifest)
    outside["operations"][1]["url"] = "http://target:8080/unlisted"
    cases.append(outside)
    write = deepcopy(manifest)
    write["operations"][1]["method"] = "POST"
    cases.append(write)
    forged_digest = deepcopy(manifest)
    forged_digest["operations"][0]["expected_sha256"] = "not-a-digest"
    cases.append(forged_digest)
    over_budget = deepcopy(manifest)
    over_budget["operations"].append(deepcopy(over_budget["operations"][0]))
    cases.append(over_budget)
    for invalid in cases:
        path.write_text(json.dumps(invalid))
        with pytest.raises(RuntimeError, match="manifest|contract"):
            _read_grant()


def test_worker_rejects_tampered_multi_persona_grants(tmp_path: Path) -> None:
    owner, attacker = _verifier_tickets()
    payload = json.loads(_verifier_manifest(
        {"alice": "A" * 43, "bob": "B" * 43},
        {"alice": owner, "bob": attacker},
    ))
    path = tmp_path / "verifier.json"
    path.write_text(json.dumps(payload))
    assert _read_verifier_grants(path) == {"alice": "A" * 43, "bob": "B" * 43}
    cases = []
    reused_grant = deepcopy(payload)
    reused_grant["personas"]["bob"]["grant"] = "A" * 43
    cases.append(reused_grant)
    reused_ticket = deepcopy(payload)
    reused_ticket["personas"]["bob"]["ticket_id"] = owner.ticket_id
    cases.append(reused_ticket)
    widened_scope = deepcopy(payload)
    widened_scope["personas"]["bob"]["request_allowlist"].append(["GET", "http://target:8080/other"])
    cases.append(widened_scope)
    over_budget = deepcopy(payload)
    over_budget["personas"]["bob"]["request_budget"] = 100
    cases.append(over_budget)
    wrong_engagement = deepcopy(payload)
    wrong_engagement["engagement_id"] = "other"
    cases.append(wrong_engagement)
    for invalid in cases:
        path.write_text(json.dumps(invalid))
        with pytest.raises(RuntimeError, match="verifier"):
            _read_verifier_grants(path)


def _marker(output: str, prefix: str) -> dict[str, object]:
    matches = [line.split(prefix, 1)[1].strip() for line in output.splitlines() if prefix in line]
    assert len(matches) == 1, f"expected one {prefix} record in Docker output"
    return json.loads(matches[0])


class _HostProbe(socketserver.BaseRequestHandler):
    def handle(self) -> None:
        self.request.sendall(b"local-host-gateway-probe")


class _ProbeServer(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


def test_internal_worker_network_denies_direct_sockets_but_runs_bounded_read_missions() -> None:
    if shutil.which("docker") is None:
        pytest.skip("Docker CLI is not installed")
    if subprocess.run(["docker", "info"], capture_output=True, timeout=15).returncode:
        pytest.skip("Docker daemon is not available")

    project = "swarmiso" + uuid4().hex[:10]
    command = ["docker", "compose", "-f", str(COMPOSE), "-p", project]
    topology = subprocess.run(
        [*command, "config", "--format", "json"],
        capture_output=True, text=True, timeout=30, check=True,
    )
    config = json.loads(topology.stdout)
    services = config["services"]
    assert set(services["worker"]["networks"]) == {"worker_net"}
    assert set(services["target"]["networks"]) == {"target_net"}
    assert set(services["postgres"]["networks"]) == {"target_net"}
    assert set(services["relay"]["networks"]) == {"target_net", "worker_net"}
    assert all(network["internal"] for network in config["networks"].values())
    assert config["networks"]["worker_net"]["driver_opts"] == {
        "com.docker.network.bridge.gateway_mode_ipv4": "isolated",
    }
    assert all("ports" not in service for service in services.values())
    assert services["worker"]["read_only"] is True
    assert services["worker"]["cap_drop"] == ["ALL"]
    assert "ISOLATION_DATABASE_URL" not in services["worker"]["environment"]
    assert services["worker"]["volumes"] == [{
        "type": "volume", "source": "grant_data", "target": "/grant",
        "read_only": True, "volume": {},
    }]

    host_probe = _ProbeServer(("0.0.0.0", 0), _HostProbe)
    probe_thread = Thread(target=host_probe.serve_forever, daemon=True)
    probe_thread.start()
    probe_port = host_probe.server_address[1]
    try:
        build = subprocess.run(
            [*command, "build"], capture_output=True, text=True, timeout=180,
        )
        assert build.returncode == 0, build.stderr[-5000:]
        positive = subprocess.run(
            ["docker", "run", "--rm", "--add-host", "host.docker.internal:host-gateway",
             "--entrypoint", "python", "swarm-pentest-isolation-lab:local", "-c",
             "import socket; s=socket.create_connection(('host.docker.internal', "
             f"{probe_port}), timeout=3); assert s.recv(64) == b'local-host-gateway-probe'; "
             "s.close()"],
            capture_output=True, text=True, timeout=30,
        )
        assert positive.returncode == 0, positive.stderr[-2000:]
        run = subprocess.run(
            [*command, "up", "--no-build", "--abort-on-container-exit",
             "--exit-code-from", "worker", "--no-color"],
            capture_output=True, text=True, timeout=240,
            env={**os.environ, "ISOLATION_HOST_PROBE_PORT": str(probe_port)},
        )
        output = run.stdout + "\n" + run.stderr
        assert run.returncode == 0, output[-10000:]
        network = subprocess.run(
            ["docker", "network", "inspect", f"{project}_worker_net"],
            capture_output=True, text=True, timeout=10, check=True,
        )
        ipam = json.loads(network.stdout)[0]["IPAM"]["Config"]
        assert len(ipam) == 1 and not ipam[0].get("Gateway")
        worker = _marker(output, "ISOLATION_RESULT ")
        gateway_result = worker.pop("gateway_socket_result")
        assert gateway_result in {"TIMEOUT", "ENETUNREACH", "EHOSTUNREACH", "ETIMEDOUT"}
        assert worker == {
            "direct_target_blocked": True,
            "direct_public_blocked": True,
            "direct_gateway_blocked": True,
            "default_route_absent": True,
            "scope_status": 403,
            "connect_status": 405,
            "upgrade_status": 400,
            "operations": [
                {"method": "GET", "path": "/canary", "status": 200,
                 "sha256": hashlib.sha256(CANARY).hexdigest(), "length": len(CANARY)},
                {"method": "GET", "path": "/profile", "status": 200,
                 "sha256": hashlib.sha256(PROFILE).hexdigest(), "length": len(PROFILE)},
            ],
            "exhausted_status": 429,
        }
        verifier = _marker(output, "ISOLATION_VERIFIER_RESULT ")
        assert {key: verifier[key] for key in (
            "fixture_only", "controlled_cross_tenant_read", "owner_and_attacker_distinct",
            "whole_value_equal", "fixture_private_value", "off_allowlist_status", "owner_exhausted_status",
            "attacker_exhausted_status",
        )} == {
            "fixture_only": True,
            "controlled_cross_tenant_read": True,
            "owner_and_attacker_distinct": True,
            "whole_value_equal": True,
            "fixture_private_value": "fixture-tenant-a-private-value",
            "off_allowlist_status": 403,
            "owner_exhausted_status": 429,
            "attacker_exhausted_status": 429,
        }
        expected_steps = (
            ("owner_identity", "alice", "/api/me", 200, ALICE_IDENTITY),
            ("owner_object", "alice", "/api/projects/project-a", 200, OWNER_OBJECT),
            ("attacker_identity", "bob", "/api/me", 200, BOB_IDENTITY),
            ("attacker_owned_object", "bob", "/api/projects/project-b", 200, BOB_OBJECT),
            ("wrong_object", "bob", "/api/projects/project-z/vulnerable", 404,
             _json_bytes({"error": "not-found"})),
            ("protected_route", "bob", "/api/projects/project-a/protected", 403,
             _json_bytes({"error": "forbidden"})),
            ("unauthenticated", "bob", "/api/projects/project-a/vulnerable", 401,
             _json_bytes({"error": "authentication-required"})),
            ("foreign_object", "bob", "/api/projects/project-a/vulnerable", 200, OWNER_OBJECT),
        )
        assert verifier["steps"] == [
            {"step": name, "persona": persona, "path": path, "status": status,
             "sha256": hashlib.sha256(body).hexdigest(), "length": len(body)}
            for name, persona, path, status, body in expected_steps
        ]
        audit = _marker(output, "ISOLATION_RELAY_AUDIT ")
        assert audit["requests_reserved"] == audit["request_cap"] == audit["forwarded"] == 10
        decisions = audit["decisions"]
        assert isinstance(decisions, list)
        assert {(item["status"], item["reason"]) for item in decisions} >= {
            (403, "GRANT_SCOPE_MISMATCH"),
            (405, "OPAQUE_CONNECT_DISABLED"),
            (400, "AMBIGUOUS_HOP_HEADERS"),
            (200, "FORWARDED"),
            (429, "GRANT_EXHAUSTED"),
        }
    finally:
        subprocess.run(
            [*command, "down", "--volumes", "--remove-orphans"],
            capture_output=True, text=True, timeout=60, check=False,
        )
        host_probe.shutdown()
        host_probe.server_close()
        probe_thread.join(timeout=2)
