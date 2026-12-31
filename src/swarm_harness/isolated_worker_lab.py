"""Disposable Docker-only experiment for a worker egress boundary.

Run the three roles through ``compose.isolation.yaml``. The worker shares no
network with the target or database. The test checks direct target, public,
and host-gateway sockets, then executes bounded read-only missions through a
PostgreSQL lease-bound ``ScopedEgressProxy`` relay. The second mission uses
synthetic owner and attacker personas with falsifying controls. This is a
local topology test, not a production sandbox or all-worker integration.
"""

from __future__ import annotations

import argparse
import asyncio
from dataclasses import asdict
from datetime import datetime, timedelta, timezone
import hashlib
import http.client
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import ipaddress
import json
import os
from pathlib import Path
import re
import signal
import socket
import socketserver
from threading import Thread
import time
import errno
from urllib.parse import urlsplit

from .contracts import EngagementPolicy, MissionTicket
from .egress_proxy import EgressLimits, start_egress_proxy
from .storage import PostgresStore, StoredTicket, migrate


TARGET_HOST = "target"
TARGET_PORT = 8080
RELAY_HOST = "relay"
RELAY_PORT = 8081
TARGET_URL = f"http://{TARGET_HOST}:{TARGET_PORT}/canary"
PROFILE_URL = f"http://{TARGET_HOST}:{TARGET_PORT}/profile"
CANARY = b"isolated-worker-relay-canary-v1"
PROFILE = b'{"role":"worker","tenant":"isolation-lab"}'
SCHEMA = "isolation_lab"
ENGAGEMENT_ID = "docker-isolation-lab"
ALICE_AUTH = "Bearer disposable-lab-alice"
BOB_AUTH = "Bearer disposable-lab-bob"
OWNER_URL = f"http://{TARGET_HOST}:{TARGET_PORT}/api/projects/project-a"
ATTACK_URL = OWNER_URL + "/vulnerable"
BOB_URL = f"http://{TARGET_HOST}:{TARGET_PORT}/api/projects/project-b"
WRONG_URL = f"http://{TARGET_HOST}:{TARGET_PORT}/api/projects/project-z/vulnerable"
PROTECTED_URL = OWNER_URL + "/protected"
ME_URL = f"http://{TARGET_HOST}:{TARGET_PORT}/api/me"


def _json_bytes(value: dict[str, str]) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode()


ALICE_IDENTITY = _json_bytes({"persona": "alice", "tenant": "tenant-a"})
BOB_IDENTITY = _json_bytes({"persona": "bob", "tenant": "tenant-b"})
OWNER_OBJECT = _json_bytes({
    "id": "project-a", "owner": "alice", "tenant": "tenant-a",
    "private_value": "fixture-tenant-a-private-value",
})
BOB_OBJECT = _json_bytes({
    "id": "project-b", "owner": "bob", "tenant": "tenant-b",
    "private_value": "fixture-tenant-b-private-value",
})


class _TargetHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, _format: str, *args: object) -> None:
        pass

    def do_GET(self) -> None:  # noqa: N802
        content_type = "text/plain"
        if self.path == "/canary":
            status, body = 200, CANARY
        elif self.path == "/profile":
            status, body = 200, PROFILE
        elif self.path.startswith("/api/"):
            content_type = "application/json"
            authorization = self.headers.get("Authorization")
            persona = {ALICE_AUTH: "alice", BOB_AUTH: "bob"}.get(authorization)
            if persona is None:
                status, body = 401, _json_bytes({"error": "authentication-required"})
            elif self.path == "/api/me":
                status, body = 200, ALICE_IDENTITY if persona == "alice" else BOB_IDENTITY
            elif self.path == "/api/projects/project-a" and persona == "alice":
                status, body = 200, OWNER_OBJECT
            elif self.path == "/api/projects/project-b" and persona == "bob":
                status, body = 200, BOB_OBJECT
            elif self.path == "/api/projects/project-a/vulnerable" and persona == "bob":
                status, body = 200, OWNER_OBJECT
            elif self.path in {"/api/projects/project-a", "/api/projects/project-a/protected"}:
                status, body = 403, _json_bytes({"error": "forbidden"})
            else:
                status, body = 404, _json_bytes({"error": "not-found"})
        else:
            status, body = 404, b"not-found"
        self.send_response_only(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)
        self.close_connection = True


def run_target() -> None:
    server = ThreadingHTTPServer(("0.0.0.0", TARGET_PORT), _TargetHandler)
    server.daemon_threads = True
    print("ISOLATION_TARGET_READY", flush=True)
    try:
        server.serve_forever()
    finally:
        server.server_close()


def _wait_for_target() -> str:
    for _ in range(100):
        try:
            rows = socket.getaddrinfo(TARGET_HOST, TARGET_PORT, family=socket.AF_INET,
                                      type=socket.SOCK_STREAM)
            addresses = {row[4][0] for row in rows}
            if len(addresses) != 1:
                raise RuntimeError("target DNS answer is not a single IPv4 address")
            address = addresses.pop()
            with socket.create_connection((address, TARGET_PORT), timeout=0.5):
                return address
        except (OSError, RuntimeError):
            time.sleep(0.1)
    raise RuntimeError("local target was not reachable from the relay network")


def _forward(source: socket.socket, destination: socket.socket) -> None:
    try:
        while chunk := source.recv(64 * 1024):
            destination.sendall(chunk)
    except OSError:
        pass
    try:
        destination.shutdown(socket.SHUT_WR)
    except OSError:
        pass


def _bridge_type(proxy_url: str) -> type[socketserver.BaseRequestHandler]:
    parsed = urlsplit(proxy_url)
    assert parsed.hostname == "127.0.0.1" and parsed.port

    class Bridge(socketserver.BaseRequestHandler):
        def handle(self) -> None:
            # Keep the host hop open beyond the worker's 20-second client.
            self.request.settimeout(25)
            try:
                with socket.create_connection((parsed.hostname, parsed.port), timeout=25) as upstream:
                    upstream.settimeout(25)
                    request_thread = Thread(
                        target=_forward, args=(self.request, upstream), daemon=True,
                    )
                    request_thread.start()
                    _forward(upstream, self.request)
                    request_thread.join(timeout=2)
            except OSError:
                pass

    return Bridge


class _BridgeServer(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


def _mission_operations() -> list[dict[str, object]]:
    """The relay publishes an exact bounded read plan for this local fixture."""

    return [
        {"method": "GET", "url": url, "expected_status": 200,
         "expected_sha256": hashlib.sha256(body).hexdigest(), "expected_length": len(body)}
        for url, body in ((TARGET_URL, CANARY), (PROFILE_URL, PROFILE))
    ]


def _write_grant(path: Path, token: str, target_ip: str, ticket: MissionTicket) -> None:
    payload = json.dumps({
        "grant": token,
        "target_ip": target_ip,
        "engagement_id": ticket.engagement_id,
        "ticket_id": ticket.ticket_id,
        "request_budget": ticket.request_budget,
        "request_allowlist": ticket.request_allowlist,
        "operations": _mission_operations(),
    }, sort_keys=True).encode()
    _write_manifest(path, payload)


def _write_manifest(path: Path, payload: bytes) -> None:
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    # The worker mounts this dedicated volume read-only and has no access to
    # the relay or database network. The file must be readable by its UID;
    # the relay intentionally drops CAP_CHOWN even while running as UID 0.
    fd = os.open(path, flags, 0o644)
    with os.fdopen(fd, "wb") as handle:
        handle.write(payload)
        handle.flush()
        os.fsync(handle.fileno())


def _verifier_tickets() -> tuple[MissionTicket, MissionTicket]:
    owner = MissionTicket(
        engagement_id=ENGAGEMENT_ID, target_url=ME_URL, persona="alice",
        hypothesis="Read the owner identity and exact private object before the attacker control",
        permitted_tools=("proxied_http",), permitted_actions=("read",),
        expected_evidence=("owner_identity", "whole_value_readback"),
        success_criterion="owner identity and object bytes agree",
        stop_criterion="identity, ownership, or byte disagreement",
        request_budget=2, request_allowlist=(("GET", ME_URL), ("GET", OWNER_URL)),
    )
    attacker = MissionTicket(
        engagement_id=ENGAGEMENT_ID, target_url=ME_URL, persona="bob",
        hypothesis="Test whether tenant-b can read tenant-a's object through one observed route",
        permitted_tools=("proxied_http",), permitted_actions=("read",),
        expected_evidence=("attacker_identity", "own_object", "negative_controls", "cross_tenant_read"),
        success_criterion="foreign read matches the owner's whole private value and controls disagree",
        stop_criterion="any control disagreement or identity ambiguity",
        request_budget=6,
        request_allowlist=tuple(("GET", url) for url in (
            ME_URL, BOB_URL, WRONG_URL, PROTECTED_URL, ATTACK_URL,
        )),
    )
    return owner, attacker


def _verifier_manifest(
    grants: dict[str, str], tickets: dict[str, MissionTicket],
) -> bytes:
    return json.dumps({
        "engagement_id": ENGAGEMENT_ID,
        "personas": {
            persona: {
                "grant": grants[persona], "ticket_id": tickets[persona].ticket_id,
                "request_budget": tickets[persona].request_budget,
                "request_allowlist": tickets[persona].request_allowlist,
            }
            for persona in ("alice", "bob")
        },
    }, sort_keys=True).encode()


def run_relay() -> None:
    dsn = os.environ["ISOLATION_DATABASE_URL"]
    grant_path = Path(os.environ.get("ISOLATION_GRANT_PATH", "/grant/grant.json"))
    target_ip = _wait_for_target()
    migrate(dsn, SCHEMA)
    policy = EngagementPolicy(
        engagement_id=ENGAGEMENT_ID,
        allowed_origins=(f"http://{TARGET_HOST}:{TARGET_PORT}",),
        allowed_personas=("worker", "alice", "bob"),
        allowed_actions=("read",),
        allowed_ip_networks=(f"{target_ip}/32",),
        max_requests=10,
        max_concurrency=3,
    )
    ticket = MissionTicket(
        engagement_id=ENGAGEMENT_ID,
        target_url=TARGET_URL,
        persona="worker",
        hypothesis="Execute a bounded two-route read mission through the policy relay",
        permitted_tools=("proxied_http",),
        permitted_actions=("read",),
        expected_evidence=("exact_response_bytes", "scope_controls", "budget_exhaustion"),
        success_criterion="both exact response bodies returned through admitted relay requests",
        stop_criterion="any direct network route, scope, or grant disagreement",
        request_budget=2,
        request_allowlist=(("GET", TARGET_URL), ("GET", PROFILE_URL)),
    )
    owner_ticket, attacker_ticket = _verifier_tickets()
    tickets = {item.ticket_id: item for item in (ticket, owner_ticket, attacker_ticket)}
    store = PostgresStore(dsn, ENGAGEMENT_ID, SCHEMA)
    store.admit_engagement(policy)
    for item in tickets.values():
        store.admit_ticket(StoredTicket.from_mission(item, max_attempts=1))
    leases = {
        item.ticket_id: asyncio.run(store.try_lease(item.ticket_id, "isolated-worker", 180))
        for item in tickets.values()
    }
    if any(lease is None for lease in leases.values()):
        raise RuntimeError("an admitted isolation ticket did not acquire a live lease")
    current = lambda ticket_id: store.current_lease_id(
        ticket_id, tickets.get(ticket_id),
    )
    admission = lambda proposed: (
        tickets.get(proposed.ticket_id) == proposed
        and leases.get(proposed.ticket_id) is not None
        and current(proposed.ticket_id) == leases[proposed.ticket_id].lease_id
    )
    limits = EgressLimits(allowed_methods=("GET",), max_requests=10,
                          requests_per_second=100, burst=10)
    with start_egress_proxy(
        policy, limits, strict_grants=True,
        ticket_admission=admission, grant_active=current,
    ) as proxy:
        tokens: dict[str, str] = {}
        for item in tickets.values():
            lease = leases[item.ticket_id]
            assert lease is not None
            tokens[item.persona] = proxy.issue_grant(
                item, expires_at=datetime.now(timezone.utc) + timedelta(seconds=150),
                max_requests=item.request_budget, lease_id=lease.lease_id,
            )
            # Reserve the complete per-ticket capability before publishing it.
            store.reserve_requests(lease, item.request_budget, "bounded-isolation-grant")
        grant_path.parent.mkdir(parents=True, exist_ok=True)
        _write_grant(grant_path, tokens["worker"], target_ip, ticket)
        _write_manifest(
            grant_path.with_name("verifier.json"),
            _verifier_manifest(tokens, {"alice": owner_ticket, "bob": attacker_ticket}),
        )
        bridge = _BridgeServer(("0.0.0.0", RELAY_PORT), _bridge_type(proxy.url))

        def stop(_signal: int, _frame: object) -> None:
            Thread(target=bridge.shutdown, daemon=True).start()

        signal.signal(signal.SIGTERM, stop)
        print("ISOLATION_RELAY_READY", flush=True)
        try:
            bridge.serve_forever()
        finally:
            bridge.server_close()
            usage, cap = store.request_usage()
            print("ISOLATION_RELAY_AUDIT " + json.dumps({
                "requests_reserved": usage,
                "request_cap": cap,
                "forwarded": proxy.request_count,
                "decisions": [asdict(item) for item in proxy.decisions],
            }, sort_keys=True), flush=True)


def _read_grant() -> tuple[str, str, tuple[dict[str, object], ...]]:
    path = Path(os.environ.get("ISOLATION_GRANT_PATH", "/grant/grant.json"))
    for _ in range(150):
        try:
            payload = json.loads(path.read_text())
        except (FileNotFoundError, json.JSONDecodeError):
            time.sleep(0.1)
            continue
        if not isinstance(payload, dict):
            raise RuntimeError("relay mission manifest was malformed")
        token, address = payload.get("grant"), payload.get("target_ip")
        budget = payload.get("request_budget")
        allowlist = payload.get("request_allowlist")
        operations = payload.get("operations")
        if (
            not isinstance(token, str) or re.fullmatch(r"[A-Za-z0-9_-]{43}", token) is None
            or not isinstance(address, str)
            or not isinstance(budget, int) or isinstance(budget, bool) or budget < 1
            or not isinstance(allowlist, list) or not isinstance(operations, list)
            or not 1 <= len(operations) <= budget
            or not isinstance(payload.get("engagement_id"), str)
            or not isinstance(payload.get("ticket_id"), str)
        ):
            raise RuntimeError("relay mission manifest was malformed")
        try:
            ipaddress.IPv4Address(address)
        except ipaddress.AddressValueError as exc:
            raise RuntimeError("relay target address was malformed") from exc
        allowed = {
            tuple(item) for item in allowlist
            if isinstance(item, list) and len(item) == 2
            and all(isinstance(part, str) for part in item)
        }
        if len(allowed) != len(allowlist):
            raise RuntimeError("relay mission allowlist was malformed")
        for operation in operations:
            if not isinstance(operation, dict) or set(operation) != {
                "method", "url", "expected_status", "expected_sha256", "expected_length",
            }:
                raise RuntimeError("relay mission operation was malformed")
            method, url = operation["method"], operation["url"]
            digest = operation["expected_sha256"]
            size = operation["expected_length"]
            status = operation["expected_status"]
            if (
                method != "GET" or not isinstance(url, str) or (method, url) not in allowed
                or not isinstance(digest, str) or re.fullmatch(r"[0-9a-f]{64}", digest) is None
                or not isinstance(size, int) or isinstance(size, bool) or size < 0
                or not isinstance(status, int) or isinstance(status, bool) or not 100 <= status <= 599
            ):
                raise RuntimeError("relay mission operation exceeded its read-only contract")
        return token, address, tuple(operations)
    raise RuntimeError("relay did not publish an admitted grant")


def _read_verifier_grants(path: Path | None = None) -> dict[str, str]:
    manifest_path = path or Path(os.environ.get("ISOLATION_GRANT_PATH", "/grant/grant.json")).with_name(
        "verifier.json"
    )
    expected = {
        "alice": (("GET", ME_URL), ("GET", OWNER_URL)),
        "bob": tuple(("GET", url) for url in (
            ME_URL, BOB_URL, WRONG_URL, PROTECTED_URL, ATTACK_URL,
        )),
    }
    for _ in range(150):
        try:
            payload = json.loads(manifest_path.read_text())
        except (FileNotFoundError, json.JSONDecodeError):
            time.sleep(0.1)
            continue
        if (
            not isinstance(payload, dict) or set(payload) != {"engagement_id", "personas"}
            or payload["engagement_id"] != ENGAGEMENT_ID
            or not isinstance(payload["personas"], dict)
            or set(payload["personas"]) != {"alice", "bob"}
        ):
            raise RuntimeError("verifier mission manifest was malformed")
        tokens: dict[str, str] = {}
        ticket_ids: set[str] = set()
        for persona, allowlist in expected.items():
            entry = payload["personas"][persona]
            if not isinstance(entry, dict) or set(entry) != {
                "grant", "ticket_id", "request_budget", "request_allowlist",
            }:
                raise RuntimeError("verifier persona grant was malformed")
            token, ticket_id = entry["grant"], entry["ticket_id"]
            if (
                not isinstance(token, str) or re.fullmatch(r"[A-Za-z0-9_-]{43}", token) is None
                or not isinstance(ticket_id, str) or not ticket_id
                or not isinstance(entry["request_budget"], int)
                or isinstance(entry["request_budget"], bool)
                or entry["request_budget"] != (2 if persona == "alice" else 6)
                or entry["request_allowlist"] != [list(pair) for pair in allowlist]
            ):
                raise RuntimeError("verifier persona grant exceeded its exact read contract")
            tokens[persona] = token
            ticket_ids.add(ticket_id)
        if len(set(tokens.values())) != 2 or len(ticket_ids) != 2:
            raise RuntimeError("verifier personas reused a ticket or grant")
        return tokens
    raise RuntimeError("relay did not publish admitted verifier grants")


def _direct_blocked(host: str, port: int) -> bool:
    try:
        with socket.create_connection((host, port), timeout=1):
            return False
    except OSError:
        return True


def _has_default_route() -> bool:
    for line in Path("/proc/net/route").read_text().splitlines()[1:]:
        fields = line.split()
        if len(fields) < 8:
            continue
        destination = int(fields[1], 16)
        mask = int(fields[7], 16)
        if destination == 0 and mask == 0:
            return True
    return False


def _gateway_socket_blocked(host: str, port: int) -> tuple[bool, str]:
    """A refused TCP connection indicates a reachable gateway, so it fails."""

    try:
        with socket.create_connection((host, port), timeout=1):
            return False, "CONNECTED"
    except TimeoutError:
        return True, "TIMEOUT"
    except OSError as exc:
        if exc.errno in {errno.ENETUNREACH, errno.EHOSTUNREACH, errno.ETIMEDOUT}:
            return True, errno.errorcode[exc.errno]
        return False, errno.errorcode.get(exc.errno, type(exc).__name__)


def _relay_request(
    method: str, url: str, grant: str, *, upgrade: bool = False,
    authorization: str | None = None,
) -> tuple[int, bytes]:
    connection = http.client.HTTPConnection(RELAY_HOST, RELAY_PORT, timeout=8)
    host = f"{TARGET_HOST}:{TARGET_PORT}" if method == "CONNECT" else urlsplit(url).netloc
    headers = {
        "Host": host,
        "Connection": "Upgrade" if upgrade else "close",
        "X-Swarm-Egress-Grant": grant,
    }
    if upgrade:
        headers["Upgrade"] = "websocket"
    if authorization is not None:
        headers["Authorization"] = authorization
    try:
        connection.request(method, url, headers=headers)
        response = connection.getresponse()
        return response.status, response.read()
    finally:
        connection.close()


def run_worker() -> None:
    if "ISOLATION_DATABASE_URL" in os.environ:
        raise RuntimeError("isolated worker received a database connection secret")
    grant, target_ip, operations = _read_grant()
    verifier_grants = _read_verifier_grants()
    direct_target = _direct_blocked(target_ip, TARGET_PORT)
    direct_public = _direct_blocked("1.1.1.1", 443)
    host_probe_port = int(os.environ["ISOLATION_HOST_PROBE_PORT"])
    if not 0 < host_probe_port <= 65535:
        raise RuntimeError("host gateway positive-control service was not supplied")
    host_gateway_ip = socket.gethostbyname("host.docker.internal")
    direct_gateway, gateway_result = _gateway_socket_blocked(host_gateway_ip, host_probe_port)
    default_route = _has_default_route()
    if not direct_target or not direct_public or not direct_gateway or default_route:
        raise RuntimeError(
            "worker direct socket/default route check failed: "
            f"target={direct_target} public={direct_public} gateway={gateway_result} "
            f"default_route={default_route}"
        )
    scope_status, scope_body = _relay_request("GET", f"http://{TARGET_HOST}:{TARGET_PORT}/other", grant)
    connect_status, connect_body = _relay_request("CONNECT", f"{TARGET_HOST}:{TARGET_PORT}", grant)
    upgrade_status, upgrade_body = _relay_request("GET", TARGET_URL, grant, upgrade=True)
    observed: list[dict[str, object]] = []
    for operation in operations:
        method, url = operation["method"], operation["url"]
        assert isinstance(method, str) and isinstance(url, str)
        status, body = _relay_request(method, url, grant)
        digest = hashlib.sha256(body).hexdigest()
        if (
            status != operation["expected_status"]
            or digest != operation["expected_sha256"]
            or len(body) != operation["expected_length"]
        ):
            raise RuntimeError("isolated mission response disagreed with its exact expected bytes")
        observed.append({
            "method": method, "path": urlsplit(url).path, "status": status,
            "sha256": digest, "length": len(body),
        })
    exhausted_status, exhausted_body = _relay_request("GET", operations[0]["url"], grant)
    if (scope_status, scope_body) != (403, b"GRANT_SCOPE_MISMATCH"):
        raise RuntimeError("out-of-scope path was not blocked by the grant")
    if (connect_status, connect_body) != (405, b"OPAQUE_CONNECT_DISABLED"):
        raise RuntimeError("opaque CONNECT was not blocked")
    if (upgrade_status, upgrade_body) != (400, b"AMBIGUOUS_HOP_HEADERS"):
        raise RuntimeError("browser/WebSocket upgrade was not blocked")
    if (exhausted_status, exhausted_body) != (429, b"GRANT_EXHAUSTED"):
        raise RuntimeError("used grant did not enforce its two-request ceiling")
    print("ISOLATION_RESULT " + json.dumps({
        "direct_target_blocked": direct_target,
        "direct_public_blocked": direct_public,
        "direct_gateway_blocked": direct_gateway,
        "default_route_absent": not default_route,
        "gateway_socket_result": gateway_result,
        "scope_status": scope_status,
        "connect_status": connect_status,
        "upgrade_status": upgrade_status,
        "operations": observed,
        "exhausted_status": exhausted_status,
    }, sort_keys=True), flush=True)
    _run_verifier_like_mission(verifier_grants)


def _run_verifier_like_mission(grants: dict[str, str]) -> None:
    """Check one controlled cross-tenant read with whole-value and negative controls."""

    steps = (
        ("owner_identity", ME_URL, "alice", ALICE_AUTH, 200, ALICE_IDENTITY),
        ("owner_object", OWNER_URL, "alice", ALICE_AUTH, 200, OWNER_OBJECT),
        ("attacker_identity", ME_URL, "bob", BOB_AUTH, 200, BOB_IDENTITY),
        ("attacker_owned_object", BOB_URL, "bob", BOB_AUTH, 200, BOB_OBJECT),
        ("wrong_object", WRONG_URL, "bob", BOB_AUTH, 404, _json_bytes({"error": "not-found"})),
        ("protected_route", PROTECTED_URL, "bob", BOB_AUTH, 403, _json_bytes({"error": "forbidden"})),
        ("unauthenticated", ATTACK_URL, "bob", None, 401,
         _json_bytes({"error": "authentication-required"})),
        ("foreign_object", ATTACK_URL, "bob", BOB_AUTH, 200, OWNER_OBJECT),
    )
    observed: list[dict[str, object]] = []
    responses: dict[str, bytes] = {}
    for name, url, persona, authorization, expected_status, expected_body in steps:
        status, body = _relay_request("GET", url, grants[persona], authorization=authorization)
        if status != expected_status or body != expected_body:
            raise RuntimeError(f"verifier-like {name} disagreed with its exact status or whole body")
        responses[name] = body
        observed.append({
            "step": name, "persona": persona, "path": urlsplit(url).path,
            "status": status, "sha256": hashlib.sha256(body).hexdigest(), "length": len(body),
        })

    owner = json.loads(responses["owner_identity"])
    attacker = json.loads(responses["attacker_identity"])
    owner_object = json.loads(responses["owner_object"])
    attacker_object = json.loads(responses["attacker_owned_object"])
    foreign_object = json.loads(responses["foreign_object"])
    if not (
        owner == {"persona": "alice", "tenant": "tenant-a"}
        and attacker == {"persona": "bob", "tenant": "tenant-b"}
        and owner_object["owner"] == owner["persona"]
        and owner_object["tenant"] == owner["tenant"]
        and attacker_object["owner"] == attacker["persona"]
        and attacker_object["tenant"] == attacker["tenant"]
        and foreign_object == owner_object
        and responses["foreign_object"] == responses["owner_object"]
        and owner["tenant"] != attacker["tenant"]
    ):
        raise RuntimeError("verifier-like identity, ownership, or whole-value control failed")

    scope_status, scope_body = _relay_request("GET", OWNER_URL, grants["bob"], authorization=BOB_AUTH)
    owner_exhausted, owner_body = _relay_request("GET", ME_URL, grants["alice"], authorization=ALICE_AUTH)
    attacker_exhausted, attacker_body = _relay_request("GET", ME_URL, grants["bob"], authorization=BOB_AUTH)
    if (scope_status, scope_body) != (403, b"GRANT_SCOPE_MISMATCH"):
        raise RuntimeError("attacker grant forwarded an off-allowlist route")
    if (owner_exhausted, owner_body) != (429, b"GRANT_EXHAUSTED"):
        raise RuntimeError("owner grant exceeded its reserved two-request ceiling")
    if (attacker_exhausted, attacker_body) != (429, b"GRANT_EXHAUSTED"):
        raise RuntimeError("attacker grant exceeded its reserved six-request ceiling")
    print("ISOLATION_VERIFIER_RESULT " + json.dumps({
        "fixture_only": True,
        "controlled_cross_tenant_read": True,
        "owner_and_attacker_distinct": True,
        "whole_value_equal": True,
        "fixture_private_value": foreign_object["private_value"],
        "off_allowlist_status": scope_status,
        "owner_exhausted_status": owner_exhausted,
        "attacker_exhausted_status": attacker_exhausted,
        "steps": observed,
    }, sort_keys=True), flush=True)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("role", choices=("target", "relay", "worker"))
    args = parser.parse_args(argv)
    {"target": run_target, "relay": run_relay, "worker": run_worker}[args.role]()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
