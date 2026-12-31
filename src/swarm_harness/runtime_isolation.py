"""Disposable integration of real persona work and Chromium in relay-only containers.

This is a bounded local fixture proof, not a generic production worker launcher.
No live credentials or targets are accepted. The controller/relay owns PostgreSQL
leases and egress grants; the worker has neither a database route nor target DNS.
"""

from __future__ import annotations

import argparse
import asyncio
from dataclasses import asdict, replace
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import http.client
import json
import os
from pathlib import Path
import re
import socket
import ssl
import subprocess
import tempfile
from threading import RLock, Thread
import time
from urllib.parse import urlsplit
from uuid import NAMESPACE_URL, uuid5

from cryptography import x509

from .contracts import EngagementPolicy, MissionTicket
from .coordination import Lease, WorkerResult, WorkerVerdict
from .egress_proxy import EgressLimits, start_egress_proxy
from .isolated_worker_lab import _BridgeServer, _bridge_type, _wait_for_target
from .local_planner import LocalBaselineConfig, LocalPersonaBaselineWorker, make_local_baseline_ticket
from .local_target import LocalTargetState, TargetCredentials, _handler_type
from .persona_sessions import PersonaSessionBroker
from .policy import PolicyEnforcer
from .proxied_http import ProxyBlocked
from .remote_relay import RemoteRelayExecutor
from .secure_artifacts import SecureArtifactStore
from .storage import PostgresStore, StoredTicket, _mission_from_record, _policy_from_record, migrate


TARGET_URL = "http://target:8080"
HTTPS_TARGET_URL = "https://target:8443"
RELAY_URL = "http://relay:8081"
ENGAGEMENT = "runtime-isolation-fixture"
SCHEMA = "runtime_isolation"
EXCHANGE = Path("/exchange")
SECRETS = Path("/run/fixture-secrets")
_DIGEST = re.compile(r"[0-9a-f]{64}\Z")
_GRANT = re.compile(r"[A-Za-z0-9_-]{43}\Z")


def _https_fixture_enabled() -> bool:
    return os.environ.get("RUNTIME_HTTPS_FIXTURE") == "1"


def _fixture() -> dict[str, str]:
    raw = json.loads((SECRETS / "fixture.json").read_text())
    if not isinstance(raw, dict) or set(raw) != {"alice_password", "bob_password"}:
        raise RuntimeError("invalid disposable credential fixture")
    if any(not isinstance(value, str) or len(value) < 20 for value in raw.values()):
        raise RuntimeError("invalid disposable credential fixture")
    return raw


def _artifacts() -> SecureArtifactStore:
    return SecureArtifactStore(EXCHANGE / "artifacts", key=(SECRETS / "artifact.key").read_bytes())


def _browser_handler(state: LocalTargetState) -> type[BaseHTTPRequestHandler]:
    base = _handler_type(state)

    class Handler(base):
        def do_GET(self) -> None:  # noqa: N802
            path = urlsplit(self.path).path
            if path == "/browser":
                body = (
                    b"<!doctype html><html><body data-good='no' data-bad='no'>"
                    b"<script src='/browser-asset.js'></script>"
                    b"<script src='/blocked-asset.js'></script>"
                    b"<img src='http://unlisted.invalid/blocked.png'>"
                    b"</body></html>"
                )
                kind, code = "text/html", 200
            elif path == "/browser-csp":
                body = (
                    b"<!doctype html><html><body data-csp-page='yes' data-good='no'>"
                    b"<script src='/browser-asset.js'></script>"
                    b"</body></html>"
                )
                kind, code = "text/html", 200
            elif path == "/browser-cookie":
                body = (
                    b"<!doctype html><html><body data-cookie='missing'>"
                    b"<script src='/browser-cookie-asset.js'></script>"
                    b"</body></html>"
                )
                kind, code = "text/html", 200
            elif path == "/browser-cookie-asset.js":
                cookies = self.headers.get_all("Cookie") or []
                has_both = any(
                    {"runtime_a=fixture_a", "runtime_b=fixture_b"}.issubset({
                        item.strip() for item in value.split(";")
                    })
                    for value in cookies
                )
                body = (b"document.body.dataset.cookie='seen';" if has_both
                        else b"document.body.dataset.cookie='missing';")
                kind, code = "application/javascript", 200
            elif path == "/browser-asset.js":
                body = b"document.body.dataset.good='yes';"
                kind, code = "application/javascript", 200
            elif path == "/blocked-asset.js":
                body = b"document.body.dataset.bad='yes';"
                kind, code = "application/javascript", 200
            elif path == "/browser-redirect":
                self.send_response(302)
                self.send_header("Location", "http://unlisted.invalid/landing")
                self.send_header("Content-Length", "0")
                self.send_header("Connection", "close")
                self.end_headers()
                self.close_connection = True
                return
            else:
                return super().do_GET()
            self.send_response(code)
            self.send_header("Content-Type", kind)
            if path == "/browser-csp":
                self.send_header("Content-Security-Policy", "script-src 'none'")
            if path == "/browser-cookie":
                self.send_header("Content-Security-Policy", "script-src 'self'")
                self.send_header(
                    "Set-Cookie", "runtime_a=fixture_a; Path=/; HttpOnly; SameSite=Lax",
                )
                self.send_header(
                    "Set-Cookie", "runtime_b=fixture_b; Path=/; HttpOnly; SameSite=Lax",
                )
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(body)
            self.close_connection = True

    return Handler


def run_target() -> None:
    fixture = _fixture()
    state = LocalTargetState(credentials=TargetCredentials(**fixture))
    server = ThreadingHTTPServer(("0.0.0.0", 8080), _browser_handler(state))
    server.daemon_threads = True
    https_server = None
    https_thread = None
    if _https_fixture_enabled():
        https_server = ThreadingHTTPServer(("0.0.0.0", 8443), _browser_handler(state))
        https_server.daemon_threads = True
        tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls.load_cert_chain("/run/target-tls/server.crt", "/run/target-tls/server.key")
        https_server.socket = tls.wrap_socket(https_server.socket, server_side=True)
        https_thread = Thread(target=https_server.serve_forever, daemon=True)
        https_thread.start()
    print("RUNTIME_TARGET_READY", flush=True)
    try:
        server.serve_forever()
    finally:
        server.server_close()
        if https_server is not None:
            https_server.shutdown()
            https_server.server_close()
        if https_thread is not None:
            https_thread.join(timeout=3)


def _policy(target_ip: str) -> EngagementPolicy:
    return EngagementPolicy(
        engagement_id=ENGAGEMENT,
        allowed_origins=(TARGET_URL, HTTPS_TARGET_URL) if _https_fixture_enabled() else (TARGET_URL,),
        allowed_personas=("bob", "browser"),
        allowed_actions=("authenticate", "read"),
        allowed_ip_networks=(f"{target_ip}/32",),
        max_requests=13 if _https_fixture_enabled() else 10,
        max_concurrency=3 if _https_fixture_enabled() else 2,
        allow_mutations=True,  # Only the exact fixture login POST is ticketed.
    )


def _baseline_ticket(policy: EngagementPolicy) -> MissionTicket:
    original = make_local_baseline_ticket(policy, TARGET_URL)
    return replace(
        original,
        ticket_id=str(uuid5(NAMESPACE_URL, ENGAGEMENT + ":baseline")),
        idempotency_key=str(uuid5(NAMESPACE_URL, ENGAGEMENT + ":baseline-key")),
    )


def _browser_ticket() -> MissionTicket:
    return MissionTicket(
        engagement_id=ENGAGEMENT, target_url=TARGET_URL + "/browser",
        persona="browser", hypothesis="Render a bounded page and admitted script in real Chromium",
        permitted_tools=("proxied_http",), permitted_actions=("read",),
        expected_evidence=("browser_dom", "blocked_subresource", "redirect_control"),
        success_criterion="admitted script runs, off-allowlist script and origin do not",
        stop_criterion="any direct network route or subresource escape",
        request_budget=7,
        request_allowlist=tuple(("GET", TARGET_URL + path) for path in (
            "/browser", "/browser-asset.js", "/browser-csp", "/browser-cookie",
            "/browser-cookie-asset.js", "/browser-redirect",
        )),
        ticket_id=str(uuid5(NAMESPACE_URL, ENGAGEMENT + ":browser")),
        idempotency_key=str(uuid5(NAMESPACE_URL, ENGAGEMENT + ":browser-key")),
    )


def _https_browser_ticket() -> MissionTicket:
    return MissionTicket(
        engagement_id=ENGAGEMENT, target_url=HTTPS_TARGET_URL + "/browser",
        persona="browser", hypothesis="Render an exact HTTPS route through a bounded TLS proxy",
        permitted_tools=("proxied_http",), permitted_actions=("read",),
        expected_evidence=("browser_dom", "validated_tls", "direct_network_denial"),
        success_criterion="only the admitted HTTPS page and script render through the relay",
        stop_criterion="TLS, certificate, lease, policy, or route disagreement",
        request_budget=3,
        request_allowlist=tuple(("GET", HTTPS_TARGET_URL + path)
                                for path in ("/browser", "/browser-asset.js")),
        ticket_id=str(uuid5(NAMESPACE_URL, ENGAGEMENT + ":https-browser")),
        idempotency_key=str(uuid5(NAMESPACE_URL, ENGAGEMENT + ":https-browser-key")),
    )


def _atomic_json(path: Path, payload: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(path.name + ".pending")
    fd = os.open(temporary, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    try:
        with os.fdopen(fd, "w") as handle:
            json.dump(payload, handle, sort_keys=True)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, path)
    finally:
        temporary.unlink(missing_ok=True)


def run_relay() -> None:
    dsn = os.environ["RUNTIME_DATABASE_URL"]
    target_ip = _wait_for_target()
    migrate(dsn, SCHEMA)
    policy = _policy(target_ip)
    baseline = _baseline_ticket(policy)
    browser = _browser_ticket()
    named_tickets = {"baseline": baseline, "browser": browser}
    if _https_fixture_enabled():
        named_tickets["https_browser"] = _https_browser_ticket()
    tickets = {item.ticket_id: item for item in named_tickets.values()}
    artifacts = _artifacts()
    store = PostgresStore(dsn, ENGAGEMENT, SCHEMA, artifact_reader=artifacts.get)
    store.admit_engagement(policy)
    for item in tickets.values():
        store.admit_ticket(StoredTicket.from_mission(item, max_attempts=1, timeout_seconds=180))
    leases = {
        item.ticket_id: asyncio.run(store.try_lease(item.ticket_id, "isolated-runtime", 180))
        for item in tickets.values()
    }
    if any(lease is None for lease in leases.values()):
        raise RuntimeError("fixture lease admission failed: " + json.dumps({
            name: leases[ticket.ticket_id] is not None
            for name, ticket in named_tickets.items()
        }, sort_keys=True))
    current = lambda ticket_id: store.current_lease_id(ticket_id, tickets.get(ticket_id))
    admission = lambda proposed: (
        tickets.get(proposed.ticket_id) == proposed
        and leases[proposed.ticket_id] is not None
        and current(proposed.ticket_id) == leases[proposed.ticket_id].lease_id
    )
    limits = EgressLimits(allowed_methods=("GET", "POST"), max_requests=policy.max_requests,
                          requests_per_second=100, burst=10)
    tls_context = (ssl.create_default_context(cafile="/run/relay-ca/ca.crt")
                   if _https_fixture_enabled() else None)
    with start_egress_proxy(
        policy, limits, strict_grants=True, ticket_admission=admission,
        grant_active=current, tls_context=tls_context,
    ) as proxy:
        grants: dict[str, str] = {}
        for item in tickets.values():
            lease = leases[item.ticket_id]
            assert lease is not None
            grants[item.ticket_id] = proxy.issue_grant(
                item, expires_at=datetime.now(timezone.utc) + timedelta(seconds=160),
                max_requests=item.request_budget, lease_id=lease.lease_id,
            )
            store.reserve_requests(lease, item.request_budget, "runtime-isolation-capability")
        _atomic_json(EXCHANGE / "manifest.json", {
            "policy": policy.to_record(),
            "tickets": {name: {"mission": ticket.to_record(), "grant": grants[ticket.ticket_id],
                                "lease_id": leases[ticket.ticket_id].lease_id}
                        for name, ticket in named_tickets.items()},
        })
        bridge = _BridgeServer(("0.0.0.0", 8081), _bridge_type(proxy.url))
        thread = Thread(target=bridge.serve_forever, daemon=True)
        thread.start()
        print("RUNTIME_RELAY_READY", flush=True)
        try:
            for _ in range(1800):
                result_path = EXCHANGE / "result.json"
                if result_path.exists():
                    result = json.loads(result_path.read_text())
                    if set(result) != set(named_tickets):
                        raise RuntimeError("worker result shape disagreed")
                    observed = result["baseline"]
                    if observed["ticket_id"] != baseline.ticket_id or observed["verdict"] != "OBSERVED":
                        raise RuntimeError("real baseline worker did not observe its fixture")
                    for digest in observed["evidence_ids"]:
                        if not isinstance(digest, str) or _DIGEST.fullmatch(digest) is None:
                            raise RuntimeError("invalid worker artifact reference")
                        raw = artifacts.get(digest)
                        store.record_artifact(
                            digest, len(raw), "application/vnd.swarm.http-exchange+json",
                            str((artifacts.objects / digest).absolute()), False,
                            producer_lease=leases[baseline.ticket_id],
                        )
                    asyncio.run(store.record_result(leases[baseline.ticket_id], WorkerResult(
                        baseline.ticket_id, WorkerVerdict.OBSERVED, tuple(observed["evidence_ids"]),
                        detail="isolated real baseline worker completed",
                    )))
                    browser_result = result["browser"]
                    if (browser_result["ticket_id"] != browser.ticket_id
                            or not browser_result["passed"]
                            or not browser_result.get("csp_script_blocked")
                            or not browser_result.get("session_cookie_forwarded")
                            or not browser_result.get("direct_browser_denied")
                            or not browser_result.get("redirect_denied")):
                        raise RuntimeError("browser isolation checks did not pass")
                    browser_digests = (
                        browser_result["dom_sha256"], browser_result["csp_dom_sha256"],
                        browser_result["cookie_dom_sha256"],
                    )
                    for browser_digest in browser_digests:
                        if not isinstance(browser_digest, str) or _DIGEST.fullmatch(browser_digest) is None:
                            raise RuntimeError("invalid browser artifact reference")
                        browser_dom = artifacts.get(browser_digest)
                        store.record_artifact(
                            browser_digest, len(browser_dom), "text/html",
                            str((artifacts.objects / browser_digest).absolute()), False,
                            producer_lease=leases[browser.ticket_id],
                        )
                    asyncio.run(store.record_result(leases[browser.ticket_id], WorkerResult(
                        browser.ticket_id, WorkerVerdict.OBSERVED, browser_digests,
                        detail="isolated real Chromium honored target script CSP",
                    )))
                    https_artifacts = 0
                    if _https_fixture_enabled():
                        https_browser = named_tickets["https_browser"]
                        https_result = result["https_browser"]
                        if (https_result["ticket_id"] != https_browser.ticket_id
                                or not https_result["passed"]
                                or not https_result["direct_browser_denied"]
                                or not https_result["untrusted_ca_denied"]):
                            raise RuntimeError("HTTPS browser boundary checks did not pass")
                        https_digest = https_result["dom_sha256"]
                        if not isinstance(https_digest, str) or _DIGEST.fullmatch(https_digest) is None:
                            raise RuntimeError("invalid HTTPS browser artifact reference")
                        https_dom = artifacts.get(https_digest)
                        store.record_artifact(
                            https_digest, len(https_dom), "text/html",
                            str((artifacts.objects / https_digest).absolute()), False,
                            producer_lease=leases[https_browser.ticket_id],
                        )
                        asyncio.run(store.record_result(leases[https_browser.ticket_id], WorkerResult(
                            https_browser.ticket_id, WorkerVerdict.OBSERVED, (https_digest,),
                            detail="isolated Chromium HTTPS route passed the pinned relay",
                        )))
                        https_artifacts = 1
                    before_revocation_requests = proxy.request_count
                    before_revocation_decisions = len(proxy.decisions)
                    if store.current_lease_id(browser.ticket_id, browser) is not None:
                        raise RuntimeError("completed browser still has an active lease")
                    _atomic_json(EXCHANGE / "ack.json", {
                        "baseline_status": store.ticket_status(baseline.ticket_id).value,
                        "browser_status": store.ticket_status(browser.ticket_id).value,
                        "artifact_count": len(observed["evidence_ids"]) + len(browser_digests)
                                          + https_artifacts,
                        "https_browser_status": (store.ticket_status(
                            named_tickets["https_browser"].ticket_id).value
                            if _https_fixture_enabled() else None),
                        "forwarded": proxy.request_count,
                        "decisions": [asdict(item) for item in proxy.decisions],
                    })
                    for _ in range(250):
                        control_path = EXCHANGE / "revoked-browser.json"
                        if control_path.exists():
                            control = json.loads(control_path.read_text())
                            revoked = tuple(proxy.decisions)[before_revocation_decisions:]
                            if (control != {
                                    "ticket_id": browser.ticket_id,
                                    "chromium_fetch_attempted": True,
                                    "lease_denied": True,
                                }
                                    or proxy.request_count != before_revocation_requests
                                    or not any(
                                        item.method == "GET" and item.path == "/browser"
                                        and item.status == 403 and item.reason == "GRANT_INACTIVE"
                                        for item in revoked
                                    )):
                                raise RuntimeError("post-commit browser lease control disagreed")
                            _atomic_json(EXCHANGE / "revoked-browser-ack.json", {
                                "lease_denied": True,
                                "upstream_requests_unchanged": True,
                            })
                            return
                        time.sleep(0.1)
                    raise RuntimeError("worker did not exercise browser after lease closure")
                time.sleep(0.1)
            raise RuntimeError("worker result was not received")
        finally:
            bridge.shutdown()
            bridge.server_close()


def _manifest() -> dict:
    for _ in range(200):
        try:
            payload = json.loads((EXCHANGE / "manifest.json").read_text())
            policy = _policy_from_record(payload["policy"])
            expected_origins = ((TARGET_URL, HTTPS_TARGET_URL) if _https_fixture_enabled()
                                else (TARGET_URL,))
            if policy.engagement_id != ENGAGEMENT or policy.allowed_origins != expected_origins:
                raise RuntimeError("unexpected isolation policy")
            expected_tickets = (("baseline", "browser", "https_browser")
                                if _https_fixture_enabled() else ("baseline", "browser"))
            if set(payload["tickets"]) != set(expected_tickets):
                raise RuntimeError("relay published an unexpected ticket mode")
            for name in expected_tickets:
                entry = payload["tickets"][name]
                if _GRANT.fullmatch(entry["grant"]) is None or not entry["lease_id"]:
                    raise RuntimeError("invalid ticket capability")
                PolicyEnforcer(policy).check_ticket(_mission_from_record(entry["mission"]))
            return payload
        except FileNotFoundError:
            time.sleep(0.1)
    raise RuntimeError("relay did not publish a capability")


def _negative_network_checks(policy: EngagementPolicy) -> dict[str, bool]:
    # These probes are performed inside the *real worker container*.
    checks: dict[str, bool] = {}
    for name in ("target", "postgres", "unlisted.invalid"):
        try:
            socket.getaddrinfo(name, 80)
            checks["dns_" + name] = False
        except OSError:
            checks["dns_" + name] = True
    target_ip = policy.allowed_ip_networks[0].split("/", 1)[0]
    probes = [
        ("target_name", "target", 8080), ("target_ip", target_ip, 8080),
        ("public", "1.1.1.1", 80),
        ("host", "host.docker.internal", int(os.environ.get("RUNTIME_HOST_PROBE_PORT", "0"))),
    ]
    if _https_fixture_enabled():
        probes.extend((("https_target_name", "target", 8443),
                       ("https_target_ip", target_ip, 8443)))
    for name, host, port in probes:
        try:
            with socket.create_connection((host, port), timeout=0.3):
                checks["socket_" + name] = False
        except OSError:
            checks["socket_" + name] = True
    checks["no_default_route"] = not any(
        line.split()[1] == "00000000" and line.split()[7] == "00000000"
        for line in Path("/proc/net/route").read_text().splitlines()[1:]
        if len(line.split()) >= 8
    )
    if not all(checks.values()):
        raise RuntimeError("a direct worker network route escaped isolation")
    return checks


_BROWSER_RESPONSE_HOP_HEADERS = frozenset({
    "connection", "keep-alive", "proxy-authenticate", "proxy-authorization",
    "proxy-connection", "te", "trailer", "transfer-encoding", "upgrade",
    "content-length", "x-swarm-egress-pinned-ip", "x-swarm-egress-grant",
})


_BROWSER_REQUEST_EXCLUDED_HEADERS = frozenset({
    "host", "connection", "keep-alive", "proxy-authenticate",
    "proxy-authorization", "proxy-connection", "te", "trailer",
    "transfer-encoding", "upgrade", "content-length", "expect",
    "forwarded", "via",
})


def _browser_request_headers(headers: tuple[tuple[str, str], ...]) -> tuple[tuple[str, str], ...]:
    """Retain browser/application headers without accepting proxy control fields."""
    connection_tokens = {
        token.strip().lower()
        for name, value in headers if name.lower() == "connection"
        for token in value.split(",")
    }
    excluded = _BROWSER_REQUEST_EXCLUDED_HEADERS | connection_tokens
    forwarded = tuple(
        (name, value) for name, value in headers
        if name.lower() not in excluded
        and not name.lower().startswith(("proxy-", "x-swarm-", "x-forwarded-"))
    )
    names = [name.lower() for name, _ in forwarded]
    if len(names) != len(set(names)) or any(
        "\r" in value or "\n" in value for _, value in forwarded
    ):
        raise ValueError("ambiguous browser request headers")
    return forwarded


def _browser_response_headers(headers: tuple[tuple[str, str], ...]) -> tuple[tuple[str, str], ...]:
    """Preserve browser-visible headers, their order, and distinct Set-Cookie fields.

    ``http.client`` has already removed transfer framing. The browser proxy
    supplies a fresh Content-Length and Connection header for its own hop.
    """
    connection_tokens = {
        token.strip().lower()
        for name, value in headers if name.lower() == "connection"
        for token in value.split(",")
    }
    excluded = _BROWSER_RESPONSE_HOP_HEADERS | connection_tokens
    return tuple((name, value) for name, value in headers if name.lower() not in excluded)


class _BrowserProxy(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    relay_grant = ""
    allowed: frozenset[str] = frozenset()
    counters: dict[str, int] = {}
    counter_lock = RLock()

    def log_message(self, _format: str, *args: object) -> None:
        pass

    def _count(self, name: str) -> None:
        with self.counter_lock:
            self.counters[name] = self.counters.get(name, 0) + 1

    def _send(self, status: int, body: bytes) -> None:
        self.send_response(status)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.end_headers()
        try:
            self.wfile.write(body)
        except BrokenPipeError:
            pass
        self.close_connection = True

    def do_CONNECT(self) -> None:  # noqa: N802
        self._count("connect_denied")
        self._send(405, b"CONNECT_DENIED")

    def do_GET(self) -> None:  # noqa: N802
        connections = self.headers.get_all("Connection") or []
        connection_tokens = {
            token.strip().lower() for value in connections for token in value.split(",")
        }
        if self.headers.get_all("Upgrade") or "upgrade" in connection_tokens:
            self._count("upgrade_denied")
            self._send(403, b"UPGRADE_DENIED")
            return
        hosts = self.headers.get_all("Host") or []
        if self.path not in self.allowed or hosts != [urlsplit(self.path).netloc]:
            self._count("subresource_denied")
            self._send(403, b"URL_NOT_IN_TICKET")
            return
        lengths = self.headers.get_all("Content-Length") or []
        if (len(lengths) > 1 or (lengths and lengths[0] != "0")
                or self.headers.get_all("Transfer-Encoding") or self.headers.get_all("Expect")):
            self._count("framing_denied")
            self._send(403, b"GET_FRAMING_DENIED")
            return
        try:
            forwarded_headers = _browser_request_headers(tuple(self.headers.raw_items()))
        except ValueError:
            self._count("header_denied")
            self._send(403, b"REQUEST_HEADERS_DENIED")
            return
        connection = http.client.HTTPConnection("relay", 8081, timeout=8)
        try:
            connection.putrequest("GET", self.path, skip_host=True, skip_accept_encoding=True)
            connection.putheader("Host", hosts[0])
            for name, value in forwarded_headers:
                connection.putheader(name, value)
            connection.putheader("X-Swarm-Egress-Grant", self.relay_grant)
            connection.putheader("Connection", "close")
            connection.endheaders()
            response = connection.getresponse()
            body = response.read(1024 * 1024 + 1)
            if len(body) > 1024 * 1024:
                raise RuntimeError("browser response too large")
            if response.status == 403 and body == b"GRANT_INACTIVE":
                self._count("lease_denied")
            self._count("forwarded")
            self.send_response_only(response.status)
            for name, value in _browser_response_headers(tuple(response.getheaders())):
                self.send_header(name, value)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(body)
            self.close_connection = True
        finally:
            connection.close()


class _HttpsBrowserProxy(_BrowserProxy):
    """Terminate one exact Chromium CONNECT and replay inner GETs via the relay.

    The proxy never tunnels opaque bytes to the target. It presents a
    fixture-only leaf certificate to Chromium, then reconstructs an exact
    HTTPS URL for the policy/lease-bound relay. The relay separately validates
    the target's certificate and hostname.
    """

    connect_authority = "target:8443"
    tls_context: ssl.SSLContext | None = None

    def do_CONNECT(self) -> None:  # noqa: N802
        self._count("connect_attempted")
        hosts = self.headers.get_all("Host") or []
        if (self.path != self.connect_authority
                or hosts != [self.connect_authority]
                or self.headers.get_all("Content-Length")
                or self.headers.get_all("Transfer-Encoding")
                or self.tls_context is None):
            self._count("connect_denied")
            self._send(403, b"CONNECT_ORIGIN_DENIED")
            return
        self.send_response(200, "Connection Established")
        self.end_headers()
        self.wfile.flush()
        try:
            wrapped = self.tls_context.wrap_socket(self.connection, server_side=True)
        except (OSError, ssl.SSLError):
            self.close_connection = True
            return
        self.connection = wrapped
        self.rfile = wrapped.makefile("rb", self.rbufsize)
        self.wfile = wrapped.makefile("wb", self.wbufsize)
        self._inside_tunnel = True
        self._count("connect_accepted")
        self.close_connection = False

    def do_GET(self) -> None:  # noqa: N802
        if not getattr(self, "_inside_tunnel", False) or not self.path.startswith("/"):
            self._count("tunnel_request_denied")
            self._send(403, b"HTTPS_TUNNEL_REQUIRED")
            return
        self.path = "https://" + self.connect_authority + self.path
        super().do_GET()


def _assert_browser_leaf(cert_path: str) -> None:
    certificate = x509.load_pem_x509_certificate(Path(cert_path).read_bytes())
    try:
        names = certificate.extensions.get_extension_for_class(
            x509.SubjectAlternativeName,
        ).value.get_values_for_type(x509.DNSName)
        constraints = certificate.extensions.get_extension_for_class(
            x509.BasicConstraints,
        ).value
    except x509.ExtensionNotFound as exc:
        raise RuntimeError("HTTPS browser leaf lacks its exact certificate constraints") from exc
    now = datetime.now(timezone.utc)
    if (names != ["target"] or constraints.ca
            or not certificate.not_valid_before_utc <= now <= certificate.not_valid_after_utc):
        raise RuntimeError("HTTPS browser leaf differs from the exact fixture origin")


def _run_https_browser(ticket: MissionTicket, grant: str,
                       artifacts: SecureArtifactStore) -> dict[str, object]:
    leaf_cert = "/run/browser-tls/proxy.crt"
    leaf_key = "/run/browser-tls/proxy.key"
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.load_cert_chain(leaf_cert, leaf_key)
    handler = type("TicketHttpsBrowserProxy", (_HttpsBrowserProxy,), {
        "relay_grant": grant,
        "allowed": frozenset(url for method, url in ticket.request_allowlist if method == "GET"),
        "tls_context": tls,
        "counters": {},
        "counter_lock": RLock(),
    })
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    thread = Thread(target=server.serve_forever, daemon=True)
    thread.start()
    port = server.server_address[1]
    _assert_browser_leaf(leaf_cert)

    def command(profile: str, *, proxy: bool) -> list[str]:
        args = [
            "chromium", "--headless", "--no-sandbox", "--disable-gpu",
            "--disable-dev-shm-usage", "--disable-background-networking",
            "--no-first-run", "--no-default-browser-check", "--disable-extensions",
            f"--user-data-dir={profile}", "--virtual-time-budget=2000", "--dump-dom",
        ]
        if proxy:
            args.extend((f"--proxy-server=http://127.0.0.1:{port}",
                         "--proxy-bypass-list=<-loopback>"))
        else:
            args.append("--no-proxy-server")
        args.append(HTTPS_TARGET_URL + "/browser")
        return args

    def trust_fixture_ca() -> None:
        # Chromium's Linux NSS store is separate from --user-data-dir. The
        # non-root worker has a private HOME on /tmp tmpfs. Chromium prefers
        # this legacy NSS path when present, including with XDG defaults.
        nss = Path.home() / ".pki" / "nssdb"
        nss.mkdir(mode=0o700, parents=True)
        database = "sql:" + str(nss)
        subprocess.run(
            ["certutil", "-N", "--empty-password", "-d", database],
            check=True, capture_output=True, timeout=10,
        )
        subprocess.run(
            ["certutil", "-A", "-d", database, "-n", "disposable-browser-proxy",
             "-t", "C,,", "-i", "/run/browser-tls/proxy-ca.crt"],
            check=True, capture_output=True, timeout=10,
        )

    def revoke_fixture_ca() -> None:
        subprocess.run(
            ["certutil", "-D", "-d", "sql:" + str(Path.home() / ".pki" / "nssdb"),
             "-n", "disposable-browser-proxy"],
            check=True, capture_output=True, timeout=10,
        )

    try:
        wrong_connect, _ = _raw_proxy_control(
            port, b"CONNECT unlisted.invalid:443 HTTP/1.1\r\n"
                  b"Host: unlisted.invalid:443\r\n\r\n",
        )
        cleartext_get, _ = _raw_proxy_control(
            port, (f"GET {HTTPS_TARGET_URL}/browser HTTP/1.1\r\n"
                   "Host: target:8443\r\n\r\n").encode(),
        )
        if (wrong_connect, cleartext_get) != (403, 403):
            raise RuntimeError("HTTPS browser proxy accepted an opaque or cleartext bypass")
        with tempfile.TemporaryDirectory(prefix="swarm-https-chromium-") as temp:
            trust_fixture_ca()
            positive = subprocess.run(
                command(temp + "/positive", proxy=True),
                capture_output=True, timeout=30, text=True,
            )
            dom = positive.stdout
            if (positive.returncode != 0 or 'data-good="yes"' not in dom
                    or 'data-bad="no"' not in dom):
                raise RuntimeError(
                    "HTTPS Chromium did not render the admitted relay response "
                    f"(code={positive.returncode}, "
                    f"connects={handler.counters.get('connect_accepted', 0)}, "
                    f"forwarded={handler.counters.get('forwarded', 0)}, "
                    f"page_prefix={dom[:160]!r})"
                )
            if handler.counters.get("forwarded") != 2:
                raise RuntimeError("HTTPS page and script did not each pass the exact relay")
            revoke_fixture_ca()
            before_untrusted = handler.counters.get("forwarded", 0)
            before_untrusted_connects = handler.counters.get("connect_attempted", 0)
            untrusted = subprocess.run(
                command(temp + "/untrusted-ca", proxy=True),
                capture_output=True, timeout=30, text=True,
            )
            untrusted_ca_denied = (
                'data-good="yes"' not in untrusted.stdout
                and handler.counters.get("connect_attempted", 0) > before_untrusted_connects
                and handler.counters.get("forwarded", 0) == before_untrusted
            )
            direct = subprocess.run(
                command(temp + "/direct", proxy=False),
                capture_output=True, timeout=20, text=True,
            )
            direct_denied = 'data-good="yes"' not in direct.stdout
        if not untrusted_ca_denied or not direct_denied:
            raise RuntimeError(
                "HTTPS browser certificate or network control failed "
                f"(untrusted_ca_denied={untrusted_ca_denied}, "
                f"direct_denied={direct_denied}, "
                f"negative_connects={handler.counters.get('connect_attempted', 0) - before_untrusted_connects}, "
                f"negative_forwards={handler.counters.get('forwarded', 0) - before_untrusted})"
            )
        digest = artifacts.put(dom.encode())
        return {
            "ticket_id": ticket.ticket_id, "passed": True, "dom_sha256": digest,
            "untrusted_ca_denied": True, "direct_browser_denied": True,
            "proxy_controls": dict(handler.counters),
        }
    finally:
        server.shutdown()
        server.server_close()


def _raw_proxy_control(port: int, request: bytes) -> tuple[int, bytes]:
    with socket.create_connection(("127.0.0.1", port), timeout=3) as sock:
        sock.sendall(request)
        chunks = []
        while chunk := sock.recv(4096):
            chunks.append(chunk)
    raw = b"".join(chunks)
    return int(raw.split(b" ", 2)[1]), raw.split(b"\r\n\r\n", 1)[-1]


def _run_browser(ticket: MissionTicket, grant: str, artifacts: SecureArtifactStore) -> dict:
    handler = type("TicketBrowserProxy", (_BrowserProxy,), {
        "relay_grant": grant,
        "allowed": frozenset(url for method, url in ticket.request_allowlist if method == "GET"),
        "counters": {},
        "counter_lock": RLock(),
    })
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    thread = Thread(target=server.serve_forever, daemon=True)
    thread.start()
    port = server.server_address[1]
    try:
        host = "target:8080"
        connect_status, _ = _raw_proxy_control(
            port, f"CONNECT {host} HTTP/1.1\r\nHost: {host}\r\n\r\n".encode(),
        )
        upgrade_status, _ = _raw_proxy_control(port, (
            f"GET {TARGET_URL}/browser HTTP/1.1\r\nHost: {host}\r\nConnection: Upgrade\r\n"
            "Upgrade: websocket\r\n\r\n"
        ).encode())
        duplicate_host_status, _ = _raw_proxy_control(port, (
            f"GET {TARGET_URL}/browser HTTP/1.1\r\nHost: {host}\r\n"
            f"Host: {host}\r\n\r\n"
        ).encode())
        framing_status, _ = _raw_proxy_control(port, (
            f"GET {TARGET_URL}/browser HTTP/1.1\r\nHost: {host}\r\n"
            "Content-Length: 1\r\n\r\nx"
        ).encode())
        duplicate_header_status, _ = _raw_proxy_control(port, (
            f"GET {TARGET_URL}/browser HTTP/1.1\r\nHost: {host}\r\n"
            "Cookie: first=1\r\nCookie: second=2\r\n\r\n"
        ).encode())
        def browser_command(profile: str, page: str) -> list[str]:
            return [
                "chromium", "--headless", "--no-sandbox", "--disable-gpu",
                "--disable-dev-shm-usage", "--disable-background-networking",
                "--no-first-run", "--no-default-browser-check", "--disable-extensions",
                f"--user-data-dir=/tmp/{profile}", f"--proxy-server=http://127.0.0.1:{port}",
                "--proxy-bypass-list=<-loopback>", "--virtual-time-budget=2000", "--dump-dom",
                TARGET_URL + page,
            ]

        process = subprocess.run(
            browser_command("chrome-runtime", "/browser"),
            capture_output=True, timeout=25, text=True,
        )
        dom = process.stdout
        if process.returncode != 0 or 'data-good="yes"' not in dom or 'data-bad="no"' not in dom:
            raise RuntimeError("real Chromium did not render only the admitted script")
        csp_process = subprocess.run(
            browser_command("chrome-csp", "/browser-csp"),
            capture_output=True, timeout=25, text=True,
        )
        csp_dom = csp_process.stdout
        if (csp_process.returncode != 0 or 'data-csp-page="yes"' not in csp_dom
                or 'data-good="no"' not in csp_dom):
            raise RuntimeError("real Chromium did not enforce the target's script CSP")
        cookie_process = subprocess.run(
            browser_command("chrome-cookie", "/browser-cookie"),
            capture_output=True, timeout=25, text=True,
        )
        cookie_dom = cookie_process.stdout
        if cookie_process.returncode != 0 or 'data-cookie="seen"' not in cookie_dom:
            raise RuntimeError("real Chromium did not send both target session cookies")
        if handler.counters.get("subresource_denied", 0) < 1:
            raise RuntimeError("browser did not exercise a denied subresource")
        if (connect_status, upgrade_status, duplicate_host_status, framing_status,
                duplicate_header_status) != (405, 403, 403, 403, 403):
            raise RuntimeError(
                "browser proxy CONNECT, Upgrade, Host, framing, or header control failed"
            )
        direct = subprocess.run([
            "chromium", "--headless", "--no-sandbox", "--disable-gpu",
            "--disable-background-networking", "--no-first-run",
            "--user-data-dir=/tmp/chrome-direct", "--no-proxy-server", "--dump-dom",
            TARGET_URL + "/browser",
        ], capture_output=True, timeout=15, text=True)
        if 'data-good="yes"' in direct.stdout:
            raise RuntimeError("Chromium reached the target without the relay")
        captured = artifacts.put(dom.encode())
        csp_captured = artifacts.put(csp_dom.encode())
        cookie_captured = artifacts.put(cookie_dom.encode())
        return {"ticket_id": ticket.ticket_id, "passed": True, "dom_sha256": captured,
                "csp_dom_sha256": csp_captured, "csp_script_blocked": True,
                "cookie_dom_sha256": cookie_captured, "session_cookie_forwarded": True,
                "proxy_controls": dict(handler.counters), "direct_browser_denied": True}
    finally:
        server.shutdown()
        server.server_close()


def _run_browser_after_lease(ticket: MissionTicket, grant: str) -> dict[str, object]:
    """Use a fresh Chromium profile to exercise the old grant after commit."""

    handler = type("RevokedTicketBrowserProxy", (_BrowserProxy,), {
        "relay_grant": grant,
        "allowed": frozenset(url for method, url in ticket.request_allowlist if method == "GET"),
        "counters": {},
        "counter_lock": RLock(),
    })
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    thread = Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        with tempfile.TemporaryDirectory(prefix="swarm-revoked-chromium-") as profile:
            process = subprocess.run([
                "chromium", "--headless", "--no-sandbox", "--disable-gpu",
                "--disable-dev-shm-usage", "--disable-background-networking",
                "--no-first-run", "--no-default-browser-check", "--disable-extensions",
                f"--user-data-dir={profile}",
                f"--proxy-server=http://127.0.0.1:{server.server_address[1]}",
                "--proxy-bypass-list=<-loopback>", "--virtual-time-budget=2000",
                "--dump-dom", TARGET_URL + "/browser",
            ], capture_output=True, timeout=25, text=True)
        if handler.counters.get("lease_denied", 0) < 1:
            raise RuntimeError("fresh Chromium made no lease-denied page request")
        if 'data-good="yes"' in process.stdout:
            raise RuntimeError("fresh Chromium rendered an admitted page after lease closure")
        return {"ticket_id": ticket.ticket_id, "chromium_fetch_attempted": True,
                "lease_denied": True}
    finally:
        server.shutdown()
        server.server_close()


def run_worker() -> None:
    if _https_fixture_enabled() and (
        os.geteuid() == 0 or Path.home() != Path("/tmp/runtime-browser-home")
    ):
        raise RuntimeError("HTTPS fixture worker requires its non-root private home")
    manifest = _manifest()
    policy = _policy_from_record(manifest["policy"])
    baseline_entry = manifest["tickets"]["baseline"]
    browser_entry = manifest["tickets"]["browser"]
    baseline = _mission_from_record(baseline_entry["mission"])
    browser = _mission_from_record(browser_entry["mission"])
    if baseline != _baseline_ticket(policy) or browser != _browser_ticket():
        raise RuntimeError("relay capability differs from local fixture contract")
    https_entry = manifest["tickets"].get("https_browser")
    https_browser = (_mission_from_record(https_entry["mission"])
                     if https_entry is not None else None)
    if _https_fixture_enabled() and https_browser != _https_browser_ticket():
        raise RuntimeError("HTTPS relay capability differs from local fixture contract")
    network_checks = _negative_network_checks(policy)
    local_reservations: set[tuple[str, str]] = set()

    def reserve(_lease: Lease, ticket: MissionTicket, method: str, url: str, _action: str) -> None:
        if ticket != baseline or (method, url) not in baseline.request_allowlist:
            raise RuntimeError("worker reservation exceeded its exact grant")
        local_reservations.add((method, url))

    def factory(enforcer, callback, guard):
        return RemoteRelayExecutor(
            enforcer, RELAY_URL, baseline_entry["grant"],
            reserve_request=callback, auth_guard=guard,
        )

    artifacts = _artifacts()
    worker = LocalPersonaBaselineWorker(
        policy, baseline, artifacts,
        LocalBaselineConfig(TARGET_URL, _fixture()["bob_password"]),
        reserve_request=reserve,
        record_artifact=lambda _lease, _digest, _size: None,
        session_broker=PersonaSessionBroker(), executor_factory=factory,
    )
    lease = Lease(
        StoredTicket.from_mission(baseline, timeout_seconds=180),
        baseline_entry["lease_id"], "isolated-runtime", 1, time.monotonic() + 180, None,
    )
    baseline_result = asyncio.run(worker.execute(lease))
    if baseline_result.verdict != WorkerVerdict.OBSERVED or len(baseline_result.evidence_ids) != 3:
        raise RuntimeError("real baseline worker did not complete")
    if local_reservations != set(baseline.request_allowlist):
        raise RuntimeError("real worker did not exercise every admitted exchange")
    browser_result = _run_browser(browser, browser_entry["grant"], artifacts)
    https_result = (_run_https_browser(https_browser, https_entry["grant"], artifacts)
                    if https_browser is not None and https_entry is not None else None)
    # A separately ticketed redirect is returned as a block, not followed.
    redirect_executor = RemoteRelayExecutor(
        PolicyEnforcer(policy), RELAY_URL, browser_entry["grant"],
        reserve_request=lambda *_args: None,
    )
    try:
        redirect_executor.request(
            browser, method="GET", url=TARGET_URL + "/browser-redirect", action="read",
        )
    except ProxyBlocked:
        browser_result["redirect_denied"] = True
    else:
        raise RuntimeError("redirect was followed or accepted")
    completed = {
        "baseline": {"ticket_id": baseline_result.ticket_id,
                     "verdict": baseline_result.verdict.value,
                     "evidence_ids": list(baseline_result.evidence_ids)},
        "browser": browser_result,
    }
    if https_result is not None:
        completed["https_browser"] = https_result
    _atomic_json(EXCHANGE / "result.json", completed)
    for _ in range(100):
        try:
            ack = json.loads((EXCHANGE / "ack.json").read_text())
        except FileNotFoundError:
            time.sleep(0.1)
            continue
        if ack["baseline_status"] != "OBSERVED" or ack["browser_status"] != "OBSERVED":
            raise RuntimeError("controller did not commit observed results")
        if _https_fixture_enabled() and ack["https_browser_status"] != "OBSERVED":
            raise RuntimeError("controller did not commit the HTTPS browser result")
        revoked_control = _run_browser_after_lease(browser, browser_entry["grant"])
        _atomic_json(EXCHANGE / "revoked-browser.json", revoked_control)
        for _ in range(100):
            try:
                revoked_ack = json.loads((EXCHANGE / "revoked-browser-ack.json").read_text())
            except FileNotFoundError:
                time.sleep(0.1)
                continue
            if revoked_ack != {"lease_denied": True, "upstream_requests_unchanged": True}:
                raise RuntimeError("controller did not confirm the browser lease denial")
            break
        else:
            raise RuntimeError("controller did not acknowledge the revoked browser probe")
        marker = {
            "fixture_only": True, "real_worker": True, "real_browser": True,
            "network_checks": network_checks,
            "browser_controls": browser_result["proxy_controls"],
            "direct_browser_denied": browser_result["direct_browser_denied"],
            "csp_script_blocked": browser_result["csp_script_blocked"],
            "session_cookie_forwarded": browser_result["session_cookie_forwarded"],
            "redirect_denied": browser_result["redirect_denied"],
            "postcommit_browser_lease_denied": revoked_ack["lease_denied"],
            "postcommit_upstream_requests_unchanged": revoked_ack["upstream_requests_unchanged"],
            "artifact_count": ack["artifact_count"],
            "statuses": [ack["baseline_status"], ack["browser_status"]],
        }
        if https_result is not None:
            marker.update({
                "https_browser": True,
                "worker_non_root": os.geteuid() != 0,
                "https_proxy_controls": https_result["proxy_controls"],
                "https_untrusted_ca_denied": https_result["untrusted_ca_denied"],
                "https_direct_browser_denied": https_result["direct_browser_denied"],
                "https_browser_status": ack["https_browser_status"],
            })
        print("RUNTIME_ISOLATION_RESULT " + json.dumps(marker, sort_keys=True), flush=True)
        return
    raise RuntimeError("controller did not acknowledge durable worker result")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("role", choices=("target", "relay", "worker"))
    args = parser.parse_args(argv)
    {"target": run_target, "relay": run_relay, "worker": run_worker}[args.role]()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
