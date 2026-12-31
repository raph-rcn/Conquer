"""Real loopback proxy traffic and fail-closed client controls."""

from __future__ import annotations

import shutil
import socket
import ssl
import subprocess
import tempfile
import threading
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest.mock import patch

import pytest

from swarm_harness.contracts import EngagementPolicy, MissionTicket
from swarm_harness.egress_proxy import EgressLimits, start_egress_proxy
from swarm_harness.policy import PolicyBlocked, PolicyEnforcer
from swarm_harness.proxied_http import ProxiedHttpExecutor, ProxyBlocked, ProxyTransportError


class _Target(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, _format: str, *args: object) -> None:
        pass

    def do_GET(self) -> None:  # noqa: N802
        self.server.hits.append(self.path)  # type: ignore[attr-defined]
        self.server.grants_seen.append(self.headers.get("X-Swarm-Egress-Grant"))  # type: ignore[attr-defined]
        if self.path == "/redirect":
            status, body, extra = 302, b"", (("Location", "/canary"),)
        elif self.path == "/redirect-external":
            status, body, extra = 302, b"", (("Location", "http://outside.invalid/steal"),)
        elif self.path == "/canary":
            status, body, extra = 200, b"proxy-only-loopback-canary", ()
        else:
            status, body, extra = 404, b"not-found", ()
        self.send_response(status)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        for name, value in extra:
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(body)


@contextmanager
def _target(*, tls_context: ssl.SSLContext | None = None):
    server = ThreadingHTTPServer(("127.0.0.1", 0), _Target)
    server.daemon_threads = True
    server.hits = []  # type: ignore[attr-defined]
    server.grants_seen = []  # type: ignore[attr-defined]
    if tls_context is not None:
        server.socket = tls_context.wrap_socket(server.socket, server_side=True)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    scheme = "https" if tls_context is not None else "http"
    try:
        yield server, f"{scheme}://127.0.0.1:{server.server_port}"
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=3)


def _policy(base: str, *, extra_origins: tuple[str, ...] = ()) -> EngagementPolicy:
    return EngagementPolicy(
        engagement_id="proxied-local-test",
        allowed_origins=(base, *extra_origins),
        allowed_personas=("alice",),
        allowed_actions=("read",),
        allowed_ip_networks=("127.0.0.1/32",),
        max_requests=20,
    )


def _ticket(base: str, *paths: str) -> MissionTicket:
    urls = tuple(base + path for path in paths)
    return MissionTicket(
        engagement_id="proxied-local-test",
        target_url=urls[0],
        persona="alice",
        hypothesis="Read local canary through relay",
        permitted_tools=("proxied_http",),
        permitted_actions=("read",),
        expected_evidence=("response bytes",),
        success_criterion="exact canary returned",
        stop_criterion="control disagreement",
        request_budget=10,
        request_allowlist=tuple(("GET", url) for url in urls),
    )


def test_http_capture_uses_only_proxy_socket_and_charges_request() -> None:
    with _target() as (target, base), start_egress_proxy(_policy(base)) as proxy:
        reservations: list[tuple[str, str, str]] = []

        def reserve(_ticket: MissionTicket, method: str, url: str, action: str) -> None:
            reservations.append((method, url, action))

        client = ProxiedHttpExecutor(PolicyEnforcer(_policy(base)), proxy, reserve_request=reserve)
        actual_connect = socket.create_connection
        client_sockets: list[tuple[str, int]] = []

        def connect(address, *args, **kwargs):
            if threading.current_thread() is threading.main_thread():
                client_sockets.append(address)
            return actual_connect(address, *args, **kwargs)

        with patch("socket.create_connection", side_effect=connect):
            exchange = client.request(_ticket(base, "/canary"), method="GET", url=base + "/canary", action="read")

        assert exchange.status == 200
        assert exchange.response_body == b"proxy-only-loopback-canary"
        assert exchange.method == "GET" and exchange.url == base + "/canary"
        assert exchange.request_body == b""
        assert ("Host", f"127.0.0.1:{target.server_port}") in exchange.request_headers
        assert exchange.pinned_ip == "127.0.0.1"
        assert client_sockets == [("127.0.0.1", proxy._server.server_port)]
        assert reservations == [("GET", base + "/canary", "read")]
        assert target.hits == ["/canary"]  # type: ignore[attr-defined]
        assert proxy.request_count == 1
        assert proxy.decisions[-1].pinned_ip == "127.0.0.1"
        assert proxy.decisions[-1].reason == "FORWARDED"


def test_client_and_relay_both_block_out_of_scope_without_target_traffic() -> None:
    with _target() as (allowed, base), _target() as (outside, outside_base):
        with start_egress_proxy(_policy(base)) as proxy:
            calls: list[str] = []

            def reserve(_ticket: MissionTicket, _method: str, url: str, _action: str) -> None:
                calls.append(url)

            client = ProxiedHttpExecutor(PolicyEnforcer(_policy(base)), proxy, reserve_request=reserve)
            ticket = _ticket(base, "/canary")
            with pytest.raises(PolicyBlocked, match="outside engagement scope"):
                client.request(ticket, method="GET", url=outside_base + "/canary", action="read")
            assert calls == []
            assert proxy.request_count == 0

            # A broader client policy cannot override the relay's own scope.
            broader = ProxiedHttpExecutor(
                PolicyEnforcer(_policy(base, extra_origins=(outside_base,))),
                proxy, reserve_request=reserve,
            )
            broader_ticket = MissionTicket(
                engagement_id=ticket.engagement_id, target_url=ticket.target_url,
                persona=ticket.persona, hypothesis=ticket.hypothesis,
                permitted_tools=ticket.permitted_tools, permitted_actions=ticket.permitted_actions,
                expected_evidence=ticket.expected_evidence, success_criterion=ticket.success_criterion,
                stop_criterion=ticket.stop_criterion, request_budget=ticket.request_budget,
                request_allowlist=(("GET", outside_base + "/canary"),),
            )
            with pytest.raises(ProxyBlocked, match="SCOPE_POLICY_BLOCKED"):
                broader.request(broader_ticket, method="GET", url=outside_base + "/canary", action="read")
            assert calls == [outside_base + "/canary"]
            assert proxy.request_count == 0
            assert allowed.hits == []  # type: ignore[attr-defined]
            assert outside.hits == []  # type: ignore[attr-defined]


def test_redirect_requires_separate_ticket_and_is_never_followed() -> None:
    with _target() as (target, base), start_egress_proxy(_policy(base)) as proxy:
        calls: list[str] = []
        client = ProxiedHttpExecutor(
            PolicyEnforcer(_policy(base)), proxy,
            reserve_request=lambda _ticket, _method, url, _action: calls.append(url),
        )
        ticket = _ticket(base, "/redirect", "/redirect-external", "/canary")
        with pytest.raises(ProxyBlocked, match="Redirect requires"):
            client.request(ticket, method="GET", url=base + "/redirect", action="read")
        with pytest.raises(ProxyBlocked, match="SCOPE_REDIRECT_BLOCKED"):
            client.request(ticket, method="GET", url=base + "/redirect-external", action="read")
        assert target.hits == ["/redirect", "/redirect-external"]  # type: ignore[attr-defined]
        assert calls == [base + "/redirect", base + "/redirect-external"]
        assert proxy.request_count == 2


def test_strict_ticket_grant_is_stripped_and_charged_independently() -> None:
    with _target() as (target, base):
        ticket = _ticket(base, "/canary")
        with start_egress_proxy(
            _policy(base), strict_grants=True,
            ticket_admission=lambda admitted: admitted.ticket_id == ticket.ticket_id,
        ) as proxy:
            assert proxy.requires_grant
            reservations: list[str] = []

            def reserve(_ticket: MissionTicket, _method: str, url: str, _action: str) -> None:
                reservations.append(url)

            no_grant = ProxiedHttpExecutor(PolicyEnforcer(_policy(base)), proxy, reserve_request=reserve)
            with pytest.raises(PolicyBlocked, match="requires a ticket egress grant"):
                no_grant.request(ticket, method="GET", url=base + "/canary", action="read")
            assert reservations == []

            forged = ProxiedHttpExecutor(
                PolicyEnforcer(_policy(base)), proxy, reserve_request=reserve,
                grant_for_ticket=lambda _ticket: "A" * 43,
            )
            with pytest.raises(ProxyBlocked, match="INVALID_GRANT"):
                forged.request(ticket, method="GET", url=base + "/canary", action="read")
            assert target.hits == []  # type: ignore[attr-defined]

            grant = proxy.issue_grant(
                ticket, expires_at=datetime.now(timezone.utc) + timedelta(minutes=1), max_requests=1,
            )
            client = ProxiedHttpExecutor(
                PolicyEnforcer(_policy(base)), proxy, reserve_request=reserve,
                grant_for_ticket=lambda _ticket: grant,
            )
            exchange = client.request(ticket, method="GET", url=base + "/canary", action="read")
            assert exchange.status == 200 and exchange.response_body == b"proxy-only-loopback-canary"
            assert exchange.pinned_ip == "127.0.0.1"
            assert not any(name.lower() == "x-swarm-egress-grant" for name, _ in exchange.request_headers)
            assert target.grants_seen == [None]  # type: ignore[attr-defined]
            with pytest.raises(ProxyBlocked, match="GRANT_EXHAUSTED"):
                client.request(ticket, method="GET", url=base + "/canary", action="read")
            assert reservations == [base + "/canary"] * 3
            assert target.hits == ["/canary"]  # type: ignore[attr-defined]
            assert proxy.request_count == 1


def test_inactive_ticket_grant_is_reported_as_blocked_without_origin_traffic() -> None:
    with _target() as (target, base):
        ticket = _ticket(base, "/canary")
        active = [True]
        with start_egress_proxy(
            _policy(base), strict_grants=True,
            ticket_admission=lambda admitted: admitted.ticket_id == ticket.ticket_id,
            grant_active=lambda ticket_id: active[0] and ticket_id == ticket.ticket_id,
        ) as proxy:
            grant = proxy.issue_grant(ticket, expires_at=datetime.now(timezone.utc) + timedelta(minutes=1))
            reservations: list[str] = []
            client = ProxiedHttpExecutor(
                PolicyEnforcer(_policy(base)), proxy,
                reserve_request=lambda _ticket, _method, url, _action: reservations.append(url),
                grant_for_ticket=lambda _ticket: grant,
            )
            active[0] = False
            with pytest.raises(ProxyBlocked, match="GRANT_INACTIVE"):
                client.request(ticket, method="GET", url=base + "/canary", action="read")
            assert reservations == [base + "/canary"]
            assert proxy.request_count == 0
            assert target.hits == []  # type: ignore[attr-defined]


def test_reservation_and_framing_controls_fail_before_network() -> None:
    with _target() as (target, base), start_egress_proxy(_policy(base)) as proxy:
        with pytest.raises(ValueError, match="reservation callback"):
            ProxiedHttpExecutor(PolicyEnforcer(_policy(base)), proxy, reserve_request=None)  # type: ignore[arg-type]
        with pytest.raises(TypeError, match="ScopedEgressProxy"):
            ProxiedHttpExecutor(PolicyEnforcer(_policy(base)), base, reserve_request=lambda *_: None)  # type: ignore[arg-type]

        def reject(*_args: object) -> None:
            raise PolicyBlocked("durable budget exhausted")

        client = ProxiedHttpExecutor(PolicyEnforcer(_policy(base)), proxy, reserve_request=reject)
        ticket = _ticket(base, "/canary")
        with pytest.raises(PolicyBlocked, match="unsupported by the relay"):
            client.request(ticket, method="CONNECT", url=base + "/canary", action="read")
        with pytest.raises(PolicyBlocked, match="durable budget"):
            client.request(ticket, method="GET", url=base + "/canary", action="read")
        for headers in (
            {"Transfer-Encoding": "chunked"},
            {"Content-Length": "1"},
            {"Host": "outside.invalid"},
            {"X-Swarm-Egress-Grant": "operator-supplied"},
            {"X-Test": "safe", "x-test": "duplicate"},
            {"X-Test": "a\r\nInjected: yes"},
        ):
            with pytest.raises(PolicyBlocked):
                client.request(ticket, method="GET", url=base + "/canary", action="read", headers=headers)
        assert target.hits == []  # type: ignore[attr-defined]
        assert proxy.request_count == 0

        for token in ("bad\r\ngrant", "short"):
            invalid_grant = ProxiedHttpExecutor(
                PolicyEnforcer(_policy(base)), proxy, reserve_request=reject,
                grant_for_ticket=lambda _ticket: token,
            )
            with pytest.raises(PolicyBlocked, match="Invalid egress grant"):
                invalid_grant.request(ticket, method="GET", url=base + "/canary", action="read")
        assert target.hits == []  # type: ignore[attr-defined]


@pytest.mark.parametrize("headers,body", [
    ((("Content-Length", "1"), ("Content-Length", "1")), b"x"),
    ((("Content-Length", "1"), ("Transfer-Encoding", "chunked")), b"x"),
    ((("Content-Length", "1"), ("X-Bad", "a\r\nInjected: yes")), b"x"),
    ((("Content-Length", "2"),), b"x"),
])
def test_ambiguous_or_incomplete_proxy_response_is_never_captured_as_target(
    headers: tuple[tuple[str, str], ...], body: bytes,
) -> None:
    class FakeResponse:
        status = 200

        def getheaders(self):
            return headers

        def read(self, _count: int):
            return body

    class FakeConnection:
        def __init__(self, *_args, **_kwargs):
            pass

        def putrequest(self, *_args, **_kwargs):
            pass

        def putheader(self, *_args, **_kwargs):
            pass

        def endheaders(self, *_args, **_kwargs):
            pass

        def getresponse(self):
            return FakeResponse()

        def close(self):
            pass

    with _target() as (target, base), start_egress_proxy(_policy(base)) as proxy:
        reservations: list[str] = []
        client = ProxiedHttpExecutor(
            PolicyEnforcer(_policy(base)), proxy,
            reserve_request=lambda _ticket, _method, url, _action: reservations.append(url),
        )
        with patch("swarm_harness.proxied_http.http.client.HTTPConnection", FakeConnection):
            with pytest.raises(ProxyTransportError, match="proxy response"):
                client.request(_ticket(base, "/canary"), method="GET", url=base + "/canary", action="read")
        assert reservations == [base + "/canary"]
        assert target.hits == []  # type: ignore[attr-defined]
        assert proxy.request_count == 0


@pytest.mark.skipif(shutil.which("openssl") is None, reason="openssl needed for local TLS fixture")
def test_https_absolute_form_via_proxy_and_certificate_validation() -> None:
    with tempfile.TemporaryDirectory() as work:
        cert, key = Path(work) / "cert.pem", Path(work) / "key.pem"
        subprocess.run(
            ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
             "-keyout", str(key), "-out", str(cert), "-subj", "/CN=127.0.0.1",
             "-addext", "subjectAltName=IP:127.0.0.1"],
            check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        server_tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        server_tls.load_cert_chain(certfile=cert, keyfile=key)
        trusted_tls = ssl.create_default_context(cafile=str(cert))
        with _target(tls_context=server_tls) as (target, base):
            with start_egress_proxy(_policy(base), tls_context=trusted_tls) as proxy:
                client = ProxiedHttpExecutor(
                    PolicyEnforcer(_policy(base)), proxy,
                    reserve_request=lambda *_: None,
                )
                exchange = client.request(_ticket(base, "/canary"), method="GET", url=base + "/canary", action="read")
                assert exchange.status == 200 and exchange.response_body == b"proxy-only-loopback-canary"
                assert target.hits == ["/canary"]  # type: ignore[attr-defined]
                assert proxy.decisions[-1].pinned_ip == "127.0.0.1"
            with start_egress_proxy(_policy(base)) as untrusted_proxy:
                client = ProxiedHttpExecutor(
                    PolicyEnforcer(_policy(base)), untrusted_proxy,
                    reserve_request=lambda *_: None,
                )
                with pytest.raises(ProxyTransportError, match="UPSTREAM_UNAVAILABLE"):
                    client.request(_ticket(base, "/canary"), method="GET", url=base + "/canary", action="read")
            assert target.hits == ["/canary"]  # type: ignore[attr-defined]
