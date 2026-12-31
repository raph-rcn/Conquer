"""Loopback-only controls for the scope-enforcing HTTP application relay."""

from __future__ import annotations

import http.client
from dataclasses import replace
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest.mock import patch
from urllib.parse import urlsplit

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from swarm_harness.contracts import EngagementPolicy, MissionTicket  # noqa: E402
from swarm_harness.egress_proxy import (  # noqa: E402
    EgressLimits, GRANT_HEADER, PINNED_IP_HEADER, _State, start_egress_proxy,
)
from swarm_harness.policy import PolicyBlocked  # noqa: E402


class TargetHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, _format: str, *args: object) -> None:
        pass

    def _send(self, status: int, body: bytes, headers: tuple[tuple[str, str], ...] = ()) -> None:
        self.send_response(status)
        self.send_header("Content-Length", str(len(body)))
        for key, value in headers:
            self.send_header(key, value)
        self.end_headers()
        if self.command != "HEAD":
            try:
                self.wfile.write(body)
            except BrokenPipeError:
                pass

    def do_GET(self) -> None:  # noqa: N802
        self.server.seen_grants.append(self.headers.get(GRANT_HEADER))  # type: ignore[attr-defined]
        if self.path == "/ok":
            self._send(200, b"controlled-loopback-byte-string")
        elif self.path == "/show-grant":
            self._send(200, (self.headers.get(GRANT_HEADER) or "absent").encode())
        elif self.path == "/spoof-pin":
            self._send(200, b"pinned", ((PINNED_IP_HEADER, "8.8.8.8"),))
        elif self.path == "/redirect-relative":
            self._send(302, b"", (("Location", "/ok"),))
        elif self.path == "/redirect-external":
            self._send(302, b"", (("Location", "http://outside.example/steal"),))
        elif self.path == "/redirect-excluded":
            self._send(302, b"", (("Location", "/admin"),))
        elif self.path == "/large":
            self._send(200, b"x" * 300)
        elif self.path == "/slow":
            time.sleep(0.2)
            self._send(200, b"late")
        else:
            self._send(404, b"not-found")

    def do_POST(self) -> None:  # noqa: N802
        size = int(self.headers.get("Content-Length", "0"))
        body = self.rfile.read(size)
        self.server.posted.append(body)  # type: ignore[attr-defined]
        self._send(200, body)


@contextmanager
def local_server(*, tls_context: ssl.SSLContext | None = None):
    server = ThreadingHTTPServer(("127.0.0.1", 0), TargetHandler)
    server.daemon_threads = True
    server.posted = []  # type: ignore[attr-defined]
    server.seen_grants = []  # type: ignore[attr-defined]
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


def policy_for(base: str, **overrides: object) -> EngagementPolicy:
    fields = dict(
        engagement_id="local-egress-test",
        allowed_origins=(base,),
        allowed_personas=("worker",),
        allowed_actions=("read",),
        allowed_ip_networks=("127.0.0.1/32",),
        max_requests=30,
    )
    fields.update(overrides)
    return EngagementPolicy(**fields)


def ticket_for(base: str, *, paths: tuple[str, ...] = ("/ok",), budget: int = 5) -> MissionTicket:
    return MissionTicket(
        engagement_id="local-egress-test", target_url=base + paths[0], persona="worker",
        hypothesis="strict scoped egress", permitted_tools=("proxied_http",),
        permitted_actions=("read",), expected_evidence=("raw_http",),
        success_criterion="exact upstream response", stop_criterion="scope mismatch",
        request_budget=budget,
        request_allowlist=tuple(("GET", base + path) for path in paths),
    )


def proxy_request(proxy_url: str, method: str, target_url: str, *, body: bytes | None = None, headers: dict[str, str] | None = None):
    proxy = urlsplit(proxy_url)
    target = urlsplit(target_url)
    host = target.hostname or ""
    port = target.port or (443 if target.scheme == "https" else 80)
    supplied = {"Host": host + (f":{port}" if port not in {80, 443} else "")}
    supplied.update(headers or {})
    connection = http.client.HTTPConnection(proxy.hostname, proxy.port, timeout=5)
    try:
        connection.request(method, target_url, body=body, headers=supplied)
        response = connection.getresponse()
        return response.status, response.read(), dict(response.getheaders())
    finally:
        connection.close()


def raw_proxy_request(proxy_url: str, request: bytes) -> bytes:
    parsed = urlsplit(proxy_url)
    with socket.create_connection((parsed.hostname, parsed.port), timeout=5) as connection:
        connection.sendall(request)
        connection.shutdown(socket.SHUT_WR)
        data = bytearray()
        while True:
            chunk = connection.recv(4096)
            if not chunk:
                break
            data.extend(chunk)
        return bytes(data)


class EgressProxyTests(unittest.TestCase):
    def test_allowed_http_pinned_and_same_origin_redirect_returned(self) -> None:
        with local_server() as (_, base), start_egress_proxy(policy_for(base)) as proxy:
            status, body, _ = proxy_request(proxy.url, "GET", base + "/ok")
            self.assertEqual((status, body), (200, b"controlled-loopback-byte-string"))
            redirected, _, headers = proxy_request(proxy.url, "GET", base + "/redirect-relative")
            self.assertEqual(redirected, 302)
            self.assertEqual(headers["Location"], "/ok")
            self.assertEqual(proxy.request_count, 2)
            self.assertEqual([item.pinned_ip for item in proxy.decisions], ["127.0.0.1", "127.0.0.1"])

    def test_out_of_scope_origin_private_metadata_and_redirects_blocked(self) -> None:
        with local_server() as (_, base), start_egress_proxy(policy_for(base, excluded_path_prefixes=("/admin",))) as proxy:
            external, _, _ = proxy_request(proxy.url, "GET", "http://127.0.0.1:9/no")
            metadata, _, _ = proxy_request(proxy.url, "GET", "http://169.254.169.254/latest/meta-data")
            redirect_external, body, _ = proxy_request(proxy.url, "GET", base + "/redirect-external")
            redirect_excluded, _, _ = proxy_request(proxy.url, "GET", base + "/redirect-excluded")
            self.assertEqual((external, metadata, redirect_external, redirect_excluded), (403, 403, 403, 403))
            self.assertEqual(body, b"SCOPE_REDIRECT_BLOCKED")
            self.assertEqual(proxy.request_count, 2)  # Only in-scope upstream requests consumed budget.
            self.assertTrue(all(item.reason != "FORWARDED" for item in proxy.decisions))

    def test_explicit_origin_does_not_authorize_private_ip_or_mutation_by_itself(self) -> None:
        with local_server() as (target, base):
            without_ip_grant = policy_for(base, allowed_ip_networks=())
            with start_egress_proxy(without_ip_grant) as proxy:
                blocked, _, _ = proxy_request(proxy.url, "GET", base + "/ok")
                self.assertEqual(blocked, 403)
                self.assertEqual(proxy.request_count, 0)
            with start_egress_proxy(
                policy_for(base), EgressLimits(allowed_methods=("GET", "POST"))
            ) as proxy:
                mutation, _, _ = proxy_request(proxy.url, "POST", base + "/echo", body=b"canary")
                self.assertEqual(mutation, 403)
                self.assertEqual(target.posted, [])  # type: ignore[attr-defined]

    def test_explicit_ip_network_restricts_even_a_global_dns_answer(self) -> None:
        policy = policy_for("http://allowed.example", allowed_ip_networks=("127.0.0.0/8",))
        state = _State(policy, EgressLimits(), None)
        answer = [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("8.8.8.8", 80))]
        with patch("swarm_harness.egress_proxy.socket.getaddrinfo", return_value=answer):
            with self.assertRaises(PolicyBlocked):
                state.pin("http://allowed.example/ok")

    def test_dns_lookup_wait_is_bounded(self) -> None:
        policy = policy_for("http://allowed.example", allowed_ip_networks=("127.0.0.0/8",))
        state = _State(policy, EgressLimits(dns_timeout_seconds=0.03), None)

        def stalled_lookup(*_args: object, **_kwargs: object):
            time.sleep(0.2)
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", 80))]

        started = time.monotonic()
        with patch("swarm_harness.egress_proxy.socket.getaddrinfo", side_effect=stalled_lookup):
            with self.assertRaisesRegex(PolicyBlocked, "DNS timed out"):
                state.pin("http://allowed.example/ok")
        self.assertLess(time.monotonic() - started, 0.15)

    def test_malformed_headers_connect_and_encoded_exclusion_blocked(self) -> None:
        with local_server() as (_, base), start_egress_proxy(policy_for(base, excluded_path_prefixes=("/admin",))) as proxy:
            parsed = urlsplit(base)
            host = f"127.0.0.1:{parsed.port}"
            malformed = raw_proxy_request(proxy.url, f"GET /ok HTTP/1.1\r\nHost: {host}\r\n\r\n".encode())
            duplicate = raw_proxy_request(proxy.url, f"GET {base}/ok HTTP/1.1\r\nHost: {host}\r\nHost: {host}\r\n\r\n".encode())
            transfer = raw_proxy_request(proxy.url, f"GET {base}/ok HTTP/1.1\r\nHost: {host}\r\nTransfer-Encoding: chunked\r\n\r\n".encode())
            connect = raw_proxy_request(proxy.url, f"CONNECT {host} HTTP/1.1\r\nHost: {host}\r\n\r\n".encode())
            encoded, _, _ = proxy_request(proxy.url, "GET", base + "/%61dmin")
            self.assertIn(b" 400 ", malformed.split(b"\r\n", 1)[0])
            self.assertIn(b" 400 ", duplicate.split(b"\r\n", 1)[0])
            self.assertIn(b" 400 ", transfer.split(b"\r\n", 1)[0])
            self.assertIn(b" 405 ", connect.split(b"\r\n", 1)[0])
            self.assertEqual(encoded, 403)
            self.assertEqual(proxy.request_count, 0)

    def test_request_response_bytes_and_rate_budget_are_bounded(self) -> None:
        with local_server() as (target, base):
            policy = policy_for(base, allow_mutations=True)
            limits = EgressLimits(
                allowed_methods=("GET", "POST"), max_request_bytes=10,
                max_response_bytes=40, max_requests=2,
                requests_per_second=100, burst=2,
            )
            with start_egress_proxy(policy, limits) as proxy:
                oversized, _, _ = proxy_request(proxy.url, "POST", base + "/echo", body=b"x" * 20)
                self.assertEqual(oversized, 413)
                self.assertEqual(target.posted, [])  # type: ignore[attr-defined]
                too_large, _, _ = proxy_request(proxy.url, "GET", base + "/large")
                self.assertEqual(too_large, 502)
                good, _, _ = proxy_request(proxy.url, "GET", base + "/ok")
                self.assertEqual(good, 200)
                capped, _, _ = proxy_request(proxy.url, "GET", base + "/ok")
                self.assertEqual(capped, 429)
                self.assertEqual(proxy.request_count, 2)

    def test_rate_limit_blocks_immediate_second_request(self) -> None:
        with local_server() as (_, base):
            limits = EgressLimits(requests_per_second=0.01, burst=1)
            with start_egress_proxy(policy_for(base), limits) as proxy:
                self.assertEqual(proxy_request(proxy.url, "GET", base + "/ok")[0], 200)
                self.assertEqual(proxy_request(proxy.url, "GET", base + "/ok")[0], 429)

    def test_immutable_policy_rate_and_burst_ceiling_restricts_relay(self) -> None:
        with local_server() as (_, base):
            policy = policy_for(base, max_requests_per_second=0.01, max_request_burst=1)
            with self.assertRaisesRegex(ValueError, "exceeds the engagement policy"):
                with start_egress_proxy(policy):
                    pass
            with self.assertRaisesRegex(ValueError, "exceeds the engagement policy"):
                with start_egress_proxy(
                    policy, EgressLimits(requests_per_second=0.01, burst=2),
                ):
                    pass
            with start_egress_proxy(
                policy, EgressLimits(requests_per_second=0.01, burst=1),
            ) as proxy:
                self.assertEqual(proxy_request(proxy.url, "GET", base + "/ok")[0], 200)
                denied, body, _ = proxy_request(proxy.url, "GET", base + "/ok")
                self.assertEqual((denied, body), (429, b"EGRESS_RATE_OR_BUDGET_LIMIT"))

    def test_nonfinite_rate_values_are_rejected(self) -> None:
        with self.assertRaisesRegex(ValueError, "Invalid engagement request rate"):
            policy_for("http://127.0.0.1:12345", max_requests_per_second=float("nan"), max_request_burst=1)
        with self.assertRaisesRegex(ValueError, "invalid egress limits"):
            EgressLimits(requests_per_second=float("inf"))

    def test_upstream_wall_time_is_bounded(self) -> None:
        with local_server() as (_, base):
            limits = EgressLimits(timeout_seconds=0.05)
            with start_egress_proxy(policy_for(base), limits) as proxy:
                started = time.monotonic()
                status, body, _ = proxy_request(proxy.url, "GET", base + "/slow")
                elapsed = time.monotonic() - started
                self.assertEqual((status, body), (504, b"UPSTREAM_TIMEOUT"))
                self.assertLess(elapsed, 0.18)

    def test_strict_grant_requires_admitted_canonical_ticket(self) -> None:
        with local_server() as (_, base):
            policy = policy_for(base)
            with self.assertRaisesRegex(ValueError, "ticket admission"):
                with start_egress_proxy(policy, strict_grants=True):
                    pass
            admitted = ticket_for(base)
            with start_egress_proxy(
                policy, strict_grants=True, ticket_admission=lambda ticket: ticket == admitted,
            ) as proxy:
                self.assertTrue(proxy.requires_grant)
                with self.assertRaisesRegex(PolicyBlocked, "not admitted"):
                    proxy.issue_grant(ticket_for(base, paths=("/show-grant",)),
                                      expires_at=datetime.now(timezone.utc) + timedelta(minutes=5))
                with self.assertRaisesRegex(ValueError, "no larger"):
                    proxy.issue_grant(admitted, expires_at=datetime.now(timezone.utc) + timedelta(minutes=5),
                                      max_requests=admitted.request_budget + 1)
                with self.assertRaisesRegex(ValueError, "timezone aware"):
                    proxy.issue_grant(admitted, expires_at=datetime(2026, 1, 1))
                token = proxy.issue_grant(admitted, expires_at=datetime.now(timezone.utc) + timedelta(minutes=5))
                self.assertEqual(len(token), 43)

    def test_read_only_auth_post_requires_exact_grant_and_program_marker(self) -> None:
        with local_server() as (target, base):
            login = base + "/login"
            admitted = replace(
                ticket_for(base), target_url=login,
                permitted_actions=("authenticate", "read"),
                request_allowlist=(("POST", login), ("GET", base + "/ok")),
            )
            policy = policy_for(
                base, allowed_actions=("authenticate", "read"),
                allowed_methods=("GET", "POST"),
                authentication_urls=(login,),
                required_request_headers=(("X-Bug-Bounty", "SyntheticPilot"),),
                allow_mutations=False,
            )
            limits = EgressLimits(
                allowed_methods=("GET", "POST"), requests_per_second=100, burst=10,
            )
            with start_egress_proxy(
                policy, limits, strict_grants=True,
                ticket_admission=lambda ticket: ticket == admitted,
            ) as proxy:
                token = proxy.issue_grant(
                    admitted, expires_at=datetime.now(timezone.utc) + timedelta(minutes=5),
                    max_requests=1, operation=("POST", login),
                )
                missing, body, _ = proxy_request(
                    proxy.url, "POST", login, body=b"owned-account-login",
                    headers={GRANT_HEADER: token},
                )
                self.assertEqual((missing, body), (403, b"REQUIRED_HEADER_MISSING"))
                self.assertEqual(target.posted, [])  # type: ignore[attr-defined]
                accepted, body, _ = proxy_request(
                    proxy.url, "POST", login, body=b"owned-account-login",
                    headers={GRANT_HEADER: token, "X-Bug-Bounty": "SyntheticPilot"},
                )
                self.assertEqual((accepted, body), (200, b"owned-account-login"))
                self.assertEqual(proxy.request_count, 1)
                self.assertEqual(target.posted, [b"owned-account-login"])  # type: ignore[attr-defined]
                with self.assertRaisesRegex(PolicyBlocked, "Ticket mutation is outside read-only policy"):
                    proxy.issue_grant(
                        replace(admitted, request_allowlist=(("POST", base + "/other"),)),
                        expires_at=datetime.now(timezone.utc) + timedelta(minutes=5),
                    )

    def test_strict_grant_scope_budget_and_upstream_stripping(self) -> None:
        with local_server() as (target, base):
            admitted = ticket_for(base, paths=("/show-grant", "/spoof-pin"), budget=4)
            limits = EgressLimits(allowed_methods=("GET", "POST"), requests_per_second=100, burst=10)
            with start_egress_proxy(
                policy_for(base, allow_mutations=True), limits,
                strict_grants=True, ticket_admission=lambda ticket: ticket == admitted,
            ) as proxy:
                missing, missing_body, _ = proxy_request(proxy.url, "GET", base + "/show-grant")
                invalid, invalid_body, _ = proxy_request(
                    proxy.url, "GET", base + "/show-grant", headers={GRANT_HEADER: "A" * 43},
                )
                token = proxy.issue_grant(admitted, expires_at=datetime.now(timezone.utc) + timedelta(minutes=5),
                                          max_requests=2)
                wrong_path, path_body, _ = proxy_request(
                    proxy.url, "GET", base + "/ok", headers={GRANT_HEADER: token},
                )
                wrong_query, query_body, _ = proxy_request(
                    proxy.url, "GET", base + "/show-grant?changed=1", headers={GRANT_HEADER: token},
                )
                wrong_method, method_body, _ = proxy_request(
                    proxy.url, "POST", base + "/show-grant", body=b"canary",
                    headers={GRANT_HEADER: token},
                )
                self.assertEqual((missing, missing_body), (403, b"GRANT_REQUIRED"))
                self.assertEqual((invalid, invalid_body), (403, b"INVALID_GRANT"))
                self.assertEqual((wrong_path, path_body), (403, b"GRANT_SCOPE_MISMATCH"))
                self.assertEqual((wrong_query, query_body), (403, b"GRANT_SCOPE_MISMATCH"))
                self.assertEqual((wrong_method, method_body), (403, b"GRANT_SCOPE_MISMATCH"))
                self.assertEqual(proxy.request_count, 0)
                self.assertEqual(target.posted, [])  # type: ignore[attr-defined]

                first, first_body, first_headers = proxy_request(
                    proxy.url, "GET", base + "/show-grant", headers={GRANT_HEADER: token},
                )
                second, second_body, second_headers = proxy_request(
                    proxy.url, "GET", base + "/spoof-pin", headers={GRANT_HEADER: token},
                )
                exhausted, exhausted_body, _ = proxy_request(
                    proxy.url, "GET", base + "/show-grant", headers={GRANT_HEADER: token},
                )
                self.assertEqual((first, first_body), (200, b"absent"))
                self.assertEqual((second, second_body), (200, b"pinned"))
                self.assertEqual(first_headers[PINNED_IP_HEADER], "127.0.0.1")
                self.assertEqual(second_headers[PINNED_IP_HEADER], "127.0.0.1")
                self.assertEqual((exhausted, exhausted_body), (429, b"GRANT_EXHAUSTED"))
                self.assertEqual(target.seen_grants, [None, None])  # type: ignore[attr-defined]
                self.assertEqual(proxy.request_count, 2)

    def test_exact_operation_grant_is_single_use_and_lease_bound(self) -> None:
        with local_server() as (_, base):
            admitted = ticket_for(base, paths=("/ok", "/show-grant"), budget=2)
            current = {"lease": "lease-1"}
            with start_egress_proxy(
                policy_for(base), strict_grants=True,
                ticket_admission=lambda ticket: ticket == admitted,
                grant_active=lambda _ticket_id: current["lease"],
            ) as proxy:
                expiry = datetime.now(timezone.utc) + timedelta(minutes=5)
                with self.assertRaisesRegex(PolicyBlocked, "Single-request"):
                    proxy.issue_grant(admitted, expires_at=expiry, lease_id="lease-1",
                                      max_requests=2, operation=("GET", base + "/ok"))
                with self.assertRaisesRegex(PolicyBlocked, "Single-request"):
                    proxy.issue_grant(admitted, expires_at=expiry, lease_id="lease-1",
                                      max_requests=1, operation=("GET", base + "/other"))
                first = proxy.issue_grant(admitted, expires_at=expiry, lease_id="lease-1",
                                          max_requests=1, operation=("GET", base + "/ok"))
                wrong, wrong_body, _ = proxy_request(
                    proxy.url, "GET", base + "/show-grant", headers={GRANT_HEADER: first},
                )
                self.assertEqual((wrong, wrong_body), (403, b"GRANT_SCOPE_MISMATCH"))
                allowed, body, _ = proxy_request(
                    proxy.url, "GET", base + "/ok", headers={GRANT_HEADER: first},
                )
                self.assertEqual((allowed, body), (200, b"controlled-loopback-byte-string"))
                spent, spent_body, _ = proxy_request(
                    proxy.url, "GET", base + "/ok", headers={GRANT_HEADER: first},
                )
                self.assertEqual((spent, spent_body), (429, b"GRANT_EXHAUSTED"))
                second = proxy.issue_grant(admitted, expires_at=expiry, lease_id="lease-1",
                                           max_requests=1, operation=("GET", base + "/show-grant"))
                current["lease"] = None
                revoked, revoked_body, _ = proxy_request(
                    proxy.url, "GET", base + "/show-grant", headers={GRANT_HEADER: second},
                )
                self.assertEqual((revoked, revoked_body), (403, b"GRANT_INACTIVE"))
                self.assertEqual(proxy.request_count, 1)

    def test_exact_grant_rechecks_redirect_and_lease_before_upstream(self) -> None:
        with local_server() as (target, base):
            admitted = ticket_for(base, paths=("/redirect-relative", "/ok"), budget=2)
            current = {"lease": "lease-1"}
            with start_egress_proxy(
                policy_for(base), strict_grants=True,
                ticket_admission=lambda ticket: ticket == admitted,
                grant_active=lambda _ticket_id: current["lease"],
            ) as proxy:
                expiry = datetime.now(timezone.utc) + timedelta(minutes=5)
                redirect_grant = proxy.issue_grant(
                    admitted, expires_at=expiry, lease_id="lease-1", max_requests=1,
                    operation=("GET", base + "/redirect-relative"),
                )
                status, _, headers = proxy_request(
                    proxy.url, "GET", base + "/redirect-relative",
                    headers={GRANT_HEADER: redirect_grant},
                )
                self.assertEqual(status, 302)
                self.assertEqual(headers["Location"], "/ok")
                followed, body, _ = proxy_request(
                    proxy.url, "GET", base + "/ok", headers={GRANT_HEADER: redirect_grant},
                )
                self.assertEqual((followed, body), (403, b"GRANT_SCOPE_MISMATCH"))

                late_grant = proxy.issue_grant(
                    admitted, expires_at=expiry, lease_id="lease-1", max_requests=1,
                    operation=("GET", base + "/ok"),
                )
                original_reserve = proxy._state.reserve_for_request

                def revoke_after_reservation(token: str | None, method: str, url: str) -> str | None:
                    denial = original_reserve(token, method, url)
                    if denial is None:
                        current["lease"] = None
                    return denial

                proxy._state.reserve_for_request = revoke_after_reservation
                blocked, blocked_body, _ = proxy_request(
                    proxy.url, "GET", base + "/ok", headers={GRANT_HEADER: late_grant},
                )
                self.assertEqual((blocked, blocked_body), (403, b"GRANT_INACTIVE"))
                self.assertEqual(len(target.seen_grants), 1)  # type: ignore[attr-defined]
                self.assertEqual(proxy.request_count, 2)  # The denied request remains charged.

    def test_strict_grant_expiry_revocation_and_header_shape(self) -> None:
        with local_server() as (_, base):
            admitted = ticket_for(base)
            with start_egress_proxy(
                policy_for(base), strict_grants=True,
                ticket_admission=lambda ticket: ticket == admitted,
            ) as proxy:
                token = proxy.issue_grant(admitted, expires_at=datetime.now(timezone.utc) + timedelta(minutes=5))
                short, short_body, _ = proxy_request(proxy.url, "GET", base + "/ok",
                                                     headers={GRANT_HEADER: "short"})
                self.assertEqual((short, short_body), (400, b"MALFORMED_GRANT_HEADER"))
                parsed = urlsplit(base)
                raw = raw_proxy_request(proxy.url, (
                    f"GET {base}/ok HTTP/1.1\r\nHost: 127.0.0.1:{parsed.port}\r\n"
                    f"{GRANT_HEADER}: {token}\r\nx-swarm-egress-grant: {token}\r\n\r\n"
                ).encode())
                self.assertIn(b" 400 ", raw.split(b"\r\n", 1)[0])
                self.assertIn(b"DUPLICATE_GRANT_HEADER", raw)
                with proxy._state.lock:
                    proxy._state.grants[next(iter(proxy._state.grants))].expires_at = (
                        datetime.now(timezone.utc) - timedelta(seconds=1)
                    )
                expired, expired_body, _ = proxy_request(proxy.url, "GET", base + "/ok",
                                                         headers={GRANT_HEADER: token})
                self.assertEqual((expired, expired_body), (403, b"GRANT_EXPIRED"))
                self.assertTrue(proxy.revoke_grant(token))
                self.assertFalse(proxy.revoke_grant(token))
                revoked, revoked_body, _ = proxy_request(proxy.url, "GET", base + "/ok",
                                                         headers={GRANT_HEADER: token})
                self.assertEqual((revoked, revoked_body), (403, b"INVALID_GRANT"))
                self.assertEqual(proxy.request_count, 0)

    def test_one_grant_budget_is_atomic_under_concurrent_requests(self) -> None:
        with local_server() as (target, base):
            admitted = ticket_for(base, budget=8)
            limits = EgressLimits(requests_per_second=100, burst=20)
            with start_egress_proxy(
                policy_for(base), limits, strict_grants=True,
                ticket_admission=lambda ticket: ticket == admitted,
            ) as proxy:
                token = proxy.issue_grant(admitted, expires_at=datetime.now(timezone.utc) + timedelta(minutes=5),
                                          max_requests=1)
                with ThreadPoolExecutor(max_workers=8) as pool:
                    statuses = list(pool.map(
                        lambda _: proxy_request(proxy.url, "GET", base + "/ok", headers={GRANT_HEADER: token})[0],
                        range(8),
                    ))
                self.assertEqual(statuses.count(200), 1)
                self.assertEqual(statuses.count(429), 7)
                self.assertEqual(proxy.request_count, 1)
                self.assertEqual(len(target.seen_grants), 1)  # type: ignore[attr-defined]
                self.assertEqual(target.seen_grants[0], None)  # type: ignore[attr-defined]

    def test_multiple_grants_cannot_reset_one_tickets_budget(self) -> None:
        with local_server() as (_, base):
            admitted = ticket_for(base, budget=1)
            with start_egress_proxy(
                policy_for(base), strict_grants=True,
                ticket_admission=lambda ticket: ticket == admitted,
            ) as proxy:
                expiry = datetime.now(timezone.utc) + timedelta(minutes=5)
                first = proxy.issue_grant(admitted, expires_at=expiry)
                second = proxy.issue_grant(admitted, expires_at=expiry)
                self.assertEqual(proxy_request(proxy.url, "GET", base + "/ok",
                                               headers={GRANT_HEADER: first})[0], 200)
                status, body, _ = proxy_request(proxy.url, "GET", base + "/ok",
                                                headers={GRANT_HEADER: second})
                self.assertEqual((status, body), (429, b"GRANT_EXHAUSTED"))
                self.assertTrue(proxy.revoke_grant(first))
                with self.assertRaisesRegex(PolicyBlocked, "budget is exhausted"):
                    proxy.issue_grant(admitted, expires_at=expiry)
                self.assertEqual(proxy.request_count, 1)

    def test_strict_grant_fails_closed_after_lease_loss_or_checker_error(self) -> None:
        with local_server() as (target, base):
            admitted = ticket_for(base)
            current_lease = ["lease-1"]

            def active(ticket_id: str) -> str:
                self.assertEqual(ticket_id, admitted.ticket_id)
                return current_lease[0]

            with start_egress_proxy(
                policy_for(base), strict_grants=True,
                ticket_admission=lambda ticket: ticket == admitted,
                grant_active=active,
            ) as proxy:
                expiry = datetime.now(timezone.utc) + timedelta(minutes=5)
                token = proxy.issue_grant(admitted, expires_at=expiry, lease_id="lease-1")
                self.assertEqual(proxy_request(proxy.url, "GET", base + "/ok",
                                               headers={GRANT_HEADER: token})[0], 200)
                current_lease[0] = "lease-2"
                inactive, body, _ = proxy_request(proxy.url, "GET", base + "/ok",
                                                   headers={GRANT_HEADER: token})
                self.assertEqual((inactive, body), (403, b"GRANT_INACTIVE"))
                with self.assertRaisesRegex(PolicyBlocked, "lease is not active"):
                    proxy.issue_grant(admitted, expires_at=expiry, lease_id="lease-1")
                self.assertEqual(proxy.request_count, 1)
                self.assertEqual(len(target.seen_grants), 1)  # type: ignore[attr-defined]

            def broken(_ticket_id: str) -> bool:
                raise RuntimeError("database unavailable")

            with start_egress_proxy(
                policy_for(base), strict_grants=True,
                ticket_admission=lambda ticket: ticket == admitted,
                grant_active=lambda _: True,
            ) as proxy:
                token = proxy.issue_grant(admitted, expires_at=datetime.now(timezone.utc) + timedelta(minutes=5))
                proxy._state.grant_active = broken
                failed, body, _ = proxy_request(proxy.url, "GET", base + "/ok",
                                                 headers={GRANT_HEADER: token})
                self.assertEqual((failed, body), (403, b"GRANT_INACTIVE"))
                self.assertEqual(proxy.request_count, 0)

    @unittest.skipUnless(shutil.which("openssl"), "openssl is required for local TLS fixture")
    def test_https_origin_uses_pinned_tls_and_validates_certificate(self) -> None:
        with tempfile.TemporaryDirectory() as work:
            cert = Path(work) / "cert.pem"
            key = Path(work) / "key.pem"
            subprocess.run(
                [
                    "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                    "-keyout", str(key), "-out", str(cert), "-subj", "/CN=127.0.0.1",
                    "-addext", "subjectAltName=IP:127.0.0.1",
                ],
                check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            )
            server_context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            server_context.load_cert_chain(certfile=cert, keyfile=key)
            client_context = ssl.create_default_context(cafile=str(cert))
            with local_server(tls_context=server_context) as (_, base):
                with start_egress_proxy(policy_for(base), tls_context=client_context) as proxy:
                    status, body, _ = proxy_request(proxy.url, "GET", base + "/ok")
                    self.assertEqual((status, body), (200, b"controlled-loopback-byte-string"))
                    redirect, redirect_body, _ = proxy_request(proxy.url, "GET", base + "/redirect-external")
                    self.assertEqual((redirect, redirect_body), (403, b"SCOPE_REDIRECT_BLOCKED"))
                with start_egress_proxy(policy_for(base)) as proxy:
                    untrusted, _, _ = proxy_request(proxy.url, "GET", base + "/ok")
                    self.assertEqual(untrusted, 502)


if __name__ == "__main__":
    unittest.main()
