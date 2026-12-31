"""Loopback credit entitlement target with one deliberate check/use race."""

from __future__ import annotations

from contextlib import contextmanager
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import secrets
from threading import Barrier, BrokenBarrierError, RLock, Thread
from typing import Iterator
from urllib.parse import urlsplit


@dataclass
class RaceState:
    password: str = field(default_factory=lambda: secrets.token_urlsafe(16))
    fixture_token: str = field(default_factory=lambda: secrets.token_urlsafe(20))
    tokens: set[str] = field(default_factory=set)
    balance: int = 0
    protected_claims: int = 0
    vulnerable_claims: int = 0
    barrier: Barrier = field(default_factory=lambda: Barrier(2, timeout=5), repr=False)
    lock: RLock = field(default_factory=RLock, repr=False)

    def reset(self) -> None:
        with self.lock:
            self.balance = 0
            self.protected_claims = 0
            self.vulnerable_claims = 0
            self.barrier = Barrier(2, timeout=5)

    def snapshot(self) -> dict[str, int]:
        with self.lock:
            return {
                "balance": self.balance,
                "protected_claims": self.protected_claims,
                "vulnerable_claims": self.vulnerable_claims,
            }


@dataclass(frozen=True)
class RaceTarget:
    base_url: str
    state: RaceState


def _handler_type(state: RaceState) -> type[BaseHTTPRequestHandler]:
    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, _format: str, *args: object) -> None:
            pass

        def _send(self, status: int, data: dict[str, object]) -> None:
            raw = json.dumps(data, sort_keys=True, separators=(",", ":")).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(raw)

        def _authorized(self) -> bool:
            bearer = self.headers.get("Authorization", "")
            return bearer.startswith("Bearer ") and bearer[7:] in state.tokens

        def do_GET(self) -> None:  # noqa: N802
            path = urlsplit(self.path).path
            if not self._authorized():
                self._send(401, {"error": "authentication required"})
            elif path == "/api/me":
                self._send(200, {"user": "alice", "tenant": "tenant-a"})
            elif path == "/api/claims":
                self._send(200, state.snapshot())
            else:
                self._send(404, {"error": "not found"})

        def do_POST(self) -> None:  # noqa: N802
            path = urlsplit(self.path).path
            if path == "/login":
                length = int(self.headers.get("Content-Length", "0"))
                if length < 1 or length > 1024:
                    self._send(400, {"error": "invalid body"})
                    return
                try:
                    payload = json.loads(self.rfile.read(length))
                except json.JSONDecodeError:
                    self._send(400, {"error": "invalid JSON"})
                    return
                if payload != {"username": "alice", "password": state.password}:
                    self._send(401, {"error": "invalid credentials"})
                    return
                token = secrets.token_urlsafe(24)
                with state.lock:
                    state.tokens.add(token)
                self._send(200, {"access_token": token, "token_type": "Bearer", "user": "alice", "tenant": "tenant-a"})
                return
            if path == "/__test__/reset":
                if self.headers.get("X-Fixture-Token") != state.fixture_token:
                    self._send(403, {"error": "fixture only"})
                    return
                state.reset()
                self._send(200, state.snapshot())
                return
            if not self._authorized():
                self._send(401, {"error": "authentication required"})
                return
            if path == "/api/redeem/protected":
                with state.lock:
                    if state.protected_claims:
                        self._send(409, {"error": "already claimed"})
                        return
                    state.protected_claims += 1
                    state.balance += 25
                    balance = state.balance
                self._send(200, {"credit_granted": 25, "balance": balance})
                return
            if path == "/api/redeem/vulnerable":
                # Deliberately separate check and use. Two concurrent requests
                # both pass the check, then the fixture barrier releases them.
                with state.lock:
                    if state.vulnerable_claims:
                        self._send(409, {"error": "already claimed"})
                        return
                    barrier = state.barrier
                try:
                    barrier.wait(timeout=5)
                except BrokenBarrierError:
                    self._send(503, {"error": "race pair missing"})
                    return
                with state.lock:
                    state.vulnerable_claims += 1
                    state.balance += 25
                    balance = state.balance
                self._send(200, {"credit_granted": 25, "balance": balance})
                return
            self._send(404, {"error": "not found"})

    return Handler


@contextmanager
def start_race_target() -> Iterator[RaceTarget]:
    state = RaceState()
    server = ThreadingHTTPServer(("127.0.0.1", 0), _handler_type(state))
    server.daemon_threads = True
    thread = Thread(target=server.serve_forever, name="local-race-target", daemon=True)
    thread.start()
    try:
        yield RaceTarget(f"http://127.0.0.1:{server.server_port}", state)
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=3)
