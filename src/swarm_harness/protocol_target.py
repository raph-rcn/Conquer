"""Loopback SSE fixture with one deliberate per-channel authorization flaw.

Each GET emits a real, complete server-sent event frame. The vulnerable route
authenticates the subscriber but omits the tenant check before choosing a
channel. State and credentials exist only for the lifetime of this fixture.
"""

from __future__ import annotations

from contextlib import contextmanager
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import re
import secrets
from threading import RLock, Thread
from typing import Iterator
from urllib.parse import parse_qs, urlsplit


@dataclass(frozen=True, slots=True)
class ProtocolCredentials:
    alice_password: str = field(repr=False)
    bob_password: str = field(repr=False)


@dataclass(frozen=True, slots=True)
class ProtocolUser:
    name: str
    tenant: str


@dataclass(slots=True)
class ProtocolTargetState:
    credentials: ProtocolCredentials = field(default_factory=lambda: ProtocolCredentials(
        secrets.token_urlsafe(18), secrets.token_urlsafe(18)
    ))
    alice_canary: str = field(default_factory=lambda: f"tenant-a-event-{secrets.token_hex(12)}")
    bob_canary: str = field(default_factory=lambda: f"tenant-b-event-{secrets.token_hex(12)}")
    users: dict[str, ProtocolUser] = field(default_factory=lambda: {
        "alice": ProtocolUser("alice", "tenant-a"),
        "bob": ProtocolUser("bob", "tenant-b"),
    })
    sessions: dict[str, str] = field(default_factory=dict)
    cross_tenant_sse_enabled: bool = True
    lock: RLock = field(default_factory=RLock, repr=False)

    @property
    def channels(self) -> dict[str, dict[str, str]]:
        return {
            "tenant-a": {"channel": "tenant-a", "owner": "alice", "tenant": "tenant-a", "secret": self.alice_canary},
            "tenant-b": {"channel": "tenant-b", "owner": "bob", "tenant": "tenant-b", "secret": self.bob_canary},
        }

    def login(self, username: str, password: str) -> str | None:
        expected = {
            "alice": self.credentials.alice_password,
            "bob": self.credentials.bob_password,
        }.get(username)
        if expected is None or not secrets.compare_digest(password, expected):
            return None
        token = secrets.token_urlsafe(32)
        with self.lock:
            self.sessions[token] = username
        return token

    def authenticate(self, authorization: str | None) -> ProtocolUser | None:
        if not authorization or not authorization.startswith("Bearer "):
            return None
        with self.lock:
            username = self.sessions.get(authorization.removeprefix("Bearer "))
        return self.users.get(username) if username else None


@dataclass(frozen=True, slots=True)
class ProtocolTarget:
    base_url: str
    state: ProtocolTargetState

    @property
    def credentials(self) -> ProtocolCredentials:
        return self.state.credentials


def _handler_type(state: ProtocolTargetState) -> type[BaseHTTPRequestHandler]:
    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, _format: str, *args: object) -> None:
            pass

        def _json(self, status: int, payload: dict[str, object]) -> None:
            body = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(body)

        def _event(self, payload: dict[str, str], nonce: str) -> None:
            frame = (
                f"event: channel-message\n"
                f"id: {nonce}\n"
                f"data: {json.dumps(payload, sort_keys=True, separators=(',', ':'))}\n\n"
            ).encode()
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream; charset=utf-8")
            self.send_header("Content-Length", str(len(frame)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Accel-Buffering", "no")
            self.end_headers()
            self.wfile.write(frame)
            self.wfile.flush()

        def _user(self) -> ProtocolUser | None:
            return state.authenticate(self.headers.get("Authorization"))

        def do_GET(self) -> None:  # noqa: N802 - standard library handler API
            parsed = urlsplit(self.path)
            if parsed.path == "/health":
                self._json(200, {"status": "ok"})
                return
            user = self._user()
            if user is None:
                self._json(401, {"error": "authentication required"})
                return
            if parsed.path == "/api/me":
                self._json(200, {"user": user.name, "tenant": user.tenant})
                return
            match = re.fullmatch(r"/api/channels/([^/]+)", parsed.path)
            if match:
                channel = state.channels.get(match.group(1))
                if channel is None:
                    self._json(404, {"error": "channel not found"})
                elif channel["tenant"] != user.tenant:
                    self._json(403, {"error": "forbidden"})
                else:
                    self._json(200, channel)
                return
            if parsed.path in {"/events/protected", "/events/vulnerable"}:
                query = parse_qs(parsed.query, keep_blank_values=True)
                ids, nonces = query.get("channel", []), query.get("nonce", [])
                if len(ids) != 1 or len(nonces) != 1 or not re.fullmatch(r"[A-Za-z0-9_-]{8,64}", nonces[0]):
                    self._json(400, {"error": "channel and nonce required"})
                    return
                channel = state.channels.get(ids[0])
                if channel is None:
                    self._json(404, {"error": "channel not found"})
                elif channel["tenant"] != user.tenant and (
                    parsed.path == "/events/protected" or not state.cross_tenant_sse_enabled
                ):
                    self._json(403, {"error": "forbidden"})
                else:
                    self._event(channel, nonces[0])
                return
            self._json(404, {"error": "not found"})

        def do_POST(self) -> None:  # noqa: N802 - standard library handler API
            if urlsplit(self.path).path != "/login":
                self._json(404, {"error": "not found"})
                return
            if self.headers.get_content_type() != "application/json":
                self._json(400, {"error": "JSON body required"})
                return
            try:
                length = int(self.headers.get("Content-Length", "0"))
                if not 1 <= length <= 2048:
                    raise ValueError("bad body size")
                payload = json.loads(self.rfile.read(length))
            except (ValueError, json.JSONDecodeError):
                self._json(400, {"error": "invalid JSON body"})
                return
            if not isinstance(payload, dict) or not isinstance(payload.get("username"), str) or not isinstance(payload.get("password"), str):
                self._json(400, {"error": "username and password required"})
                return
            username = payload["username"]
            token = state.login(username, payload["password"])
            if token is None:
                self._json(401, {"error": "invalid credentials"})
                return
            user = state.users[username]
            self._json(200, {"access_token": token, "token_type": "Bearer", "user": username, "tenant": user.tenant})

    return Handler


@contextmanager
def start_protocol_test_server() -> Iterator[ProtocolTarget]:
    state = ProtocolTargetState()
    server = ThreadingHTTPServer(("127.0.0.1", 0), _handler_type(state))
    server.daemon_threads = True
    thread = Thread(target=server.serve_forever, name="local-sse-fixture", daemon=True)
    thread.start()
    try:
        yield ProtocolTarget(f"http://127.0.0.1:{server.server_port}", state)
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=3)
