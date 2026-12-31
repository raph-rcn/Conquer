"""Controlled, loopback-only SQLite target for input-handling proofs.

Only ``/api/search/vulnerable`` concatenates the search value into SQL.  The
same operation at ``/api/search`` uses a parameterized query and is the
protected control.  The database contains two isolated, synthetic canaries.
"""

from __future__ import annotations

import json
import secrets
import sqlite3
from contextlib import contextmanager
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from threading import RLock, Thread
from typing import Iterator
from urllib.parse import parse_qs, urlsplit


@dataclass(frozen=True, slots=True)
class InputCredentials:
    alice_password: str = field(default_factory=lambda: secrets.token_urlsafe(18), repr=False)
    bob_password: str = field(default_factory=lambda: secrets.token_urlsafe(18), repr=False)


class InputTargetState:
    def __init__(self) -> None:
        self.credentials = InputCredentials()
        self.alice_canary = f"canary-a-{secrets.token_hex(12)}"
        self.bob_canary = f"canary-b-{secrets.token_hex(12)}"
        self.db = sqlite3.connect(":memory:", check_same_thread=False)
        self.db.row_factory = sqlite3.Row
        self.db.execute(
            "CREATE TABLE records (id TEXT PRIMARY KEY, owner TEXT NOT NULL, "
            "tenant TEXT NOT NULL, title TEXT NOT NULL, secret TEXT NOT NULL)"
        )
        self.db.executemany(
            "INSERT INTO records(id,owner,tenant,title,secret) VALUES (?,?,?,?,?)",
            (
                ("rec-a", "alice", "tenant-a", "Alice private record", self.alice_canary),
                ("rec-b", "bob", "tenant-b", "Bob private record", self.bob_canary),
            ),
        )
        self.db.commit()
        self.sessions: dict[str, str] = {}
        self.lock = RLock()
        # A negative-control fixture: a noisy 200 that ignores the predicate.
        self.force_false_positive = False

    def close(self) -> None:
        with self.lock:
            self.db.close()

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

    def identity(self, authorization: str | None) -> tuple[str, str] | None:
        if not authorization or not authorization.startswith("Bearer "):
            return None
        with self.lock:
            username = self.sessions.get(authorization.removeprefix("Bearer "))
        if username == "alice":
            return username, "tenant-a"
        if username == "bob":
            return username, "tenant-b"
        return None

    def record(self, record_id: str, tenant: str) -> dict[str, str] | None:
        with self.lock:
            row = self.db.execute(
                "SELECT id,owner,tenant,title,secret FROM records WHERE id=? AND tenant=?",
                (record_id, tenant),
            ).fetchone()
        return dict(row) if row is not None else None

    def search(self, tenant: str, query: str, *, vulnerable: bool) -> list[dict[str, str]]:
        if len(query) > 256:
            raise ValueError("search value too long")
        with self.lock:
            if vulnerable and self.force_false_positive:
                rows = self.db.execute(
                    "SELECT id,owner,tenant,title,secret FROM records WHERE id='rec-a'"
                ).fetchall()
            elif vulnerable:
                # Deliberate fixture bug. Never use this pattern in production.
                sql = (
                    "SELECT id,owner,tenant,title,secret FROM records "
                    f"WHERE tenant = '{tenant}' AND title LIKE '%{query}%' "
                    "ORDER BY id LIMIT 10"
                )
                rows = self.db.execute(sql).fetchall()
            else:
                rows = self.db.execute(
                    "SELECT id,owner,tenant,title,secret FROM records "
                    "WHERE tenant=? AND title LIKE ? ORDER BY id LIMIT 10",
                    (tenant, f"%{query}%"),
                ).fetchall()
        return [dict(row) for row in rows]


@dataclass(frozen=True, slots=True)
class LocalInputTarget:
    base_url: str
    state: InputTargetState

    @property
    def credentials(self) -> InputCredentials:
        return self.state.credentials


def _handler_type(state: InputTargetState) -> type[BaseHTTPRequestHandler]:
    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, _format: str, *args: object) -> None:
            pass

        def _send(self, status: int, payload: dict[str, object] | list[dict[str, str]]) -> None:
            body = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(body)

        def do_POST(self) -> None:  # noqa: N802 - standard library handler API
            if urlsplit(self.path).path != "/login":
                self._send(404, {"error": "not found"})
                return
            if self.headers.get_content_type() != "application/json":
                self._send(400, {"error": "JSON body required"})
                return
            try:
                size = int(self.headers.get("Content-Length", "0"))
                if size < 1 or size > 4096:
                    raise ValueError("invalid body length")
                payload = json.loads(self.rfile.read(size))
            except (ValueError, json.JSONDecodeError):
                self._send(400, {"error": "invalid JSON"})
                return
            if not isinstance(payload, dict):
                self._send(400, {"error": "JSON object required"})
                return
            username, password = payload.get("username"), payload.get("password")
            if not isinstance(username, str) or not isinstance(password, str):
                self._send(400, {"error": "credentials required"})
                return
            token = state.login(username, password)
            if token is None:
                self._send(401, {"error": "invalid credentials"})
                return
            identity = state.identity(f"Bearer {token}")
            assert identity is not None
            self._send(200, {"access_token": token, "token_type": "Bearer", "user": identity[0], "tenant": identity[1]})

        def do_GET(self) -> None:  # noqa: N802 - standard library handler API
            parsed = urlsplit(self.path)
            if parsed.path == "/health":
                self._send(200, {"status": "ok"})
                return
            identity = state.identity(self.headers.get("Authorization"))
            if identity is None:
                self._send(401, {"error": "authentication required"})
                return
            username, tenant = identity
            if parsed.path == "/api/me":
                self._send(200, {"user": username, "tenant": tenant})
                return
            if parsed.path.startswith("/api/records/"):
                record_id = parsed.path.removeprefix("/api/records/")
                if "/" in record_id or not record_id:
                    self._send(404, {"error": "not found"})
                    return
                row = state.record(record_id, tenant)
                self._send(200, row) if row is not None else self._send(404, {"error": "not found"})
                return
            if parsed.path in {"/api/search", "/api/search/vulnerable"}:
                values = parse_qs(parsed.query, keep_blank_values=True)
                if len(values.get("q", [])) != 1:
                    self._send(400, {"error": "one q value required"})
                    return
                try:
                    rows = state.search(tenant, values["q"][0], vulnerable=parsed.path.endswith("/vulnerable"))
                except (ValueError, sqlite3.Error):
                    self._send(400, {"error": "invalid search"})
                    return
                self._send(200, rows)
                return
            self._send(404, {"error": "not found"})

    return Handler


@contextmanager
def start_input_target() -> Iterator[LocalInputTarget]:
    state = InputTargetState()
    server = ThreadingHTTPServer(("127.0.0.1", 0), _handler_type(state))
    server.daemon_threads = True
    thread = Thread(target=server.serve_forever, name="local-input-target", daemon=True)
    thread.start()
    try:
        yield LocalInputTarget(f"http://127.0.0.1:{server.server_port}", state)
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=3)
        state.close()
