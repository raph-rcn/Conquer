"""Loopback two-tenant file-storage target with one deliberate path escape.

The vulnerable upload route resolves a caller-supplied filename relative to
the attacker's tenant root, then fails to check that the normalized path stays
inside that root. Files and credentials exist only for this local fixture.
"""

from __future__ import annotations

from contextlib import contextmanager
from dataclasses import dataclass, field
from hashlib import sha256
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import posixpath
import re
import secrets
from threading import RLock, Thread
from typing import Iterator
from urllib.parse import urlsplit


_SAFE_NAME = re.compile(r"^[A-Za-z0-9._-]{1,80}$")


@dataclass(frozen=True, slots=True)
class FileCredentials:
    alice_password: str = field(repr=False)
    bob_password: str = field(repr=False)


@dataclass(frozen=True, slots=True)
class FileUser:
    name: str
    tenant: str


@dataclass(slots=True)
class FileTargetState:
    credentials: FileCredentials = field(default_factory=lambda: FileCredentials(
        secrets.token_urlsafe(18), secrets.token_urlsafe(18)
    ))
    alice_marker: bytes = field(default_factory=lambda: f"tenant-a-marker-{secrets.token_hex(12)}".encode())
    bob_marker: bytes = field(default_factory=lambda: f"tenant-b-marker-{secrets.token_hex(12)}".encode())
    cleanup_token: str = field(default_factory=lambda: secrets.token_urlsafe(24), repr=False)
    users: dict[str, FileUser] = field(default_factory=lambda: {
        "alice": FileUser("alice", "tenant-a"),
        "bob": FileUser("bob", "tenant-b"),
    })
    sessions: dict[str, str] = field(default_factory=dict)
    files: dict[tuple[str, str], bytes] = field(default_factory=dict)
    lock: RLock = field(default_factory=RLock, repr=False)

    def __post_init__(self) -> None:
        self.files[("tenant-a", "marker.txt")] = self.alice_marker
        self.files[("tenant-b", "marker.txt")] = self.bob_marker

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

    def authenticate(self, authorization: str | None) -> FileUser | None:
        if not authorization or not authorization.startswith("Bearer "):
            return None
        with self.lock:
            username = self.sessions.get(authorization.removeprefix("Bearer "))
        return self.users.get(username) if username else None

    def read(self, user: FileUser, filename: str) -> tuple[int, bytes]:
        if not _SAFE_NAME.fullmatch(filename) or filename in {".", ".."}:
            return 400, b"invalid filename"
        with self.lock:
            content = self.files.get((user.tenant, filename))
            return (200, content) if content is not None else (404, b"missing file")

    def upload(self, user: FileUser, filename: str, content: bytes, *, vulnerable: bool) -> tuple[int, dict[str, object]]:
        if not content.startswith(b"audit-canary-") or len(content) > 256:
            return 400, {"error": "only bounded audit canary content is accepted"}
        if not filename or len(filename) > 100 or "\\" in filename or filename.startswith("/"):
            return 400, {"error": "invalid filename"}
        if vulnerable:
            normalized = posixpath.normpath(f"{user.tenant}/{filename}")
            parts = normalized.split("/")
            if len(parts) != 2 or parts[0] not in {"tenant-a", "tenant-b"} or not _SAFE_NAME.fullmatch(parts[1]):
                return 404, {"error": "storage path unavailable"}
            target_tenant, target_name = parts
        else:
            if not _SAFE_NAME.fullmatch(filename) or filename in {".", ".."}:
                return 400, {"error": "filename leaves tenant storage root"}
            target_tenant, target_name = user.tenant, filename
        with self.lock:
            self.files[(target_tenant, target_name)] = content
        return 201, {
            "stored_tenant": target_tenant,
            "filename": target_name,
            "length": len(content),
            "sha256": sha256(content).hexdigest(),
        }

    def reset_bob_marker(self) -> dict[str, object]:
        with self.lock:
            previous = self.files[("tenant-b", "marker.txt")]
            self.files[("tenant-b", "marker.txt")] = self.bob_marker
        return {
            "tenant": "tenant-b",
            "filename": "marker.txt",
            "previous_sha256": sha256(previous).hexdigest(),
            "restored_sha256": sha256(self.bob_marker).hexdigest(),
        }


@dataclass(frozen=True, slots=True)
class FileTarget:
    base_url: str
    state: FileTargetState

    @property
    def credentials(self) -> FileCredentials:
        return self.state.credentials


def _handler_type(state: FileTargetState) -> type[BaseHTTPRequestHandler]:
    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, _format: str, *args: object) -> None:
            pass

        def _json(self, status: int, payload: dict[str, object]) -> None:
            body = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Cache-Control", "no-store")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def _raw(self, status: int, body: bytes, tenant: str) -> None:
            self.send_response(status)
            self.send_header("Content-Type", "application/octet-stream")
            self.send_header("X-Owner-Tenant", tenant)
            self.send_header("Cache-Control", "no-store")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def _body(self) -> bytes | None:
            try:
                length = int(self.headers.get("Content-Length", "0"))
            except ValueError:
                return None
            if not 1 <= length <= 4096:
                return None
            return self.rfile.read(length)

        def _json_body(self) -> dict[str, object] | None:
            if self.headers.get_content_type() != "application/json":
                return None
            raw = self._body()
            if raw is None:
                return None
            try:
                payload = json.loads(raw)
            except (UnicodeDecodeError, json.JSONDecodeError):
                return None
            return payload if isinstance(payload, dict) else None

        def do_GET(self) -> None:  # noqa: N802 - standard library handler API
            path = urlsplit(self.path).path
            if path == "/health":
                self._json(200, {"status": "ok"})
                return
            user = state.authenticate(self.headers.get("Authorization"))
            if user is None:
                self._json(401, {"error": "authentication required"})
                return
            if path == "/api/me":
                self._json(200, {"user": user.name, "tenant": user.tenant})
                return
            if path.startswith("/api/files/"):
                filename = path.removeprefix("/api/files/")
                status, content = state.read(user, filename)
                self._raw(status, content, user.tenant)
                return
            self._json(404, {"error": "not found"})

        def do_POST(self) -> None:  # noqa: N802 - standard library handler API
            path = urlsplit(self.path).path
            if path == "/login":
                payload = self._json_body()
                if payload is None or not isinstance(payload.get("username"), str) or not isinstance(payload.get("password"), str):
                    self._json(400, {"error": "username and password required"})
                    return
                username = payload["username"]
                token = state.login(username, payload["password"])
                if token is None:
                    self._json(401, {"error": "invalid credentials"})
                    return
                user = state.users[username]
                self._json(200, {"access_token": token, "token_type": "Bearer", "user": username, "tenant": user.tenant})
                return
            if path == "/__test__/reset-bob-marker":
                payload = self._json_body()
                if not secrets.compare_digest(self.headers.get("X-Local-Test-Control", ""), state.cleanup_token):
                    self._json(403, {"error": "fixture control required"})
                elif payload != {"tenant": "tenant-b", "filename": "marker.txt"}:
                    self._json(400, {"error": "fixture object required"})
                else:
                    self._json(200, state.reset_bob_marker())
                return
            user = state.authenticate(self.headers.get("Authorization"))
            if user is None:
                self._json(401, {"error": "authentication required"})
                return
            if path in {"/api/files/upload", "/api/files/upload/vulnerable"}:
                if self.headers.get_content_type() != "application/octet-stream":
                    self._json(400, {"error": "binary upload required"})
                    return
                content = self._body()
                if content is None:
                    self._json(400, {"error": "bounded upload content required"})
                    return
                status, payload = state.upload(
                    user, self.headers.get("X-Filename", ""), content,
                    vulnerable=path.endswith("/vulnerable"),
                )
                self._json(status, payload)
                return
            self._json(404, {"error": "not found"})

    return Handler


@contextmanager
def start_file_test_server() -> Iterator[FileTarget]:
    state = FileTargetState()
    server = ThreadingHTTPServer(("127.0.0.1", 0), _handler_type(state))
    server.daemon_threads = True
    thread = Thread(target=server.serve_forever, name="local-file-fixture", daemon=True)
    thread.start()
    try:
        yield FileTarget(f"http://127.0.0.1:{server.server_port}", state)
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=3)
