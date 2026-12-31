"""An isolated, deliberately vulnerable HTTP application for harness evaluation.

This target binds only to loopback, keeps all state in memory, and exposes
controlled access-control and entitlement-replay flaws. It must never be
treated as a production target.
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
from urllib.parse import urlsplit


@dataclass(frozen=True)
class TargetCredentials:
    alice_password: str
    bob_password: str


@dataclass(frozen=True)
class User:
    name: str
    tenant: str


@dataclass
class LocalTargetState:
    """State is per server instance, so test runs cannot share sessions."""

    credentials: TargetCredentials = field(
        default_factory=lambda: TargetCredentials(
            alice_password=secrets.token_urlsafe(18),
            bob_password=secrets.token_urlsafe(18),
        )
    )
    alice_canary: str = field(default_factory=lambda: f"tenant-a-private-{secrets.token_hex(12)}")
    bob_canary: str = field(default_factory=lambda: f"tenant-b-private-{secrets.token_hex(12)}")
    users: dict[str, User] = field(
        default_factory=lambda: {
            "alice": User("alice", "tenant-a"),
            "bob": User("bob", "tenant-b"),
        }
    )
    sessions: dict[str, str] = field(default_factory=dict)
    drafts: dict[str, dict[str, str]] = field(default_factory=dict)
    create_keys: dict[tuple[str, str], tuple[str, str]] = field(default_factory=dict)
    submit_keys: dict[tuple[str, str], str] = field(default_factory=dict)
    credit_amount: int = 25
    balances: dict[str, int] = field(default_factory=lambda: {"alice": 0, "bob": 0})
    claimed_promos: set[str] = field(default_factory=set)
    weak_claim_keys: set[tuple[str, str]] = field(default_factory=set)
    cleanup_token: str = field(default_factory=lambda: secrets.token_urlsafe(24), repr=False)
    lock: RLock = field(default_factory=RLock, repr=False)

    @property
    def projects(self) -> dict[str, dict[str, str]]:
        return {
            "project-a": {
                "id": "project-a",
                "owner": "alice",
                "tenant": "tenant-a",
                "secret": self.alice_canary,
            },
            "project-b": {
                "id": "project-b",
                "owner": "bob",
                "tenant": "tenant-b",
                "secret": self.bob_canary,
            },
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

    def authenticate(self, authorization: str | None) -> User | None:
        if not authorization or not authorization.startswith("Bearer "):
            return None
        token = authorization.removeprefix("Bearer ")
        with self.lock:
            username = self.sessions.get(token)
        return self.users.get(username) if username else None

    def create_draft(self, user: User, title: str, key: str) -> tuple[int, dict[str, str]]:
        if not title.startswith("canary-") or len(title) > 80 or not key or len(key) > 100:
            return 400, {"error": "canary title and idempotency key required"}
        with self.lock:
            existing = self.create_keys.get((user.name, key))
            if existing:
                old_title, draft_id = existing
                if old_title != title:
                    return 409, {"error": "idempotency key reused with different body"}
                return 200, self.drafts[draft_id].copy()
            draft_id = f"draft-{len(self.drafts) + 1}"
            draft = {
                "id": draft_id,
                "title": title,
                "owner": user.name,
                "tenant": user.tenant,
                "status": "draft",
            }
            self.drafts[draft_id] = draft
            self.create_keys[(user.name, key)] = (title, draft_id)
            return 201, draft.copy()

    def read_draft(self, user: User, draft_id: str) -> tuple[int, dict[str, str]]:
        with self.lock:
            draft = self.drafts.get(draft_id)
            if draft is None:
                return 404, {"error": "not found"}
            if draft["owner"] != user.name or draft["tenant"] != user.tenant:
                return 403, {"error": "forbidden"}
            return 200, draft.copy()

    def submit_draft(self, user: User, draft_id: str, key: str) -> tuple[int, dict[str, str]]:
        if not key or len(key) > 100:
            return 400, {"error": "idempotency key required"}
        with self.lock:
            draft = self.drafts.get(draft_id)
            if draft is None:
                return 404, {"error": "not found"}
            if draft["owner"] != user.name or draft["tenant"] != user.tenant:
                return 403, {"error": "forbidden"}
            prior_key = self.submit_keys.get((user.name, draft_id))
            if prior_key is not None:
                if prior_key != key:
                    return 409, {"error": "already submitted"}
                return 200, draft.copy()
            if draft["status"] != "draft":
                return 409, {"error": "wrong state"}
            draft["status"] = "submitted"
            self.submit_keys[(user.name, draft_id)] = key
            return 200, draft.copy()

    def credit_state(self, user: User) -> dict[str, object]:
        with self.lock:
            return {
                "user": user.name,
                "tenant": user.tenant,
                "balance": self.balances[user.name],
                "promo_claimed": user.name in self.claimed_promos,
            }

    def claim_credit(self, user: User, code: object, request_key: object, *, vulnerable: bool) -> tuple[int, dict[str, object]]:
        if code != "WELCOME25" or not isinstance(request_key, str) or not (1 <= len(request_key) <= 100):
            return 400, {"error": "valid promo code and request key required"}
        with self.lock:
            if vulnerable:
                # Deliberate flaw: a fresh caller-controlled request key becomes
                # an additional grant even after the one-time entitlement was used.
                key = (user.name, request_key)
                if key in self.weak_claim_keys:
                    return 200, self.credit_state(user)
                self.weak_claim_keys.add(key)
            else:
                if user.name in self.claimed_promos:
                    return 409, {"error": "promo already claimed", "balance": self.balances[user.name]}
                self.claimed_promos.add(user.name)
            self.balances[user.name] += self.credit_amount
            result = self.credit_state(user)
            result["credited"] = self.credit_amount
            return 201, result

    def reset_credit(self, username: str) -> tuple[int, dict[str, object]]:
        """Fixture-only cleanup after a controlled proof; the server is loopback-only."""
        user = self.users.get(username)
        if user is None:
            return 404, {"error": "unknown fixture user"}
        with self.lock:
            prior_balance = self.balances[username]
            self.balances[username] = 0
            self.claimed_promos.discard(username)
            self.weak_claim_keys = {item for item in self.weak_claim_keys if item[0] != username}
            return 200, {"user": username, "previous_balance": prior_balance, "balance": 0, "promo_claimed": False}


@dataclass(frozen=True)
class LocalTarget:
    base_url: str
    state: LocalTargetState

    @property
    def credentials(self) -> TargetCredentials:
        return self.state.credentials


def _handler_type(state: LocalTargetState) -> type[BaseHTTPRequestHandler]:
    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, _format: str, *args: object) -> None:
            pass

        def _send(self, status: int, payload: dict[str, object] | list[dict[str, str]]) -> None:
            body = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(body)

        def _body(self) -> dict[str, object] | None:
            if self.headers.get_content_type() != "application/json":
                return None
            try:
                length = int(self.headers.get("Content-Length", "0"))
                if length < 1 or length > 4096:
                    return None
                payload = json.loads(self.rfile.read(length))
                return payload if isinstance(payload, dict) else None
            except (ValueError, json.JSONDecodeError):
                return None

        def _user(self) -> User | None:
            return state.authenticate(self.headers.get("Authorization"))

        def do_GET(self) -> None:  # noqa: N802 - BaseHTTPRequestHandler API
            path = urlsplit(self.path).path
            if path == "/health":
                self._send(200, {"status": "ok"})
                return
            user = self._user()
            if user is None:
                self._send(401, {"error": "authentication required"})
                return
            if path == "/api/me":
                self._send(200, {"user": user.name, "tenant": user.tenant})
                return
            if path == "/api/credits":
                self._send(200, state.credit_state(user))
                return
            if path == "/api/projects":
                projects = [p for p in state.projects.values() if p["tenant"] == user.tenant]
                self._send(200, projects)
                return
            match = re.fullmatch(r"/api/projects/([^/]+)(/vulnerable)?", path)
            if match:
                project = state.projects.get(match.group(1))
                if project is None:
                    self._send(404, {"error": "not found"})
                elif not match.group(2) and project["tenant"] != user.tenant:
                    self._send(403, {"error": "forbidden"})
                else:
                    # The /vulnerable variant deliberately omits tenant binding.
                    self._send(200, project)
                return
            match = re.fullmatch(r"/api/drafts/([^/]+)", path)
            if match:
                status, payload = state.read_draft(user, match.group(1))
                self._send(status, payload)
                return
            self._send(404, {"error": "not found"})

        def do_POST(self) -> None:  # noqa: N802 - BaseHTTPRequestHandler API
            path = urlsplit(self.path).path
            payload = self._body()
            if payload is None:
                self._send(400, {"error": "JSON body required"})
                return
            if path == "/login":
                username, password = payload.get("username"), payload.get("password")
                if not isinstance(username, str) or not isinstance(password, str):
                    self._send(400, {"error": "username and password required"})
                    return
                token = state.login(username, password)
                if token is None:
                    self._send(401, {"error": "invalid credentials"})
                    return
                user = state.users[username]
                self._send(200, {"access_token": token, "token_type": "Bearer", "user": username, "tenant": user.tenant})
                return
            if path == "/__test__/reset-credits":
                supplied = self.headers.get("X-Local-Test-Control", "")
                if not secrets.compare_digest(supplied, state.cleanup_token):
                    self._send(403, {"error": "fixture control required"})
                    return
                username = payload.get("username")
                if not isinstance(username, str):
                    self._send(400, {"error": "fixture username required"})
                    return
                status, result = state.reset_credit(username)
                self._send(status, result)
                return
            user = self._user()
            if user is None:
                self._send(401, {"error": "authentication required"})
                return
            if path == "/api/drafts":
                title, key = payload.get("title"), self.headers.get("Idempotency-Key", "")
                if not isinstance(title, str):
                    self._send(400, {"error": "title required"})
                    return
                status, result = state.create_draft(user, title, key)
                self._send(status, result)
                return
            if path in {"/api/credits/claim", "/api/credits/claim/vulnerable"}:
                status, result = state.claim_credit(
                    user, payload.get("code"), payload.get("request_key"),
                    vulnerable=path.endswith("/vulnerable"),
                )
                self._send(status, result)
                return
            match = re.fullmatch(r"/api/drafts/([^/]+)/submit", path)
            if match:
                status, result = state.submit_draft(user, match.group(1), self.headers.get("Idempotency-Key", ""))
                self._send(status, result)
                return
            self._send(404, {"error": "not found"})

    return Handler


@contextmanager
def start_test_server() -> Iterator[LocalTarget]:
    """Start a fresh target on an ephemeral 127.0.0.1 port, then shut it down."""

    state = LocalTargetState()
    server = ThreadingHTTPServer(("127.0.0.1", 0), _handler_type(state))
    server.daemon_threads = True
    thread = Thread(target=server.serve_forever, name="local-pentest-target", daemon=True)
    thread.start()
    try:
        yield LocalTarget(f"http://127.0.0.1:{server.server_port}", state)
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=3)
