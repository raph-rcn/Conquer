"""Loopback stored-XSS fixture with an authenticated, same-origin canary effect."""

from __future__ import annotations

import html
import json
import secrets
from contextlib import contextmanager
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from threading import RLock, Thread
from typing import Iterator
from urllib.parse import parse_qs, urlsplit


@dataclass(frozen=True, slots=True)
class BrowserCredentials:
    alice_password: str = field(default_factory=lambda: secrets.token_urlsafe(18), repr=False)
    bob_password: str = field(default_factory=lambda: secrets.token_urlsafe(18), repr=False)


@dataclass(frozen=True, slots=True)
class BrowserExchange:
    method: str
    path: str
    request_headers: tuple[tuple[str, str], ...]
    request_body: bytes
    status: int
    response_headers: tuple[tuple[str, str], ...]
    response_body: bytes

    def artifact_bytes(self) -> bytes:
        import base64

        return json.dumps(
            {
                "method": self.method,
                "path": self.path,
                "request_headers": self.request_headers,
                "request_body_b64": base64.b64encode(self.request_body).decode(),
                "status": self.status,
                "response_headers": self.response_headers,
                "response_body_b64": base64.b64encode(self.response_body).decode(),
            },
            sort_keys=True,
        ).encode()


class BrowserTargetState:
    def __init__(self) -> None:
        self.credentials = BrowserCredentials()
        self.sessions: dict[str, str] = {}
        self.csrf_tokens: dict[str, str] = {}
        self.messages: dict[str, dict[str, str]] = {}
        self.callbacks: list[dict[str, str]] = []
        self.traffic: list[BrowserExchange] = []
        self.lock = RLock()
        self._next_message = 1
        self.disable_vulnerable_render = False
        self.force_callback_on_safe_view = False
        self.require_csrf_for_messages = False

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
            self.csrf_tokens[token] = secrets.token_urlsafe(24)
        return token

    @staticmethod
    def session_token(authorization: str | None, cookie: str | None) -> str | None:
        token = None
        if authorization and authorization.startswith("Bearer "):
            token = authorization.removeprefix("Bearer ")
        if token is None and cookie:
            for part in cookie.split(";"):
                name, _, value = part.strip().partition("=")
                if name == "session":
                    token = value
                    break
        return token

    def identity(self, authorization: str | None, cookie: str | None) -> str | None:
        with self.lock:
            return self.sessions.get(self.session_token(authorization, cookie) or "")

    def csrf_for(self, authorization: str | None, cookie: str | None) -> str | None:
        with self.lock:
            return self.csrf_tokens.get(self.session_token(authorization, cookie) or "")

    def add_message(self, sender: str, recipient: str, body: str) -> str:
        with self.lock:
            message_id = f"msg-{self._next_message}"
            self._next_message += 1
            self.messages[message_id] = {"id": message_id, "sender": sender, "recipient": recipient, "body": body}
            return message_id

    def remove_message(self, sender: str, message_id: str) -> bool:
        with self.lock:
            message = self.messages.get(message_id)
            if message is None or message["sender"] != sender:
                return False
            del self.messages[message_id]
            return True

    def inbox(self, recipient: str) -> list[dict[str, str]]:
        with self.lock:
            return [message.copy() for message in self.messages.values() if message["recipient"] == recipient]

    def record_callback(self, nonce: str, viewer: str) -> None:
        with self.lock:
            self.callbacks.append({"nonce": nonce, "viewer": viewer})

    def callbacks_for(self, nonce: str) -> tuple[dict[str, str], ...]:
        with self.lock:
            return tuple(callback.copy() for callback in self.callbacks if callback["nonce"] == nonce)

    def traffic_since(self, index: int) -> tuple[BrowserExchange, ...]:
        with self.lock:
            return tuple(self.traffic[index:])


@dataclass(frozen=True, slots=True)
class LocalBrowserTarget:
    base_url: str
    state: BrowserTargetState

    @property
    def credentials(self) -> BrowserCredentials:
        return self.state.credentials


def _handler_type(state: BrowserTargetState) -> type[BaseHTTPRequestHandler]:
    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, _format: str, *args: object) -> None:
            pass

        def _send(
            self, status: int, body: bytes, content_type: str,
            *, extra_headers: tuple[tuple[str, str], ...] = (),
        ) -> None:
            headers = (
                ("Content-Type", content_type),
                ("Content-Length", str(len(body))),
                ("Cache-Control", "no-store"),
            ) + extra_headers
            self.send_response(status)
            for name, value in headers:
                self.send_header(name, value)
            self.end_headers()
            self.wfile.write(body)
            exchange = BrowserExchange(
                self.command, self.path, tuple(self.headers.items()),
                getattr(self, "_request_body", b""), status, headers, body,
            )
            with state.lock:
                state.traffic.append(exchange)

        def _json(self, status: int, payload: dict[str, object], *, headers: tuple[tuple[str, str], ...] = ()) -> None:
            self._send(status, json.dumps(payload, sort_keys=True).encode(), "application/json", extra_headers=headers)

        def _user(self) -> str | None:
            return state.identity(self.headers.get("Authorization"), self.headers.get("Cookie"))

        def do_POST(self) -> None:  # noqa: N802 - standard library handler API
            path = urlsplit(self.path).path
            try:
                size = int(self.headers.get("Content-Length", "0"))
                if size < 1 or size > 4096:
                    raise ValueError("bad size")
                body = self.rfile.read(size)
                self._request_body = body
            except ValueError:
                self._json(400, {"error": "invalid body"})
                return
            if path == "/login":
                if self.headers.get_content_type() == "application/json":
                    try:
                        payload = json.loads(body)
                    except json.JSONDecodeError:
                        self._json(400, {"error": "invalid JSON"})
                        return
                elif self.headers.get_content_type() == "application/x-www-form-urlencoded":
                    fields = parse_qs(body.decode(errors="replace"))
                    payload = {key: values[0] for key, values in fields.items() if values}
                else:
                    self._json(400, {"error": "unsupported login body"})
                    return
                if not isinstance(payload, dict) or not isinstance(payload.get("username"), str) or not isinstance(payload.get("password"), str):
                    self._json(400, {"error": "credentials required"})
                    return
                token = state.login(payload["username"], payload["password"])
                if token is None:
                    self._json(401, {"error": "invalid credentials"})
                    return
                cookie = ("Set-Cookie", f"session={token}; HttpOnly; SameSite=Lax; Path=/")
                if self.headers.get_content_type() == "application/x-www-form-urlencoded":
                    next_path = payload.get("next", "/inbox")
                    if next_path not in {"/inbox", "/inbox/safe"}:
                        next_path = "/inbox"
                    self._send(303, b"", "text/plain", extra_headers=(cookie, ("Location", next_path)))
                else:
                    result = {"access_token": token, "token_type": "Bearer", "user": payload["username"]}
                    if state.require_csrf_for_messages:
                        result["csrf_token"] = state.csrf_tokens[token]
                    self._json(200, result, headers=(cookie,))
                return
            if path == "/api/messages":
                user = self._user()
                if user != "bob":
                    self._json(403, {"error": "sender not authorized"})
                    return
                if state.require_csrf_for_messages and self.headers.get("X-CSRF-Token") != state.csrf_for(
                    self.headers.get("Authorization"), self.headers.get("Cookie"),
                ):
                    self._json(403, {"error": "CSRF token required"})
                    return
                if self.headers.get_content_type() != "application/json":
                    self._json(400, {"error": "JSON required"})
                    return
                try:
                    payload = json.loads(body)
                except json.JSONDecodeError:
                    self._json(400, {"error": "invalid JSON"})
                    return
                if not isinstance(payload, dict) or payload.get("recipient") != "alice" or not isinstance(payload.get("body"), str):
                    self._json(400, {"error": "recipient and body required"})
                    return
                if not 1 <= len(payload["body"]) <= 512:
                    self._json(400, {"error": "body length invalid"})
                    return
                message_id = state.add_message(user, "alice", payload["body"])
                self._json(201, {"id": message_id, "sender": user, "recipient": "alice"})
                return
            self._json(404, {"error": "not found"})

        def do_DELETE(self) -> None:  # noqa: N802 - standard library handler API
            path = urlsplit(self.path).path
            user = self._user()
            if user is None:
                self._json(401, {"error": "authentication required"})
                return
            if path.startswith("/api/messages/"):
                if state.require_csrf_for_messages and self.headers.get("X-CSRF-Token") != state.csrf_for(
                    self.headers.get("Authorization"), self.headers.get("Cookie"),
                ):
                    self._json(403, {"error": "CSRF token required"})
                    return
                message_id = path.removeprefix("/api/messages/")
                if state.remove_message(user, message_id):
                    self._json(200, {"deleted": message_id})
                else:
                    self._json(404, {"error": "not found"})
                return
            self._json(404, {"error": "not found"})

        def do_GET(self) -> None:  # noqa: N802 - standard library handler API
            parsed = urlsplit(self.path)
            if parsed.path == "/health":
                self._json(200, {"status": "ok"})
                return
            if parsed.path == "/browser-login":
                fields = parse_qs(parsed.query)
                persona = fields.get("persona", [""])[0]
                next_path = fields.get("next", [""])[0]
                if persona != "alice" or next_path not in {"/inbox", "/inbox/safe"}:
                    self._json(400, {"error": "controlled browser login only"})
                    return
                page = (
                    '<!doctype html><meta charset="utf-8"><form id="login" method="post" action="/login">'
                    '<input name="username" type="hidden" value="alice">'
                    f'<input name="password" type="hidden" value="{html.escape(state.credentials.alice_password, quote=True)}">'
                    f'<input name="next" type="hidden" value="{html.escape(next_path, quote=True)}">'
                    '</form><script>document.getElementById("login").submit()</script>'
                )
                self._send(200, page.encode(), "text/html; charset=utf-8")
                return
            user = self._user()
            if user is None:
                self._json(401, {"error": "authentication required"})
                return
            if parsed.path == "/api/me":
                self._json(200, {"user": user, "tenant": "tenant-a" if user == "alice" else "tenant-b"})
                return
            if parsed.path == "/__canary":
                nonce = parse_qs(parsed.query).get("nonce", [""])[0]
                if not nonce or len(nonce) > 80:
                    self._json(400, {"error": "nonce required"})
                    return
                state.record_callback(nonce, user)
                self._json(200, {"received": nonce, "viewer": user})
                return
            if parsed.path in {"/inbox", "/inbox/safe"}:
                messages = state.inbox(user)
                safe = parsed.path.endswith("/safe") or state.disable_vulnerable_render
                items = []
                for message in messages:
                    content = html.escape(message["body"], quote=True) if safe else message["body"]
                    items.append(
                        f'<article data-message-id="{html.escape(message["id"], quote=True)}">'
                        f'<div class="message">{content}</div></article>'
                    )
                page = (
                    '<!doctype html><meta charset="utf-8"><title>Inbox</title>'
                    f'<span id="viewer" data-user="{html.escape(user, quote=True)}">'
                    f'{html.escape(user)}</span>' + "".join(items)
                )
                self._send(200, page.encode(), "text/html; charset=utf-8")
                if safe and state.force_callback_on_safe_view:
                    for message in messages:
                        nonce = message["body"].split("nonce=", 1)[-1].split("'", 1)[0]
                        state.record_callback(nonce, user)
                return
            self._json(404, {"error": "not found"})

    return Handler


@contextmanager
def start_browser_target() -> Iterator[LocalBrowserTarget]:
    state = BrowserTargetState()
    server = ThreadingHTTPServer(("127.0.0.1", 0), _handler_type(state))
    server.daemon_threads = True
    thread = Thread(target=server.serve_forever, name="local-browser-target", daemon=True)
    thread.start()
    try:
        yield LocalBrowserTarget(f"http://127.0.0.1:{server.server_port}", state)
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=3)
