"""Disposable two-persona form login fixture with one-use CSRF preflight."""

from __future__ import annotations

from contextlib import contextmanager
from dataclasses import dataclass, field
from enum import StrEnum
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import random
import secrets
from threading import RLock, Thread
from typing import Iterator
from urllib.parse import parse_qs, urlsplit

from .form_login import FormLoginRecipe


class FormReadBehavior(StrEnum):
    NORMAL = "NORMAL"
    EXPIRE_ONCE = "EXPIRE_ONCE"
    FORBIDDEN = "FORBIDDEN"
    RATE_LIMITED = "RATE_LIMITED"


@dataclass(frozen=True, slots=True)
class FormCase:
    namespace: str
    owner_tenant: str
    peer_tenant: str
    owner_password: str = field(repr=False)
    peer_password: str = field(repr=False)
    username_field: str = "account_name"
    password_field: str = "passphrase"
    csrf_field: str = "flow_token"
    preflight_cookie_name: str = "flow"
    session_cookie_name: str = "site_session"
    require_preflight: bool = True
    root_login: bool = False
    false_identity: bool = False
    read_behavior: FormReadBehavior = FormReadBehavior.NORMAL
    advertise_html: bool = False

    @classmethod
    def fresh(
        cls, seed: int, *, require_preflight: bool = True,
        root_login: bool = False,
        false_identity: bool = False,
        read_behavior: FormReadBehavior = FormReadBehavior.NORMAL,
        advertise_html: bool = False,
    ) -> FormCase:
        rng = random.Random(seed)
        part = lambda: f"{rng.getrandbits(48):012x}"
        return cls(
            part(), "org-" + part(), "org-" + part(),
            "owner-" + part() + part(), "peer-" + part() + part(),
            require_preflight=require_preflight, root_login=root_login,
            false_identity=false_identity,
            read_behavior=read_behavior,
            advertise_html=advertise_html,
        )


@dataclass(frozen=True, slots=True)
class FormAccess:
    base_url: str
    owner_tenant: str
    peer_tenant: str
    owner_password: str = field(repr=False)
    peer_password: str = field(repr=False)
    recipe: FormLoginRecipe
    login_url: str
    identity_url: str


@dataclass(frozen=True, slots=True)
class FormRequest:
    method: str
    path: str
    status: int
    persona: str | None


class FormState:
    def __init__(self, case: FormCase) -> None:
        self.case = case
        self.lock = RLock()
        self.pending: dict[str, str] = {}
        self.sessions: dict[str, str] = {}
        self.issued_csrf: list[str] = []
        self.requests: list[FormRequest] = []
        self.child_reads = 0
        self.login_successes = 0

    @property
    def preflight_path(self) -> str:
        return f"/auth/{self.case.namespace}/sign-in"

    @property
    def login_path(self) -> str:
        return "/login" if self.case.root_login else f"/auth/{self.case.namespace}/session"

    def issue_preflight(self) -> tuple[str, str]:
        cookie, token = secrets.token_urlsafe(24), secrets.token_urlsafe(24)
        with self.lock:
            self.pending[cookie] = token
            self.issued_csrf.append(token)
        return cookie, token

    def login(self, values: dict[str, list[str]], preflight_cookie: str | None) -> str | None:
        case = self.case
        expected = {case.username_field, case.password_field}
        if case.require_preflight:
            expected.add(case.csrf_field)
        if set(values) != expected or any(len(items) != 1 for items in values.values()):
            return None
        persona = values[case.username_field][0]
        password = values[case.password_field][0]
        if persona not in {"alice", "bob"}:
            return None
        actual = case.owner_password if persona == "alice" else case.peer_password
        if not secrets.compare_digest(password, actual):
            return None
        with self.lock:
            if case.require_preflight:
                supplied = values[case.csrf_field][0]
                expected_token = self.pending.pop(preflight_cookie or "", None)
                if expected_token is None or not secrets.compare_digest(supplied, expected_token):
                    return None
            elif preflight_cookie is not None:
                return None
            session = secrets.token_urlsafe(32)
            self.sessions[session] = persona
            self.login_successes += 1
        return session

    def persona(self, cookie: str | None) -> str | None:
        with self.lock:
            return self.sessions.get(cookie or "")


@dataclass(frozen=True, slots=True)
class FormTarget:
    access: FormAccess
    state: FormState = field(repr=False)


def _handler_type(state: FormState) -> type[BaseHTTPRequestHandler]:
    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, _format: str, *args: object) -> None:
            pass

        def _send(
            self, status: int, body: bytes, *, kind: str = "application/json",
            persona: str | None = None, cookie: tuple[str, str] | None = None,
        ) -> None:
            with state.lock:
                state.requests.append(FormRequest(
                    self.command, urlsplit(self.path).path, status, persona,
                ))
            self.send_response(status)
            self.send_header("Content-Type", kind)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            if cookie:
                self.send_header(
                    "Set-Cookie", f"{cookie[0]}={cookie[1]}; Path=/; HttpOnly; SameSite=Lax",
                )
            self.end_headers()
            self.wfile.write(body)

        def _json(self, status: int, data: object, **kwargs: object) -> None:
            self._send(status, json.dumps(data, sort_keys=True, separators=(",", ":")).encode(),
                       **kwargs)

        def _cookie(self, name: str) -> str | None:
            values = self.headers.get_all("Cookie") or []
            if len(values) != 1:
                return None
            parts = [part.strip() for part in values[0].split(";")]
            if len(parts) != 1:
                return None
            key, separator, value = parts[0].partition("=")
            return value if key == name and separator == "=" else None

        def do_GET(self) -> None:  # noqa: N802
            parsed = urlsplit(self.path)
            if parsed.query:
                self._json(404, {"error": "not found"})
                return
            if state.case.require_preflight and parsed.path == state.preflight_path:
                cookie, token = state.issue_preflight()
                body = (
                    f"<!doctype html><form method='post'><input type='hidden' "
                    f"name='{state.case.csrf_field}' value='{token}'></form>"
                ).encode()
                self._send(200, body, kind="text/html; charset=utf-8",
                           cookie=(state.case.preflight_cookie_name, cookie))
                return
            persona = state.persona(self._cookie(state.case.session_cookie_name))
            if persona is None:
                self._json(401, {"error": "authentication required"})
                return
            tenant = state.case.owner_tenant if persona == "alice" else state.case.peer_tenant
            if parsed.path == "/api/me":
                reported = "alice" if persona == "bob" and state.case.false_identity else persona
                reported_tenant = (
                    state.case.owner_tenant if persona == "bob" and state.case.false_identity
                    else tenant
                )
                self._json(200, {"user": reported, "tenant": reported_tenant,
                                 "links": {"home": "/api/home"}}, persona=persona)
                return
            if state.case.advertise_html and parsed.path == "/home":
                with state.lock:
                    state.child_reads += 1
                    read_count = state.child_reads
                if (state.case.read_behavior is FormReadBehavior.EXPIRE_ONCE
                        and read_count == 1):
                    self._json(401, {"error": "session expired"}, persona=persona)
                    return
                self._send(200, b'<html><script src="/static/app.js"></script></html>',
                           kind="text/html; charset=utf-8", persona=persona)
                return
            if state.case.advertise_html and parsed.path == "/static/app.js":
                self._send(200, b'const route = "/api/home";',
                           kind="application/javascript", persona=persona)
                return
            if parsed.path == "/api/home":
                with state.lock:
                    state.child_reads += 1
                    read_count = state.child_reads
                if persona == "bob" and state.case.read_behavior is FormReadBehavior.EXPIRE_ONCE and read_count == 1:
                    self._json(401, {"error": "session expired"}, persona=persona)
                    return
                if state.case.read_behavior is FormReadBehavior.FORBIDDEN:
                    self._json(403, {"error": "forbidden"}, persona=persona)
                    return
                if state.case.read_behavior is FormReadBehavior.RATE_LIMITED:
                    self._json(429, {"error": "rate limited"}, persona=persona)
                    return
                self._json(200, {"user": persona, "tenant": tenant, "links": {}}, persona=persona)
                return
            self._json(404, {"error": "not found"}, persona=persona)

        def do_POST(self) -> None:  # noqa: N802
            if urlsplit(self.path).path != state.login_path or urlsplit(self.path).query:
                self._json(404, {"error": "not found"})
                return
            if self.headers.get_content_type() != "application/x-www-form-urlencoded":
                self._json(400, {"error": "form required"})
                return
            try:
                size = int(self.headers.get("Content-Length", "0"))
                if not 1 <= size <= 4096:
                    raise ValueError("bad size")
                values = parse_qs(self.rfile.read(size).decode("ascii"), keep_blank_values=True)
            except (ValueError, UnicodeDecodeError):
                self._json(400, {"error": "invalid form"})
                return
            session = state.login(values, self._cookie(state.case.preflight_cookie_name))
            if session is None:
                self._json(403, {"error": "form credentials or CSRF denied"})
                return
            self._json(200, {"status": "created"}, cookie=(state.case.session_cookie_name, session))

    return Handler


@contextmanager
def start_form_target(case: FormCase) -> Iterator[FormTarget]:
    state = FormState(case)
    server = ThreadingHTTPServer(("127.0.0.1", 0), _handler_type(state))
    server.daemon_threads = True
    thread = Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        base = f"http://127.0.0.1:{server.server_port}"
        yield FormTarget(FormAccess(
            base, case.owner_tenant, case.peer_tenant,
            case.owner_password, case.peer_password,
            FormLoginRecipe(
                case.username_field, case.password_field, case.session_cookie_name,
                preflight_url=base + state.preflight_path if case.require_preflight else None,
                csrf_input_name=case.csrf_field if case.require_preflight else None,
                csrf_form_field=case.csrf_field if case.require_preflight else None,
                preflight_cookie_name=case.preflight_cookie_name if case.require_preflight else None,
            ),
            base + state.login_path, base + "/api/me",
        ), state)
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=3)
