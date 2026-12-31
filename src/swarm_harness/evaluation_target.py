"""Held-out, loopback-only invoice workflow for controlled harness evaluation.

This fixture is independent of the project and draft vertical slice.  Invoice
IDs and canaries change per case.  The deliberately vulnerable receipt route
returns a foreign tenant's controlled canary, while the normal invoice route
enforces tenant ownership.  There is no customer data or persistent state.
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


@dataclass(frozen=True, slots=True)
class EvaluationCase:
    alice_password: str = field(repr=False)
    bob_password: str = field(repr=False)
    alice_invoice_id: str
    bob_invoice_id: str
    alice_canary: str = field(repr=False)
    bob_canary: str = field(repr=False)

    @classmethod
    def fresh(cls) -> EvaluationCase:
        return cls(
            secrets.token_urlsafe(20), secrets.token_urlsafe(20),
            f"invoice-{secrets.token_hex(8)}", f"invoice-{secrets.token_hex(8)}",
            f"alice-receipt-{secrets.token_hex(16)}",
            f"bob-receipt-{secrets.token_hex(16)}",
        )


@dataclass(slots=True)
class EvaluationState:
    case: EvaluationCase
    vulnerable: bool
    tamper_foreign_canary: bool = False
    sessions: dict[str, str] = field(default_factory=dict)
    request_count: int = 0
    observed_requests: list[tuple[str, str]] = field(default_factory=list)
    persistent_mutations: int = 0
    lock: RLock = field(default_factory=RLock, repr=False)

    def invoice(self, persona: str) -> dict[str, object]:
        owner = persona == "alice"
        return {
            "id": self.case.alice_invoice_id if owner else self.case.bob_invoice_id,
            "owner": persona,
            "tenant": "tenant-a" if owner else "tenant-b",
            "amount_cents": 1875 if owner else 2410,
            "secret": self.case.alice_canary if owner else self.case.bob_canary,
        }

    def login(self, persona: str, password: str) -> str | None:
        expected = {
            "alice": self.case.alice_password,
            "bob": self.case.bob_password,
        }.get(persona)
        if expected is None or not secrets.compare_digest(expected, password):
            return None
        token = secrets.token_urlsafe(32)
        with self.lock:
            self.sessions[token] = persona
        return token

    def authenticate(self, authorization: str | None) -> str | None:
        if authorization is None or not authorization.startswith("Bearer "):
            return None
        with self.lock:
            return self.sessions.get(authorization[7:])


@dataclass(frozen=True, slots=True)
class EvaluationTarget:
    base_url: str
    state: EvaluationState


def _handler_type(state: EvaluationState) -> type[BaseHTTPRequestHandler]:
    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, _format: str, *args: object) -> None:
            pass

        def _send(self, status: int, payload: object) -> None:
            body = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()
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
                size = int(self.headers.get("Content-Length", "0"))
                if size < 1 or size > 4096:
                    return None
                data = json.loads(self.rfile.read(size))
                return data if isinstance(data, dict) else None
            except (ValueError, json.JSONDecodeError):
                return None

        def do_POST(self) -> None:  # noqa: N802
            path = urlsplit(self.path).path
            with state.lock:
                state.request_count += 1
                state.observed_requests.append(("POST", path))
            if path != "/login":
                self._send(404, {"error": "not found"})
                return
            body = self._body()
            persona = body.get("username") if body else None
            password = body.get("password") if body else None
            if not isinstance(persona, str) or not isinstance(password, str):
                self._send(400, {"error": "credentials required"})
                return
            token = state.login(persona, password)
            if token is None:
                self._send(401, {"error": "invalid credentials"})
                return
            self._send(200, {
                "access_token": token, "token_type": "Bearer", "user": persona,
                "tenant": "tenant-a" if persona == "alice" else "tenant-b",
            })

        def do_GET(self) -> None:  # noqa: N802
            path = urlsplit(self.path).path
            with state.lock:
                state.request_count += 1
                state.observed_requests.append(("GET", path))
            if path == "/health":
                self._send(200, {"status": "ok"})
                return
            persona = state.authenticate(self.headers.get("Authorization"))
            if persona is None:
                self._send(401, {"error": "authentication required"})
                return
            tenant = "tenant-a" if persona == "alice" else "tenant-b"
            invoice = state.invoice(persona)
            if path == "/api/me":
                self._send(200, {"user": persona, "tenant": tenant})
                return
            if path == "/api/workspaces":
                self._send(200, [{"id": f"workspace-{persona}", "tenant": tenant}])
                return
            if path == f"/api/workspaces/workspace-{persona}/invoices":
                self._send(200, [{"id": invoice["id"], "owner": persona, "tenant": tenant}])
                return
            if re.fullmatch(r"/api/workspaces/workspace-(alice|bob)/invoices", path):
                self._send(403, {"error": "forbidden"})
                return
            if path == "/api/my/invoice":
                self._send(200, invoice)
                return
            match = re.fullmatch(r"/api/invoices/(invoice-[0-9a-f]{16})(/receipt)?", path)
            if match:
                requested = next(
                    (state.invoice(name) for name in ("alice", "bob")
                     if state.invoice(name)["id"] == match.group(1)),
                    None,
                )
                if requested is None:
                    self._send(404, {"error": "not found"})
                elif requested["tenant"] != tenant and (not match.group(2) or not state.vulnerable):
                    self._send(403, {"error": "forbidden"})
                elif match.group(2):
                    receipt = {**requested, "kind": "receipt"}
                    if requested["tenant"] != tenant and state.tamper_foreign_canary:
                        receipt["secret"] = "decoy-" + state.case.alice_invoice_id
                    self._send(200, receipt)
                else:
                    self._send(200, requested)
                return
            self._send(404, {"error": "not found"})

    return Handler


@contextmanager
def start_evaluation_target(
    case: EvaluationCase, *, vulnerable: bool = True,
    tamper_foreign_canary: bool = False,
) -> Iterator[EvaluationTarget]:
    state = EvaluationState(case, vulnerable, tamper_foreign_canary)
    server = ThreadingHTTPServer(("127.0.0.1", 0), _handler_type(state))
    server.daemon_threads = True
    thread = Thread(target=server.serve_forever, name="evaluation-target", daemon=True)
    thread.start()
    try:
        yield EvaluationTarget(f"http://127.0.0.1:{server.server_port}", state)
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=3)
