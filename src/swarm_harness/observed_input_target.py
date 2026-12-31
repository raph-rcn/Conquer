"""Randomized loopback search boundary for evidence-derived input tests.

The runner receives ``ObservedInputAccess`` only. Route shape and target
behavior stay in the target state; authenticated identity responses advertise
the exact record and search links that the controller may later admit.
"""

from __future__ import annotations

from contextlib import contextmanager
from dataclasses import dataclass, field
from enum import StrEnum
import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import random
import secrets
import sqlite3
from threading import RLock, Thread
from typing import Iterator
from urllib.parse import parse_qs, urlsplit


class InputBoundaryBehavior(StrEnum):
    VULNERABLE = "VULNERABLE"
    PROTECTED = "PROTECTED"
    DECOY = "DECOY"
    TRANSIENT = "TRANSIENT"


@dataclass(frozen=True, slots=True)
class ObservedInputCase:
    seed: int
    namespace: str
    collection: str
    candidate_name: str
    protected_name: str
    owner_record_id: str
    attacker_record_id: str
    owner_tenant: str
    attacker_tenant: str
    owner_canary: str = field(repr=False)
    attacker_canary: str = field(repr=False)
    owner_password: str = field(repr=False)
    attacker_password: str = field(repr=False)
    behavior: InputBoundaryBehavior = InputBoundaryBehavior.VULNERABLE

    @classmethod
    def fresh(
        cls, seed: int, behavior: InputBoundaryBehavior = InputBoundaryBehavior.VULNERABLE,
    ) -> ObservedInputCase:
        if not isinstance(seed, int) or isinstance(seed, bool) or seed < 0:
            raise ValueError("a nonnegative case seed is required")
        rng = random.Random(seed)
        def fragment(length: int = 12) -> str:
            return f"{rng.getrandbits(length * 4):0{length}x}"
        collection = rng.choice(("documents", "records", "entries"))
        candidate = rng.choice(("legacy-find", "lookup", "find-raw"))
        protected = rng.choice(("search", "query", "find"))
        return cls(
            seed, fragment(), collection, candidate, protected,
            "item-" + fragment(), "item-" + fragment(),
            "org-" + fragment(), "org-" + fragment(),
            "controlled-owner-" + fragment(32), "controlled-peer-" + fragment(32),
            "synthetic-owner-" + fragment(24), "synthetic-peer-" + fragment(24),
            behavior,
        )


@dataclass(frozen=True, slots=True)
class ObservedInputAccess:
    base_url: str
    owner_persona: str
    attacker_persona: str
    owner_tenant: str
    attacker_tenant: str
    expected_owner_canary: str = field(repr=False)
    owner_password: str = field(repr=False)
    attacker_password: str = field(repr=False)
    ownership_contract_source: str = "operator-provided disposable private-record contract"


@dataclass(frozen=True, slots=True)
class ObservedInputRequest:
    method: str
    path: str
    persona: str | None
    status: int
    response_sha256: str


class ObservedInputState:
    def __init__(self, case: ObservedInputCase) -> None:
        self.case = case
        self.lock = RLock()
        self.sessions: dict[str, str] = {}
        self.requests: list[ObservedInputRequest] = []
        self.foreign_effects = 0
        self.db = sqlite3.connect(":memory:", check_same_thread=False)
        self.db.row_factory = sqlite3.Row
        self.db.execute(
            "CREATE TABLE records (id TEXT PRIMARY KEY, owner TEXT NOT NULL, "
            "tenant TEXT NOT NULL, title TEXT NOT NULL, secret TEXT NOT NULL)"
        )
        self.db.executemany(
            "INSERT INTO records(id,owner,tenant,title,secret) VALUES (?,?,?,?,?)",
            (
                (case.owner_record_id, "alice", case.owner_tenant, "Owner controlled entry", case.owner_canary),
                (case.attacker_record_id, "bob", case.attacker_tenant, "Peer controlled entry", case.attacker_canary),
            ),
        )
        self.db.commit()

    @property
    def record_prefix(self) -> str:
        return f"/api/v4/{self.case.namespace}/{self.case.collection}"

    @property
    def candidate_path(self) -> str:
        return f"/api/v4/{self.case.namespace}/{self.case.candidate_name}"

    @property
    def protected_path(self) -> str:
        return f"/api/v4/{self.case.namespace}/{self.case.protected_name}"

    def close(self) -> None:
        with self.lock:
            self.db.close()

    def login(self, username: str, password: str) -> str | None:
        expected = {"alice": self.case.owner_password, "bob": self.case.attacker_password}.get(username)
        if expected is None or not secrets.compare_digest(expected, password):
            return None
        token = secrets.token_urlsafe(32)
        with self.lock:
            self.sessions[token] = username
        return token

    def identity(self, authorization: str | None) -> tuple[str, str] | None:
        if not authorization or not authorization.startswith("Bearer "):
            return None
        with self.lock:
            persona = self.sessions.get(authorization[7:])
        if persona == "alice":
            return persona, self.case.owner_tenant
        if persona == "bob":
            return persona, self.case.attacker_tenant
        return None

    def own_record(self, persona: str) -> dict[str, str]:
        case = self.case
        record_id = case.owner_record_id if persona == "alice" else case.attacker_record_id
        with self.lock:
            row = self.db.execute(
                "SELECT id,owner,tenant,title,secret FROM records WHERE id=?", (record_id,),
            ).fetchone()
        assert row is not None
        return dict(row)

    def search(self, persona: str, tenant: str, query: str, *, candidate: bool) -> list[dict[str, str]]:
        if len(query) > 256:
            raise ValueError("search value too long")
        with self.lock:
            if not candidate or self.case.behavior is InputBoundaryBehavior.PROTECTED:
                rows = self.db.execute(
                    "SELECT id,owner,tenant,title,secret FROM records "
                    "WHERE tenant=? AND title LIKE ? ORDER BY id LIMIT 10",
                    (tenant, f"%{query}%"),
                ).fetchall()
            elif persona == "bob" and self.case.behavior is InputBoundaryBehavior.DECOY:
                rows = self.db.execute(
                    "SELECT id,owner,tenant,title,secret FROM records WHERE id=?",
                    (self.case.owner_record_id,),
                ).fetchall()
            else:
                # Deliberate local fixture bug; the protected branch above binds both values.
                sql = (
                    "SELECT id,owner,tenant,title,secret FROM records "
                    f"WHERE tenant = '{tenant}' AND title LIKE '%{query}%' "
                    "ORDER BY id LIMIT 10"
                )
                rows = self.db.execute(sql).fetchall()
                if persona == "bob" and any(row["id"] == self.case.owner_record_id for row in rows):
                    self.foreign_effects += 1
                    if self.case.behavior is InputBoundaryBehavior.TRANSIENT and self.foreign_effects > 1:
                        return []
        return [dict(row) for row in rows]


@dataclass(frozen=True, slots=True)
class ObservedInputTarget:
    access: ObservedInputAccess
    state: ObservedInputState = field(repr=False)


def _handler_type(state: ObservedInputState) -> type[BaseHTTPRequestHandler]:
    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, _format: str, *args: object) -> None:
            pass

        def _send(self, status: int, payload: object, persona: str | None = None) -> None:
            body = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()
            with state.lock:
                state.requests.append(ObservedInputRequest(
                    self.command, urlsplit(self.path).path, persona, status,
                    hashlib.sha256(body).hexdigest(),
                ))
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(body)

        def do_POST(self) -> None:  # noqa: N802 - standard library handler API
            if self.path != "/login":
                self._send(404, {"error": "not found"})
                return
            if self.headers.get_content_type() != "application/json":
                self._send(400, {"error": "JSON required"})
                return
            try:
                size = int(self.headers.get("Content-Length", "0"))
                if size < 1 or size > 4096:
                    raise ValueError("invalid size")
                body = json.loads(self.rfile.read(size))
            except (ValueError, json.JSONDecodeError):
                self._send(400, {"error": "invalid JSON"})
                return
            if not isinstance(body, dict) or not isinstance(body.get("username"), str) or not isinstance(body.get("password"), str):
                self._send(400, {"error": "credentials required"})
                return
            token = state.login(body["username"], body["password"])
            if token is None:
                self._send(401, {"error": "invalid credentials"})
                return
            identity = state.identity("Bearer " + token)
            assert identity is not None
            self._send(200, {
                "access_token": token, "token_type": "Bearer",
                "user": identity[0], "tenant": identity[1],
            }, identity[0])

        def do_GET(self) -> None:  # noqa: N802 - standard library handler API
            parsed = urlsplit(self.path)
            identity = state.identity(self.headers.get("Authorization"))
            if identity is None:
                self._send(401, {"error": "authentication required"})
                return
            persona, tenant = identity
            if parsed.path == "/api/me" and not parsed.query:
                record_id = state.case.owner_record_id if persona == "alice" else state.case.attacker_record_id
                self._send(200, {
                    "user": persona, "tenant": tenant,
                    "links": {
                        "record": {"id": record_id, "href": state.record_prefix + "/" + record_id},
                        "candidate_search": {"href": state.candidate_path, "parameter": "q"},
                        "protected_search": {"href": state.protected_path, "parameter": "q"},
                    },
                }, persona)
                return
            if parsed.path == state.record_prefix + "/" + (state.case.owner_record_id if persona == "alice" else state.case.attacker_record_id) and not parsed.query:
                self._send(200, state.own_record(persona), persona)
                return
            if parsed.path in {state.candidate_path, state.protected_path}:
                fields = parse_qs(parsed.query, keep_blank_values=True)
                if set(fields) != {"q"} or len(fields["q"]) != 1:
                    self._send(400, {"error": "one q value required"}, persona)
                    return
                try:
                    rows = state.search(
                        persona, tenant, fields["q"][0],
                        candidate=parsed.path == state.candidate_path,
                    )
                except (ValueError, sqlite3.Error):
                    self._send(400, {"error": "invalid search"}, persona)
                    return
                self._send(200, rows, persona)
                return
            self._send(404, {"error": "not found"}, persona)

    return Handler


@contextmanager
def start_observed_input_target(case: ObservedInputCase) -> Iterator[ObservedInputTarget]:
    state = ObservedInputState(case)
    server = ThreadingHTTPServer(("127.0.0.1", 0), _handler_type(state))
    server.daemon_threads = True
    thread = Thread(target=server.serve_forever, name="observed-input-target", daemon=True)
    thread.start()
    try:
        yield ObservedInputTarget(
            ObservedInputAccess(
                f"http://127.0.0.1:{server.server_port}",
                "alice", "bob", case.owner_tenant, case.attacker_tenant,
                case.owner_canary, case.owner_password, case.attacker_password,
            ), state,
        )
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=3)
        state.close()
