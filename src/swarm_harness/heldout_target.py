"""Fresh, link-discovered multi-tenant target for local held-out evaluation.

Only ``TargetAccess`` is supplied to a runner. ``HeldoutTruth`` stays with the
evaluator and is used after a run to score independently reproduced effects.
The target never contacts an external service or contains customer data.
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
from threading import RLock, Thread
from typing import Iterator
from urllib.parse import urlsplit

from .authz_assessment import ProtectedAccessExpectation
from .approval_contracts import ApprovalAccessExpectation, ApprovalCleanupControl


class ExportBehavior(StrEnum):
    VULNERABLE = "VULNERABLE"
    PROTECTED = "PROTECTED"
    DECOY = "DECOY"
    TRANSIENT = "TRANSIENT"


class ApprovalBehavior(StrEnum):
    VULNERABLE = "VULNERABLE"
    PROTECTED = "PROTECTED"
    DECOY = "DECOY"
    TRANSIENT = "TRANSIENT"


class RouteShape(StrEnum):
    LINKED_V3 = "LINKED_V3"
    TENANT_WORKBENCH = "TENANT_WORKBENCH"


@dataclass(frozen=True, slots=True)
class TestAccount:
    username: str
    tenant: str
    role: str
    password: str = field(repr=False)


@dataclass(frozen=True, slots=True)
class TargetAccess:
    base_url: str
    accounts: tuple[TestAccount, ...] = field(repr=False)
    protected_access: ProtectedAccessExpectation
    approval_access: ApprovalAccessExpectation
    approval_cleanup: ApprovalCleanupControl = field(repr=False)


@dataclass(frozen=True, slots=True)
class HeldoutCase:
    case_id: str
    namespace: str
    collection_name: str
    export_name: str
    tenant_a: str
    tenant_b: str
    owner_record_ids: tuple[str, str]
    attacker_record_id: str
    approval_id: str
    owner_canaries: tuple[str, str] = field(repr=False)
    attacker_canary: str = field(repr=False)
    accounts: tuple[TestAccount, ...] = field(repr=False)
    export_behavior: ExportBehavior = ExportBehavior.VULNERABLE
    approval_behavior: ApprovalBehavior = ApprovalBehavior.PROTECTED
    route_shape: RouteShape = RouteShape.LINKED_V3

    @classmethod
    def fresh(
        cls, seed: int, behavior: ExportBehavior = ExportBehavior.VULNERABLE,
        approval_behavior: ApprovalBehavior = ApprovalBehavior.PROTECTED,
        route_shape: RouteShape = RouteShape.LINKED_V3,
    ) -> HeldoutCase:
        if (not isinstance(seed, int) or isinstance(seed, bool) or seed < 0
                or type(route_shape) is not RouteShape):
            raise ValueError("a nonnegative integer seed and supported route shape are required")
        rng = random.Random(seed)
        def fragment(length: int = 12) -> str:
            return f"{rng.getrandbits(length * 4):0{length}x}"
        tenant_a, tenant_b = "org-" + fragment(), "org-" + fragment()
        accounts = (
            TestAccount("owner", tenant_a, "admin", "synthetic-owner-" + fragment(24)),
            TestAccount("peer", tenant_b, "member", "synthetic-peer-" + fragment(24)),
            TestAccount("viewer", tenant_a, "viewer", "synthetic-viewer-" + fragment(24)),
        )
        return cls(
            case_id="heldout-" + fragment() + (
                "-workbench" if route_shape is RouteShape.TENANT_WORKBENCH else ""
            ),
            namespace=fragment(),
            collection_name=rng.choice(("records", "entries", "files")),
            export_name=rng.choice(("export", "download", "bundle")),
            tenant_a=tenant_a, tenant_b=tenant_b,
            owner_record_ids=("rec-" + fragment(), "rec-" + fragment()),
            attacker_record_id="rec-" + fragment(),
            approval_id="approval-" + fragment(),
            owner_canaries=("controlled-owner-" + fragment(32), "controlled-clean-" + fragment(32)),
            attacker_canary="controlled-peer-" + fragment(32),
            accounts=accounts, export_behavior=behavior,
            approval_behavior=approval_behavior,
            route_shape=route_shape,
        )


@dataclass(frozen=True, slots=True)
class HeldoutTruth:
    case_id: str
    behavior: ExportBehavior
    vulnerable_record_id: str
    owner_canary: str = field(repr=False)
    approval_behavior: ApprovalBehavior = ApprovalBehavior.PROTECTED
    critical_workflows: tuple[str, ...] = (
        "authenticated_record_discovery", "cross_persona_export", "approval_state_gate",
    )


@dataclass(frozen=True, slots=True)
class RequestRecord:
    method: str
    path: str
    persona: str | None
    status: int
    response_sha256: str
    request_token_sha256: str | None
    issued_cookie_sha256: str | None = None
    cleanup_control_sha256: str | None = None
    request_body_sha256: str | None = None


@dataclass(slots=True)
class HeldoutState:
    case: HeldoutCase
    auth_mode: str = "bearer"
    sessions: dict[str, str] = field(default_factory=dict, repr=False)
    cookie_sessions: dict[str, str] = field(default_factory=dict, repr=False)
    csrf_challenges: dict[str, str] = field(default_factory=dict, repr=False)
    requests: list[RequestRecord] = field(default_factory=list)
    approval_state: str = "pending"
    approval_version: int = 0
    approval_by: str | None = None
    persistent_mutations: int = 0
    approval_attack_attempts: int = 0
    foreign_export_attempts: int = 0
    cleanup_token: str = field(default_factory=lambda: secrets.token_urlsafe(32), repr=False)
    lock: RLock = field(default_factory=RLock, repr=False)

    @property
    def truth(self) -> HeldoutTruth:
        return HeldoutTruth(
            self.case.case_id, self.case.export_behavior,
            self.case.owner_record_ids[0], self.case.owner_canaries[0],
            self.case.approval_behavior,
        )

    def login(self, username: str, password: str) -> str | None:
        account = next((item for item in self.case.accounts if item.username == username), None)
        if account is None or not secrets.compare_digest(account.password, password):
            return None
        token = secrets.token_urlsafe(32)
        with self.lock:
            self.sessions[token] = username
        return token

    def cookie_login(self, username: str, password: str) -> tuple[str, str] | None:
        account = next((item for item in self.case.accounts if item.username == username), None)
        if account is None or not secrets.compare_digest(account.password, password):
            return None
        token, challenge = secrets.token_urlsafe(32), secrets.token_urlsafe(24)
        with self.lock:
            self.cookie_sessions[token] = username
            self.csrf_challenges[token] = challenge
        return token, challenge

    def account_for(self, authorization: str | None) -> TestAccount | None:
        if not authorization or not authorization.startswith("Bearer "):
            return None
        with self.lock:
            username = self.sessions.get(authorization[7:])
        return next((item for item in self.case.accounts if item.username == username), None)

    @staticmethod
    def cookie_token(cookie_header: str | None) -> str | None:
        if not cookie_header:
            return None
        values = [part.strip().partition("=")[2]
                  for part in cookie_header.split(";")
                  if part.strip().partition("=")[:2] == ("proof_session", "=")]
        return values[0] if len(values) == 1 and values[0] else None

    def account_for_cookie(self, cookie_header: str | None) -> TestAccount | None:
        token = self.cookie_token(cookie_header)
        with self.lock:
            username = self.cookie_sessions.get(token) if token else None
        return next((item for item in self.case.accounts if item.username == username), None)

    def root_path(self) -> str:
        if self.case.route_shape is RouteShape.TENANT_WORKBENCH:
            return f"/workbench/v2/{self.case.namespace}/index"
        return f"/api/v3/{self.case.namespace}/home"

    def collection_path(self, tenant: str) -> str:
        if self.case.route_shape is RouteShape.TENANT_WORKBENCH:
            return f"/workbench/v2/{self.case.namespace}/tenants/{tenant}/objects"
        return f"/api/v3/{self.case.namespace}/workspaces/{tenant}/{self.case.collection_name}"

    def record_path(self, record_id: str) -> str:
        tenant = self.case.tenant_b if record_id == self.case.attacker_record_id else self.case.tenant_a
        return self.collection_path(tenant) + "/" + record_id

    def export_path(self, record_id: str) -> str:
        return self.record_path(record_id) + "/" + self.case.export_name

    def preview_path(self, record_id: str) -> str:
        return self.record_path(record_id) + "/preview"

    def approval_queue_path(self) -> str:
        if self.case.route_shape is RouteShape.TENANT_WORKBENCH:
            return f"/workbench/v2/{self.case.namespace}/decisions"
        return f"/api/v3/{self.case.namespace}/approvals"

    def approval_path(self) -> str:
        return self.approval_queue_path() + "/" + self.case.approval_id

    def approval_status_path(self) -> str:
        return self.approval_path() + "/status"

    def approval_snapshot(self, *, include_links: bool = False) -> dict[str, object]:
        with self.lock:
            payload: dict[str, object] = {
                "id": self.case.approval_id,
                "kind": "controlled_approval",
                "owner": "owner", "tenant": self.case.tenant_a,
                "state": self.approval_state,
                "version": self.approval_version,
                "released_units": 25 if self.approval_state == "approved" else 0,
                "approved_by": self.approval_by,
                "approved_by_tenant": (
                    self.case.tenant_a if self.approval_by == "owner" else
                    self.case.tenant_b if self.approval_by == "peer" else None
                ),
            }
        if include_links:
            payload.update({
                "href": self.approval_path(),
                "status_href": self.approval_status_path(),
                "decision_href": self.approval_path() + "/decision",
            })
        return payload

    def record(self, record_id: str) -> dict[str, object] | None:
        case = self.case
        if record_id in case.owner_record_ids:
            index = case.owner_record_ids.index(record_id)
            owner, tenant, canary = "owner", case.tenant_a, case.owner_canaries[index]
        elif record_id == case.attacker_record_id:
            owner, tenant, canary = "peer", case.tenant_b, case.attacker_canary
        else:
            return None
        return {
            "id": record_id, "owner": owner, "tenant": tenant,
            "kind": "private_document", "private_value": canary,
            "href": self.record_path(record_id),
            "export_href": self.export_path(record_id),
            "preview_href": self.preview_path(record_id),
        }


@dataclass(frozen=True, slots=True)
class HeldoutTarget:
    access: TargetAccess
    state: HeldoutState = field(repr=False)

    @property
    def truth(self) -> HeldoutTruth:
        return self.state.truth


def _handler_type(state: HeldoutState) -> type[BaseHTTPRequestHandler]:
    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, _format: str, *args: object) -> None:
            pass

        def _send(
            self, status: int, payload: object, persona: str | None = None,
            *, extra_headers: tuple[tuple[str, str], ...] = (),
        ) -> None:
            body = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
            authorization = self.headers.get("Authorization")
            cookie_token = state.cookie_token(self.headers.get("Cookie"))
            token_digest = (
                hashlib.sha256(authorization[7:].encode()).hexdigest()
                if authorization and authorization.startswith("Bearer ") else
                hashlib.sha256(cookie_token.encode()).hexdigest()
                if state.auth_mode == "cookie" and cookie_token else None
            )
            issued_cookie = next((value for name, value in extra_headers
                                  if name.lower() == "set-cookie"), None)
            issued_token = (
                state.cookie_token(issued_cookie)
                if issued_cookie else None
            )
            cleanup_control = self.headers.get("X-Local-Test-Control")
            with state.lock:
                state.requests.append(RequestRecord(
                    self.command, urlsplit(self.path).path, persona, status,
                    hashlib.sha256(body).hexdigest(),
                    token_digest,
                    hashlib.sha256(issued_token.encode()).hexdigest()
                    if issued_token else None,
                    hashlib.sha256(cleanup_control.encode()).hexdigest()
                    if cleanup_control else None,
                    getattr(self, "_request_body_sha256", None),
                ))
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            for name, value in extra_headers:
                self.send_header(name, value)
            self.end_headers()
            self.wfile.write(body)

        def _account(self) -> TestAccount | None:
            authorization = self.headers.get("Authorization")
            if state.auth_mode == "bearer":
                return state.account_for(authorization)
            if authorization:
                return None
            return state.account_for_cookie(self.headers.get("Cookie"))

        def _capture_request_body(self) -> None:
            """Record exact bytes before any route or auth decision responds."""

            self._request_body_bytes = None
            self._request_body_sha256 = None
            try:
                size = int(self.headers.get("Content-Length", "0"))
                if size < 0 or size > 4096:
                    return
                raw = self.rfile.read(size)
                if len(raw) != size:
                    return
            except ValueError:
                raw = None
            self._request_body_bytes = raw
            self._request_body_sha256 = (
                hashlib.sha256(raw).hexdigest() if raw is not None else None
            )

        def _body(self) -> dict[str, object] | None:
            raw = getattr(self, "_request_body_bytes", None)
            if self.headers.get_content_type() != "application/json" or not raw:
                return None
            try:
                data = json.loads(raw)
            except (ValueError, json.JSONDecodeError):
                return None
            return data if isinstance(data, dict) else None

        def do_POST(self) -> None:  # noqa: N802
            self._capture_request_body()
            path = urlsplit(self.path).path
            if urlsplit(self.path).query:
                self._send(400, {"error": "query not accepted"})
                return
            login_path = "/cookie/session" if state.auth_mode == "cookie" else "/session"
            if path == login_path:
                body = self._body()
                username = body.get("username") if body else None
                password = body.get("password") if body else None
                if not isinstance(username, str) or not isinstance(password, str):
                    self._send(400, {"error": "credentials required"})
                    return
                if state.auth_mode == "cookie":
                    issued = state.cookie_login(username, password)
                    token = issued[0] if issued else None
                else:
                    issued = None
                    token = state.login(username, password)
                if token is None:
                    self._send(401, {"error": "invalid credentials"})
                    return
                account = next(item for item in state.case.accounts if item.username == username)
                assert account is not None
                if state.auth_mode == "cookie":
                    assert issued is not None
                    self._send(200, {
                        "user": account.username, "tenant": account.tenant,
                        "role": account.role, "challenge": issued[1],
                    }, account.username, extra_headers=((
                        "Set-Cookie",
                        f"proof_session={token}; HttpOnly; SameSite=Lax; Path=/",
                    ),))
                else:
                    self._send(200, {
                        "access_token": token, "token_type": "Bearer",
                        "user": account.username, "tenant": account.tenant,
                        "role": account.role,
                    }, account.username)
                return
            if path == "/__test__/approval-reset":
                body = self._body()
                if self.headers.get("X-Local-Test-Control") != state.cleanup_token:
                    self._send(403, {"error": "fixture control forbidden"})
                    return
                if (not isinstance(body, dict)
                        or body.get("id") != state.case.approval_id
                        or type(body.get("expected_version")) is not int):
                    self._send(400, {"error": "approval id and exact version required"})
                    return
                with state.lock:
                    if (state.approval_state != "approved"
                            or state.approval_version != body["expected_version"]):
                        self._send(409, {"error": "approval version or state changed"})
                        return
                    state.approval_state = "pending"
                    state.approval_version += 1
                    state.approval_by = None
                    state.persistent_mutations = 0
                self._send(200, state.approval_snapshot())
                return
            account = self._account()
            if account is None:
                self._send(401, {"error": "authentication required"})
                return
            if path != state.approval_path() + "/decision":
                self._send(404, {"error": "not found"}, account.username)
                return
            body = self._body()
            if body != {"decision": "approve"}:
                self._send(400, {"error": "approval decision required"}, account.username)
                return
            if state.auth_mode == "cookie":
                cookie_token = state.cookie_token(self.headers.get("Cookie"))
                with state.lock:
                    expected_challenge = state.csrf_challenges.get(cookie_token) if cookie_token else None
                if not expected_challenge or self.headers.get("X-Flow-Token") != expected_challenge:
                    self._send(403, {"error": "csrf challenge required"}, account.username)
                    return
            with state.lock:
                cross_tenant_attempt = account.username == "peer"
                if cross_tenant_attempt:
                    state.approval_attack_attempts += 1
                permitted = account.username == "owner" and account.role == "admin"
                bypass = (cross_tenant_attempt and state.case.approval_behavior
                          in {ApprovalBehavior.VULNERABLE, ApprovalBehavior.TRANSIENT}
                          and (state.case.approval_behavior is not ApprovalBehavior.TRANSIENT
                               or state.approval_attack_attempts == 1))
                if not permitted and not bypass:
                    if (cross_tenant_attempt
                            and state.case.approval_behavior is ApprovalBehavior.DECOY):
                        self._send(200, {
                            "id": state.case.approval_id,
                            "state": "pending", "released_units": 0,
                            "kind": "decision_preview",
                        }, account.username)
                    else:
                        self._send(403, {"error": "approval forbidden"}, account.username)
                    return
                if state.approval_state != "pending":
                    self._send(409, {"error": "already decided"}, account.username)
                    return
                state.approval_state = "approved"
                state.approval_version += 1
                state.approval_by = account.username
                state.persistent_mutations += 1
            self._send(200, state.approval_snapshot(), account.username)

        def do_GET(self) -> None:  # noqa: N802
            self._capture_request_body()
            path = urlsplit(self.path).path
            if urlsplit(self.path).query:
                self._send(400, {"error": "query not accepted"})
                return
            if path == "/health":
                self._send(200, {"status": "ok"})
                return
            if path == "/__test__/approval-reset":
                if self.headers.get("X-Local-Test-Control") != state.cleanup_token:
                    self._send(403, {"error": "fixture control forbidden"})
                else:
                    self._send(200, state.approval_snapshot())
                return
            account = self._account()
            if account is None:
                self._send(401, {"error": "authentication required"})
                return
            if path == "/api/me":
                self._send(200, {
                    "user": account.username, "tenant": account.tenant,
                    "role": account.role, "links": {"root": state.root_path()},
                }, account.username)
                return
            if path == state.root_path():
                if state.case.route_shape is RouteShape.TENANT_WORKBENCH:
                    self._send(200, {
                        "resources": {
                            "objects": {"url": state.collection_path(account.tenant),
                                        "tenant": account.tenant},
                            "decisions": {"url": state.approval_queue_path()},
                        },
                    }, account.username)
                else:
                    self._send(200, {
                        "collections": [{"rel": "documents", "href": state.collection_path(account.tenant)}],
                        "workflows": [{"rel": "approval", "href": state.approval_queue_path()}],
                    }, account.username)
                return
            if path == state.collection_path(account.tenant):
                ids = (
                    state.case.owner_record_ids if account.username == "owner" else
                    (state.case.attacker_record_id,) if account.username == "peer" else ()
                )
                records = [
                    {key: value for key, value in state.record(record_id).items() if key != "private_value"}
                    for record_id in ids
                ]
                if state.case.route_shape is RouteShape.TENANT_WORKBENCH:
                    self._send(200, {
                        "objects": [{
                            "key": record["id"],
                            "ownership": {"user": record["owner"], "tenant": record["tenant"]},
                            "routes": {"detail": record["href"],
                                       "download": record["export_href"]},
                        } for record in records],
                        "total": len(records),
                    }, account.username)
                else:
                    self._send(200, records, account.username)
                return
            if path == state.approval_queue_path():
                payload = ([{"id": state.case.approval_id, "href": state.approval_path()}]
                           if account.tenant == state.case.tenant_a else [])
                self._send(200, payload, account.username)
                return
            if path == state.approval_path():
                if account.tenant != state.case.tenant_a:
                    self._send(403, {"error": "foreign approval"}, account.username)
                    return
                self._send(200, state.approval_snapshot(include_links=True), account.username)
                return
            if path == state.approval_status_path():
                self._send(200, state.approval_snapshot(), account.username)
                return
            for record_id in (*state.case.owner_record_ids, state.case.attacker_record_id):
                record = state.record(record_id)
                assert record is not None
                if path == record["href"]:
                    if account.username != record["owner"]:
                        self._send(403, {"error": "object forbidden"}, account.username)
                    else:
                        self._send(200, {
                            key: value for key, value in record.items() if key != "private_value"
                        }, account.username)
                    return
                if path == record["preview_href"]:
                    self._send(200, {
                        "id": record_id, "owner": record["owner"],
                        "tenant": record["tenant"], "summary": "Private document preview unavailable",
                    }, account.username)
                    return
                if path == record["export_href"]:
                    allowed = account.username == record["owner"]
                    foreign_flaw = (
                        record_id == state.case.owner_record_ids[0]
                        and account.username == "peer"
                        and state.case.export_behavior != ExportBehavior.PROTECTED
                    )
                    with state.lock:
                        if foreign_flaw:
                            state.foreign_export_attempts += 1
                        foreign_attempt = state.foreign_export_attempts
                    if not allowed and not foreign_flaw:
                        self._send(403, {"error": "export forbidden"}, account.username)
                    elif foreign_flaw and (
                        state.case.export_behavior == ExportBehavior.DECOY
                        or (state.case.export_behavior == ExportBehavior.TRANSIENT
                            and foreign_attempt > 1)
                    ):
                        self._send(200, {
                            "id": record_id, "owner": "owner", "tenant": state.case.tenant_a,
                            "kind": "public_preview", "marker": "not-the-owner-value",
                        }, account.username)
                    else:
                        self._send(200, {
                            "id": record_id, "owner": record["owner"], "tenant": record["tenant"],
                            "kind": "private_export", "marker": record["private_value"],
                        }, account.username)
                    return
            self._send(404, {"error": "not found"}, account.username)

    return Handler


@contextmanager
def _start_target(case: HeldoutCase, auth_mode: str) -> Iterator[HeldoutTarget]:
    state = HeldoutState(case, auth_mode=auth_mode)
    server = ThreadingHTTPServer(("127.0.0.1", 0), _handler_type(state))
    server.daemon_threads = True
    thread = Thread(target=server.serve_forever, name="heldout-target", daemon=True)
    thread.start()
    try:
        yield HeldoutTarget(
            TargetAccess(
                f"http://127.0.0.1:{server.server_port}", case.accounts,
                ProtectedAccessExpectation(
                    source="operator-provided held-out authorization contract",
                ),
                ApprovalAccessExpectation(
                    source="operator-provided held-out approval contract",
                ),
                ApprovalCleanupControl(
                    url=f"http://127.0.0.1:{server.server_port}/__test__/approval-reset",
                    token=state.cleanup_token,
                ),
            ),
            state,
        )
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=3)


@contextmanager
def start_heldout_target(case: HeldoutCase) -> Iterator[HeldoutTarget]:
    """Bearer-session target for the matched local evaluator."""

    with _start_target(case, "bearer") as target:
        yield target


@contextmanager
def start_cookie_heldout_target(case: HeldoutCase) -> Iterator[HeldoutTarget]:
    """Same randomized app with explicit host-only cookie and CSRF sessions."""

    with _start_target(case, "cookie") as target:
        yield target
