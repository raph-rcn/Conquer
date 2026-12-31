"""Container-side authenticated workers using lease-scoped controller RPC.

No database DSN, artifact key, or direct target socket is present here. The
controller supplies one persona's credential only after validating the lease.
"""

from __future__ import annotations

import asyncio
import base64
from contextlib import contextmanager
from dataclasses import asdict
from datetime import datetime
from decimal import Decimal
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import http.client
import ipaddress
import inspect
import json
from pathlib import Path
import re
import socket
from threading import Lock, local
import time
from typing import Callable, Iterator, Mapping
from urllib.parse import urlsplit

from .auth_discovery import AuthPlan, AuthenticatedLinkDiscoveryWorker, ObservedProtectedObject
from .account_acquisition import (
    AccountRpcContext, LocalRegistrationRecipe, _PhaseWorker,
    _ticket as account_ticket,
)
from .anonymous_bootstrap import AnonymousBootstrapWorker, require_bootstrap_ticket
from .authz_worker import ObservedReadWorker
from .isolated_read_verifier import IsolatedReadVerifierCapture, verifier_logical_tickets
from .brokered_http import ExecutorFactory
from .contracts import EngagementPolicy, MissionTicket
from .coordination import Lease, WorkerResult
from .html_discovery import AuthenticatedResourceCaptureWorker
from .isolated_form_contract import (
    form_recipe_from_record, require_form_discovery_mission, require_form_html_mission,
)
from .policy import PolicyBlocked, PolicyEnforcer
from .remote_relay import RemoteRelayExecutor
from .storage import StoredTicket, _mission_from_record, _policy_from_record


RPC_HOST = "relay"
RPC_PORT = 8082
RELAY_URL = "http://relay:8081"
_CAPABILITY = re.compile(r"[A-Za-z0-9_-]{43}\Z")
_DIGEST = re.compile(r"[0-9a-f]{64}\Z")
_BOUNDARY_LOCK = Lock()
_BOUNDARY_CHECKED: set[str] = set()


class WorkerRpcError(RuntimeError):
    """The controller RPC rejected or failed to acknowledge an operation."""

    def __init__(self, message: str, *, code: str = "worker_rpc_failure") -> None:
        super().__init__(message)
        if re.fullmatch(r"[a-z][a-z0-9_]{0,79}", code) is None:
            raise ValueError("worker error category is invalid")
        self.code = code


class LeaseRpcClient:
    def __init__(self, ticket_id: str, lease_id: str, capability: str,
                 host: str = RPC_HOST, port: int = RPC_PORT) -> None:
        if not ticket_id or not lease_id or _CAPABILITY.fullmatch(capability) is None:
            raise WorkerRpcError("A canonical ticket and lease capability are required")
        self.ticket_id, self.lease_id, self.capability = ticket_id, lease_id, capability
        self.host, self.port = host, port
        # A lease runs operations serially over one controller connection.
        # Opening a new Docker host-gateway TCP connection for every artifact
        # intermittently stalled before the host RPC server could accept it.
        self._connection = http.client.HTTPConnection(host, port, timeout=20)
        self._call_lock = Lock()
        self._last_success_at: float | None = None

    def close(self) -> None:
        with self._call_lock:
            self._connection.close()
            self._last_success_at = None

    def call(self, operation: str, payload: dict | None = None) -> dict:
        if operation not in {
            "context", "reserve", "artifact_put", "artifact_assert",
            "artifact_get_parent", "ancestor_depth", "workflow_record", "negative_proof",
            "bootstrap_redacted_put",
        }:
            raise WorkerRpcError("Unknown controller RPC operation", code="rpc_unknown_operation")
        request = json.dumps({
            "ticket_id": self.ticket_id, "lease_id": self.lease_id,
            "operation": operation, "payload": payload or {},
        }, sort_keys=True, separators=(",", ":")).encode()
        if len(request) > 4 * 1024 * 1024:
            raise WorkerRpcError("RPC request exceeded its byte limit")
        # The disposable bridge has a longer deadline than this RPC client.
        with self._call_lock:
            # The bridge closes quiet sockets after 25 seconds. Start a fresh
            # connection before that idle deadline, not after a failed write.
            if (self._last_success_at is not None
                    and time.monotonic() - self._last_success_at >= 20):
                self._connection.close()
                self._last_success_at = None
            try:
                self._connection.request("POST", "/rpc", body=request, headers={
                    "Content-Type": "application/json", "Content-Length": str(len(request)),
                    "X-Swarm-Lease-Capability": self.capability,
                })
                response = self._connection.getresponse()
                raw = response.read(4 * 1024 * 1024 + 1)
                if response.status != 200 or len(raw) > 4 * 1024 * 1024:
                    raise WorkerRpcError("Controller RPC did not authorize the operation",
                                         code="rpc_denied_" + operation)
                value = json.loads(raw)
                if not isinstance(value, dict) or set(value) != {"result"} or not isinstance(value["result"], dict):
                    raise WorkerRpcError("Controller RPC returned a malformed response",
                                         code="rpc_malformed_" + operation)
                self._last_success_at = time.monotonic()
                return value["result"]
            except (OSError, ValueError, UnicodeDecodeError) as exc:
                cause = "timeout" if isinstance(exc, TimeoutError) else "transport"
                self._connection.close()
                self._last_success_at = None
                raise WorkerRpcError("Controller RPC is unavailable or malformed",
                                     code=f"rpc_{cause}_{operation}") from exc
            except WorkerRpcError:
                self._connection.close()
                self._last_success_at = None
                raise


class RemoteEvidenceStore:
    """An artifact API backed by controller-owned encryption and provenance."""

    objects = Path("/controller-owned-artifacts")  # Never read or trusted by the controller.

    def __init__(self, rpc: LeaseRpcClient) -> None:
        self.rpc = rpc

    def put(self, data: bytes) -> str:
        if not isinstance(data, bytes) or len(data) > 1024 * 1024:
            raise WorkerRpcError("Artifact bytes exceed the worker limit")
        reply = self.rpc.call("artifact_put", {"body_b64": base64.b64encode(data).decode()})
        digest = reply.get("sha256")
        if not isinstance(digest, str) or _DIGEST.fullmatch(digest) is None:
            raise WorkerRpcError("Controller did not return an artifact digest")
        return digest

    def get(self, digest: str) -> bytes:
        if _DIGEST.fullmatch(digest) is None:
            raise WorkerRpcError("Invalid parent artifact digest")
        reply = self.rpc.call("artifact_get_parent", {"sha256": digest})
        try:
            raw = base64.b64decode(reply["body_b64"], validate=True)
        except (KeyError, ValueError) as exc:
            raise WorkerRpcError("Parent artifact response is malformed") from exc
        import hashlib
        if hashlib.sha256(raw).hexdigest() != digest:
            raise WorkerRpcError("Parent artifact digest disagreed")
        return raw


class RemoteWorkerStore:
    """Duck-typed store for discovery/read workers with exact request intent."""

    def __init__(self, rpc: LeaseRpcClient,
                 logical_ticket_ids: frozenset[str] = frozenset()) -> None:
        self.rpc = rpc
        self.logical_ticket_ids = logical_ticket_ids
        self._thread = local()

    @contextmanager
    def request_intent(
        self, ticket: MissionTicket, method: str, url: str, action: str,
    ) -> Iterator[None]:
        if getattr(self._thread, "intent", None) is not None:
            raise WorkerRpcError("Nested request reservation is forbidden")
        self._thread.intent = (ticket.ticket_id, method, url, action)
        self._thread.grant = None
        try:
            yield
        finally:
            self._thread.intent = None
            self._thread.grant = None

    def reserve_requests(self, lease: Lease, count: int, reservation_key: str) -> bool:
        intent = getattr(self._thread, "intent", None)
        if (count != 1 or intent is None
                or intent[0] not in {lease.ticket.id, *self.logical_ticket_ids}):
            raise WorkerRpcError("Request reservation lacks a matching exact intent")
        _, method, url, action = intent
        reply = self.rpc.call("reserve", {
            "method": method, "url": url, "action": action, "reservation_key": reservation_key,
        })
        grant = reply.get("grant")
        if not isinstance(grant, str) or _CAPABILITY.fullmatch(grant) is None:
            raise WorkerRpcError("Controller did not return an exact egress grant")
        self._thread.grant = grant
        return bool(reply.get("new", False))

    def take_grant(self) -> str:
        grant = getattr(self._thread, "grant", None)
        self._thread.grant = None
        if not isinstance(grant, str) or _CAPABILITY.fullmatch(grant) is None:
            raise WorkerRpcError("Durable request reservation did not precede egress")
        return grant

    def record_artifact(self, sha256: str, byte_count: int, content_type: str,
                        storage_ref: str, redacted: bool, *, producer_lease: Lease) -> bool:
        reply = self.rpc.call("artifact_assert", {
            "sha256": sha256, "byte_count": byte_count,
            "content_type": content_type, "redacted": redacted,
        })
        return reply.get("accepted") is True

    def record_workflow_capture(self, lease: Lease, capture: object) -> bool:
        payload = asdict(capture)
        payload["observed_at"] = payload["observed_at"].isoformat()
        reply = self.rpc.call("workflow_record", {"capture": payload})
        return reply.get("accepted") is True

    def ticket_ancestor_depth(self, ticket_id: str) -> int:
        reply = self.rpc.call("ancestor_depth", {"ticket_id": ticket_id})
        depth = reply.get("depth")
        if not isinstance(depth, int) or isinstance(depth, bool) or depth < 0:
            raise WorkerRpcError("Controller ancestor depth is invalid")
        return depth

    def record_negative_proof(self, lease: Lease, *, baseline_artifacts: tuple[str, ...],
                              control_artifacts: tuple[str, ...],
                              tested_artifacts: tuple[str, ...]) -> bool:
        reply = self.rpc.call("negative_proof", {
            "baseline_artifacts": baseline_artifacts,
            "control_artifacts": control_artifacts,
            "tested_artifacts": tested_artifacts,
        })
        return reply.get("accepted") is True


class ReservedRelayExecutor:
    """Reserve the exact operation through RPC before opening a relay socket."""

    def __init__(
        self, policy: PolicyEnforcer, rpc_store: RemoteWorkerStore,
        reserve_request: Callable[[MissionTicket, str, str, str], None],
        auth_guard: Callable[[MissionTicket, Mapping[str, str], str], None],
        *, capture_scoped_redirect: bool = False,
    ) -> None:
        self.policy, self.rpc_store = policy, rpc_store
        self.reserve_request, self.auth_guard = reserve_request, auth_guard
        self.capture_scoped_redirect = capture_scoped_redirect

    def request(self, ticket: MissionTicket, *, method: str, url: str, action: str,
                headers: Mapping[str, str] | None = None, body: bytes = b""):
        method = method.upper()
        self.policy.check_ticket(ticket)
        self.policy.check_url(url)
        if (method, url) not in (ticket.request_allowlist or (("GET", ticket.target_url),)):
            raise PolicyBlocked("Request is not permitted by ticket")
        if action not in ticket.permitted_actions:
            raise PolicyBlocked("Action is not permitted by ticket")
        if (method not in {"GET", "HEAD", "OPTIONS"}
                and not self.policy.policy.allow_mutations
                and not self.policy.authentication_post_allowed(ticket, method, url, action)):
            raise PolicyBlocked("Mutation is not authorized")
        with self.rpc_store.request_intent(ticket, method, url, action):
            self.reserve_request(ticket, method, url, action)
            token = self.rpc_store.take_grant()
        # The checked executor does all header, auth binding, framing, redirect,
        # pin and response checks. Its callback is a no-op because the exact
        # operation was already reserved by the controller RPC above.
        return RemoteRelayExecutor(
            self.policy, RELAY_URL, token,
            reserve_request=lambda *_args: None,
            auth_guard=self.auth_guard,
            timeout=20,
            capture_scoped_redirect=self.capture_scoped_redirect,
        ).request(ticket, method=method, url=url, action=action, headers=headers, body=body)


def _wire_result(result: WorkerResult, lease_id: str) -> dict:
    return {
        "ticket_id": result.ticket_id, "lease_id": lease_id,
        "verdict": result.verdict.value, "evidence_ids": list(result.evidence_ids),
        "cost_usd": str(result.cost_usd), "detail": result.detail,
        "new_tickets": [{
            "mission": child.mission.to_record(), "max_cost_usd": str(child.max_cost_usd),
            "timeout_seconds": child.timeout_seconds, "max_attempts": child.max_attempts,
            "replay_safe": child.replay_safe,
        } for child in result.new_tickets],
        "help_requests": [asdict(item) for item in result.help_requests],
        "candidate": asdict(result.candidate) if result.candidate else None,
    }


def _assert_worker_boundary(policy: EngagementPolicy, mission: MissionTicket) -> None:
    target_ip = policy.allowed_ip_networks[0].split("/", 1)[0]
    with _BOUNDARY_LOCK:
        if target_ip in _BOUNDARY_CHECKED:
            return
        routes = Path("/proc/net/route").read_text().splitlines()[1:]
        if any(
            len(fields := row.split()) >= 8
            and fields[1] == "00000000" and fields[7] == "00000000"
            for row in routes
        ):
            raise WorkerRpcError("Worker has a default network route")
        try:
            with socket.create_connection((target_ip, urlsplit(mission.target_url).port or 80), timeout=0.5):
                raise WorkerRpcError("Worker reached target without the relay")
        except OSError:
            pass
        target_host = urlsplit(mission.target_url).hostname or ""
        try:
            ipaddress.ip_address(target_host)
        except ValueError:
            try:
                socket.getaddrinfo(target_host, 80)
            except OSError:
                pass
            else:
                raise WorkerRpcError("Worker resolved a target outside its relay network")
        # A literal IP always resolves locally. The direct socket check above
        # is the meaningful isolation probe for that case.
        try:
            socket.getaddrinfo("postgres", 5432)
        except OSError:
            pass
        else:
            raise WorkerRpcError("Worker resolved the controller database")
        _BOUNDARY_CHECKED.add(target_ip)
        print("ISOLATED_RPC_BOUNDARY relay_only", flush=True)


def execute_job(ticket_id: str, lease_id: str, capability: str) -> dict:
    rpc = LeaseRpcClient(ticket_id, lease_id, capability)
    try:
        return _execute_job(rpc, ticket_id, lease_id)
    finally:
        rpc.close()


def _execute_job(rpc: LeaseRpcClient, ticket_id: str, lease_id: str) -> dict:
    context = rpc.call("context")
    try:
        policy = _policy_from_record(context["policy"])
        stored = context["ticket"]
        mission = _mission_from_record(stored["mission"])
        if mission.ticket_id != ticket_id or context["lease_id"] != lease_id:
            raise ValueError("context lease differs")
        _assert_worker_boundary(policy, mission)
        ticket = StoredTicket(
            mission, max_cost_usd=Decimal(stored["max_cost_usd"]),
            timeout_seconds=stored["timeout_seconds"],
            max_attempts=stored["max_attempts"], replay_safe=stored["replay_safe"],
        )
        auth = context["auth"]
        mode = context["mode"]
        account_raw = context.get("account")
        plan = None
        if mode == "anonymous_bootstrap":
            if auth is not None or context.get("descriptor") is not None:
                raise ValueError("anonymous bootstrap cannot receive auth or read context")
            require_bootstrap_ticket(policy, ticket)
        else:
            base_fields = {"persona", "tenant", "password", "login_url", "identity_url", "mode"}
            if (not isinstance(auth, dict) or auth.get("persona") != mission.persona
                    or not all(isinstance(auth.get(name), str) and auth[name]
                               for name in base_fields)):
                raise ValueError("persona secret differs from ticket")
            if auth["mode"] == "cookie_form":
                if (mode not in {"authenticated_discovery", "html_resource_capture"}
                        or set(auth) != base_fields | {"form_recipe"}):
                    raise ValueError("form context mode or fields disagree")
                recipe = form_recipe_from_record(auth["form_recipe"])
                validator = (require_form_discovery_mission if mode == "authenticated_discovery"
                             else require_form_html_mission)
                plan = validator(
                    policy, ticket, login_url=auth["login_url"],
                    identity_url=auth["identity_url"], tenant=auth["tenant"],
                    password=auth["password"], recipe=recipe,
                )
            elif auth["mode"] == "bearer_json" and set(auth) == base_fields:
                plan = AuthPlan(
                    login_url=auth["login_url"], identity_url=auth["identity_url"],
                    tenant_by_persona={mission.persona: auth["tenant"]},
                    password_for_persona=lambda persona: auth["password"] if persona == mission.persona else "",
                    mode="bearer_json",
                )
            else:
                raise ValueError("isolated worker auth mode or context fields disagree")
            owner_auth = context.get("owner_auth")
            if mode == "observed_read_verifier":
                if (auth["mode"] != "bearer_json"
                        or not isinstance(owner_auth, dict)
                        or set(owner_auth) != {"persona", "tenant", "password"}
                        or not all(isinstance(value, str) and value
                                   for value in owner_auth.values())
                        or owner_auth["persona"] == auth["persona"]
                        or owner_auth["tenant"] == auth["tenant"]):
                    raise ValueError("isolated verifier needs two distinct controller personas")
                passwords = {
                    auth["persona"]: auth["password"],
                    owner_auth["persona"]: owner_auth["password"],
                }
                plan = AuthPlan(
                    login_url=auth["login_url"], identity_url=auth["identity_url"],
                    tenant_by_persona={
                        auth["persona"]: auth["tenant"],
                        owner_auth["persona"]: owner_auth["tenant"],
                    },
                    password_for_persona=lambda persona: passwords[persona],
                    mode="bearer_json",
                )
            elif owner_auth is not None:
                raise ValueError("non-verifier worker received another persona secret")
        lease = Lease(
            ticket, lease_id, context["owner"], context["attempt"],
            time.monotonic() + context["remaining_seconds"], mission.idempotency_key,
        )
        artifacts = RemoteEvidenceStore(rpc)
        store = RemoteWorkerStore(rpc)

        def factory_for(_lease: Lease) -> ExecutorFactory:
            def factory(enforcer, reserve, guard):
                return ReservedRelayExecutor(enforcer, store, reserve, guard)
            return factory

        if mode == "anonymous_bootstrap":
            enforcer = PolicyEnforcer(policy)

            def anonymous_guard(_ticket: MissionTicket, headers: Mapping[str, str], _url: str) -> None:
                if any(name.lower() in {"authorization", "cookie", "proxy-authorization"}
                       for name in headers):
                    raise PolicyBlocked("Anonymous bootstrap cannot send credentials")

            def executor_for(_lease: Lease):
                def reserve(_ticket: MissionTicket, method: str, url: str, action: str) -> None:
                    key = f"anonymous-bootstrap:{lease.lease_id}:{method}:{url}:{action}"
                    store.reserve_requests(lease, 1, key)
                return ReservedRelayExecutor(
                    enforcer, store, reserve, anonymous_guard,
                    capture_scoped_redirect=True,
                )

            def put_redacted(raw: bytes) -> str:
                reply = rpc.call("bootstrap_redacted_put", {
                    "body_b64": base64.b64encode(raw).decode(),
                })
                digest = reply.get("sha256")
                if not isinstance(digest, str) or _DIGEST.fullmatch(digest) is None:
                    raise WorkerRpcError("Controller did not accept redacted bootstrap evidence")
                return digest

            worker = AnonymousBootstrapWorker(policy, executor_for, put_redacted)
        elif mode == "authenticated_discovery":
            assert plan is not None
            worker = AuthenticatedLinkDiscoveryWorker(
                policy, plan, artifacts, store, executor_for_lease=factory_for,
            )
        elif mode in {"account_register", "account_verify", "account_identity"}:
            if (not isinstance(account_raw, dict)
                    or set(account_raw) != {"recipe", "phase", "alias", "otp"}
                    or not isinstance(account_raw["recipe"], dict)
                    or set(account_raw["recipe"]) != {
                        "register_url", "verify_url", "login_url", "identity_url",
                        "sender_address", "expected_tenant", "manual_gate",
                    }
                    or account_raw["recipe"]["manual_gate"] is not None):
                raise WorkerRpcError("Account phase context is malformed")
            recipe = LocalRegistrationRecipe(**account_raw["recipe"])
            account = AccountRpcContext(
                recipe, account_raw["phase"], account_raw["alias"],
                account_raw["otp"],
            )
            if (mode != "account_" + account.phase
                    or auth is None or auth["mode"] != "bearer_json"
                    or auth["tenant"] != recipe.expected_tenant
                    or auth["login_url"] != recipe.login_url
                    or auth["identity_url"] != recipe.identity_url
                    or ticket != account_ticket(
                        policy, mission.persona,
                        {"register": recipe.register_url,
                         "verify": recipe.verify_url,
                         "identity": recipe.identity_url}[account.phase],
                        account.phase, mission.prerequisites, recipe,
                    )):
                raise WorkerRpcError("Account phase differs from canonical ticket")
            worker = _PhaseWorker(
                policy, recipe, artifacts, store, account.phase, factory_for,
                expected_ticket=ticket, alias=account.alias,
                password=auth["password"], otp=account.otp,
                isolated_transport=True,
            )
        elif mode == "html_resource_capture":
            assert plan is not None
            if context.get("descriptor") is not None:
                raise WorkerRpcError("HTML capture cannot receive a read descriptor")
            worker = AuthenticatedResourceCaptureWorker(
                policy, plan, artifacts, store, executor_for_lease=factory_for,
            )
        elif mode == "observed_read":
            assert plan is not None
            descriptor_raw = context["descriptor"]
            descriptor_raw["source_ticket_ids"] = tuple(descriptor_raw["source_ticket_ids"])
            descriptor = ObservedProtectedObject(**descriptor_raw)
            worker = ObservedReadWorker(
                policy, plan, descriptor, artifacts,
                lambda digest: str(artifacts.objects / digest), store, factory_for,
            )
        elif mode == "observed_read_verifier":
            assert plan is not None
            descriptor_raw = context["descriptor"]
            descriptor_raw["source_ticket_ids"] = tuple(descriptor_raw["source_ticket_ids"])
            descriptor = ObservedProtectedObject(**descriptor_raw)
            logical = verifier_logical_tickets(mission, descriptor, plan)
            store = RemoteWorkerStore(
                rpc, frozenset(ticket.ticket_id for ticket in logical),
            )
            worker = IsolatedReadVerifierCapture(
                policy, plan, descriptor, artifacts, store, factory_for,
            )
        else:
            raise WorkerRpcError("Unknown container worker mode")
        execution = worker.execute(lease)
        result = asyncio.run(execution) if inspect.isawaitable(execution) else execution
        return _wire_result(result, lease_id)
    except (KeyError, TypeError, ValueError, PolicyBlocked) as exc:
        cause = ("policy" if isinstance(exc, PolicyBlocked) else
                 "key" if isinstance(exc, KeyError) else
                 "type" if isinstance(exc, TypeError) else "value")
        raise WorkerRpcError("Controller context is invalid",
                             code="context_" + cause) from exc


class _WorkerHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, _format: str, *args: object) -> None:
        pass

    def do_POST(self) -> None:  # noqa: N802
        try:
            if self.path != "/execute" or self.headers.get("Content-Type") != "application/json":
                raise WorkerRpcError("Unknown worker command")
            size = int(self.headers.get("Content-Length", "0"))
            if not 1 <= size <= 4096:
                raise WorkerRpcError("Worker command size is invalid")
            payload = json.loads(self.rfile.read(size))
            if not isinstance(payload, dict) or set(payload) != {"ticket_id", "lease_id", "capability"}:
                raise WorkerRpcError("Worker command shape is invalid")
            result = execute_job(payload["ticket_id"], payload["lease_id"], payload["capability"])
            raw = json.dumps(result, sort_keys=True, separators=(",", ":")).encode()
            status = 200
        except Exception as exc:
            # Never put credentials, token values, or raw HTTP bodies in logs.
            message = str(exc) if isinstance(exc, WorkerRpcError) else ""
            print("ISOLATED_RPC_WORKER_FAILURE " + type(exc).__name__ + " " + message, flush=True)
            raw, status = b'{"error":"worker execution unavailable"}', 502
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(raw)
        self.close_connection = True


def run_worker_service() -> None:
    server = ThreadingHTTPServer(("0.0.0.0", 8083), _WorkerHandler)
    server.daemon_threads = True
    print("ISOLATED_RPC_WORKER_READY", flush=True)
    try:
        server.serve_forever()
    finally:
        server.server_close()
