"""Bounded local Bearer/cookie reacquisition and fail-closed continuation."""

from __future__ import annotations

import asyncio
import base64
from contextlib import contextmanager
from dataclasses import dataclass, field, replace
from datetime import datetime, timedelta, timezone
from decimal import Decimal
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import hashlib
import json
import os
from pathlib import Path
from threading import RLock, Thread
from uuid import uuid4

import psycopg
from psycopg import sql
import pytest

from swarm_harness.auth_discovery import (
    AuthPlan, AuthenticatedLinkDiscoveryWorker, _capture_auth, derive_observed_objects,
    discovery_seed,
)
from swarm_harness.brokered_http import (
    BrokeredAuthenticationError, BrokeredHttpAdapter, CookieLoginRecipe,
)
from swarm_harness.contracts import EngagementPolicy, MissionTicket, TicketStatus
from swarm_harness.coordination import DynamicCoordinator, RunState
from swarm_harness.egress_proxy import EgressLimits, start_egress_proxy
from swarm_harness.persona_sessions import SessionError
from swarm_harness.planning_view import PlanningCapture, PlanningSnapshot, PlanningTicket
from swarm_harness.proxied_http import ProxiedHttpExecutor
from swarm_harness.secure_artifacts import SecureArtifactStore
from swarm_harness.storage import PostgresStore, migrate
from swarm_harness.persona_sessions import PersonaSessionBroker


@dataclass(slots=True)
class RotationState:
    auth_mode: str
    wrong_refresh_tenant: bool = False
    rate_limited: bool = False
    expire_generation: int = 1
    wrong_tenant_generation: int = 2
    wrong_identity_tenant_on_refresh: bool = False
    always_unauthorized_owner: bool = False
    login_rate_limited_generation: int | None = None
    generation: dict[str, int] = field(default_factory=dict)
    sessions: dict[str, tuple[str, int]] = field(default_factory=dict)
    requests: list[tuple[str, str, str | None, int]] = field(default_factory=list)
    lock: RLock = field(default_factory=RLock)


@contextmanager
def rotating_target(state: RotationState):
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, _format, *_args):
            pass

        def send_json(self, status: int, payload: object, persona: str | None,
                      *, cookie: str | None = None, retry_after: str | None = None):
            raw = json.dumps(payload, sort_keys=True).encode()
            with state.lock:
                state.requests.append((self.command, self.path, persona, status))
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            if cookie is not None:
                self.send_header("Set-Cookie",
                                 f"proof_session={cookie}; HttpOnly; SameSite=Lax; Path=/")
            if retry_after is not None:
                self.send_header("Retry-After", retry_after)
            self.end_headers()
            self.wfile.write(raw)

        def persona(self) -> tuple[str | None, int]:
            if state.auth_mode == "bearer":
                auth = self.headers.get("Authorization", "")
                token = auth[7:] if auth.startswith("Bearer ") else ""
            else:
                cookie = self.headers.get("Cookie", "")
                token = cookie.removeprefix("proof_session=") if cookie.startswith("proof_session=") else ""
            with state.lock:
                return state.sessions.get(token, (None, 0))

        def do_POST(self):  # noqa: N802
            if self.path in {"/session", "/cookie/session"}:
                body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                persona = body.get("username")
                if persona not in {"owner", "peer"} or body.get("password") != f"synthetic-{persona}":
                    self.send_json(401, {"error": "credentials"}, None)
                    return
                with state.lock:
                    generation = state.generation.get(persona, 0) + 1
                    state.generation[persona] = generation
                    token = f"{persona}-generation-{generation}"
                    state.sessions[token] = (persona, generation)
                if (persona == "owner"
                        and generation == state.login_rate_limited_generation):
                    self.send_json(429, {"error": "login-backoff"}, persona,
                                   retry_after="11")
                    return
                tenant = ("wrong-tenant" if state.wrong_refresh_tenant
                          and persona == "owner"
                          and generation == state.wrong_tenant_generation
                          else f"tenant-{persona}")
                if state.auth_mode == "bearer":
                    self.send_json(200, {"access_token": token, "token_type": "Bearer",
                                         "user": persona, "tenant": tenant}, persona)
                else:
                    self.send_json(200, {"user": persona, "tenant": tenant,
                                         "challenge": f"csrf-generation-{generation}"},
                                   persona, cookie=token)
                return
            persona, generation = self.persona()
            if (self.path == "/csrf/check" and state.auth_mode == "cookie"
                    and persona is not None
                    and self.headers.get("X-Flow-Token") == f"csrf-generation-{generation}"):
                self.send_json(200, {"csrf_generation": generation}, persona)
                return
            self.send_json(401, {"error": "session-or-csrf"}, persona)

        def do_GET(self):  # noqa: N802
            persona, generation = self.persona()
            if persona is None:
                self.send_json(401, {"error": "identity"}, None)
                return
            if self.path == "/api/me":
                tenant = ("wrong-tenant" if state.wrong_identity_tenant_on_refresh
                          and persona == "owner"
                          and generation == state.wrong_tenant_generation
                          else f"tenant-{persona}")
                self.send_json(200, {"user": persona, "tenant": tenant,
                                     "links": {"root": "/private"}}, persona)
                return
            if self.path in {"/private", "/alternate"}:
                if state.rate_limited and persona == "owner":
                    self.send_json(429, {"error": "backoff"}, persona, retry_after="7")
                elif persona == "owner" and (
                    generation == state.expire_generation or state.always_unauthorized_owner
                ):
                    self.send_json(401, {"error": "expired"}, persona)
                else:
                    self.send_json(200, {"user": persona, "tenant": f"tenant-{persona}",
                                         "generation": generation}, persona)
                return
            self.send_json(404, {"error": "missing"}, persona)

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    server.daemon_threads = True
    thread = Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{server.server_port}"
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=3)


def plan_for(base: str, mode: str) -> AuthPlan:
    return AuthPlan(
        login_url=base + ("/session" if mode == "bearer" else "/cookie/session"),
        identity_url=base + "/api/me",
        tenant_by_persona={name: f"tenant-{name}" for name in ("owner", "peer")},
        password_for_persona=lambda name: f"synthetic-{name}",
        mode="bearer_json" if mode == "bearer" else "cookie_json",
        cookie_recipe=(CookieLoginRecipe("proof_session", "challenge", "X-Flow-Token")
                       if mode == "cookie" else None),
    )


def mission_for(base: str, plan: AuthPlan, *, persona: str = "owner",
                budget: int = 6, persistent: bool = False,
                include_csrf: bool = False) -> MissionTicket:
    actions = ("authenticate", "read")
    allowlist = [("POST", plan.login_url), ("GET", plan.identity_url),
                 ("GET", base + "/private")]
    if include_csrf:
        allowlist.append(("POST", base + "/csrf/check"))
    return MissionTicket(
        engagement_id="reacquisition-local", target_url=base + "/private",
        persona=persona, hypothesis="read after explicit local session expiry",
        permitted_tools=("http",), permitted_actions=actions,
        expected_evidence=("login", "identity", "read"),
        success_criterion="fresh identity and bounded exact GET",
        stop_criterion="expiry, scope, or budget disagreement",
        request_budget=budget, request_allowlist=tuple(allowlist),
        persistent_action=persistent,
    )


def policy_for(base: str, *, max_requests: int = 20) -> EngagementPolicy:
    return EngagementPolicy(
        engagement_id="reacquisition-local", allowed_origins=(base,),
        allowed_personas=("owner", "peer"),
        allowed_actions=("authenticate", "read"),
        allowed_ip_networks=("127.0.0.1/32",),
        max_requests=max_requests, allow_mutations=True,
    )


@pytest.mark.parametrize("mode", ["bearer", "cookie"])
def test_one_fresh_login_and_identity_after_captured_401(mode: str) -> None:
    state = RotationState(mode)
    with rotating_target(state) as base:
        plan = plan_for(base, mode)
        ticket = mission_for(base, plan, budget=7 if mode == "cookie" else 6,
                             include_csrf=mode == "cookie")
        reserved: list[str] = []
        adapter = BrokeredHttpAdapter(
            policy_for(base), reserve_request=lambda _t, method, _u, _a: reserved.append(method),
        )
        if mode == "bearer":
            login = adapter.authenticate(
                ticket, session_id="initial", expected_tenant="tenant-owner",
                password="synthetic-owner", login_url=plan.login_url,
                identity_url=plan.identity_url,
            )
        else:
            login = adapter.authenticate_cookie_json(
                ticket, session_id="initial", expected_tenant="tenant-owner",
                password="synthetic-owner", login_url=plan.login_url,
                identity_url=plan.identity_url, recipe=plan.cookie_recipe,
            )
        result = adapter.read_with_reacquisition(
            login, ticket, url=base + "/private", plan=plan,
        )
        assert result.reacquired and result.first_exchange is not None
        assert [item.status for item in result.followup_exchanges] == [401, 200, 200, 200]
        assert json.loads(result.exchange.response_body)["generation"] == 2
        assert result.active_login.status.identity_verified
        assert reserved == ["POST", "GET", "GET", "POST", "GET", "GET"]
        if mode == "cookie":
            check = adapter.request(
                result.active_login.key, ticket, method="POST",
                url=base + "/csrf/check", action="authenticate",
            )
            assert check.status == 200
            assert ("X-Flow-Token", "csrf-generation-2") in check.request_headers
            assert "csrf-generation-1" not in str(check.request_headers)
        adapter.close_session(result.active_login.key)


def test_reacquisition_accepts_an_exact_admitted_control_url_not_only_ticket_target() -> None:
    state = RotationState("bearer")
    with rotating_target(state) as base:
        plan = plan_for(base, "bearer")
        original = mission_for(base, plan)
        ticket = replace(original, request_allowlist=(
            *original.request_allowlist, ("GET", base + "/alternate"),
        ))
        adapter = BrokeredHttpAdapter(policy_for(base))
        login = adapter.authenticate(
            ticket, session_id="initial", expected_tenant="tenant-owner",
            password="synthetic-owner", login_url=plan.login_url,
            identity_url=plan.identity_url,
        )
        result = adapter.read_with_reacquisition(
            login, ticket, url=base + "/alternate", plan=plan,
        )
        assert result.reacquired and result.first_exchange is not None
        assert [row[1] for row in state.requests].count("/alternate") == 2
        assert json.loads(result.exchange.response_body)["generation"] == 2
        with pytest.raises(SessionError, match="exact read route"):
            adapter.read_with_reacquisition(
                result.active_login, ticket, url=base + "/unlisted", plan=plan,
            )
        assert [row[1] for row in state.requests].count("/unlisted") == 0
        adapter.close_session(result.active_login.key)


@pytest.mark.parametrize("mode", ["bearer", "cookie"])
def test_wrong_tenant_refresh_blocks_without_retrying_read(mode: str) -> None:
    state = RotationState(mode, wrong_refresh_tenant=True)
    with rotating_target(state) as base:
        plan = plan_for(base, mode)
        ticket = mission_for(base, plan)
        adapter = BrokeredHttpAdapter(policy_for(base))
        if mode == "bearer":
            login = adapter.authenticate(
                ticket, session_id="initial", expected_tenant="tenant-owner",
                password="synthetic-owner", login_url=plan.login_url,
                identity_url=plan.identity_url,
            )
        else:
            login = adapter.authenticate_cookie_json(
                ticket, session_id="initial", expected_tenant="tenant-owner",
                password="synthetic-owner", login_url=plan.login_url,
                identity_url=plan.identity_url, recipe=plan.cookie_recipe,
            )
        with pytest.raises(BrokeredAuthenticationError) as error:
            adapter.read_with_reacquisition(login, ticket, url=base + "/private", plan=plan)
        assert [item.status for item in error.value.exchanges] == [401, 200]
        assert [row[1] for row in state.requests].count("/private") == 1


def test_budget_rate_denial_and_mutation_replay_are_fail_closed() -> None:
    state = RotationState("bearer")
    with rotating_target(state) as base:
        plan = plan_for(base, "bearer")
        ticket = mission_for(base, plan, budget=3)
        adapter = BrokeredHttpAdapter(policy_for(base))
        login = adapter.authenticate(
            ticket, session_id="initial", expected_tenant="tenant-owner",
            password="synthetic-owner", login_url=plan.login_url,
            identity_url=plan.identity_url,
        )
        with pytest.raises(BrokeredAuthenticationError) as error:
            adapter.read_with_reacquisition(login, ticket, url=base + "/private", plan=plan)
        assert [item.status for item in error.value.exchanges] == [401]
        assert state.generation == {"owner": 1}
        assert len(state.requests) == 3
        adapter.close_session(login.key)

    state = RotationState("bearer")
    with rotating_target(state) as base:
        plan = plan_for(base, "bearer")
        ticket = mission_for(base, plan, budget=6)
        adapter = BrokeredHttpAdapter(policy_for(base, max_requests=6))
        peer_ticket = mission_for(base, plan, persona="peer", budget=3)
        peer_login = adapter.authenticate(
            peer_ticket, session_id="peer", expected_tenant="tenant-peer",
            password="synthetic-peer", login_url=plan.login_url,
            identity_url=plan.identity_url,
        )
        assert adapter.request(
            peer_login.key, peer_ticket, method="GET", url=base + "/private",
            action="read",
        ).status == 200
        adapter.close_session(peer_login.key)
        login = adapter.authenticate(
            ticket, session_id="initial", expected_tenant="tenant-owner",
            password="synthetic-owner", login_url=plan.login_url,
            identity_url=plan.identity_url,
        )
        with pytest.raises(BrokeredAuthenticationError) as error:
            adapter.read_with_reacquisition(login, ticket, url=base + "/private", plan=plan)
        assert [item.status for item in error.value.exchanges] == [401]
        assert len(state.requests) == 6 and state.generation == {"owner": 1, "peer": 1}
        adapter.close_session(login.key)

    state = RotationState("bearer", rate_limited=True)
    with rotating_target(state) as base:
        plan = plan_for(base, "bearer")
        ticket = mission_for(base, plan)
        adapter = BrokeredHttpAdapter(policy_for(base))
        login = adapter.authenticate(
            ticket, session_id="initial", expected_tenant="tenant-owner",
            password="synthetic-owner", login_url=plan.login_url,
            identity_url=plan.identity_url,
        )
        result = adapter.read_with_reacquisition(login, ticket, url=base + "/private", plan=plan)
        assert result.exchange.status == 429 and not result.reacquired
        assert ("Retry-After", "7") in result.exchange.response_headers
        assert state.generation == {"owner": 1}
        unsafe = mission_for(base, plan, persistent=True)
        with pytest.raises(SessionError):
            adapter.read_with_reacquisition(login, unsafe, url=base + "/private", plan=plan)
        assert len(state.requests) == 3
        adapter.close_session(login.key)


def test_wrong_tenant_refresh_does_not_stop_independent_persona_ticket() -> None:
    state = RotationState("bearer", wrong_refresh_tenant=True)
    with rotating_target(state) as base:
        plan = plan_for(base, "bearer")
        owner_ticket = mission_for(base, plan)
        peer_ticket = mission_for(base, plan, persona="peer")
        owner = BrokeredHttpAdapter(policy_for(base))
        peer = BrokeredHttpAdapter(policy_for(base))
        owner_login = owner.authenticate(
            owner_ticket, session_id="owner", expected_tenant="tenant-owner",
            password="synthetic-owner", login_url=plan.login_url,
            identity_url=plan.identity_url,
        )
        peer_login = peer.authenticate(
            peer_ticket, session_id="peer", expected_tenant="tenant-peer",
            password="synthetic-peer", login_url=plan.login_url,
            identity_url=plan.identity_url,
        )
        with pytest.raises(BrokeredAuthenticationError):
            owner.read_with_reacquisition(owner_login, owner_ticket,
                                          url=base + "/private", plan=plan)
        healthy = peer.read_with_reacquisition(peer_login, peer_ticket,
                                               url=base + "/private", plan=plan)
        assert healthy.exchange.status == 200 and not healthy.reacquired
        assert json.loads(healthy.exchange.response_body)["user"] == "peer"
        peer.close_session(peer_login.key)


@pytest.mark.parametrize("mode", ["bearer", "cookie"])
def test_refreshed_identity_disagreement_blocks_before_get(mode: str) -> None:
    state = RotationState(mode, wrong_identity_tenant_on_refresh=True)
    with rotating_target(state) as base:
        plan = plan_for(base, mode)
        ticket = mission_for(base, plan)
        adapter = BrokeredHttpAdapter(policy_for(base))
        if mode == "bearer":
            login = adapter.authenticate(
                ticket, session_id="initial", expected_tenant="tenant-owner",
                password="synthetic-owner", login_url=plan.login_url,
                identity_url=plan.identity_url,
            )
        else:
            login = adapter.authenticate_cookie_json(
                ticket, session_id="initial", expected_tenant="tenant-owner",
                password="synthetic-owner", login_url=plan.login_url,
                identity_url=plan.identity_url, recipe=plan.cookie_recipe,
            )
        with pytest.raises(BrokeredAuthenticationError) as error:
            adapter.read_with_reacquisition(login, ticket, url=base + "/private", plan=plan)
        assert [item.status for item in error.value.exchanges] == [401, 200, 200]
        assert [row[1] for row in state.requests].count("/private") == 1


def test_second_401_stops_after_one_reacquisition() -> None:
    state = RotationState("bearer", always_unauthorized_owner=True)
    with rotating_target(state) as base:
        plan = plan_for(base, "bearer")
        ticket = mission_for(base, plan)
        adapter = BrokeredHttpAdapter(policy_for(base))
        login = adapter.authenticate(
            ticket, session_id="initial", expected_tenant="tenant-owner",
            password="synthetic-owner", login_url=plan.login_url,
            identity_url=plan.identity_url,
        )
        result = adapter.read_with_reacquisition(
            login, ticket, url=base + "/private", plan=plan,
        )
        assert result.reacquired and result.exchange.status == 401
        assert [row[1] for row in state.requests].count("/private") == 2
        assert len(state.requests) == 6 and state.generation == {"owner": 2}
        adapter.close_session(result.active_login.key)


def test_local_expiry_reacquires_before_get_without_replaying_a_mutation() -> None:
    state = RotationState("cookie")
    with rotating_target(state) as base:
        now = [datetime.now(timezone.utc)]
        plan = plan_for(base, "cookie")
        ticket = mission_for(base, plan, include_csrf=True)
        broker = PersonaSessionBroker(clock=lambda: now[0])
        adapter = BrokeredHttpAdapter(policy_for(base), broker)
        login = adapter.authenticate_cookie_json(
            ticket, session_id="initial", expected_tenant="tenant-owner",
            password="synthetic-owner", login_url=plan.login_url,
            identity_url=plan.identity_url, recipe=plan.cookie_recipe,
            credential_lifetime=timedelta(seconds=1),
        )
        now[0] += timedelta(seconds=2)
        result = adapter.read_with_reacquisition(
            login, ticket, url=base + "/private", plan=plan,
        )
        assert result.reacquired and result.first_exchange is None
        assert [row[1] for row in state.requests].count("/private") == 1
        assert [item.status for item in result.followup_exchanges] == [200, 200, 200]
        assert json.loads(result.exchange.response_body)["generation"] == 2
        adapter.close_session(result.active_login.key)


@pytest.mark.parametrize("mode", ["bearer", "cookie"])
@pytest.mark.parametrize("failure", [
    "healthy", "wrong_tenant", "rate_limited", "login_rate_limited",
])
def test_durable_worker_blocks_one_branch_and_keeps_other_persona_running(
    tmp_path: Path, mode: str, failure: str,
) -> None:
    dsn = os.environ.get("TEST_DATABASE_URL")
    if not dsn:
        pytest.skip("set TEST_DATABASE_URL for PostgreSQL integration tests")
    schema = "refresh_" + uuid4().hex
    migrate(dsn, schema)
    try:
        state = RotationState(mode, wrong_refresh_tenant=failure == "wrong_tenant",
                              rate_limited=failure == "rate_limited",
                              expire_generation=2, wrong_tenant_generation=3,
                              login_rate_limited_generation=(
                                  3 if failure == "login_rate_limited" else None
                              ))
        with rotating_target(state) as base:
            plan = plan_for(base, mode)
            engagement_id = str(uuid4())
            policy = EngagementPolicy(
                engagement_id=engagement_id, allowed_origins=(base,),
                allowed_personas=("owner", "peer"),
                allowed_actions=("authenticate", "read"),
                allowed_ip_networks=("127.0.0.1/32",),
                max_requests=24, max_concurrency=2, allow_mutations=True,
            )
            artifacts = SecureArtifactStore(tmp_path / "artifacts", key=os.urandom(32))
            store = PostgresStore(dsn, engagement_id, schema, artifact_reader=artifacts.get)
            assert store.admit_engagement(policy)
            seeds = [discovery_seed(policy, plan, name) for name in ("owner", "peer")]
            for seed in seeds:
                assert store.admit_ticket(seed)
            with start_egress_proxy(
                policy,
                EgressLimits(
                    allowed_methods=("GET", "POST"), max_requests=policy.max_requests,
                    requests_per_second=100, burst=policy.max_requests,
                ),
                strict_grants=True,
                ticket_admission=lambda ticket: store.current_lease_id(ticket.ticket_id, ticket) is not None,
                grant_active=lambda ticket_id: store.current_lease_id(ticket_id),
            ) as proxy:
                def executor_for_lease(lease):
                    mission = lease.ticket.mission
                    grant = proxy.issue_grant(
                        mission, expires_at=datetime.now(timezone.utc) + timedelta(seconds=30),
                        lease_id=lease.lease_id,
                    )
                    def factory(enforcer, reserve, guard):
                        return ProxiedHttpExecutor(
                            enforcer, proxy, reserve_request=reserve,
                            grant_for_ticket=lambda ticket: grant if ticket == mission else "",
                            auth_guard=guard,
                        )
                    return factory

                worker = AuthenticatedLinkDiscoveryWorker(
                    policy, plan, artifacts, store, executor_for_lease=executor_for_lease,
                )
                summary = asyncio.run(DynamicCoordinator(
                    store, worker, owner="refresh-workers", max_workers=2,
                    max_spend_usd=Decimal("0"), lease_seconds=30,
                    heartbeat_interval_seconds=3, deadline_seconds=30,
                    max_processed_tickets=5,
                ).run_until_idle())
            assert summary.state is RunState.DRAINED
            child_admissions = [event for event in store.events()
                                if event["event_type"] == "TICKET_ADMITTED"
                                and event["ticket_id"] not in {seed.id for seed in seeds}]
            assert len(child_admissions) == 2
            snapshot = store.planning_snapshot(
                tuple(event["ticket_id"] for event in child_admissions), limit=50,
            )
            statuses = {row.persona: row.status for row in snapshot.tickets}
            if failure == "healthy":
                assert statuses == {"owner": TicketStatus.OBSERVED,
                                    "peer": TicketStatus.OBSERVED}
                assert state.generation == {"owner": 3, "peer": 2}
                owner = next(row for row in snapshot.tickets if row.persona == "owner")
                owner_captures = [row for row in snapshot.captures
                                  if row.ticket_id == owner.ticket_id]
                assert {row.action_id for row in owner_captures} >= {
                    "discovery_unauthorized", "login_reacquired",
                    "identity_readback_reacquired", "discovery_target",
                }
                assert [row.status_code for row in owner_captures].count(401) == 1
                assert all(row.evidence_hash in owner.result_evidence_ids
                           for row in owner_captures)
            elif failure == "wrong_tenant":
                assert statuses == {"owner": TicketStatus.BLOCKED,
                                    "peer": TicketStatus.OBSERVED}
                assert state.generation == {"owner": 3, "peer": 2}
                assert [row[1] for row in state.requests].count("/private") == 2
                assert any(capture.action_id == "authentication_failed"
                           and capture.status_code == 401 for capture in snapshot.captures)
            elif failure == "rate_limited":
                assert statuses == {"owner": TicketStatus.BLOCKED,
                                    "peer": TicketStatus.OBSERVED}
                assert state.generation == {"owner": 2, "peer": 2}
                limited = [capture for capture in snapshot.captures
                           if capture.status_code == 429]
                assert len(limited) == 1
                assert ["Retry-After", "7"] in json.loads(
                    artifacts.get(limited[0].evidence_hash)
                )["response_headers"]
                owner_id = next(row.ticket_id for row in snapshot.tickets
                                if row.persona == "owner")
                outcome = [event for event in store.events()
                           if event["event_type"] == "WORKER_RESULT"
                           and event["ticket_id"] == owner_id]
                assert len(outcome) == 1
                assert "Retry-After 7" in outcome[0]["payload"]["detail"]
            else:
                assert statuses == {"owner": TicketStatus.BLOCKED,
                                    "peer": TicketStatus.OBSERVED}
                assert state.generation == {"owner": 3, "peer": 2}
                assert [row[1] for row in state.requests].count("/private") == 2
                limited = [capture for capture in snapshot.captures
                           if capture.status_code == 429]
                assert len(limited) == 1
                assert ["Retry-After", "11"] in json.loads(
                    artifacts.get(limited[0].evidence_hash)
                )["response_headers"]
                owner_id = next(row.ticket_id for row in snapshot.tickets
                                if row.persona == "owner")
                outcome = [event for event in store.events()
                           if event["event_type"] == "WORKER_RESULT"
                           and event["ticket_id"] == owner_id]
                assert len(outcome) == 1
                assert "Retry-After 11" in outcome[0]["payload"]["detail"]
            used, cap = store.request_usage()
            assert used == len(state.requests) <= cap and cap == 24
    finally:
        with psycopg.connect(dsn, autocommit=True) as conn:
            conn.execute(sql.SQL("DROP SCHEMA IF EXISTS {} CASCADE").format(sql.Identifier(schema)))


def test_descriptor_binds_to_reacquired_identity_generation() -> None:
    assert _capture_auth({"request_headers": [
        ["Authorization", "Bearer one"], ["Cookie", "session=two"],
    ]}) is None
    assert _capture_auth({"request_headers": [
        ["Authorization", "Bearer one"], ["authorization", "Bearer two"],
    ]}) is None
    base = "http://127.0.0.1:8015"
    engagement = "reacquired-descriptor"
    raw_by_ref: dict[str, bytes] = {}
    captures_by_ticket: dict[str, list[PlanningCapture]] = {}

    def capture(
        ticket: str, persona: str, action: str, method: str, url: str,
        token: str, payload: dict,
    ) -> str:
        raw = json.dumps({
            "method": method, "url": url, "status": 200,
            "request_headers": [["Authorization", f"Bearer {token}"]],
            "response_body_b64": base64.b64encode(json.dumps(payload).encode()).decode(),
        }, sort_keys=True).encode()
        ref = hashlib.sha256(raw).hexdigest()
        raw_by_ref[ref] = raw
        captures_by_ticket.setdefault(ticket, []).append(PlanningCapture(
            capture_id=ref[:16], ticket_id=ticket, evidence_hash=ref,
            observed_at=datetime.now(timezone.utc), persona_id=persona,
            tenant_id=f"tenant-{persona}", action_id=action, method=method,
            status_code=200, route_template=None, owner_persona_id=None,
            owner_tenant_id=None, ownership_artifact_id=None,
            state_before_artifact_id=None, state_after_artifact_id=None,
        ))
        return ref

    object_refs: dict[str, str] = {}
    for persona, object_id in (("owner", "owner-record"), ("peer", "peer-record")):
        object_url = f"{base}/records/{object_id}"
        export_url = object_url + "/export"
        object_ticket = persona + "-object"
        export_ticket = persona + "-export"
        original_token = persona + "-old"
        target_token = persona + "-fresh" if persona == "owner" else original_token
        identity = {"user": persona, "tenant": f"tenant-{persona}"}
        capture(object_ticket, persona, "login", "POST", base + "/session",
                original_token, identity)
        capture(object_ticket, persona, "identity_readback", "GET", base + "/api/me",
                original_token, identity)
        if persona == "owner":
            capture(object_ticket, persona, "login_reacquired", "POST",
                    base + "/session", target_token, identity)
            object_refs["renewed_identity"] = capture(
                object_ticket, persona, "identity_readback_reacquired", "GET",
                base + "/api/me", target_token, identity,
            )
            object_refs["renewed_login"] = captures_by_ticket[object_ticket][-2].evidence_hash
            object_refs["original_identity"] = captures_by_ticket[object_ticket][1].evidence_hash
        capture(object_ticket, persona, "discovery_target", "GET", object_url,
                target_token, {"id": object_id, "owner": persona,
                               "tenant": f"tenant-{persona}", "href": object_url,
                               "export_href": export_url})
        capture(export_ticket, persona, "login", "POST", base + "/session",
                persona + "-export", identity)
        capture(export_ticket, persona, "identity_readback", "GET", base + "/api/me",
                persona + "-export", identity)
        capture(export_ticket, persona, "discovery_target", "GET", export_url,
                persona + "-export", {"id": object_id, "owner": persona,
                                      "tenant": f"tenant-{persona}",
                                      "kind": "private_export",
                                      "marker": f"private-{persona}-whole-value"})

    tickets = tuple(PlanningTicket(
        ticket_id=ticket_id, persona=ticket_id.split("-")[0],
        status=TicketStatus.OBSERVED, prerequisites=(),
        permitted_actions=("authenticate", "read"), resource_locks=(),
        attempt=1, requests_reserved=len(rows), request_budget=6,
        result_evidence_ids=tuple(row.evidence_hash for row in rows),
        result_evidence_truncated=False,
    ) for ticket_id, rows in captures_by_ticket.items())
    snapshot = PlanningSnapshot(
        engagement_id=engagement, policy_version="v1", policy_hash="local-hash",
        generated_at=datetime.now(timezone.utc), highest_event_id=1,
        tickets=tickets,
        captures=tuple(row for rows in captures_by_ticket.values() for row in rows),
        observations=(), events=(), captures_truncated=False,
        observations_truncated=False, events_truncated=False,
    )

    class Store:
        def planning_snapshot(self, _ticket_ids, *, after_event_id=0, limit=100):
            return snapshot

    policy = EngagementPolicy(
        engagement_id=engagement, allowed_origins=(base,),
        allowed_personas=("owner", "peer"), allowed_actions=("authenticate", "read"),
        allowed_ip_networks=("127.0.0.1/32",), allow_mutations=True,
    )
    descriptors = derive_observed_objects(
        Store(), raw_by_ref.__getitem__, tuple(captures_by_ticket),
        owner_persona="owner", owner_tenant="tenant-owner",
        attacker_persona="peer", attacker_tenant="tenant-peer", policy=policy,
    )
    assert len(descriptors) == 1
    assert descriptors[0].owner_identity_ref == object_refs["renewed_identity"]
    assert descriptors[0].owner_login_ref == object_refs["renewed_login"]
    assert descriptors[0].owner_identity_ref != object_refs["original_identity"]
