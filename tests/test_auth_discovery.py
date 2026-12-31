"""Local held-out authenticated discovery with durable exact-link provenance."""

from __future__ import annotations

import asyncio
from contextlib import contextmanager
from dataclasses import replace
from datetime import datetime, timedelta, timezone
from decimal import Decimal
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
from threading import Thread
from uuid import uuid4

import psycopg
from psycopg import sql
import pytest

from swarm_harness.auth_discovery import (
    AuthPlan, AuthenticatedLinkDiscoveryWorker, DiscoveryBlocked,
    _link_limitations, _links, _safe_link, _scan_links,
    derive_observed_objects, discovery_seed,
)
from swarm_harness.artifacts import ArtifactStore
from swarm_harness.brokered_http import (
    BrokeredAuthenticationError, BrokeredHttpAdapter, CookieLoginRecipe,
)
from swarm_harness.contracts import EngagementPolicy, MissionTicket
from swarm_harness.coordination import DynamicCoordinator, Lease, RunState, WorkerVerdict
from swarm_harness.egress_proxy import EgressLimits, start_egress_proxy
from swarm_harness.heldout_target import HeldoutCase, start_heldout_target
from swarm_harness.policy import PolicyEnforcer
from swarm_harness.persona_sessions import PersonaSessionBroker, SessionExpired
from swarm_harness.proxied_http import ProxiedHttpExecutor
from swarm_harness.secure_artifacts import SecureArtifactStore
from swarm_harness.storage import PostgresStore, StoredTicket, migrate


def test_link_extraction_preserves_observed_vs_unobserved_route_boundary() -> None:
    assert _links({"collections": [{"href": "/items", "export_href": "/skip"}]}, max_links=8) == ("/items",)
    assert _links({"id": "x", "owner": "a", "tenant": "t",
                   "href": "/items/x", "export_href": "/items/x/export"},
                  max_links=8) == ("/items/x/export",)
    policy = EngagementPolicy(
        engagement_id="local", allowed_origins=("http://127.0.0.1:8000",),
        allowed_personas=("a",), allowed_actions=("read",),
        allowed_ip_networks=("127.0.0.1/32",),
    )
    enforcer = PolicyEnforcer(policy)
    with pytest.raises(DiscoveryBlocked):
        _safe_link("http://127.0.0.1:8000/items", "/item?signature=secret", enforcer)
    with pytest.raises(DiscoveryBlocked):
        _safe_link("http://127.0.0.1:8000/items", "http://user:pass@127.0.0.1:8000/item", enforcer)


def test_safe_discovery_links_survive_early_invalid_and_duplicate_hrefs(tmp_path: Path) -> None:
    base = "http://127.0.0.1:8000"
    policy = EngagementPolicy(
        engagement_id="local", allowed_origins=(base,),
        allowed_personas=("owner",), allowed_actions=("authenticate", "read"),
        excluded_path_prefixes=("/excluded",),
        allowed_ip_networks=("127.0.0.1/32",), allow_mutations=True,
    )
    plan = AuthPlan(base + "/session", base + "/identity",
                    {"owner": "tenant-owner"}, lambda _persona: "synthetic-password")
    worker = AuthenticatedLinkDiscoveryWorker(
        policy, plan, ArtifactStore(tmp_path / "artifacts"), object(),
        executor_for_lease=lambda _lease: None, max_links_per_response=2,
    )
    parent = discovery_seed(policy, plan, "owner").mission
    source_url = base + "/root"
    advertised = {"links": [
        {"href": source_url},
        {"href": base + "/session"},
        {"href": base + "/identity"},
        {"href": "/excluded/records"},
        {"href": "/records?signature=secret"},
        {"href": "http://127.0.0.1:8010/foreign"},
        {"href": "/%2e%2e/admin"},
        {"href": "/records?signature=secret"},
        {"href": "/workflow/approval"},
        {"href": "/workflow/next"},
        {"href": "/workflow/third"},
    ]}
    children, truncated, omitted = worker._children_from_payload(
        parent, source_url, advertised,
    )
    assert not truncated
    assert omitted == 1  # Third safe route was scanned but not scheduled.
    assert "1 scanned valid routes not scheduled by fan-out cap" in (
        _link_limitations(truncated, omitted)
    )
    assert [child.mission.target_url for child in children] == [
        base + "/workflow/approval", base + "/workflow/next",
    ]
    assert all(child.mission.prerequisites == (parent.ticket_id,)
               for child in children)
    assert all(child.mission.request_budget == 6 for child in children)

    scan = _scan_links({"links": [
        {"href": f"/record?signature={index}"} for index in range(65)
    ]}, max_links=64)
    assert len(scan.hrefs) == 64 and scan.truncated
    children, truncated, omitted = worker._children_from_payload(
        parent, source_url,
        {"links": [{"href": "/workflow/approval"}] + [
            {"href": f"/record?signature={index}"} for index in range(65)
        ]},
    )
    assert [child.mission.target_url for child in children] == [
        base + "/workflow/approval",
    ]
    assert truncated  # The remaining advertised routes were not evaluated.
    assert omitted == 0  # Invalid signed routes do not count as safe fan-out.
    assert "later routes unexamined" in _link_limitations(truncated, omitted)


def test_duplicate_link_from_distinct_parents_keeps_distinct_provenance(tmp_path: Path) -> None:
    base = "http://127.0.0.1:8000"
    policy = EngagementPolicy(
        engagement_id="local", allowed_origins=(base,),
        allowed_personas=("a",), allowed_actions=("authenticate", "read"),
        allowed_ip_networks=("127.0.0.1/32",), allow_mutations=True,
    )
    plan = AuthPlan(base + "/session", base + "/identity", {"a": "tenant-a"},
                    lambda _persona: "synthetic-password")
    worker = AuthenticatedLinkDiscoveryWorker(
        policy, plan, ArtifactStore(tmp_path / "artifacts"), object(),
        executor_for_lease=lambda _lease: None,
    )
    first, second = discovery_seed(policy, plan, "a").mission, discovery_seed(policy, plan, "a").mission
    url = base + "/records/one"
    first_child, same_child = worker._child(first, url), worker._child(first, url)
    second_child = worker._child(second, url)
    assert first_child.ticket_id == same_child.ticket_id
    assert first_child.ticket_id != second_child.ticket_id
    assert first_child.prerequisites == (first.ticket_id,)
    assert second_child.prerequisites == (second.ticket_id,)
    assert _links({"items": [{"href": url}, {"href": url}]}, max_links=8) == (url,)
    assert first.permitted_tools == ("proxied_http",)
    direct = StoredTicket.from_mission(replace(first, permitted_tools=("http",)))
    blocked = asyncio.run(worker.execute(Lease(direct, "local-lease", "local-owner", 1, 100, None)))
    assert blocked.verdict is WorkerVerdict.BLOCKED
    assert blocked.detail == "Discovery admission blocked (DiscoveryBlocked)"


def test_discovery_login_transport_timeout_is_incomplete_not_auth_denial(tmp_path: Path) -> None:
    base = "http://127.0.0.1:8000"
    policy = EngagementPolicy(
        engagement_id="local-timeout", allowed_origins=(base,),
        allowed_personas=("owner",), allowed_actions=("authenticate", "read"),
        allowed_ip_networks=("127.0.0.1/32",), allow_mutations=True,
    )
    plan = AuthPlan(base + "/session", base + "/identity",
                    {"owner": "tenant-owner"}, lambda _persona: "synthetic-password")

    class Store:
        def ticket_ancestor_depth(self, _ticket_id: str) -> int:
            return 0

    class TimedOutExecutor:
        def request(self, *_args, **_kwargs):
            raise TimeoutError("synthetic relay timeout")

    worker = AuthenticatedLinkDiscoveryWorker(
        policy, plan, ArtifactStore(tmp_path / "artifacts"), Store(),
        executor_for_lease=lambda _lease: lambda *_args: TimedOutExecutor(),
    )
    ticket = discovery_seed(policy, plan, "owner")
    result = asyncio.run(worker.execute(Lease(
        ticket, "local-timeout-lease", "local-owner", 1, 100, None,
    )))
    assert result.verdict is WorkerVerdict.INCOMPLETE
    assert "TimeoutError" in result.detail
    assert not result.evidence_ids


def test_discovery_does_not_persist_authentication_exception_text(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    base = "http://127.0.0.1:8000"
    policy = EngagementPolicy(
        engagement_id="local-private-detail", allowed_origins=(base,),
        allowed_personas=("owner",), allowed_actions=("authenticate", "read"),
        allowed_ip_networks=("127.0.0.1/32",), allow_mutations=True,
    )
    plan = AuthPlan(base + "/session", base + "/identity",
                    {"owner": "tenant-owner"}, lambda _persona: "unused-password")

    class Store:
        def ticket_ancestor_depth(self, _ticket_id: str) -> int:
            return 0

    worker = AuthenticatedLinkDiscoveryWorker(
        policy, plan, ArtifactStore(tmp_path / "artifacts"), Store(),
        executor_for_lease=lambda _lease: None,
    )
    secret = "https://user:password@target.invalid/?token=hidden"

    def fail_authentication(*_args, **_kwargs):
        raise BrokeredAuthenticationError(secret)

    monkeypatch.setattr(BrokeredHttpAdapter, "authenticate", fail_authentication)
    ticket = discovery_seed(policy, plan, "owner")
    result = asyncio.run(worker.execute(Lease(
        ticket, "private-detail-lease", "local-owner", 1, 100, None,
    )))
    assert result.verdict is WorkerVerdict.BLOCKED
    assert result.detail == "Authentication blocked (BrokeredAuthenticationError)"
    assert secret not in result.detail


@contextmanager
def _cookie_target():
    sessions: dict[str, str] = {}
    state = {"writes": 0}

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, _format, *_args):
            pass

        def send_json(self, status, payload, cookie=None):
            body = json.dumps(payload).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            if cookie:
                self.send_header("Set-Cookie", f"proof_session={cookie}; HttpOnly; SameSite=Lax; Path=/")
            self.end_headers()
            self.wfile.write(body)

        def do_POST(self):  # noqa: N802
            if self.path == "/auth/start":
                body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                if body != {"username": "auditor", "password": "synthetic-password"}:
                    self.send_json(401, {"error": "login"})
                    return
                cookie = "token" + str(len(sessions) + 1)
                sessions[cookie] = "auditor"
                self.send_json(200, {"user": "auditor", "tenant": "org-a",
                                     "challenge": "csrf-value"}, cookie)
                return
            if self.path == "/state" and self.headers.get("Cookie") in {
                f"proof_session={cookie}" for cookie in sessions
            } and self.headers.get("X-Flow-Token") == "csrf-value":
                state["writes"] += 1
                self.send_json(200, {"writes": state["writes"]})
                return
            self.send_json(403, {"error": "csrf-or-session"})

        def do_GET(self):  # noqa: N802
            if self.path == "/whoami" and self.headers.get("Cookie") in {
                f"proof_session={cookie}" for cookie in sessions
            }:
                self.send_json(200, {"user": "auditor", "tenant": "org-a"})
                return
            self.send_json(401, {"error": "identity"})

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{server.server_port}", state
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=3)


def test_configured_cookie_csrf_login_expires_and_requires_fresh_readback() -> None:
    with _cookie_target() as (base, state):
        now = [datetime.now(timezone.utc)]
        policy = EngagementPolicy(
            engagement_id="cookie-local", allowed_origins=(base,),
            allowed_personas=("auditor",),
            allowed_actions=("authenticate", "read", "write"),
            allowed_ip_networks=("127.0.0.1/32",),
            max_requests=9, allow_mutations=True,
        )
        ticket = MissionTicket(
            engagement_id=policy.engagement_id, target_url=base + "/whoami",
            persona="auditor", hypothesis="capture configured cookie session",
            permitted_tools=("http",), permitted_actions=("authenticate", "read", "write"),
            expected_evidence=("login", "identity", "state"),
            success_criterion="captured CSRF protected write", stop_criterion="expired session",
            request_budget=6,
            request_allowlist=(("POST", base + "/auth/start"),
                               ("GET", base + "/whoami"), ("POST", base + "/state")),
        )
        adapter = BrokeredHttpAdapter(policy, PersonaSessionBroker(clock=lambda: now[0]))
        recipe = CookieLoginRecipe("proof_session", "challenge", "X-Flow-Token")
        login = adapter.authenticate_cookie_json(
            ticket, session_id="first", expected_tenant="org-a",
            password="synthetic-password", login_url=base + "/auth/start",
            identity_url=base + "/whoami", recipe=recipe,
            credential_lifetime=timedelta(seconds=1),
        )
        effect = adapter.request(login.key, ticket, method="POST", url=base + "/state",
                                 action="write")
        assert effect.status == 200 and state["writes"] == 1
        assert ("X-Flow-Token", "csrf-value") in effect.request_headers
        now[0] += timedelta(seconds=2)
        with pytest.raises(SessionExpired):
            adapter.request(login.key, ticket, method="POST", url=base + "/state",
                            action="write")
        assert state["writes"] == 1
        renewed = adapter.authenticate_cookie_json(
            ticket, session_id="second", expected_tenant="org-a",
            password="synthetic-password", login_url=base + "/auth/start",
            identity_url=base + "/whoami", recipe=recipe,
            credential_lifetime=timedelta(seconds=1),
        )
        assert renewed.status.identity_verified
        assert renewed.login_exchange.response_headers != login.login_exchange.response_headers


def test_wrong_bearer_password_blocks_before_identity_or_discovery() -> None:
    with start_heldout_target(HeldoutCase.fresh(312)) as target:
        access = target.access
        base = access.base_url
        owner = next(account for account in access.accounts if account.username == "owner")
        policy = EngagementPolicy(
            engagement_id="wrong-password", allowed_origins=(base,),
            allowed_personas=("owner",), allowed_actions=("authenticate", "read"),
            allowed_ip_networks=("127.0.0.1/32",), allow_mutations=True,
        )
        ticket = MissionTicket(
            engagement_id=policy.engagement_id, target_url=base + "/api/me",
            persona="owner", hypothesis="confirm login before discovery",
            permitted_tools=("http",), permitted_actions=("authenticate", "read"),
            expected_evidence=("login", "identity"),
            success_criterion="identity proof", stop_criterion="login denied",
            request_budget=2,
            request_allowlist=(("POST", base + "/session"),
                               ("GET", base + "/api/me")),
        )
        adapter = BrokeredHttpAdapter(policy)
        with pytest.raises(BrokeredAuthenticationError) as error:
            adapter.authenticate(
                ticket, session_id="denied", expected_tenant=owner.tenant,
                password="deliberately-wrong", login_url=base + "/session",
                identity_url=base + "/api/me",
            )
        assert len(error.value.exchanges) == 1
        assert error.value.exchanges[0].status == 401
        assert [row.path for row in target.state.requests] == ["/session"]


@pytest.mark.parametrize("seed", [619, 2207])
def test_heldout_discovery_is_durable_and_uses_only_advertised_links(
    tmp_path: Path, seed: int,
) -> None:
    dsn = os.environ.get("TEST_DATABASE_URL")
    if not dsn:
        pytest.skip("set TEST_DATABASE_URL for PostgreSQL integration tests")
    schema = "auth_discovery_" + uuid4().hex
    migrate(dsn, schema)
    try:
        with start_heldout_target(HeldoutCase.fresh(seed)) as target:
            access = target.access  # The worker never receives target.truth/state.
            base = access.base_url
            engagement_id = str(uuid4())
            policy = EngagementPolicy(
                engagement_id=engagement_id, allowed_origins=(base,),
                allowed_personas=("owner", "peer"),
                allowed_actions=("authenticate", "read"),
                allowed_ip_networks=("127.0.0.1/32",),
                max_requests=160, max_concurrency=2, allow_mutations=True,
            )
            accounts = {account.username: account for account in access.accounts}
            plan = AuthPlan(
                base + "/session", base + "/api/me",
                {name: accounts[name].tenant for name in ("owner", "peer")},
                lambda name: accounts[name].password,
            )
            artifacts = SecureArtifactStore(tmp_path / "artifacts", key=os.urandom(32))
            store = PostgresStore(dsn, engagement_id, schema, artifact_reader=artifacts.get)
            assert store.admit_engagement(policy)
            for persona in ("owner", "peer"):
                assert store.admit_ticket(discovery_seed(policy, plan, persona))

            with start_egress_proxy(
                policy,
                EgressLimits(allowed_methods=("GET", "POST"),
                             max_requests=policy.max_requests,
                             requests_per_second=100, burst=policy.max_requests),
                strict_grants=True,
                ticket_admission=lambda ticket: store.current_lease_id(ticket.ticket_id, ticket) is not None,
                grant_active=lambda ticket_id: store.current_lease_id(ticket_id),
            ) as proxy:
                def executor_for_lease(lease):
                    mission = lease.ticket.mission
                    grant = proxy.issue_grant(
                        mission, expires_at=datetime.now(timezone.utc) + timedelta(seconds=90),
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
                    store, worker, owner="link-discovery", max_workers=2,
                    max_spend_usd=Decimal("0"), lease_seconds=90,
                    heartbeat_interval_seconds=5, deadline_seconds=90,
                    max_processed_tickets=60,
                ).run_until_idle())
            assert summary.state is RunState.DRAINED, summary
            assert summary.blocked == 0, summary
            admitted = tuple(dict.fromkeys(event["ticket_id"] for event in store.events()
                                          if event["event_type"] == "TICKET_ADMITTED"))
            assert 16 < len(admitted) <= 64
            descriptors = derive_observed_objects(
                store, artifacts.get, admitted, owner_persona="owner",
                owner_tenant=accounts["owner"].tenant, attacker_persona="peer",
                attacker_tenant=accounts["peer"].tenant, policy=policy,
            )
            assert descriptors
            assert all(item.evidence_tier == "OBSERVED" for item in descriptors)
            assert all(item.candidate_source_ref == item.owner_object_ref for item in descriptors)
            assert all(item.protected_value.startswith("controlled-") for item in descriptors)
            assert all(item.owner_candidate_ref and item.attacker_candidate_ref
                       and item.owner_login_ref and item.attacker_login_ref for item in descriptors)
            assert all(item.source_ticket_ids and item.candidate_url.startswith(base)
                       and item.attacker_candidate_url.startswith(base) for item in descriptors)
            assert any(item.owner_object_id != item.attacker_object_id for item in descriptors)
            assert not any("private_value" in repr(item) or "controlled-owner-" in repr(item)
                           for item in descriptors)
            assert all(store.ticket_ancestor_depth(item.source_ticket_ids[1]) <= 4
                       for item in descriptors)
            # The target's own request log is used only as an independent test
            # check: discovery never requested a foreign owner's export as peer.
            assert all(not (row.persona == "peer" and row.path == item.candidate_url[len(base):])
                       for row in target.state.requests for item in descriptors)
            without_owner_export = tuple(
                ticket_id for ticket_id in admitted
                if ticket_id not in {item.source_ticket_ids[1] for item in descriptors}
            )
            assert derive_observed_objects(
                store, artifacts.get, without_owner_export, owner_persona="owner",
                owner_tenant=accounts["owner"].tenant, attacker_persona="peer",
                attacker_tenant=accounts["peer"].tenant, policy=policy,
            ) == ()  # An observed href alone is still an inferred route.
            for ref in {item.owner_candidate_ref for item in descriptors}:
                (artifacts.objects / ref).unlink()
            assert derive_observed_objects(
                store, artifacts.get, admitted, owner_persona="owner",
                owner_tenant=accounts["owner"].tenant, attacker_persona="peer",
                attacker_tenant=accounts["peer"].tenant, policy=policy,
            ) == ()
    finally:
        with psycopg.connect(dsn, autocommit=True) as conn:
            conn.execute(sql.SQL("DROP SCHEMA IF EXISTS {} CASCADE").format(sql.Identifier(schema)))
