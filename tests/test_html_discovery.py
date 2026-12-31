"""Local two-persona authenticated HTML/JS capture and admission tests."""

from __future__ import annotations

import asyncio
from contextlib import contextmanager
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

from swarm_harness.auth_discovery import AuthPlan, DiscoveryBlocked
from swarm_harness.artifacts import ArtifactStore
from swarm_harness.autonomous_html import (
    AutonomousHtmlRouteController, HtmlLoopLimits, RegisteredHtmlCaptureWorker,
)
from swarm_harness.contracts import EngagementPolicy, TicketStatus
from swarm_harness.coordination import DynamicCoordinator, Lease, RunState, WorkerVerdict
from swarm_harness.egress_proxy import EgressLimits, start_egress_proxy
from swarm_harness.html_discovery import (
    ApprovedReadRoute, AuthenticatedResourceCaptureWorker, RouteTier,
    admit_approved_read_route, html_seed, route_candidates_from_capture,
)
from swarm_harness.policy import PolicyBlocked
from swarm_harness.proxied_http import ProxiedHttpExecutor
from swarm_harness.secure_artifacts import SecureArtifactStore
from swarm_harness.storage import PostgresStore, migrate


def test_html_capture_does_not_persist_credential_lookup_text(tmp_path: Path) -> None:
    base = "http://127.0.0.1:8000"
    policy = EngagementPolicy(
        engagement_id="html-private-detail", allowed_origins=(base,),
        allowed_personas=("owner",), allowed_actions=("authenticate", "read"),
        allowed_ip_networks=("127.0.0.1/32",), allow_mutations=True,
    )
    secret = "password=hidden-value"

    def missing_credential(_persona: str) -> str:
        raise RuntimeError(secret)

    plan = AuthPlan(base + "/session", base + "/identity",
                    {"owner": "tenant-owner"}, missing_credential)
    worker = AuthenticatedResourceCaptureWorker(
        policy, plan, ArtifactStore(tmp_path / "artifacts"), object(),
        executor_for_lease=lambda _lease: None,
    )
    ticket = html_seed(policy, plan, "owner", base + "/workspace")
    result = asyncio.run(worker.execute(Lease(
        ticket, "private-detail-lease", "local-owner", 1, 100, None,
    )))
    assert result.verdict is WorkerVerdict.BLOCKED
    assert result.detail == "Authenticated capture blocked (DiscoveryBlocked)"
    assert secret not in result.detail


@contextmanager
def _html_target():
    sessions: dict[str, str] = {}
    requests: list[tuple[str, str]] = []

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, _format, *_args):
            pass

        def send_body(self, status: int, content_type: str, body: bytes):
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def send_json(self, status: int, payload: dict):
            self.send_body(status, "application/json", json.dumps(payload).encode())

        def do_POST(self):  # noqa: N802
            if self.path != "/session":
                self.send_json(404, {"error": "missing"})
                return
            try:
                supplied = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            except (ValueError, KeyError):
                self.send_json(400, {"error": "malformed"})
                return
            user = supplied.get("username")
            if (user not in {"owner", "peer"}
                    or supplied.get("password") != f"local-{user}-password"):
                self.send_json(401, {"error": "login"})
                return
            token = f"local-token-{user}-{len(sessions) + 1}"
            sessions[token] = user
            self.send_json(200, {"user": user, "tenant": f"tenant-{user}",
                                 "token_type": "Bearer", "access_token": token})

        def do_GET(self):  # noqa: N802
            auth = self.headers.get("Authorization", "")
            token = auth.removeprefix("Bearer ") if auth.startswith("Bearer ") else ""
            user = sessions.get(token)
            if user is None:
                self.send_json(401, {"error": "session"})
                return
            requests.append((user, self.path))
            if self.path == "/api/me":
                self.send_json(200, {"user": user, "tenant": f"tenant-{user}"})
            elif self.path == "/home":
                html = (b"<!doctype html><title>Local fixture</title>"
                        b"<a href='/api/owned'>Owned data</a>"
                        b"<a href='/excluded/do-not-read'>Excluded</a>"
                        b"<a href='https://outside.example/other'>Outside</a>"
                        b"<a href='/api/signed?token=fixture'>Signed</a>"
                        b"<script src='/static/app.js'></script>")
                self.send_body(200, "text/html; charset=utf-8", html)
            elif self.path == "/static/app.js":
                self.send_body(200, "application/javascript", (
                    b"const next='/api/internal'; const later=\"/api/owned\";"
                    b"const signed='/api/secret?key=fixture';"
                    b"const normalized='/api/../admin';"
                ))
            elif self.path == "/base-doc":
                self.send_body(200, "text/html", (
                    b"<base href='/section/'><a href='next'>next</a>"
                ))
            elif self.path == "/crowded":
                self.send_body(200, "text/html", b"".join(
                    f"<a href='/api/item-{index}'>item</a>".encode()
                    for index in range(40)
                ))
            elif self.path == "/oversize":
                self.send_body(200, "text/html", b"A" * (128 * 1024 + 1))
            elif self.path == "/api/internal":
                self.send_json(200, {"owner": user, "value": "synthetic-only"})
            elif self.path == "/api/owned":
                self.send_json(200, {"owner": user, "value": "synthetic-only"})
            else:
                self.send_json(404, {"error": "missing"})

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    server.daemon_threads = True
    thread = Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{server.server_port}", requests
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=3)


def _run_idle(store, worker) -> None:
    summary = asyncio.run(DynamicCoordinator(
        store, worker, owner="html-local-fixture", max_workers=2,
        max_spend_usd=Decimal("0"), lease_seconds=90,
        heartbeat_interval_seconds=5, deadline_seconds=30,
        max_processed_tickets=8,
    ).run_until_idle())
    assert summary.state is RunState.DRAINED, summary
    assert summary.blocked == 0, summary


def _target_artifact(store, ticket_id: str) -> str:
    snapshot = store.planning_snapshot((ticket_id,), limit=200)
    assert snapshot.tickets[0].status is TicketStatus.OBSERVED
    return next(row.evidence_hash for row in snapshot.captures
                if row.action_id == "html_target")


def test_local_two_persona_html_and_js_routes_require_exact_approval(tmp_path: Path) -> None:
    dsn = os.environ.get("TEST_DATABASE_URL")
    if not dsn:
        pytest.skip("set TEST_DATABASE_URL for PostgreSQL integration test")
    schema = "html_discovery_" + uuid4().hex
    migrate(dsn, schema)
    try:
        with _html_target() as (base, requests):
            policy = EngagementPolicy(
                engagement_id=str(uuid4()), allowed_origins=(base,),
                allowed_personas=("owner", "peer"),
                allowed_actions=("authenticate", "read"),
                excluded_path_prefixes=("/excluded",),
                allowed_ip_networks=("127.0.0.1/32",),
                max_requests=80, max_concurrency=2, allow_mutations=True,
            )
            plan = AuthPlan(base + "/session", base + "/api/me",
                            {"owner": "tenant-owner", "peer": "tenant-peer"},
                            lambda user: f"local-{user}-password")
            with pytest.raises(PolicyBlocked):
                html_seed(policy, plan, "owner", base + "/excluded/do-not-read")
            with pytest.raises(DiscoveryBlocked):
                html_seed(policy, plan, "owner", base + "/api/signed?token=fixture")
            artifacts = SecureArtifactStore(tmp_path / "artifacts", key=os.urandom(32))
            store = PostgresStore(dsn, policy.engagement_id, schema,
                                  artifact_reader=artifacts.get)
            assert store.admit_engagement(policy)
            seeds = {persona: html_seed(policy, plan, persona, base + "/home")
                     for persona in ("owner", "peer")}
            for seed in seeds.values():
                assert store.admit_ticket(seed)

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

                worker = AuthenticatedResourceCaptureWorker(
                    policy, plan, artifacts, store, executor_for_lease=executor_for_lease,
                )
                _run_idle(store, worker)
                assert not any(path in {"/static/app.js", "/api/internal", "/api/owned"}
                               for _user, path in requests)
                refs = {persona: _target_artifact(store, seed.id)
                        for persona, seed in seeds.items()}
                owner_routes = route_candidates_from_capture(
                    store, artifacts.get, policy, plan, seeds["owner"].id, refs["owner"],
                )
                peer_routes = route_candidates_from_capture(
                    store, artifacts.get, policy, plan, seeds["peer"].id, refs["peer"],
                )
                assert {row.exact_url for row in owner_routes} == {
                    base + "/api/owned", base + "/static/app.js",
                }
                assert all(row.tier is RouteTier.HTML_ADVERTISED for row in owner_routes)
                assert all(row.persona == "peer" for row in peer_routes)
                with pytest.raises(DiscoveryBlocked):
                    admit_approved_read_route(
                        store, artifacts.get, policy, plan,
                        ApprovedReadRoute(seeds["owner"].id, refs["owner"],
                                          base + "/api/internal", "forged route"),
                    )
                with pytest.raises(DiscoveryBlocked):
                    admit_approved_read_route(
                        store, artifacts.get, policy, plan,
                        ApprovedReadRoute(seeds["owner"].id, refs["peer"],
                                          base + "/static/app.js", "cross-persona source"),
                    )

                script_ticket = admit_approved_read_route(
                    store, artifacts.get, policy, plan,
                    ApprovedReadRoute(seeds["owner"].id, refs["owner"],
                                      base + "/static/app.js", "Inspect advertised script"),
                )
                assert script_ticket.mission.prerequisites == (seeds["owner"].id,)
                assert ("GET", base + "/api/internal") not in script_ticket.mission.request_allowlist
                _run_idle(store, worker)
                assert ("owner", "/static/app.js") in requests
                assert not any(path == "/api/internal" for _user, path in requests)

                js_ref = _target_artifact(store, script_ticket.id)
                js_routes = route_candidates_from_capture(
                    store, artifacts.get, policy, plan, script_ticket.id, js_ref,
                )
                assert {row.exact_url for row in js_routes} == {
                    base + "/api/internal", base + "/api/owned",
                }
                assert all(row.tier is RouteTier.INFERRED_JS for row in js_routes)
                inferred_ticket = admit_approved_read_route(
                    store, artifacts.get, policy, plan,
                    ApprovedReadRoute(script_ticket.id, js_ref,
                                      base + "/api/internal", "Check inferred local read"),
                )
                _run_idle(store, worker)
                assert ("owner", "/api/internal") in requests
                assert ("peer", "/api/internal") not in requests
                assert store.planning_snapshot((inferred_ticket.id,), limit=200).tickets[0].status is TicketStatus.OBSERVED
                assert any(row["event_type"] == "TICKET_EVIDENCE_DERIVED"
                           and row["ticket_id"] == inferred_ticket.id for row in store.events())
                crowded = html_seed(policy, plan, "owner", base + "/crowded")
                oversized = html_seed(policy, plan, "peer", base + "/oversize")
                base_doc = html_seed(policy, plan, "owner", base + "/base-doc")
                assert store.admit_ticket(crowded)
                assert store.admit_ticket(oversized)
                assert store.admit_ticket(base_doc)
                _run_idle(store, worker)
                assert [row.exact_url for row in route_candidates_from_capture(
                    store, artifacts.get, policy, plan, base_doc.id,
                    _target_artifact(store, base_doc.id),
                )] == [base + "/section/next"]
                with pytest.raises(DiscoveryBlocked):
                    route_candidates_from_capture(
                        store, artifacts.get, policy, plan, crowded.id,
                        _target_artifact(store, crowded.id),
                    )
                with pytest.raises(DiscoveryBlocked):
                    route_candidates_from_capture(
                        store, artifacts.get, policy, plan, oversized.id,
                        _target_artifact(store, oversized.id),
                    )
                (artifacts.objects / js_ref).unlink()
                with pytest.raises(DiscoveryBlocked):
                    route_candidates_from_capture(
                        store, artifacts.get, policy, plan, script_ticket.id, js_ref,
                    )

                bad_seed = html_seed(policy, plan, "peer", base + "/static/app.js")
                assert store.admit_ticket(bad_seed)
                bad_plan = AuthPlan(base + "/session", base + "/api/me",
                                    plan.tenant_by_persona, lambda _user: "wrong-password")
                bad_worker = AuthenticatedResourceCaptureWorker(
                    policy, bad_plan, artifacts, store, executor_for_lease=executor_for_lease,
                )
                failed = asyncio.run(DynamicCoordinator(
                    store, bad_worker, owner="html-bad-auth", max_workers=1,
                    max_spend_usd=Decimal("0"), lease_seconds=90,
                    heartbeat_interval_seconds=5, deadline_seconds=20,
                    max_processed_tickets=2,
                ).run_until_idle())
                assert failed.blocked == 1, failed
                assert store.planning_snapshot((bad_seed.id,), limit=200).tickets[0].status is TicketStatus.BLOCKED
                assert ("peer", "/static/app.js") not in requests
    finally:
        with psycopg.connect(dsn, autocommit=True) as conn:
            conn.execute(sql.SQL("DROP SCHEMA IF EXISTS {} CASCADE").format(sql.Identifier(schema)))


@pytest.mark.parametrize(
    ("request_cap", "unavailable_account", "expected_observed", "expected_admissions"),
    ((80, None, 8, 6), (80, "owner", 5, 3), (11, None, 2, 0)),
)
def test_autonomous_html_loop_dispatches_exact_reads_and_keeps_js_inferred(
    tmp_path: Path, request_cap: int, unavailable_account: str | None,
    expected_observed: int, expected_admissions: int,
) -> None:
    dsn = os.environ.get("TEST_DATABASE_URL")
    if not dsn:
        pytest.skip("set TEST_DATABASE_URL for PostgreSQL integration test")
    schema = "html_auto_" + uuid4().hex
    migrate(dsn, schema)
    try:
        with _html_target() as (base, requests):
            policy = EngagementPolicy(
                engagement_id=str(uuid4()), allowed_origins=(base,),
                allowed_personas=("owner", "peer"),
                allowed_actions=("authenticate", "read"),
                excluded_path_prefixes=("/excluded",),
                allowed_ip_networks=("127.0.0.1/32",),
                max_requests=request_cap, max_concurrency=2, allow_mutations=True,
                ends_at=datetime.now(timezone.utc) + timedelta(seconds=90),
            )
            plan = AuthPlan(base + "/session", base + "/api/me",
                            {"owner": "tenant-owner", "peer": "tenant-peer"},
                            lambda user: f"local-{user}-password")
            artifacts = SecureArtifactStore(tmp_path / "artifacts", key=os.urandom(32))
            store = PostgresStore(dsn, policy.engagement_id, schema,
                                  artifact_reader=artifacts.get)
            assert store.admit_engagement(policy)
            seeds = tuple(html_seed(policy, plan, persona, base + "/home")
                          for persona in ("owner", "peer"))
            for seed in seeds:
                assert store.admit_ticket(seed)
            controller = AutonomousHtmlRouteController(
                store, artifacts.get, policy, plan, seeds,
                limits=HtmlLoopLimits(max_depth=2, max_total_tickets=10,
                                      max_new_per_decision=4, reserve_requests=4),
            )
            if unavailable_account is not None:
                original_locks_available = store.resource_locks_available
                store.resource_locks_available = lambda keys: (
                    f"account:{unavailable_account}" not in keys
                    and original_locks_available(keys)
                )
            with start_egress_proxy(
                policy,
                EgressLimits(allowed_methods=("GET", "POST"),
                             max_requests=policy.max_requests,
                             requests_per_second=100, burst=policy.max_requests),
                strict_grants=True,
                ticket_admission=lambda ticket: store.current_lease_id(
                    ticket.ticket_id, ticket,
                ) is not None,
                grant_active=lambda ticket_id: store.current_lease_id(ticket_id),
            ) as proxy:
                def executor_for_lease(lease):
                    mission = lease.ticket.mission
                    grant = proxy.issue_grant(
                        mission, expires_at=min(
                            policy.ends_at,
                            datetime.now(timezone.utc) + timedelta(seconds=90),
                        ),
                        lease_id=lease.lease_id,
                    )
                    def factory(enforcer, reserve, guard):
                        return ProxiedHttpExecutor(
                            enforcer, proxy, reserve_request=reserve,
                            grant_for_ticket=lambda ticket: grant if ticket == mission else "",
                            auth_guard=guard,
                        )
                    return factory

                capture = AuthenticatedResourceCaptureWorker(
                    policy, plan, artifacts, store, executor_for_lease=executor_for_lease,
                )
                worker = RegisteredHtmlCaptureWorker(controller, capture)
                summary = asyncio.run(DynamicCoordinator(
                    store, worker, owner="html-autonomous-local", max_workers=2,
                    max_spend_usd=Decimal("0"), lease_seconds=90,
                    heartbeat_interval_seconds=5, deadline_seconds=40,
                    max_processed_tickets=10, stop_check_interval_seconds=0.1,
                    on_committed_result=controller.on_committed_result,
                    on_committed_failure=controller.on_committed_failure,
                ).run_until_idle())
            assert summary.state is RunState.DRAINED, summary
            assert summary.blocked == 0 and summary.observed == expected_observed, (
                summary, [event["payload"].get("reason") for event in store.events()
                          if event["event_type"] == "WORKER_FAILURE"],
            )
            assert len(controller.admissions) == expected_admissions
            for persona in ("owner", "peer"):
                assert (persona, "/home") in requests
                expected_followup = (request_cap >= 80 and persona != unavailable_account)
                for path in ("/static/app.js", "/api/owned", "/api/internal"):
                    assert ((persona, path) in requests) is expected_followup
            assert not any(path.startswith(("/excluded", "/api/signed", "/api/secret"))
                           or path == "/admin" for _persona, path in requests)
            js = [item for item in controller.admissions
                  if item.tier is RouteTier.INFERRED_JS]
            assert len(js) == (expected_admissions // 3)
            assert all(item.exact_url == base + "/api/internal" for item in js)
            for item in controller.admissions:
                mission = controller.registered[item.ticket_id][0].mission
                assert ("GET", item.exact_url) in mission.request_allowlist
                assert all(method != "GET" or url in {
                    plan.identity_url, item.exact_url,
                } for method, url in mission.request_allowlist)
                assert store.planning_snapshot((item.ticket_id,), limit=200).tickets[0].status is TicketStatus.OBSERVED
            decisions = [event["payload"]["controller_decision"]
                         for event in store.events()
                         if event["event_type"] == "TICKET_EVIDENCE_DERIVED"]
            assert len(decisions) == expected_admissions
            assert sum(item["evidence_tier"] == "INFERRED" for item in decisions) == len(js)
            assert all(item["kind"] == "ROUTE_VALIDATION" for item in decisions)
            assert all(item["strategy"] == "bounded_route_validation_v1" for item in decisions)
            assert store.request_usage()[0] <= policy.max_requests
    finally:
        with psycopg.connect(dsn, autocommit=True) as conn:
            conn.execute(sql.SQL("DROP SCHEMA IF EXISTS {} CASCADE").format(sql.Identifier(schema)))
