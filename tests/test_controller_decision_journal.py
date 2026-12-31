"""Local restart and negative checks for durable HTML controller decisions."""

from __future__ import annotations

import asyncio
from datetime import datetime, timedelta, timezone
from decimal import Decimal
import json
import os
from pathlib import Path
from uuid import uuid4

import psycopg
from psycopg import sql
import pytest

from swarm_harness.auth_discovery import AuthPlan, DiscoveryBlocked
from swarm_harness.autonomous_html import AutonomousHtmlRouteController, HtmlLoopLimits
from swarm_harness.contracts import EngagementPolicy
from swarm_harness.controller_decision_journal import RouteDecisionAttempt
from swarm_harness.coordination import DynamicCoordinator, RunState
from swarm_harness.egress_proxy import EgressLimits, start_egress_proxy
from swarm_harness.html_discovery import AuthenticatedResourceCaptureWorker, html_seed
from swarm_harness.live_console import LiveConsoleSource
from swarm_harness.proxied_http import ProxiedHttpExecutor
from swarm_harness.secure_artifacts import SecureArtifactStore
from swarm_harness.storage import PostgresStore, migrate

from test_html_discovery import _html_target, _target_artifact


@pytest.mark.parametrize("request_cap", (80, 11))
def test_html_decision_journal_recovers_after_commit_and_failed_admission(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, request_cap: int,
) -> None:
    dsn = os.environ.get("TEST_DATABASE_URL")
    if not dsn:
        pytest.skip("set TEST_DATABASE_URL for PostgreSQL integration test")
    schema = "html_journal_" + uuid4().hex
    migrate(dsn, schema)
    try:
        with _html_target() as (base, requests):
            policy = EngagementPolicy(
                engagement_id=str(uuid4()), allowed_origins=(base,),
                allowed_personas=("owner", "peer"),
                allowed_actions=("authenticate", "read"),
                authentication_urls=(base + "/session",),
                excluded_path_prefixes=("/excluded",),
                allowed_ip_networks=("127.0.0.1/32",),
                max_requests=request_cap, max_concurrency=1, allow_mutations=False,
                ends_at=datetime.now(timezone.utc) + timedelta(seconds=90),
            )
            plan = AuthPlan(base + "/session", base + "/api/me",
                            {"owner": "tenant-owner", "peer": "tenant-peer"},
                            lambda user: f"local-{user}-password")
            artifacts = SecureArtifactStore(tmp_path / "artifacts", key=os.urandom(32))
            store = PostgresStore(dsn, policy.engagement_id, schema,
                                  artifact_reader=artifacts.get)
            assert store.admit_engagement(policy)
            seed = html_seed(policy, plan, "owner", base + "/home")
            assert store.admit_ticket(seed)
            with start_egress_proxy(
                policy, EgressLimits(
                    allowed_methods=("GET", "POST"), max_requests=request_cap,
                    requests_per_second=100, burst=request_cap,
                ), strict_grants=True,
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
                # Source result commits without a callback, as if the controller
                # process died before its post-commit decision hook.
                summary = asyncio.run(DynamicCoordinator(
                    store, capture, owner="html-journal-source", max_workers=1,
                    max_spend_usd=Decimal("0"), deadline_seconds=25,
                ).run_until_idle())
                assert summary.state is RunState.DRAINED and summary.observed == 1, (
                    summary, [(row["event_type"], row["payload"].get("reason"))
                              for row in store.events()],
                )
                assert not any(row["event_type"] == "TICKET_EVIDENCE_DERIVED"
                               for row in store.events())
                source_ref = _target_artifact(store, seed.id)
                controller = AutonomousHtmlRouteController(
                    store, artifacts.get, policy, plan, (seed,),
                    limits=HtmlLoopLimits(max_total_tickets=4),
                )
                with pytest.raises(ValueError, match="accepted source result"):
                    controller.journal.record_many(
                        (RouteDecisionAttempt(
                            seed.id, "0" * 64, "1" * 64, "SELECTED", "in_scope",
                        ),),
                    )
                assert not any(row["event_type"] == "CONTROLLER_DECISION"
                               for row in store.events())

                if request_cap == 80:
                    import swarm_harness.autonomous_html as html_module

                    original_admit = html_module.admit_approved_read_route
                    original_record = controller.journal.record_many
                    raced = False

                    def commit_unrelated_event_before_journal(attempts):
                        nonlocal raced
                        if not raced:
                            raced = True
                            with store._connection() as conn:
                                store._event(conn, policy.engagement_id, seed.id,
                                             "UNRELATED_TEST_EVENT", {"test": "cursor_race"})
                        return original_record(attempts)

                    def crash_before_admission(*_args, **_kwargs):
                        raise RuntimeError("synthetic controller crash after decision journal")

                    monkeypatch.setattr(controller.journal, "record_many",
                                        commit_unrelated_event_before_journal)
                    monkeypatch.setattr(html_module, "admit_approved_read_route",
                                        crash_before_admission)
                    with pytest.raises(RuntimeError, match="synthetic controller crash"):
                        asyncio.run(controller.reconcile())
                    monkeypatch.setattr(html_module, "admit_approved_read_route",
                                        original_admit)
                    selected_before_restart = [
                        row for row in store.events()
                        if row["event_type"] == "CONTROLLER_DECISION"
                        and row["payload"]["state"] == "SELECTED"
                    ]
                    assert raced
                    assert len(selected_before_restart) == 2
                    assert not any(row["event_type"] == "TICKET_EVIDENCE_DERIVED"
                                   for row in store.events())
                    # A fresh controller reads the same accepted capture and
                    # admits each exact route once; journal replay is idempotent.
                    controller = AutonomousHtmlRouteController(
                        store, artifacts.get, policy, plan, (seed,),
                        limits=HtmlLoopLimits(max_total_tickets=4),
                    )
                    asyncio.run(controller.reconcile())
                    assert len(controller.admissions) == 2
                    assert len([row for row in store.events()
                                if row["event_type"] == "CONTROLLER_DECISION"
                                and row["payload"]["state"] == "SELECTED"]) == 2
                    before_repeat = (store.list_ticket_ids(), len([
                        row for row in store.events()
                        if row["event_type"] == "CONTROLLER_DECISION"
                    ]))
                    controller = AutonomousHtmlRouteController(
                        store, artifacts.get, policy, plan, (seed,),
                        limits=HtmlLoopLimits(max_total_tickets=4),
                    )
                    asyncio.run(controller.reconcile())
                    assert len(controller.admissions) == 2
                    assert (store.list_ticket_ids(), len([
                        row for row in store.events()
                        if row["event_type"] == "CONTROLLER_DECISION"
                    ])) == before_repeat
                else:
                    asyncio.run(controller.reconcile())
                    assert not controller.admissions
                    assert any(row["event_type"] == "CONTROLLER_DECISION"
                               and row["payload"]["state"] == "BUDGET"
                               for row in store.events())
                    assert not any(path in {"/api/owned", "/static/app.js", "/api/internal"}
                                   for _persona, path in requests)
                    initial_decisions = len([
                        row for row in store.events()
                        if row["event_type"] == "CONTROLLER_DECISION"
                    ])
                    # The route source and budget stay unchanged while other
                    # durable events advance. Re-evaluation must not grow the
                    # journal or exhaust its cap.
                    for index in range(40):
                        with store._connection() as conn:
                            store._event(conn, policy.engagement_id, seed.id,
                                         "UNRELATED_TEST_EVENT", {"index": index})
                        asyncio.run(controller.reconcile())
                    assert len([
                        row for row in store.events()
                        if row["event_type"] == "CONTROLLER_DECISION"
                    ]) == initial_decisions
                    first_budget = next(
                        row for row in store.events()
                        if row["event_type"] == "CONTROLLER_DECISION"
                        and row["payload"]["state"] == "BUDGET"
                    )
                    opportunity_id = first_budget["payload"]["opportunity_id"]
                    assert controller.journal.record_many((RouteDecisionAttempt(
                        seed.id, source_ref, opportunity_id,
                        "WAITING_LOCK", "resource_lock",
                    ),)) == 1
                    assert controller.journal.record_many((RouteDecisionAttempt(
                        seed.id, source_ref, opportunity_id,
                        "BUDGET", "request_budget",
                    ),)) == 1
                    assert controller.journal.record_many((RouteDecisionAttempt(
                        seed.id, source_ref, opportunity_id,
                        "BUDGET", "request_budget",
                    ),)) == 0
                    import swarm_harness.autonomous_html as html_module

                    original_routes = html_module.route_candidates_from_capture

                    def blocked_source(*_args, **_kwargs):
                        raise DiscoveryBlocked("synthetic sensitive parser detail")

                    monkeypatch.setattr(html_module, "route_candidates_from_capture",
                                        blocked_source)
                    asyncio.run(controller.reconcile())
                    monkeypatch.setattr(html_module, "route_candidates_from_capture",
                                        original_routes)
                    blocked = [row for row in store.events()
                               if row["event_type"] == "CONTROLLER_DECISION"
                               and row["payload"]["state"] == "SOURCE_BLOCKED"]
                    assert len(blocked) == 1
                    assert blocked[0]["payload"]["reason_code"] == "source_validation"
                    assert "synthetic sensitive parser detail" not in json.dumps(blocked[0]["payload"])

                decisions = [row for row in store.events()
                             if row["event_type"] == "CONTROLLER_DECISION"]
                assert decisions
                source_event_id = next(
                    row["event_id"] for row in store.events()
                    if row["event_type"] == "WORKER_RESULT" and row["ticket_id"] == seed.id
                )
                assert all(row["payload"]["source_artifact_id"] == source_ref
                           and row["payload"]["policy_sha256"] == store.policy_identity()[1]
                           and row["payload"]["source_event_id"] == source_event_id
                           and "basis_event_id" not in row["payload"]
                           for row in decisions)
                assert base not in json.dumps([row["payload"] for row in decisions])
                projected = LiveConsoleSource(dsn, schema).events(policy.engagement_id)
                assert base not in json.dumps(projected)
                assert "local-owner-password" not in json.dumps(projected)
                shown = [item["decision"] for item in projected["events"]
                         if item["kind"] == "CONTROLLER_DECISION"]
                assert shown and all(item["source_artifact_id"] == source_ref
                                     and item["policy_sha256"] == store.policy_identity()[1]
                                     and item["source_event_id"] == source_event_id
                                     and "basis_event_id" not in item
                                     for item in shown)
                import swarm_harness.controller_decision_journal as journal_module

                monkeypatch.setattr(journal_module, "_MAX_ENGAGEMENT_EVENTS", len(decisions))
                assert controller.journal.record_many((RouteDecisionAttempt(
                    seed.id, source_ref, "2" * 64, "OUT_OF_SCOPE", "followup_prefix",
                ),)) == 0
                assert controller.journal.record_many((RouteDecisionAttempt(
                    seed.id, source_ref, "3" * 64, "OUT_OF_SCOPE", "followup_prefix",
                ),)) == 0
                assert len([row for row in store.events()
                            if row["event_type"] == "CONTROLLER_DECISION_LIMIT"]) == 1
                projected_limit = LiveConsoleSource(dsn, schema).events(policy.engagement_id)
                assert any(item["kind"] == "CONTROLLER_DECISION_LIMIT"
                           and item["reason_code"] == "DECISION_JOURNAL_LIMIT"
                           for item in projected_limit["events"])
    finally:
        with psycopg.connect(dsn, autocommit=True) as conn:
            conn.execute(sql.SQL("DROP SCHEMA IF EXISTS {} CASCADE").format(sql.Identifier(schema)))
