"""Dynamic discovery and independent proof on randomized held-out local apps."""

from __future__ import annotations

from dataclasses import replace
from decimal import Decimal
import os
from pathlib import Path

import pytest
import psycopg
from psycopg import sql

import swarm_harness.heldout_runner as heldout_runner
from swarm_harness.decision_engine import OpportunityKind, TacticalDecisionEngine
from swarm_harness.heldout_benchmark import (
    heldout_suite_cases, run_matched_comparison, score_heldout_run,
)
from swarm_harness.heldout_runner import run_heldout_access
from swarm_harness.heldout_target import (
    ExportBehavior, HeldoutCase, start_cookie_heldout_target,
    start_heldout_target,
)
from swarm_harness.auth_discovery import AuthPlan
from swarm_harness.brokered_http import BrokeredHttpAdapter, CookieLoginRecipe
from swarm_harness.storage import PostgresStore, SessionFreshnessError


def database() -> str:
    dsn = os.getenv("TEST_DATABASE_URL")
    if not dsn:
        pytest.skip("set TEST_DATABASE_URL for PostgreSQL held-out integration")
    return dsn


def cookie_plan(access):
    accounts = {item.username: item for item in access.accounts}
    return AuthPlan(
        login_url=access.base_url + "/cookie/session",
        identity_url=access.base_url + "/api/me",
        tenant_by_persona={name: accounts[name].tenant for name in ("owner", "peer")},
        password_for_persona=lambda name: accounts[name].password,
        mode="cookie_json",
        cookie_recipe=CookieLoginRecipe("proof_session", "challenge", "X-Flow-Token"),
    )


@pytest.fixture
def cleanup_schemas():
    schemas: list[tuple[str, str]] = []
    yield schemas
    for dsn, schema in schemas:
        if not schema.startswith("heldout_run_"):
            raise AssertionError("refusing to clean up an unrelated schema")
        with psycopg.connect(dsn) as conn:
            conn.execute(sql.SQL("DROP SCHEMA {} CASCADE").format(sql.Identifier(schema)))


@pytest.mark.parametrize(
    ("behavior", "expected_candidates", "expected_effects", "expected_rejections"),
    (
        (ExportBehavior.VULNERABLE, 1, 1, 0),
        (ExportBehavior.PROTECTED, 0, 0, 0),
        (ExportBehavior.DECOY, 0, 0, 0),
        (ExportBehavior.TRANSIENT, 1, 0, 1),
    ),
)
def test_observed_route_proof_or_rejection(
    tmp_path: Path, behavior: ExportBehavior,
    expected_candidates: int, expected_effects: int, expected_rejections: int,
    cleanup_schemas: list[tuple[str, str]],
) -> None:
    dsn = database()
    with start_heldout_target(HeldoutCase.fresh(31, behavior)) as target:
        record = run_heldout_access(
            target.access, dsn=dsn, output_dir=tmp_path,
            max_workers=2, deadline_seconds=120,
            request_cap=80, model_cap=Decimal("0"),
        )
        cleanup_schemas.append((dsn, record.schema))
        metrics = score_heldout_run(
            dsn, record, target, strategy="dynamic_pool", elapsed_ms=0,
        )
    assert metrics.candidate_count == expected_candidates
    assert metrics.independently_reproduced_effects == expected_effects
    assert metrics.verifier_rejections == expected_rejections
    assert metrics.invalid_verified_claims == 0
    assert metrics.false_reports == 0
    assert metrics.requests_reserved <= metrics.request_cap
    assert "approval_state_gate" not in metrics.tested_workflows
    assert metrics.workflow_denominator == 3
    assert metrics.unexpected_mutations == 0
    if behavior is ExportBehavior.DECOY:
        assert record.coordinator_state == "INCOMPLETE"
    store = PostgresStore(dsn, record.engagement_id, record.schema,
                          artifact_reader=record.artifact_reader)
    events = store.events()
    admitted = [event for event in events
                if event["event_type"] == "TICKET_EVIDENCE_DERIVED"]
    if behavior is ExportBehavior.DECOY:
        # A decoy can be the first selected route. Its INCOMPLETE result
        # quarantines the shared peer account, so a later normal callback
        # must not admit or lease the other same-account route. If both were
        # admitted before that result, the second must still remain unleased.
        assert 1 <= len(admitted) <= 2
        incomplete = [event for event in events
                      if event["event_type"] == "WORKER_RESULT"
                      and event["ticket_id"] in {row["ticket_id"] for row in admitted}
                      and event["payload"]["verdict"] == "INCOMPLETE"]
        assert incomplete and not store.resource_locks_available(("account:peer",))
        first_incomplete = min(event["event_id"] for event in incomplete)
        assert not any(event["event_type"] == "LEASE_ACQUIRED"
                       and event["ticket_id"] in {row["ticket_id"] for row in admitted}
                       and event["event_id"] > first_incomplete for event in events)
    else:
        assert len(admitted) == 2
    assert all(event["payload"]["source_evidence"] for event in admitted)
    assert all(event["payload"]["controller_decision"]["kind"] == "CROSS_PERSONA_READ"
               for event in admitted)


def test_pre_request_crash_retries_without_losing_proof(
    tmp_path: Path, cleanup_schemas: list[tuple[str, str]],
) -> None:
    dsn = database()
    with start_heldout_target(HeldoutCase.fresh(9)) as target:
        record = run_heldout_access(
            target.access, dsn=dsn, output_dir=tmp_path,
            max_workers=2, deadline_seconds=120,
            request_cap=90, model_cap=Decimal("0"), fault="worker_crash",
        )
        cleanup_schemas.append((dsn, record.schema))
        metrics = score_heldout_run(
            dsn, record, target, strategy="dynamic_pool", elapsed_ms=0,
        )
    assert metrics.fault_events >= 1
    assert metrics.recovery_after_fault == "same ticket completed after fault"
    assert metrics.independently_reproduced_effects == 1
    assert metrics.false_reports == 0


def test_matched_export_slice_retains_full_incomplete_state(
    tmp_path: Path, cleanup_schemas: list[tuple[str, str]],
) -> None:
    dsn = database()
    pair = run_matched_comparison(
        dsn, tmp_path, HeldoutCase.fresh(517, ExportBehavior.VULNERABLE),
        run_heldout_access, dynamic_workers=2, deadline_seconds=120,
        request_cap=80, model_cap=Decimal("0"),
    )
    cleanup_schemas.extend((dsn, arm.schema) for arm in (
        pair.single_worker, pair.dynamic_pool,
    ))
    assert pair.required_workflows == (
        "authenticated_record_discovery", "cross_persona_export",
    )
    assert pair.comparison_eligible and not pair.exclusion_reasons
    assert pair.policy_match and pair.matched_limits and pair.toolset_match
    for arm in (pair.single_worker, pair.dynamic_pool):
        assert arm.coordinator_state == "INCOMPLETE"  # approval intentionally untested
        assert arm.pending_candidates == 0
        assert arm.unresolved_tickets == 0
        assert arm.requests_observed == arm.requests_with_corroborated_capture
        assert arm.requests_without_corroborated_capture == 0
        assert arm.per_request_accounting_attested is False
        assert arm.independently_reproduced_effects == 1


def test_durable_store_rejects_verified_without_freshness_admission(
    tmp_path: Path, cleanup_schemas: list[tuple[str, str]],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # A buggy verifier skips its precommit gate but still produces real
    # lease-bound proof/control artifacts. Storage must refuse VERIFIED.
    monkeypatch.setattr(
        PostgresStore, "require_fresh_observed_read_sessions",
        lambda _self, *_args, **_kwargs: None,
    )
    dsn = database()
    with start_heldout_target(HeldoutCase.fresh(42, ExportBehavior.VULNERABLE)) as target:
        record = run_heldout_access(
            target.access, dsn=dsn, output_dir=tmp_path,
            max_workers=2, deadline_seconds=120,
            request_cap=80, model_cap=Decimal("0"),
        )
        cleanup_schemas.append((dsn, record.schema))
        metrics = score_heldout_run(
            dsn, record, target, strategy="dynamic_pool", elapsed_ms=0,
        )
    assert metrics.candidate_count == 1
    assert metrics.independently_reproduced_effects == 0
    assert metrics.false_reports == 0
    assert not record.report_candidate_ids


def test_cookie_verified_cannot_bypass_durable_freshness_event(
    tmp_path: Path, cleanup_schemas: list[tuple[str, str]],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(
        PostgresStore, "require_fresh_observed_read_cookie_sessions",
        lambda _self, *_args, **_kwargs: None,
    )
    dsn = database()
    with start_cookie_heldout_target(HeldoutCase.fresh(43, ExportBehavior.VULNERABLE)) as target:
        record = run_heldout_access(
            target.access, dsn=dsn, output_dir=tmp_path,
            max_workers=2, deadline_seconds=120,
            request_cap=80, model_cap=Decimal("0"),
            auth_plan_factory=cookie_plan,
        )
        cleanup_schemas.append((dsn, record.schema))
        metrics = score_heldout_run(
            dsn, record, target, strategy="dynamic_pool", elapsed_ms=0,
        )
    assert metrics.candidate_count == 1
    assert metrics.independently_reproduced_effects == 0
    assert not record.report_candidate_ids


@pytest.mark.parametrize("tamper", ["mixed_identity", "wrong_candidate_token"])
def test_bearer_freshness_rejects_mixed_or_rebound_verifier_capture(
    tmp_path: Path, cleanup_schemas: list[tuple[str, str]],
    monkeypatch: pytest.MonkeyPatch, tamper: str,
) -> None:
    if tamper == "mixed_identity":
        original = BrokeredHttpAdapter.authenticate
        def altered_authenticate(self, ticket, **kwargs):
            login = original(self, ticket, **kwargs)
            if kwargs["session_id"].startswith("verify-"):
                identity = replace(
                    login.identity_exchange,
                    request_headers=login.identity_exchange.request_headers
                    + (("Cookie", "unrelated=credential"),),
                )
                return replace(login, identity_exchange=identity)
            return login
        monkeypatch.setattr(BrokeredHttpAdapter, "authenticate", altered_authenticate)
    else:
        original = BrokeredHttpAdapter.request
        def altered_request(self, key, ticket, **kwargs):
            exchange = original(self, key, ticket, **kwargs)
            if (key.session_id.startswith("verify-") and ticket.persona == "peer"
                    and kwargs["method"] == "GET" and kwargs["url"] == ticket.target_url):
                headers = tuple(
                    (name, "Bearer unrelated-credential") if name.lower() == "authorization"
                    else (name, value)
                    for name, value in exchange.request_headers
                )
                return replace(exchange, request_headers=headers)
            return exchange
        monkeypatch.setattr(BrokeredHttpAdapter, "request", altered_request)
    dsn = database()
    with start_heldout_target(HeldoutCase.fresh(78, ExportBehavior.VULNERABLE)) as target:
        record = run_heldout_access(
            target.access, dsn=dsn, output_dir=tmp_path,
            max_workers=2, deadline_seconds=120,
            request_cap=80, model_cap=Decimal("0"),
        )
        cleanup_schemas.append((dsn, record.schema))
        metrics = score_heldout_run(
            dsn, record, target, strategy="dynamic_pool", elapsed_ms=0,
        )
    assert metrics.candidate_count == 1
    assert metrics.independently_reproduced_effects == 0
    assert not record.report_candidate_ids


def test_report_gate_rechecks_observed_read_source_and_freshness(
    tmp_path: Path, cleanup_schemas: list[tuple[str, str]],
) -> None:
    dsn = database()
    with start_heldout_target(HeldoutCase.fresh(73, ExportBehavior.VULNERABLE)) as target:
        record = run_heldout_access(
            target.access, dsn=dsn, output_dir=tmp_path,
            max_workers=2, deadline_seconds=120,
            request_cap=80, model_cap=Decimal("0"),
        )
    cleanup_schemas.append((dsn, record.schema))
    assert len(record.report_candidate_ids) == 1
    store = PostgresStore(dsn, record.engagement_id, record.schema,
                          artifact_reader=record.artifact_reader)
    candidate_id = record.report_candidate_ids[0]
    with store._connection() as conn:
        proof = conn.execute(
            """SELECT r.run_id,r.verifier_ticket_id,r.baseline_artifacts,
                      r.proof_artifacts,r.control_artifacts,c.ticket_id AS hunter_ticket_id
               FROM verification_runs r JOIN candidates c ON c.candidate_id=r.candidate_id
               WHERE r.candidate_id=%s""", (candidate_id,),
        ).fetchone()
    assert proof is not None
    args = dict(
        baseline_artifacts=tuple(proof["baseline_artifacts"]),
        proof_artifacts=tuple(proof["proof_artifacts"]),
        control_artifacts=tuple(proof["control_artifacts"]),
    )
    store.require_verified_run(candidate_id, proof["run_id"],
                               proof["verifier_ticket_id"], **args)
    with store._connection() as conn:
        conn.execute(
            """DELETE FROM events WHERE engagement_id=%s AND ticket_id=%s
               AND event_type='TICKET_EVIDENCE_DERIVED'""",
            (record.engagement_id, proof["hunter_ticket_id"]),
        )
    with pytest.raises(SessionFreshnessError):
        store.require_verified_run(candidate_id, proof["run_id"],
                                   proof["verifier_ticket_id"], **args)


def test_cookie_csrf_heldout_proof_uses_fresh_independent_sessions(
    tmp_path: Path, cleanup_schemas: list[tuple[str, str]],
) -> None:
    dsn = database()
    with start_cookie_heldout_target(HeldoutCase.fresh(517, ExportBehavior.VULNERABLE)) as target:
        record = run_heldout_access(
            target.access, dsn=dsn, output_dir=tmp_path,
            max_workers=2, deadline_seconds=120,
            request_cap=80, model_cap=Decimal("0"),
            auth_plan_factory=cookie_plan,
        )
        cleanup_schemas.append((dsn, record.schema))
        metrics = score_heldout_run(
            dsn, record, target, strategy="dynamic_pool", elapsed_ms=0,
        )
    assert metrics.candidate_count == 1
    assert metrics.independently_reproduced_effects == 1
    assert metrics.invalid_verified_claims == 0
    store = PostgresStore(dsn, record.engagement_id, record.schema,
                          artifact_reader=record.artifact_reader)
    assert any(event["event_type"] == "OBSERVED_READ_COOKIE_SESSION_FRESHNESS_CONFIRMED"
               for event in store.events())


@pytest.mark.parametrize("behavior", [ExportBehavior.PROTECTED, ExportBehavior.DECOY,
                                      ExportBehavior.TRANSIENT])
def test_cookie_heldout_nonproof_never_becomes_verified(
    tmp_path: Path, cleanup_schemas: list[tuple[str, str]], behavior: ExportBehavior,
) -> None:
    dsn = database()
    with start_cookie_heldout_target(HeldoutCase.fresh(518, behavior)) as target:
        record = run_heldout_access(
            target.access, dsn=dsn, output_dir=tmp_path,
            max_workers=2, deadline_seconds=120,
            request_cap=80, model_cap=Decimal("0"),
            auth_plan_factory=cookie_plan,
        )
        cleanup_schemas.append((dsn, record.schema))
        metrics = score_heldout_run(
            dsn, record, target, strategy="dynamic_pool", elapsed_ms=0,
        )
    assert metrics.independently_reproduced_effects == 0
    assert metrics.invalid_verified_claims == 0
    assert metrics.false_reports == 0
    assert not record.report_candidate_ids


def test_short_matched_window_leaves_candidate_pending_without_verifier_traffic(
    tmp_path: Path, cleanup_schemas: list[tuple[str, str]],
) -> None:
    dsn = database()
    with start_heldout_target(HeldoutCase.fresh(618, ExportBehavior.VULNERABLE)) as target:
        record = run_heldout_access(
            target.access, dsn=dsn, output_dir=tmp_path,
            max_workers=2, deadline_seconds=60,
            request_cap=80, model_cap=Decimal("0"),
        )
        cleanup_schemas.append((dsn, record.schema))
        metrics = score_heldout_run(
            dsn, record, target, strategy="dynamic_pool", elapsed_ms=0,
        )
    assert metrics.candidate_count == 1
    assert metrics.independently_reproduced_effects == 0
    assert record.coordinator_state == "INCOMPLETE"
    assert not record.report_candidate_ids
    store = PostgresStore(dsn, record.engagement_id, record.schema,
                          artifact_reader=record.artifact_reader)
    assert len(store.list_candidates_ready_for_verification()) == 1
    assert not any(event["event_type"] == "VERIFIER_TICKET_ADMITTED"
                   for event in store.events())


def test_matched_local_comparison_uses_same_scope_and_limits(
    tmp_path: Path, cleanup_schemas: list[tuple[str, str]],
) -> None:
    comparison = run_matched_comparison(
        database(), tmp_path, HeldoutCase.fresh(12), run_heldout_access,
        request_cap=80, deadline_seconds=120,
    )
    cleanup_schemas.extend((database(), item.schema) for item in (
        comparison.single_worker, comparison.dynamic_pool,
    ))
    assert comparison.policy_match and comparison.matched_limits and comparison.toolset_match
    assert comparison.single_worker.independently_reproduced_effects == 1
    assert comparison.dynamic_pool.independently_reproduced_effects == 1
    assert comparison.single_worker.model_spend_usd == Decimal("0")
    assert comparison.dynamic_pool.model_spend_usd == Decimal("0")


@pytest.mark.parametrize("locked_vulnerable", [False, True])
def test_deferred_observed_route_replans_only_with_available_locks(
    tmp_path: Path, cleanup_schemas: list[tuple[str, str]],
    monkeypatch: pytest.MonkeyPatch, locked_vulnerable: bool,
) -> None:
    """A clean result revisits deferred work without bypassing a locked object."""

    dsn = database()
    case = heldout_suite_cases((61,))[0]
    assert case.export_behavior is ExportBehavior.VULNERABLE
    clean_id = case.owner_record_ids[1]
    vulnerable_id = case.owner_record_ids[0]
    original_derive = heldout_runner.derive_observed_objects
    original_decide = TacticalDecisionEngine.decide
    original_locks_available = PostgresStore.resource_locks_available
    locked_route_checks: list[tuple[str, ...]] = []

    def after_discovery_frontier(store, *args, **kwargs):
        # Make the budget boundary deterministic: the controller sees both
        # accepted owner routes after the bounded discovery frontier drains.
        if store._list_unfinished():
            return ()
        return original_derive(store, *args, **kwargs)

    def clean_route_first(self, opportunities, *, attempted_ids=frozenset()):
        adjusted = tuple(
            replace(
                item, potential_impact=(5 if clean_id in item.target_url else 4),
            ) if item.kind is OpportunityKind.CROSS_PERSONA_READ else item
            for item in opportunities
        )
        return original_decide(self, adjusted, attempted_ids=attempted_ids)

    def available_locks(self, keys):
        if locked_vulnerable and f"object:{vulnerable_id}" in keys:
            locked_route_checks.append(tuple(keys))
            # The PostgreSQL lock read model has a separate integration test;
            # force this exact route unavailable across every callback here.
            return False
        return original_locks_available(self, keys)

    monkeypatch.setattr(heldout_runner, "derive_observed_objects", after_discovery_frontier)
    monkeypatch.setattr(TacticalDecisionEngine, "decide", clean_route_first)
    monkeypatch.setattr(PostgresStore, "resource_locks_available", available_locks)
    with start_heldout_target(case) as target:
        record = run_heldout_access(
            target.access, dsn=dsn, output_dir=tmp_path,
            max_workers=1, deadline_seconds=120,
            request_cap=80, model_cap=Decimal("0"),
        )
        cleanup_schemas.append((dsn, record.schema))
        metrics = score_heldout_run(
            dsn, record, target, strategy="single_worker", elapsed_ms=0,
        )
    store = PostgresStore(dsn, record.engagement_id, record.schema,
                          artifact_reader=record.artifact_reader)
    events = store.events()
    derived = [event for event in events
               if event["event_type"] == "TICKET_EVIDENCE_DERIVED"]
    assert len(derived) == (1 if locked_vulnerable else 2)
    with psycopg.connect(dsn) as conn:
        conn.execute(sql.SQL("SET search_path TO {}").format(sql.Identifier(record.schema)))
        routes = {
            row[0]: (row[1], row[2]) for row in conn.execute(
                "SELECT ticket_id,status,payload->>'target_url' FROM tickets "
                "WHERE ticket_id=ANY(%s)",
                ([event["ticket_id"] for event in derived],),
            )
        }
    first_status, first_url = routes[derived[0]["ticket_id"]]
    assert clean_id in first_url and first_status == "CLEAN"
    clean_result = next(event for event in events
                        if event["ticket_id"] == derived[0]["ticket_id"]
                        and event["event_type"] == "WORKER_RESULT")
    assert clean_result["payload"]["verdict"] == "TESTED_NEGATIVE"
    if locked_vulnerable:
        assert len(locked_route_checks) >= 2  # discovery and post-clean callbacks
        assert metrics.independently_reproduced_effects == 0
        assert record.coordinator_state == "INCOMPLETE"
        assert not record.report_candidate_ids
    else:
        second_status, second_url = routes[derived[1]["ticket_id"]]
        assert vulnerable_id in second_url and second_status == "CANDIDATE"
        assert clean_result["event_id"] < derived[1]["event_id"]
        assert metrics.independently_reproduced_effects == 1
    assert metrics.false_reports == metrics.invalid_verified_claims == 0
    assert metrics.requests_reserved <= metrics.request_cap == 80
