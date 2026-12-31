"""Restart and audit checks on a disposable authenticated local target."""

from __future__ import annotations

import asyncio
from decimal import Decimal
import json
import os
from pathlib import Path

import psycopg
from psycopg import sql
import pytest

from swarm_harness.auth_discovery import AuthPlan
from swarm_harness.heldout_runner import run_heldout_access
from swarm_harness.heldout_target import HeldoutCase, start_heldout_target
from swarm_harness.reactive_reads import ReactiveObservedReadPlanner
from swarm_harness.storage import PostgresStore, _policy_from_record


def test_reactive_read_restart_uses_durable_basis_and_redacted_journal(
    tmp_path: Path,
) -> None:
    dsn = os.environ.get("TEST_DATABASE_URL")
    if not dsn:
        pytest.skip("set TEST_DATABASE_URL for PostgreSQL integration test")
    with start_heldout_target(HeldoutCase.fresh(312)) as target:
        access = target.access
        record = run_heldout_access(
            access, dsn=dsn, output_dir=tmp_path, max_workers=2,
            deadline_seconds=120, request_cap=80, model_cap=Decimal("0"),
        )
    assert record.schema.startswith("heldout_run_")
    try:
        store = PostgresStore(dsn, record.engagement_id, record.schema,
                              artifact_reader=record.artifact_reader)
        with store._connection() as conn:
            policy = _policy_from_record(conn.execute(
                "SELECT policy FROM engagements WHERE engagement_id=%s",
                (record.engagement_id,),
            ).fetchone()["policy"])
        accounts = {item.username: item for item in access.accounts}
        plan = AuthPlan(
            access.base_url + "/session", access.base_url + "/api/me",
            {name: accounts[name].tenant for name in ("owner", "peer")},
            lambda name: accounts[name].password,
        )
        before = store.observed_read_admissions()
        assert len(before) == 2
        registered: list[str] = []
        planner = ReactiveObservedReadPlanner(
            store, policy, plan, record.artifact_reader,
            owner_persona="owner", owner_tenant=accounts["owner"].tenant,
            attacker_persona="peer", attacker_tenant=accounts["peer"].tenant,
            mode_for=lambda _ticket_id: "observed_read",
            register_read=lambda ticket_id, _item: registered.append(ticket_id),
            max_reads=2,
        )
        assert set(registered) == {row["ticket"].id for row in before}
        assert len(planner.selected) == 2
        asyncio.run(planner.reconcile())
        assert store.observed_read_admissions() == before

        # A denied decision is a redacted audit event, not coverage or proof.
        item = next(iter(planner.selected.values()))
        planner._record(item, "BUDGET", "request_budget")
        planner._record(item, "BUDGET", "request_budget")
        decisions = [row for row in store.events()
                     if row["event_type"] == "CONTROLLER_DECISION"
                     and row["payload"]["strategy"] == "observed_read_decision_v1"]
        assert len(decisions) == 1
        payload = decisions[0]["payload"]
        assert payload["policy_sha256"] == store.policy_identity()[1]
        assert payload["source_artifact_id"] == item.owner_candidate_ref
        assert item.candidate_url not in json.dumps(payload)
        assert item.protected_value not in json.dumps(payload)
        assert store.observed_read_admissions() == before
    finally:
        with psycopg.connect(dsn) as conn:
            conn.execute(sql.SQL("DROP SCHEMA {} CASCADE").format(
                sql.Identifier(record.schema),
            ))
