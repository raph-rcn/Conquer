"""Approval hypotheses come from accepted link/identity captures, not fixture truth."""

from __future__ import annotations

from decimal import Decimal
import os
from pathlib import Path

import psycopg
from psycopg import sql
import pytest

from swarm_harness.approval_discovery import derive_observed_approvals
from swarm_harness.contracts import EngagementPolicy
from swarm_harness.heldout_runner import run_heldout_access
from swarm_harness.heldout_target import (
    ApprovalBehavior, ExportBehavior, HeldoutCase, start_heldout_target,
)
from swarm_harness.storage import PostgresStore


def test_approval_route_requires_accepted_queue_detail_and_persona_evidence(
    tmp_path: Path,
) -> None:
    dsn = os.getenv("TEST_DATABASE_URL")
    if not dsn:
        pytest.skip("set TEST_DATABASE_URL for PostgreSQL discovery proof")
    record = None
    case = HeldoutCase.fresh(
        812, ExportBehavior.PROTECTED, approval_behavior=ApprovalBehavior.VULNERABLE,
    )
    try:
        with start_heldout_target(case) as target:
            record = run_heldout_access(
                target.access, dsn=dsn, output_dir=tmp_path,
                max_workers=2, deadline_seconds=90,
                request_cap=80, model_cap=Decimal("0"),
            )
            policy = EngagementPolicy(
                engagement_id=record.engagement_id,
                allowed_origins=(target.access.base_url,),
                allowed_personas=("owner", "peer", "unauthenticated"),
                allowed_actions=("authenticate", "read"),
                allowed_ip_networks=("127.0.0.1/32",),
                max_requests=80, max_concurrency=2, allow_mutations=True,
            )
            store = PostgresStore(
                dsn, record.engagement_id, record.schema,
                artifact_reader=record.artifact_reader,
            )
            ids = store.list_ticket_ids(limit=64)
            descriptors = derive_observed_approvals(
                store, record.artifact_reader, ids, policy=policy,
                expectation=target.access.approval_access,
                owner_persona="owner", owner_tenant=target.access.accounts[0].tenant,
                attacker_persona="peer", attacker_tenant=target.access.accounts[1].tenant,
            )
            assert len(descriptors) == 1
            descriptor = descriptors[0]
            assert descriptor.approval_id == case.approval_id
            assert descriptor.baseline_version == 0
            assert descriptor.evidence_tier == "OBSERVED_LINK"
            assert descriptor.approval_url == target.access.base_url + target.state.approval_path()
            assert descriptor.decision_url == descriptor.approval_url + "/decision"
            assert descriptor.status_url == descriptor.approval_url + "/status"
            assert len(descriptor.source_ticket_ids) == 3
            no_queue = tuple(item for item in ids if item != descriptor.source_ticket_ids[0])
            assert not derive_observed_approvals(
                store, record.artifact_reader, no_queue, policy=policy,
                expectation=target.access.approval_access,
                owner_persona="owner", owner_tenant=target.access.accounts[0].tenant,
                attacker_persona="peer", attacker_tenant=target.access.accounts[1].tenant,
            )
    finally:
        if record is not None:
            with psycopg.connect(dsn) as conn:
                conn.execute(sql.SQL("DROP SCHEMA IF EXISTS {} CASCADE").format(
                    sql.Identifier(record.schema),
                ))
