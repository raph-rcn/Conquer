"""Leased local transition worker with a scoped relay and durable controls."""

from __future__ import annotations

import asyncio
import os
from pathlib import Path
from uuid import uuid4

import psycopg
from psycopg import sql
from psycopg.rows import dict_row
import pytest

from swarm_harness.contracts import EngagementPolicy, MissionTicket, TicketStatus
from swarm_harness.coordination import WorkerVerdict
from swarm_harness.egress_proxy import EgressLimits, start_egress_proxy
from swarm_harness.http_executor import HttpExecutor
from swarm_harness.local_target import start_test_server
from swarm_harness.proxied_http import ProxiedHttpExecutor, ProxyBlocked
from swarm_harness.secure_artifacts import SecureArtifactStore
from swarm_harness.storage import PostgresStore, StoredTicket, migrate
from swarm_harness.transition_worker import LocalDraftTransitionPlan, LocalDraftTransitionWorker


def _mission(policy: EngagementPolicy, base: str) -> MissionTicket:
    return MissionTicket(
        engagement_id=policy.engagement_id, target_url=base + "/api/drafts",
        persona="alice", hypothesis="observe one controlled owned draft transition",
        permitted_tools=("http_executor",),
        permitted_actions=("authenticate", "read", "create_canary", "submit_canary"),
        expected_evidence=("identity", "before and after owner read-backs", "raw HTTP"),
        success_criterion="same owned draft changes from draft to submitted",
        stop_criterion="any policy, identity, status or read-back disagreement",
        request_budget=8, resource_locks=("account:alice", "draft:draft-1"),
        persistent_action=True,
        request_allowlist=(
            ("POST", base + "/login"), ("GET", base + "/api/me"),
            ("POST", base + "/api/drafts"),
            ("GET", base + "/api/drafts/draft-1"),
            ("POST", base + "/api/drafts/draft-1/submit"),
        ),
    )


@pytest.mark.parametrize("ambiguous_submit", [False, True])
def test_leased_local_transition_worker_preserves_observation_or_quarantines_ambiguity(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, ambiguous_submit: bool,
) -> None:
    dsn = os.environ.get("TEST_DATABASE_URL")
    if not dsn:
        pytest.skip("set TEST_DATABASE_URL for PostgreSQL integration tests")
    schema = f"transition_worker_{uuid4().hex}"
    migrate(dsn, schema)
    try:
        with start_test_server() as target:
            base = target.base_url
            engagement_id = str(uuid4())
            policy = EngagementPolicy(
                engagement_id=engagement_id, allowed_origins=(base,),
                allowed_personas=("alice",),
                allowed_actions=("authenticate", "read", "create_canary", "submit_canary"),
                allowed_ip_networks=("127.0.0.1/32",),
                max_requests=8, max_concurrency=1, allow_mutations=True,
            )
            mission = _mission(policy, base)
            artifacts = SecureArtifactStore(tmp_path / schema / "artifacts", key=os.urandom(32))
            store = PostgresStore(dsn, engagement_id, schema, artifact_reader=artifacts.get)
            assert store.admit_engagement(policy)
            assert store.admit_ticket(StoredTicket.from_mission(mission, replay_safe=False))
            lease = asyncio.run(store.try_lease(mission.ticket_id, "transition-worker", 30))
            assert lease is not None

            def forbid_direct_http(*_args: object, **_kwargs: object) -> None:
                raise AssertionError("transition worker must use scoped relay")

            monkeypatch.setattr(HttpExecutor, "request", forbid_direct_http)
            if ambiguous_submit:
                original_request = ProxiedHttpExecutor.request

                def lose_submit_response(self: ProxiedHttpExecutor, ticket: MissionTicket,
                                         *, method: str, url: str, action: str,
                                         headers=None, body: bytes = b""):
                    result = original_request(
                        self, ticket, method=method, url=url, action=action,
                        headers=headers, body=body,
                    )
                    if action == "submit_canary":
                        raise ProxyBlocked("simulated ambiguity after relay forwarded mutation")
                    return result

                monkeypatch.setattr(ProxiedHttpExecutor, "request", lose_submit_response)

            with start_egress_proxy(
                policy, EgressLimits(allowed_methods=("GET", "POST"), max_requests=8),
                strict_grants=True,
                ticket_admission=lambda ticket: store.current_lease_id(ticket.ticket_id, ticket) is not None,
                grant_active=lambda ticket_id: store.current_lease_id(ticket_id),
            ) as proxy:
                worker = LocalDraftTransitionWorker(
                    policy, mission,
                    LocalDraftTransitionPlan(base, target.credentials.alice_password),
                    store, artifacts, proxy,
                )
                result = asyncio.run(worker.execute(lease))
                assert result.ticket_id == mission.ticket_id
                assert result.candidate is None
                assert result.new_tickets == ()
                assert result.evidence_ids
                asyncio.run(store.record_result(lease, result))
                assert target.state.drafts.get("draft-1", {}).get("status") == "submitted", (
                    result.verdict, result.detail, proxy.decisions,
                )
                assert all(decision.reason == "FORWARDED" for decision in proxy.decisions)
                assert proxy.request_count == (5 if ambiguous_submit else 6)

            snapshot = store.load_workflow_mapper(mission.ticket_id).snapshot()
            assert snapshot["capture_count"] == (4 if ambiguous_submit else 6)
            assert len(snapshot["state_transitions"]) == (0 if ambiguous_submit else 1)
            assert all(row["claim_status"] == "observation_only" for row in snapshot["authorization_matrix"])
            assert store.request_usage() == (5 if ambiguous_submit else 6, 8)
            with psycopg.connect(dsn, row_factory=dict_row) as conn:
                conn.execute(sql.SQL("SET search_path TO {}").format(sql.Identifier(schema)))
                provenance = conn.execute(
                    "SELECT sha256 FROM artifact_provenance WHERE lease_id=%s", (lease.lease_id,),
                ).fetchall()
                locks = conn.execute(
                    "SELECT lock_key,quarantined FROM resource_leases WHERE ticket_id=%s ORDER BY lock_key",
                    (mission.ticket_id,),
                ).fetchall()
                candidates = conn.execute("SELECT count(*) AS n FROM candidates").fetchone()["n"]
            assert set(result.evidence_ids).issubset({row["sha256"] for row in provenance})
            assert candidates == 0
            assert not any(event["event_type"] == "VERIFICATION_RECORDED" for event in store.events())
            if ambiguous_submit:
                assert result.verdict is WorkerVerdict.INCOMPLETE
                assert store.ticket_status(mission.ticket_id) is TicketStatus.INCOMPLETE
                assert [row["lock_key"] for row in locks] == ["account:alice", "draft:draft-1"]
                assert all(row["quarantined"] for row in locks)
                assert "requires reconciliation" in result.detail
            else:
                assert result.verdict is WorkerVerdict.OBSERVED
                assert store.ticket_status(mission.ticket_id) is TicketStatus.OBSERVED
                assert not locks
                assert snapshot["state_transitions"][0]["status"] == "observed_readback"
            # The enclosing fresh fixture is torn down when this test exits.
            assert all(path.read_bytes().startswith(b"SAE1") for path in artifacts.objects.iterdir())
    finally:
        with psycopg.connect(dsn) as conn:
            conn.execute(sql.SQL("DROP SCHEMA IF EXISTS {} CASCADE").format(sql.Identifier(schema)))
