from __future__ import annotations

import asyncio
import json
import os
from decimal import Decimal
from pathlib import Path
from uuid import uuid4

import psycopg
from psycopg import sql
from psycopg.rows import dict_row
import pytest

from swarm_harness.contracts import CandidateStatus, MissionTicket, TicketStatus
from swarm_harness.coordination import RunState, WorkerResult, WorkerVerdict
from swarm_harness.egress_proxy import ScopedEgressProxy
from swarm_harness.http_executor import HttpExecutor
from swarm_harness.local_demo import run_local_demo
from swarm_harness.local_planner import LocalPersonaBaselineWorker
from swarm_harness.local_target import LocalTargetState
from swarm_harness.model_adapter import ModelCallResult, ModelSuggestion, ModelUsage
from swarm_harness.policy import PolicyBlocked
from swarm_harness.proposal_admission import ProposalBroker
from swarm_harness.proxied_http import ProxiedHttpExecutor
from swarm_harness.secure_artifacts import SecureArtifactStore
from swarm_harness.storage import PostgresStore, StoredTicket


def test_mapping_dynamically_spawns_authz_hunt_and_independent_proof(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    dsn = os.getenv("TEST_DATABASE_URL")
    if not dsn:
        pytest.skip("set TEST_DATABASE_URL for PostgreSQL integration test")
    def forbid_direct_http(*_args, **_kwargs):
        raise AssertionError("local proof must use the scoped relay")

    monkeypatch.setattr(HttpExecutor, "request", forbid_direct_http)
    schema = f"test_{uuid4().hex}"
    try:
        result = run_local_demo(dsn, tmp_path, schema)
        assert result.summary.state is RunState.DRAINED
        assert result.summary.observed == 2
        assert result.summary.planned == 1
        assert result.summary.candidates == 1
        assert result.workflow_status is TicketStatus.OBSERVED
        assert result.baseline_status is TicketStatus.OBSERVED
        assert result.planner_status is TicketStatus.PLANNED
        assert result.hunt_status is TicketStatus.CANDIDATE
        assert result.candidate_status is CandidateStatus.VERIFIED
        assert result.workflow_capture_count == 8
        assert result.workflow_transition_count == 1
        assert result.egress_forwarded == 27
        assert result.verifier_egress_forwarded == 10
        assert result.egress_forwarded == result.requests_reserved
        assert result.requests_reserved == 27
        assert result.report_path.exists()
        assert "Controlled canary read by attacker" in result.report_path.read_text()
        evidence_root = tmp_path / schema
        key_path = evidence_root / "artifact-key.bin"
        assert key_path.stat().st_mode & 0o777 == 0o600
        evidence = SecureArtifactStore(evidence_root / "artifacts", key=key_path.read_bytes())
        object_paths = list(evidence.objects.iterdir())
        assert object_paths
        assert all(path.read_bytes().startswith(b"SAE1") and path.stat().st_mode & 0o777 == 0o600
                   for path in object_paths)
        assert all(b"Bearer " not in path.read_bytes() for path in object_paths)
        assert all(evidence.get_metadata(path.name).retain_until is not None for path in object_paths)
        store = PostgresStore(dsn, result.engagement_id, schema, artifact_reader=evidence.get)
        durable_map = store.load_workflow_mapper(result.workflow_ticket_id).snapshot()
        assert durable_map["capture_count"] == result.workflow_capture_count
        assert len(durable_map["state_transitions"]) == result.workflow_transition_count
        assert len(durable_map["prerequisites"]) == 1
        assert durable_map["prerequisites"][0]["status"] == "supported"
        events = store.events()
        assert sum(event["event_type"] == "WORKFLOW_CAPTURE_RECORDED" for event in events) == 8
        mapping_result = next(i for i, event in enumerate(events) if event["event_type"] == "WORKER_RESULT" and event["ticket_id"] == result.workflow_ticket_id)
        baseline_result = next(i for i, event in enumerate(events) if event["event_type"] == "WORKER_RESULT" and event["ticket_id"] == result.baseline_ticket_id)
        planner_result = next(i for i, event in enumerate(events) if event["event_type"] == "WORKER_RESULT" and event["ticket_id"] == result.planner_ticket_id)
        planner_lease = next(i for i, event in enumerate(events) if event["event_type"] == "LEASE_ACQUIRED" and event["ticket_id"] == result.planner_ticket_id)
        child_admission = next(i for i, event in enumerate(events) if event["event_type"] == "TICKET_ADMITTED" and event["ticket_id"] == result.hunt_ticket_id)
        child_lease = next(i for i, event in enumerate(events) if event["event_type"] == "LEASE_ACQUIRED" and event["ticket_id"] == result.hunt_ticket_id)
        assert max(mapping_result, baseline_result) < planner_lease < child_admission < planner_result < child_lease
        summary_refs = events[planner_result]["payload"]["evidence_ids"]
        assert len(summary_refs) == 2
        planning_bytes = evidence.get(summary_refs[0])
        planning_summary = json.loads(planning_bytes)
        assert planning_summary["schema"] == "synthetic-planning-summary-v1"
        assert len(planning_summary["source_evidence_ids"]) == 4
        assert b"Bearer " not in planning_bytes and b"secret" not in planning_bytes
        decision_bytes = evidence.get(summary_refs[1])
        decision = json.loads(decision_bytes)
        assert decision == {
            "schema": "synthetic-model-decision-v1",
            "state": "SELECTED",
            "summary_artifact_id": summary_refs[0],
            "source_evidence_ids": planning_summary["source_evidence_ids"],
            "proposed_action": "test_cross_tenant_read",
            "child_ticket_id": result.hunt_ticket_id,
            "model_id": "deterministic-local-proposal",
            "reservation_key": ProposalBroker.reservation_key(
                result.planner_ticket_id, summary_refs[0],
            ),
            "charged_usd": "0",
        }
        assert b"Bearer " not in decision_bytes and b"secret" not in decision_bytes
        assert events[child_admission]["payload"]["proposer_ticket_id"] == result.planner_ticket_id
        assert events[child_admission]["payload"]["source_evidence_ids"] == summary_refs
        first_result = min(mapping_result, baseline_result)
        mapping_lease = next(i for i, event in enumerate(events) if event["event_type"] == "LEASE_ACQUIRED" and event["ticket_id"] == result.workflow_ticket_id)
        baseline_lease = next(i for i, event in enumerate(events) if event["event_type"] == "LEASE_ACQUIRED" and event["ticket_id"] == result.baseline_ticket_id)
        assert max(mapping_lease, baseline_lease) < first_result
        verification_event = next(event for event in events if event["event_type"] == "VERIFICATION_RECORDED")
        freshness_event = next(event for event in events if event["event_type"] == "VERIFIER_SESSION_FRESHNESS_CONFIRMED")
        assert freshness_event["event_id"] < verification_event["event_id"]
        assert "fingerprint" not in freshness_event["payload"]
        with psycopg.connect(dsn, row_factory=dict_row) as conn:
            conn.execute(sql.SQL("SET search_path TO {}").format(sql.Identifier(schema)))
            proof_run = conn.execute(
                "SELECT * FROM verification_runs WHERE run_id=%s",
                (verification_event["payload"]["run_id"],),
            ).fetchone()
            child = conn.execute(
                "SELECT payload FROM tickets WHERE ticket_id=%s", (result.hunt_ticket_id,),
            ).fetchone()
        assert child is not None
        assert set(child["payload"]["prerequisites"]) == {
            result.workflow_ticket_id, result.baseline_ticket_id, result.planner_ticket_id,
        }
        assert proof_run is not None
        proof_roles = dict(
            baseline_artifacts=proof_run["baseline_artifacts"],
            proof_artifacts=proof_run["proof_artifacts"],
            control_artifacts=proof_run["control_artifacts"],
        )
        store.require_verified_run(
            verification_event["payload"]["candidate_id"], proof_run["run_id"],
            proof_run["verifier_ticket_id"], **proof_roles,
        )
        with pytest.raises(ValueError, match="not bound"):
            store.require_verified_run(
                verification_event["payload"]["candidate_id"], proof_run["run_id"],
                proof_run["verifier_ticket_id"],
                **{**proof_roles, "proof_artifacts": proof_run["control_artifacts"]},
            )
        ciphertext = evidence.objects / proof_run["proof_artifacts"][0]
        tampered = bytearray(ciphertext.read_bytes())
        tampered[-1] ^= 1
        ciphertext.write_bytes(tampered)
        with pytest.raises(ValueError, match="artifact reader"):
            store.require_verified_run(
                verification_event["payload"]["candidate_id"], proof_run["run_id"],
                proof_run["verifier_ticket_id"], **proof_roles,
            )
    finally:
        with psycopg.connect(dsn) as conn:
            conn.execute(sql.SQL("DROP SCHEMA IF EXISTS {} CASCADE").format(sql.Identifier(schema)))


def test_planner_refuses_incomplete_attacker_baseline(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    dsn = os.getenv("TEST_DATABASE_URL")
    if not dsn:
        pytest.skip("set TEST_DATABASE_URL for PostgreSQL integration test")
    original = LocalPersonaBaselineWorker._execute_sync

    def omit_own_object(self: LocalPersonaBaselineWorker, lease):
        result = original(self, lease)
        if result.verdict is not WorkerVerdict.OBSERVED:
            return result
        return WorkerResult(
            result.ticket_id, WorkerVerdict.OBSERVED,
            evidence_ids=result.evidence_ids[:2], detail="controlled missing own-object proof",
        )

    monkeypatch.setattr(LocalPersonaBaselineWorker, "_execute_sync", omit_own_object)
    schema = f"test_{uuid4().hex}"
    try:
        with pytest.raises(RuntimeError, match="did not produce two observations, plan and candidate"):
            run_local_demo(dsn, tmp_path, schema)
        assert not (tmp_path / schema / "report.md").exists()
        with psycopg.connect(dsn, row_factory=dict_row) as conn:
            conn.execute(sql.SQL("SET search_path TO {}").format(sql.Identifier(schema)))
            planner = conn.execute(
                "SELECT status FROM tickets WHERE payload->>'hypothesis' LIKE 'Assess captured owner%'"
            ).fetchone()
            assert planner is not None and planner["status"] == TicketStatus.INCOMPLETE
            assert conn.execute("SELECT count(*) AS n FROM candidates").fetchone()["n"] == 0
            assert conn.execute("SELECT count(*) AS n FROM verification_runs").fetchone()["n"] == 0
    finally:
        with psycopg.connect(dsn) as conn:
            conn.execute(sql.SQL("DROP SCHEMA IF EXISTS {} CASCADE").format(sql.Identifier(schema)))


def test_planner_deferral_does_not_unlock_pre_admitted_descendant(tmp_path: Path) -> None:
    dsn = os.getenv("TEST_DATABASE_URL")
    if not dsn:
        pytest.skip("set TEST_DATABASE_URL for PostgreSQL integration test")

    class DeferProposal:
        def suggest(self, lease, call, *, reservation_key=None):
            assert "defer" in call.permitted_proposals and reservation_key
            return ModelCallResult(
                ModelSuggestion("No bounded test admitted", "defer", call.evidence_ids),
                ModelUsage(0, 0, 0), Decimal("0"), reservation_key,
                "deterministic-local-defer", None,
            )

    schema = f"test_{uuid4().hex}"
    try:
        with pytest.raises(RuntimeError, match="did not produce two observations, plan and candidate"):
            run_local_demo(dsn, tmp_path, schema, proposal_provider=DeferProposal())
        with psycopg.connect(dsn, row_factory=dict_row) as conn:
            conn.execute(sql.SQL("SET search_path TO {}").format(sql.Identifier(schema)))
            engagement_id = conn.execute("SELECT engagement_id FROM engagements").fetchone()["engagement_id"]
            planner = conn.execute(
                "SELECT ticket_id,payload,status FROM tickets WHERE payload->>'hypothesis' LIKE 'Assess captured owner%'"
            ).fetchone()
            assert planner is not None and planner["status"] == TicketStatus.INCOMPLETE
            assert conn.execute("SELECT count(*) AS n FROM candidates").fetchone()["n"] == 0
        store = PostgresStore(dsn, engagement_id, schema)
        child = StoredTicket.from_mission(MissionTicket(
            engagement_id=engagement_id, target_url=planner["payload"]["target_url"],
            persona="alice", hypothesis="Only after an admitted plan",
            permitted_tools=("routerhub_chat",), permitted_actions=("reason",),
            expected_evidence=("synthetic summary",),
            success_criterion="plan admitted", stop_criterion="planner deferred",
            request_budget=1, prerequisites=(planner["ticket_id"],),
        ))
        store.admit_ticket(child)
        assert asyncio.run(store.try_lease(child.id, "dependent-planner", 10)) is None
        assert not (tmp_path / schema / "report.md").exists()
    finally:
        with psycopg.connect(dsn) as conn:
            conn.execute(sql.SQL("DROP SCHEMA IF EXISTS {} CASCADE").format(sql.Identifier(schema)))


def test_stable_server_tokens_block_clean_context_claim_and_report(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    dsn = os.getenv("TEST_DATABASE_URL")
    if not dsn:
        pytest.skip("set TEST_DATABASE_URL for PostgreSQL integration test")
    original_login = LocalTargetState.login

    def stable_login(self: LocalTargetState, username: str, password: str) -> str | None:
        if original_login(self, username, password) is None:
            return None
        token = f"stable-local-session-{username}"
        with self.lock:
            self.sessions[token] = username
        return token

    monkeypatch.setattr(LocalTargetState, "login", stable_login)
    schema = f"test_{uuid4().hex}"
    try:
        with pytest.raises(RuntimeError, match="Automatic verifier follow-up did not prove"):
            run_local_demo(dsn, tmp_path, schema)
        assert not (tmp_path / schema / "report.md").exists()
        with psycopg.connect(dsn, row_factory=dict_row) as conn:
            conn.execute(sql.SQL("SET search_path TO {}").format(sql.Identifier(schema)))
            candidate = conn.execute("SELECT status FROM candidates").fetchone()
            assert candidate is not None and candidate["status"] == CandidateStatus.NEEDS_VERIFICATION
            assert conn.execute("SELECT count(*) AS n FROM verification_runs").fetchone()["n"] == 0
            assert conn.execute(
                "SELECT count(*) AS n FROM events WHERE event_type='VERIFIER_SESSION_FRESHNESS_CONFIRMED'"
            ).fetchone()["n"] == 0
            verifier = conn.execute(
                """SELECT t.status FROM verification_assignments a
                   JOIN tickets t ON t.ticket_id=a.verifier_ticket_id"""
            ).fetchone()
            assert verifier is not None and verifier["status"] == TicketStatus.INCOMPLETE
            assert conn.execute("SELECT requests_reserved FROM engagements").fetchone()["requests_reserved"] == 19
    finally:
        with psycopg.connect(dsn) as conn:
            conn.execute(sql.SQL("DROP SCHEMA IF EXISTS {} CASCADE").format(sql.Identifier(schema)))


def test_verifier_relay_denial_fails_closed_without_report(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    dsn = os.getenv("TEST_DATABASE_URL")
    if not dsn:
        pytest.skip("set TEST_DATABASE_URL for PostgreSQL integration test")
    original_issue = ScopedEgressProxy.issue_grant

    def deny_verifier(self: ScopedEgressProxy, ticket, **kwargs):
        if ticket.hypothesis.startswith("Independently verify exact cross-tenant read"):
            raise PolicyBlocked("controlled verifier grant denial")
        return original_issue(self, ticket, **kwargs)

    monkeypatch.setattr(ScopedEgressProxy, "issue_grant", deny_verifier)
    schema = f"test_{uuid4().hex}"
    try:
        with pytest.raises(RuntimeError, match="Automatic verifier follow-up did not prove"):
            run_local_demo(dsn, tmp_path, schema)
        assert not (tmp_path / schema / "report.md").exists()
        with psycopg.connect(dsn, row_factory=dict_row) as conn:
            conn.execute(sql.SQL("SET search_path TO {}").format(sql.Identifier(schema)))
            candidate = conn.execute("SELECT status FROM candidates").fetchone()
            verifier = conn.execute(
                """SELECT t.status FROM verification_assignments a
                   JOIN tickets t ON t.ticket_id=a.verifier_ticket_id"""
            ).fetchone()
            assert candidate is not None and candidate["status"] == CandidateStatus.NEEDS_VERIFICATION
            assert verifier is not None and verifier["status"] == TicketStatus.INCOMPLETE
            assert conn.execute("SELECT count(*) AS n FROM verification_runs").fetchone()["n"] == 0
            assert conn.execute("SELECT requests_reserved FROM engagements").fetchone()["requests_reserved"] == 17
    finally:
        with psycopg.connect(dsn) as conn:
            conn.execute(sql.SQL("DROP SCHEMA IF EXISTS {} CASCADE").format(sql.Identifier(schema)))


def test_verifier_relay_block_after_controls_retains_no_verified_result(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    dsn = os.getenv("TEST_DATABASE_URL")
    if not dsn:
        pytest.skip("set TEST_DATABASE_URL for PostgreSQL integration test")
    original_request = ProxiedHttpExecutor.request

    def revoke_before_decisive_read(self: ProxiedHttpExecutor, ticket, *, method, url, action,
                                    headers=None, body=b""):
        if ticket.ticket_id.endswith("-attacker") and url.endswith("/project-a/vulnerable"):
            assert self.grant_for_ticket is not None
            self.proxy.revoke_grant(self.grant_for_ticket(ticket))
        return original_request(
            self, ticket, method=method, url=url, action=action, headers=headers, body=body,
        )

    monkeypatch.setattr(ProxiedHttpExecutor, "request", revoke_before_decisive_read)
    schema = f"test_{uuid4().hex}"
    try:
        with pytest.raises(RuntimeError, match="Automatic verifier follow-up did not prove"):
            run_local_demo(dsn, tmp_path, schema)
        assert not (tmp_path / schema / "report.md").exists()
        with psycopg.connect(dsn, row_factory=dict_row) as conn:
            conn.execute(sql.SQL("SET search_path TO {}").format(sql.Identifier(schema)))
            candidate = conn.execute("SELECT status FROM candidates").fetchone()
            verifier = conn.execute(
                """SELECT t.status FROM verification_assignments a
                   JOIN tickets t ON t.ticket_id=a.verifier_ticket_id"""
            ).fetchone()
            assert candidate is not None and candidate["status"] == CandidateStatus.NEEDS_VERIFICATION
            assert verifier is not None and verifier["status"] == TicketStatus.INCOMPLETE
            assert conn.execute("SELECT count(*) AS n FROM verification_runs").fetchone()["n"] == 0
            # Nine controlled requests reached the verifier relay; the tenth
            # consumed its reservation before the revoked grant was rejected.
            assert conn.execute("SELECT requests_reserved FROM engagements").fetchone()["requests_reserved"] == 27
    finally:
        with psycopg.connect(dsn) as conn:
            conn.execute(sql.SQL("DROP SCHEMA IF EXISTS {} CASCADE").format(sql.Identifier(schema)))
