"""Durable mutation intent must precede an approval effect and its cleanup."""

from __future__ import annotations

import asyncio
import base64
from dataclasses import replace
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
from uuid import uuid4

import psycopg
from psycopg import sql
import pytest

from swarm_harness.contracts import Candidate, EngagementPolicy, MissionTicket
from swarm_harness.coordination import WorkerResult, WorkerVerdict
from swarm_harness.mapping import CapturedExchange as MappedExchange
from swarm_harness.storage import PostgresStore, StoredTicket, migrate


def test_approval_journal_refuses_candidate_until_controller_cleanup(
    tmp_path: Path,
) -> None:
    dsn = os.getenv("TEST_DATABASE_URL")
    if not dsn:
        pytest.skip("set TEST_DATABASE_URL for PostgreSQL approval journal test")
    schema = "approval_journal_" + uuid4().hex
    migrate(dsn, schema)
    engagement_id = str(uuid4())
    base = "http://127.0.0.1:12345"
    status_url = base + "/approvals/appr-one/status"
    decision_url = base + "/approvals/appr-one/decision"
    cleanup_url = base + "/__test__/approval-reset"
    plaintext: dict[str, bytes] = {}
    store = PostgresStore(
        dsn, engagement_id, schema, artifact_reader=lambda ref: plaintext[ref],
    )
    policy = EngagementPolicy(
        engagement_id=engagement_id, allowed_origins=(base,),
        allowed_personas=("owner", "peer"), allowed_actions=("read", "write"),
        allowed_ip_networks=("127.0.0.1/32",), max_requests=20,
        allow_mutations=True,
    )
    try:
        store.admit_engagement(policy)
        mission = MissionTicket(
            engagement_id=engagement_id, target_url=decision_url, persona="peer",
            hypothesis="Can a peer approve the owner's pending item?",
            permitted_tools=("proxied_http",), permitted_actions=("read", "write"),
            expected_evidence=("approval_state_freshness_v1",),
            success_criterion="exact changed units and cleanup read-back",
            stop_criterion="any identity, state or cleanup disagreement",
            request_budget=10,
            request_allowlist=(("GET", status_url), ("POST", decision_url)),
            resource_locks=("approval:appr-one",), persistent_action=True,
        )
        ticket = StoredTicket.from_mission(mission, max_attempts=1, replay_safe=False)
        store.admit_ticket(ticket)
        lease = asyncio.run(store.try_lease(ticket.id, "peer-hunter", 90))
        assert lease is not None

        def capture(method: str, url: str, status: int, body: dict,
                    request: dict | None = None, action_id: str | None = None) -> str:
            request_body = base64.b64encode(json.dumps(request or {}).encode()).decode()
            response_body = base64.b64encode(json.dumps(body, sort_keys=True).encode()).decode()
            headers = [["Authorization", "Bearer synthetic-peer"]]
            raw = json.dumps({
                "method": method, "url": url, "status": status,
                "request_headers": headers, "response_headers": [],
                "request_body_b64": request_body,
                "response_body_b64": response_body,
                "pinned_ip": "127.0.0.1",
            }, sort_keys=True).encode()
            def put(data: bytes) -> str:
                digest = hashlib.sha256(data).hexdigest()
                plaintext[digest] = data
                path = tmp_path / digest
                path.write_bytes(data)
                store.record_artifact(
                    digest, len(data), "application/json", str(path), False,
                    producer_lease=lease,
                )
                return digest
            digest = put(raw)
            if action_id is not None:
                request_ref = put(json.dumps({
                    "method": method, "url": url, "headers": headers,
                    "body_b64": request_body,
                }, sort_keys=True).encode())
                response_ref = put(json.dumps({
                    "status": status, "headers": [], "body_b64": response_body,
                }, sort_keys=True).encode())
                store.record_workflow_capture(lease, MappedExchange(
                    evidence_hash=digest, observed_at=datetime.now(timezone.utc),
                    persona_id="peer", tenant_id="tenant-peer", session_id="approval-test",
                    action_id=action_id, method=method, url=url, status_code=status,
                    request_artifact_id=request_ref, response_artifact_id=response_ref,
                    source="brokered_http",
                    response_body_sha256=hashlib.sha256(
                        base64.b64decode(response_body)
                    ).hexdigest(),
                ))
            return digest

        def snapshot(state: str, version: int, who: str | None) -> dict:
            return {
                "id": "appr-one", "kind": "controlled_approval",
                "owner": "owner", "tenant": "tenant-owner",
                "state": state, "version": version,
                "released_units": 25 if state == "approved" else 0,
                "approved_by": who,
            }

        before = capture("GET", status_url, 200, snapshot("pending", 0, None),
                         action_id="approval_before")
        intent = store.begin_approval_mutation(
            lease, approval_id="appr-one", before_ref=before, before_version=0,
        )
        assert store.begin_approval_mutation(
            lease, approval_id="appr-one", before_ref=before, before_version=0,
        ) == intent
        tested = capture("POST", decision_url, 200,
                         snapshot("approved", 1, "peer"), {"decision": "approve"})
        after = capture("GET", status_url, 200, snapshot("approved", 1, "peer"),
                        action_id="approval_after")
        cleanup = capture("POST", cleanup_url, 200,
                          snapshot("pending", 2, None),
                          {"id": "appr-one", "expected_version": 1})
        control_final = capture("GET", cleanup_url, 200,
                                snapshot("pending", 2, None))
        final = capture("GET", status_url, 200, snapshot("pending", 2, None),
                        action_id="approval_final")
        candidate = Candidate(
            engagement_id, ticket.id, "peer approved 25 owner units",
            proof_artifacts=(tested, after),
            control_artifacts=(cleanup, control_final, final),
            baseline_artifacts=(before,), owner_persona="owner", attacker_persona="peer",
        )
        result = WorkerResult(
            ticket.id, WorkerVerdict.CANDIDATE,
            evidence_ids=(before, tested, after, cleanup, control_final, final),
            candidate=candidate,
        )
        with pytest.raises(ValueError, match="closed matching mutation journal"):
            asyncio.run(store.record_result(lease, result))
        with pytest.raises(ValueError, match="controller-owned attestation"):
            store.close_approval_mutation(
                lease, intent, outcome="CLEANED", tested_ref=tested,
                after_ref=after, cleanup_ref=cleanup, final_ref=final,
                final_version=2,
            )
        store.attest_approval_cleanup(
            lease, intent, cleanup_ref=cleanup, control_final_ref=control_final,
        )
        store.close_approval_mutation(
            lease, intent, outcome="CLEANED", tested_ref=tested,
            after_ref=after, cleanup_ref=cleanup, final_ref=final,
            final_version=2,
        )
        asyncio.run(store.record_result(lease, result))
        assert any(event["event_type"] == "APPROVAL_MUTATION_CLEANED"
                   for event in store.events())

        negative_mission = replace(
            mission, ticket_id=str(uuid4()), idempotency_key=str(uuid4()),
        )
        negative_ticket = StoredTicket.from_mission(
            negative_mission, max_attempts=1, replay_safe=False,
        )
        store.admit_ticket(negative_ticket)
        lease = asyncio.run(store.try_lease(negative_ticket.id, "peer-negative", 90))
        assert lease is not None
        before_negative = capture("GET", status_url, 200, snapshot("pending", 2, None),
                                  action_id="approval_before")
        negative_intent = store.begin_approval_mutation(
            lease, approval_id="appr-one", before_ref=before_negative,
            before_version=2,
        )
        denied = capture("POST", decision_url, 403,
                         {"error": "approval forbidden"}, {"decision": "approve"})
        after_negative = capture("GET", status_url, 200, snapshot("pending", 2, None),
                                 action_id="approval_after")
        final_negative = capture("GET", status_url, 200, snapshot("pending", 2, None),
                                 action_id="approval_final")
        store.close_approval_mutation(
            lease, negative_intent, outcome="NO_CHANGE", tested_ref=denied,
            after_ref=after_negative, cleanup_ref=None,
            final_ref=final_negative, final_version=2,
        )
        store.record_negative_proof(
            lease, baseline_artifacts=(before_negative,),
            control_artifacts=(after_negative, final_negative),
            tested_artifacts=(denied,),
        )
        asyncio.run(store.record_result(lease, WorkerResult(
            negative_ticket.id, WorkerVerdict.TESTED_NEGATIVE,
            evidence_ids=(before_negative, denied, after_negative, final_negative),
        )))
        assert any(event["event_type"] == "APPROVAL_MUTATION_NO_CHANGE"
                   for event in store.events())
    finally:
        with psycopg.connect(dsn) as conn:
            conn.execute(sql.SQL("DROP SCHEMA {} CASCADE").format(sql.Identifier(schema)))
