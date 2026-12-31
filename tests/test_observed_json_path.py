"""Local, randomized read-only path from accepted JSON ownership to proof."""

from __future__ import annotations

import asyncio
from dataclasses import replace
from datetime import datetime, timedelta, timezone
from decimal import Decimal
import json
import os
from pathlib import Path
from uuid import uuid4

import psycopg
from psycopg import sql
import pytest

import swarm_harness.observed_json_path as observed_json_path
from swarm_harness.auth_discovery import (
    AuthPlan, AuthenticatedLinkDiscoveryWorker, derive_observed_objects,
    discovery_seed,
)
from swarm_harness.contracts import EngagementPolicy, TicketStatus
from swarm_harness.coordination import DynamicCoordinator, RunState
from swarm_harness.egress_proxy import EgressLimits, start_egress_proxy
from swarm_harness.heldout_target import ExportBehavior, HeldoutCase, start_heldout_target
from swarm_harness.observed_json_path import ObservedJsonPathController, RouteDisposition
from swarm_harness.proxied_http import ProxiedHttpExecutor
from swarm_harness.secure_artifacts import SecureArtifactStore
from swarm_harness.storage import PostgresStore, migrate
from swarm_harness.verifier_followup import FollowupState


@pytest.mark.parametrize("seed,behavior,expected_verified", [
    (1619, ExportBehavior.VULNERABLE, True),
    (2207, ExportBehavior.PROTECTED, False),
    (3311, ExportBehavior.DECOY, False),
    (4413, ExportBehavior.TRANSIENT, False),
])
def test_observed_json_path_uses_strict_relay_and_independent_controls(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, seed: int,
    behavior: ExportBehavior, expected_verified: bool,
) -> None:
    dsn = os.environ.get("TEST_DATABASE_URL")
    if not dsn:
        pytest.skip("set TEST_DATABASE_URL for PostgreSQL integration tests")
    schema = "observed_path_" + uuid4().hex
    migrate(dsn, schema)
    try:
        with start_heldout_target(HeldoutCase.fresh(seed, behavior)) as target:
            access = target.access  # The controller never receives evaluator truth/state.
            accounts = {account.username: account for account in access.accounts}
            base = access.base_url
            policy = EngagementPolicy(
                engagement_id=str(uuid4()), allowed_origins=(base,),
                allowed_personas=("owner", "peer", "unauthenticated"),
                allowed_actions=("authenticate", "read"),
                authentication_urls=(base + "/session",),
                allowed_ip_networks=("127.0.0.1/32",),
                max_requests=200, max_concurrency=2, allow_mutations=False,
                ends_at=datetime.now(timezone.utc) + timedelta(minutes=5),
            )
            plan = AuthPlan(
                base + "/session", base + "/api/me",
                {name: accounts[name].tenant for name in ("owner", "peer")},
                lambda name: accounts[name].password,
            )
            artifacts = SecureArtifactStore(tmp_path / "artifacts", key=os.urandom(32))
            store = PostgresStore(dsn, policy.engagement_id, schema,
                                  artifact_reader=artifacts.get)
            assert store.admit_engagement(policy)
            for persona in ("owner", "peer"):
                assert store.admit_ticket(discovery_seed(policy, plan, persona))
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

                discovery = AuthenticatedLinkDiscoveryWorker(
                    policy, plan, artifacts, store, executor_for_lease=executor_for_lease,
                )
                summary = asyncio.run(DynamicCoordinator(
                    store, discovery, owner="observed-path-discovery", max_workers=2,
                    max_spend_usd=Decimal("0"), lease_seconds=90,
                    heartbeat_interval_seconds=5, deadline_seconds=90,
                    max_processed_tickets=60,
                ).run_until_idle())
                assert summary.state is RunState.DRAINED, summary
                ids = store.list_ticket_ids(limit=128)
                descriptors = derive_observed_objects(
                    store, artifacts.get, ids, owner_persona="owner",
                    owner_tenant=accounts["owner"].tenant, attacker_persona="peer",
                    attacker_tenant=accounts["peer"].tenant, policy=policy,
                )
                assert descriptors
                controller = ObservedJsonPathController(
                    store, policy, plan, artifacts,
                    lambda digest: str(artifacts.objects / digest),
                    executor_for_lease, access.protected_access,
                    owner_persona="owner", owner_tenant=accounts["owner"].tenant,
                    peer_persona="peer", peer_tenant=accounts["peer"].tenant,
                )
                # Another controller may have unrelated work ready concurrently.
                # This path must lease only its exact evidence-derived ticket.
                unrelated = discovery_seed(policy, plan, "owner")
                assert store.admit_ticket(unrelated)
                if expected_verified:
                    before_denials = len(target.state.requests)
                    genuine = observed_json_path.derive_observed_objects
                    monkeypatch.setattr(
                        observed_json_path, "derive_observed_objects",
                        lambda *_args, **_kwargs: (
                            replace(descriptors[0], owner_object_id="forged-object"),
                        ),
                    )
                    denied = asyncio.run(controller.run(ids))
                    assert denied.decisions[0].disposition is RouteDisposition.UNOWNED
                    assert not [event for event in store.events()
                                if event["event_type"] == "TICKET_EVIDENCE_DERIVED"]
                    monkeypatch.setattr(observed_json_path, "derive_observed_objects", genuine)

                    monkeypatch.setattr(
                        observed_json_path, "derive_observed_objects",
                        lambda *_args, **_kwargs: (
                            descriptors[0],
                            replace(descriptors[0], attacker_object_id="another-peer-object"),
                        ),
                    )
                    ambiguous = asyncio.run(controller.run(ids))
                    assert ambiguous.decisions[0].disposition is RouteDisposition.AMBIGUOUS
                    assert not [event for event in store.events()
                                if event["event_type"] == "TICKET_EVIDENCE_DERIVED"]
                    monkeypatch.setattr(observed_json_path, "derive_observed_objects", genuine)

                    build = observed_json_path.build_observed_read_ticket

                    def forged_mutating_ticket(*args):
                        ticket = build(*args)
                        mission = replace(
                            ticket.mission,
                            request_allowlist=ticket.mission.request_allowlist + (
                                ("POST", ticket.mission.target_url),
                            ),
                        )
                        return replace(ticket, mission=mission)

                    monkeypatch.setattr(observed_json_path, "build_observed_read_ticket",
                                        forged_mutating_ticket)
                    mutating = asyncio.run(controller.run(ids))
                    assert all(row.disposition is RouteDisposition.POLICY_BLOCKED
                               for row in mutating.decisions)
                    assert not [event for event in store.events()
                                if event["event_type"] == "TICKET_EVIDENCE_DERIVED"]
                    monkeypatch.setattr(observed_json_path, "build_observed_read_ticket", build)
                    assert len(target.state.requests) == before_denials
                outcome = asyncio.run(controller.run(ids))
                assert store.planning_snapshot((unrelated.id,), limit=20).tickets[0].status is TicketStatus.READY
                if expected_verified:
                    before_replay = len(target.state.requests)
                    replayed = asyncio.run(controller.run(ids))
                    assert all(row.disposition is RouteDisposition.ADMITTED
                               for row in replayed.decisions)
                    assert len(target.state.requests) == before_replay
            assert outcome.observed_descriptor_count == len(descriptors)
            admitted = [row for row in outcome.decisions
                        if row.disposition is RouteDisposition.ADMITTED]
            assert admitted
            assert all(row.target_url in {item.candidate_url for item in descriptors}
                       for row in admitted)
            assert all(row.ticket_id for row in admitted)
            assert any(row.state is FollowupState.VERIFIED for row in outcome.followups) is expected_verified
            assert all(row.method == "GET" or row.path == "/session"
                       for row in target.state.requests)
            assert target.state.persistent_mutations == 0
            derived_events = [event for event in store.events()
                              if event["event_type"] == "TICKET_EVIDENCE_DERIVED"]
            assert len(derived_events) == len(admitted)
            assert all(event["payload"]["source_evidence"] for event in derived_events)
            # Only the test evaluator reads hidden truth, after the run is complete.
            assert target.truth.behavior is behavior
            event_text = json.dumps(store.events(), default=str)
            assert all(account.password not in event_text for account in accounts.values())
            assert target.truth.owner_canary not in event_text
    finally:
        with psycopg.connect(dsn, autocommit=True) as conn:
            conn.execute(sql.SQL("DROP SCHEMA IF EXISTS {} CASCADE").format(sql.Identifier(schema)))
