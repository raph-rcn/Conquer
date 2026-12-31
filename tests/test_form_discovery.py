"""Bounded form login, CSRF rotation and discovery through strict local relay."""

from __future__ import annotations

import asyncio
from dataclasses import replace
from datetime import datetime, timedelta, timezone
import json
import os
from pathlib import Path
from urllib.parse import urlencode
from uuid import uuid4

import psycopg
from psycopg import sql
import pytest

from swarm_harness.auth_discovery import (
    AuthPlan, AuthenticatedLinkDiscoveryWorker, discovery_seed,
)
from swarm_harness.contracts import EngagementPolicy, MissionTicket, TicketStatus
from swarm_harness.egress_proxy import EgressLimits, start_egress_proxy
from swarm_harness.form_login import FormContractError, FormLoginRecipe, one_cookie
from swarm_harness.form_target import FormCase, FormReadBehavior, start_form_target
from swarm_harness.http_executor import HttpExecutor
from swarm_harness.policy import PolicyBlocked, PolicyEnforcer
from swarm_harness.proxied_http import ProxiedHttpExecutor
from swarm_harness.secure_artifacts import SecureArtifactStore
from swarm_harness.storage import PostgresStore, migrate


@pytest.fixture
def dsn() -> str:
    value = os.getenv("TEST_DATABASE_URL")
    if not value:
        pytest.skip("set TEST_DATABASE_URL for PostgreSQL integration tests")
    return value


def _drop(dsn: str, schema: str) -> None:
    with psycopg.connect(dsn) as conn:
        conn.execute(sql.SQL("DROP SCHEMA IF EXISTS {} CASCADE").format(sql.Identifier(schema)))


def _case(
    dsn: str, tmp_path: Path, case: FormCase, *, schema: str,
    run_child: bool = True,
) -> tuple[object, object, PostgresStore, tuple[object, ...], Path]:
    """Return fixture state after exact lease-backed source and optional child work."""

    migrate(dsn, schema)
    with start_form_target(case) as target:
        access = target.access
        engagement_id = str(uuid4())
        policy = EngagementPolicy(
            engagement_id=engagement_id, allowed_origins=(access.base_url,),
            allowed_personas=("alice", "bob"),
            allowed_actions=("authenticate", "read"),
            allowed_ip_networks=("127.0.0.1/32",),
            max_requests=18, max_concurrency=2, allow_mutations=True,
        )
        artifacts = SecureArtifactStore(tmp_path / "artifacts", key=os.urandom(32))
        store = PostgresStore(dsn, engagement_id, schema, artifact_reader=artifacts.get)
        store.admit_engagement(policy)
        plan = AuthPlan(
            login_url=access.login_url, identity_url=access.identity_url,
            tenant_by_persona={"alice": access.owner_tenant, "bob": access.peer_tenant},
            password_for_persona=lambda persona: (
                access.owner_password if persona == "alice" else access.peer_password
            ),
            mode="cookie_form", form_recipe=access.recipe,
        )
        seeds = tuple(discovery_seed(policy, plan, persona) for persona in ("alice", "bob"))
        for seed in seeds:
            store.admit_ticket(seed)
            assert seed.max_attempts == 1 and not seed.replay_safe

        with start_egress_proxy(
            policy,
            EgressLimits(allowed_methods=("GET", "POST"), max_requests=18,
                         requests_per_second=100, burst=18),
            strict_grants=True,
            ticket_admission=lambda ticket: store.current_lease_id(ticket.ticket_id, ticket) is not None,
            grant_active=lambda ticket_id: store.current_lease_id(ticket_id),
        ) as proxy:
            grants: dict[str, str] = {}
            leases = {}

            def factory(lease):
                def build(enforcer, reserve_request, auth_guard):
                    return ProxiedHttpExecutor(
                        enforcer, proxy, reserve_request=reserve_request,
                        grant_for_ticket=lambda ticket: grants[ticket.ticket_id],
                        auth_guard=auth_guard,
                    )
                return build

            worker = AuthenticatedLinkDiscoveryWorker(
                policy, plan, artifacts, store, executor_for_lease=factory,
                    max_depth=2,
            )

            def execute(ticket_id: str):
                lease = asyncio.run(store.try_lease(ticket_id, "form-discovery", 60))
                assert lease is not None
                leases[ticket_id] = lease
                grants[ticket_id] = proxy.issue_grant(
                    lease.ticket.mission,
                    expires_at=datetime.now(timezone.utc) + timedelta(seconds=55),
                    lease_id=lease.lease_id,
                )
                result = asyncio.run(worker.execute(lease))
                asyncio.run(store.record_result(lease, result))
                return result

            source_results = tuple(execute(seed.mission.ticket_id) for seed in seeds)
            child_result = None
            if run_child:
                bob_children = source_results[1].new_tickets
                assert len(bob_children) == 1, source_results
                child = bob_children[0]
                assert child.mission.target_url == access.base_url + "/api/home"
                assert child.mission.request_budget == (8 if case.require_preflight else 6)
                assert child.max_attempts == 1 and not child.replay_safe
                child_result = execute(child.mission.ticket_id)
            assert all(decision.reason == "FORWARDED" for decision in proxy.decisions)
            assert proxy.request_count == store.request_usage()[0]
        snapshot = store.planning_snapshot(tuple(seed.mission.ticket_id for seed in seeds), limit=100)
        assert access.owner_password not in repr(snapshot)
        assert access.peer_password not in repr(snapshot)
        return target.state, child_result, store, source_results, artifacts.objects


def test_form_recipe_rejects_ambiguous_html_and_cookie() -> None:
    recipe = FormLoginRecipe(
        "account_name", "passphrase", "site_session",
        "http://127.0.0.1:8000/sign-in", "flow_token", "flow_token", "flow",
    )
    assert recipe.csrf_value(b"<form><input type='hidden' name='flow_token' value='aaaaaaaaaaaaaaaa'></form>") == "aaaaaaaaaaaaaaaa"
    with pytest.raises(FormContractError, match="single bounded"):
        recipe.csrf_value(b"<input type='hidden' name='flow_token' value='aaaaaaaaaaaaaaaa'>"
                          b"<input type='hidden' name='flow_token' value='bbbbbbbbbbbbbbbb'>")
    with pytest.raises(FormContractError, match="exactly one"):
        one_cookie((("Set-Cookie", "site_session=aaaaaaaaaaaaaaaa; Path=/; HttpOnly; SameSite=Lax"),
                    ("Set-Cookie", "site_session=bbbbbbbbbbbbbbbb; Path=/; HttpOnly; SameSite=Lax")),
                   "site_session")
    with pytest.raises(FormContractError, match="attributes"):
        one_cookie((("Set-Cookie", "site_session=aaaaaaaaaaaaaaaa; Domain=example.test; Path=/; HttpOnly; SameSite=Lax"),),
                   "site_session")


@pytest.mark.parametrize("root_login", [False, True])
def test_form_discovery_rotates_csrf_after_confirmed_401(
    dsn: str, tmp_path: Path, root_login: bool,
) -> None:
    case = FormCase.fresh(18 if root_login else 17, root_login=root_login,
                          read_behavior=FormReadBehavior.EXPIRE_ONCE)
    schema = "form_discovery_" + uuid4().hex
    try:
        state, child, store, sources, objects = _case(dsn, tmp_path, case, schema=schema)
        assert all(result.verdict.value == "OBSERVED" for result in sources)
        assert child is not None and child.verdict.value == "OBSERVED"
        assert len(child.evidence_ids) == 8
        assert len(state.issued_csrf) == len(set(state.issued_csrf)) == 4
        assert state.login_successes == 4 and state.child_reads == 2
        assert [row.status for row in state.requests if row.path == "/api/home"] == [401, 200]
        assert store.request_usage() == (14, 18)
        assert any(row["event_type"] == "WORKFLOW_CAPTURE_RECORDED"
                   for row in store.events())
        with psycopg.connect(dsn) as conn:
            conn.execute(sql.SQL("SET search_path TO {} ").format(sql.Identifier(schema)))
            count = conn.execute(
                "SELECT count(DISTINCT lease_id) FROM artifact_provenance WHERE engagement_id=%s",
                (store.engagement_id,),
            ).fetchone()[0]
        assert count == 3
        assert len(list(objects.iterdir())) > 0
    finally:
        _drop(dsn, schema)


@pytest.mark.parametrize("behavior", [FormReadBehavior.FORBIDDEN, FormReadBehavior.RATE_LIMITED])
def test_403_or_429_never_triggers_form_reacquisition(
    dsn: str, tmp_path: Path, behavior: FormReadBehavior,
) -> None:
    schema = "form_discovery_" + uuid4().hex
    try:
        state, child, store, _, _ = _case(
            dsn, tmp_path, FormCase.fresh(32, read_behavior=behavior), schema=schema,
        )
        assert child is not None and child.verdict.value == "BLOCKED"
        assert len(state.issued_csrf) == state.login_successes == 3
        assert state.child_reads == 1
        assert store.request_usage() == (10, 18)
    finally:
        _drop(dsn, schema)


def test_optional_no_preflight_form_login_remains_identity_bound(
    dsn: str, tmp_path: Path,
) -> None:
    schema = "form_discovery_" + uuid4().hex
    try:
        state, child, store, sources, _ = _case(
            dsn, tmp_path, FormCase.fresh(51, require_preflight=False), schema=schema,
        )
        assert all(result.verdict.value == "OBSERVED" for result in sources)
        assert child is not None and child.verdict.value == "OBSERVED"
        assert not state.issued_csrf
        assert state.login_successes == 3
        assert store.request_usage() == (7, 18)
    finally:
        _drop(dsn, schema)


def test_guarded_form_cookie_cannot_claim_another_persona_or_tenant(
    dsn: str, tmp_path: Path,
) -> None:
    schema = "form_discovery_" + uuid4().hex
    try:
        state, child, store, sources, _ = _case(
            dsn, tmp_path, FormCase.fresh(66, false_identity=True),
            schema=schema, run_child=False,
        )
        assert child is None
        assert sources[0].verdict.value == "OBSERVED"
        assert sources[1].verdict.value == "BLOCKED"
        assert sources[1].new_tickets == ()
        assert store.ticket_status(sources[1].ticket_id) is TicketStatus.BLOCKED
        assert state.login_successes == 2
        assert store.request_usage() == (6, 18)
    finally:
        _drop(dsn, schema)


def test_unguarded_form_post_to_login_is_rejected_before_relay_reservation(
    dsn: str, tmp_path: Path,
) -> None:
    with start_form_target(FormCase.fresh(72, root_login=True)) as target:
        base = target.access.base_url
        policy = EngagementPolicy(
            engagement_id=str(uuid4()), allowed_origins=(base,),
            allowed_personas=("alice",), allowed_actions=("authenticate",),
            allowed_ip_networks=("127.0.0.1/32",), allow_mutations=True,
        )
        ticket = MissionTicket(
            engagement_id=policy.engagement_id, target_url=base + "/login",
            persona="alice", hypothesis="negative unbrokered form control",
            permitted_tools=("proxied_http",), permitted_actions=("authenticate",),
            expected_evidence=("denial",), success_criterion="form rejected before dispatch",
            stop_criterion="unexpected dispatch", request_budget=1,
            request_allowlist=(("POST", base + "/login"),),
        )
        reserved: list[str] = []
        with start_egress_proxy(policy, EgressLimits(allowed_methods=("POST",)),
                                strict_grants=True, ticket_admission=lambda _ticket: True) as proxy:
            executor = ProxiedHttpExecutor(
                PolicyEnforcer(policy), proxy,
                reserve_request=lambda *_args: reserved.append("sent"),
                grant_for_ticket=lambda _ticket: "A" * 43,
            )
            with pytest.raises(PolicyBlocked, match="Login body cannot be bound"):
                executor.request(
                    ticket, method="POST", url=base + "/login", action="authenticate",
                    headers={"Content-Type": "application/x-www-form-urlencoded"},
                    body=urlencode({"account_name": "alice", "passphrase": "synthetic"}).encode(),
                )
        assert reserved == [] and target.state.requests == []
        direct_ticket = replace(ticket, permitted_tools=("http_executor",))
        direct = HttpExecutor(
            PolicyEnforcer(policy), reserve_request=lambda *_args: reserved.append("sent"),
        )
        with pytest.raises(PolicyBlocked, match="Login body cannot be bound"):
            direct.request(
                direct_ticket, method="POST", url=base + "/login", action="authenticate",
                headers={"Content-Type": "application/x-www-form-urlencoded"},
                body=urlencode({"account_name": "alice", "passphrase": "synthetic"}).encode(),
            )
        assert reserved == [] and target.state.requests == []
