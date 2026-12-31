"""Form discovery recipe and real RPC worker contract without a Docker claim."""

from __future__ import annotations

import asyncio
from dataclasses import asdict, replace
from datetime import datetime, timedelta, timezone
import hashlib
import json
import os
from pathlib import Path
from uuid import uuid4

import psycopg
from psycopg import sql
import pytest

from swarm_harness.auth_discovery import AuthPlan, discovery_seed
from swarm_harness.contracts import EngagementPolicy, TicketStatus
from swarm_harness.coordination import WorkerResult, WorkerVerdict
from swarm_harness.egress_proxy import EgressLimits, start_egress_proxy
from swarm_harness.form_target import FormCase, start_form_target
from swarm_harness.html_discovery import html_seed
from swarm_harness.isolated_form_contract import (
    IsolatedFormContractError, form_recipe_from_record, form_recipe_record,
    require_form_html_mission,
)
import swarm_harness.isolated_rpc_dispatcher as dispatcher
import swarm_harness.isolated_rpc_worker as rpc_worker
from swarm_harness.isolated_rpc_controller import LeaseRpcAuthority, LeaseRpcDenied
from swarm_harness.secure_artifacts import SecureArtifactStore
from swarm_harness.storage import PostgresStore, StoredTicket, _mission_from_record, migrate


@pytest.fixture
def dsn() -> str:
    value = os.getenv("TEST_DATABASE_URL")
    if not value:
        pytest.skip("set TEST_DATABASE_URL for isolated form RPC PostgreSQL tests")
    return value


def _drop(dsn: str, schema: str) -> None:
    with psycopg.connect(dsn) as conn:
        conn.execute(sql.SQL("DROP SCHEMA IF EXISTS {} CASCADE").format(sql.Identifier(schema)))


def test_form_recipe_wire_record_is_canonical_and_secret_free() -> None:
    with start_form_target(FormCase.fresh(102, root_login=True)) as target:
        recipe = target.access.recipe
        record = form_recipe_record(recipe)
        assert form_recipe_from_record(record) == recipe
        assert set(record) == {
            "username_field", "password_field", "session_cookie_name",
            "preflight_url", "csrf_input_name", "csrf_form_field",
            "preflight_cookie_name",
        }
        assert target.access.owner_password not in json.dumps(record)
        assert target.access.peer_password not in json.dumps(record)
        with pytest.raises(IsolatedFormContractError, match="canonical"):
            form_recipe_from_record({**record, "csrf_secret": "should-not-cross-rpc"})
        with pytest.raises(IsolatedFormContractError, match="invalid"):
            form_recipe_from_record({**record, "username_field": "bad field"})


def test_form_html_contract_rebuilds_exact_nonreplayable_read() -> None:
    with start_form_target(FormCase.fresh(106, advertise_html=True)) as target:
        access = target.access
        policy = EngagementPolicy(
            engagement_id=str(uuid4()), allowed_origins=(access.base_url,),
            allowed_personas=("bob",), allowed_actions=("authenticate", "read"),
            allowed_ip_networks=("127.0.0.1/32",),
            max_requests=24, allow_mutations=True,
        )
        plan = AuthPlan(
            access.login_url, access.identity_url, {"bob": access.peer_tenant},
            lambda _persona: access.peer_password,
            mode="cookie_form", form_recipe=access.recipe,
        )
        seed = html_seed(policy, plan, "bob", access.base_url + "/home")
        options = dict(
            login_url=access.login_url, identity_url=access.identity_url,
            tenant=access.peer_tenant, password=access.peer_password,
            recipe=access.recipe,
        )
        assert require_form_html_mission(policy, seed, **options) == plan
        for bad in (
            replace(seed, replay_safe=True),
            replace(seed, max_attempts=2),
            replace(seed, mission=replace(seed.mission, request_budget=9)),
            replace(seed, mission=replace(seed.mission, request_allowlist=(
                *seed.mission.request_allowlist, ("GET", access.base_url + "/other"),
            ))),
        ):
            with pytest.raises(IsolatedFormContractError):
                require_form_html_mission(policy, bad, **options)
        with pytest.raises(IsolatedFormContractError):
            require_form_html_mission(
                policy, seed, **{**options, "recipe": replace(
                    access.recipe, preflight_url=access.base_url + "/other",
                )},
            )
        assert target.state.requests == []


@pytest.mark.parametrize("corruption", ["route", "budget", "replay", "recipe"])
def test_form_html_worker_rejects_changed_context_before_egress(
    monkeypatch: pytest.MonkeyPatch, corruption: str,
) -> None:
    with start_form_target(FormCase.fresh(107, advertise_html=True)) as target:
        access = target.access
        policy = EngagementPolicy(
            engagement_id=str(uuid4()), allowed_origins=(access.base_url,),
            allowed_personas=("bob",), allowed_actions=("authenticate", "read"),
            allowed_ip_networks=("127.0.0.1/32",),
            max_requests=24, allow_mutations=True,
        )
        plan = AuthPlan(
            access.login_url, access.identity_url, {"bob": access.peer_tenant},
            lambda _persona: access.peer_password,
            mode="cookie_form", form_recipe=access.recipe,
        )
        seed = html_seed(policy, plan, "bob", access.base_url + "/home")
        context = {
            "policy": policy.to_record(),
            "ticket": {
                "mission": seed.mission.to_record(), "max_cost_usd": "0",
                "timeout_seconds": seed.timeout_seconds,
                "max_attempts": seed.max_attempts, "replay_safe": seed.replay_safe,
            },
            "lease_id": "local-lease", "owner": "local-owner", "attempt": 1,
            "remaining_seconds": 30.0, "mode": "html_resource_capture",
            "auth": {
                "persona": "bob", "tenant": access.peer_tenant,
                "password": access.peer_password,
                "login_url": access.login_url, "identity_url": access.identity_url,
                "mode": "cookie_form", "form_recipe": asdict(access.recipe),
            },
            "descriptor": None,
        }
        if corruption == "route":
            context["ticket"]["mission"]["request_allowlist"] += (
                ("GET", access.base_url + "/other"),
            )
        elif corruption == "budget":
            context["ticket"]["mission"]["request_budget"] = 9
        elif corruption == "replay":
            context["ticket"]["replay_safe"] = True
        else:
            context["auth"]["form_recipe"]["preflight_url"] = access.base_url + "/other"

        class ContextOnlyClient:
            def __init__(self, *_args: str) -> None:
                pass

            def call(self, operation: str, payload: dict | None = None) -> dict:
                assert operation == "context" and payload is None
                return context

            def close(self) -> None:
                pass

        monkeypatch.setattr(rpc_worker, "LeaseRpcClient", ContextOnlyClient)
        monkeypatch.setattr(rpc_worker, "_assert_worker_boundary", lambda *_args: None)
        with pytest.raises(rpc_worker.WorkerRpcError, match="context is invalid"):
            rpc_worker.execute_job(seed.mission.ticket_id, "local-lease", "A" * 43)
        assert target.state.requests == []


def test_dispatcher_executes_form_discovery_via_lease_rpc_and_strict_relay(
    dsn: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    schema = "isolated_form_" + uuid4().hex
    migrate(dsn, schema)
    try:
        with start_form_target(FormCase.fresh(103, root_login=True)) as target:
            access = target.access
            engagement_id = str(uuid4())
            policy = EngagementPolicy(
                engagement_id=engagement_id, allowed_origins=(access.base_url,),
                allowed_personas=("bob",), allowed_actions=("authenticate", "read"),
                allowed_ip_networks=("127.0.0.1/32",),
                max_requests=12, max_concurrency=1, allow_mutations=True,
            )
            artifacts = SecureArtifactStore(tmp_path / "artifacts", key=os.urandom(32))
            store = PostgresStore(dsn, engagement_id, schema, artifact_reader=artifacts.get)
            store.admit_engagement(policy)
            plan = AuthPlan(
                login_url=access.login_url, identity_url=access.identity_url,
                tenant_by_persona={"bob": access.peer_tenant},
                password_for_persona=lambda persona: access.peer_password if persona == "bob" else "",
                mode="cookie_form", form_recipe=access.recipe,
            )
            seed = discovery_seed(policy, plan, "bob")
            store.admit_ticket(seed)
            lease = asyncio.run(store.try_lease(seed.mission.ticket_id, "isolated-form", 60))
            assert lease is not None
            with start_egress_proxy(
                policy,
                EgressLimits(allowed_methods=("GET", "POST"), max_requests=12,
                             requests_per_second=100, burst=12),
                strict_grants=True,
                ticket_admission=lambda ticket: store.current_lease_id(ticket.ticket_id, ticket) is not None,
                grant_active=lambda ticket_id: store.current_lease_id(ticket_id),
            ) as proxy:
                authority = LeaseRpcAuthority(store, policy, proxy, artifacts)
                capability = authority.register(
                    lease, mode="authenticated_discovery", password=access.peer_password,
                    tenant=access.peer_tenant, login_url=access.login_url,
                    identity_url=access.identity_url, auth_mode="cookie_form",
                    form_recipe=access.recipe,
                )
                context = authority.dispatch(lease.ticket.id, lease.lease_id, capability, "context", {})
                assert context["auth"]["form_recipe"] == asdict(access.recipe)
                assert access.peer_password not in json.dumps(context["auth"]["form_recipe"])
                assert context["auth"]["password"] == access.peer_password

                class DirectRpcClient:
                    def __init__(self, ticket_id: str, lease_id: str, token: str) -> None:
                        self.ticket_id, self.lease_id, self.token = ticket_id, lease_id, token

                    def call(self, operation: str, payload: dict | None = None) -> dict:
                        return authority.dispatch(
                            self.ticket_id, self.lease_id, self.token,
                            operation, payload or {},
                        )

                    def close(self) -> None:
                        pass

                monkeypatch.setattr(dispatcher, "LeaseRpcClient", DirectRpcClient)
                monkeypatch.setattr(rpc_worker, "LeaseRpcClient", DirectRpcClient)
                monkeypatch.setattr(rpc_worker, "_assert_worker_boundary", lambda *_args: None)
                monkeypatch.setattr(rpc_worker, "RELAY_URL", proxy.url)
                mission_bytes = json.dumps(seed.mission.to_record(), sort_keys=True,
                                           separators=(",", ":")).encode()
                envelope = {
                    "protocol": "swarm-rpc-worker-v1", "ticket_id": seed.mission.ticket_id,
                    "lease_id": lease.lease_id, "mode": "authenticated_discovery",
                    "capability": capability,
                    "mission_sha256": hashlib.sha256(mission_bytes).hexdigest(),
                }
                assert access.peer_password not in json.dumps(envelope)
                result = dispatcher.dispatch((json.dumps(envelope) + "\n").encode())
                assert result["verdict"] == "OBSERVED"
                assert len(result["evidence_ids"]) == 3
                assert len(result["new_tickets"]) == 1
                assert result["new_tickets"][0]["mission"]["target_url"] == access.base_url + "/api/home"
                children = tuple(StoredTicket(
                    _mission_from_record(row["mission"]),
                    timeout_seconds=row["timeout_seconds"],
                    max_attempts=row["max_attempts"], replay_safe=row["replay_safe"],
                ) for row in result["new_tickets"])
                asyncio.run(store.record_result(lease, WorkerResult(
                    seed.mission.ticket_id, WorkerVerdict.OBSERVED,
                    tuple(result["evidence_ids"]), detail=result["detail"],
                    new_tickets=children,
                )))
                assert store.ticket_status(seed.mission.ticket_id) is TicketStatus.OBSERVED
                assert store.request_usage() == (3, 12)
                assert proxy.request_count == 3
                assert all(item.reason == "FORWARDED" for item in proxy.decisions)
                assert [item.path for item in target.state.requests] == [
                    target.state.preflight_path, "/login", "/api/me",
                ]
                authority.revoke(lease.lease_id)
                with pytest.raises(LeaseRpcDenied):
                    authority.dispatch(lease.ticket.id, lease.lease_id, capability, "context", {})
    finally:
        _drop(dsn, schema)


@pytest.mark.parametrize("corruption", ["unsupported_mode", "extra_recipe_secret", "wrong_job_mode"])
def test_worker_rejects_noncanonical_form_context_before_egress(
    monkeypatch: pytest.MonkeyPatch, corruption: str,
) -> None:
    with start_form_target(FormCase.fresh(105)) as target:
        access = target.access
        policy = EngagementPolicy(
            engagement_id=str(uuid4()), allowed_origins=(access.base_url,),
            allowed_personas=("bob",), allowed_actions=("authenticate", "read"),
            allowed_ip_networks=("127.0.0.1/32",),
            max_requests=12, allow_mutations=True,
        )
        plan = AuthPlan(
            access.login_url, access.identity_url, {"bob": access.peer_tenant},
            lambda _persona: access.peer_password,
            mode="cookie_form", form_recipe=access.recipe,
        )
        seed = discovery_seed(policy, plan, "bob")
        context = {
            "policy": policy.to_record(),
            "ticket": {
                "mission": seed.mission.to_record(), "max_cost_usd": "0",
                "timeout_seconds": seed.timeout_seconds,
                "max_attempts": seed.max_attempts, "replay_safe": seed.replay_safe,
            },
            "lease_id": "local-lease", "owner": "local-owner", "attempt": 1,
            "remaining_seconds": 30.0, "mode": "authenticated_discovery",
            "auth": {
                "persona": "bob", "tenant": access.peer_tenant,
                "password": access.peer_password,
                "login_url": access.login_url, "identity_url": access.identity_url,
                "mode": "cookie_form", "form_recipe": asdict(access.recipe),
            },
            "descriptor": None,
        }
        if corruption == "unsupported_mode":
            context["auth"]["mode"] = "cookie_json"
        elif corruption == "extra_recipe_secret":
            context["auth"]["form_recipe"]["credential"] = access.peer_password
        else:
            context["mode"] = "observed_read"

        class ContextOnlyClient:
            def __init__(self, *_args: str) -> None:
                pass

            def call(self, operation: str, payload: dict | None = None) -> dict:
                assert operation == "context" and payload is None
                return context

            def close(self) -> None:
                pass

        monkeypatch.setattr(rpc_worker, "LeaseRpcClient", ContextOnlyClient)
        monkeypatch.setattr(rpc_worker, "_assert_worker_boundary", lambda *_args: None)
        with pytest.raises(rpc_worker.WorkerRpcError, match="context is invalid"):
            rpc_worker.execute_job(seed.mission.ticket_id, "local-lease", "A" * 43)
        assert target.state.requests == []


def test_authority_rejects_noncanonical_form_mode_and_routes(
    dsn: str, tmp_path: Path,
) -> None:
    schema = "isolated_form_" + uuid4().hex
    migrate(dsn, schema)
    try:
        with start_form_target(FormCase.fresh(104)) as target:
            access = target.access
            policy = EngagementPolicy(
                engagement_id=str(uuid4()), allowed_origins=(access.base_url,),
                allowed_personas=("bob",), allowed_actions=("authenticate", "read"),
                allowed_ip_networks=("127.0.0.1/32",),
                max_requests=6, allow_mutations=True,
            )
            artifacts = SecureArtifactStore(tmp_path / "artifacts", key=os.urandom(32))
            store = PostgresStore(dsn, policy.engagement_id, schema, artifact_reader=artifacts.get)
            store.admit_engagement(policy)
            plan = AuthPlan(
                access.login_url, access.identity_url, {"bob": access.peer_tenant},
                lambda _persona: access.peer_password,
                mode="cookie_form", form_recipe=access.recipe,
            )
            seed = discovery_seed(policy, plan, "bob")
            store.admit_ticket(seed)
            lease = asyncio.run(store.try_lease(seed.mission.ticket_id, "isolated-form", 60))
            assert lease is not None
            with start_egress_proxy(
                policy, EgressLimits(allowed_methods=("GET", "POST"), max_requests=6),
                strict_grants=True,
                ticket_admission=lambda ticket: store.current_lease_id(ticket.ticket_id, ticket) is not None,
                grant_active=lambda ticket_id: store.current_lease_id(ticket_id),
            ) as proxy:
                authority = LeaseRpcAuthority(store, policy, proxy, artifacts)
                fields = dict(
                    mode="authenticated_discovery", password=access.peer_password,
                    tenant=access.peer_tenant, login_url=access.login_url,
                    identity_url=access.identity_url, auth_mode="cookie_form",
                )
                with pytest.raises(LeaseRpcDenied, match="canonical ticket"):
                    authority.register(lease, **fields)
                with pytest.raises(LeaseRpcDenied, match="limited"):
                    authority.register(
                        lease, **{**fields, "mode": "observed_read"},
                        form_recipe=access.recipe,
                    )
                with pytest.raises(LeaseRpcDenied, match="canonical ticket"):
                    authority.register(
                        lease, **fields,
                        form_recipe=replace(access.recipe, preflight_url=access.base_url + "/other"),
                    )
                bad_ticket = replace(
                    lease.ticket, mission=replace(seed.mission, request_budget=4),
                )
                bad_lease = replace(lease, ticket=bad_ticket)
                with pytest.raises(LeaseRpcDenied, match="canonical ticket"):
                    authority.register(bad_lease, **fields, form_recipe=access.recipe)
                assert not authority._sessions
    finally:
        _drop(dsn, schema)
