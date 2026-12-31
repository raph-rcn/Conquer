"""Mocked pinned adapter admission for exact form discovery tickets."""

from __future__ import annotations

import asyncio
from dataclasses import replace
import hashlib
import json
from pathlib import Path
import time
from types import SimpleNamespace

import pytest

from swarm_harness.auth_discovery import AuthPlan, discovery_seed
from swarm_harness.brokered_http import CookieLoginRecipe
from swarm_harness.contracts import EngagementPolicy
from swarm_harness.coordination import Lease, WorkerVerdict
from swarm_harness.form_login import FormLoginRecipe
import swarm_harness.isolated_coordination as isolation
from swarm_harness.isolated_coordination import (
    DockerComposeBoundary, DockerComposeRpcLeaseWorker, IsolationUnavailable,
    RpcTicketModes,
)
from swarm_harness.isolated_rpc_controller import LeaseRpcAuthority, LeaseRpcDenied
from swarm_harness.storage import PostgresStore


_BASE = "http://127.0.0.1:8000"
_PASSWORD = "disposable-bob-password"


class _GrantProxy:
    requires_grant = True

    def __init__(self) -> None:
        self.revoked: list[str] = []

    def revoke_grant(self, token: str) -> None:
        self.revoked.append(token)


def _adapter(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> tuple[DockerComposeRpcLeaseWorker, Lease]:
    policy = EngagementPolicy(
        engagement_id="form-rpc-adapter-test", allowed_origins=(_BASE,),
        allowed_personas=("bob",), allowed_actions=("authenticate", "read"),
        allowed_ip_networks=("127.0.0.1/32",),
        max_requests=12, max_concurrency=1, allow_mutations=True,
    )
    recipe = FormLoginRecipe(
        "account_name", "passphrase", "site_session",
        _BASE + "/sign-in", "flow_token", "flow_token", "flow",
    )
    plan = AuthPlan(
        login_url=_BASE + "/login", identity_url=_BASE + "/api/me",
        tenant_by_persona={"bob": "org-bob"},
        password_for_persona=lambda persona: _PASSWORD if persona == "bob" else "",
        mode="cookie_form", form_recipe=recipe,
    )
    seed = discovery_seed(policy, plan, "bob")
    lease = Lease(
        seed, "form-lease", "controller", 1, time.monotonic() + 60,
        seed.mission.idempotency_key,
    )
    store = PostgresStore("postgresql://not-used", policy.engagement_id)
    monkeypatch.setattr(PostgresStore, "current_lease_id", lambda *_args: lease.lease_id)
    compose = tmp_path / "compose.yaml"
    compose.write_text("services: {}\n")
    boundary = DockerComposeBoundary(compose, "formrpctest")
    authority = LeaseRpcAuthority(store, policy, _GrantProxy(), object())
    adapter = DockerComposeRpcLeaseWorker(
        store, boundary, authority, plan,
        RpcTicketModes((seed.mission.ticket_id,)),
    )
    return adapter, lease


def test_pinned_adapter_passes_canonical_form_recipe_only_in_lease_context(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    adapter, lease = _adapter(tmp_path, monkeypatch)
    calls: dict[str, object] = {}
    monkeypatch.setattr(
        DockerComposeBoundary, "verified_snapshot",
        lambda _self, *, rpc_worker=False: ("pinned", b"services: {}\n"),
    )
    monkeypatch.setattr(
        DockerComposeBoundary, "attest_running_relay",
        lambda _self, snapshot: calls.update(attested=snapshot.is_file()),
    )

    async def fake_spawn(*args, **_kwargs):
        calls["command"] = args
        return SimpleNamespace(returncode=0)

    async def fake_stdio(_process, envelope: bytes):
        row = json.loads(envelope)
        calls["envelope"] = row
        context = adapter.authority.dispatch(
            lease.ticket.id, lease.lease_id, row["capability"], "context", {},
        )
        calls["context"] = context
        payload = {
            "ticket_id": lease.ticket.id, "lease_id": lease.lease_id,
            "verdict": "OBSERVED", "evidence_ids": ["a" * 64],
            "cost_usd": "0", "detail": "mocked worker result",
            "new_tickets": [], "help_requests": [], "candidate": None,
        }
        return ("SWARM_WORKER_RESULT_V1 " + json.dumps(payload)).encode(), 0

    monkeypatch.setattr(asyncio, "create_subprocess_exec", fake_spawn)
    monkeypatch.setattr(isolation, "_bounded_communicate", fake_stdio)
    result = asyncio.run(adapter.execute(lease))
    assert result.verdict is WorkerVerdict.OBSERVED
    assert calls["attested"] is True
    context = calls["context"]
    assert context["auth"]["mode"] == "cookie_form"
    assert context["auth"]["form_recipe"] == {
        "username_field": "account_name", "password_field": "passphrase",
        "session_cookie_name": "site_session", "preflight_url": _BASE + "/sign-in",
        "csrf_input_name": "flow_token", "csrf_form_field": "flow_token",
        "preflight_cookie_name": "flow",
    }
    assert context["auth"]["password"] == _PASSWORD
    envelope = calls["envelope"]
    assert envelope["mode"] == "authenticated_discovery"
    assert _PASSWORD not in json.dumps(envelope)
    assert "form_recipe" not in envelope
    canonical = json.dumps(lease.ticket.mission.to_record(), sort_keys=True,
                           separators=(",", ":")).encode()
    assert envelope["mission_sha256"] == hashlib.sha256(canonical).hexdigest()
    assert adapter.authority._sessions == {}


def test_form_adapter_rejects_read_mode_before_image_or_context(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    adapter, lease = _adapter(tmp_path, monkeypatch)
    adapter.modes._modes[lease.ticket.id] = "observed_read"
    monkeypatch.setattr(
        DockerComposeBoundary, "verified_snapshot",
        lambda *_args, **_kwargs: pytest.fail("image work preceded form read-mode denial"),
    )
    with pytest.raises(IsolationUnavailable, match="discovery and HTML capture only"):
        asyncio.run(adapter.execute(lease))
    assert adapter.authority._sessions == {}


def test_form_adapter_rejects_noncanonical_ticket_at_authority_before_launch(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    adapter, lease = _adapter(tmp_path, monkeypatch)
    bad_mission = replace(lease.ticket.mission, request_budget=4)
    bad_lease = replace(lease, ticket=replace(lease.ticket, mission=bad_mission))
    monkeypatch.setattr(
        DockerComposeBoundary, "verified_snapshot",
        lambda *_args, **_kwargs: ("pinned", b"services: {}\n"),
    )
    monkeypatch.setattr(
        asyncio, "create_subprocess_exec",
        lambda *_args, **_kwargs: pytest.fail("noncanonical form ticket reached worker launch"),
    )
    with pytest.raises(LeaseRpcDenied, match="canonical ticket"):
        asyncio.run(adapter.execute(bad_lease))
    assert adapter.authority._sessions == {}


def test_form_adapter_rejects_recipe_drift_at_authority(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    adapter, lease = _adapter(tmp_path, monkeypatch)
    changed = replace(adapter.plan.form_recipe, preflight_url=_BASE + "/different")
    drifted_plan = replace(adapter.plan, form_recipe=changed)
    adapter = replace(adapter, plan=drifted_plan)
    monkeypatch.setattr(
        DockerComposeBoundary, "verified_snapshot",
        lambda *_args, **_kwargs: ("pinned", b"services: {}\n"),
    )
    monkeypatch.setattr(
        asyncio, "create_subprocess_exec",
        lambda *_args, **_kwargs: pytest.fail("drifted form recipe reached worker launch"),
    )
    with pytest.raises(LeaseRpcDenied, match="canonical ticket"):
        asyncio.run(adapter.execute(lease))
    assert adapter.authority._sessions == {}


def test_form_adapter_rejects_nonexact_recipe_type(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    adapter, _lease = _adapter(tmp_path, monkeypatch)

    class RecipeSubclass(FormLoginRecipe):
        pass

    with pytest.raises(IsolationUnavailable, match="strict canonical"):
        replace(adapter, plan=replace(adapter.plan, form_recipe=RecipeSubclass(
            "account_name", "passphrase", "site_session",
            _BASE + "/sign-in", "flow_token", "flow_token", "flow",
        )))
    with pytest.raises(IsolationUnavailable, match="strict canonical"):
        replace(adapter, plan=replace(
            adapter.plan, mode="cookie_json", form_recipe=None,
            cookie_recipe=CookieLoginRecipe(),
        ))
