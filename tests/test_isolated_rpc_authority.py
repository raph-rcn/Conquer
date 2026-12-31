"""Lease RPC rejects off-ticket, stale, and replayed request capabilities."""

from __future__ import annotations

from dataclasses import replace
from decimal import Decimal
import base64
import hashlib
import time
from types import SimpleNamespace

import pytest

from swarm_harness.auth_discovery import AuthPlan, ObservedProtectedObject
from swarm_harness.authz_worker import build_observed_read_ticket
from swarm_harness.contracts import EngagementPolicy, MissionTicket
from swarm_harness.coordination import Lease
from swarm_harness.html_discovery import (
    RouteCandidate, RouteTier, _read_ticket, html_seed,
)
import swarm_harness.isolated_rpc_controller as rpc_controller
from swarm_harness.isolated_rpc_controller import HtmlSourceRef, LeaseRpcAuthority, LeaseRpcDenied
from swarm_harness.storage import StoredTicket


def _lease_and_policy() -> tuple[Lease, EngagementPolicy]:
    base = "http://127.0.0.1:8080"
    policy = EngagementPolicy(
        engagement_id="isolated-rpc-test", allowed_origins=(base,),
        allowed_personas=("tester",), allowed_actions=("read",),
        allowed_ip_networks=("127.0.0.1/32",), max_requests=3,
    )
    mission = MissionTicket(
        engagement_id=policy.engagement_id, target_url=base + "/a", persona="tester",
        hypothesis="Read two admitted test routes", permitted_tools=("proxied_http",),
        permitted_actions=("read",), expected_evidence=("raw_http",),
        success_criterion="exact response", stop_criterion="control disagreement",
        request_budget=2, request_allowlist=(("GET", base + "/a"), ("GET", base + "/b")),
    )
    lease = Lease(
        StoredTicket.from_mission(mission, max_cost_usd=Decimal("0")),
        "live-lease", "isolated-controller", 1, time.monotonic() + 30,
        mission.idempotency_key,
    )
    return lease, policy


class _Store:
    def __init__(self) -> None:
        self.active = "live-lease"
        self.reserved: dict[str, int] = {}

    def current_lease_id(self, *_args):
        return self.active

    def reserve_requests(self, _lease, count, key):
        if key in self.reserved:
            return False
        self.reserved[key] = count
        return True


class _Proxy:
    def __init__(self) -> None:
        self.issued = []
        self.revoked = []

    def issue_grant(self, _mission, *, operation, max_requests, lease_id, expires_at):
        self.issued.append((operation, max_requests, lease_id))
        return chr(ord("A") + len(self.issued) - 1) * 43

    def revoke_grant(self, token):
        self.revoked.append(token)


def test_exact_reservation_precedes_one_use_grant_and_replay_is_idempotent() -> None:
    lease, policy = _lease_and_policy()
    store, proxy = _Store(), _Proxy()
    authority = LeaseRpcAuthority(store, policy, proxy, object())
    capability = authority.register(
        lease, mode="authenticated_discovery", password="synthetic-test-secret",
        tenant="tenant-test", login_url="http://127.0.0.1:8080/login",
        identity_url="http://127.0.0.1:8080/a",
    )
    context = authority.dispatch(lease.ticket.id, lease.lease_id, capability, "context", {})
    assert context["auth"]["password"] == "synthetic-test-secret"
    request = {"method": "GET", "url": "http://127.0.0.1:8080/a",
               "action": "read", "reservation_key": "request-1"}
    first = authority.dispatch(lease.ticket.id, lease.lease_id, capability, "reserve", request)
    assert first["new"] is True
    assert store.reserved == {"request-1": 1}
    assert proxy.issued == [(("GET", request["url"]), 1, lease.lease_id)]
    again = authority.dispatch(lease.ticket.id, lease.lease_id, capability, "reserve", request)
    assert again == {"grant": first["grant"], "new": False}
    assert len(proxy.issued) == 1
    with pytest.raises(LeaseRpcDenied, match="reused"):
        authority.dispatch(lease.ticket.id, lease.lease_id, capability, "reserve",
                           {**request, "url": "http://127.0.0.1:8080/b"})
    with pytest.raises(Exception):
        authority.dispatch(lease.ticket.id, lease.lease_id, capability, "reserve",
                           {**request, "reservation_key": "request-2",
                            "url": "http://127.0.0.1:8080/outside"})
    assert store.reserved == {"request-1": 1}
    authority.revoke(lease.lease_id)
    assert proxy.revoked == [first["grant"]]
    with pytest.raises(LeaseRpcDenied):
        authority.dispatch(lease.ticket.id, lease.lease_id, capability, "context", {})


def test_stopped_or_changed_lease_denies_context_and_reservation() -> None:
    lease, policy = _lease_and_policy()
    store, proxy = _Store(), _Proxy()
    authority = LeaseRpcAuthority(store, policy, proxy, object())
    capability = authority.register(
        lease, mode="authenticated_discovery", password="synthetic-test-secret",
        tenant="tenant-test", login_url="http://127.0.0.1:8080/login",
        identity_url="http://127.0.0.1:8080/a",
    )
    store.active = None
    with pytest.raises(LeaseRpcDenied, match="expired, stopped, or changed"):
        authority.dispatch(lease.ticket.id, lease.lease_id, capability, "context", {})
    with pytest.raises(LeaseRpcDenied):
        authority.dispatch(lease.ticket.id, lease.lease_id, capability, "reserve", {
            "method": "GET", "url": lease.ticket.mission.target_url,
            "action": "read", "reservation_key": "request-1",
        })
    assert store.reserved == {}
    assert proxy.issued == []


def test_read_descriptor_and_parent_artifact_are_bound_to_accepted_source(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    base = "http://127.0.0.1:8080"
    policy = EngagementPolicy(
        engagement_id="isolated-read-source", allowed_origins=(base,),
        allowed_personas=("owner", "peer"), allowed_actions=("authenticate", "read"),
        allowed_ip_networks=("127.0.0.1/32",), max_requests=30,
        allow_mutations=True,
    )
    source_capture = b"accepted-source-capture"
    descriptor = ObservedProtectedObject(
        owner_persona="owner", owner_tenant="tenant-a",
        attacker_persona="peer", attacker_tenant="tenant-b",
        owner_object_id="owned-1", attacker_object_id="peer-2",
        owner_object_url=base + "/api/objects/owned-1",
        attacker_object_url=base + "/api/objects/peer-2",
        candidate_url=base + "/api/objects/owned-1/export",
        attacker_candidate_url=base + "/api/objects/peer-2/export",
        protected_value="controller-only-canary",
        owner_candidate_ref=hashlib.sha256(source_capture).hexdigest(),
        source_ticket_ids=("source-owner", "source-peer"),
    )
    plan = AuthPlan(
        login_url=base + "/session", identity_url=base + "/api/me",
        tenant_by_persona={"owner": "tenant-a", "peer": "tenant-b"},
        password_for_persona=lambda _persona: "synthetic-password",
    )
    ticket = build_observed_read_ticket(policy, plan, descriptor)
    lease = Lease(ticket, "read-lease", "isolated-controller", 1,
                  time.monotonic() + 30, ticket.mission.idempotency_key)

    class Store(_Store):
        active = "read-lease"
        accepted = True

        def planning_snapshot(self, _ticket_ids, *, limit):
            refs = (descriptor.owner_candidate_ref,) if self.accepted else ()
            return SimpleNamespace(tickets=(
                SimpleNamespace(result_evidence_ids=refs),
                SimpleNamespace(result_evidence_ids=()),
            ))

    store = Store()
    store.active = lease.lease_id
    artifacts = SimpleNamespace(get=lambda _digest: source_capture)
    monkeypatch.setattr(rpc_controller, "derive_observed_objects",
                        lambda *_args, **_kwargs: (descriptor,))
    authority = LeaseRpcAuthority(store, policy, _Proxy(), artifacts)
    fields = dict(
        mode="observed_read", password="synthetic-password", tenant="tenant-b",
        login_url=plan.login_url, identity_url=plan.identity_url,
    )
    with pytest.raises(LeaseRpcDenied, match="canonical mission"):
        authority.register(lease, descriptor=replace(descriptor, candidate_url=base + "/wrong"), **fields)
    with pytest.raises(LeaseRpcDenied, match="accepted raw captures"):
        authority.register(lease, descriptor=replace(descriptor, protected_value="wrong-canary"), **fields)
    capability = authority.register(lease, descriptor=descriptor, **fields)
    context = authority.dispatch(ticket.id, lease.lease_id, capability, "context", {})
    assert context["descriptor"]["protected_value"] == ""
    parent = authority.dispatch(ticket.id, lease.lease_id, capability,
                                "artifact_get_parent", {"sha256": descriptor.owner_candidate_ref})
    assert base64.b64decode(parent["body_b64"]) == source_capture
    store.accepted = False
    with pytest.raises(LeaseRpcDenied, match="no longer accepted"):
        authority.dispatch(ticket.id, lease.lease_id, capability,
                           "artifact_get_parent", {"sha256": descriptor.owner_candidate_ref})


def test_html_mode_revalidates_exact_durable_source_before_lease_context(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    base = "http://127.0.0.1:8080"
    policy = EngagementPolicy(
        engagement_id="html-rpc-source", allowed_origins=(base,),
        allowed_personas=("owner",), allowed_actions=("authenticate", "read"),
        allowed_ip_networks=("127.0.0.1/32",), max_requests=20,
        allow_mutations=True,
    )
    plan = AuthPlan(base + "/session", base + "/api/me",
                    {"owner": "tenant-owner"}, lambda _persona: "synthetic-password")
    seed = html_seed(policy, plan, "owner", base + "/home")
    source_id, artifact_id = seed.id, "a" * 64
    child = _read_ticket(
        policy, plan, "owner", base + "/api/internal", "html-child", (source_id,),
        "INFERRED_JS route: Validate JS-inferred route",
    )
    lease = Lease(child, "html-child-lease", "controller", 1,
                  time.monotonic() + 30, child.mission.idempotency_key)

    class Store(_Store):
        def route_validation_admission(self, _ticket_id):
            return {
                "ticket": child, "source_ticket_id": source_id,
                "source_artifact_id": artifact_id, "tier": "INFERRED_JS",
            }

    store = Store()
    store.active = lease.lease_id
    authority = LeaseRpcAuthority(store, policy, _Proxy(), SimpleNamespace(get=lambda _id: b""))
    fields = dict(
        mode="html_resource_capture", password="synthetic-password",
        tenant="tenant-owner", login_url=plan.login_url,
        identity_url=plan.identity_url,
    )
    with pytest.raises(LeaseRpcDenied, match="canonical admission"):
        authority.register(lease, **fields)
    with pytest.raises(LeaseRpcDenied, match="durable admission"):
        authority.register(
            lease, html_source=HtmlSourceRef(source_id, "b" * 64, RouteTier.INFERRED_JS),
            **fields,
        )
    source = HtmlSourceRef(source_id, artifact_id, RouteTier.INFERRED_JS)
    monkeypatch.setattr(rpc_controller, "derived_read_ticket",
                        lambda *_args, **_kwargs: (_ for _ in ()).throw(ValueError("bad source")))
    with pytest.raises(LeaseRpcDenied, match="rederived"):
        authority.register(lease, html_source=source, **fields)
    candidate = RouteCandidate(
        child.mission.target_url, RouteTier.INFERRED_JS, source_id, artifact_id,
        base + "/static/app.js", "owner", "tenant-owner",
    )
    monkeypatch.setattr(rpc_controller, "derived_read_ticket",
                        lambda *_args, **_kwargs: (child, candidate))
    capability = authority.register(lease, html_source=source, **fields)
    context = authority.dispatch(child.id, lease.lease_id, capability, "context", {})
    assert context["mode"] == "html_resource_capture" and context["descriptor"] is None
