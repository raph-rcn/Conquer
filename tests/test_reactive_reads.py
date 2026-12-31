"""Controller planner does not admit quarantined work or hide mode failures."""

from __future__ import annotations

import asyncio
from types import SimpleNamespace

import pytest

from swarm_harness.auth_discovery import AuthPlan, ObservedProtectedObject
from swarm_harness.contracts import EngagementPolicy, TicketStatus
from swarm_harness.coordination import FailureDisposition, WorkerResult, WorkerVerdict
from swarm_harness.reactive_reads import ReactiveObservedReadPlanner
import swarm_harness.reactive_reads as reactive_reads


BASE = "http://127.0.0.1:41234"


def _descriptor(object_id: str, offset: int) -> ObservedProtectedObject:
    refs = tuple(f"{offset + index:064x}" for index in range(1, 9))
    return ObservedProtectedObject(
        owner_persona="owner", owner_tenant="tenant-a",
        attacker_persona="peer", attacker_tenant="tenant-b",
        owner_object_id=object_id, attacker_object_id="peer-owned",
        owner_object_url=f"{BASE}/api/objects/{object_id}",
        attacker_object_url=f"{BASE}/api/objects/peer-owned",
        candidate_url=f"{BASE}/api/objects/{object_id}/export",
        attacker_candidate_url=f"{BASE}/api/objects/peer-owned/export",
        protected_value="synthetic-private-marker",
        owner_login_ref=refs[0], owner_identity_ref=refs[1],
        owner_object_ref=refs[2], owner_candidate_ref=refs[3],
        attacker_login_ref=refs[4], attacker_identity_ref=refs[5],
        attacker_object_ref=refs[6], attacker_candidate_ref=refs[7],
        source_ticket_ids=("source-owner", "source-peer"),
    )


class _Store:
    engagement_id = "reactive-local"

    def __init__(self) -> None:
        self.admissions: list[str] = []
        self.admission_records: list[dict] = []
        self.blocked_objects: set[str] = set()
        self.stopped_reason = ""

    async def stop_requested(self):
        return self.stopped_reason or None

    def stop(self, reason):
        self.stopped_reason = reason

    def list_ticket_ids(self, **_kwargs):
        return ("source-owner", "source-peer")

    def planning_snapshot(self, _ids, *, limit):
        assert limit == 200
        return SimpleNamespace(
            engagement_id=self.engagement_id, captures_truncated=False,
            tickets=(
                SimpleNamespace(ticket_id="source-owner", status=TicketStatus.OBSERVED,
                                result_evidence_ids=self.refs[:4], result_evidence_truncated=False),
                SimpleNamespace(ticket_id="source-peer", status=TicketStatus.OBSERVED,
                                result_evidence_ids=self.refs[4:], result_evidence_truncated=False),
            ),
        )

    def observed_read_admissions(self, *, after_event_id, limit):
        return tuple(row for row in self.admission_records
                     if row["event_id"] > after_event_id)[:limit]

    def resource_locks_available(self, keys):
        return not any(key in self.blocked_objects for key in keys)

    def request_usage(self):
        return (0, 80)

    def list_candidates_ready_for_verification(self, *, limit):
        assert limit == 9
        return ()

    async def list_unfinished(self):
        return ()

    def ticket_status(self, _ticket_id):
        return TicketStatus.CLEAN

    def admit_evidence_derived_ticket(self, ticket, source, *, decision):
        assert decision.opportunity.target_url == ticket.mission.target_url
        if ticket.id in self.admissions:
            return False
        self.admissions.append(ticket.id)
        self.admission_records.append({
            "event_id": len(self.admission_records) + 1,
            "ticket": ticket, "source_evidence": source,
        })
        return True


def _planner(store: _Store, register_read, mode_for=None,
             allowed_actions=("authenticate", "read")):
    policy = EngagementPolicy(
        engagement_id=store.engagement_id, allowed_origins=(BASE,),
        allowed_personas=("owner", "peer"),
        allowed_actions=allowed_actions,
        authentication_urls=(BASE + "/session",),
        allowed_ip_networks=("127.0.0.1/32",), max_requests=80,
    )
    plan = AuthPlan(
        login_url=BASE + "/session", identity_url=BASE + "/api/me",
        tenant_by_persona={"owner": "tenant-a", "peer": "tenant-b"},
        password_for_persona=lambda _persona: "synthetic-password",
    )
    return ReactiveObservedReadPlanner(
        store, policy, plan, lambda _digest: b"",
        owner_persona="owner", owner_tenant="tenant-a",
        attacker_persona="peer", attacker_tenant="tenant-b",
        mode_for=mode_for or (lambda _ticket_id: "authenticated_discovery"),
        register_read=register_read,
    )


def test_later_normal_callback_does_not_bypass_quarantined_object(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    blocked, independent = _descriptor("obj-1", 0), _descriptor("obj-2", 100)
    store = _Store()
    store.blocked_objects.add("object:obj-1")
    store.refs = (
        independent.owner_login_ref, independent.owner_identity_ref,
        independent.owner_object_ref, independent.owner_candidate_ref,
        independent.attacker_login_ref, independent.attacker_identity_ref,
        independent.attacker_object_ref, independent.attacker_candidate_ref,
    )
    monkeypatch.setattr(reactive_reads, "derive_observed_objects",
                        lambda *_args, **_kwargs: (blocked, independent))
    modes: list[str] = []
    planner = _planner(store, lambda ticket_id, _descriptor: modes.append(ticket_id))
    lease = SimpleNamespace(ticket=SimpleNamespace(id="discovery"))
    asyncio.run(planner.on_committed_failure(lease, FailureDisposition.INCOMPLETE))
    assert len(store.admissions) == 1 and modes == store.admissions
    assert planner.selected[store.admissions[0]] == independent
    asyncio.run(planner.on_committed_result(
        lease, WorkerResult("discovery", WorkerVerdict.OBSERVED,
                            evidence_ids=("f" * 64,)),
    ))
    assert len(store.admissions) == 1
    assert blocked not in planner.selected.values()


def test_mode_registration_failure_leaves_durable_ticket_unleased(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    descriptor = _descriptor("obj-1", 200)
    store = _Store()
    store.refs = (
        descriptor.owner_login_ref, descriptor.owner_identity_ref,
        descriptor.owner_object_ref, descriptor.owner_candidate_ref,
        descriptor.attacker_login_ref, descriptor.attacker_identity_ref,
        descriptor.attacker_object_ref, descriptor.attacker_candidate_ref,
    )
    monkeypatch.setattr(reactive_reads, "derive_observed_objects",
                        lambda *_args, **_kwargs: (descriptor,))

    def fail_registration(_ticket_id, _descriptor):
        raise RuntimeError("synthetic mode registry failure")

    planner = _planner(store, fail_registration)
    lease = SimpleNamespace(ticket=SimpleNamespace(id="discovery"))
    result = WorkerResult("discovery", WorkerVerdict.OBSERVED,
                          evidence_ids=("f" * 64,))
    with pytest.raises(RuntimeError, match="engagement stopped"):
        asyncio.run(planner.on_committed_result(lease, result))
    assert len(store.admissions) == 1 and not planner.selected
    assert store.stopped_reason == "isolated read mode registration failed after durable admission"
    # A subsequent callback cannot silently recover or lease that ticket.
    asyncio.run(planner.on_committed_result(lease, result))
    assert len(store.admissions) == 1


def test_restart_replays_exact_accepted_read_and_does_not_duplicate(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    descriptor = _descriptor("owner-17", 300)
    store = _Store()
    store.refs = (
        descriptor.owner_login_ref, descriptor.owner_identity_ref,
        descriptor.owner_object_ref, descriptor.owner_candidate_ref,
        descriptor.attacker_login_ref, descriptor.attacker_identity_ref,
        descriptor.attacker_object_ref, descriptor.attacker_candidate_ref,
    )
    monkeypatch.setattr(reactive_reads, "derive_observed_objects",
                        lambda *_args, **_kwargs: (descriptor,))
    first_registry: list[str] = []
    first = _planner(store, lambda ticket_id, _item: first_registry.append(ticket_id))
    asyncio.run(first.reconcile())
    assert len(store.admission_records) == 1
    assert first_registry == store.admissions

    restarted_registry: list[str] = []
    restarted = _planner(store, lambda ticket_id, _item: restarted_registry.append(ticket_id))
    assert restarted_registry == store.admissions
    assert restarted.selected[store.admissions[0]] == descriptor
    asyncio.run(restarted.reconcile())
    assert len(store.admission_records) == 1


def test_recovery_rejects_changed_basis_before_registration(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    descriptor = _descriptor("owner-17", 400)
    store = _Store()
    store.refs = (
        descriptor.owner_login_ref, descriptor.owner_identity_ref,
        descriptor.owner_object_ref, descriptor.owner_candidate_ref,
        descriptor.attacker_login_ref, descriptor.attacker_identity_ref,
        descriptor.attacker_object_ref, descriptor.attacker_candidate_ref,
    )
    monkeypatch.setattr(reactive_reads, "derive_observed_objects",
                        lambda *_args, **_kwargs: (descriptor,))
    asyncio.run(_planner(store, lambda *_args: None).reconcile())
    store.admission_records[0]["source_evidence"] = {
        "source-owner": ("0" * 64,), "source-peer": store.refs[4:],
    }
    registered: list[str] = []
    with pytest.raises(ValueError, match="unique accepted source"):
        _planner(store, lambda ticket_id, _item: registered.append(ticket_id))
    assert not registered


def test_budget_denial_keeps_observed_surface_untested(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    descriptor = _descriptor("owner-17", 500)
    store = _Store()
    store.refs = (
        descriptor.owner_login_ref, descriptor.owner_identity_ref,
        descriptor.owner_object_ref, descriptor.owner_candidate_ref,
        descriptor.attacker_login_ref, descriptor.attacker_identity_ref,
        descriptor.attacker_object_ref, descriptor.attacker_candidate_ref,
    )
    store.request_usage = lambda: (70, 80)
    monkeypatch.setattr(reactive_reads, "derive_observed_objects",
                        lambda *_args, **_kwargs: (descriptor,))
    planner = _planner(store, lambda *_args: None)
    asyncio.run(planner.reconcile())
    assert not store.admissions
    assert not planner.selected


def test_paged_projection_counts_only_discovery_sources() -> None:
    store = _Store()
    ids = tuple(f"ticket-{index:04d}" for index in range(150))
    sources = {ids[3], ids[147]}
    store.list_ticket_ids = lambda *, after_ticket_id, limit: tuple(
        item for item in ids if item > (after_ticket_id or "")
    )[:limit]
    planner = _planner(
        store, lambda *_args: None,
        mode_for=lambda ticket_id: (
            "authenticated_discovery" if ticket_id in sources else "observed_read"
        ),
    )
    assert planner._ticket_ids() == tuple(sorted(sources))


def test_policy_denied_read_does_not_admit_or_test(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    descriptor = _descriptor("owner-17", 600)
    store = _Store()
    store.refs = (
        descriptor.owner_login_ref, descriptor.owner_identity_ref,
        descriptor.owner_object_ref, descriptor.owner_candidate_ref,
        descriptor.attacker_login_ref, descriptor.attacker_identity_ref,
        descriptor.attacker_object_ref, descriptor.attacker_candidate_ref,
    )
    monkeypatch.setattr(reactive_reads, "derive_observed_objects",
                        lambda *_args, **_kwargs: (descriptor,))
    planner = _planner(store, lambda *_args: None,
                       allowed_actions=("authenticate",))
    asyncio.run(planner.reconcile())
    assert not store.admissions
    assert not planner.selected
