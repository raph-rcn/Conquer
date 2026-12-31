"""Whole-value cross-persona assessment requires decisive falsifying controls."""

from __future__ import annotations

from dataclasses import dataclass, replace
import json

from swarm_harness.authz_assessment import (
    ReadControlPlan, ReadOutcome, assess_cross_persona_read,
)


BASE = "http://127.0.0.1:8123"


@dataclass(frozen=True)
class Exchange:
    method: str
    url: str
    status: int
    response_body: bytes


def encoded(payload: object) -> bytes:
    return json.dumps(payload, sort_keys=True).encode()


def evidence():
    plan = ReadControlPlan(
        "owner", "org-a", "record-a", BASE + "/a/export", BASE + "/a",
        "peer", "org-b", "record-b", BASE + "/b/export", BASE + "/api/me",
        BASE + "/missing",
    )
    owner = {"id": "record-a", "owner": "owner", "tenant": "org-a",
             "kind": "private_export", "marker": "controlled-owner-secret"}
    peer = {"id": "record-b", "owner": "peer", "tenant": "org-b",
            "kind": "private_export", "marker": "controlled-peer-secret"}
    args = {
        "owner_export": Exchange("GET", plan.owner_export_url, 200, encoded(owner)),
        "peer_identity": Exchange("GET", plan.peer_identity_url, 200,
                                  encoded({"user": "peer", "tenant": "org-b"})),
        "peer_own_export": Exchange("GET", plan.peer_export_url, 200, encoded(peer)),
        "wrong_object": Exchange("GET", plan.wrong_object_url, 404, encoded({"error": "missing"})),
        "protected_object": Exchange("GET", plan.owner_object_url, 403, encoded({"error": "forbidden"})),
        "candidate": Exchange("GET", plan.owner_export_url, 200, encoded(owner)),
    }
    return plan, args


def test_exact_owner_export_is_only_a_candidate() -> None:
    plan, args = evidence()
    result = assess_cross_persona_read(plan, **args)
    assert result.outcome is ReadOutcome.CANDIDATE
    assert result.protected_effect and "across tenants" in result.protected_effect


def test_denial_is_clean_only_when_controls_still_hold() -> None:
    plan, args = evidence()
    args["candidate"] = replace(args["candidate"], status=403, response_body=b"{}")
    assert assess_cross_persona_read(plan, **args).outcome is ReadOutcome.CLEAN
    args["protected_object"] = replace(args["protected_object"], status=200)
    assert assess_cross_persona_read(plan, **args).outcome is ReadOutcome.INCOMPLETE


def test_public_preview_and_wrong_value_are_not_proof() -> None:
    plan, args = evidence()
    for changed in (
        {"id": "record-a", "owner": "owner", "tenant": "org-a",
         "kind": "public_preview", "marker": "not-the-owner-value"},
        {"id": "record-a", "owner": "owner", "tenant": "org-a",
         "kind": "private_export", "marker": "wrong"},
    ):
        args["candidate"] = replace(args["candidate"], response_body=encoded(changed))
        assert assess_cross_persona_read(plan, **args).outcome is ReadOutcome.INCOMPLETE


def test_route_identity_and_wrong_object_control_disagreement_abort() -> None:
    plan, args = evidence()
    args["candidate"] = replace(args["candidate"], url=BASE + "/a/preview")
    assert assess_cross_persona_read(plan, **args).outcome is ReadOutcome.INCOMPLETE
    plan, args = evidence()
    args["peer_identity"] = replace(args["peer_identity"],
                                    response_body=encoded({"user": "owner", "tenant": "org-a"}))
    assert assess_cross_persona_read(plan, **args).outcome is ReadOutcome.INCOMPLETE
    plan, args = evidence()
    args["wrong_object"] = replace(args["wrong_object"], status=200)
    assert assess_cross_persona_read(plan, **args).outcome is ReadOutcome.INCOMPLETE


def test_owner_denied_or_error_baseline_cannot_be_a_candidate() -> None:
    plan, args = evidence()
    for status in (403, 500):
        args["owner_export"] = replace(args["owner_export"], status=status)
        assert assess_cross_persona_read(plan, **args).outcome is ReadOutcome.INCOMPLETE
