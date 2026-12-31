"""Private fixture reset cannot replay or persist its control credential."""

from __future__ import annotations

import hashlib

import pytest

from swarm_harness.approval_cleanup import LocalApprovalCleanupBroker, _sanitize
from swarm_harness.approval_contracts import ApprovalCleanupControl
from swarm_harness.contracts import EngagementPolicy
from swarm_harness.http_executor import CapturedExchange
from swarm_harness.policy import PolicyBlocked


def test_sanitized_control_capture_keeps_digest_and_removes_token() -> None:
    token = "fixture-control-secret-1234567890"
    exchange = CapturedExchange(
        "GET", "http://127.0.0.1:55321/__test__/approval-reset",
        (("X-Local-Test-Control", token),), b"", 200, (),
        b'{"state":"pending"}', "127.0.0.1",
    )
    safe = _sanitize(exchange, token)
    assert token.encode() not in safe.artifact_bytes()
    assert safe.request_headers == ((
        "X-Local-Test-Control-SHA256", hashlib.sha256(token.encode()).hexdigest(),
    ),)


def test_cleanup_broker_is_single_use_even_after_uncertain_start() -> None:
    url = "http://127.0.0.1:55321/__test__/approval-reset"
    policy = EngagementPolicy(
        engagement_id="local", allowed_origins=("http://127.0.0.1:55321",),
        allowed_personas=("peer", "unauthenticated"),
        allowed_actions=("read", "approve"), allow_mutations=True,
        allowed_ip_networks=("127.0.0.1/32",),
    )
    broker = LocalApprovalCleanupBroker(
        policy, ApprovalCleanupControl(url, "fixture-control-secret-1234567890"),
        "approval-1", object(), lambda _digest: "unused", object(),
    )
    with pytest.raises(ValueError, match="expected post-test version"):
        broker(object(), "intent-1", 0)
    with pytest.raises(PolicyBlocked, match="single-use"):
        broker(object(), "intent-1", 1)
