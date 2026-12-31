"""Local SSE message authorization proof and independent falsification tests."""

from __future__ import annotations

import base64
from dataclasses import replace
import json
from pathlib import Path
from tempfile import TemporaryDirectory

import pytest

from swarm_harness.artifacts import ArtifactStore
from swarm_harness.contracts import CandidateStatus, EngagementPolicy
from swarm_harness.http_executor import CapturedExchange
from swarm_harness.protocol_target import start_protocol_test_server
from swarm_harness.protocol_testing import (
    ProtocolPlan, hunt_protocol_tenant_read, parse_sse_event, verify_protocol_tenant_read,
)


def _policy(base_url: str, *, excluded: tuple[str, ...] = ()) -> EngagementPolicy:
    return EngagementPolicy(
        engagement_id="local-sse-proof",
        allowed_origins=(base_url,),
        allowed_personas=("alice", "bob", "unauthenticated"),
        allowed_actions=("authenticate", "read"),
        allowed_ip_networks=("127.0.0.0/8",),
        excluded_path_prefixes=excluded,
        allow_mutations=True,  # Local POST /login creates only ephemeral sessions.
        max_requests=40,
    )


def _plan(target) -> ProtocolPlan:
    return ProtocolPlan(
        base_url=target.base_url, owner_persona="alice", attacker_persona="bob",
        owner_tenant="tenant-a", attacker_tenant="tenant-b",
        owner_channel="tenant-a", attacker_channel="tenant-b",
        expected_owner_canary=target.state.alice_canary,
        owner_password=target.credentials.alice_password,
        attacker_password=target.credentials.bob_password,
    )


def test_sse_cross_tenant_message_has_raw_frame_and_fresh_independent_proof() -> None:
    with TemporaryDirectory() as directory, start_protocol_test_server() as target:
        artifacts = ArtifactStore(Path(directory))
        policy, plan = _policy(target.base_url), _plan(target)
        hunted = hunt_protocol_tenant_read(policy, plan, artifacts)
        assert hunted.status is CandidateStatus.CANDIDATE
        assert hunted.candidate is not None
        assert len(target.state.sessions) == 1
        assert [step.name for step in hunted.steps[-4:]] == [
            "wrong_channel_control", "unauthenticated_control", "protected_channel_control",
            "foreign_channel_event",
        ]
        assert [step.exchange.status for step in hunted.steps[-4:-1]] == [404, 401, 403]

        proof_bytes = artifacts.get(hunted.candidate.proof_artifacts[0])
        proof_exchange = json.loads(proof_bytes)
        raw_frame = base64.b64decode(proof_exchange["response_body_b64"])
        assert raw_frame.startswith(b"event: channel-message\nid: ")
        assert b"data: " in raw_frame and target.state.alice_canary.encode() in raw_frame

        verified = verify_protocol_tenant_read(
            hunted.candidate, hunted.hunter_ticket, policy, plan, artifacts,
        )
        assert verified.status is CandidateStatus.VERIFIED, verified.reason
        assert verified.protected_canary == target.state.alice_canary
        assert len(target.state.sessions) == 3  # Hunter Bob, fresh verifier Alice and Bob.
        assert [step.name for step in verified.steps[-4:]] == [
            "wrong_channel_control", "unauthenticated_control", "protected_channel_control",
            "foreign_channel_event",
        ]
        assert [step.exchange.status for step in verified.steps[-4:-1]] == [404, 401, 403]
        assert verified.steps[-1].exchange.response_body != verified.steps[-4].exchange.response_body
        assert hunted.steps[-1].artifact_sha256 != verified.steps[-1].artifact_sha256


def test_fresh_verifier_rejects_when_per_message_tenant_check_is_fixed() -> None:
    with TemporaryDirectory() as directory, start_protocol_test_server() as target:
        artifacts = ArtifactStore(directory)
        policy, plan = _policy(target.base_url), _plan(target)
        hunted = hunt_protocol_tenant_read(policy, plan, artifacts)
        assert hunted.candidate is not None
        target.state.cross_tenant_sse_enabled = False
        verified = verify_protocol_tenant_read(
            hunted.candidate, hunted.hunter_ticket, policy, plan, artifacts,
        )
        assert verified.status is CandidateStatus.REJECTED
        assert verified.steps[-1].name == "foreign_channel_event"
        assert verified.steps[-1].exchange.status == 403


def test_wrong_canary_and_scope_exclusion_prevent_a_candidate() -> None:
    with TemporaryDirectory() as directory, start_protocol_test_server() as target:
        artifacts = ArtifactStore(directory)
        policy, plan = _policy(target.base_url), _plan(target)
        wrong = replace(plan, expected_owner_canary="deliberately-wrong")
        rejected = hunt_protocol_tenant_read(policy, wrong, artifacts)
        assert rejected.status is CandidateStatus.REJECTED
        assert rejected.candidate is None
        blocked = hunt_protocol_tenant_read(_policy(target.base_url, excluded=("/events/",)), plan, artifacts)
        assert blocked.status is CandidateStatus.BLOCKED
        assert blocked.candidate is None


def test_status_or_malformed_sse_body_cannot_be_proof() -> None:
    exchange = CapturedExchange(
        method="GET", url="http://127.0.0.1/events/vulnerable", request_headers=(),
        request_body=b"", status=200,
        response_headers=(("Content-Type", "text/event-stream"),),
        response_body=b"event: channel-message\nid: nonce-123\ndata: {\"secret\":\"x\"}\n",  # No complete frame.
        pinned_ip="127.0.0.1",
    )
    with pytest.raises(ValueError, match="complete"):
        parse_sse_event(exchange, "nonce-123")
    with pytest.raises(ValueError, match="status"):
        parse_sse_event(replace(exchange, status=403), "nonce-123")
