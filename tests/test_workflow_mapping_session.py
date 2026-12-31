"""Live loopback controls for multi-persona authenticated workflow capture."""

from __future__ import annotations

import base64
import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from swarm_harness.artifacts import ArtifactStore
from swarm_harness.client_target import start_browser_target
from swarm_harness.contracts import EngagementPolicy, MissionTicket
from swarm_harness.local_target import start_test_server
from swarm_harness.policy import PolicyBlocked
from swarm_harness.proxied_http import ProxyBlocked
from swarm_harness.workflow_mapping_session import (
    AuthenticatedWorkflowCapture, OwnedObjectRead, WorkflowExpectationError,
    WorkflowReconciliationRequired,
)
import swarm_harness.workflow_mapping_session as mapping_session_module


def _ticket(base: str, persona: str) -> MissionTicket:
    return MissionTicket(
        engagement_id="local-mapping-matrix",
        target_url=f"{base}/api/projects",
        persona=persona,
        hypothesis="Map observed owner and cross-persona project reads",
        permitted_tools=("http_executor",), permitted_actions=("authenticate", "read"),
        expected_evidence=("raw_http", "identity_readback", "owner_readback"),
        success_criterion="Observed multi-persona response and owner read-back",
        stop_criterion="Identity or scope disagreement",
        request_budget=8,
        request_allowlist=(
            ("POST", f"{base}/login"),
            ("GET", f"{base}/api/me"),
            ("GET", f"{base}/api/projects/project-a"),
            ("GET", f"{base}/api/projects/project-a/vulnerable"),
        ),
    )


def _policy(base: str) -> EngagementPolicy:
    return EngagementPolicy(
        engagement_id="local-mapping-matrix", allowed_origins=(base,),
        allowed_personas=("alice", "bob"),
        allowed_actions=("authenticate", "read"),
        allowed_ip_networks=("127.0.0.1/32",), max_requests=16,
        allow_mutations=True,
    )


def test_multi_persona_matrix_preserves_owner_controls_without_claiming_finding(tmp_path: Path) -> None:
    with start_test_server() as target:
        base = target.base_url
        artifacts = ArtifactStore(tmp_path / "artifacts")
        capture = AuthenticatedWorkflowCapture(_policy(base), artifacts)
        alice = capture.open_session(
            _ticket(base, "alice"), tenant_id="tenant-a",
            password=target.credentials.alice_password,
            login_url=f"{base}/login", identity_url=f"{base}/api/me",
        )
        bob = capture.open_session(
            _ticket(base, "bob"), tenant_id="tenant-b",
            password=target.credentials.bob_password,
            login_url=f"{base}/login", identity_url=f"{base}/api/me",
        )
        try:
            protected = capture.read_owned_object(
                alice, url=f"{base}/api/projects/project-a",
                action="read", action_id="owner_protected_read", object_id="project-a",
            )
            protected_peer = capture.read_object_as(
                bob, protected, action="read", action_id="peer_protected_read",
            )
            vulnerable = capture.read_owned_object(
                alice, url=f"{base}/api/projects/project-a/vulnerable",
                action="read", action_id="owner_variant_read", object_id="project-a",
            )
            vulnerable_peer = capture.read_object_as(
                bob, vulnerable, action="read", action_id="peer_variant_read",
            )
            with pytest.raises(ValueError, match="different persona"):
                capture.read_object_as(
                    alice, protected, action="read", action_id="owner_duplicate",
                )
            assert protected_peer.raw.status == 403
            assert vulnerable_peer.raw.status == 200
            assert json.loads(vulnerable_peer.raw.response_body)["secret"] == target.state.alice_canary
        finally:
            capture.close_session(bob)
            capture.close_session(alice)
        with pytest.raises(ValueError, match="closed workflow session"):
            capture.request(
                bob, method="GET", url=f"{base}/api/projects/project-a",
                action="read", action_id="after_close",
            )
        matrix = capture.snapshot()["authorization_matrix"]
        assert len(matrix) == 4
        protected_row = next(row for row in matrix if row["evidence_hash"] == protected_peer.mapped.evidence_hash)
        variant_row = next(row for row in matrix if row["evidence_hash"] == vulnerable_peer.mapped.evidence_hash)
        assert protected_row["ownership_status"] == "owner_readback_linked"
        assert protected_row["same_body_as_owner"] is False
        assert variant_row["ownership_status"] == "owner_readback_linked"
        assert variant_row["same_body_as_owner"] is True
        assert all(row["claim_status"] == "observation_only" for row in matrix)
        assert all(row["request_artifact_id"] and row["response_artifact_id"] for row in matrix)
        persisted = json.loads(artifacts.get(variant_row["response_artifact_id"]))
        assert json.loads(base64.b64decode(persisted["body_b64"]))["secret"] == target.state.alice_canary
        assert target.credentials.alice_password not in repr(capture.snapshot())
        assert target.credentials.bob_password not in repr(capture.snapshot())


def test_identity_failure_and_owner_mismatch_do_not_create_authoritative_cells(tmp_path: Path) -> None:
    with start_test_server() as target:
        base = target.base_url
        capture = AuthenticatedWorkflowCapture(_policy(base), ArtifactStore(tmp_path / "artifacts"))
        with pytest.raises(WorkflowExpectationError) as failed:
            capture.open_session(
                _ticket(base, "alice"), tenant_id="tenant-a", password="incorrect",
                login_url=f"{base}/login", identity_url=f"{base}/api/me",
            )
        assert len(failed.value.evidence_hashes) == 1
        assert capture.snapshot()["capture_count"] == 0
        alice = capture.open_session(
            _ticket(base, "alice"), tenant_id="tenant-a",
            password=target.credentials.alice_password,
            login_url=f"{base}/login", identity_url=f"{base}/api/me",
        )
        try:
            with pytest.raises(WorkflowExpectationError) as mismatch:
                capture.read_owned_object(
                    alice, url=f"{base}/api/projects/project-a", action="read",
                    action_id="wrong_object_claim", object_id="project-b",
                )
            assert len(mismatch.value.evidence_hashes) == 1
            assert capture.snapshot()["authorization_matrix"][0]["ownership_status"] == "unverified_hint"
            with pytest.raises(ValueError, match="not part of this capture"):
                capture.read_object_as(
                    alice,
                    OwnedObjectRead("project-a", f"{base}/api/projects/project-a", "alice", "tenant-a", "f" * 64, "e" * 64),
                    action="read", action_id="forged_owner_read",
                )
            with pytest.raises(PolicyBlocked):
                capture.request(
                    alice, method="GET", url=f"{base}/api/projects/project-b",
                    action="read", action_id="out_of_ticket",
                )
        finally:
            capture.close_session(alice)


def test_non_loopback_fixture_login_rejected_before_network(tmp_path: Path) -> None:
    with start_test_server() as target:
        capture = AuthenticatedWorkflowCapture(
            _policy(target.base_url), ArtifactStore(tmp_path / "artifacts"),
        )
        with pytest.raises(ValueError, match="loopback fixtures"):
            capture.open_session(
                _ticket(target.base_url, "alice"), tenant_id="tenant-a",
                password=target.credentials.alice_password,
                login_url="https://example.test/login",
                identity_url="https://example.test/api/me",
            )
        assert capture.snapshot()["capture_count"] == 0


def test_acquired_cookie_csrf_sessions_map_two_persona_message_workflow(tmp_path: Path) -> None:
    with start_browser_target() as target:
        target.state.require_csrf_for_messages = True
        base = target.base_url
        policy = EngagementPolicy(
            engagement_id="cookie-workflow", allowed_origins=(base,),
            allowed_personas=("alice", "bob"),
            allowed_actions=("authenticate", "read", "send_message"),
            allowed_ip_networks=("127.0.0.1/32",), max_requests=8,
            allow_mutations=True,
        )

        def mission(persona: str) -> MissionTicket:
            allowlist = [
                ("POST", base + "/login"),
                ("GET", base + "/api/me"), ("GET", base + "/inbox/safe"),
            ]
            if persona == "bob":
                allowlist.append(("POST", base + "/api/messages"))
            return MissionTicket(
                engagement_id=policy.engagement_id, target_url=base + "/api/me",
                persona=persona, hypothesis="map controlled message workflow",
                permitted_tools=("http_executor",),
                permitted_actions=("authenticate", "read", "send_message") if persona == "bob" else ("authenticate", "read"),
                expected_evidence=("identity", "message exchange", "inbox effect"),
                success_criterion="observed authenticated action and response",
                stop_criterion="identity or route disagreement", request_budget=4,
                request_allowlist=tuple(allowlist),
            )

        capture = AuthenticatedWorkflowCapture(policy, ArtifactStore(tmp_path / "cookie-artifacts"))
        alice = capture.open_cookie_fixture_session(
            mission("alice"), tenant_id="tenant-a", identity_url=base + "/api/me",
            login_url=base + "/login", password=target.credentials.alice_password,
        )
        bob = capture.open_cookie_fixture_session(
            mission("bob"), tenant_id="tenant-b", identity_url=base + "/api/me",
            login_url=base + "/login", password=target.credentials.bob_password,
        )
        try:
            sent = capture.request(
                bob, method="POST", url=base + "/api/messages",
                action="send_message", action_id="send_controlled_message",
                headers={"Content-Type": "application/json"},
                body=json.dumps({"recipient": "alice", "body": "workflow marker"}).encode(),
            )
            assert sent.raw.status == 201
            message_id = json.loads(sent.raw.response_body)["id"]
            inbox = capture.request(
                alice, method="GET", url=base + "/inbox/safe",
                action="read", action_id="read_received_message",
            )
            assert inbox.raw.status == 200 and b"workflow marker" in inbox.raw.response_body
            assert target.state.messages[message_id]["recipient"] == "alice"
        finally:
            capture.close_session(bob)
            capture.close_session(alice)
        snapshot = capture.snapshot()
        assert snapshot["capture_count"] == 6
        assert {row["action_id"] for row in snapshot["actions"]} == {
            "login", "identity_readback", "send_controlled_message", "read_received_message",
        }
        assert all(row["status"] == "observed_request_response" for row in snapshot["actions"])
        assert not snapshot["prerequisites"]  # Cross-persona order is not a dependency proof.
        assert target.state.remove_message("bob", message_id)
        assert target.state.messages == {}


def _draft_transition_ticket(base: str, *, budget: int = 8) -> MissionTicket:
    return MissionTicket(
        engagement_id="local-mapping-matrix", target_url=base + "/api/drafts/draft-1",
        persona="alice", hypothesis="observe a controlled draft state change",
        permitted_tools=("http_executor",),
        permitted_actions=("authenticate", "read", "create_canary", "submit_canary"),
        expected_evidence=("identity", "before and after readbacks", "raw action"),
        success_criterion="same owner, tenant and object change from draft to submitted",
        stop_criterion="any identity, state, policy or readback disagreement",
        request_budget=budget, persistent_action=True,
        resource_locks=("draft:draft-1",),
        request_allowlist=(
            ("POST", base + "/login"), ("GET", base + "/api/me"),
            ("POST", base + "/api/drafts"),
            ("GET", base + "/api/drafts/draft-1?nonce=controlled-secret"),
            ("POST", base + "/api/drafts/draft-1/submit"),
            ("POST", base + "/api/drafts/draft-ghost/submit"),
        ),
    )


def _draft_capture(target: object, tmp_path: Path, *, budget: int = 8):
    base = target.base_url
    policy = EngagementPolicy(
        engagement_id="local-mapping-matrix", allowed_origins=(base,),
        allowed_personas=("alice",),
        allowed_actions=("authenticate", "read", "create_canary", "submit_canary"),
        allowed_ip_networks=("127.0.0.1/32",), max_requests=budget,
        allow_mutations=True,
    )
    recorded = []
    artifacts = ArtifactStore(tmp_path / "draft-artifacts")
    capture = AuthenticatedWorkflowCapture(
        policy, artifacts, record_capture=recorded.append,
    )
    ticket = _draft_transition_ticket(base, budget=budget)
    session = capture.open_session(
        ticket, tenant_id="tenant-a", password=target.credentials.alice_password,
        login_url=base + "/login", identity_url=base + "/api/me",
    )
    created = capture.request(
        session, method="POST", url=base + "/api/drafts", action="create_canary",
        action_id="create_draft", headers={"Content-Type": "application/json", "Idempotency-Key": "create-1"},
        body=b'{"title":"canary-workflow"}',
    )
    assert created.raw.status == 201
    assert json.loads(created.raw.response_body)["id"] == "draft-1"
    return capture, session, ticket, artifacts, recorded


def _observe_draft(capture: AuthenticatedWorkflowCapture, session: object, base: str, **kwargs: object):
    options = dict(
        object_id="draft-1", read_url=base + "/api/drafts/draft-1?nonce=controlled-secret",
        mutation_method="POST", mutation_url=base + "/api/drafts/draft-1/submit",
        mutation_action="submit_canary", mutation_action_id="submit_draft",
        expected_before="draft", expected_after="submitted", resource_lock="draft:draft-1",
        mutation_headers={"Content-Type": "application/json", "Idempotency-Key": "submit-1"},
        mutation_body=b"{}",
    )
    options.update(kwargs)
    return capture.observe_state_transition(session, **options)


def test_controlled_state_transition_requires_fresh_identity_and_exact_readbacks(tmp_path: Path) -> None:
    with start_test_server() as target:
        capture, session, _, artifacts, recorded = _draft_capture(target, tmp_path)
        try:
            transition = _observe_draft(capture, session, target.base_url)
        finally:
            capture.close_session(session)
        assert (transition.state_before, transition.state_after) == ("draft", "submitted")
        assert transition.action.mapped.state_before_artifact_id == transition.before.mapped.response_artifact_id
        assert transition.action.mapped.state_after_artifact_id == transition.after.mapped.response_artifact_id
        assert transition.action.mapped.observed_at < transition.after.mapped.observed_at
        assert len(recorded) == 6  # Login, identity, create, before, after and action.
        snapshot = capture.snapshot()
        assert len(snapshot["state_transitions"]) == 1
        assert snapshot["state_transitions"][0]["status"] == "observed_readback"
        assert snapshot["state_transitions"][0]["action_id"] == "submit_draft"
        assert snapshot["authorization_matrix"][-1]["claim_status"] == "observation_only"
        assert "controlled-secret" not in repr(snapshot)
        before_raw = json.loads(artifacts.get(transition.before.mapped.response_artifact_id))
        after_raw = json.loads(artifacts.get(transition.after.mapped.response_artifact_id))
        assert json.loads(base64.b64decode(before_raw["body_b64"]))["status"] == "draft"
        assert json.loads(base64.b64decode(after_raw["body_b64"]))["status"] == "submitted"


def test_transition_controls_abort_without_promoting_failed_or_ambiguous_action(tmp_path: Path) -> None:
    with start_test_server() as target:
        capture, session, _, _, _ = _draft_capture(target, tmp_path / "wrong-before")
        try:
            with pytest.raises(WorkflowExpectationError, match="mutation was not sent"):
                _observe_draft(capture, session, target.base_url, expected_before="pending")
            assert target.state.drafts["draft-1"]["status"] == "draft"
            assert capture.snapshot()["state_transitions"] == []
        finally:
            capture.close_session(session)

    with start_test_server() as target:
        capture, session, _, _, _ = _draft_capture(target, tmp_path / "wrong-object")
        try:
            with pytest.raises(WorkflowExpectationError, match="object, identity or field"):
                _observe_draft(capture, session, target.base_url, object_id="draft-2")
            assert target.state.drafts["draft-1"]["status"] == "draft"
            assert capture.snapshot()["state_transitions"] == []
        finally:
            capture.close_session(session)

    with start_test_server() as target:
        capture, session, _, _, _ = _draft_capture(target, tmp_path / "denied")
        try:
            with pytest.raises(WorkflowReconciliationRequired, match="requires reconciliation") as failed:
                _observe_draft(capture, session, target.base_url,
                               mutation_url=target.base_url + "/api/drafts/draft-ghost/submit")
            assert len(failed.value.evidence_hashes) == 3
            assert target.state.drafts["draft-1"]["status"] == "draft"
            assert capture.snapshot()["state_transitions"] == []
        finally:
            capture.close_session(session)


def test_missing_after_readback_keeps_persistent_action_unproven(tmp_path: Path) -> None:
    with start_test_server() as target:
        capture, session, _, _, _ = _draft_capture(target, tmp_path, budget=5)
        try:
            with pytest.raises(WorkflowReconciliationRequired, match="requires reconciliation") as failed:
                _observe_draft(capture, session, target.base_url)
            assert len(failed.value.evidence_hashes) == 2
            assert failed.value.action_artifact_id == failed.value.evidence_hashes[1]
            assert failed.value.action_capture_id is not None
            assert target.state.drafts["draft-1"]["status"] == "submitted"
            assert capture.snapshot()["state_transitions"] == []
            assert any(row["action_id"] == "submit_draft" for row in capture.snapshot()["actions"])
        finally:
            capture.close_session(session)


@pytest.mark.parametrize("failure", [OSError, ProxyBlocked])
def test_ambiguous_mutation_failure_requires_reconciliation_even_if_target_changed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, failure: type[Exception],
) -> None:
    with start_test_server() as target:
        capture, session, _, _, _ = _draft_capture(target, tmp_path)
        actual_request = capture._request

        def lose_response(*args: object, **kwargs: object):
            result = actual_request(*args, **kwargs)
            if kwargs.get("action") == "submit_canary":
                raise failure("simulated relay failure after target dispatch")
            return result

        monkeypatch.setattr(capture, "_request", lose_response)
        try:
            with pytest.raises(WorkflowReconciliationRequired, match="Mutation response unavailable") as failed:
                _observe_draft(capture, session, target.base_url)
            assert failed.value.action_artifact_id is None
            assert len(failed.value.action_request_sha256) == 64
            assert target.state.drafts["draft-1"]["status"] == "submitted"
            assert capture.snapshot()["state_transitions"] == []
        finally:
            capture.close_session(session)


@pytest.mark.parametrize("failed_action", ["state_after", "submit_draft"])
def test_capture_callback_failure_after_mutation_retains_raw_provenance_and_reconciliation(
    tmp_path: Path, failed_action: str,
) -> None:
    with start_test_server() as target:
        capture, session, _, artifacts, recorded = _draft_capture(target, tmp_path)

        def fail_capture(mapped: object) -> None:
            if mapped.action_id == failed_action:
                raise OSError("simulated durable capture failure")
            recorded.append(mapped)

        capture.recorder.record_capture = fail_capture
        try:
            with pytest.raises(WorkflowReconciliationRequired, match="requires reconciliation") as failed:
                _observe_draft(capture, session, target.base_url)
            assert failed.value.action_artifact_id is not None
            assert artifacts.get(failed.value.action_artifact_id)
            assert target.state.drafts["draft-1"]["status"] == "submitted"
            assert capture.snapshot()["state_transitions"] == []
            if failed_action == "state_after":
                assert failed.value.action_capture_id is not None
                assert any(row["action_id"] == "submit_draft" for row in capture.snapshot()["actions"])
            else:
                assert failed.value.action_capture_id is None
        finally:
            capture.close_session(session)


def test_transition_requires_ticket_lock_before_mutation(tmp_path: Path) -> None:
    with start_test_server() as target:
        capture, session, _, _, _ = _draft_capture(target, tmp_path)
        try:
            with pytest.raises(ValueError, match="exact resource lock"):
                _observe_draft(capture, session, target.base_url, resource_lock="draft:other")
            assert target.state.drafts["draft-1"]["status"] == "draft"
            assert capture.snapshot()["state_transitions"] == []
        finally:
            capture.close_session(session)


def test_definite_local_policy_block_prevents_mutation(tmp_path: Path) -> None:
    with start_test_server() as target:
        capture, session, _, _, _ = _draft_capture(target, tmp_path)
        try:
            with pytest.raises(PolicyBlocked, match="not permitted by ticket"):
                _observe_draft(
                    capture, session, target.base_url,
                    mutation_url=target.base_url + "/api/drafts/draft-2/submit",
                )
            assert target.state.drafts["draft-1"]["status"] == "draft"
            assert capture.snapshot()["state_transitions"] == []
        finally:
            capture.close_session(session)


def test_reconciliation_fingerprint_separates_headers_and_attempts(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    with start_test_server() as target:
        capture, session, _, _, _ = _draft_capture(target, tmp_path, budget=12)
        ghost = target.base_url + "/api/drafts/draft-ghost/submit"

        def denied_attempt(key: str) -> WorkflowReconciliationRequired:
            with pytest.raises(WorkflowReconciliationRequired) as failed:
                _observe_draft(
                    capture, session, target.base_url, mutation_url=ghost,
                    mutation_headers={"Content-Type": "application/json", "Idempotency-Key": key},
                )
            return failed.value

        try:
            with monkeypatch.context() as scoped:
                scoped.setattr(mapping_session_module, "uuid4", lambda: SimpleNamespace(hex="fixed-attempt"))
                first = denied_attempt("key-one")
                second = denied_attempt("key-two")
            third = denied_attempt("key-one")
            assert first.attempt_id == second.attempt_id == "fixed-attempt"
            assert first.action_request_sha256 != second.action_request_sha256
            assert third.attempt_id != first.attempt_id
            assert third.action_request_sha256 != first.action_request_sha256
            assert target.state.drafts["draft-1"]["status"] == "draft"
            assert capture.snapshot()["state_transitions"] == []
        finally:
            capture.close_session(session)
