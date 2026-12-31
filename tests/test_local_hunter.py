from __future__ import annotations

import asyncio
import base64
import json
from pathlib import Path
from types import SimpleNamespace

from swarm_harness.artifacts import ArtifactStore
from swarm_harness.brokered_http import BrokeredAuthenticationError, BrokeredHttpAdapter
from swarm_harness.contracts import EngagementPolicy, MissionTicket
from swarm_harness.coordination import Lease, WorkerVerdict
from swarm_harness.local_hunter import LocalAuthzHunter, LocalHunterConfig
from swarm_harness.local_target import start_test_server


def test_hunter_result_does_not_persist_exception_messages(tmp_path: Path, monkeypatch) -> None:
    base = "http://127.0.0.1:8123"
    policy = EngagementPolicy(
        engagement_id="local-hunt-private-detail",
        allowed_origins=(base,), allowed_personas=("bob",),
        allowed_actions=("authenticate", "read"),
        max_requests=2, allow_mutations=True,
    )
    mission = MissionTicket(
        engagement_id=policy.engagement_id, target_url=base + "/api/projects/project-a/vulnerable",
        persona="bob", hypothesis="Read controlled project", permitted_tools=("http_executor",),
        permitted_actions=("authenticate", "read"), expected_evidence=("raw_http",),
        success_criterion="Exact owner canary", stop_criterion="Any control disagreement",
        request_budget=2,
    )
    hunter = LocalAuthzHunter(
        policy, mission, ArtifactStore(tmp_path / "artifacts"),
        LocalHunterConfig(base, "unused-password", "unused-canary"),
    )
    lease = Lease(SimpleNamespace(id=mission.ticket_id), "lease-1", "worker-1", 1, 10000000,
                  mission.idempotency_key)
    secret = "session-token=secret-value"

    def fail_authentication(*args, **kwargs):
        raise BrokeredAuthenticationError(secret)

    monkeypatch.setattr(BrokeredHttpAdapter, "authenticate", fail_authentication)
    incomplete = asyncio.run(hunter.execute(lease))
    assert incomplete.verdict is WorkerVerdict.INCOMPLETE
    assert incomplete.detail == "Hunter authentication incomplete (BrokeredAuthenticationError)"
    assert secret not in incomplete.detail

    def fail_validation(*args, **kwargs):
        raise ValueError(secret)

    monkeypatch.setattr(BrokeredHttpAdapter, "authenticate", fail_validation)
    blocked = asyncio.run(hunter.execute(lease))
    assert blocked.verdict is WorkerVerdict.BLOCKED
    assert blocked.detail == "Hunter blocked (ValueError)"
    assert secret not in blocked.detail


def test_hunter_produces_evidence_linked_candidate_but_cannot_verify(tmp_path: Path) -> None:
    with start_test_server() as target:
        base = target.base_url
        policy = EngagementPolicy(
            engagement_id="local-hunt",
            allowed_origins=(base,),
            allowed_personas=("bob",),
            allowed_actions=("authenticate", "read"),
            allowed_ip_networks=("127.0.0.1/32",),
            max_requests=15,
            allow_mutations=True,
        )
        mission = MissionTicket(
            engagement_id="local-hunt",
            target_url=f"{base}/api/projects/project-a/vulnerable",
            persona="bob",
            hypothesis="Bob reads Alice project",
            permitted_tools=("http_executor",),
            permitted_actions=("authenticate", "read"),
            expected_evidence=("raw_http", "identity", "ownership"),
            success_criterion="Bob reads Alice canary",
            stop_criterion="Controls disagree or budget exhausted",
            request_budget=15,
            request_allowlist=(
                ("POST", f"{base}/login"),
                ("GET", f"{base}/api/me"),
                ("GET", f"{base}/api/projects/project-b"),
                ("GET", f"{base}/api/projects/missing-control/vulnerable"),
                ("GET", f"{base}/api/projects/project-a"),
                ("GET", f"{base}/api/projects/project-a/vulnerable"),
            ),
        )
        artifacts = ArtifactStore(tmp_path / "artifacts")
        hunter = LocalAuthzHunter(
            policy, mission, artifacts,
            LocalHunterConfig(base, target.credentials.bob_password, target.state.alice_canary),
        )
        lease = Lease(SimpleNamespace(id=mission.ticket_id), "lease-1", "worker-1", 1, 10000000, mission.idempotency_key)
        result = asyncio.run(hunter.execute(lease))
        assert result.verdict is WorkerVerdict.CANDIDATE
        assert len(result.evidence_ids) == 6
        candidate = hunter.candidate_for(mission.ticket_id)
        assert candidate is not None
        assert candidate.proof_artifacts == (result.evidence_ids[-1],)
        proof = json.loads(artifacts.get(candidate.proof_artifacts[0]))
        response_body = json.loads(base64.b64decode(proof["response_body_b64"]))
        assert response_body["secret"] == target.state.alice_canary
        assert "VERIFIED" not in result.verdict.value
