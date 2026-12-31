from __future__ import annotations

import asyncio
from pathlib import Path
from types import SimpleNamespace

from swarm_harness.artifacts import ArtifactStore
from swarm_harness.contracts import EngagementPolicy, MissionTicket
from swarm_harness.coordination import Lease, WorkerVerdict
from swarm_harness.local_target import start_test_server
from swarm_harness.workflow_worker import LocalWorkflowConfig, LocalWorkflowWorker


def test_workflow_worker_reports_observations_without_negative_security_claim(tmp_path: Path) -> None:
    with start_test_server() as target:
        base = target.base_url
        policy = EngagementPolicy(
            engagement_id="local-workflow-worker",
            allowed_origins=(base,), allowed_personas=("alice",),
            allowed_actions=("authenticate", "read", "create_canary", "submit_canary"),
            allowed_ip_networks=("127.0.0.1/32",),
            max_requests=15, allow_mutations=True,
        )
        mission = MissionTicket(
            engagement_id=policy.engagement_id, target_url=f"{base}/api/drafts",
            persona="alice", hypothesis="Map draft workflow",
            permitted_tools=("http_executor",),
            permitted_actions=("authenticate", "read", "create_canary", "submit_canary"),
            expected_evidence=("raw_http", "state_readback"),
            success_criterion="Observed create and submit with authoritative read-back",
            stop_criterion="Control disagreement", request_budget=15,
            request_allowlist=(
                ("POST", f"{base}/login"),
                ("GET", f"{base}/api/me"),
                ("GET", f"{base}/api/projects"),
                ("POST", f"{base}/api/drafts/draft-1/submit"),
                ("POST", f"{base}/api/drafts"),
                ("GET", f"{base}/api/drafts/draft-1"),
            ),
            persistent_action=True,
            resource_locks=("account:alice", "draft:draft-1"),
        )
        worker = LocalWorkflowWorker(
            policy, mission, ArtifactStore(tmp_path / "artifacts"),
            LocalWorkflowConfig(base, target.credentials.alice_password),
        )
        lease = Lease(SimpleNamespace(id=mission.ticket_id), "lease-1", "mapper", 1, 10000000, mission.idempotency_key)
        result = asyncio.run(worker.execute(lease))
        assert result.verdict is WorkerVerdict.OBSERVED
        assert len(result.evidence_ids) == 8
        snapshot = worker.snapshot()
        assert snapshot["capture_count"] == 8
        assert any(item["action_id"] == "login" for item in snapshot["actions"])
        assert any(item["status"] == "observed_readback" for item in snapshot["state_transitions"])
        assert any(item["status"] == "supported" for item in snapshot["prerequisites"])
        assert target.state.drafts["draft-1"]["status"] == "submitted"
