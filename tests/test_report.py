from __future__ import annotations

from dataclasses import replace
import hashlib
import os
import subprocess
import sys
from types import SimpleNamespace

import pytest

from swarm_harness.contracts import Candidate, CandidateStatus, EngagementPolicy, MissionTicket
from swarm_harness.local_target import start_test_server
from swarm_harness.report import render_local_access_report, render_persisted_local_access_report
from swarm_harness.verification import CrossTenantReadPlan, verify_cross_tenant_read


def test_report_requires_independent_proof_and_names_scope_limit() -> None:
    with start_test_server() as target:
        base = target.base_url
        policy = EngagementPolicy(
            engagement_id="local-report", allowed_origins=(base,),
            allowed_personas=("alice", "bob", "unauthenticated"),
            allowed_actions=("authenticate", "read"),
            allowed_ip_networks=("127.0.0.1/32",),
            max_requests=20, allow_mutations=True,
        )
        hunter_ticket = MissionTicket(
            engagement_id=policy.engagement_id,
            target_url=f"{base}/api/projects/project-a/vulnerable",
            persona="bob", hypothesis="cross-tenant read", permitted_tools=("http_executor",),
            permitted_actions=("authenticate", "read"), expected_evidence=("raw_http",),
            success_criterion="exact owner canary", stop_criterion="control mismatch",
            request_budget=20,
        )
        candidate = Candidate(
            engagement_id=policy.engagement_id, ticket_id=hunter_ticket.ticket_id,
            protected_effect="Bob reads Alice canary", proof_artifacts=("a" * 64,),
            control_artifacts=("b" * 64,), baseline_artifacts=("c" * 64,),
            owner_persona="alice", attacker_persona="bob",
        )
        plan = CrossTenantReadPlan(
            base_url=base, owner_persona="alice", attacker_persona="bob",
            owner_tenant="tenant-a", attacker_tenant="tenant-b",
            owner_object_id="project-a", attacker_object_id="project-b",
            expected_owner_canary=target.state.alice_canary,
            owner_password=target.credentials.alice_password,
            attacker_password=target.credentials.bob_password,
        )
        result = verify_cross_tenant_read(candidate, policy, plan, hunter_ticket)
        assert result.status is CandidateStatus.VERIFIED
        report = render_local_access_report(candidate, result)
        steps_by_name = {step.name: step.exchange for step in result.steps}
        digest = lambda name: hashlib.sha256(steps_by_name[name].artifact_bytes()).hexdigest()
        persisted_roles = dict(
            baseline_artifacts=(digest("owner_baseline"), digest("attacker_baseline")),
            proof_artifacts=(digest("candidate_read"),),
            control_artifacts=(digest("wrong_object_control"), digest("unauthenticated_control"),
                               digest("protected_route_control")),
        )
        gate = SimpleNamespace(require_verified_run=lambda *_args, **_kwargs: None)
        assert render_persisted_local_access_report(
            gate, candidate, result, "recorded-run", **persisted_roles,
        ) == report
        altered_steps = tuple(
            replace(step, exchange=replace(step.exchange, response_headers=step.exchange.response_headers + (("X-Test", "changed"),)))
            if step.name == "candidate_read" else step
            for step in result.steps
        )
        with pytest.raises(ValueError, match="exchange bytes"):
            render_persisted_local_access_report(
                gate, candidate, replace(result, steps=altered_steps), "recorded-run", **persisted_roles,
            )
        assert target.state.alice_canary in report
        assert "Other vulnerability classes require" in report
        assert "Authorization: Bearer" not in report
        command = report.split("```bash\n", 1)[1].split("\n```", 1)[0]
        python_source = "\n".join(command.splitlines()[1:-1])
        environment = os.environ.copy()
        environment.update({
            "BASE_URL": base,
            "ALICE_PASSWORD": target.credentials.alice_password,
            "BOB_PASSWORD": target.credentials.bob_password,
        })
        replay = subprocess.run(
            [sys.executable, "-c", python_source], env=environment,
            capture_output=True, text=True, timeout=15,
        )
        assert replay.returncode == 0, replay.stderr
        assert "VERIFIED: attacker read the exact owner canary" in replay.stdout
        with pytest.raises(ValueError):
            render_local_access_report(candidate, replace(result, status=CandidateStatus.REJECTED))
        forged_steps = tuple(
            replace(step, exchange=replace(step.exchange, status=200))
            if step.name == "protected_route_control" else step
            for step in result.steps
        )
        with pytest.raises(ValueError, match="control status"):
            render_local_access_report(candidate, replace(result, steps=forged_steps))
