from __future__ import annotations

import json

import pytest

from swarm_harness.contracts import EngagementPolicy, MissionTicket
from swarm_harness.http_executor import HttpExecutor
from swarm_harness.local_target import start_test_server
from swarm_harness.policy import PolicyBlocked, PolicyEnforcer
from swarm_harness.storage import _policy_from_record


def ticket(base: str) -> MissionTicket:
    return MissionTicket(
        engagement_id="local",
        target_url=f"{base}/api/projects/project-a/vulnerable",
        persona="bob",
        hypothesis="Cross tenant project read",
        permitted_tools=("http",),
        permitted_actions=("login", "read"),
        expected_evidence=("raw_http", "ownership"),
        success_criterion="Bob reads Alice's exact canary",
        stop_criterion="Controls disagree or budget exhausted",
        request_budget=10,
        request_allowlist=(
            ("POST", f"{base}/login"),
            ("GET", f"{base}/api/projects/project-a/vulnerable"),
            ("GET", f"{base}/api/projects/project-a"),
        ),
    )


def test_engagement_method_scope_rejects_ticket_and_preserves_old_policy_records() -> None:
    base = "http://127.0.0.1:8000"
    policy = EngagementPolicy(
        engagement_id="local", allowed_origins=(base,),
        allowed_personas=("bob",), allowed_actions=("login", "read"),
        allowed_methods=("GET",), allowed_ip_networks=("127.0.0.1/32",),
        allow_mutations=True,
    )
    with pytest.raises(PolicyBlocked, match="method is outside engagement scope"):
        PolicyEnforcer(policy).check_ticket(ticket(base))
    with pytest.raises(ValueError, match="methods"):
        EngagementPolicy(
            engagement_id="local", allowed_origins=(base,),
            allowed_personas=("bob",), allowed_actions=("read",),
            allowed_methods=("GET", "CONNECT"),
        )
    old_record = policy.to_record()
    old_record.pop("allowed_methods")
    restored = _policy_from_record(old_record)
    assert "POST" in restored.allowed_methods
    assert _policy_from_record(policy.to_record()).allowed_methods == ("GET",)


def test_read_only_policy_allows_only_explicit_authentication_post() -> None:
    base = "http://127.0.0.1:8000"
    login = base + "/login"
    policy = PolicyEnforcer(EngagementPolicy(
        engagement_id="local", allowed_origins=(base,),
        allowed_personas=("bob",), allowed_actions=("authenticate", "read"),
        allowed_methods=("GET", "POST"), authentication_urls=(login,),
        required_request_headers=(("X-Bug-Bounty", "SyntheticPilot"),),
        allowed_ip_networks=("127.0.0.1/32",), allow_mutations=False,
    ))
    mission = MissionTicket(
        engagement_id="local", target_url=login, persona="bob",
        hypothesis="Owned account login", permitted_tools=("http",),
        permitted_actions=("authenticate", "read"),
        expected_evidence=("raw_http",), success_criterion="Identity readback",
        stop_criterion="Login denied", request_budget=2,
        request_allowlist=(("POST", login), ("GET", base + "/api/me")),
    )
    policy.check_ticket(mission)
    assert policy.authentication_post_allowed(mission, "POST", login, "authenticate")
    assert policy.bind_required_headers({}) == {"X-Bug-Bounty": "SyntheticPilot"}
    with pytest.raises(PolicyBlocked, match="conflicts"):
        policy.bind_required_headers({"x-bug-bounty": "wrong"})
    assert not policy.authentication_post_allowed(mission, "POST", login, "read")
    with pytest.raises(PolicyBlocked, match="read-only"):
        policy.check_ticket(MissionTicket(
            engagement_id="local", target_url=base + "/other", persona="bob",
            hypothesis="Other POST", permitted_tools=("http",),
            permitted_actions=("authenticate", "read"),
            expected_evidence=("raw_http",), success_criterion="no",
            stop_criterion="no", request_budget=2,
            request_allowlist=(("POST", base + "/other"),),
        ))


def test_policy_checked_http_capture_and_exact_request_allowlist() -> None:
    with start_test_server() as target:
        policy = PolicyEnforcer(
            EngagementPolicy(
                engagement_id="local",
                allowed_origins=(target.base_url,),
                allowed_personas=("bob",),
                allowed_actions=("login", "read"),
                allowed_ip_networks=("127.0.0.1/32",),
                max_requests=10,
                allow_mutations=True,
            )
        )
        mission = ticket(target.base_url)
        client = HttpExecutor(policy)
        login = client.request(
            mission,
            method="POST",
            url=f"{target.base_url}/login",
            action="login",
            headers={"Content-Type": "application/json"},
            body=json.dumps({"username": "bob", "password": target.credentials.bob_password}).encode(),
        )
        assert login.status == 200
        token = json.loads(login.response_body)["access_token"]
        proof = client.request(
            mission,
            method="GET",
            url=f"{target.base_url}/api/projects/project-a/vulnerable",
            action="read",
            headers={"Authorization": f"Bearer {token}"},
        )
        assert proof.status == 200
        assert json.loads(proof.response_body)["secret"] == target.state.alice_canary
        assert proof.pinned_ip == "127.0.0.1"
        with pytest.raises(PolicyBlocked, match="Low-level routing"):
            client.request(
                mission,
                method="GET",
                url=f"{target.base_url}/api/projects/project-a/vulnerable",
                action="read",
                headers={"host": "169.254.169.254"},
            )
        with pytest.raises(PolicyBlocked, match="Low-level routing"):
            client.request(
                mission,
                method="GET",
                url=f"{target.base_url}/api/projects/project-a/vulnerable",
                action="read",
                headers={"X-Original-URL": "/api/billing"},
            )
        with pytest.raises(PolicyBlocked, match="Request is not permitted"):
            client.request(
                mission,
                method="GET",
                url=f"{target.base_url}/api/me",
                action="read",
            )
        with pytest.raises(PolicyBlocked, match="Origin is outside"):
            client.request(
                mission,
                method="GET",
                url="http://169.254.169.254/",
                action="read",
            )


def test_policy_blocks_excluded_path_and_wrong_persona() -> None:
    with start_test_server() as target:
        policy = PolicyEnforcer(
            EngagementPolicy(
                engagement_id="local",
                allowed_origins=(target.base_url,),
                allowed_personas=("alice",),
                allowed_actions=("read", "login"),
                excluded_path_prefixes=("/api/billing",),
                allowed_ip_networks=("127.0.0.1/32",),
            )
        )
        with pytest.raises(PolicyBlocked, match="Persona not authorized"):
            policy.check_ticket(ticket(target.base_url))
        for path in ("/api/billing", "/api/%62illing", "/safe/../api/billing", "/safe//api/billing"):
            with pytest.raises(PolicyBlocked):
                policy.check_url(target.base_url + path)


def test_explicit_ip_networks_are_a_strict_allowlist() -> None:
    policy = PolicyEnforcer(EngagementPolicy(
        engagement_id="ip-scope",
        allowed_origins=("https://example.test",),
        allowed_personas=("tester",),
        allowed_actions=("read",),
        allowed_ip_networks=("203.0.113.0/24",),
    ))
    import ipaddress

    assert policy._ip_allowed(ipaddress.ip_address("203.0.113.7"))
    assert not policy._ip_allowed(ipaddress.ip_address("8.8.8.8"))
    assert not policy._ip_allowed(ipaddress.ip_address("169.254.169.254"))


def test_ticket_persona_cannot_use_another_local_users_login_or_token() -> None:
    with start_test_server() as target:
        base = target.base_url
        policy = PolicyEnforcer(EngagementPolicy(
            engagement_id="persona-bound",
            allowed_origins=(base,),
            allowed_personas=("alice", "bob"),
            allowed_actions=("login", "read"),
            allowed_ip_networks=("127.0.0.1/32",),
            max_requests=10,
            allow_mutations=True,
        ))
        bob = MissionTicket(
            engagement_id="persona-bound", target_url=base + "/api/projects/project-a",
            persona="bob", hypothesis="identity binding", permitted_tools=("http",),
            permitted_actions=("login", "read"), expected_evidence=("raw_http",),
            success_criterion="other persona blocked", stop_criterion="control mismatch",
            request_budget=10,
            request_allowlist=(("POST", base + "/login"), ("GET", base + "/api/projects/project-a")),
        )
        client = HttpExecutor(policy)
        with pytest.raises(PolicyBlocked, match="Login identity differs"):
            client.request(
                bob, method="POST", url=base + "/login", action="login",
                headers={"Content-Type": "application/json"},
                body=json.dumps({"username": "alice", "password": target.credentials.alice_password}).encode(),
            )
        alice = MissionTicket(
            engagement_id="persona-bound", target_url=base + "/api/projects/project-a",
            persona="alice", hypothesis="owner baseline", permitted_tools=("http",),
            permitted_actions=("login", "read"), expected_evidence=("raw_http",),
            success_criterion="owner read", stop_criterion="control mismatch", request_budget=10,
            request_allowlist=(("POST", base + "/login"), ("GET", base + "/api/projects/project-a")),
        )
        login = client.request(
            alice, method="POST", url=base + "/login", action="login",
            headers={"Content-Type": "application/json"},
            body=json.dumps({"username": "alice", "password": target.credentials.alice_password}).encode(),
        )
        alice_token = json.loads(login.response_body)["access_token"]
        bob_login = client.request(
            bob, method="POST", url=base + "/login", action="login",
            headers={"Content-Type": "application/json"},
            body=json.dumps({"username": "bob", "password": target.credentials.bob_password}).encode(),
        )
        bob_token = json.loads(bob_login.response_body)["access_token"]
        with pytest.raises(PolicyBlocked, match="not bound to ticket persona"):
            client.request(
                bob, method="GET", url=base + "/api/projects/project-a", action="read",
                headers={"Authorization": f"Bearer {alice_token}"},
            )
        with pytest.raises(PolicyBlocked, match="Duplicate case-insensitive"):
            client.request(
                bob, method="GET", url=base + "/api/projects/project-a", action="read",
                headers={"Authorization": f"Bearer {alice_token}", "authorization": f"Bearer {bob_token}"},
            )


def test_http_tool_permission_is_enforced_at_invocation() -> None:
    with start_test_server() as target:
        policy = PolicyEnforcer(EngagementPolicy(
            engagement_id="tool-scope", allowed_origins=(target.base_url,),
            allowed_personas=("tester",), allowed_actions=("read",),
            allowed_ip_networks=("127.0.0.1/32",),
        ))
        mission = MissionTicket(
            engagement_id="tool-scope", target_url=target.base_url + "/health",
            persona="tester", hypothesis="tool boundary", permitted_tools=("headless_chrome",),
            permitted_actions=("read",), expected_evidence=("raw_http",),
            success_criterion="blocked", stop_criterion="tool mismatch", request_budget=1,
        )
        with pytest.raises(PolicyBlocked, match="HTTP executor is not permitted"):
            HttpExecutor(policy).request(mission, method="GET", url=target.base_url + "/health", action="read")


def test_model_only_ticket_has_no_implicit_http_request() -> None:
    with start_test_server() as target:
        policy = PolicyEnforcer(EngagementPolicy(
            engagement_id="model-only", allowed_origins=(target.base_url,),
            allowed_personas=("tester",), allowed_actions=("reason",),
            allowed_ip_networks=("127.0.0.1/32",),
        ))
        mission = MissionTicket(
            engagement_id="model-only", target_url=target.base_url + "/health",
            persona="tester", hypothesis="read local summary",
            permitted_tools=("routerhub_chat",), permitted_actions=("reason",),
            expected_evidence=("synthetic summary",),
            success_criterion="bounded proposal", stop_criterion="no admissible proposal",
            request_budget=1,
        )
        with pytest.raises(PolicyBlocked, match="Model-only ticket cannot issue HTTP"):
            policy.check_request(mission, mission.target_url, "GET", "reason")
