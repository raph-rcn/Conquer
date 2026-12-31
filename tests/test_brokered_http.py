from __future__ import annotations

from dataclasses import replace
from datetime import datetime, timedelta, timezone
import hashlib
import json
from urllib.request import Request, urlopen

import pytest

from swarm_harness.brokered_http import BrokeredAuthenticationError, BrokeredHttpAdapter
from swarm_harness.client_target import LocalBrowserTarget, start_browser_target
from swarm_harness.contracts import EngagementPolicy, MissionTicket
from swarm_harness.egress_proxy import EgressLimits, start_egress_proxy
from swarm_harness.http_executor import HttpExecutor
from swarm_harness.local_target import start_test_server
from swarm_harness.persona_sessions import PersonaSessionBroker, SessionError, SessionExpired, SessionKey
from swarm_harness.policy import PolicyBlocked, PolicyEnforcer
from swarm_harness.proxied_http import ProxiedHttpExecutor


def policy_for(base: str) -> EngagementPolicy:
    return EngagementPolicy(
        engagement_id="brokered-local", allowed_origins=(base,),
        allowed_personas=("alice", "bob"),
        allowed_actions=("authenticate", "read"),
        allowed_ip_networks=("127.0.0.1/32",),
        max_requests=20, allow_mutations=True,
    )


def ticket_for(base: str, persona: str) -> MissionTicket:
    return MissionTicket(
        engagement_id="brokered-local", target_url=base + "/api/me",
        persona=persona, hypothesis="brokered authenticated workflow",
        permitted_tools=("http_executor",), permitted_actions=("authenticate", "read"),
        expected_evidence=("login", "identity", "raw_http"),
        success_criterion="exact persona and tenant read-back",
        stop_criterion="identity or policy disagreement",
        request_budget=12,
        request_allowlist=(
            ("POST", base + "/login"),
            ("GET", base + "/api/me"),
            ("GET", base + "/api/projects/project-a"),
            ("GET", base + "/api/projects/project-b"),
            ("GET", base + "/api/projects/project-a/vulnerable"),
        ),
    )


def authenticate(adapter: BrokeredHttpAdapter, ticket: MissionTicket, password: str, tenant: str):
    base = ticket.target_url.removesuffix("/api/me")
    return adapter.authenticate(
        ticket, session_id="session-" + ticket.persona,
        expected_tenant=tenant, password=password,
        login_url=base + "/login", identity_url=base + "/api/me",
    )


def test_real_local_login_identity_and_scoped_brokered_requests() -> None:
    with start_test_server() as target:
        adapter = BrokeredHttpAdapter(policy_for(target.base_url))
        bob_ticket = ticket_for(target.base_url, "bob")
        login = authenticate(adapter, bob_ticket, target.credentials.bob_password, "tenant-b")

        assert login.status.identity_verified
        assert [exchange.status for exchange in login.exchanges] == [200, 200]
        assert json.loads(login.identity_exchange.response_body) == {"user": "bob", "tenant": "tenant-b"}
        assert hashlib.sha256(login.identity_exchange.artifact_bytes()).hexdigest()
        assert target.credentials.bob_password not in repr(login)

        own = adapter.request(
            login.key, bob_ticket, method="GET", url=target.base_url + "/api/projects/project-b",
            action="read",
        )
        protected = adapter.request(
            login.key, bob_ticket, method="GET", url=target.base_url + "/api/projects/project-a",
            action="read",
        )
        candidate = adapter.request(
            login.key, bob_ticket, method="GET", url=target.base_url + "/api/projects/project-a/vulnerable",
            action="read",
        )
        assert (own.status, protected.status, candidate.status) == (200, 403, 200)
        assert json.loads(own.response_body)["owner"] == "bob"
        assert json.loads(candidate.response_body)["secret"] == target.state.alice_canary
        assert dict(candidate.request_headers)["Authorization"].startswith("Bearer ")
        adapter.close_session(login.key)
        with pytest.raises(SessionError, match="Unknown"):
            adapter.request(login.key, bob_ticket, method="GET", url=target.base_url + "/api/me", action="read")


def test_forged_auth_headers_and_cross_persona_ticket_are_blocked_before_http() -> None:
    with start_test_server() as target:
        reserved: list[str] = []

        def reserve(_ticket: MissionTicket, _method: str, url: str, _action: str) -> None:
            reserved.append(url)

        adapter = BrokeredHttpAdapter(policy_for(target.base_url), reserve_request=reserve)
        alice_ticket = ticket_for(target.base_url, "alice")
        bob_ticket = ticket_for(target.base_url, "bob")
        alice = authenticate(adapter, alice_ticket, target.credentials.alice_password, "tenant-a")
        bob = authenticate(adapter, bob_ticket, target.credentials.bob_password, "tenant-b")
        before = len(reserved)
        alice_token = json.loads(alice.login_exchange.response_body)["access_token"]

        with pytest.raises(SessionError, match="persona"):
            adapter.request(alice.key, bob_ticket, method="GET", url=target.base_url + "/api/me", action="read")
        with pytest.raises(SessionError, match="canonical ticket"):
            adapter.request(
                bob.key, replace(bob_ticket, ticket_id="different-bob-ticket"),
                method="GET", url=target.base_url + "/api/me", action="read",
            )
        with pytest.raises(SessionError, match="canonical ticket"):
            adapter.request(
                bob.key, replace(bob_ticket, request_budget=20),
                method="GET", url=target.base_url + "/api/me", action="read",
            )
        with pytest.raises(SessionError, match="Caller cannot supply"):
            adapter.request(
                bob.key, bob_ticket, method="GET", url=target.base_url + "/api/me", action="read",
                headers={"aUtHoRiZaTiOn": "Bearer " + alice_token},
            )
        with pytest.raises(SessionError, match="Caller cannot supply"):
            adapter.request(
                bob.key, bob_ticket, method="GET", url=target.base_url + "/api/me", action="read",
                headers={"cOoKiE": "sid=alice"},
            )
        with pytest.raises(SessionError, match="Duplicate"):
            adapter.request(
                bob.key, bob_ticket, method="GET", url=target.base_url + "/api/me", action="read",
                headers={"X-Probe": "a", "x-probe": "b"},
            )
        assert len(reserved) == before
        me = adapter.request(bob.key, bob_ticket, method="GET", url=target.base_url + "/api/me", action="read")
        assert json.loads(me.response_body) == {"user": "bob", "tenant": "tenant-b"}
        assert len(reserved) == before + 1


def test_failed_login_or_wrong_tenant_closes_session_and_preserves_exchange() -> None:
    with start_test_server() as target:
        adapter = BrokeredHttpAdapter(policy_for(target.base_url))
        bob_ticket = ticket_for(target.base_url, "bob")
        with pytest.raises(BrokeredAuthenticationError) as wrong_password:
            authenticate(adapter, bob_ticket, "wrong-controlled-password", "tenant-b")
        assert len(wrong_password.value.exchanges) == 1
        assert wrong_password.value.exchanges[0].status == 401
        with pytest.raises(SessionError, match="Unknown"):
            adapter.broker.status(SessionKey("brokered-local", "bob", "session-bob"))

        with pytest.raises(BrokeredAuthenticationError) as wrong_tenant:
            authenticate(adapter, bob_ticket, target.credentials.bob_password, "tenant-a")
        assert len(wrong_tenant.value.exchanges) == 1
        assert wrong_tenant.value.exchanges[0].status == 200
        with pytest.raises(SessionError, match="Unknown"):
            adapter.broker.status(SessionKey("brokered-local", "bob", "session-bob"))


def test_broker_expiry_blocks_requests_without_reaching_transport() -> None:
    with start_test_server() as target:
        current = [datetime.now(timezone.utc)]
        broker = PersonaSessionBroker(clock=lambda: current[0])
        reserved: list[str] = []
        adapter = BrokeredHttpAdapter(
            policy_for(target.base_url), broker,
            reserve_request=lambda _ticket, _method, url, _action: reserved.append(url),
        )
        bob_ticket = ticket_for(target.base_url, "bob")
        login = adapter.authenticate(
            bob_ticket, session_id="expiry-session", expected_tenant="tenant-b",
            password=target.credentials.bob_password,
            login_url=target.base_url + "/login", identity_url=target.base_url + "/api/me",
            token_lifetime=timedelta(seconds=30),
        )
        before = len(reserved)
        current[0] += timedelta(seconds=31)
        with pytest.raises(SessionExpired):
            adapter.request(login.key, bob_ticket, method="GET", url=target.base_url + "/api/me", action="read")
        assert len(reserved) == before


def test_identity_and_login_must_share_an_origin() -> None:
    with start_test_server() as target:
        adapter = BrokeredHttpAdapter(policy_for(target.base_url))
        with pytest.raises(SessionError, match="origins differ"):
            adapter.authenticate(
                ticket_for(target.base_url, "bob"),
                session_id="wrong-origin", expected_tenant="tenant-b",
                password=target.credentials.bob_password,
                login_url=target.base_url + "/login", identity_url="http://127.0.0.1:9/api/me",
            )


def test_separate_sessions_share_in_process_engagement_request_cap() -> None:
    with start_test_server() as target:
        policy = replace(policy_for(target.base_url), max_requests=3)
        adapter = BrokeredHttpAdapter(policy)
        alice_ticket = replace(ticket_for(target.base_url, "alice"), request_budget=3)
        bob_ticket = replace(ticket_for(target.base_url, "bob"), request_budget=3)
        alice = authenticate(adapter, alice_ticket, target.credentials.alice_password, "tenant-a")
        assert alice.status.identity_verified
        with pytest.raises(BrokeredAuthenticationError) as second:
            authenticate(adapter, bob_ticket, target.credentials.bob_password, "tenant-b")
        assert len(second.value.exchanges) == 1
        assert second.value.exchanges[0].status == 200
        with pytest.raises(SessionError, match="Unknown"):
            adapter.broker.status(SessionKey("brokered-local", "bob", "session-bob"))


def _browser_cookie(target: LocalBrowserTarget, persona: str, password: str) -> str:
    body = json.dumps({"username": persona, "password": password}).encode()
    request = Request(
        target.base_url + "/login", data=body,
        headers={"Content-Type": "application/json"}, method="POST",
    )
    with urlopen(request, timeout=5) as response:
        assert response.status == 200
        return response.headers["Set-Cookie"].split(";", 1)[0].split("=", 1)[1]


def _cookie_policy(base: str) -> EngagementPolicy:
    return EngagementPolicy(
        engagement_id="cookie-local", allowed_origins=(base,),
        allowed_personas=("alice", "bob"), allowed_actions=("read",),
        allowed_ip_networks=("127.0.0.1/32",), max_requests=12,
    )


def _cookie_ticket(base: str, persona: str) -> MissionTicket:
    return MissionTicket(
        engagement_id="cookie-local", target_url=base + "/api/me", persona=persona,
        hypothesis="bind a supplied cookie to a captured persona identity",
        permitted_tools=("http_executor", "proxied_http"), permitted_actions=("read",),
        expected_evidence=("identity exchange", "inbox exchange"),
        success_criterion="exact user and tenant read-back with the same cookie",
        stop_criterion="identity or authentication control disagreement", request_budget=4,
        request_allowlist=(("GET", base + "/api/me"), ("GET", base + "/inbox/safe")),
    )


@pytest.mark.parametrize("via_proxy", [False, True])
def test_operator_supplied_cookie_requires_identity_proof_and_binds_requests(via_proxy: bool) -> None:
    with start_browser_target() as target:
        bob_cookie = _browser_cookie(target, "bob", target.credentials.bob_password)
        policy = _cookie_policy(target.base_url)
        ticket = _cookie_ticket(target.base_url, "bob")
        reservations: list[str] = []
        if via_proxy:
            proxy_context = start_egress_proxy(policy)
        else:
            from contextlib import nullcontext
            proxy_context = nullcontext(None)
        with proxy_context as proxy:
            factory = None if not via_proxy else (
                lambda enforcer, reserve, guard: ProxiedHttpExecutor(
                    enforcer, proxy, reserve_request=reserve, auth_guard=guard,
                )
            )
            adapter = BrokeredHttpAdapter(
                policy, reserve_request=lambda _t, _m, url, _a: reservations.append(url),
                executor_factory=factory,
            )
            session = adapter.adopt_session(
                ticket, session_id="bob-cookie", expected_tenant="tenant-b",
                identity_url=target.base_url + "/api/me", cookies={"session": bob_cookie},
            )
            assert session.status.identity_verified
            assert json.loads(session.identity_exchange.response_body) == {"user": "bob", "tenant": "tenant-b"}
            inbox = adapter.request(
                session.key, ticket, method="GET", url=target.base_url + "/inbox/safe",
                action="read",
            )
            assert inbox.status == 200 and b'data-user="bob"' in inbox.response_body
            assert dict(inbox.request_headers)["Cookie"] == "session=" + bob_cookie
            assert reservations == [target.base_url + "/api/me", target.base_url + "/inbox/safe"]
            before = len(reservations)
            with pytest.raises(SessionError, match="Caller cannot supply"):
                adapter.request(
                    session.key, ticket, method="GET", url=target.base_url + "/inbox/safe",
                    action="read", headers={"Cookie": "session=forged"},
                )
            assert len(reservations) == before


def test_wrong_tenant_or_reused_cookie_cannot_become_a_second_persona() -> None:
    with start_browser_target() as target:
        cookie = _browser_cookie(target, "bob", target.credentials.bob_password)
        adapter = BrokeredHttpAdapter(_cookie_policy(target.base_url))
        bob = _cookie_ticket(target.base_url, "bob")
        alice = _cookie_ticket(target.base_url, "alice")
        with pytest.raises(BrokeredAuthenticationError) as wrong:
            adapter.adopt_session(
                bob, session_id="wrong-tenant", expected_tenant="tenant-a",
                identity_url=target.base_url + "/api/me", cookies={"session": cookie},
            )
        assert len(wrong.value.exchanges) == 1
        assert wrong.value.exchanges[0].status == 200
        with pytest.raises(SessionError, match="Unknown"):
            adapter.broker.status(SessionKey("cookie-local", "bob", "wrong-tenant"))

        accepted = adapter.adopt_session(
            bob, session_id="bob", expected_tenant="tenant-b",
            identity_url=target.base_url + "/api/me", cookies={"session": cookie},
        )
        assert accepted.status.identity_verified
        before = len(target.state.traffic)
        with pytest.raises(BrokeredAuthenticationError, match="CredentialCollision"):
            adapter.adopt_session(
                alice, session_id="alice", expected_tenant="tenant-a",
                identity_url=target.base_url + "/api/me", cookies={"session": cookie},
            )
        assert len(target.state.traffic) == before


def test_supplied_bearer_is_identity_bound_before_protected_read() -> None:
    with start_browser_target() as target:
        login = Request(
            target.base_url + "/login",
            data=json.dumps({"username": "bob", "password": target.credentials.bob_password}).encode(),
            headers={"Content-Type": "application/json"}, method="POST",
        )
        with urlopen(login, timeout=5) as response:
            token = json.load(response)["access_token"]
        adapter = BrokeredHttpAdapter(_cookie_policy(target.base_url))
        ticket = _cookie_ticket(target.base_url, "bob")
        ready = adapter.adopt_session(
            ticket, session_id="supplied-bearer", expected_tenant="tenant-b",
            identity_url=target.base_url + "/api/me", bearer_token=token,
        )
        assert ready.status.identity_verified
        inbox = adapter.request(
            ready.key, ticket, method="GET", url=target.base_url + "/inbox/safe",
            action="read",
        )
        assert inbox.status == 200 and b'data-user="bob"' in inbox.response_body
        assert dict(inbox.request_headers)["Authorization"] == "Bearer " + token
        assert not any(name.lower() == "cookie" for name, _ in inbox.request_headers)
        assert token not in repr(ready)


def test_unbrokered_executor_still_rejects_caller_cookie() -> None:
    with start_browser_target() as target:
        ticket = _cookie_ticket(target.base_url, "bob")
        with pytest.raises(PolicyBlocked, match="Cookie sessions need"):
            HttpExecutor(PolicyEnforcer(_cookie_policy(target.base_url))).request(
                ticket, method="GET", url=target.base_url + "/api/me", action="read",
                headers={"Cookie": "session=forged"},
            )


def test_cookie_and_broker_owned_csrf_complete_a_real_mutation_control() -> None:
    with start_browser_target() as target:
        target.state.require_csrf_for_messages = True
        body = json.dumps({"username": "bob", "password": target.credentials.bob_password}).encode()
        request = Request(
            target.base_url + "/login", data=body,
            headers={"Content-Type": "application/json"}, method="POST",
        )
        with urlopen(request, timeout=5) as response:
            cookie = response.headers["Set-Cookie"].split(";", 1)[0].split("=", 1)[1]
            csrf = json.load(response)["csrf_token"]
        policy = EngagementPolicy(
            engagement_id="cookie-csrf", allowed_origins=(target.base_url,),
            allowed_personas=("bob",), allowed_actions=("read", "send_message"),
            allowed_ip_networks=("127.0.0.1/32",), max_requests=10,
            allow_mutations=True,
        )
        url = target.base_url + "/api/messages"
        ticket = MissionTicket(
            engagement_id="cookie-csrf", target_url=url, persona="bob",
            hypothesis="cookie session mutation requires the captured CSRF header",
            permitted_tools=("http_executor",), permitted_actions=("read", "send_message"),
            expected_evidence=("identity", "CSRF control", "message state"),
            success_criterion="exact CSRF permits only the authenticated mutation",
            stop_criterion="identity or CSRF control disagrees", request_budget=4,
            request_allowlist=(("GET", target.base_url + "/api/me"), ("POST", url)),
        )
        payload = json.dumps({"recipient": "alice", "body": "controlled benign message"}).encode()
        adapter = BrokeredHttpAdapter(policy)
        no_csrf = adapter.adopt_session(
            ticket, session_id="missing-csrf", expected_tenant="tenant-b",
            identity_url=target.base_url + "/api/me", cookies={"session": cookie},
        )
        denied = adapter.request(
            no_csrf.key, ticket, method="POST", url=url, action="send_message",
            headers={"Content-Type": "application/json"}, body=payload,
        )
        assert denied.status == 403 and target.state.messages == {}
        adapter.close_session(no_csrf.key)

        ready = adapter.adopt_session(
            ticket, session_id="with-csrf", expected_tenant="tenant-b",
            identity_url=target.base_url + "/api/me", cookies={"session": cookie},
            csrf_header="X-CSRF-Token", csrf_token=csrf,
        )
        before = len(target.state.traffic)
        with pytest.raises(SessionError, match="Caller cannot override"):
            adapter.request(
                ready.key, ticket, method="POST", url=url, action="send_message",
                headers={"Content-Type": "application/json", "x-csrf-token": "forged"},
                body=payload,
            )
        assert len(target.state.traffic) == before
        accepted = adapter.request(
            ready.key, ticket, method="POST", url=url, action="send_message",
            headers={"Content-Type": "application/json"}, body=payload,
        )
        assert accepted.status == 201
        message_id = json.loads(accepted.response_body)["id"]
        assert target.state.messages[message_id]["body"] == "controlled benign message"
        assert dict(accepted.request_headers)["X-CSRF-Token"] == csrf
        assert target.state.remove_message("bob", message_id)
        assert target.state.messages == {}


def test_cookie_csrf_mutation_is_bounded_by_scope_relay() -> None:
    with start_browser_target() as target:
        target.state.require_csrf_for_messages = True
        login = Request(
            target.base_url + "/login",
            data=json.dumps({"username": "bob", "password": target.credentials.bob_password}).encode(),
            headers={"Content-Type": "application/json"}, method="POST",
        )
        with urlopen(login, timeout=5) as response:
            cookie = response.headers["Set-Cookie"].split(";", 1)[0].split("=", 1)[1]
            csrf = json.load(response)["csrf_token"]
        policy = EngagementPolicy(
            engagement_id="cookie-relay", allowed_origins=(target.base_url,),
            allowed_personas=("bob",), allowed_actions=("read", "send_message"),
            allowed_ip_networks=("127.0.0.1/32",), max_requests=4,
            allow_mutations=True,
        )
        message_url = target.base_url + "/api/messages"
        ticket = MissionTicket(
            engagement_id=policy.engagement_id, target_url=message_url, persona="bob",
            hypothesis="scoped cookie and CSRF relay mutation",
            permitted_tools=("proxied_http",), permitted_actions=("read", "send_message"),
            expected_evidence=("identity", "message state"),
            success_criterion="same cookie and CSRF permit one exact message",
            stop_criterion="relay, identity, or state disagreement", request_budget=2,
            request_allowlist=(("GET", target.base_url + "/api/me"), ("POST", message_url)),
        )
        limits = EgressLimits(allowed_methods=("GET", "POST"), max_requests=2)
        with start_egress_proxy(policy, limits=limits) as proxy:
            adapter = BrokeredHttpAdapter(
                policy, reserve_request=lambda _t, _m, _u, _a: None,
                executor_factory=lambda enforcer, reserve, guard: ProxiedHttpExecutor(
                    enforcer, proxy, reserve_request=reserve, auth_guard=guard,
                ),
            )
            adopted = adapter.adopt_session(
                ticket, session_id="relay-cookie", expected_tenant="tenant-b",
                identity_url=target.base_url + "/api/me", cookies={"session": cookie},
                csrf_header="X-CSRF-Token", csrf_token=csrf,
            )
            created = adapter.request(
                adopted.key, ticket, method="POST", url=message_url,
                action="send_message", headers={"Content-Type": "application/json"},
                body=json.dumps({"recipient": "alice", "body": "relay controlled"}).encode(),
            )
            assert created.status == 201
            message_id = json.loads(created.response_body)["id"]
            assert target.state.messages[message_id]["body"] == "relay controlled"
            assert proxy.request_count == 2
            assert all(decision.reason == "FORWARDED" for decision in proxy.decisions)
            assert target.state.remove_message("bob", message_id)
            assert target.state.messages == {}


def test_fixture_cookie_acquisition_identity_csrf_control_and_cleanup() -> None:
    with start_browser_target() as target:
        target.state.require_csrf_for_messages = True
        base = target.base_url
        policy = EngagementPolicy(
            engagement_id="cookie-acquire", allowed_origins=(base,),
            allowed_personas=("alice", "bob"),
            allowed_actions=("authenticate", "read", "send_message", "cleanup"),
            allowed_ip_networks=("127.0.0.1/32",),
            max_requests=12, allow_mutations=True,
        )

        def ticket(persona: str, *, cleanup_url: str | None = None) -> MissionTicket:
            allowlist = [("GET", base + "/api/me")]
            actions = ("read", "cleanup") if cleanup_url else (
                "authenticate", "read", "send_message",
            )
            if cleanup_url:
                allowlist.append(("DELETE", cleanup_url))
            else:
                allowlist.extend((("POST", base + "/login"), ("POST", base + "/api/messages")))
            return MissionTicket(
                engagement_id=policy.engagement_id, target_url=base + "/api/me",
                persona=persona, hypothesis="controlled cookie login and message action",
                permitted_tools=("http_executor",), permitted_actions=actions,
                expected_evidence=("login", "identity", "CSRF control", "cleanup"),
                success_criterion="exact identity and controlled message state",
                stop_criterion="session, CSRF, or cleanup disagreement",
                request_budget=6, request_allowlist=tuple(allowlist),
            )

        adapter = BrokeredHttpAdapter(policy)
        bob_ticket = ticket("bob")
        bob = adapter.authenticate_cookie_fixture(
            bob_ticket, session_id="bob-fresh", expected_tenant="tenant-b",
            password=target.credentials.bob_password,
            login_url=base + "/login", identity_url=base + "/api/me",
        )
        assert bob.status.identity_verified
        assert [exchange.status for exchange in bob.exchanges] == [200, 200]
        assert json.loads(bob.identity_exchange.response_body) == {"user": "bob", "tenant": "tenant-b"}
        assert not any(name.lower() == "authorization" for name, _ in bob.identity_exchange.request_headers)
        cookie_header = dict(bob.identity_exchange.request_headers)["Cookie"]
        assert cookie_header.startswith("session=")
        assert target.credentials.bob_password not in repr(bob)

        alice_ticket = ticket("alice")
        alice = adapter.authenticate_cookie_fixture(
            alice_ticket, session_id="alice-fresh", expected_tenant="tenant-a",
            password=target.credentials.alice_password,
            login_url=base + "/login", identity_url=base + "/api/me",
        )
        assert alice.status.identity_verified
        assert dict(alice.identity_exchange.request_headers)["Cookie"] != cookie_header
        adapter.close_session(alice.key)

        no_csrf = adapter.adopt_session(
            bob_ticket, session_id="bob-no-csrf", expected_tenant="tenant-b",
            identity_url=base + "/api/me", cookies={"session": cookie_header.split("=", 1)[1]},
        )
        message_url = base + "/api/messages"
        payload = json.dumps({"recipient": "alice", "body": "controlled workflow marker"}).encode()
        denied = adapter.request(
            no_csrf.key, bob_ticket, method="POST", url=message_url,
            action="send_message", headers={"Content-Type": "application/json"}, body=payload,
        )
        assert denied.status == 403 and target.state.messages == {}
        adapter.close_session(no_csrf.key)

        created = adapter.request(
            bob.key, bob_ticket, method="POST", url=message_url,
            action="send_message", headers={"Content-Type": "application/json"}, body=payload,
        )
        assert created.status == 201
        message_id = json.loads(created.response_body)["id"]
        assert target.state.messages[message_id]["body"] == "controlled workflow marker"
        assert dict(created.request_headers)["X-CSRF-Token"] == json.loads(
            bob.login_exchange.response_body
        )["csrf_token"]
        adapter.close_session(bob.key)

        cleanup_url = base + "/api/messages/" + message_id
        cleanup_ticket = ticket("bob", cleanup_url=cleanup_url)
        no_cleanup_csrf = adapter.adopt_session(
            cleanup_ticket, session_id="bob-cleanup-no-csrf", expected_tenant="tenant-b",
            identity_url=base + "/api/me", cookies={"session": cookie_header.split("=", 1)[1]},
        )
        denied_cleanup = adapter.request(
            no_cleanup_csrf.key, cleanup_ticket,
            method="DELETE", url=cleanup_url, action="cleanup",
        )
        assert denied_cleanup.status == 403 and message_id in target.state.messages
        adapter.close_session(no_cleanup_csrf.key)
        cleanup = adapter.adopt_session(
            cleanup_ticket, session_id="bob-cleanup", expected_tenant="tenant-b",
            identity_url=base + "/api/me", cookies={"session": cookie_header.split("=", 1)[1]},
            csrf_header="X-CSRF-Token",
            csrf_token=json.loads(bob.login_exchange.response_body)["csrf_token"],
        )
        removed = adapter.request(
            cleanup.key, cleanup_ticket, method="DELETE", url=cleanup_url, action="cleanup",
        )
        assert removed.status == 200 and json.loads(removed.response_body) == {"deleted": message_id}
        assert message_id not in target.state.messages
        adapter.close_session(cleanup.key)


def test_fixture_cookie_acquisition_blocks_wrong_login_or_ticket_before_effect() -> None:
    with start_browser_target() as target:
        target.state.require_csrf_for_messages = True
        base = target.base_url
        policy = EngagementPolicy(
            engagement_id="cookie-acquire-negative", allowed_origins=(base,),
            allowed_personas=("bob",), allowed_actions=("authenticate", "read"),
            allowed_ip_networks=("127.0.0.1/32",), max_requests=4,
            allow_mutations=True,
        )
        ticket = MissionTicket(
            engagement_id=policy.engagement_id, target_url=base + "/api/me",
            persona="bob", hypothesis="controlled cookie acquisition negative",
            permitted_tools=("http_executor",), permitted_actions=("authenticate", "read"),
            expected_evidence=("login", "identity"),
            success_criterion="fresh Bob and tenant-b readback",
            stop_criterion="login or identity disagreement", request_budget=3,
            request_allowlist=(("POST", base + "/login"), ("GET", base + "/api/me")),
        )
        adapter = BrokeredHttpAdapter(policy)
        before = len(target.state.traffic)
        with pytest.raises(PolicyBlocked, match="Request is not permitted"):
            adapter.authenticate_cookie_fixture(
                replace(ticket, request_allowlist=(("GET", base + "/api/me"),)),
                session_id="missing-login", expected_tenant="tenant-b",
                password=target.credentials.bob_password,
                login_url=base + "/login", identity_url=base + "/api/me",
            )
        assert len(target.state.traffic) == before
        with pytest.raises(BrokeredAuthenticationError) as bad_password:
            adapter.authenticate_cookie_fixture(
                ticket, session_id="bad-password", expected_tenant="tenant-b",
                password="wrong-controlled-password",
                login_url=base + "/login", identity_url=base + "/api/me",
            )
        assert len(bad_password.value.exchanges) == 1
        assert bad_password.value.exchanges[0].status == 401
        with pytest.raises(SessionError, match="Unknown"):
            adapter.broker.status(SessionKey(policy.engagement_id, "bob", "bad-password"))
        with pytest.raises(BrokeredAuthenticationError) as wrong_tenant:
            adapter.authenticate_cookie_fixture(
                ticket, session_id="wrong-tenant", expected_tenant="tenant-a",
                password=target.credentials.bob_password,
                login_url=base + "/login", identity_url=base + "/api/me",
            )
        assert [exchange.status for exchange in wrong_tenant.value.exchanges] == [200, 200]
        assert target.state.messages == {}


def test_fixture_cookie_acquisition_uses_scope_relay_and_request_reservations() -> None:
    with start_browser_target() as target:
        target.state.require_csrf_for_messages = True
        base = target.base_url
        policy = EngagementPolicy(
            engagement_id="cookie-acquire-relay", allowed_origins=(base,),
            allowed_personas=("bob",),
            allowed_actions=("authenticate", "read", "send_message"),
            allowed_ip_networks=("127.0.0.1/32",),
            max_requests=3, allow_mutations=True,
        )
        ticket = MissionTicket(
            engagement_id=policy.engagement_id, target_url=base + "/api/me",
            persona="bob", hypothesis="relay cookie login and identity",
            permitted_tools=("proxied_http",),
            permitted_actions=("authenticate", "read", "send_message"),
            expected_evidence=("login", "identity", "CSRF mutation"),
            success_criterion="exact cookie identity and scoped mutation",
            stop_criterion="relay, identity, or CSRF disagreement",
            request_budget=3,
            request_allowlist=(
                ("POST", base + "/login"), ("GET", base + "/api/me"),
                ("POST", base + "/api/messages"),
            ),
        )
        reservations: list[tuple[str, str, str]] = []
        with start_egress_proxy(
            policy, limits=EgressLimits(allowed_methods=("GET", "POST"), max_requests=3),
        ) as proxy:
            adapter = BrokeredHttpAdapter(
                policy,
                reserve_request=lambda _t, method, url, action: reservations.append((method, url, action)),
                executor_factory=lambda enforcer, reserve, guard: ProxiedHttpExecutor(
                    enforcer, proxy, reserve_request=reserve, auth_guard=guard,
                ),
            )
            login = adapter.authenticate_cookie_fixture(
                ticket, session_id="relay-bob", expected_tenant="tenant-b",
                password=target.credentials.bob_password,
                login_url=base + "/login", identity_url=base + "/api/me",
            )
            assert login.status.identity_verified
            created = adapter.request(
                login.key, ticket, method="POST", url=base + "/api/messages",
                action="send_message", headers={"Content-Type": "application/json"},
                body=json.dumps({"recipient": "alice", "body": "relay acquisition marker"}).encode(),
            )
            assert created.status == 201
            message_id = json.loads(created.response_body)["id"]
            assert target.state.messages[message_id]["body"] == "relay acquisition marker"
            assert proxy.request_count == 3
            assert reservations == [
                ("POST", base + "/login", "authenticate"),
                ("GET", base + "/api/me", "read"),
                ("POST", base + "/api/messages", "send_message"),
            ]
            assert target.state.remove_message("bob", message_id)
            assert target.state.messages == {}
