from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
import json

import pytest

from swarm_harness.http_executor import CapturedExchange
from swarm_harness.persona_sessions import (
    CredentialCollision, PersonaSessionBroker, SessionError, SessionExpired,
    SessionKey, SessionNotReady, SessionSpec,
)


NOW = datetime(2026, 1, 1, tzinfo=timezone.utc)
IDENTITY_URL = "https://example.test/api/me"


def open_session(
    broker: PersonaSessionBroker, persona: str, tenant: str, *,
    engagement: str = "engagement-1", session_id: str | None = None,
) -> SessionKey:
    key = SessionKey(engagement, persona, session_id or f"session-{persona}")
    broker.open_session(SessionSpec(key, tenant, IDENTITY_URL))
    return key


def identity_exchange(
    broker: PersonaSessionBroker, key: SessionKey, *, user: str | None = None,
    tenant: str, headers: tuple[tuple[str, str], ...] | None = None,
    url: str = IDENTITY_URL, status: int = 200,
) -> CapturedExchange:
    if headers is None:
        headers = tuple(broker.identity_headers(key, url=IDENTITY_URL).items())
    return CapturedExchange(
        method="GET", url=url, request_headers=headers, request_body=b"",
        status=status, response_headers=(("Content-Type", "application/json"),),
        response_body=json.dumps({"user": user or key.persona_id, "tenant": tenant}).encode(),
        pinned_ip="203.0.113.1",
    )


def test_bearer_context_requires_exact_identity_and_origin() -> None:
    broker = PersonaSessionBroker(clock=lambda: NOW)
    alice = open_session(broker, "alice", "tenant-a")
    bob = open_session(broker, "bob", "tenant-b")
    broker.set_bearer(alice, "alice-token", expires_at=NOW + timedelta(hours=1))
    broker.set_bearer(bob, "bob-token", expires_at=NOW + timedelta(hours=1))

    with pytest.raises(SessionNotReady):
        broker.headers_for(bob, url="https://example.test/api/projects")
    with pytest.raises(SessionError, match="identity URL"):
        broker.identity_headers(bob, url="https://example.test/api/projects")

    alice_status = broker.confirm_identity(alice, identity_exchange(broker, alice, tenant="tenant-a"))
    bob_status = broker.confirm_identity(bob, identity_exchange(broker, bob, tenant="tenant-b"))
    assert alice_status.identity_verified and bob_status.identity_verified
    assert alice_status.identity_evidence_sha256 is not None
    assert broker.headers_for(alice, url="https://example.test/api/projects") == {
        "Authorization": "Bearer alice-token"
    }
    assert broker.headers_for(bob, url="https://example.test/api/projects") == {
        "Authorization": "Bearer bob-token"
    }
    with pytest.raises(SessionError, match="origin"):
        broker.headers_for(bob, url="https://other.test/api/projects")
    assert "bob-token" not in repr(broker.status(bob))


def test_wrong_tenant_or_injected_request_credentials_invalidate_proof() -> None:
    broker = PersonaSessionBroker(clock=lambda: NOW)
    bob = open_session(broker, "bob", "tenant-b")
    broker.set_bearer(bob, "bob-token", expires_at=NOW + timedelta(hours=1))
    broker.confirm_identity(bob, identity_exchange(broker, bob, tenant="tenant-b"))

    with pytest.raises(SessionError, match="persona or tenant"):
        broker.confirm_identity(bob, identity_exchange(broker, bob, tenant="tenant-a"))
    assert not broker.status(bob).identity_verified
    with pytest.raises(SessionNotReady):
        broker.headers_for(bob, url=IDENTITY_URL)

    injected = identity_exchange(
        broker, bob, tenant="tenant-b", headers=(("Authorization", "Bearer alice-token"),),
    )
    with pytest.raises(SessionError, match="this session's credentials"):
        broker.confirm_identity(bob, injected)
    duplicate = identity_exchange(
        broker, bob, tenant="tenant-b",
        headers=(("Authorization", "Bearer alice-token"), ("authorization", "Bearer bob-token")),
    )
    with pytest.raises(SessionError, match="Duplicate"):
        broker.confirm_identity(bob, duplicate)
    with pytest.raises(SessionError, match="route, method, or status"):
        broker.confirm_identity(bob, identity_exchange(broker, bob, tenant="tenant-b", status=401))


def test_credential_collisions_are_scoped_by_engagement_and_persona() -> None:
    broker = PersonaSessionBroker(clock=lambda: NOW)
    alice = open_session(broker, "alice", "tenant-a")
    bob = open_session(broker, "bob", "tenant-b")
    other_engagement = open_session(broker, "bob", "tenant-b", engagement="engagement-2")
    broker.set_bearer(alice, "same-token", expires_at=NOW + timedelta(hours=1))
    with pytest.raises(CredentialCollision):
        broker.set_bearer(bob, "same-token", expires_at=NOW + timedelta(hours=1))
    with pytest.raises(CredentialCollision):
        broker.set_cookies(bob, {"sid": "same-token"}, expires_at=NOW + timedelta(hours=1))
    broker.set_bearer(other_engagement, "same-token", expires_at=NOW + timedelta(hours=1))
    with pytest.raises(SessionError, match="another persona"):
        broker.open_session(SessionSpec(SessionKey("engagement-1", "bob", "session-alice"), "tenant-b", IDENTITY_URL))


def test_cookie_jar_is_separate_and_rejects_reused_cookie_values() -> None:
    broker = PersonaSessionBroker(clock=lambda: NOW)
    alice = open_session(broker, "alice", "tenant-a")
    bob = open_session(broker, "bob", "tenant-b")
    expiry = NOW + timedelta(hours=1)
    broker.set_cookies(alice, {"sid": "alice-session", "theme": "alice-dark"}, expires_at=expiry)
    with pytest.raises(CredentialCollision):
        broker.set_cookies(bob, {"sid": "alice-session"}, expires_at=expiry)
    with pytest.raises(CredentialCollision):
        broker.set_cookies(bob, {"theme": "alice-dark"}, expires_at=expiry)
    broker.set_cookies(bob, {"sid": "bob-session", "theme": "bob-dark"}, expires_at=expiry)
    broker.confirm_identity(alice, identity_exchange(broker, alice, tenant="tenant-a"))
    broker.confirm_identity(bob, identity_exchange(broker, bob, tenant="tenant-b"))
    assert broker.headers_for(alice, url=IDENTITY_URL) == {"Cookie": "sid=alice-session; theme=alice-dark"}
    assert broker.headers_for(bob, url=IDENTITY_URL) == {"Cookie": "sid=bob-session; theme=bob-dark"}
    with pytest.raises(SessionError, match="Invalid cookie"):
        broker.set_cookies(bob, {"sid": "bad;injected"}, expires_at=expiry)


def test_refresh_and_identity_age_require_fresh_readback() -> None:
    current = [NOW]
    broker = PersonaSessionBroker(max_identity_age=timedelta(minutes=10), clock=lambda: current[0])
    bob = open_session(broker, "bob", "tenant-b")
    broker.set_bearer(bob, "bob-token-v1", expires_at=NOW + timedelta(minutes=30))
    broker.confirm_identity(bob, identity_exchange(broker, bob, tenant="tenant-b"))
    current[0] += timedelta(minutes=11)
    with pytest.raises(SessionExpired, match="read-back expired"):
        broker.headers_for(bob, url=IDENTITY_URL)
    broker.confirm_identity(bob, identity_exchange(broker, bob, tenant="tenant-b"))
    assert broker.headers_for(bob, url=IDENTITY_URL)["Authorization"] == "Bearer bob-token-v1"

    broker.set_bearer(bob, "bob-token-v2", expires_at=NOW + timedelta(hours=1))
    with pytest.raises(SessionNotReady):
        broker.headers_for(bob, url=IDENTITY_URL)
    with pytest.raises(SessionError, match="this session's credentials"):
        broker.confirm_identity(
            bob, identity_exchange(broker, bob, tenant="tenant-b",
                                   headers=(("Authorization", "Bearer bob-token-v1"),)),
        )
    broker.confirm_identity(bob, identity_exchange(broker, bob, tenant="tenant-b"))
    assert broker.headers_for(bob, url=IDENTITY_URL)["Authorization"] == "Bearer bob-token-v2"
    current[0] = NOW + timedelta(hours=1)
    with pytest.raises(SessionExpired, match="credentials expired"):
        broker.headers_for(bob, url=IDENTITY_URL)
    current[0] = NOW + timedelta(minutes=12)
    with pytest.raises(SessionExpired, match="credentials expired"):
        broker.headers_for(bob, url=IDENTITY_URL)


def test_refreshed_old_token_remains_owned_until_expiry() -> None:
    current = [NOW]
    broker = PersonaSessionBroker(clock=lambda: current[0])
    alice = open_session(broker, "alice", "tenant-a")
    bob = open_session(broker, "bob", "tenant-b")
    broker.set_bearer(alice, "old-token", expires_at=NOW + timedelta(minutes=5))
    broker.set_bearer(alice, "new-token", expires_at=NOW + timedelta(hours=1))
    with pytest.raises(CredentialCollision):
        broker.set_bearer(bob, "old-token", expires_at=NOW + timedelta(hours=1))
    current[0] += timedelta(minutes=6)
    broker.set_bearer(bob, "old-token", expires_at=NOW + timedelta(hours=1))


def test_shared_persona_credential_keeps_longest_live_ownership() -> None:
    current = [NOW]
    broker = PersonaSessionBroker(clock=lambda: current[0])
    alice_long = open_session(broker, "alice", "tenant-a", session_id="alice-long")
    alice_short = open_session(broker, "alice", "tenant-a", session_id="alice-short")
    bob = open_session(broker, "bob", "tenant-b")
    broker.set_bearer(alice_long, "shared-alice-token", expires_at=NOW + timedelta(hours=1))
    broker.set_bearer(alice_short, "shared-alice-token", expires_at=NOW + timedelta(minutes=1))
    current[0] += timedelta(minutes=2)
    with pytest.raises(CredentialCollision):
        broker.set_bearer(bob, "shared-alice-token", expires_at=NOW + timedelta(hours=2))


def test_registration_validation_and_concurrent_collision() -> None:
    broker = PersonaSessionBroker(clock=lambda: NOW)
    alice = open_session(broker, "alice", "tenant-a")
    bob = open_session(broker, "bob", "tenant-b")
    with pytest.raises(SessionError, match="timezone aware"):
        broker.set_bearer(alice, "token", expires_at=datetime(2026, 1, 2))
    with pytest.raises(SessionError, match="Invalid Bearer"):
        broker.set_bearer(alice, "bad\r\ntoken", expires_at=NOW + timedelta(hours=1))
    with pytest.raises(SessionError, match="Invalid cookie name"):
        broker.set_cookies(alice, {"bad name": "value"}, expires_at=NOW + timedelta(hours=1))

    def claim(key: SessionKey) -> str:
        try:
            broker.set_bearer(key, "contended-token", expires_at=NOW + timedelta(hours=1))
            return key.persona_id
        except CredentialCollision:
            return "collision"

    with ThreadPoolExecutor(max_workers=2) as pool:
        outcomes = list(pool.map(claim, (alice, bob)))
    assert outcomes.count("collision") == 1
    assert sorted(outcomes) in (["alice", "collision"], ["bob", "collision"])
