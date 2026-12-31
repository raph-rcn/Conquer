"""In-process persona credential broker with explicit identity read-back.

This broker holds credentials in memory and returns scoped request headers. A
session becomes ready for protected requests only after a captured identity
response proves the expected persona and tenant with the current credentials.
It does not replace policy checks in an HTTP transport or persist credentials.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
import hashlib
import json
import re
from threading import RLock
from typing import Callable, Mapping, Protocol
from urllib.parse import urlsplit


_COOKIE_NAME = re.compile(r"[!#$%&'*+.^_`|~0-9A-Za-z-]+\Z")


class SessionError(ValueError):
    """A session credential, scope, or identity proof was rejected."""


class SessionNotReady(SessionError):
    """Current credentials have not passed an identity check."""


class SessionExpired(SessionNotReady):
    """A credential or identity read-back expired."""


class CredentialCollision(SessionError):
    """A credential is already bound to another persona in this engagement."""


@dataclass(frozen=True, slots=True)
class SessionKey:
    engagement_id: str
    persona_id: str
    session_id: str

    def __post_init__(self) -> None:
        if not all((self.engagement_id, self.persona_id, self.session_id)):
            raise ValueError("Engagement, persona, and session IDs are required")


@dataclass(frozen=True, slots=True)
class SessionSpec:
    key: SessionKey
    expected_tenant: str
    identity_url: str
    user_field: str = "user"
    tenant_field: str = "tenant"

    def __post_init__(self) -> None:
        if not all((self.expected_tenant, self.user_field, self.tenant_field)):
            raise ValueError("Expected tenant and identity fields are required")
        _origin(self.identity_url)


@dataclass(frozen=True, slots=True)
class SessionStatus:
    key: SessionKey
    expected_tenant: str
    credential_generation: int
    identity_verified: bool
    identity_evidence_sha256: str | None
    credential_expires_at: datetime | None
    identity_verified_at: datetime | None


class IdentityExchange(Protocol):
    method: str
    url: str
    status: int
    request_headers: tuple[tuple[str, str], ...]
    response_body: bytes


@dataclass(slots=True)
class _Session:
    spec: SessionSpec
    bearer: str | None = field(default=None, repr=False)
    bearer_expires_at: datetime | None = None
    cookies: dict[str, str] = field(default_factory=dict, repr=False)
    cookies_expires_at: datetime | None = None
    generation: int = 0
    verified_generation: int = -1
    verified_at: datetime | None = None
    evidence_sha256: str | None = None

    def invalidate(self) -> None:
        self.generation += 1
        self.verified_generation = -1
        self.verified_at = None
        self.evidence_sha256 = None


def _origin(url: str) -> tuple[str, str, int]:
    parsed = urlsplit(url)
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        raise SessionError("Session URL must be absolute HTTP(S)")
    if parsed.username is not None or parsed.password is not None or parsed.fragment:
        raise SessionError("Session URL cannot contain userinfo or a fragment")
    try:
        port = parsed.port or (443 if parsed.scheme == "https" else 80)
    except ValueError as exc:
        raise SessionError("Session URL has an invalid port") from exc
    hostname = parsed.hostname.lower().rstrip(".")
    if not hostname:
        raise SessionError("Session URL has an invalid hostname")
    return parsed.scheme, hostname, port


def _expiry(value: datetime, now: datetime) -> datetime:
    if not isinstance(value, datetime) or value.tzinfo is None:
        raise SessionError("Credential expiry must be timezone aware")
    if value <= now:
        raise SessionExpired("Credential expiry must be in the future")
    return value


def _visible_secret(value: str, kind: str) -> str:
    if not isinstance(value, str) or not value or len(value) > 8192:
        raise SessionError(f"Invalid {kind} credential")
    if any(ord(char) < 33 or ord(char) > 126 for char in value):
        raise SessionError(f"Invalid {kind} credential")
    return value


def _cookie_header(cookies: Mapping[str, str]) -> str:
    return "; ".join(f"{name}={cookies[name]}" for name in sorted(cookies))


class PersonaSessionBroker:
    """Maintain separate authenticated contexts without exposing raw storage.

    ``identity_headers`` is for the configured identity endpoint only.
    ``headers_for`` requires an identity proof for the current credential
    generation and refuses a different origin. Credential fingerprints remain
    reserved for their original persona until declared expiry, even on refresh.
    """

    def __init__(
        self, *, max_identity_age: timedelta = timedelta(minutes=10),
        clock: Callable[[], datetime] | None = None,
    ) -> None:
        if max_identity_age <= timedelta(0):
            raise ValueError("max_identity_age must be positive")
        self.max_identity_age = max_identity_age
        self._clock = clock or (lambda: datetime.now(timezone.utc))
        self._lock = RLock()
        self._sessions: dict[SessionKey, _Session] = {}
        self._session_ids: dict[tuple[str, str], str] = {}
        self._owners: dict[tuple[str, str], tuple[str, datetime]] = {}
        self._last_now: datetime | None = None

    def _now(self) -> datetime:
        now = self._clock()
        if not isinstance(now, datetime) or now.tzinfo is None:
            raise SessionError("Broker clock must return a timezone-aware datetime")
        if self._last_now is not None and now < self._last_now:
            return self._last_now
        self._last_now = now
        return now

    def now(self) -> datetime:
        """Return the broker's nondecreasing aware clock for credential expiry."""

        with self._lock:
            return self._now()

    def open_session(self, spec: SessionSpec) -> SessionKey:
        with self._lock:
            if spec.key in self._sessions:
                raise SessionError("Session already exists")
            index = (spec.key.engagement_id, spec.key.session_id)
            previous_persona = self._session_ids.get(index)
            if previous_persona is not None and previous_persona != spec.key.persona_id:
                raise SessionError("Session ID is already bound to another persona")
            self._session_ids[index] = spec.key.persona_id
            self._sessions[spec.key] = _Session(spec)
            return spec.key

    def close_session(self, key: SessionKey) -> None:
        with self._lock:
            if self._sessions.pop(key, None) is None:
                raise KeyError(key)

    def _session(self, key: SessionKey) -> _Session:
        try:
            return self._sessions[key]
        except KeyError as exc:
            raise SessionError("Unknown persona session") from exc

    def _reserve_credential(
        self, key: SessionKey, value: str, now: datetime,
    ) -> tuple[str, str]:
        # Compare raw secret values across Bearer and cookie forms too. Some
        # applications accept the same opaque session token in either place.
        fingerprint = hashlib.sha256(value.encode()).hexdigest()
        index = (key.engagement_id, fingerprint)
        owner = self._owners.get(index)
        if owner is not None and owner[0] != key.persona_id and owner[1] > now:
            raise CredentialCollision("Credential belongs to another persona")
        return index

    def _commit_credential(self, index: tuple[str, str], persona: str, expiry: datetime) -> None:
        prior = self._owners.get(index)
        if prior is not None and prior[0] == persona and prior[1] > expiry:
            expiry = prior[1]
        self._owners[index] = (persona, expiry)

    def set_bearer(self, key: SessionKey, token: str, *, expires_at: datetime) -> None:
        token = _visible_secret(token, "Bearer")
        with self._lock:
            session = self._session(key)
            now = self._now()
            expiry = _expiry(expires_at, now)
            index = self._reserve_credential(key, token, now)
            self._commit_credential(index, key.persona_id, expiry)
            session.bearer = token
            session.bearer_expires_at = expiry
            session.invalidate()

    def set_cookies(
        self, key: SessionKey, cookies: Mapping[str, str], *, expires_at: datetime,
    ) -> None:
        if not isinstance(cookies, Mapping):
            raise SessionError("Cookies must be a name/value mapping")
        if any(not isinstance(name, str) or _COOKIE_NAME.fullmatch(name) is None for name in cookies):
            raise SessionError("Invalid cookie name")
        if any(";" in value or "=" in name for name, value in cookies.items() if isinstance(value, str)):
            raise SessionError("Invalid cookie name or value")
        values = {name: _visible_secret(value, "cookie") for name, value in cookies.items()}
        with self._lock:
            session = self._session(key)
            now = self._now()
            expiry = _expiry(expires_at, now)
            indexes = [
                self._reserve_credential(key, value, now)
                for name, value in values.items()
            ]
            for index in indexes:
                self._commit_credential(index, key.persona_id, expiry)
            session.cookies = values
            session.cookies_expires_at = expiry if values else None
            session.invalidate()

    def _auth_headers(self, session: _Session, now: datetime) -> dict[str, str]:
        if session.bearer is None and not session.cookies:
            raise SessionNotReady("Session has no credentials")
        if (
            session.bearer is not None and (session.bearer_expires_at is None or session.bearer_expires_at <= now)
        ) or (
            session.cookies and (session.cookies_expires_at is None or session.cookies_expires_at <= now)
        ):
            session.verified_generation = -1
            session.evidence_sha256 = None
            raise SessionExpired("Session credentials expired; refresh and verify identity again")
        headers: dict[str, str] = {}
        if session.bearer is not None:
            headers["Authorization"] = "Bearer " + session.bearer
        if session.cookies:
            headers["Cookie"] = _cookie_header(session.cookies)
        return headers

    def identity_headers(self, key: SessionKey, *, url: str) -> dict[str, str]:
        with self._lock:
            session = self._session(key)
            if url != session.spec.identity_url:
                raise SessionError("Identity headers are only available for the configured identity URL")
            return self._auth_headers(session, self._now())

    def confirm_identity(self, key: SessionKey, exchange: IdentityExchange) -> SessionStatus:
        """Bind a captured GET identity response to current credential headers."""

        with self._lock:
            session = self._session(key)
            session.verified_generation = -1
            session.verified_at = None
            session.evidence_sha256 = None
            now = self._now()
            expected_headers = self._auth_headers(session, now)
            if exchange.method != "GET" or exchange.url != session.spec.identity_url or exchange.status != 200:
                raise SessionError("Identity exchange route, method, or status disagrees")
            actual_headers: dict[str, str] = {}
            for name, value in exchange.request_headers:
                lower = name.lower()
                if lower in actual_headers:
                    raise SessionError("Duplicate identity request headers are forbidden")
                actual_headers[lower] = value
            for name in ("Authorization", "Cookie"):
                if actual_headers.get(name.lower()) != expected_headers.get(name):
                    raise SessionError("Identity exchange did not use this session's credentials")
            if len(exchange.response_body) > 64 * 1024:
                raise SessionError("Identity response is too large")
            try:
                identity = json.loads(exchange.response_body)
            except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                raise SessionError("Identity response is not JSON") from exc
            if not isinstance(identity, dict):
                raise SessionError("Identity response is not a JSON object")
            if (
                identity.get(session.spec.user_field) != key.persona_id
                or identity.get(session.spec.tenant_field) != session.spec.expected_tenant
            ):
                raise SessionError("Observed persona or tenant disagrees with session binding")
            canonical_headers = json.dumps(sorted(actual_headers.items()), separators=(",", ":")).encode()
            digest = hashlib.sha256(
                b"persona-identity-v1\0" + exchange.method.encode() + b"\0"
                + exchange.url.encode() + b"\0" + canonical_headers + b"\0"
                + exchange.response_body
            ).hexdigest()
            session.verified_generation = session.generation
            session.verified_at = now
            session.evidence_sha256 = digest
            return self._status(session, now)

    def _status(self, session: _Session, now: datetime) -> SessionStatus:
        expiries = [
            value for value in (session.bearer_expires_at if session.bearer else None,
                                session.cookies_expires_at if session.cookies else None)
            if value is not None
        ]
        expiry = min(expiries) if expiries else None
        verified = (
            session.verified_generation == session.generation
            and session.verified_at is not None
            and now < session.verified_at + self.max_identity_age
            and expiry is not None and now < expiry
        )
        return SessionStatus(
            session.spec.key, session.spec.expected_tenant, session.generation,
            verified, session.evidence_sha256 if verified else None,
            expiry, session.verified_at if verified else None,
        )

    def status(self, key: SessionKey) -> SessionStatus:
        with self._lock:
            return self._status(self._session(key), self._now())

    def headers_for(self, key: SessionKey, *, url: str) -> dict[str, str]:
        with self._lock:
            session = self._session(key)
            if _origin(url) != _origin(session.spec.identity_url):
                raise SessionError("Credential use crosses the authenticated origin")
            now = self._now()
            headers = self._auth_headers(session, now)
            if not self._status(session, now).identity_verified:
                raise SessionExpired("Identity read-back expired or changed") if session.verified_at else SessionNotReady(
                    "Current credentials need an identity read-back"
                )
            return headers
