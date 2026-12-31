"""HTTP adapter that authenticates a persona and uses broker-owned headers.

Login parsers match the controlled JSON Bearer and cookie/CSRF fixtures. Other
login shapes need an explicit parser before this adapter can support them. The
HTTP executor owns ticket, URL, DNS, mutation and request budget checks.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import timedelta
import ipaddress
import json
import re
from threading import RLock
from typing import Callable, Mapping, Protocol, TypeAlias
from urllib.parse import urlencode, urlsplit

from .contracts import EngagementPolicy, MissionTicket
from .form_login import FormLoginRecipe, one_cookie
from .http_executor import CapturedExchange, HttpExecutor
from .persona_sessions import (
    PersonaSessionBroker, SessionError, SessionExpired, SessionKey, SessionSpec,
    SessionStatus,
)
from .policy import PolicyBlocked, PolicyEnforcer, canonical_origin
from .proxied_http import ProxyTransportError


_HEADER_NAME = re.compile(r"[!#$%&'*+.^_`|~0-9A-Za-z-]+\Z")


class BrokeredAuthenticationError(SessionError):
    """Login or identity read-back failed; completed exchanges remain available."""

    def __init__(self, reason: str, exchanges: tuple[CapturedExchange, ...] = ()) -> None:
        super().__init__(reason)
        self.exchanges = exchanges

    @property
    def transport_uncertain(self) -> bool:
        """A timeout or broken transport is not evidence that login was denied."""

        return isinstance(self.__cause__, (OSError, TimeoutError, ProxyTransportError))


@dataclass(frozen=True, slots=True)
class BrokeredLogin:
    key: SessionKey
    status: SessionStatus
    login_exchange: CapturedExchange = field(repr=False)
    identity_exchange: CapturedExchange = field(repr=False)
    preflight_exchange: CapturedExchange | None = field(default=None, repr=False)

    @property
    def exchanges(self) -> tuple[CapturedExchange, ...]:
        if self.preflight_exchange is not None:
            return self.preflight_exchange, self.login_exchange, self.identity_exchange
        return self.login_exchange, self.identity_exchange


@dataclass(frozen=True, slots=True)
class BrokeredSession:
    """An operator-provided credential accepted only after identity read-back."""

    key: SessionKey
    status: SessionStatus
    identity_exchange: CapturedExchange = field(repr=False)


@dataclass(frozen=True, slots=True)
class ReacquiredRead:
    """One safe GET and, only after 401/expiry, one fresh identity proof."""

    active_login: BrokeredLogin = field(repr=False)
    exchange: CapturedExchange = field(repr=False)
    first_exchange: CapturedExchange | None = field(default=None, repr=False)
    refreshed_login: BrokeredLogin | None = field(default=None, repr=False)

    @property
    def reacquired(self) -> bool:
        return self.refreshed_login is not None

    @property
    def followup_exchanges(self) -> tuple[CapturedExchange, ...]:
        if self.refreshed_login is None:
            return (self.exchange,)
        return (
            *((self.first_exchange,) if self.first_exchange is not None else ()),
            *self.refreshed_login.exchanges, self.exchange,
        )


@dataclass(frozen=True, slots=True)
class CookieLoginRecipe:
    """Strict JSON cookie/CSRF parser for an explicitly described local app.

    Only a single host-only HttpOnly SameSite=Lax Path=/ cookie is accepted.
    A fresh login can yield a fresh CSRF token for a bounded GET reacquisition.
    Out-of-band token renewal, complex browser cookies, SSO and MFA are not
    represented by this recipe.
    """

    cookie_name: str = "session"
    csrf_json_field: str = "csrf_token"
    csrf_header: str = "X-CSRF-Token"

    def __post_init__(self) -> None:
        if (_HEADER_NAME.fullmatch(self.cookie_name) is None
                or _HEADER_NAME.fullmatch(self.csrf_json_field) is None
                or _HEADER_NAME.fullmatch(self.csrf_header) is None
                or self.csrf_header.lower() in {
                    "authorization", "cookie", "host", "connection", "content-length",
                    "transfer-encoding", "proxy-authorization", "x-swarm-egress-grant",
                }):
            raise ValueError("Invalid explicit cookie/CSRF recipe")


@dataclass(slots=True)
class _Client:
    ticket: MissionTicket
    executor: "RequestExecutor"
    csrf_header: str | None = None
    csrf_token: str | None = field(default=None, repr=False)
    lock: RLock = field(default_factory=RLock, repr=False)


class RequestExecutor(Protocol):
    def request(
        self, ticket: MissionTicket, *, method: str, url: str, action: str,
        headers: Mapping[str, str] | None = None, body: bytes = b"",
    ) -> CapturedExchange: ...


class ExplicitLoginPlan(Protocol):
    login_url: str
    identity_url: str
    tenant_by_persona: Mapping[str, str]
    password_for_persona: Callable[[str], str]
    mode: str
    cookie_recipe: CookieLoginRecipe | None
    form_recipe: FormLoginRecipe | None
    credential_lifetime: timedelta


ExecutorFactory: TypeAlias = Callable[
    [
        PolicyEnforcer,
        Callable[[MissionTicket, str, str, str], None],
        Callable[[MissionTicket, Mapping[str, str], str], None],
    ], RequestExecutor,
]


class BrokeredHttpAdapter:
    """Use a separate ``HttpExecutor`` and credential context per session.

    Supply a durable ``reserve_request`` callback when used outside a local
    fixture; this adapter does not replace the executor's request accounting.
    """

    def __init__(
        self,
        policy: EngagementPolicy,
        broker: PersonaSessionBroker | None = None,
        *,
        reserve_request: Callable[[MissionTicket, str, str, str], None] | None = None,
        executor_factory: ExecutorFactory | None = None,
        timeout: float = 10.0,
        max_response_bytes: int = 1024 * 1024,
    ) -> None:
        self.policy = PolicyEnforcer(policy)
        self.broker = broker or PersonaSessionBroker()
        self.reserve_request = reserve_request
        self.executor_factory = executor_factory
        self.timeout = timeout
        self.max_response_bytes = max_response_bytes
        self._clients: dict[SessionKey, _Client] = {}
        self._lock = RLock()
        self._request_count = 0
        self._ticket_requests: dict[str, int] = {}
        self._ticket_reacquisitions: set[str] = set()

    def _reserve(self, ticket: MissionTicket, method: str, url: str, action: str) -> None:
        with self._lock:
            if self._request_count >= self.policy.policy.max_requests:
                raise PolicyBlocked("Brokered engagement request budget exhausted")
            used = self._ticket_requests.get(ticket.ticket_id, 0)
            if used >= ticket.request_budget:
                raise PolicyBlocked("Brokered ticket request budget exhausted")
            if self.reserve_request is not None:
                self.reserve_request(ticket, method, url, action)
            self._request_count += 1
            self._ticket_requests[ticket.ticket_id] = used + 1

    def _auth_guard(
        self, key: SessionKey, ticket: MissionTicket, identity_url: str,
        login_url: str | None,
    ) -> Callable[[MissionTicket, Mapping[str, str], str], None]:
        def guard(
            requested_ticket: MissionTicket, headers: Mapping[str, str], url: str,
        ) -> None:
            if requested_ticket != ticket:
                raise SessionError("Credentials require the canonical brokered ticket")
            actual = {
                name.lower(): value for name, value in headers.items()
                if name.lower() in {"authorization", "cookie"}
            }
            if url == login_url and not actual:
                return
            expected = (
                self.broker.identity_headers(key, url=url)
                if url == identity_url else self.broker.headers_for(key, url=url)
            )
            expected_auth = {name.lower(): value for name, value in expected.items()}
            if actual != expected_auth:
                raise SessionError("HTTP authentication differs from broker-owned credentials")

        return guard

    def _new_client(
        self, ticket: MissionTicket, key: SessionKey, identity_url: str,
        login_url: str | None = None,
        auth_guard: Callable[[MissionTicket, Mapping[str, str], str], None] | None = None,
    ) -> _Client:
        guard = auth_guard or self._auth_guard(key, ticket, identity_url, login_url)
        executor = (
            self.executor_factory(self.policy, self._reserve, guard)
            if self.executor_factory is not None
            else HttpExecutor(
                self.policy, timeout=self.timeout,
                max_response_bytes=self.max_response_bytes,
                reserve_request=self._reserve,
                auth_guard=guard,
            )
        )
        return _Client(ticket, executor)

    def _client(self, key: SessionKey) -> _Client:
        with self._lock:
            try:
                return self._clients[key]
            except KeyError as exc:
                raise SessionError("Unknown brokered HTTP session") from exc

    def close_session(self, key: SessionKey) -> None:
        with self._lock:
            client = self._clients.get(key)
        if client is None:
            raise SessionError("Unknown brokered HTTP session")
        with client.lock:
            with self._lock:
                self._clients.pop(key)
                self.broker.close_session(key)

    def authenticate(
        self,
        ticket: MissionTicket,
        *,
        session_id: str,
        expected_tenant: str,
        password: str,
        login_url: str,
        identity_url: str,
        token_lifetime: timedelta = timedelta(minutes=30),
        login_action: str = "authenticate",
        identity_action: str = "read",
    ) -> BrokeredLogin:
        """Perform fresh fixture login and captured identity read-back.

        The password is used only for the login request and is never retained
        by the adapter. The returned exchanges let a caller persist evidence.
        """

        if not isinstance(password, str) or not password:
            raise SessionError("A login password is required")
        if token_lifetime <= timedelta(0):
            raise SessionError("token_lifetime must be positive")
        if ticket.engagement_id != self.policy.policy.engagement_id:
            raise SessionError("Ticket belongs to another engagement")
        if canonical_origin(login_url) != canonical_origin(identity_url):
            raise SessionError("Login and identity endpoint origins differ")
        hostname = urlsplit(login_url).hostname or ""
        try:
            local = ipaddress.ip_address(hostname).is_loopback
        except ValueError:
            local = False
        if not local and self.reserve_request is None:
            raise SessionError("Non-loopback HTTP requires a durable request reservation callback")
        key = SessionKey(ticket.engagement_id, ticket.persona, session_id)
        spec = SessionSpec(key, expected_tenant, identity_url)
        completed: list[CapturedExchange] = []
        self.broker.open_session(spec)
        try:
            client = self._new_client(ticket, key, identity_url, login_url)
        except Exception:
            self.broker.close_session(key)
            raise
        with self._lock:
            self._clients[key] = client
        try:
            with client.lock:
                login = client.executor.request(
                    ticket,
                    method="POST",
                    url=login_url,
                    action=login_action,
                    headers={"Content-Type": "application/json"},
                    body=json.dumps({"username": ticket.persona, "password": password}).encode(),
                )
                completed.append(login)
                if login.status != 200:
                    raise SessionError(f"Login failed with HTTP {login.status}")
                try:
                    login_body = json.loads(login.response_body)
                except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                    raise SessionError("Login response is not JSON") from exc
                if not isinstance(login_body, dict):
                    raise SessionError("Login response is not a JSON object")
                token = login_body.get("access_token")
                if (
                    login_body.get("user") != ticket.persona
                    or login_body.get("tenant") != expected_tenant
                    or login_body.get("token_type") != "Bearer"
                    or not isinstance(token, str) or not token
                ):
                    raise SessionError("Login response identity, tenant or Bearer token disagrees")
                self.broker.set_bearer(
                    key, token, expires_at=self.broker.now() + token_lifetime,
                )
                identity = client.executor.request(
                    ticket,
                    method="GET",
                    url=identity_url,
                    action=identity_action,
                    headers=self.broker.identity_headers(key, url=identity_url),
                )
                completed.append(identity)
                status = self.broker.confirm_identity(key, identity)
                return BrokeredLogin(key, status, login, identity)
        except Exception as exc:
            self.close_session(key)
            raise BrokeredAuthenticationError(
                f"Brokered authentication failed: {type(exc).__name__}: {exc}", tuple(completed),
            ) from exc

    def adopt_session(
        self,
        ticket: MissionTicket,
        *,
        session_id: str,
        expected_tenant: str,
        identity_url: str,
        bearer_token: str | None = None,
        cookies: Mapping[str, str] | None = None,
        credential_lifetime: timedelta = timedelta(minutes=30),
        identity_action: str = "read",
        user_field: str = "user",
        tenant_field: str = "tenant",
        csrf_header: str | None = None,
        csrf_token: str | None = None,
    ) -> BrokeredSession:
        """Bind supplied Bearer/cookie credentials to a persona using live evidence.

        Credentials come from an authorized operator or a separate acquisition
        step. Neither their origin nor refresh is inferred. A failed identity
        read-back closes the session and preserves any completed exchange.
        """

        if ticket.engagement_id != self.policy.policy.engagement_id:
            raise SessionError("Ticket belongs to another engagement")
        if bearer_token is None and not cookies:
            raise SessionError("A Bearer token or cookies are required")
        if credential_lifetime <= timedelta(0):
            raise SessionError("credential_lifetime must be positive")
        if (csrf_header is None) != (csrf_token is None):
            raise SessionError("CSRF header and token must be supplied together")
        if csrf_header is not None:
            if _HEADER_NAME.fullmatch(csrf_header) is None or csrf_header.lower() in {
                "authorization", "cookie", "host", "connection", "content-length",
                "transfer-encoding", "proxy-authorization", "x-swarm-egress-grant",
            }:
                raise SessionError("Invalid broker-owned CSRF header")
            if (
                not isinstance(csrf_token, str) or not csrf_token or len(csrf_token) > 8192
                or any(ord(char) < 33 or ord(char) > 126 for char in csrf_token)
            ):
                raise SessionError("Invalid broker-owned CSRF token")
        if canonical_origin(ticket.target_url) != canonical_origin(identity_url):
            raise SessionError("Ticket and identity endpoint origins differ")
        hostname = urlsplit(identity_url).hostname or ""
        try:
            local = ipaddress.ip_address(hostname).is_loopback
        except ValueError:
            local = False
        if not local and self.reserve_request is None:
            raise SessionError("Non-loopback HTTP requires a durable request reservation callback")
        key = SessionKey(ticket.engagement_id, ticket.persona, session_id)
        spec = SessionSpec(key, expected_tenant, identity_url, user_field, tenant_field)
        completed: list[CapturedExchange] = []
        self.broker.open_session(spec)
        try:
            client = self._new_client(ticket, key, identity_url)
        except Exception:
            self.broker.close_session(key)
            raise
        client.csrf_header = csrf_header
        client.csrf_token = csrf_token
        with self._lock:
            self._clients[key] = client
        try:
            with client.lock:
                expires_at = self.broker.now() + credential_lifetime
                if bearer_token is not None:
                    self.broker.set_bearer(key, bearer_token, expires_at=expires_at)
                if cookies:
                    self.broker.set_cookies(key, cookies, expires_at=expires_at)
                identity = client.executor.request(
                    ticket,
                    method="GET", url=identity_url, action=identity_action,
                    headers=self.broker.identity_headers(key, url=identity_url),
                )
                completed.append(identity)
                status = self.broker.confirm_identity(key, identity)
                return BrokeredSession(key, status, identity)
        except Exception as exc:
            self.close_session(key)
            raise BrokeredAuthenticationError(
                f"Brokered session adoption failed: {type(exc).__name__}: {exc}",
                tuple(completed),
            ) from exc

    def authenticate_cookie_json(
        self,
        ticket: MissionTicket,
        *,
        session_id: str,
        expected_tenant: str,
        password: str,
        login_url: str,
        identity_url: str,
        recipe: CookieLoginRecipe,
        credential_lifetime: timedelta = timedelta(minutes=30),
        login_action: str = "authenticate",
        identity_action: str = "read",
    ) -> BrokeredLogin:
        """Capture a fresh local JSON login, then prove cookie identity.

        The caller must persist the completed exchanges as restricted evidence.
        Expiry is explicit: a later request raises SessionExpired. A configured
        read ticket may reacquire once, with a new login and identity read-back.
        """

        if not isinstance(recipe, CookieLoginRecipe):
            raise SessionError("An explicit cookie login recipe is required")
        if not isinstance(password, str) or not password:
            raise SessionError("A login password is required")
        if credential_lifetime <= timedelta(0):
            raise SessionError("credential_lifetime must be positive")
        if ticket.engagement_id != self.policy.policy.engagement_id:
            raise SessionError("Ticket belongs to another engagement")
        login_parts, identity_parts = urlsplit(login_url), urlsplit(identity_url)
        if (login_parts.query or login_parts.fragment or identity_parts.query
                or identity_parts.fragment or login_parts.username or login_parts.password
                or identity_parts.username or identity_parts.password
                or canonical_origin(login_url) != canonical_origin(identity_url)
                or canonical_origin(ticket.target_url) != canonical_origin(login_url)):
            raise SessionError("Cookie login, identity and ticket must share exact origin")
        try:
            local = ipaddress.ip_address(login_parts.hostname or "").is_loopback
        except ValueError:
            local = False
        if not local:
            raise SessionError("JSON cookie acquisition is limited to loopback")
        self.policy.check_request(ticket, login_url, "POST", login_action)
        self.policy.check_request(ticket, identity_url, "GET", identity_action)

        key = SessionKey(ticket.engagement_id, ticket.persona, session_id)
        spec = SessionSpec(key, expected_tenant, identity_url)
        completed: list[CapturedExchange] = []
        self.broker.open_session(spec)
        try:
            client = self._new_client(ticket, key, identity_url, login_url)
        except Exception:
            self.broker.close_session(key)
            raise
        with self._lock:
            self._clients[key] = client
        try:
            with client.lock:
                login = client.executor.request(
                    ticket, method="POST", url=login_url, action=login_action,
                    headers={"Content-Type": "application/json"},
                    body=json.dumps({"username": ticket.persona, "password": password}).encode(),
                )
                completed.append(login)
                if login.status != 200:
                    raise SessionError(f"Cookie login failed with HTTP {login.status}")
                try:
                    body = json.loads(login.response_body)
                except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                    raise SessionError("Cookie login response is not JSON") from exc
                if (not isinstance(body, dict) or body.get("user") != ticket.persona
                        or body.get("tenant") != expected_tenant):
                    raise SessionError("Cookie login persona or tenant disagrees")
                csrf = body.get(recipe.csrf_json_field)
                if (not isinstance(csrf, str) or not csrf or len(csrf) > 8192
                        or any(ord(char) < 33 or ord(char) > 126 for char in csrf)):
                    raise SessionError("Cookie login lacks a valid CSRF token")
                set_cookies = [value for name, value in login.response_headers
                               if name.lower() == "set-cookie"]
                if len(set_cookies) != 1:
                    raise SessionError("Cookie login needs exactly one Set-Cookie header")
                parts = [part.strip() for part in set_cookies[0].split(";")]
                name, separator, value = parts[0].partition("=")
                if (name != recipe.cookie_name or separator != "=" or not value
                        or set(part.lower() for part in parts[1:])
                        != {"httponly", "samesite=lax", "path=/"}):
                    raise SessionError("Cookie flags or recipe name disagree")
                self.broker.set_cookies(
                    key, {recipe.cookie_name: value},
                    expires_at=self.broker.now() + credential_lifetime,
                )
                client.csrf_header = recipe.csrf_header
                client.csrf_token = csrf
                identity = client.executor.request(
                    ticket, method="GET", url=identity_url, action=identity_action,
                    headers=self.broker.identity_headers(key, url=identity_url),
                )
                completed.append(identity)
                status = self.broker.confirm_identity(key, identity)
                return BrokeredLogin(key, status, login, identity)
        except Exception as exc:
            self.close_session(key)
            raise BrokeredAuthenticationError(
                f"Brokered cookie authentication failed: {type(exc).__name__}: {exc}",
                tuple(completed),
            ) from exc

    def authenticate_cookie_form(
        self,
        ticket: MissionTicket,
        *,
        session_id: str,
        expected_tenant: str,
        password: str,
        login_url: str,
        identity_url: str,
        recipe: FormLoginRecipe,
        credential_lifetime: timedelta = timedelta(minutes=30),
        login_action: str = "authenticate",
        identity_action: str = "read",
    ) -> BrokeredLogin:
        """Use one explicit local form contract and prove the resulting identity.

        A preflight token is acquired afresh for every login, including a GET
        reacquisition. No POST is retried after a transport or response error.
        """

        if not isinstance(recipe, FormLoginRecipe) or not isinstance(password, str) or not password:
            raise SessionError("An explicit form recipe and password are required")
        if credential_lifetime <= timedelta(0) or ticket.engagement_id != self.policy.policy.engagement_id:
            raise SessionError("Form credential lifetime or engagement differs")
        urls = (login_url, identity_url, *((recipe.preflight_url,) if recipe.preflight_url else ()))
        if any(
            urlsplit(url).query or urlsplit(url).fragment
            or urlsplit(url).username is not None or urlsplit(url).password is not None
            or canonical_origin(url) != canonical_origin(ticket.target_url)
            for url in urls
        ):
            raise SessionError("Form routes must share one exact origin")
        try:
            local = ipaddress.ip_address(urlsplit(login_url).hostname or "").is_loopback
        except ValueError:
            local = False
        if not local:
            raise SessionError("Form acquisition is limited to loopback")
        if recipe.preflight_url:
            self.policy.check_request(ticket, recipe.preflight_url, "GET", identity_action)
        self.policy.check_request(ticket, login_url, "POST", login_action)
        self.policy.check_request(ticket, identity_url, "GET", identity_action)

        key = SessionKey(ticket.engagement_id, ticket.persona, session_id)
        spec = SessionSpec(key, expected_tenant, identity_url)
        completed: list[CapturedExchange] = []
        prelogin_cookie: str | None = None
        normal_guard = self._auth_guard(key, ticket, identity_url, None)

        def form_guard(requested: MissionTicket, headers: Mapping[str, str], url: str) -> None:
            if requested != ticket:
                raise SessionError("Form credentials require the canonical ticket")
            auth = {name.lower(): value for name, value in headers.items()
                    if name.lower() in {"authorization", "cookie"}}
            if recipe.preflight_url and url == recipe.preflight_url and not auth:
                return
            if (url == login_url
                    and (recipe.preflight_url is None or prelogin_cookie is not None)
                    and auth == ({"cookie": prelogin_cookie} if prelogin_cookie is not None else {})):
                return
            normal_guard(requested, headers, url)

        self.broker.open_session(spec)
        try:
            client = self._new_client(ticket, key, identity_url, auth_guard=form_guard)
        except Exception:
            self.broker.close_session(key)
            raise
        with self._lock:
            self._clients[key] = client
        try:
            with client.lock:
                preflight: CapturedExchange | None = None
                form = {
                    recipe.username_field: ticket.persona,
                    recipe.password_field: password,
                }
                if recipe.preflight_url:
                    preflight = client.executor.request(
                        ticket, method="GET", url=recipe.preflight_url,
                        action=identity_action,
                    )
                    completed.append(preflight)
                    if preflight.status != 200:
                        raise SessionError(f"Form preflight failed with HTTP {preflight.status}")
                    token = recipe.csrf_value(preflight.response_body)
                    assert recipe.preflight_cookie_name and recipe.csrf_form_field
                    prelogin_cookie = (
                        recipe.preflight_cookie_name + "="
                        + one_cookie(preflight.response_headers, recipe.preflight_cookie_name)
                    )
                    form[recipe.csrf_form_field] = token
                login = client.executor.request(
                    ticket, method="POST", url=login_url, action=login_action,
                    headers={"Content-Type": "application/x-www-form-urlencoded",
                             **({"Cookie": prelogin_cookie} if prelogin_cookie else {})},
                    body=urlencode(form).encode("ascii"),
                )
                completed.append(login)
                if login.status != 200:
                    raise SessionError(f"Form login failed with HTTP {login.status}")
                session_cookie = one_cookie(login.response_headers, recipe.session_cookie_name)
                self.broker.set_cookies(
                    key, {recipe.session_cookie_name: session_cookie},
                    expires_at=self.broker.now() + credential_lifetime,
                )
                identity = client.executor.request(
                    ticket, method="GET", url=identity_url, action=identity_action,
                    headers=self.broker.identity_headers(key, url=identity_url),
                )
                completed.append(identity)
                status = self.broker.confirm_identity(key, identity)
                return BrokeredLogin(key, status, login, identity, preflight)
        except Exception as exc:
            self.close_session(key)
            raise BrokeredAuthenticationError(
                f"Brokered form authentication failed: {type(exc).__name__}: {exc}",
                tuple(completed),
            ) from exc

    def authenticate_cookie_fixture(
        self,
        ticket: MissionTicket,
        *,
        session_id: str,
        expected_tenant: str,
        password: str,
        login_url: str,
        identity_url: str,
        credential_lifetime: timedelta = timedelta(minutes=30),
        login_action: str = "authenticate",
        identity_action: str = "read",
    ) -> BrokeredLogin:
        """Acquire the disposable fixture's cookie and CSRF token under a ticket.

        This intentionally accepts only the fixture's JSON POST `/login`, one
        `session` cookie, and an `X-CSRF-Token` value in the login JSON. A fresh
        cookie-authenticated `/api/me` response must prove persona and tenant.
        The captured login exchange contains the disposable password and must
        be stored as restricted evidence by its caller.
        """

        if not isinstance(password, str) or not password:
            raise SessionError("A login password is required")
        if credential_lifetime <= timedelta(0):
            raise SessionError("credential_lifetime must be positive")
        if ticket.engagement_id != self.policy.policy.engagement_id:
            raise SessionError("Ticket belongs to another engagement")
        login_parts, identity_parts = urlsplit(login_url), urlsplit(identity_url)
        if (
            login_parts.path != "/login" or login_parts.query
            or identity_parts.path != "/api/me" or identity_parts.query
            or canonical_origin(login_url) != canonical_origin(identity_url)
            or canonical_origin(ticket.target_url) != canonical_origin(login_url)
        ):
            raise SessionError("Cookie fixture login and identity routes must share the exact origin")
        try:
            local = ipaddress.ip_address(login_parts.hostname or "").is_loopback
        except ValueError:
            local = False
        if not local:
            raise SessionError("Cookie fixture acquisition is limited to loopback")
        self.policy.check_request(ticket, login_url, "POST", login_action)
        self.policy.check_request(ticket, identity_url, "GET", identity_action)

        key = SessionKey(ticket.engagement_id, ticket.persona, session_id)
        spec = SessionSpec(key, expected_tenant, identity_url)
        completed: list[CapturedExchange] = []
        self.broker.open_session(spec)
        try:
            client = self._new_client(ticket, key, identity_url, login_url)
        except Exception:
            self.broker.close_session(key)
            raise
        with self._lock:
            self._clients[key] = client
        try:
            with client.lock:
                login = client.executor.request(
                    ticket, method="POST", url=login_url, action=login_action,
                    headers={"Content-Type": "application/json"},
                    body=json.dumps({"username": ticket.persona, "password": password}).encode(),
                )
                completed.append(login)
                if login.status != 200:
                    raise SessionError(f"Cookie fixture login failed with HTTP {login.status}")
                try:
                    body = json.loads(login.response_body)
                except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                    raise SessionError("Cookie fixture login response is not JSON") from exc
                if not isinstance(body, dict) or body.get("user") != ticket.persona:
                    raise SessionError("Cookie fixture login persona disagrees")
                csrf = body.get("csrf_token")
                if (
                    not isinstance(csrf, str) or not csrf or len(csrf) > 8192
                    or any(ord(char) < 33 or ord(char) > 126 for char in csrf)
                ):
                    raise SessionError("Cookie fixture login lacks a valid CSRF token")
                set_cookies = [
                    value for name, value in login.response_headers
                    if name.lower() == "set-cookie"
                ]
                if len(set_cookies) != 1:
                    raise SessionError("Cookie fixture login needs exactly one Set-Cookie header")
                parts = [part.strip() for part in set_cookies[0].split(";")]
                name, separator, value = parts[0].partition("=")
                if (
                    name != "session" or separator != "=" or not value
                    or set(part.lower() for part in parts[1:])
                    != {"httponly", "samesite=lax", "path=/"}
                ):
                    raise SessionError("Cookie fixture session cookie contract disagrees")
                self.broker.set_cookies(
                    key, {"session": value},
                    expires_at=self.broker.now() + credential_lifetime,
                )
                client.csrf_header = "X-CSRF-Token"
                client.csrf_token = csrf
                identity = client.executor.request(
                    ticket, method="GET", url=identity_url, action=identity_action,
                    headers=self.broker.identity_headers(key, url=identity_url),
                )
                completed.append(identity)
                status = self.broker.confirm_identity(key, identity)
                return BrokeredLogin(key, status, login, identity)
        except Exception as exc:
            self.close_session(key)
            raise BrokeredAuthenticationError(
                f"Brokered cookie acquisition failed: {type(exc).__name__}: {exc}",
                tuple(completed),
            ) from exc

    @staticmethod
    def _caller_headers(headers: Mapping[str, str] | None) -> dict[str, str]:
        result: dict[str, str] = {}
        seen: set[str] = set()
        for name, value in (headers or {}).items():
            if not isinstance(name, str) or _HEADER_NAME.fullmatch(name) is None or not isinstance(value, str):
                raise SessionError("Invalid caller request header")
            lower = name.lower()
            if lower in seen:
                raise SessionError("Duplicate case-insensitive caller header")
            seen.add(lower)
            if lower in {"authorization", "cookie", "proxy-authorization"}:
                raise SessionError("Caller cannot supply authentication headers")
            result[name] = value
        return result

    def request(
        self,
        key: SessionKey,
        ticket: MissionTicket,
        *,
        method: str,
        url: str,
        action: str,
        headers: Mapping[str, str] | None = None,
        body: bytes = b"",
    ) -> CapturedExchange:
        """Send one ticket-scoped request with current broker credentials."""

        if (ticket.engagement_id, ticket.persona) != (key.engagement_id, key.persona_id):
            raise SessionError("Ticket and session persona or engagement disagree")
        caller_headers = self._caller_headers(headers)
        client = self._client(key)
        if ticket != client.ticket:
            raise SessionError("Session requires the canonical ticket used for authentication")
        with client.lock:
            if client.csrf_header is not None and any(
                name.lower() == client.csrf_header.lower() for name in caller_headers
            ):
                raise SessionError("Caller cannot override broker-owned CSRF header")
            auth_headers = self.broker.headers_for(key, url=url)
            csrf_headers = (
                {client.csrf_header: client.csrf_token}
                if client.csrf_header is not None and method.upper() not in {"GET", "HEAD", "OPTIONS"}
                else {}
            )
            return client.executor.request(
                ticket, method=method, url=url, action=action,
                headers={**caller_headers, **csrf_headers, **auth_headers}, body=body,
            )

    def read_with_reacquisition(
        self, login: BrokeredLogin, ticket: MissionTicket, *, url: str,
        plan: ExplicitLoginPlan, action: str = "read",
        headers: Mapping[str, str] | None = None,
    ) -> ReacquiredRead:
        """Retry one exact admitted GET after captured 401 or local expiry.

        Every login, identity and GET traverses the same executor and durable
        reservation callback. A POST or persistent ticket is rejected before
        dispatch; the caller must never use this for uncertain mutations.
        A second 401 is returned as a blocked observation, not retried again.
        """

        if ticket.persistent_action or action != "read":
            raise SessionError("Reacquisition is limited to a nonpersistent read ticket")
        if (login.key.engagement_id, login.key.persona_id) != (
            ticket.engagement_id, ticket.persona,
        ) or login.key not in self._clients:
            raise SessionError("Reacquisition requires this ticket's active brokered login")
        if (plan.mode not in {"bearer_json", "cookie_json", "cookie_form"}
                or ticket.persona not in plan.tenant_by_persona
                or ("GET", url) not in ticket.request_allowlist
                or canonical_origin(url) != canonical_origin(plan.identity_url)):
            raise SessionError("Reacquisition plan or exact read route disagrees with ticket")
        completed: list[CapturedExchange] = []
        try:
            first = self.request(
                login.key, ticket, method="GET", url=url, action=action, headers=headers,
            )
            completed.append(first)
            if first.status != 401:
                return ReacquiredRead(login, first)
        except SessionExpired:
            first = None  # Local expiry prevented dispatch; no exchange exists.
        with self._lock:
            if ticket.ticket_id in self._ticket_reacquisitions:
                raise BrokeredAuthenticationError(
                    "Read remained unauthorized after the one permitted reacquisition",
                    tuple(completed),
                )
            needed = 4 if plan.mode == "cookie_form" and plan.form_recipe and plan.form_recipe.preflight_url else 3
            # Optional preflight, fresh login, identity read-back, one retried GET.
            used = self._ticket_requests.get(ticket.ticket_id, 0)
            if (used + needed > ticket.request_budget
                    or self._request_count + needed > self.policy.policy.max_requests):
                raise BrokeredAuthenticationError(
                    "Insufficient request capacity for fresh identity and GET retry",
                    tuple(completed),
                )
            self._ticket_reacquisitions.add(ticket.ticket_id)
        try:
            self.close_session(login.key)
            password = plan.password_for_persona(ticket.persona)
            if not isinstance(password, str) or not password:
                raise SessionError("Refresh credential is unavailable")
            options = dict(
                ticket=ticket, session_id=login.key.session_id + ":reacquire:1",
                expected_tenant=plan.tenant_by_persona[ticket.persona],
                password=password, login_url=plan.login_url,
                identity_url=plan.identity_url,
            )
            if plan.mode == "bearer_json":
                renewed = self.authenticate(
                    **options, token_lifetime=plan.credential_lifetime,
                )
            elif plan.mode == "cookie_json":
                renewed = self.authenticate_cookie_json(
                    **options, credential_lifetime=plan.credential_lifetime,
                    recipe=plan.cookie_recipe,
                )
            else:
                renewed = self.authenticate_cookie_form(
                    **options, credential_lifetime=plan.credential_lifetime,
                    recipe=plan.form_recipe,
                )
            completed.extend(renewed.exchanges)
        except BrokeredAuthenticationError as exc:
            raise BrokeredAuthenticationError(
                f"Fresh identity recheck failed: {exc}",
                tuple((*completed, *exc.exchanges)),
            ) from exc
        except (SessionError, PolicyBlocked) as exc:
            raise BrokeredAuthenticationError(
                f"Fresh session acquisition was blocked: {exc}", tuple(completed),
            ) from exc
        try:
            final = self.request(
                renewed.key, ticket, method="GET", url=url, action=action,
                headers=headers,
            )
            return ReacquiredRead(renewed, final, first, renewed)
        except Exception as exc:
            self.close_session(renewed.key)
            raise BrokeredAuthenticationError(
                f"Fresh authenticated GET failed: {type(exc).__name__}",
                tuple(completed),
            ) from exc
