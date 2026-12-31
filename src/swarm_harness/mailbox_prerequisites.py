"""Controller-owned, bounded email challenge retrieval for authorized accounts.

No target HTTP request is made here. Mail credentials are resolved only inside
the IMAP reader. OTPs and action links remain in a one-use controller vault;
workers and audit records receive neither mailbox credentials nor mail bodies.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import datetime, timedelta, timezone
from email import policy as email_policy
from email.parser import BytesParser
from email.utils import getaddresses
from enum import StrEnum
import fcntl
from html.parser import HTMLParser
import html
import imaplib
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import ssl
from threading import RLock
from typing import Callable, Protocol
from urllib.parse import urlsplit

from .contracts import EngagementPolicy
from .policy import PolicyEnforcer, PolicyBlocked, canonical_origin, canonical_path


_REF = re.compile(r"[A-Za-z][A-Za-z0-9._:/-]{1,119}\Z")
_IDENTIFIER = re.compile(r"[A-Za-z0-9._:-]{1,120}\Z")
_DOMAIN = re.compile(r"[A-Za-z0-9.-]{1,253}\Z")
_EMAIL = re.compile(r"[^\s@<>]+@[^\s@<>]+\Z")
_OTP = re.compile(
    r"\b(?:verification[\s-]+code|one[\s-]*time(?:[\s-]+code)?|"
    r"passcode|otp|code)\b(?:\s+is|\s*[:=-])?\s{0,8}(\d{4,8})(?!\d)",
    re.IGNORECASE,
)
_UNRELATED_NUMBER = re.compile(r"(?:postal|zip|invoice|order|street)\s*$", re.IGNORECASE)
_PLAIN_URL = re.compile(r"https?://[^\s\"'<>\]\)]+", re.IGNORECASE)
_INTERNALDATE = re.compile(rb'INTERNALDATE "(\d{1,2}-[A-Za-z]{3}-\d{4} \d\d:\d\d:\d\d [+-]\d{4})"')
_MAX_MESSAGE_BYTES = 64 * 1024
_MAX_TEXT_CHARS = 48 * 1024
_AUDIT_EVENTS = frozenset({
    "MESSAGE_REJECTED", "MESSAGE_MATCHED", "CHALLENGE_RESOLVED",
    "MAILBOX_READ_BLOCKED", "MATERIAL_CONSUMED", "MANUAL_HANDOFF",
})
_AUDIT_REASONS = frozenset({
    "message_oversized", "outside_freshness_window", "sender_not_allowed",
    "exact_recipient_missing", "no_unique_challenge_material",
    "message_parse_rejected", "reader_failed_or_bounded", "otp", "action_link",
    "ready", "not_found", "ambiguous", "captcha", "legal_acceptance",
    "sso_consent", "webauthn", "other_browser_step",
})


class MailboxBlocked(ValueError):
    """The mail source or challenge material failed a bounded trust check."""


class ChallengeKind(StrEnum):
    OTP = "OTP"
    ACTION_LINK = "ACTION_LINK"


class ChallengeStatus(StrEnum):
    READY = "READY"
    NOT_FOUND = "NOT_FOUND"
    AMBIGUOUS = "AMBIGUOUS"
    MANUAL_REQUIRED = "MANUAL_REQUIRED"


class ManualReason(StrEnum):
    CAPTCHA = "CAPTCHA"
    LEGAL_ACCEPTANCE = "LEGAL_ACCEPTANCE"
    SSO_CONSENT = "SSO_CONSENT"
    WEBAUTHN = "WEBAUTHN"
    OTHER_BROWSER_STEP = "OTHER_BROWSER_STEP"


@dataclass(frozen=True, slots=True)
class SecretReference:
    name: str

    def __post_init__(self) -> None:
        if _REF.fullmatch(self.name) is None:
            raise ValueError("secret reference must be a bounded opaque identifier")


class SecretResolver(Protocol):
    def __call__(self, reference: SecretReference) -> str: ...


@dataclass(frozen=True, slots=True)
class ImapAccess:
    host: str
    allowed_hosts: tuple[str, ...]
    username_ref: SecretReference
    password_ref: SecretReference
    port: int = 993
    folder: str = "INBOX"

    def __post_init__(self) -> None:
        host = self.host.lower()
        if (host != self.host or _DOMAIN.fullmatch(host) is None
                or host.startswith(".") or host.endswith(".") or ".." in host
                or host not in self.allowed_hosts
                or any(_DOMAIN.fullmatch(item) is None for item in self.allowed_hosts)
                or not isinstance(self.port, int) or isinstance(self.port, bool)
                or not 1 <= self.port <= 65535
                or re.fullmatch(r"[A-Za-z0-9._/-]{1,64}", self.folder) is None
                or ".." in self.folder or self.folder.startswith("/")):
            raise ValueError("IMAP endpoint or folder is outside exact configuration")


@dataclass(frozen=True, slots=True)
class MailboxMessage:
    uid: str
    received_at: datetime
    raw: bytes = field(repr=False)

    def __post_init__(self) -> None:
        if not self.uid.isascii() or not self.uid.isdecimal() or len(self.uid) > 20:
            raise ValueError("mail UID must be bounded decimal text")
        if self.received_at.tzinfo is None or not isinstance(self.raw, bytes):
            raise ValueError("mail requires server receipt time and raw bytes")


class MailboxReader(Protocol):
    def fetch_recent(self, since: datetime, limit: int) -> tuple[MailboxMessage, ...]: ...


class ImapTlsMailboxReader:
    """Read only recent IMAP mail over validated TLS; keep secrets local."""

    def __init__(self, access: ImapAccess, resolve_secret: SecretResolver,
                 *, connection_factory: Callable[..., object] = imaplib.IMAP4_SSL):
        self.access = access
        self._resolve_secret = resolve_secret
        self._connection_factory = connection_factory

    def fetch_recent(self, since: datetime, limit: int) -> tuple[MailboxMessage, ...]:
        if since.tzinfo is None or not 1 <= limit <= 16:
            raise MailboxBlocked("IMAP read needs a bounded UTC time and message limit")
        try:
            username = self._resolve_secret(self.access.username_ref)
            password = self._resolve_secret(self.access.password_ref)
            if (not isinstance(username, str) or not username
                    or not isinstance(password, str) or not password):
                raise MailboxBlocked("mailbox credential reference is unavailable")
        except Exception:
            raise MailboxBlocked("mailbox credential reference is unavailable") from None

        conn = None
        try:
            conn = self._connection_factory(
                self.access.host, self.access.port,
                ssl_context=ssl.create_default_context(), timeout=10,
            )
            if conn.login(username, password)[0] != "OK":
                raise MailboxBlocked("IMAP authentication failed")
            if conn.select(self.access.folder, readonly=True)[0] != "OK":
                raise MailboxBlocked("IMAP folder unavailable")
            search_date = (since - timedelta(days=1)).strftime("%d-%b-%Y")
            status, data = conn.uid("search", None, "SINCE", search_date)
            if status != "OK" or not data or not isinstance(data[0], bytes):
                raise MailboxBlocked("IMAP search failed")
            if len(data[0]) > 32 * 1024:
                raise MailboxBlocked("IMAP UID window exceeds bound")
            uids = data[0].split()
            if any(not uid.isdigit() or len(uid) > 20 for uid in uids):
                raise MailboxBlocked("IMAP search returned invalid UID")
            messages: list[MailboxMessage] = []
            for uid in uids[-limit:]:
                # The extra byte proves truncation without accepting a prefix
                # as a complete challenge message.
                status, fetched = conn.uid("fetch", uid, "(BODY.PEEK[]<0.65537> INTERNALDATE)")
                if status != "OK" or not fetched:
                    raise MailboxBlocked("IMAP fetch failed")
                literals = [row for row in fetched if isinstance(row, tuple)
                            and len(row) == 2 and isinstance(row[0], bytes)
                            and isinstance(row[1], bytes)]
                if len(literals) != 1:
                    raise MailboxBlocked("IMAP message has no bounded raw body")
                raw = literals[0][1]
                if len(raw) > _MAX_MESSAGE_BYTES:
                    raise MailboxBlocked("IMAP message exceeds size bound")
                metadata = b" ".join(
                    row[0] if isinstance(row, tuple) and len(row) == 2
                    and isinstance(row[0], bytes) else row
                    for row in fetched if isinstance(row, bytes)
                    or (isinstance(row, tuple) and len(row) == 2
                        and isinstance(row[0], bytes))
                )
                if len(metadata) > 16 * 1024:
                    raise MailboxBlocked("IMAP metadata exceeds size bound")
                stamp = _INTERNALDATE.search(metadata)
                if stamp is None:
                    raise MailboxBlocked("IMAP server receipt timestamp is absent")
                received = datetime.strptime(stamp.group(1).decode("ascii"),
                                             "%d-%b-%Y %H:%M:%S %z")
                if received >= since:
                    messages.append(MailboxMessage(uid.decode("ascii"), received, raw))
            return tuple(messages)
        except MailboxBlocked:
            raise
        except Exception:
            raise MailboxBlocked("IMAP TLS read failed") from None
        finally:
            if conn is not None:
                try:
                    conn.logout()
                except Exception:
                    pass


@dataclass(frozen=True, slots=True)
class ChallengeRequest:
    challenge_id: str
    engagement_id: str
    persona: str
    expected_recipient: str
    allowed_sender_addresses: tuple[str, ...]
    allowed_sender_domains: tuple[str, ...]
    action_origin: str
    action_path_prefixes: tuple[str, ...]
    kind: ChallengeKind
    issued_at: datetime
    max_messages: int = 12
    max_age_seconds: int = 600
    max_polls: int = 6
    min_poll_interval_seconds: int = 5

    def __post_init__(self) -> None:
        if (_IDENTIFIER.fullmatch(self.challenge_id) is None or not self.engagement_id
                or not self.persona or _EMAIL.fullmatch(self.expected_recipient) is None
                or not self.allowed_sender_addresses or not self.allowed_sender_domains
                or any(_EMAIL.fullmatch(item) is None or item != item.lower()
                       for item in self.allowed_sender_addresses)
                or any(_DOMAIN.fullmatch(item) is None or item != item.lower()
                       for item in self.allowed_sender_domains)
                or not isinstance(self.kind, ChallengeKind)
                or self.issued_at.tzinfo is None
                or not 1 <= self.max_messages <= 16
                or not 1 <= self.max_age_seconds <= 600
                or not 1 <= self.max_polls <= 12
                or not 1 <= self.min_poll_interval_seconds <= 60
                or not self.action_path_prefixes):
            raise ValueError("challenge request needs exact, bounded mail and action scope")
        if canonical_origin(self.action_origin) != self.action_origin:
            raise ValueError("action origin must be canonical, including explicit port")
        parts = urlsplit(self.action_origin)
        if parts.query or parts.path not in {"", "/"}:
            raise ValueError("action origin cannot include path or query")
        if parts.scheme != "https" and parts.hostname not in {"localhost", "127.0.0.1"}:
            raise ValueError("nonlocal action links require HTTPS")
        for prefix in self.action_path_prefixes:
            if prefix == "/" or canonical_path(self.action_origin + prefix) != prefix:
                raise ValueError("action link needs bounded, unambiguous path prefixes")


@dataclass(frozen=True, slots=True)
class MailboxAuditEvent:
    challenge_id: str
    engagement_id: str
    persona: str
    event_type: str
    occurred_at: str
    source_uid: str | None = None
    source_sha256: str | None = None
    sender_domain: str | None = None
    reason: str | None = None

    def __post_init__(self) -> None:
        if (self.event_type not in _AUDIT_EVENTS
                or (self.reason is not None and self.reason not in _AUDIT_REASONS)
                or (self.source_uid is not None
                    and (not self.source_uid.isdecimal() or len(self.source_uid) > 20))
                or (self.source_sha256 is not None
                    and re.fullmatch(r"[0-9a-f]{64}", self.source_sha256) is None)
                or (self.sender_domain is not None
                    and _DOMAIN.fullmatch(self.sender_domain) is None)):
            raise ValueError("audit event contains an unredacted or unsupported field")


class AuditSink(Protocol):
    def record(self, event: MailboxAuditEvent) -> None: ...


class JsonlMailboxAudit:
    """Append-only private file of redacted decisions; never store OTP/link."""

    def __init__(self, directory: str | Path):
        self.directory = Path(directory)
        if self.directory.is_symlink():
            raise ValueError("audit directory cannot be a symlink")
        self.directory.mkdir(mode=0o700, parents=True, exist_ok=True)
        self.directory.chmod(0o700)
        self.path = self.directory / "mailbox-events.jsonl"

    def record(self, event: MailboxAuditEvent) -> None:
        data = (json.dumps(asdict(event), sort_keys=True, separators=(",", ":")) + "\n").encode()
        flags = os.O_WRONLY | os.O_CREAT | os.O_APPEND
        if hasattr(os, "O_NOFOLLOW"):
            flags |= os.O_NOFOLLOW
        fd = os.open(self.path, flags, 0o600)
        try:
            os.fchmod(fd, 0o600)
            fcntl.flock(fd, fcntl.LOCK_EX)
            try:
                pending = memoryview(data)
                while pending:
                    written = os.write(fd, pending)
                    if written < 1:
                        raise OSError("audit append made no progress")
                    pending = pending[written:]
                os.fsync(fd)
            finally:
                fcntl.flock(fd, fcntl.LOCK_UN)
        finally:
            os.close(fd)


@dataclass(frozen=True, slots=True)
class ChallengeReceipt:
    challenge_id: str
    status: ChallengeStatus
    kind: ChallengeKind | None
    source_uid: str | None
    source_sha256: str | None
    material_ref: str | None = field(default=None, repr=False)


@dataclass(frozen=True, slots=True)
class _Material:
    challenge_id: str
    engagement_id: str
    persona: str
    kind: ChallengeKind
    value: str = field(repr=False)
    expires_at: datetime = field(repr=False)


class _MailHtml(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.text: list[str] = []
        self.hrefs: list[str] = []
        self._ignored = 0

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag in {"script", "style"}:
            self._ignored += 1
        if tag == "a":
            href = next((value for name, value in attrs if name == "href"), None)
            if href:
                self.hrefs.append(html.unescape(href))

    def handle_endtag(self, tag: str) -> None:
        if tag in {"script", "style"} and self._ignored:
            self._ignored -= 1

    def handle_data(self, data: str) -> None:
        if not self._ignored:
            self.text.append(data)


def _mail_content(raw: bytes) -> tuple[str, tuple[str, ...], str, tuple[str, ...]]:
    message = BytesParser(policy=email_policy.default).parsebytes(raw)
    senders = getaddresses(message.get_all("From", []))
    if len(senders) != 1 or _EMAIL.fullmatch(senders[0][1]) is None:
        raise MailboxBlocked("mail has no unique sender")
    sender = senders[0][1].lower()
    recipients = tuple(address.lower() for _name, address in getaddresses(
        [str(value) for field_name in ("To", "Delivered-To", "X-Original-To")
         for value in message.get_all(field_name, [])]
    ))
    if not recipients:
        raise MailboxBlocked("mail has no exact recipient header")
    text: list[str] = []
    links: list[str] = []
    for part in message.walk():
        if part.get_content_disposition() == "attachment":
            continue
        media = part.get_content_type()
        if media not in {"text/plain", "text/html"}:
            continue
        content = part.get_content()
        if not isinstance(content, str):
            continue
        if media == "text/html":
            parser = _MailHtml()
            parser.feed(content)
            parser.close()
            text.extend(parser.text)
            links.extend(parser.hrefs)
        else:
            text.append(content)
            links.extend(match.group(0).rstrip(".,);") for match in _PLAIN_URL.finditer(content))
        if sum(len(item) for item in text) > _MAX_TEXT_CHARS:
            raise MailboxBlocked("mail text exceeds parser limit")
    return sender, recipients, " ".join(text), tuple(dict.fromkeys(links[:32]))


def _action_link(url: str, request: ChallengeRequest, policy: PolicyEnforcer) -> str | None:
    if len(url) > 2048 or not url.isascii():
        return None
    try:
        parsed = urlsplit(url)
        if (parsed.username or parsed.password or parsed.fragment
                or len(parsed.query) > 1024
                or canonical_origin(url) != request.action_origin):
            return None
        path = canonical_path(url)
        if not any(path == prefix or path.startswith(prefix.rstrip("/") + "/")
                   for prefix in request.action_path_prefixes):
            return None
        policy.check_url(url)
    except (PolicyBlocked, ValueError):
        return None
    return url


def _otp_values(text: str) -> tuple[str, ...]:
    values = []
    for match in _OTP.finditer(text):
        before = text[max(0, match.start() - 24):match.start()]
        if _UNRELATED_NUMBER.search(before):
            continue
        values.append(match.group(1))
    return tuple(dict.fromkeys(values))


class MailChallengeController:
    """Resolve one fresh exact-alias mail challenge in controller memory only."""

    def __init__(self, policy: EngagementPolicy, reader: MailboxReader,
                 audit: AuditSink, *, now: Callable[[], datetime] | None = None):
        self.policy = PolicyEnforcer(policy)
        self.reader = reader
        self.audit = audit
        self.now = now or (lambda: datetime.now(timezone.utc))
        self._lock = RLock()
        self._outcomes: dict[str, ChallengeReceipt] = {}
        self._requests: dict[str, ChallengeRequest] = {}
        self._poll_counts: dict[str, int] = {}
        self._last_poll: dict[str, datetime] = {}
        self._materials: dict[str, _Material] = {}

    def _record(self, request: ChallengeRequest, event_type: str, *, uid: str | None = None,
                digest: str | None = None, sender_domain: str | None = None,
                reason: str | None = None) -> None:
        self.audit.record(MailboxAuditEvent(
            request.challenge_id, request.engagement_id, request.persona,
            event_type, self.now().isoformat(), uid, digest, sender_domain, reason,
        ))

    def _check_request(self, request: ChallengeRequest) -> None:
        if (request.engagement_id != self.policy.policy.engagement_id
                or request.persona not in self.policy.policy.allowed_personas
                or "authenticate" not in self.policy.policy.allowed_actions):
            raise MailboxBlocked("challenge identity or authentication action is outside policy")
        self.policy.check_window(self.now())
        self.policy.check_url(request.action_origin + "/")
        if self.now() < request.issued_at or self.now() > (
            request.issued_at + timedelta(seconds=request.max_age_seconds)
        ):
            raise MailboxBlocked("challenge acquisition window is closed")

    def collect(self, request: ChallengeRequest) -> ChallengeReceipt:
        """Read mail once; require one unambiguous fresh OTP or exact-origin link."""

        with self._lock:
            self._check_request(request)
            existing = self._outcomes.get(request.challenge_id)
            if existing is not None:
                if self._requests[request.challenge_id] != request:
                    raise MailboxBlocked("challenge ID was reused with a different request")
                if existing.status is not ChallengeStatus.NOT_FOUND:
                    return existing
                if (self._poll_counts[request.challenge_id] >= request.max_polls
                        or self.now() - self._last_poll[request.challenge_id]
                        < timedelta(seconds=request.min_poll_interval_seconds)):
                    return existing
            try:
                messages = self.reader.fetch_recent(request.issued_at, request.max_messages)
            except MailboxBlocked:
                self._record(request, "MAILBOX_READ_BLOCKED", reason="reader_failed_or_bounded")
                raise
            if len(messages) > request.max_messages:
                raise MailboxBlocked("mailbox reader exceeded requested message limit")
            valid: list[tuple[MailboxMessage, str]] = []
            for message in messages:
                if len(message.raw) > _MAX_MESSAGE_BYTES:
                    self._record(request, "MESSAGE_REJECTED", uid=message.uid,
                                 reason="message_oversized")
                    continue
                digest = hashlib.sha256(message.raw).hexdigest()
                if (message.received_at < request.issued_at
                        or message.received_at > self.now() + timedelta(seconds=30)):
                    self._record(request, "MESSAGE_REJECTED", uid=message.uid,
                                 digest=digest, reason="outside_freshness_window")
                    continue
                try:
                    sender, recipients, text, links = _mail_content(message.raw)
                    domain = sender.rsplit("@", 1)[-1]
                    if (sender not in request.allowed_sender_addresses
                            or domain not in request.allowed_sender_domains):
                        raise MailboxBlocked("sender_not_allowed")
                    if request.expected_recipient.lower() not in recipients:
                        raise MailboxBlocked("exact_recipient_missing")
                    if request.kind is ChallengeKind.OTP:
                        values = _otp_values(text)
                    else:
                        values = tuple(dict.fromkeys(
                            value for link in links
                            if (value := _action_link(link, request, self.policy)) is not None
                        ))
                    if len(values) != 1:
                        raise MailboxBlocked("no_unique_challenge_material")
                except Exception as exc:
                    reason = str(exc) if isinstance(exc, MailboxBlocked) else "message_parse_rejected"
                    if reason not in {"sender_not_allowed", "exact_recipient_missing",
                                      "no_unique_challenge_material"}:
                        reason = "message_parse_rejected"
                    self._record(request, "MESSAGE_REJECTED", uid=message.uid,
                                 digest=digest, reason=reason)
                    continue
                valid.append((message, values[0]))
                self._record(request, "MESSAGE_MATCHED", uid=message.uid,
                             digest=digest, sender_domain=domain,
                             reason=request.kind.value.lower())
            if len(valid) == 1:
                message, value = valid[0]
                reference = secrets.token_urlsafe(32)
                self._materials[reference] = _Material(
                    request.challenge_id, request.engagement_id,
                    request.persona, request.kind, value,
                    request.issued_at + timedelta(seconds=request.max_age_seconds),
                )
                receipt = ChallengeReceipt(
                    request.challenge_id, ChallengeStatus.READY, request.kind,
                    message.uid, hashlib.sha256(message.raw).hexdigest(), reference,
                )
            else:
                receipt = ChallengeReceipt(
                    request.challenge_id,
                    ChallengeStatus.AMBIGUOUS if valid else ChallengeStatus.NOT_FOUND,
                    request.kind, None, None,
                )
            self._record(request, "CHALLENGE_RESOLVED", reason=receipt.status.value.lower())
            self._outcomes[request.challenge_id] = receipt
            self._requests[request.challenge_id] = request
            self._poll_counts[request.challenge_id] = self._poll_counts.get(request.challenge_id, 0) + 1
            self._last_poll[request.challenge_id] = self.now()
            return receipt

    def consume_for_controller(self, receipt: ChallengeReceipt, *, engagement_id: str,
                               persona: str, kind: ChallengeKind) -> str:
        """Consume one secret value; caller must use a separate brokered ticket."""

        with self._lock:
            reference = receipt.material_ref
            material = self._materials.get(reference or "")
            if (receipt.status is not ChallengeStatus.READY or material is None
                    or material.challenge_id != receipt.challenge_id
                    or material.engagement_id != engagement_id
                    or material.persona != persona or material.kind is not kind
                    or self.now() >= material.expires_at):
                raise MailboxBlocked("challenge material is missing, expired, or misbound")
            self._record(self._requests[receipt.challenge_id], "MATERIAL_CONSUMED",
                         uid=receipt.source_uid, digest=receipt.source_sha256,
                         reason=kind.value.lower())
            del self._materials[reference]
            return material.value

    def require_manual(self, request: ChallengeRequest, reason: ManualReason) -> ChallengeReceipt:
        """Record a browser/legal handoff; do not solve or submit the step."""

        with self._lock:
            self._check_request(request)
            if not isinstance(reason, ManualReason):
                raise ValueError("manual handoff needs a typed reason")
            if request.challenge_id in self._outcomes:
                if self._requests[request.challenge_id] != request:
                    raise MailboxBlocked("challenge ID was reused with a different request")
                if self._outcomes[request.challenge_id].status in {
                    ChallengeStatus.READY, ChallengeStatus.MANUAL_REQUIRED,
                }:
                    return self._outcomes[request.challenge_id]
            receipt = ChallengeReceipt(request.challenge_id,
                                       ChallengeStatus.MANUAL_REQUIRED, None, None, None)
            self._record(request, "MANUAL_HANDOFF", reason=reason.value.lower())
            self._outcomes[request.challenge_id] = receipt
            self._requests[request.challenge_id] = request
            return receipt
