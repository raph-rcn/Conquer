"""Controller-only mail challenge tests; no external IMAP or target traffic."""

from __future__ import annotations

from dataclasses import replace
from datetime import datetime, timedelta, timezone
from email.message import EmailMessage
import json
import os
from pathlib import Path
import ssl
import stat

import pytest

from swarm_harness.contracts import EngagementPolicy
from swarm_harness.mailbox_prerequisites import (
    ChallengeKind, ChallengeRequest, ChallengeStatus, ImapAccess,
    ImapTlsMailboxReader, JsonlMailboxAudit, MailboxBlocked,
    MailboxMessage, MailChallengeController, ManualReason, SecretReference,
)


START = datetime(2026, 12, 31, 12, 0, tzinfo=timezone.utc)
ORIGIN = "https://target.example:443"
ALIAS = "controlled+case1@research.example"


def _policy() -> EngagementPolicy:
    return EngagementPolicy(
        engagement_id="local-mail", allowed_origins=("https://target.example",),
        allowed_personas=("owner", "peer"),
        allowed_actions=("authenticate", "read"),
    )


def _request(kind: ChallengeKind, *, challenge_id: str = "otp-1") -> ChallengeRequest:
    return ChallengeRequest(
        challenge_id=challenge_id, engagement_id="local-mail", persona="owner",
        expected_recipient=ALIAS,
        allowed_sender_addresses=("verify@target.example",),
        allowed_sender_domains=("target.example",),
        action_origin=ORIGIN, action_path_prefixes=("/verify",),
        kind=kind, issued_at=START,
    )


def _message(uid: str, *, sender: str = "Verify <verify@target.example>",
             recipient: str = ALIAS, body: str = "Your verification code is 482731.",
             html_body: str | None = None,
             received_at: datetime = START + timedelta(seconds=10)) -> MailboxMessage:
    email = EmailMessage()
    email["From"] = sender
    email["To"] = recipient
    email["Subject"] = "Controlled account verification"
    email.set_content(body)
    if html_body is not None:
        email.add_alternative(html_body, subtype="html")
    return MailboxMessage(uid, received_at, email.as_bytes())


class FakeMailbox:
    def __init__(self, *messages: MailboxMessage):
        self.messages = tuple(messages)
        self.calls: list[tuple[datetime, int]] = []

    def fetch_recent(self, since: datetime, limit: int) -> tuple[MailboxMessage, ...]:
        self.calls.append((since, limit))
        return self.messages


def _controller(tmp_path: Path, reader: FakeMailbox) -> tuple[MailChallengeController, JsonlMailboxAudit]:
    audit = JsonlMailboxAudit(tmp_path / "mail-audit")
    return MailChallengeController(
        _policy(), reader, audit, now=lambda: START + timedelta(seconds=30),
    ), audit


def test_fresh_exact_alias_otp_is_one_use_and_audit_is_redacted(tmp_path: Path) -> None:
    reader = FakeMailbox(
        _message("1", sender="Impostor <verify@target.example.attacker.invalid>"),
        _message("2", recipient="controlled+wrong@research.example"),
        _message("3", body="Postal code 482731", received_at=START - timedelta(seconds=1)),
        _message("5", body="Postal code 482731"),
        _message("4"),
    )
    controller, audit = _controller(tmp_path, reader)
    request = _request(ChallengeKind.OTP)
    receipt = controller.collect(request)
    assert receipt.status is ChallengeStatus.READY
    assert receipt.source_uid == "4"
    assert controller.collect(request) is receipt  # Stable controller decision.
    assert len(reader.calls) == 1
    with pytest.raises(MailboxBlocked):
        controller.collect(replace(request, persona="peer"))
    with pytest.raises(MailboxBlocked):
        controller.consume_for_controller(
            receipt, engagement_id="local-mail", persona="peer", kind=ChallengeKind.OTP,
        )
    assert controller.consume_for_controller(
        receipt, engagement_id="local-mail", persona="owner", kind=ChallengeKind.OTP,
    ) == "482731"
    with pytest.raises(MailboxBlocked):
        controller.consume_for_controller(
            receipt, engagement_id="local-mail", persona="owner", kind=ChallengeKind.OTP,
        )
    audit_text = audit.path.read_text()
    assert "482731" not in audit_text + repr(receipt)
    assert ALIAS not in audit_text
    assert "target.example.attacker.invalid" not in audit_text
    records = [json.loads(line) for line in audit_text.splitlines()]
    assert [row["event_type"] for row in records].count("MESSAGE_REJECTED") == 4
    assert [row["event_type"] for row in records].count("MESSAGE_MATCHED") == 1
    assert records[-1]["event_type"] == "MATERIAL_CONSUMED"
    assert stat.S_IMODE(os.stat(audit.path).st_mode) == 0o600


def test_action_link_is_exact_origin_and_path_scoped_without_following(tmp_path: Path) -> None:
    evil = _message(
        "1", body="Confirm your account",
        html_body='<a href="https://target.example.attacker.invalid/verify?token=bad">Confirm</a>',
    )
    wrong_path = _message(
        "2", body="Confirm your account",
        html_body='<a href="https://target.example/verify-evil?token=bad">Confirm</a>',
    )
    valid_url = "https://target.example/verify/email?token=opaque-local-token"
    good = _message(
        "3", body="Confirm your account",
        html_body=f'<a href="{valid_url}">Confirm</a>',
    )
    controller, audit = _controller(tmp_path, FakeMailbox(evil, wrong_path, good))
    receipt = controller.collect(_request(ChallengeKind.ACTION_LINK, challenge_id="link-1"))
    assert receipt.status is ChallengeStatus.READY
    assert receipt.source_uid == "3"
    assert valid_url not in audit.path.read_text() + repr(receipt)
    assert controller.consume_for_controller(
        receipt, engagement_id="local-mail", persona="owner", kind=ChallengeKind.ACTION_LINK,
    ) == valid_url
    # No HTTP client is provided by this component; consumption only returns
    # material to the privileged controller for a separate, admitted ticket.


def test_ambiguous_messages_and_manual_gate_do_not_issue_material(tmp_path: Path) -> None:
    controller, audit = _controller(tmp_path, FakeMailbox(_message("1"), _message("2")))
    receipt = controller.collect(_request(ChallengeKind.OTP))
    assert receipt.status is ChallengeStatus.AMBIGUOUS
    assert receipt.material_ref is None
    with pytest.raises(MailboxBlocked):
        controller.consume_for_controller(
            receipt, engagement_id="local-mail", persona="owner", kind=ChallengeKind.OTP,
        )
    handoff = controller.require_manual(
        _request(ChallengeKind.OTP, challenge_id="captcha-step"), ManualReason.CAPTCHA,
    )
    assert handoff.status is ChallengeStatus.MANUAL_REQUIRED
    assert handoff.material_ref is None
    assert "captcha" in audit.path.read_text()


def test_not_found_can_poll_again_only_within_bounded_interval(tmp_path: Path) -> None:
    current = [START + timedelta(seconds=10)]
    reader = FakeMailbox()
    audit = JsonlMailboxAudit(tmp_path / "mail-audit")
    controller = MailChallengeController(
        _policy(), reader, audit, now=lambda: current[0],
    )
    request = replace(_request(ChallengeKind.OTP), max_polls=2)
    first = controller.collect(request)
    assert first.status is ChallengeStatus.NOT_FOUND
    reader.messages = (_message("8"),)
    assert controller.collect(request) is first
    assert len(reader.calls) == 1
    current[0] += timedelta(seconds=5)
    second = controller.collect(request)
    assert second.status is ChallengeStatus.READY
    assert len(reader.calls) == 2
    assert "482731" not in audit.path.read_text()


def test_imap_tls_reader_resolves_secret_references_only_inside_controller() -> None:
    raw = _message("7").raw
    resolved: list[str] = []
    connection_calls: list[tuple[str, int, int]] = []

    class FakeImap:
        def login(self, username, password):
            assert (username, password) == ("private-mail-user", "private-mail-password")
            return "OK", [b"logged in"]

        def select(self, folder, readonly=False):
            assert (folder, readonly) == ("INBOX", True)
            return "OK", [b"1"]

        def uid(self, command, *args):
            if command == "search":
                assert args[1] == "SINCE"
                return "OK", [b"7"]
            assert command == "fetch"
            assert args == (b"7", "(BODY.PEEK[]<0.65537> INTERNALDATE)")
            return "OK", [(b'7 (INTERNALDATE "31-Dec-2026 12:00:10 +0000")', raw)]

        def logout(self):
            return "BYE", []

    def resolve(reference: SecretReference) -> str:
        resolved.append(reference.name)
        return {"vault:mail/user": "private-mail-user",
                "vault:mail/password": "private-mail-password"}[reference.name]

    def connect(host, port, *, ssl_context, timeout):
        assert ssl_context.verify_mode == ssl.CERT_REQUIRED
        connection_calls.append((host, port, timeout))
        return FakeImap()

    access = ImapAccess(
        host="imap.research.example", allowed_hosts=("imap.research.example",),
        username_ref=SecretReference("vault:mail/user"),
        password_ref=SecretReference("vault:mail/password"),
    )
    reader = ImapTlsMailboxReader(access, resolve, connection_factory=connect)
    rows = reader.fetch_recent(START, 4)
    assert len(rows) == 1 and rows[0].uid == "7"
    assert resolved == ["vault:mail/user", "vault:mail/password"]
    assert connection_calls == [("imap.research.example", 993, 10)]
    assert "private-mail-password" not in repr(access) + repr(reader) + repr(rows)
    with pytest.raises(ValueError):
        ImapAccess("127.0.0.1", ("imap.research.example",),
                   access.username_ref, access.password_ref)


def test_imap_reader_refuses_oversized_partial_message_without_secret_error() -> None:
    class OversizedImap:
        def login(self, _user, _password):
            return "OK", []

        def select(self, _folder, readonly=False):
            assert readonly
            return "OK", []

        def uid(self, command, *_args):
            if command == "search":
                return "OK", [b"1"]
            return "OK", [(b'1 (INTERNALDATE "31-Dec-2026 12:00:10 +0000")',
                           b"X" * (64 * 1024 + 1))]

        def logout(self):
            return "BYE", []

    access = ImapAccess(
        "imap.research.example", ("imap.research.example",),
        SecretReference("vault:mail/user"), SecretReference("vault:mail/password"),
    )
    reader = ImapTlsMailboxReader(
        access, lambda _ref: "private-mail-password",
        connection_factory=lambda *_args, **_kwargs: OversizedImap(),
    )
    with pytest.raises(MailboxBlocked) as exc:
        reader.fetch_recent(START, 1)
    assert "exceeds size bound" in str(exc.value)
    assert "private-mail-password" not in str(exc.value)
