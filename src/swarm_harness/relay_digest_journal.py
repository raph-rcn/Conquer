"""Controller-side digest receipts for one-use, lease-bound relay requests.

This optional local boundary records no HTTP values. A controller-held HMAC key
authenticates the exact request and the response delivered by the relay. The
receipt in the response binds a worker capture to one reservation and grant.
"""

from __future__ import annotations

import base64
from contextlib import contextmanager
from dataclasses import dataclass
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import sqlite3
from threading import RLock
from typing import Iterator, Sequence


_RECEIPT = re.compile(r"[A-Za-z0-9_-]{32}\Z")
RECEIPT_HEADER = "X-Swarm-Egress-Receipt"


class RelayEvidenceMismatch(ValueError):
    """The relay has no matching durable record for a worker capture."""


@dataclass(frozen=True, slots=True)
class GrantBinding:
    token: str
    reservation_key: str
    method: str
    url: str


def _encoded(raw: bytes) -> str:
    return base64.b64encode(raw).decode("ascii")


def _request(method: str, url: str, headers: Sequence[tuple[str, str]], body: bytes) -> bytes:
    return json.dumps({
        "method": method, "url": url, "headers": list(headers), "body_b64": _encoded(body),
    }, sort_keys=True, separators=(",", ":")).encode()


def _response(status: int, headers: Sequence[tuple[str, str]], body: bytes, pin: str) -> bytes:
    return json.dumps({
        "status": status, "headers": list(headers), "body_b64": _encoded(body), "pinned_ip": pin,
    }, sort_keys=True, separators=(",", ":")).encode()


def _pairs(value: object) -> tuple[tuple[str, str], ...]:
    if not isinstance(value, list) or any(
        not isinstance(pair, list) or len(pair) != 2
        or not all(isinstance(part, str) for part in pair)
        for pair in value
    ):
        raise RelayEvidenceMismatch("Capture headers are malformed")
    return tuple((pair[0], pair[1]) for pair in value)


def _decode(value: object) -> bytes:
    if not isinstance(value, str):
        raise RelayEvidenceMismatch("Capture body is malformed")
    try:
        return base64.b64decode(value, validate=True)
    except ValueError as exc:
        raise RelayEvidenceMismatch("Capture body is malformed") from exc


class RelayDigestJournal:
    """Durable, secret-free HMAC journal for a disposable relay path.

    The HMAC key is supplied by the controller and must survive a process
    restart outside this database. A missing key must fail closed; this class
    never generates or persists it silently.
    """

    def __init__(self, path: str | Path, *, key: bytes) -> None:
        self.path = Path(path)
        if not isinstance(key, bytes) or len(key) < 32:
            raise ValueError("Relay journal requires a controller-held 32-byte key")
        if (not self.path.parent.is_dir() or self.path.parent.is_symlink()
                or self.path.parent.stat().st_mode & 0o077 or self.path.is_symlink()):
            raise ValueError("Relay journal needs an existing private directory and regular path")
        self._key = key
        self._lock = RLock()
        flags = os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(self.path, flags, 0o600)
        try:
            if os.fstat(fd).st_mode & 0o077:
                raise ValueError("Relay journal file must be owner-only")
        finally:
            os.close(fd)
        with self._connect() as conn:
            conn.execute("""CREATE TABLE IF NOT EXISTS relay_receipts (
                receipt_digest TEXT PRIMARY KEY,
                grant_digest TEXT NOT NULL UNIQUE,
                reservation_hmac TEXT NOT NULL,
                ticket_id TEXT NOT NULL,
                lease_id TEXT NOT NULL,
                request_hmac TEXT NOT NULL,
                response_hmac TEXT NOT NULL,
                capture_id TEXT UNIQUE
            )""")

    @contextmanager
    def _connect(self) -> Iterator[sqlite3.Connection]:
        conn = sqlite3.connect(self.path, timeout=5)
        conn.execute("PRAGMA synchronous=FULL")
        try:
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    def _mac(self, value: bytes) -> str:
        return hmac.new(self._key, value, hashlib.sha256).hexdigest()

    def record_forward(
        self, *, receipt: str, grant_token: str, reservation_key: str,
        ticket_id: str, lease_id: str, method: str, url: str,
        request_headers: Sequence[tuple[str, str]], request_body: bytes,
        status: int, response_headers: Sequence[tuple[str, str]],
        response_body: bytes, pinned_ip: str,
    ) -> None:
        if not _RECEIPT.fullmatch(receipt) or not all(
            isinstance(value, str) and value for value in
            (grant_token, reservation_key, ticket_id, lease_id, method, url)
        ):
            raise ValueError("Relay receipt binding is malformed")
        with self._lock, self._connect() as conn:
            conn.execute("""INSERT INTO relay_receipts
                (receipt_digest, grant_digest, reservation_hmac, ticket_id,
                 lease_id, request_hmac, response_hmac)
                VALUES (?, ?, ?, ?, ?, ?, ?)""", (
                hashlib.sha256(receipt.encode()).hexdigest(),
                hashlib.sha256(grant_token.encode()).hexdigest(),
                self._mac(reservation_key.encode()), ticket_id, lease_id,
                self._mac(_request(method, url, request_headers, request_body)),
                self._mac(_response(status, response_headers, response_body, pinned_ip)),
            ))

    def reconcile_capture(
        self, *, ticket_id: str, lease_id: str, capture_id: str,
        capture_bytes: bytes, grants: Sequence[GrantBinding],
    ) -> None:
        """Claim one receipt only if an uploaded capture equals the relay view."""

        self._check_capture(
            ticket_id=ticket_id, lease_id=lease_id, capture_id=capture_id,
            capture_bytes=capture_bytes, grants=grants, claim=True,
        )

    def verify_exchange(
        self, *, ticket_id: str, lease_id: str, evidence_hash: str,
        capture_bytes: bytes, grants: Sequence[GrantBinding],
    ) -> None:
        """Check a result reference without claiming a workflow capture ID.

        Read hunter and verifier modes upload raw exchanges but do not use the
        workflow mapper. Their result and negative-proof refs still need the
        same exact relay receipt before the controller accepts them.
        """

        if hashlib.sha256(capture_bytes).hexdigest() != evidence_hash:
            raise RelayEvidenceMismatch("Result artifact digest disagrees")
        self._check_capture(
            ticket_id=ticket_id, lease_id=lease_id, capture_id=None,
            capture_bytes=capture_bytes, grants=grants, claim=False,
        )

    def _check_capture(
        self, *, ticket_id: str, lease_id: str, capture_id: str | None,
        capture_bytes: bytes, grants: Sequence[GrantBinding], claim: bool,
    ) -> None:
        try:
            capture = json.loads(capture_bytes)
            if not isinstance(capture, dict) or set(capture) != {
                "method", "url", "request_headers", "request_body_b64", "status",
                "response_headers", "response_body_b64", "pinned_ip",
            }:
                raise RelayEvidenceMismatch("Capture shape is malformed")
            method, url, status, pin = (
                capture["method"], capture["url"], capture["status"], capture["pinned_ip"],
            )
            if (not isinstance(method, str) or not isinstance(url, str)
                    or not isinstance(status, int) or isinstance(status, bool)
                    or not isinstance(pin, str)):
                raise RelayEvidenceMismatch("Capture metadata is malformed")
            request_headers = _pairs(capture["request_headers"])
            response_headers = _pairs(capture["response_headers"])
            request_body = _decode(capture["request_body_b64"])
            response_body = _decode(capture["response_body_b64"])
        except (UnicodeDecodeError, json.JSONDecodeError, TypeError) as exc:
            raise RelayEvidenceMismatch("Capture is malformed") from exc
        receipts = [value for name, value in response_headers if name.lower() == RECEIPT_HEADER.lower()]
        if len(receipts) != 1 or _RECEIPT.fullmatch(receipts[0]) is None:
            raise RelayEvidenceMismatch("Capture lacks one relay receipt")
        compatible = {
            (hashlib.sha256(binding.token.encode()).hexdigest(),
             self._mac(binding.reservation_key.encode()))
            for binding in grants if binding.method == method and binding.url == url
        }
        if not compatible:
            raise RelayEvidenceMismatch("Capture has no current exact grant")
        request_mac = self._mac(_request(method, url, request_headers, request_body))
        response_mac = self._mac(_response(status, response_headers, response_body, pin))
        receipt_digest = hashlib.sha256(receipts[0].encode()).hexdigest()
        with self._lock, self._connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            row = conn.execute(
                "SELECT * FROM relay_receipts WHERE receipt_digest=?", (receipt_digest,),
            ).fetchone()
            if (row is None or row[3] != ticket_id or row[4] != lease_id
                    or (row[1], row[2]) not in compatible
                    or row[5] != request_mac or row[6] != response_mac
                    or (claim and row[7] not in {None, capture_id})):
                raise RelayEvidenceMismatch("Uploaded capture differs from relay receipt")
            if claim and row[7] is None:
                try:
                    conn.execute(
                        "UPDATE relay_receipts SET capture_id=? WHERE receipt_digest=?",
                        (capture_id, receipt_digest),
                    )
                except sqlite3.IntegrityError as exc:
                    raise RelayEvidenceMismatch("Capture ID was already claimed") from exc
