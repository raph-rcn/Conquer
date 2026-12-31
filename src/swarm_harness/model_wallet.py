"""Local cross-engagement RouterHub cap with crash-conservative accounting.

Each reserve/settle is an append-only, fsynced event under an OS file lock.
An incomplete write makes the ledger unreadable and blocks further calls;
an uncertain provider outcome keeps its full reservation charged. This is a
single-machine budget boundary, not a distributed VPS wallet or provider bill.
"""

from __future__ import annotations

from dataclasses import dataclass
from decimal import Decimal, InvalidOperation
import fcntl
import json
import os
from pathlib import Path
import re
import stat
from typing import Protocol

from .coordination import Lease
from .model_adapter import (
    ModelCall, ModelCallResult, ModelCallUncertain, ModelTariff,
    RouterHubLimits,
)


_KEY = re.compile(r"[A-Za-z0-9][A-Za-z0-9:_.-]{0,199}\Z")
_UNIT = Decimal("0.00000001")


class WalletDenied(ValueError):
    """The local cap, ledger integrity, or reservation uniqueness blocks a call."""


@dataclass(frozen=True, slots=True)
class WalletState:
    cap_usd: Decimal
    charged_usd: Decimal
    settled_usd: Decimal
    outstanding_usd: Decimal
    reservations: int


def _money(value: Decimal) -> Decimal:
    if (not isinstance(value, Decimal) or not value.is_finite()
            or value < 0 or value.as_tuple().exponent < -8):
        raise WalletDenied("wallet amount must be a nonnegative Decimal with at most eight places")
    return value.quantize(_UNIT)


class LocalModelWallet:
    """One trusted, private ledger shared by all local engagement processes."""

    def __init__(self, path: str | Path, cap_usd: Decimal) -> None:
        self.path = Path(path)
        self.cap_usd = _money(cap_usd)
        if self.cap_usd <= 0 or self.cap_usd > Decimal("3"):
            raise WalletDenied("local RouterHub cap must be positive and at most $3")
        if self.path.is_dir():
            raise WalletDenied("wallet path is a directory")

    def _open_locked(self) -> tuple[int, bool]:
        self.path.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
        flags = os.O_RDWR | getattr(os, "O_NOFOLLOW", 0)
        try:
            fd = os.open(self.path, flags | os.O_CREAT | os.O_EXCL, 0o600)
            created = True
        except FileExistsError:
            fd = os.open(self.path, flags)
            created = False
        try:
            if not stat.S_ISREG(os.fstat(fd).st_mode) or os.fstat(fd).st_mode & 0o077:
                raise WalletDenied("wallet ledger must be a private regular file")
            fcntl.flock(fd, fcntl.LOCK_EX)
            if created:
                self._append(fd, {"type": "INIT", "cap_usd": str(self.cap_usd)})
            return fd, created
        except BaseException:
            os.close(fd)
            raise

    @staticmethod
    def _append(fd: int, record: dict[str, str]) -> None:
        raw = (json.dumps(record, sort_keys=True, separators=(",", ":")) + "\n").encode("utf-8")
        os.lseek(fd, 0, os.SEEK_END)
        offset = 0
        while offset < len(raw):
            offset += os.write(fd, raw[offset:])
        os.fsync(fd)

    def _read(self, fd: int) -> tuple[dict[str, tuple[Decimal, Decimal | None]], WalletState]:
        size = os.fstat(fd).st_size
        if size < 1 or size > 1024 * 1024:
            raise WalletDenied("wallet ledger is empty or oversized")
        os.lseek(fd, 0, os.SEEK_SET)
        raw = os.read(fd, size)
        if len(raw) != size or not raw.endswith(b"\n"):
            raise WalletDenied("wallet ledger has a partial append")
        try:
            rows = [json.loads(line) for line in raw.splitlines()]
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise WalletDenied("wallet ledger is malformed") from exc
        if (not rows or rows[0] != {"type": "INIT", "cap_usd": str(self.cap_usd)}
                or len(rows) > 8193):
            raise WalletDenied("wallet cap or ledger sequence disagrees")
        reservations: dict[str, tuple[Decimal, Decimal | None]] = {}
        for row in rows[1:]:
            if not isinstance(row, dict):
                raise WalletDenied("wallet event is malformed")
            kind = row.get("type")
            key = row.get("key")
            amount = row.get("amount_usd")
            if (set(row) != {"type", "key", "amount_usd"}
                    or not isinstance(key, str) or _KEY.fullmatch(key) is None
                    or not isinstance(amount, str)):
                raise WalletDenied("wallet event has invalid fields")
            try:
                cost = _money(Decimal(amount))
            except (InvalidOperation, WalletDenied) as exc:
                raise WalletDenied("wallet event amount is invalid") from exc
            if kind == "RESERVE":
                if key in reservations or cost <= 0:
                    raise WalletDenied("wallet reservation is duplicated or empty")
                reservations[key] = (cost, None)
            elif kind == "SETTLE":
                old = reservations.get(key)
                if old is None or old[1] is not None or cost > old[0]:
                    raise WalletDenied("wallet settlement has no valid outstanding reserve")
                reservations[key] = (old[0], cost)
            else:
                raise WalletDenied("wallet event type is unknown")
        outstanding = sum((reserved for reserved, settled in reservations.values()
                           if settled is None), Decimal(0))
        settled = sum((amount for _, amount in reservations.values()
                       if amount is not None), Decimal(0))
        charged = outstanding + settled
        if charged > self.cap_usd:
            raise WalletDenied("wallet ledger exceeds its cap")
        return reservations, WalletState(
            self.cap_usd, charged, settled, outstanding, len(reservations),
        )

    def state(self) -> WalletState:
        fd, _created = self._open_locked()
        try:
            return self._read(fd)[1]
        finally:
            os.close(fd)

    def reserve(self, key: str, amount_usd: Decimal) -> WalletState:
        if not isinstance(key, str) or _KEY.fullmatch(key) is None:
            raise WalletDenied("model reservation key is invalid")
        amount = _money(amount_usd)
        if amount <= 0:
            raise WalletDenied("model reserve must be positive")
        fd, _created = self._open_locked()
        try:
            reservations, state = self._read(fd)
            if key in reservations:
                raise WalletDenied("model reservation already exists; no paid retry")
            if state.charged_usd + amount > self.cap_usd:
                raise WalletDenied("RouterHub local wallet cap reached")
            self._append(fd, {"type": "RESERVE", "key": key, "amount_usd": str(amount)})
            return self._read(fd)[1]
        finally:
            os.close(fd)

    def settle(self, key: str, amount_usd: Decimal) -> WalletState:
        if not isinstance(key, str) or _KEY.fullmatch(key) is None:
            raise WalletDenied("model reservation key is invalid")
        amount = _money(amount_usd)
        fd, _created = self._open_locked()
        try:
            reservations, _state = self._read(fd)
            current = reservations.get(key)
            if current is None or current[1] is not None or amount > current[0]:
                raise WalletDenied("model settlement disagrees with outstanding reserve")
            self._append(fd, {"type": "SETTLE", "key": key, "amount_usd": str(amount)})
            return self._read(fd)[1]
        finally:
            os.close(fd)


class _PricedProvider(Protocol):
    tariff: ModelTariff
    limits: RouterHubLimits

    def suggest(
        self, lease: Lease, call: ModelCall, *, reservation_key: str | None = None,
    ) -> ModelCallResult: ...


class BudgetedRouterHubProvider:
    """Reserve locally before the provider's per-engagement Postgres reserve."""

    def __init__(self, provider: _PricedProvider, wallet: LocalModelWallet) -> None:
        self.provider = provider
        self.wallet = wallet

    def suggest(
        self, lease: Lease, call: ModelCall, *, reservation_key: str | None = None,
    ) -> ModelCallResult:
        if not reservation_key:
            raise WalletDenied("durable model reservation key is required")
        reserve = self.provider.tariff.reserve_ceiling(
            self.provider.limits.input_token_ceiling,
            self.provider.limits.max_output_tokens,
        )
        self.wallet.reserve(reservation_key, reserve)
        # Any exception leaves the full local reserve charged. That includes
        # a provider timeout, invalid output, and a crash after remote billing.
        result = self.provider.suggest(lease, call, reservation_key=reservation_key)
        if result.reservation_key != reservation_key or result.charged_usd > reserve:
            raise ModelCallUncertain(reservation_key, "local wallet settlement disagrees")
        try:
            self.wallet.settle(reservation_key, result.charged_usd)
        except (OSError, WalletDenied) as exc:
            raise ModelCallUncertain(reservation_key, "local wallet settlement failed") from exc
        return result
