from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from decimal import Decimal
from pathlib import Path

import pytest

from swarm_harness.model_adapter import (
    ModelCall, ModelCallResult, ModelSuggestion, ModelTariff, ModelUsage,
    RouterHubLimits,
)
from swarm_harness.model_wallet import (
    BudgetedRouterHubProvider, LocalModelWallet, WalletDenied,
)


def wallet(tmp_path: Path, cap: str = "3") -> LocalModelWallet:
    return LocalModelWallet(tmp_path / "private" / "routerhub-wallet.jsonl", Decimal(cap))


def test_wallet_counts_cross_engagement_reservations_and_releases_only_settled_delta(tmp_path: Path) -> None:
    first = wallet(tmp_path)
    assert first.state().charged_usd == 0
    assert first.path.stat().st_mode & 0o777 == 0o600
    first.reserve("run-a:call-one", Decimal("1.50000000"))
    second = wallet(tmp_path)
    second.reserve("run-b:call-one", Decimal("1.50000000"))
    with pytest.raises(WalletDenied, match="cap reached"):
        first.reserve("run-c:call-one", Decimal("0.00000001"))
    state = second.settle("run-a:call-one", Decimal("0.25000000"))
    assert state.charged_usd == Decimal("1.75000000")
    assert state.outstanding_usd == Decimal("1.50000000")
    assert state.settled_usd == Decimal("0.25000000")
    with pytest.raises(WalletDenied, match="already exists"):
        first.reserve("run-a:call-one", Decimal("0.1"))
    with pytest.raises(WalletDenied, match="outstanding"):
        second.settle("run-a:call-one", Decimal("0.1"))
    with pytest.raises(WalletDenied, match="cap or ledger sequence"):
        wallet(tmp_path, "2").state()


def test_concurrent_local_process_style_reservations_cannot_cross_cap(tmp_path: Path) -> None:
    path = wallet(tmp_path, "1").path

    def try_reserve(index: int) -> bool:
        local = LocalModelWallet(path, Decimal("1"))
        try:
            local.reserve(f"call-{index}", Decimal("0.2"))
            return True
        except WalletDenied:
            return False

    with ThreadPoolExecutor(max_workers=12) as pool:
        admitted = list(pool.map(try_reserve, range(20)))
    assert sum(admitted) == 5
    assert LocalModelWallet(path, Decimal("1")).state().charged_usd == Decimal("1")


def test_partial_or_malformed_ledger_fails_closed(tmp_path: Path) -> None:
    local = wallet(tmp_path)
    local.reserve("call-one", Decimal("0.01"))
    with local.path.open("ab") as handle:
        handle.write(b'{"type":"RESERVE"')
    with pytest.raises(WalletDenied, match="partial append"):
        local.reserve("call-two", Decimal("0.01"))


class _FakeProvider:
    def __init__(self, *, failure: bool = False) -> None:
        self.tariff = ModelTariff(
            "synthetic-model", Decimal("1"), Decimal("1"), Decimal("2"),
            datetime.now(timezone.utc),
        )
        self.limits = RouterHubLimits(input_token_ceiling=100, max_output_tokens=50)
        self.failure = failure
        self.calls = 0

    def suggest(self, _lease, call, *, reservation_key=None):
        self.calls += 1
        if self.failure:
            raise TimeoutError("synthetic ambiguous provider outcome")
        return ModelCallResult(
            ModelSuggestion("defer", "defer", call.evidence_ids),
            ModelUsage(50, 0, 10), Decimal("0.00007000"),
            reservation_key, "synthetic-model", "synthetic-id",
        )


def test_budgeted_provider_reserves_before_dispatch_and_keeps_uncertain_full_charge(tmp_path: Path) -> None:
    local = wallet(tmp_path)
    call = ModelCall("synthetic planning", ("a" * 64,), ("defer",))
    good = _FakeProvider()
    provider = BudgetedRouterHubProvider(good, local)
    result = provider.suggest(None, call, reservation_key="planner:one")
    assert result.charged_usd == Decimal("0.00007000")
    assert local.state().settled_usd == Decimal("0.00007000")
    with pytest.raises(WalletDenied, match="already exists"):
        provider.suggest(None, call, reservation_key="planner:one")
    assert good.calls == 1
    failed = _FakeProvider(failure=True)
    reserve = failed.tariff.reserve_ceiling(100, 50)
    with pytest.raises(TimeoutError):
        BudgetedRouterHubProvider(failed, local).suggest(None, call, reservation_key="planner:two")
    assert local.state().outstanding_usd == reserve
    with pytest.raises(WalletDenied, match="already exists"):
        BudgetedRouterHubProvider(failed, local).suggest(None, call, reservation_key="planner:two")
    assert failed.calls == 1
