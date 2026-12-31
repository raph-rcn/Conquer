"""A model proposal selects a controller-owned test on a synthetic app."""

from __future__ import annotations

from datetime import datetime, timezone
from decimal import Decimal
import json
import os
from pathlib import Path
from uuid import uuid4

import psycopg
from psycopg import sql
import pytest

from swarm_harness.contracts import CandidateStatus, TicketStatus
from swarm_harness.local_demo import run_local_demo
from swarm_harness.model_adapter import (
    FLASH_1214_ABLITERATED, ModelTariff, RouterHubChatAdapter,
)
from swarm_harness.model_wallet import BudgetedRouterHubProvider, LocalModelWallet
from swarm_harness.storage import PostgresStore


def test_budgeted_routerhub_choice_admits_and_executes_local_test(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    dsn = os.environ.get("TEST_DATABASE_URL")
    if not dsn:
        pytest.skip("set TEST_DATABASE_URL for PostgreSQL integration test")
    sent: list[dict] = []

    def fake_post(self: RouterHubChatAdapter, body: bytes):
        request = json.loads(body)
        sent.append(request)
        allowed = json.loads(request["messages"][1]["content"])
        assert allowed["permitted_proposals"] == ["test_cross_tenant_read", "defer"]
        response = {
            "id": "synthetic-choice-" + uuid4().hex,
            "model": FLASH_1214_ABLITERATED,
            "choices": [{"finish_reason": "stop", "message": {
                "role": "assistant",
                "content": json.dumps({
                    "summary": "The owner and peer captures support an exact read test.",
                    "proposed_action": "test_cross_tenant_read",
                    "evidence_ids": allowed["evidence_ids"],
                }),
            }}],
            "usage": {"prompt_tokens": 240, "completion_tokens": 80,
                      "total_tokens": 320},
        }
        return 200, json.dumps(response).encode()

    monkeypatch.setattr(RouterHubChatAdapter, "_post", fake_post)
    tariff = ModelTariff(
        FLASH_1214_ABLITERATED, Decimal("0.10"), Decimal("0.03"),
        Decimal("0.55"), datetime.now(timezone.utc),
    )
    wallet = LocalModelWallet(tmp_path / "routerhub-wallet.jsonl", Decimal("3"))

    def provider(store: PostgresStore):
        return BudgetedRouterHubProvider(
            RouterHubChatAdapter(store, api_key="synthetic-test-key", tariff=tariff),
            wallet,
        )

    schema = "model_execution_" + uuid4().hex
    try:
        result = run_local_demo(
            dsn, tmp_path, schema,
            proposal_provider_factory=provider,
            model_budget_usd=Decimal("0.001"),
        )
        assert len(sent) == 1
        assert result.planner_status is TicketStatus.PLANNED
        assert result.candidate_status is CandidateStatus.VERIFIED
        assert result.report_path.exists()
        spent, outstanding, cap = PostgresStore(
            dsn, result.engagement_id, result.schema,
        ).model_spend_usage()
        assert spent > 0 and outstanding == 0 and cap == Decimal("0.001")
        assert wallet.state().settled_usd == spent
        assert wallet.state().outstanding_usd == 0
    finally:
        with psycopg.connect(dsn) as connection:
            connection.execute(sql.SQL("DROP SCHEMA IF EXISTS {} CASCADE").format(sql.Identifier(schema)))


def test_paid_local_demo_requires_shared_wallet_before_schema_creation(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="budgeted provider"):
        run_local_demo(
            "postgresql://unused.invalid/none", tmp_path,
            proposal_provider_factory=None, model_budget_usd=Decimal("0.1"),
        )
    assert not list(tmp_path.iterdir())
