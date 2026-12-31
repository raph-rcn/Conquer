"""One-call RouterHub pilot uses local mock transport and durable accounting."""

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

from swarm_harness.model_adapter import (
    FLASH_1214_ABLITERATED, ModelTariff, RouterHubChatAdapter, RouterHubLimits,
)
from swarm_harness.routerhub_pilot import load_routerhub_api_key, run_synthetic_routerhub_probe
from swarm_harness.model_wallet import LocalModelWallet
from swarm_harness.storage import PostgresStore


def tariff() -> ModelTariff:
    return ModelTariff(
        FLASH_1214_ABLITERATED, Decimal("0.10"), Decimal("0.03"), Decimal("0.55"),
        datetime.now(timezone.utc),
    )


def test_key_loader_reads_only_exact_names_without_shell_expansion(tmp_path: Path) -> None:
    env_file = tmp_path / ".env"
    env_file.write_text(
        "NOT_ROUTERHUB_API_KEY=wrong\n"
        "HERMES_CUSTOM_ROUTERHUB_SI_4050614B_API_KEY='synthetic-key'\n"
        "IGNORED=$(touch /tmp/never-run-by-loader)\n",
    )
    assert load_routerhub_api_key(env_file, environment={}) == "synthetic-key"
    assert load_routerhub_api_key(env_file, environment={"ROUTERHUB_API_KEY": "env-key"}) == "env-key"
    with pytest.raises(ValueError, match="more than once"):
        env_file.write_text("ROUTERHUB_API_KEY=first\nROUTERHUB_API_KEY=second\n")
        load_routerhub_api_key(env_file, environment={})


@pytest.fixture
def test_dsn() -> str:
    dsn = os.environ.get("TEST_DATABASE_URL")
    if not dsn:
        pytest.skip("set TEST_DATABASE_URL for PostgreSQL integration tests")
    return dsn


def _drop(dsn: str, schema: str) -> None:
    with psycopg.connect(dsn) as conn:
        conn.execute(sql.SQL("DROP SCHEMA {} CASCADE").format(sql.Identifier(schema)))


def test_valid_synthetic_suggestion_settles_and_records_ticket(
    tmp_path: Path, test_dsn: str, monkeypatch: pytest.MonkeyPatch,
) -> None:
    sent: list[dict] = []

    def fake_post(self: RouterHubChatAdapter, body: bytes):
        request = json.loads(body)
        sent.append(request)
        user = json.loads(request["messages"][1]["content"])
        response = {
            "id": "synthetic-request-" + uuid4().hex,
            "model": FLASH_1214_ABLITERATED,
            "choices": [{"finish_reason": "stop", "message": {
                "role": "assistant", "content": json.dumps({
                    "summary": "Review the two synthetic captures.",
                    "proposed_action": "review_evidence",
                    "evidence_ids": list(user["evidence_ids"]),
                }),
            }}],
            "usage": {"prompt_tokens": 240, "completion_tokens": 64, "total_tokens": 304},
        }
        return 200, json.dumps(response).encode()

    monkeypatch.setattr(RouterHubChatAdapter, "_post", fake_post)
    result = run_synthetic_routerhub_probe(
        test_dsn, tmp_path, api_key="synthetic-test-key", tariff=tariff(),
        wallet=LocalModelWallet(tmp_path / "routerhub-wallet.jsonl", Decimal("3")),
    )
    try:
        assert result.status == "VALID_SUGGESTION"
        assert result.proposed_action == "review_evidence"
        assert len(sent) == 1 and sent[0]["model"] == FLASH_1214_ABLITERATED
        assert result.charged_usd == Decimal("0.00005920")
        assert result.outstanding_usd == 0
        assert result.budget_usd == Decimal("0.001")
        assert result.prompt_tokens == 240 and result.completion_tokens == 64
        store = PostgresStore(test_dsn, result.engagement_id, result.schema)
        assert store.model_spend_usage() == (result.charged_usd, Decimal("0"), result.budget_usd)
        assert any(row["event_type"] == "WORKER_RESULT" and row["ticket_id"] == result.ticket_id
                   for row in store.events())
    finally:
        _drop(test_dsn, result.schema)


def test_missing_usage_stops_and_keeps_reservation(
    tmp_path: Path, test_dsn: str, monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls = [0]

    def fake_post(self: RouterHubChatAdapter, _body: bytes):
        calls[0] += 1
        return 200, json.dumps({"model": FLASH_1214_ABLITERATED, "choices": []}).encode()

    monkeypatch.setattr(RouterHubChatAdapter, "_post", fake_post)
    result = run_synthetic_routerhub_probe(
        test_dsn, tmp_path, api_key="synthetic-test-key", tariff=tariff(),
        wallet=LocalModelWallet(tmp_path / "routerhub-wallet.jsonl", Decimal("3")),
    )
    try:
        assert calls == [1]
        assert result.status == "UNCERTAIN" and result.proposed_action is None
        assert result.charged_usd == 0 and result.outstanding_usd > 0
        store = PostgresStore(test_dsn, result.engagement_id, result.schema)
        assert store.model_spend_usage()[1] == result.outstanding_usd
        assert any(row["event_type"] == "WORKER_FAILURE" for row in store.events())
    finally:
        _drop(test_dsn, result.schema)


def test_invalid_paid_suggestion_is_not_admitted(
    tmp_path: Path, test_dsn: str, monkeypatch: pytest.MonkeyPatch,
) -> None:
    def fake_post(self: RouterHubChatAdapter, body: bytes):
        evidence = json.loads(json.loads(body)["messages"][1]["content"])["evidence_ids"]
        response = {
            "model": FLASH_1214_ABLITERATED,
            "choices": [{"finish_reason": "stop", "message": {
                "role": "assistant", "content": json.dumps({
                    "summary": "Unsupported claim", "proposed_action": "verified_finding",
                    "evidence_ids": evidence,
                }),
            }}],
            "usage": {"prompt_tokens": 240, "completion_tokens": 64, "total_tokens": 304},
        }
        return 200, json.dumps(response).encode()

    monkeypatch.setattr(RouterHubChatAdapter, "_post", fake_post)
    result = run_synthetic_routerhub_probe(
        test_dsn, tmp_path, api_key="synthetic-test-key", tariff=tariff(),
        wallet=LocalModelWallet(tmp_path / "routerhub-wallet.jsonl", Decimal("3")),
    )
    try:
        assert result.status == "REJECTED_OUTPUT" and result.proposed_action is None
        assert result.charged_usd > 0 and result.outstanding_usd == 0
        store = PostgresStore(test_dsn, result.engagement_id, result.schema)
        assert any(row["event_type"] == "WORKER_FAILURE" for row in store.events())
        assert not any(row["event_type"] == "WORKER_RESULT" for row in store.events())
    finally:
        _drop(test_dsn, result.schema)


def test_cap_blocks_before_paid_dispatch(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    def forbidden_post(self: RouterHubChatAdapter, _body: bytes):
        raise AssertionError("paid request was not admitted")

    monkeypatch.setattr(RouterHubChatAdapter, "_post", forbidden_post)
    with pytest.raises(ValueError, match="cannot cover"):
        run_synthetic_routerhub_probe(
            "not-a-real-dsn", tmp_path, api_key="synthetic-test-key", tariff=tariff(),
            wallet=LocalModelWallet(tmp_path / "routerhub-wallet.jsonl", Decimal("3")),
            max_model_spend_usd=Decimal("0.0001"),
            limits=RouterHubLimits(input_token_ceiling=2048, max_output_tokens=512),
        )
