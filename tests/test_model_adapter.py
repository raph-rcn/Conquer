"""Local Chat Completions mock and durable model-spend controls."""

from __future__ import annotations

import asyncio
from contextlib import contextmanager
from datetime import datetime, timezone
from decimal import Decimal
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import http.client
import json
import os
from threading import Thread
from uuid import uuid4

import psycopg
from psycopg import sql
import pytest

from swarm_harness.contracts import EngagementPolicy, MissionTicket
from swarm_harness.model_adapter import (
    FLASH_1214_ABLITERATED, DuplicateModelCall, ModelCall, ModelCallUncertain,
    ModelOutputRejected, ModelTariff, RouterHubChatAdapter,
)
from swarm_harness.storage import PostgresStore, StoredTicket, migrate


class _MockModel(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, _format: str, *args: object) -> None:
        pass

    def do_POST(self) -> None:  # noqa: N802
        size = int(self.headers.get("Content-Length", "0"))
        raw = self.rfile.read(size)
        self.server.calls.append((self.path, dict(self.headers), json.loads(raw)))  # type: ignore[attr-defined]
        status = self.server.response_status  # type: ignore[attr-defined]
        body = json.dumps(self.server.response_json).encode()  # type: ignore[attr-defined]
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(body)


@contextmanager
def mock_model(response_json: dict, status: int = 200):
    server = ThreadingHTTPServer(("127.0.0.1", 0), _MockModel)
    server.daemon_threads = True
    server.calls = []
    server.response_json = response_json
    server.response_status = status
    thread = Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield server, f"http://127.0.0.1:{server.server_port}/v1/chat/completions"
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=3)


@pytest.fixture
def leased_store():
    dsn = os.environ.get("TEST_DATABASE_URL")
    if not dsn:
        pytest.skip("set TEST_DATABASE_URL for PostgreSQL integration tests")
    schema = "model_" + uuid4().hex
    migrate(dsn, schema)
    engagement_id = str(uuid4())
    store = PostgresStore(dsn, engagement_id, schema)
    policy = EngagementPolicy(
        engagement_id=engagement_id,
        allowed_origins=("http://127.0.0.1:12345",),
        allowed_personas=("synthetic",),
        allowed_actions=("reason",),
        allowed_ip_networks=("127.0.0.1/32",),
        max_requests=1, max_model_cost_usd=0.01,
    )
    mission = MissionTicket(
        engagement_id=engagement_id,
        target_url="http://127.0.0.1:12345/synthetic",
        persona="synthetic", hypothesis="request a bounded model suggestion",
        permitted_tools=("routerhub_chat",), permitted_actions=("reason",),
        expected_evidence=("structured suggestion", "token usage"),
        success_criterion="schema-valid suggestion only", stop_criterion="usage or scope disagreement",
        request_budget=1,
    )
    assert store.admit_engagement(policy)
    assert store.admit_ticket(StoredTicket.from_mission(
        mission, max_cost_usd=Decimal("0.002"), max_attempts=1,
    ))
    lease = asyncio.run(store.try_lease(mission.ticket_id, "model-worker", 30))
    assert lease is not None
    try:
        yield store, lease
    finally:
        with psycopg.connect(dsn) as conn:
            conn.execute(sql.SQL("DROP SCHEMA {} CASCADE").format(sql.Identifier(schema)))


def tariff() -> ModelTariff:
    return ModelTariff(
        FLASH_1214_ABLITERATED,
        Decimal("0.10"), Decimal("0.03"), Decimal("0.55"),
        datetime.now(timezone.utc),
    )


def call() -> ModelCall:
    return ModelCall(
        "Review a synthetic route observation and suggest a permitted next review step.",
        ("a" * 64,), ("review_evidence", "request_ticket"),
    )


def response(*, action: str = "review_evidence", usage: bool = True) -> dict:
    result = {
        "id": "mock-request-1", "model": FLASH_1214_ABLITERATED,
        "choices": [{
            "finish_reason": "stop",
            "message": {
                "role": "assistant",
                "content": json.dumps({
                    "summary": "Review the captured control.",
                    "proposed_action": action,
                    "evidence_ids": ["a" * 64],
                }),
                "reasoning_content": "do not persist this hidden field",
            },
        }],
    }
    if usage:
        result["usage"] = {
            "prompt_tokens": 300,
            "completion_tokens": 50,
            "total_tokens": 350,
            "prompt_tokens_details": {"cached_tokens": 100},
        }
    return result


def test_mock_paid_suggestion_is_schema_checked_and_settled(leased_store) -> None:
    store, lease = leased_store
    with mock_model(response()) as (server, endpoint):
        adapter = RouterHubChatAdapter(store, api_key="mock-key", tariff=tariff(), endpoint=endpoint)
        outcome = adapter.suggest(lease, call(), reservation_key="first-model-call")
        assert outcome.suggestion.proposed_action == "review_evidence"
        assert outcome.suggestion.evidence_ids == ("a" * 64,)
        assert outcome.usage.prompt_tokens == 300 and outcome.usage.cached_tokens == 100
        assert outcome.charged_usd == Decimal("0.00005050")
        assert store.model_spend_usage() == (Decimal("0.00005050"), Decimal("0"), Decimal("0.01"))
        assert len(server.calls) == 1
        path, headers, body = server.calls[0]
        assert path == "/v1/chat/completions"
        assert headers["Authorization"] == "Bearer mock-key"
        assert body["model"] == FLASH_1214_ABLITERATED
        assert body["max_tokens"] == 256 and body["stream"] is False
        assert "do not persist this hidden field" not in repr(outcome)
        with pytest.raises(DuplicateModelCall):
            adapter.suggest(lease, call(), reservation_key="first-model-call")
        assert len(server.calls) == 1


def test_unsupported_proposal_settles_usage_but_never_returns_action(leased_store) -> None:
    store, lease = leased_store
    with mock_model(response(action="verified_finding")) as (server, endpoint):
        adapter = RouterHubChatAdapter(store, api_key="mock-key", tariff=tariff(), endpoint=endpoint)
        with pytest.raises(ModelOutputRejected, match="permitted action"):
            adapter.suggest(lease, call())
        assert len(server.calls) == 1
        assert store.model_spend_usage()[0] == Decimal("0.00005050")
        assert store.model_spend_usage()[1] == Decimal("0")


def test_evidence_free_provider_suggestion_is_rejected_after_usage_settlement(leased_store) -> None:
    store, lease = leased_store
    unsupported = response()
    unsupported["choices"][0]["message"]["content"] = json.dumps({
        "summary": "Review the captured control.",
        "proposed_action": "review_evidence",
        "evidence_ids": [],
    })
    with mock_model(unsupported) as (server, endpoint):
        adapter = RouterHubChatAdapter(store, api_key="mock-key", tariff=tariff(), endpoint=endpoint)
        with pytest.raises(ModelOutputRejected, match="evidence schema"):
            adapter.suggest(lease, call(), reservation_key="evidence-free")
        assert len(server.calls) == 1
        assert store.model_spend_usage()[0] == Decimal("0.00005050")
        assert store.model_spend_usage()[1] == Decimal("0")


def test_malformed_provider_status_line_stops_run_and_keeps_reservation(
    leased_store, monkeypatch: pytest.MonkeyPatch,
) -> None:
    store, lease = leased_store
    adapter = RouterHubChatAdapter(
        store, api_key="mock-key", tariff=tariff(),
        endpoint="http://127.0.0.1:12346/v1/chat/completions",
    )

    def malformed_response(_body: bytes) -> tuple[int, bytes]:
        raise http.client.BadStatusLine("malformed provider reply")

    monkeypatch.setattr(adapter, "_post", malformed_response)
    with pytest.raises(ModelCallUncertain, match="BadStatusLine"):
        adapter.suggest(lease, call(), reservation_key="bad-status-line")
    spent, outstanding, cap = store.model_spend_usage()
    assert spent == 0 and 0 < outstanding < cap
    assert asyncio.run(store.stop_requested()) == "model provider outcome or usage is uncertain"


def test_missing_usage_stops_run_and_keeps_conservative_reservation(leased_store) -> None:
    store, lease = leased_store
    with mock_model(response(usage=False)) as (server, endpoint):
        adapter = RouterHubChatAdapter(store, api_key="mock-key", tariff=tariff(), endpoint=endpoint)
        with pytest.raises(ModelCallUncertain, match="lacks usage"):
            adapter.suggest(lease, call(), reservation_key="uncertain-model-call")
        assert len(server.calls) == 1
        spent, outstanding, cap = store.model_spend_usage()
        assert spent == 0 and outstanding > 0 and outstanding < cap
        assert asyncio.run(store.stop_requested()) == "model provider outcome or usage is uncertain"


def test_provider_output_over_requested_ceiling_is_quarantined(leased_store) -> None:
    store, lease = leased_store
    oversized = response()
    oversized["usage"]["completion_tokens"] = 300
    oversized["usage"]["total_tokens"] = 600
    with mock_model(oversized) as (server, endpoint):
        adapter = RouterHubChatAdapter(store, api_key="mock-key", tariff=tariff(), endpoint=endpoint)
        with pytest.raises(ModelCallUncertain, match="exceeded reserved token ceilings"):
            adapter.suggest(lease, call(), reservation_key="over-limit")
        assert len(server.calls) == 1
        spent, outstanding, _cap = store.model_spend_usage()
        assert spent == 0 and outstanding > 0
        assert asyncio.run(store.stop_requested()) == "model provider outcome or usage is uncertain"


def test_unexpected_reported_model_cannot_use_reserved_tariff(leased_store) -> None:
    store, lease = leased_store
    mismatched = response()
    mismatched["model"] = "different-model"
    with mock_model(mismatched) as (server, endpoint):
        adapter = RouterHubChatAdapter(store, api_key="mock-key", tariff=tariff(), endpoint=endpoint)
        with pytest.raises(ModelCallUncertain, match="model ID"):
            adapter.suggest(lease, call(), reservation_key="wrong-model")
        assert len(server.calls) == 1
        assert store.model_spend_usage()[1] > 0
        assert asyncio.run(store.stop_requested()) == "model provider outcome or usage is uncertain"


def test_non_synthetic_data_and_foreign_endpoint_are_rejected_before_dispatch(leased_store) -> None:
    store, _lease = leased_store
    with pytest.raises(ValueError, match="synthetic"):
        ModelCall("real target transcript", (), ("review_evidence",), data_class="restricted")
    with pytest.raises(ValueError, match="evidence ID"):
        ModelCall("synthetic observation", (), ("review_evidence",))
    with pytest.raises(ValueError, match="loopback"):
        RouterHubChatAdapter(
            store, api_key="mock-key", tariff=tariff(),
            endpoint="https://outside.example/v1/chat/completions",
        )
    assert store.model_spend_usage() == (Decimal("0"), Decimal("0"), Decimal("0.01"))
