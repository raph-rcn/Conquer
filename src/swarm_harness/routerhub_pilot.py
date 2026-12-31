"""One paid, synthetic RouterHub proposal with a durable local spend ceiling.

This is a provider connectivity and accounting probe, not a pentest worker.
It sends no target traffic or captured target data, and never executes a model
suggestion. Every invocation creates a distinct PostgreSQL engagement so an
uncertain provider charge remains available for reconciliation.
"""

from __future__ import annotations

import asyncio
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from decimal import Decimal
import json
import os
from pathlib import Path
from typing import Mapping
from uuid import uuid4

from .artifacts import ArtifactStore
from .contracts import EngagementPolicy, MissionTicket
from .coordination import FailureDisposition, WorkerResult, WorkerVerdict
from .model_adapter import (
    FLASH_1214_ABLITERATED, ModelCall, ModelCallUncertain, ModelOutputRejected,
    ModelTariff, RouterHubChatAdapter, RouterHubLimits,
)
from .model_wallet import BudgetedRouterHubProvider, LocalModelWallet
from .storage import PostgresStore, StoredTicket, migrate


_KEY_NAMES = ("ROUTERHUB_API_KEY", "HERMES_CUSTOM_ROUTERHUB_SI_4050614B_API_KEY")
_TASK_SUMMARY = (
    "Synthetic planning check: a local owner observation and a separate peer "
    "baseline have distinct evidence IDs. Choose review_evidence to ask an "
    "operator to compare them, or defer. This is not a vulnerability claim."
)


def load_routerhub_api_key(
    env_file: str | Path | None = None, *, environment: Mapping[str, str] | None = None,
) -> str:
    """Read an exact key name without shell evaluation, expansion, or logging."""

    values = environment if environment is not None else os.environ
    for name in _KEY_NAMES:
        value = values.get(name)
        if value:
            return _checked_key(value)
    if env_file is not None:
        found: dict[str, str] = {}
        for line in Path(env_file).read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            name, _separator, value = line.partition("=")
            name = name.removeprefix("export ").strip()
            if name not in _KEY_NAMES:
                continue
            if name in found:
                raise ValueError("RouterHub key name appears more than once")
            value = value.strip()
            if len(value) >= 2 and value[0] == value[-1] and value[0] in {"'", '"'}:
                value = value[1:-1]
            found[name] = value
        for name in _KEY_NAMES:
            if found.get(name):
                return _checked_key(found[name])
    raise ValueError("RouterHub API key is unavailable in the selected environment")


def _checked_key(value: str) -> str:
    if not value or len(value) > 4096 or any(ord(char) < 33 or ord(char) > 126 for char in value):
        raise ValueError("RouterHub API key has invalid shape")
    return value


@dataclass(frozen=True, slots=True)
class RouterHubProbeResult:
    engagement_id: str
    ticket_id: str
    schema: str
    status: str
    proposed_action: str | None
    model_id: str
    prompt_tokens: int | None
    completion_tokens: int | None
    charged_usd: Decimal
    outstanding_usd: Decimal
    budget_usd: Decimal


def run_synthetic_routerhub_probe(
    dsn: str, output_dir: str | Path, *, api_key: str, tariff: ModelTariff,
    wallet: LocalModelWallet,
    max_model_spend_usd: Decimal = Decimal("0.001"),
    limits: RouterHubLimits = RouterHubLimits(input_token_ceiling=2048, max_output_tokens=512),
) -> RouterHubProbeResult:
    """Dispatch one capped model proposal and persist its accounting outcome.

    The tariff must have been checked against the provider within the last day.
    The cap is local admission, not a guarantee of provider-side final billing.
    No automatic retry follows an uncertain response.
    """

    if tariff.model_id != FLASH_1214_ABLITERATED:
        raise ValueError("pilot requires the exact configured RouterHub model")
    if not isinstance(wallet, LocalModelWallet):
        raise ValueError("pilot requires a shared local RouterHub wallet")
    if (not isinstance(max_model_spend_usd, Decimal)
            or not max_model_spend_usd.is_finite()
            or not Decimal("0") < max_model_spend_usd <= Decimal("0.01")
            or max_model_spend_usd.as_tuple().exponent < -8):
        raise ValueError("pilot spend cap must be a positive Decimal at most $0.01")
    if tariff.reserve_ceiling(limits.input_token_ceiling, limits.max_output_tokens) > max_model_spend_usd:
        raise ValueError("pilot cap cannot cover one conservative reservation")
    api_key = _checked_key(api_key)

    schema = "routerhub_pilot_" + uuid4().hex
    output = Path(output_dir) / schema
    output.mkdir(mode=0o700, parents=True, exist_ok=False)
    artifacts = ArtifactStore(output / "synthetic-artifacts")
    migrate(dsn, schema)

    engagement_id = str(uuid4())
    policy = EngagementPolicy(
        engagement_id=engagement_id,
        allowed_origins=("http://127.0.0.1:1",),
        allowed_personas=("synthetic",),
        allowed_actions=("reason",),
        allowed_ip_networks=("127.0.0.1/32",),
        max_requests=1,
        max_model_cost_usd=float(max_model_spend_usd),
        ends_at=datetime.now(timezone.utc) + timedelta(minutes=5),
    )
    mission = MissionTicket(
        engagement_id=engagement_id,
        target_url="http://127.0.0.1:1/synthetic-model-probe",
        persona="synthetic", hypothesis="request one bounded synthetic model suggestion",
        permitted_tools=("routerhub_chat",), permitted_actions=("reason",),
        expected_evidence=("synthetic_planning_summary",),
        success_criterion="schema-valid proposal label only",
        stop_criterion="usage, output, or budget disagreement",
        request_budget=1,
    )
    store = PostgresStore(dsn, engagement_id, schema, artifact_reader=artifacts.get)
    store.admit_engagement(policy)
    ticket = StoredTicket.from_mission(
        mission, max_cost_usd=max_model_spend_usd, max_attempts=1,
        replay_safe=False,
    )
    store.admit_ticket(ticket)
    lease = asyncio.run(store.try_lease(ticket.id, "routerhub-pilot", 120))
    if lease is None:
        raise RuntimeError("synthetic model ticket could not be leased")

    summary = json.dumps({"task_summary": _TASK_SUMMARY}, sort_keys=True).encode()
    digest = artifacts.put(summary)
    store.record_artifact(
        digest, len(summary), "application/json", str(artifacts.root / digest), True,
        producer_lease=lease,
    )
    call = ModelCall(_TASK_SUMMARY, (digest,), ("review_evidence", "defer"))
    adapter = BudgetedRouterHubProvider(
        RouterHubChatAdapter(store, api_key=api_key, tariff=tariff, limits=limits),
        wallet,
    )
    status, action, prompt_tokens, completion_tokens = "UNCERTAIN", None, None, None
    try:
        result = adapter.suggest(lease, call, reservation_key="pilot:" + engagement_id)
        status = "VALID_SUGGESTION"
        action = result.suggestion.proposed_action
        prompt_tokens = result.usage.prompt_tokens
        completion_tokens = result.usage.completion_tokens
        asyncio.run(store.record_result(lease, WorkerResult(
            ticket.id, WorkerVerdict.PLANNED, (digest,), result.charged_usd,
            "Schema-valid synthetic proposal; no target action admitted",
        )))
    except ModelOutputRejected:
        status = "REJECTED_OUTPUT"
        asyncio.run(store.record_failure(
            lease, FailureDisposition.INCOMPLETE, "model output rejected after usage settlement",
        ))
    except ModelCallUncertain:
        asyncio.run(store.record_failure(
            lease, FailureDisposition.INCOMPLETE, "model outcome or usage is uncertain",
        ))
    spent, outstanding, cap = store.model_spend_usage()
    return RouterHubProbeResult(
        engagement_id, ticket.id, schema, status, action, tariff.model_id,
        prompt_tokens, completion_tokens, spent, outstanding, cap,
    )
