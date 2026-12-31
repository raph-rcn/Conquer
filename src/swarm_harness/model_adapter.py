"""Bounded RouterHub proposal calls; model text never admits work or findings.

This adapter is a control-plane experiment. It accepts synthetic task summaries
only, records token spend against a live ticket lease, and returns a validated
suggestion. It does not execute tools, interpret hidden reasoning, or persist
prompts and raw model replies. Provider timeouts and missing usage are
ambiguous paid outcomes: the reservation remains charged and the engagement
stops for reconciliation. No automatic retry is attempted.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from decimal import Decimal, ROUND_UP
import http.client
import ipaddress
import json
import re
from typing import Protocol
from urllib.parse import urlsplit
from uuid import uuid4

from .coordination import Lease
from .storage import PostgresStore


ROUTERHUB_CHAT_URL = "https://routerhub.si/v1/chat/completions"
FLASH_1214_ABLITERATED = "deepseek-v4.1-flash-1214-abliterated"
_MONEY = Decimal("0.00000001")
_SHA256 = re.compile(r"[0-9a-f]{64}\Z")
_ACTION = re.compile(r"[a-z][a-z0-9_]{0,47}\Z")


class ModelCallUncertain(RuntimeError):
    """The provider may have billed a call whose outcome cannot be reconciled."""

    def __init__(self, reservation_key: str, reason: str) -> None:
        super().__init__(f"model call {reservation_key} is uncertain: {reason}")
        self.reservation_key = reservation_key


class ModelOutputRejected(ValueError):
    """Paid response was accounted for but its suggestion failed validation."""


class DuplicateModelCall(ValueError):
    """A reservation key cannot trigger a second paid dispatch."""


@dataclass(frozen=True, slots=True)
class ModelTariff:
    model_id: str
    fresh_input_usd_per_million: Decimal
    cached_input_usd_per_million: Decimal
    output_usd_per_million: Decimal
    verified_at: datetime

    def __post_init__(self) -> None:
        if not self.model_id or any(char.isspace() for char in self.model_id):
            raise ValueError("model ID must be exact and nonempty")
        if self.verified_at.tzinfo is None:
            raise ValueError("pricing verification time must be timezone aware")
        if any(
            not isinstance(rate, Decimal) or not rate.is_finite() or rate < 0
            for rate in (
                self.fresh_input_usd_per_million,
                self.cached_input_usd_per_million,
                self.output_usd_per_million,
            )
        ):
            raise ValueError("model tariff rates must be finite nonnegative Decimals")
        if self.output_usd_per_million == 0 and self.fresh_input_usd_per_million == 0:
            raise ValueError("model tariff cannot have zero output and fresh-input rates")

    def reserve_ceiling(self, input_tokens: int, output_tokens: int) -> Decimal:
        if input_tokens < 1 or output_tokens < 1:
            raise ValueError("positive token ceilings are required")
        worst_input = max(self.fresh_input_usd_per_million, self.cached_input_usd_per_million)
        return (
            (worst_input * input_tokens + self.output_usd_per_million * output_tokens)
            / Decimal(1_000_000)
        ).quantize(_MONEY, rounding=ROUND_UP)

    def actual_cost(self, prompt_tokens: int, cached_tokens: int, completion_tokens: int) -> Decimal:
        if prompt_tokens < 0 or cached_tokens < 0 or completion_tokens < 0 or cached_tokens > prompt_tokens:
            raise ValueError("invalid reported model usage")
        fresh = prompt_tokens - cached_tokens
        return (
            (self.fresh_input_usd_per_million * fresh
             + self.cached_input_usd_per_million * cached_tokens
             + self.output_usd_per_million * completion_tokens)
            / Decimal(1_000_000)
        ).quantize(_MONEY, rounding=ROUND_UP)


@dataclass(frozen=True, slots=True)
class ModelCall:
    """A small synthetic prompt with a bounded set of allowed proposal labels."""

    task_summary: str
    evidence_ids: tuple[str, ...]
    permitted_proposals: tuple[str, ...]
    data_class: str = "synthetic"

    def __post_init__(self) -> None:
        if self.data_class != "synthetic":
            raise ValueError("external model calls are limited to synthetic data")
        if not self.task_summary or len(self.task_summary.encode("utf-8")) > 2048:
            raise ValueError("synthetic task summary must be 1–2048 UTF-8 bytes")
        if any(ord(char) < 32 and char not in "\n\t" for char in self.task_summary):
            raise ValueError("task summary contains control characters")
        if not self.evidence_ids or len(set(self.evidence_ids)) != len(self.evidence_ids) or any(
            _SHA256.fullmatch(item) is None for item in self.evidence_ids
        ):
            raise ValueError("at least one unique SHA-256 evidence ID is required")
        if not 1 <= len(self.permitted_proposals) <= 8 or any(
            _ACTION.fullmatch(item) is None for item in self.permitted_proposals
        ) or len(set(self.permitted_proposals)) != len(self.permitted_proposals):
            raise ValueError("permitted proposal labels must be unique bounded identifiers")


@dataclass(frozen=True, slots=True)
class ModelUsage:
    prompt_tokens: int
    cached_tokens: int
    completion_tokens: int


@dataclass(frozen=True, slots=True)
class ModelSuggestion:
    summary: str
    proposed_action: str
    evidence_ids: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class ModelCallResult:
    suggestion: ModelSuggestion
    usage: ModelUsage
    charged_usd: Decimal
    reservation_key: str
    model_id: str
    provider_request_id: str | None


class SuggestionProvider(Protocol):
    def suggest(self, lease: Lease, call: ModelCall, *, reservation_key: str | None = None) -> ModelCallResult: ...


@dataclass(frozen=True, slots=True)
class RouterHubLimits:
    input_token_ceiling: int = 4096
    max_output_tokens: int = 256
    max_response_bytes: int = 32 * 1024
    timeout_seconds: float = 30.0

    def __post_init__(self) -> None:
        if not 1 <= self.input_token_ceiling <= 8192:
            raise ValueError("input token ceiling must be 1–8192")
        if not 1 <= self.max_output_tokens <= 1024:
            raise ValueError("output token ceiling must be 1–1024")
        if not 1024 <= self.max_response_bytes <= 1024 * 1024:
            raise ValueError("response byte ceiling must be 1024–1048576")
        if not 0 < self.timeout_seconds <= 60:
            raise ValueError("model timeout must be 0–60 seconds")


class RouterHubChatAdapter:
    def __init__(
        self, store: PostgresStore, *, api_key: str, tariff: ModelTariff,
        limits: RouterHubLimits = RouterHubLimits(),
        endpoint: str = ROUTERHUB_CHAT_URL,
    ) -> None:
        if not isinstance(api_key, str) or not api_key or any(
            ord(char) < 33 or ord(char) > 126 for char in api_key
        ):
            raise ValueError("a printable RouterHub API key is required")
        parsed = urlsplit(endpoint)
        if parsed.username or parsed.password or parsed.query or parsed.fragment or parsed.path != "/v1/chat/completions":
            raise ValueError("invalid RouterHub Chat Completions endpoint")
        local_mock = False
        if endpoint != ROUTERHUB_CHAT_URL:
            try:
                local_mock = parsed.scheme == "http" and ipaddress.ip_address(parsed.hostname or "").is_loopback
            except ValueError:
                pass
            if not local_mock:
                raise ValueError("alternate model endpoint must be a loopback HTTP mock")
        self._check_pricing_age(tariff, local_mock)
        self.store = store
        self._api_key = api_key
        self.tariff = tariff
        self.limits = limits
        self.endpoint = endpoint
        self._local_mock = local_mock

    @staticmethod
    def _check_pricing_age(tariff: ModelTariff, local_mock: bool) -> None:
        if local_mock:
            return
        age = datetime.now(timezone.utc) - tariff.verified_at
        if age < -timedelta(minutes=5) or age > timedelta(days=1):
            raise ValueError("RouterHub pricing must be verified within the last day")

    def _post(self, body: bytes) -> tuple[int, bytes]:
        parsed = urlsplit(self.endpoint)
        port = parsed.port or (443 if parsed.scheme == "https" else 80)
        connection: http.client.HTTPConnection = (
            http.client.HTTPSConnection(parsed.hostname, port, timeout=self.limits.timeout_seconds)
            if parsed.scheme == "https" else
            http.client.HTTPConnection(parsed.hostname, port, timeout=self.limits.timeout_seconds)
        )
        try:
            connection.request(
                "POST", parsed.path, body=body,
                headers={
                    "Authorization": "Bearer " + self._api_key,
                    "Content-Type": "application/json",
                    "Accept": "application/json",
                    "Connection": "close",
                },
            )
            response = connection.getresponse()
            raw = response.read(self.limits.max_response_bytes + 1)
            if len(raw) > self.limits.max_response_bytes:
                raise ValueError("model response exceeded byte ceiling")
            return response.status, raw
        finally:
            connection.close()

    @staticmethod
    def _usage(payload: dict) -> ModelUsage:
        usage = payload.get("usage")
        if not isinstance(usage, dict):
            raise ValueError("provider response lacks usage")
        prompt = usage.get("prompt_tokens")
        completion = usage.get("completion_tokens")
        details = usage.get("prompt_tokens_details") or {}
        if not isinstance(details, dict):
            raise ValueError("provider cache usage is malformed")
        cached = details.get("cached_tokens", 0)
        if any(not isinstance(value, int) or isinstance(value, bool) or value < 0 for value in (prompt, completion, cached)):
            raise ValueError("provider token usage is malformed")
        if cached > prompt:
            raise ValueError("cached token count exceeds prompt tokens")
        total = usage.get("total_tokens")
        if total is not None and (not isinstance(total, int) or total != prompt + completion):
            raise ValueError("provider total token count disagrees")
        return ModelUsage(prompt, cached, completion)

    @staticmethod
    def _suggestion(payload: dict, call: ModelCall) -> ModelSuggestion:
        choices = payload.get("choices")
        if not isinstance(choices, list) or len(choices) != 1 or not isinstance(choices[0], dict):
            raise ModelOutputRejected("provider returned no single suggestion choice")
        choice = choices[0]
        if choice.get("finish_reason") not in {"stop", None}:
            raise ModelOutputRejected("provider suggestion was truncated or interrupted")
        message = choice.get("message")
        if not isinstance(message, dict) or message.get("role") != "assistant" or message.get("tool_calls"):
            raise ModelOutputRejected("provider message is not a plain assistant suggestion")
        content = message.get("content")
        if not isinstance(content, str) or len(content.encode("utf-8")) > 8192:
            raise ModelOutputRejected("provider suggestion content is absent or too large")
        try:
            proposed = json.loads(content)
        except json.JSONDecodeError as exc:
            raise ModelOutputRejected("provider suggestion is not JSON") from exc
        if not isinstance(proposed, dict) or set(proposed) != {"summary", "proposed_action", "evidence_ids"}:
            raise ModelOutputRejected("provider suggestion schema disagrees")
        summary = proposed["summary"]
        action = proposed["proposed_action"]
        refs = proposed["evidence_ids"]
        if (
            not isinstance(summary, str) or not 1 <= len(summary) <= 300
            or any(ord(char) < 32 for char in summary)
            or not isinstance(action, str) or action not in call.permitted_proposals
            or not isinstance(refs, list) or not refs
            or not all(isinstance(item, str) for item in refs)
            or len(set(refs)) != len(refs)
            or not set(refs).issubset(call.evidence_ids)
        ):
            raise ModelOutputRejected("provider suggestion exceeds permitted action or evidence schema")
        return ModelSuggestion(summary, action, tuple(refs))

    def suggest(self, lease: Lease, call: ModelCall, *, reservation_key: str | None = None) -> ModelCallResult:
        self._check_pricing_age(self.tariff, self._local_mock)
        mission = lease.ticket.mission
        if "routerhub_chat" not in mission.permitted_tools or "reason" not in mission.permitted_actions:
            raise ValueError("ticket does not admit RouterHub reasoning")
        if mission.engagement_id != self.store.engagement_id:
            raise ValueError("ticket and model store engagements differ")
        reservation_key = reservation_key or str(uuid4())
        if not reservation_key or len(reservation_key) > 200:
            raise ValueError("invalid model reservation key")
        user_content = json.dumps({
            "task_summary": call.task_summary,
            "evidence_ids": call.evidence_ids,
            "permitted_proposals": call.permitted_proposals,
        }, sort_keys=True)
        system_content = (
            "Return one JSON object with exactly summary, proposed_action, evidence_ids. "
            "Use only the supplied evidence IDs and permitted proposal labels. "
            "Do not claim verification or include hidden reasoning."
        )
        body = json.dumps({
            "model": self.tariff.model_id,
            "messages": [
                {"role": "system", "content": system_content},
                {"role": "user", "content": user_content},
            ],
            "max_tokens": self.limits.max_output_tokens,
            "stream": False,
        }, separators=(",", ":")).encode()
        if len(body) > self.limits.input_token_ceiling:
            raise ValueError("request bytes exceed the conservative input token ceiling")
        reserve = self.tariff.reserve_ceiling(
            self.limits.input_token_ceiling, self.limits.max_output_tokens,
        )
        if reserve <= 0 or not self.store.reserve_model_spend(
            reserve, reservation_key, "synthetic_model_proposal", mission.ticket_id,
            lease=lease,
        ):
            raise DuplicateModelCall("model reservation already exists; paid request was not repeated")
        try:
            status, raw = self._post(body)
        except (OSError, TimeoutError, ValueError, http.client.HTTPException) as exc:
            self.store.stop("model provider outcome or usage is uncertain")
            raise ModelCallUncertain(reservation_key, type(exc).__name__) from exc
        try:
            payload = json.loads(raw)
            if not isinstance(payload, dict):
                raise ValueError("provider response is not a JSON object")
            usage = self._usage(payload)
            if (
                usage.prompt_tokens > self.limits.input_token_ceiling
                or usage.completion_tokens > self.limits.max_output_tokens
            ):
                raise ValueError("provider usage exceeded reserved token ceilings")
            reported_model = payload.get("model")
            if reported_model != self.tariff.model_id:
                raise ValueError("provider model ID is absent or differs from the reserved tariff")
            actual = self.tariff.actual_cost(
                usage.prompt_tokens, usage.cached_tokens, usage.completion_tokens,
            )
        except (ValueError, KeyError) as exc:
            self.store.stop("model provider outcome or usage is uncertain")
            raise ModelCallUncertain(reservation_key, str(exc)) from exc
        try:
            self.store.settle_model_spend(reservation_key, actual)
        except Exception as exc:
            self.store.stop("model spend settlement is uncertain")
            raise ModelCallUncertain(reservation_key, type(exc).__name__) from exc
        if status != 200:
            raise ModelOutputRejected(f"provider returned HTTP {status} after billed usage")
        suggestion = self._suggestion(payload, call)
        request_id = payload.get("id")
        if request_id is not None and (not isinstance(request_id, str) or len(request_id) > 200):
            request_id = None
        return ModelCallResult(
            suggestion, usage, actual, reservation_key, self.tariff.model_id, request_id,
        )
