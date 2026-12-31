"""Private controller cleanup for the disposable held-out approval fixture.

This is deliberately not a worker RPC or a general mutation undo mechanism.
Only a loopback fixture control path with an operator supplied private token is
accepted. Durable captures replace the token with its digest before storage.
"""

from __future__ import annotations

from dataclasses import dataclass, field
import hashlib
import json
import secrets
from threading import Lock
from typing import Callable, Protocol

from .approval_contracts import ApprovalCleanupControl
from .approval_worker import ApprovalArtifactStore, ApprovalCleanupReceipt
from .contracts import EngagementPolicy, MissionTicket
from .coordination import Lease
from .http_executor import CapturedExchange, HttpExecutor
from .policy import PolicyBlocked, PolicyEnforcer


class CleanupStore(Protocol):
    def reserve_requests(self, lease: Lease, count: int, reservation_key: str) -> bool: ...
    def record_artifact(self, sha256: str, byte_count: int, content_type: str,
                        storage_ref: str, redacted: bool, *, producer_lease: Lease) -> bool: ...
    def attest_approval_cleanup(self, lease: Lease, intent_id: str, *,
                                cleanup_ref: str, control_final_ref: str) -> None: ...


def _sanitize(exchange: CapturedExchange, token: str) -> CapturedExchange:
    real = [value for name, value in exchange.request_headers
            if name.lower() == "x-local-test-control"]
    if len(real) != 1 or real[0] != token:
        raise ValueError("fixture control capture lost its private token")
    return CapturedExchange(
        exchange.method, exchange.url,
        tuple(("X-Local-Test-Control-SHA256", hashlib.sha256(token.encode()).hexdigest())
              if name.lower() == "x-local-test-control" else (name, value)
              for name, value in exchange.request_headers),
        exchange.request_body, exchange.status, exchange.response_headers,
        exchange.response_body, exchange.pinned_ip,
    )


@dataclass(slots=True)
class LocalApprovalCleanupBroker:
    policy: EngagementPolicy
    control: ApprovalCleanupControl
    approval_id: str
    artifacts: ApprovalArtifactStore
    artifact_path: Callable[[str], str]
    store: CleanupStore
    _lock: Lock = field(default_factory=Lock, repr=False)
    _used: bool = field(default=False, init=False, repr=False)

    def __post_init__(self) -> None:
        PolicyEnforcer(self.policy).check_url(self.control.url)
        if not self.policy.allow_mutations or not self.approval_id:
            raise ValueError("local cleanup requires authorized mutation and exact approval ID")

    def __call__(
        self, lease: Lease, intent_id: str, expected_version: int,
    ) -> ApprovalCleanupReceipt:
        # A failed or ambiguous reset cannot be replayed under this lease.
        # Reconciliation must inspect the durable journal and target state.
        with self._lock:
            if self._used:
                raise PolicyBlocked("fixture cleanup broker is single-use")
            self._used = True
        if (not isinstance(expected_version, int) or isinstance(expected_version, bool)
                or expected_version < 1):
            raise ValueError("cleanup needs exact expected post-test version")
        ticket = MissionTicket(
            engagement_id=self.policy.engagement_id, target_url=self.control.url,
            persona="unauthenticated", hypothesis="Restore the controlled local approval fixture",
            permitted_tools=("http",), permitted_actions=("read", "approve"),
            expected_evidence=("private before", "guarded reset", "private final"),
            success_criterion="fixture state is pending with no released units",
            stop_criterion="state, version, token, policy or readback disagreement",
            request_budget=3,
            request_allowlist=(("GET", self.control.url), ("POST", self.control.url)),
            persistent_action=True,
        )
        serial = 0
        nonce = secrets.token_hex(16)

        def reserve(_ticket: MissionTicket, _method: str, _url: str, _action: str) -> None:
            nonlocal serial
            serial += 1
            if not self.store.reserve_requests(
                lease, 1, f"approval-control:{lease.lease_id}:{nonce}:{serial}",
            ):
                raise PolicyBlocked("fixture control request reservation was not new")

        executor = HttpExecutor(PolicyEnforcer(self.policy), reserve_request=reserve)
        headers = {"X-Local-Test-Control": self.control.token}

        def capture(exchange: CapturedExchange) -> tuple[CapturedExchange, str]:
            safe = _sanitize(exchange, self.control.token)
            raw = safe.artifact_bytes()
            digest = self.artifacts.put(raw)
            self.store.record_artifact(
                digest, len(raw), "application/json", self.artifact_path(digest),
                True, producer_lease=lease,
            )
            return safe, digest

        before, before_ref = capture(executor.request(
            ticket, method="GET", url=self.control.url,
            action="read", headers=headers,
        ))
        before_body = json.loads(before.response_body)
        if (before.status != 200 or not isinstance(before_body, dict)
                or before_body.get("id") != self.approval_id
                or before_body.get("state") != "approved"
                or before_body.get("version") != expected_version
                or before_body.get("released_units") != 25
                or before_body.get("approved_by") != lease.ticket.mission.persona):
            raise ValueError("controller before-state does not confirm peer-caused release")
        reset, reset_ref = capture(executor.request(
            ticket, method="POST", url=self.control.url, action="approve",
            headers={**headers, "Content-Type": "application/json"},
            body=json.dumps({
                "id": self.approval_id, "expected_version": expected_version,
            }).encode(),
        ))
        final, final_ref = capture(executor.request(
            ticket, method="GET", url=self.control.url,
            action="read", headers=headers,
        ))
        reset_body = json.loads(reset.response_body)
        final_body = json.loads(final.response_body)
        if (reset.status != 200 or final.status != 200
                or not isinstance(reset_body, dict)
                or reset_body != final_body
                or final_body.get("id") != self.approval_id
                or final_body.get("state") != "pending"
                or final_body.get("released_units") != 0
                or final_body.get("approved_by") is not None
                or final_body.get("version") != expected_version + 1):
            raise ValueError("controller reset or final readback disagreed")
        self.store.attest_approval_cleanup(
            lease, intent_id, cleanup_ref=reset_ref, control_final_ref=final_ref,
        )
        return ApprovalCleanupReceipt(reset, reset_ref, final_ref, before_ref)
