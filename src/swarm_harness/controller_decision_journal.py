"""Bounded, redacted decision events for local evidence-derived controllers.

The journal never stores a candidate URL or parser exception. An event records
the exact accepted source-result event, immutable policy identity, and a fixed
reason code. Other dynamic inputs such as locks and capacity are not claimed
as a historical snapshot. Unchanged states deduplicate across unrelated events.
"""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
import json
import re

from psycopg.types.json import Jsonb

from .contracts import EngagementPolicy
from .storage import PostgresStore, _policy_identity


_DIGEST = re.compile(r"[0-9a-f]{64}\Z")
DECISION_STATES = frozenset({
    "SELECTED", "OUT_OF_SCOPE", "WAITING_LOCK", "WAITING_PEER",
    "BUDGET", "FANOUT", "PARSER_BLOCKED", "SOURCE_BLOCKED", "SOURCE_INCOMPLETE",
    "ALREADY_ATTEMPTED", "UNSUPPORTED", "NO_PROTECTED_EFFECT", "INFERRED_ONLY",
})
DECISION_REASON_CODES = frozenset({
    "in_scope", "followup_prefix", "resource_lock", "peer_work",
    "request_budget", "fanout_cap", "parser_limit", "source_validation", "missing_capture",
    "already_attempted", "handler_unsupported", "no_protected_effect",
    "policy_scope", "inferred_only",
})
_MAX_BATCH = 512
_MAX_ENGAGEMENT_EVENTS = 8192


@dataclass(frozen=True, slots=True)
class RouteDecisionAttempt:
    source_ticket_id: str
    source_artifact_id: str | None
    opportunity_id: str
    state: str
    reason_code: str

    def __post_init__(self) -> None:
        if (not self.source_ticket_id or len(self.source_ticket_id) > 160
                or self.source_artifact_id is not None
                and _DIGEST.fullmatch(self.source_artifact_id) is None
                or _DIGEST.fullmatch(self.opportunity_id) is None
                or self.state not in DECISION_STATES
                or self.reason_code not in DECISION_REASON_CODES):
            raise ValueError("HTML decision attempt has invalid bounded metadata")


class ControllerDecisionJournal:
    def __init__(
        self, store: PostgresStore, policy: EngagementPolicy, *,
        strategy: str = "html_decision_journal_v2",
    ) -> None:
        if type(store) is not PostgresStore or store.engagement_id != policy.engagement_id:
            raise ValueError("decision journal needs the admitted PostgreSQL engagement")
        if strategy not in {"html_decision_journal_v2", "observed_read_decision_v1"}:
            raise ValueError("unregistered controller decision strategy")
        self.store = store
        self.policy = policy
        self.strategy = strategy
        self.policy_version, self.policy_hash = _policy_identity(policy.to_record())

    def record_many(self, attempts: tuple[RouteDecisionAttempt, ...]) -> int:
        """Record a bounded decision slice with accepted lease provenance.

        A selected event means the controller chose an admission attempt. The
        separate TICKET_EVIDENCE_DERIVED event is authority that it was admitted.
        """

        if len(attempts) > _MAX_BATCH:
            raise ValueError("decision batch exceeds the journal bound")
        if not attempts:
            return 0
        if any(not isinstance(item, RouteDecisionAttempt) for item in attempts):
            raise ValueError("decision journal requires typed attempts")
        inserted = 0
        with self.store._connection() as conn:
            engagement = conn.execute(
                "SELECT policy FROM engagements WHERE engagement_id=%s FOR UPDATE",
                (self.store.engagement_id,),
            ).fetchone()
            if engagement is None or _policy_identity(engagement["policy"]) != (
                self.policy_version, self.policy_hash,
            ):
                raise ValueError("decision journal policy differs from immutable admission")
            used = conn.execute(
                """SELECT count(*) AS total FROM events WHERE engagement_id=%s
                   AND event_type='CONTROLLER_DECISION'""",
                (self.store.engagement_id,),
            ).fetchone()["total"]
            source_cache: dict[str, tuple[int, str, str, frozenset[str]]] = {}
            for attempt in attempts:
                source = source_cache.get(attempt.source_ticket_id)
                if source is None:
                    row = conn.execute(
                        """SELECT e.event_id,o.lease_id,o.worker_id,o.payload
                           FROM events e JOIN tickets t
                             ON t.ticket_id=e.ticket_id AND t.engagement_id=e.engagement_id
                           JOIN lease_outcomes o ON o.ticket_id=t.ticket_id
                             AND o.outcome_type='RESULT'
                           WHERE e.engagement_id=%s AND e.ticket_id=%s
                             AND e.event_type='WORKER_RESULT'
                             AND e.payload->>'status'='OBSERVED'
                             AND t.status='OBSERVED'
                           ORDER BY e.event_id DESC LIMIT 2""",
                        (self.store.engagement_id, attempt.source_ticket_id),
                    ).fetchall()
                    if len(row) != 1:
                        raise ValueError("decision source lacks a unique accepted result")
                    source = (row[0]["event_id"], row[0]["lease_id"],
                              row[0]["worker_id"],
                              frozenset(row[0]["payload"].get("evidence_ids") or ()))
                    source_cache[attempt.source_ticket_id] = source
                source_event_id, lease_id, worker_id, refs = source
                if attempt.source_artifact_id is not None:
                    if attempt.source_artifact_id not in refs:
                        raise ValueError("decision artifact is absent from accepted source result")
                    provenance = conn.execute(
                        """SELECT 1 FROM artifact_provenance WHERE engagement_id=%s
                           AND sha256=%s AND ticket_id=%s AND lease_id=%s AND worker_id=%s""",
                        (self.store.engagement_id, attempt.source_artifact_id,
                         attempt.source_ticket_id, lease_id, worker_id),
                    ).fetchone()
                    if provenance is None:
                        raise ValueError("decision artifact lacks source lease provenance")
                previous = conn.execute(
                    """SELECT event_id,payload->>'state' AS state,
                              payload->>'reason_code' AS reason_code
                       FROM events WHERE engagement_id=%s
                         AND event_type='CONTROLLER_DECISION'
                         AND payload->>'strategy'=%s
                         AND payload->>'source_event_id'=%s
                         AND payload->>'opportunity_id'=%s
                       ORDER BY event_id DESC LIMIT 1""",
                    (self.store.engagement_id, self.strategy, str(source_event_id),
                     attempt.opportunity_id),
                ).fetchone()
                if (previous is not None and previous["state"] == attempt.state
                        and previous["reason_code"] == attempt.reason_code):
                    continue
                canonical = json.dumps([
                    ("html-decision-v2" if self.strategy == "html_decision_journal_v2"
                     else self.strategy), self.store.engagement_id, self.policy_hash,
                    source_event_id, attempt.source_ticket_id,
                    attempt.source_artifact_id, attempt.opportunity_id,
                    attempt.state, attempt.reason_code,
                    previous["event_id"] if previous is not None else 0,
                ], separators=(",", ":"), ensure_ascii=True).encode()
                key = hashlib.sha256(canonical).hexdigest()
                exists = conn.execute(
                    """SELECT 1 FROM events WHERE engagement_id=%s
                       AND event_type='CONTROLLER_DECISION'
                       AND payload->>'decision_key'=%s""",
                    (self.store.engagement_id, key),
                ).fetchone()
                if exists:
                    continue
                if used + inserted >= _MAX_ENGAGEMENT_EVENTS:
                    if conn.execute(
                        """SELECT 1 FROM events WHERE engagement_id=%s
                           AND event_type='CONTROLLER_DECISION_LIMIT'""",
                        (self.store.engagement_id,),
                    ).fetchone() is None:
                        conn.execute(
                            """INSERT INTO events(engagement_id,ticket_id,event_type,payload)
                               VALUES (%s,NULL,'CONTROLLER_DECISION_LIMIT',%s)""",
                            (self.store.engagement_id, Jsonb({
                                "strategy": self.strategy,
                                "reason_code": "journal_limit",
                                "policy_version": self.policy_version,
                                "policy_sha256": self.policy_hash,
                            })),
                        )
                    break
                payload = {
                    "strategy": self.strategy,
                    "decision_key": key,
                    "opportunity_id": attempt.opportunity_id,
                    "state": attempt.state,
                    "reason_code": attempt.reason_code,
                    "source_ticket_id": attempt.source_ticket_id,
                    "source_artifact_id": attempt.source_artifact_id,
                    "source_event_id": source_event_id,
                    "policy_version": self.policy_version,
                    "policy_sha256": self.policy_hash,
                }
                result = conn.execute(
                    """INSERT INTO events(engagement_id,ticket_id,event_type,payload)
                       VALUES (%s,%s,'CONTROLLER_DECISION',%s)
                       ON CONFLICT DO NOTHING RETURNING event_id""",
                    (self.store.engagement_id, attempt.source_ticket_id, Jsonb(payload)),
                ).fetchone()
                if result is not None:
                    inserted += 1
        return inserted
