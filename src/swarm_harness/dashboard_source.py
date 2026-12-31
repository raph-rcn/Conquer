"""Read-only PostgreSQL source for the loopback engagement dashboard.

The adapter selects only operational metadata. It never loads artifact bytes,
raw requests, credentials, worker narratives, or event payloads into the public
snapshot. Reserved requests are shown as charged request capacity.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
from hashlib import sha256
from urllib.parse import urlsplit

import psycopg
from psycopg import sql
from psycopg.rows import dict_row

from .dashboard import (
    PHASES, ActiveTicket, BudgetSnapshot, DashboardSnapshot, PublicEvent, TicketCounts,
)
from .storage import PostgresStore


_EVENT_KINDS = frozenset({
    "ENGAGEMENT_ADMITTED", "TICKET_ADMITTED", "LEASE_ACQUIRED", "LEASE_EXPIRED",
    "WORKER_RESULT", "WORKER_FAILURE", "REQUESTS_RESERVED",
    "CONTROLLER_REQUESTS_RESERVED", "MODEL_SPEND_RESERVED", "MODEL_SPEND_SETTLED",
    "OBSERVATION_RECORDED", "CANDIDATE_SUBMITTED", "VERIFICATION_RECORDED",
    "VERIFIER_TICKET_ADMITTED", "NEGATIVE_PROOF_RECORDED",
    "ENGAGEMENT_STOPPED", "PHASE_CHANGED", "REPORT_WRITTEN",
    "CONTROLLER_DECISION", "CONTROLLER_DECISION_LIMIT",
})
_ROUTE_WORDS = frozenset({
    "api", "events", "projects", "drafts", "channels", "files", "search",
    "login", "me", "protected", "vulnerable", "upload", "orders", "billing",
    "users", "teams", "workflows", "graphql", "webhooks",
})


def _alias(prefix: str, value: str | None) -> str:
    if not value:
        return ""
    return prefix + "-" + sha256(value.encode()).hexdigest()[:12]


def _surface(raw_url: str | None) -> str:
    """Show a route family without URL userinfo, query values or object IDs."""

    if not raw_url:
        return "UNSPECIFIED"
    parsed = urlsplit(raw_url)
    if not parsed.hostname:
        return "UNSPECIFIED"
    path = parsed.path or "/"
    parts = [part for part in path.split("/") if part]
    # Keep only the first two path components. The remaining segments commonly
    # contain object IDs, signed tokens, filenames or user-controlled content.
    route = "/" + "/".join(part if part in _ROUTE_WORDS else "{segment}" for part in parts[:2])
    if len(parts) > 2:
        route += "/{…}"
    return f"{parsed.hostname}{route}"[:160]


def _iso(value: datetime) -> str:
    return value.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def _phase(explicit_phase: str | None, milestones: dict) -> str:
    if explicit_phase in PHASES:
        return explicit_phase
    if milestones["reported"]:
        return "REPORTING"
    if milestones["verifying"]:
        return "INDEPENDENT_VERIFICATION"
    if milestones["active_result"]:
        return "ACTIVE_TESTING"
    if milestones["observed"]:
        return "AUTHENTICATED_MAPPING"
    if milestones["leased"]:
        return "ACTIVE_TESTING"
    if milestones["admitted"]:
        return "RECON"
    return "PREFLIGHT"


@dataclass(frozen=True, slots=True)
class PostgresDashboardSource:
    """A consistent operational snapshot from one read-only transaction."""

    store: PostgresStore

    def snapshot(self) -> DashboardSnapshot:
        with psycopg.connect(self.store.dsn, row_factory=dict_row, autocommit=True) as conn:
            conn.execute(sql.SQL("SET search_path TO {}").format(sql.Identifier(self.store.schema)))
            conn.execute("BEGIN TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")
            try:
                result = self._snapshot_in_transaction(conn)
            finally:
                conn.execute("ROLLBACK")
            return result

    def _snapshot_in_transaction(self, conn: psycopg.Connection) -> DashboardSnapshot:
        engagement = conn.execute(
            """SELECT engagement_id,created_at,max_requests,requests_reserved,
                      max_model_cost_usd,model_cost_spent,model_cost_reserved,stop_reason
               FROM engagements WHERE engagement_id=%s""",
            (self.store.engagement_id,),
        ).fetchone()
        if engagement is None:
            raise KeyError("engagement has no durable state")
        status_rows = conn.execute(
            """SELECT status,count(*) AS n FROM tickets WHERE engagement_id=%s GROUP BY status""",
            (self.store.engagement_id,),
        ).fetchall()
        by_status = {row["status"]: row["n"] for row in status_rows}
        candidate_rows = conn.execute(
            """SELECT status,count(*) AS n FROM candidates WHERE engagement_id=%s GROUP BY status""",
            (self.store.engagement_id,),
        ).fetchall()
        candidate_statuses = {row["status"]: row["n"] for row in candidate_rows}
        active_rows = conn.execute(
            """SELECT ticket_id,lease_owner,payload->>'target_url' AS target_url,
                      payload->>'stage' AS stage
               FROM tickets WHERE engagement_id=%s AND status='LEASED'
               ORDER BY updated_at DESC,ticket_id LIMIT 50""",
            (self.store.engagement_id,),
        ).fetchall()
        # All event kinds are reduced to a fixed vocabulary before display.
        event_rows = conn.execute(
            """SELECT event_id,occurred_at,event_type,ticket_id,
                      payload->>'verdict' AS verdict,payload->>'phase' AS phase
               FROM events WHERE engagement_id=%s ORDER BY event_id DESC LIMIT 50""",
            (self.store.engagement_id,),
        ).fetchall()
        explicit = conn.execute(
            """SELECT payload->>'phase' AS phase FROM events WHERE engagement_id=%s
               AND event_type='PHASE_CHANGED' ORDER BY event_id DESC LIMIT 1""",
            (self.store.engagement_id,),
        ).fetchone()
        # Aggregate all events in PostgreSQL so a large run never transfers
        # the full audit log on each dashboard refresh.
        milestones = conn.execute(
            """SELECT
                coalesce(bool_or(event_type='REPORT_WRITTEN'),false) AS reported,
                coalesce(bool_or(event_type IN ('CANDIDATE_SUBMITTED','VERIFICATION_RECORDED')),false) AS verifying,
                coalesce(bool_or(event_type='WORKER_RESULT' AND payload->>'verdict' IN
                                 ('CANDIDATE','TESTED_NEGATIVE')),false) AS active_result,
                coalesce(bool_or(event_type='WORKER_RESULT' AND payload->>'verdict'='OBSERVED'),false) AS observed,
                coalesce(bool_or(event_type='LEASE_ACQUIRED' AND EXISTS (
                    SELECT 1 FROM tickets t WHERE t.ticket_id=events.ticket_id
                      AND t.payload->'permitted_tools' <> '["routerhub_chat"]'::jsonb
                )),false) AS leased,
                coalesce(bool_or(event_type='TICKET_ADMITTED'),false) AS admitted
               FROM events WHERE engagement_id=%s""",
            (self.store.engagement_id,),
        ).fetchone()
        updated_at = event_rows[0]["occurred_at"] if event_rows else engagement["created_at"]
        phase = _phase(explicit["phase"] if explicit else None, milestones)
        pending_verification = (candidate_statuses.get("CANDIDATE", 0)
                                + candidate_statuses.get("NEEDS_VERIFICATION", 0))
        if engagement["stop_reason"]:
            run_status = "STOPPED"
        elif by_status.get("LEASED", 0):
            run_status = "RUNNING"
        elif by_status.get("READY", 0):
            run_status = "READY"
        elif pending_verification:
            run_status = "AWAITING_VERIFICATION"
        else:
            run_status = "DRAINED"
        # No coverage ledger is queried here. Queue exhaustion or verification
        # cannot establish that all relevant attack surfaces were discovered.
        coverage_status = (
            "INCOMPLETE" if pending_verification or by_status.get("BLOCKED", 0)
            or by_status.get("INCOMPLETE", 0) or by_status.get("EXHAUSTED", 0)
            else "UNASSESSED"
        )
        counts = TicketCounts(
            ready=by_status.get("READY", 0), active=by_status.get("LEASED", 0),
            candidates=by_status.get("CANDIDATE", 0), verified=candidate_statuses.get("VERIFIED", 0),
            blocked=by_status.get("BLOCKED", 0) + candidate_statuses.get("BLOCKED", 0),
            incomplete=by_status.get("INCOMPLETE", 0) + by_status.get("EXHAUSTED", 0),
        )
        budget = BudgetSnapshot(
            spend_limit_usd=engagement["max_model_cost_usd"],
            spent_usd=engagement["model_cost_spent"],
            requests_used=engagement["requests_reserved"],
            requests_limit=engagement["max_requests"],
        )
        active = tuple(ActiveTicket(
            ticket_id=_alias("ticket", row["ticket_id"]),
            worker_id=_alias("worker", row["lease_owner"]),
            stage=row["stage"] if row["stage"] in PHASES else "UNSPECIFIED",
            surface_label=_surface(row["target_url"]), status="LEASED",
        ) for row in active_rows)
        recent = tuple(PublicEvent(
            event_id=str(row["event_id"]), occurred_at=_iso(row["occurred_at"]),
            kind=row["event_type"] if row["event_type"] in _EVENT_KINDS else "OTHER_EVENT",
            ticket_id=_alias("ticket", row["ticket_id"]),
            phase=row["phase"] if row["event_type"] == "PHASE_CHANGED" and row["phase"] in PHASES else "",
        ) for row in event_rows)
        return DashboardSnapshot(
            engagement_id=_alias("engagement", self.store.engagement_id),
            phase=phase, run_status=run_status, coverage_status=coverage_status,
            updated_at=_iso(updated_at), counts=counts, budget=budget,
            active_tickets=active, recent_events=recent,
        )
