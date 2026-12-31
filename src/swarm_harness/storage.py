"""PostgreSQL authority for policy, tickets, leases, evidence and verification.

Every lease claim and terminal transition is a transaction. Expired work that
may have changed target state is left INCOMPLETE unless explicitly replay-safe.
"""

from __future__ import annotations

import asyncio
import base64
import binascii
from contextlib import contextmanager
from dataclasses import asdict, dataclass
from datetime import datetime, timedelta, timezone
from decimal import Decimal
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import stat
import sysconfig
import time
from types import MappingProxyType
from typing import Callable, Iterator, Mapping, Sequence
from urllib.parse import urlsplit, urlunsplit
from uuid import NAMESPACE_URL, uuid4, uuid5

import psycopg
from psycopg import sql
from psycopg.rows import dict_row
from psycopg.types.json import Jsonb

from .contracts import Candidate, CandidateStatus, EngagementPolicy, MissionTicket, Observation, TicketStatus
from .brokered_http import CookieLoginRecipe
from .authz_assessment import ProtectedAccessExpectation
from .approval_contracts import ApprovalAccessExpectation
from .observed_input_contracts import InputBoundaryExpectation
from .observed_input_freshness import InputProofError, verify_observed_input_effect
from .approval_freshness import (
    ApprovalProofError, body as approval_body, headers as approval_headers,
    prove_session as prove_approval_session,
    require_request as require_approval_request,
    require_state as require_approval_state,
)
from .cookie_freshness import (
    CookieProofError, CookieSessionProof, prove_cookie_session,
    require_cookie_request, require_unauthenticated_request,
)
from .coordination import (FailureDisposition, HelpRequest, Lease, SpecialistRegistration,
                           Worker, WorkerResult, WorkerVerdict)
from .decision_engine import DecisionState, EvidenceTier, OpportunityKind, WorkDecision
from .mapping import CapturedExchange as MappedExchange
from .mapping import PrerequisiteClaim, WorkflowMapper
from .policy import PolicyBlocked, PolicyEnforcer
from .planning_view import (PlanningCapture, PlanningEvent, PlanningObservation,
                            PlanningSnapshot, PlanningTicket, ReadyVerificationCandidate)


SOURCE_MIGRATIONS_DIR = Path(__file__).resolve().parents[2] / "migrations"
INSTALLED_MIGRATIONS_DIR = Path(sysconfig.get_path("data")) / "share" / "swarm-pentest-harness" / "migrations"
MONEY_QUANTUM = Decimal("0.00000001")
MAX_ARTIFACT_BYTES = 16 * 1024 * 1024
POLICY_IDENTITY_VERSION = "policy-json-v1"


class StaleLeaseError(RuntimeError):
    """The worker no longer owns this ticket; its result must not be committed."""


class BudgetExceeded(PolicyBlocked):
    """An engagement or ticket request/model budget was exhausted."""


class AdmissionLimitExceeded(PolicyBlocked):
    """Durable engagement ticket-count or dependency-depth bound was reached."""


class SessionFreshnessError(ValueError):
    """Persisted login and identity evidence does not prove a new session."""


def _validate_schema(schema: str) -> str:
    if not re.fullmatch(r"[a-z][a-z0-9_]{0,62}", schema):
        raise ValueError("schema must be a simple lowercase PostgreSQL identifier")
    return schema


def _migration_files() -> list[Path]:
    for directory in (SOURCE_MIGRATIONS_DIR, INSTALLED_MIGRATIONS_DIR):
        files = sorted(directory.glob("[0-9][0-9][0-9]_*.sql"))
        if files:
            return files
    raise FileNotFoundError("SQL migrations are missing from the source tree and installed package")


def _money(value: Decimal | float | str, *, allow_zero: bool) -> Decimal:
    amount = Decimal(str(value))
    if not amount.is_finite() or amount < 0 or (amount == 0 and not allow_zero):
        raise ValueError("model cost must be finite and positive")
    rounded = amount.quantize(MONEY_QUANTUM)
    if rounded != amount:
        raise ValueError("model cost exceeds eight decimal places")
    return rounded


def _validated_artifact_path(storage_ref: str, expected_hash: str, byte_count: int) -> str:
    """Verify actual local bytes through a no-follow file descriptor."""

    if not re.fullmatch(r"[0-9a-f]{64}", expected_hash) or not 0 <= byte_count <= MAX_ARTIFACT_BYTES:
        raise ValueError("invalid artifact digest or size")
    path = Path(storage_ref).expanduser().absolute()
    flags = os.O_RDONLY
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    try:
        fd = os.open(path, flags)
    except OSError as exc:
        raise ValueError("artifact file is not accessible") from exc
    with os.fdopen(fd, "rb") as handle:
        info = os.fstat(handle.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_size != byte_count:
            raise ValueError("artifact is not a regular file of the declared size")
        digest = hashlib.sha256()
        observed = 0
        while chunk := handle.read(64 * 1024):
            observed += len(chunk)
            if observed > MAX_ARTIFACT_BYTES:
                raise ValueError("artifact exceeds size ceiling")
            digest.update(chunk)
        if observed != byte_count or digest.hexdigest() != expected_hash:
            raise ValueError("artifact bytes, size, or SHA-256 disagreed")
    return str(path)


def migrate(dsn: str, schema: str = "public") -> None:
    """Apply unapplied numbered migrations from source or installed package."""

    schema = _validate_schema(schema)
    with psycopg.connect(dsn) as conn:
        conn.execute(sql.SQL("CREATE SCHEMA IF NOT EXISTS {}").format(sql.Identifier(schema)))
        conn.execute(sql.SQL("SET search_path TO {}").format(sql.Identifier(schema)))
        conn.execute("""CREATE TABLE IF NOT EXISTS schema_migrations (
            version integer PRIMARY KEY, applied_at timestamptz NOT NULL DEFAULT now())""")
        conn.execute("LOCK TABLE schema_migrations IN EXCLUSIVE MODE")
        applied = {
            row[0] for row in conn.execute("SELECT version FROM schema_migrations").fetchall()
        }
        for path in _migration_files():
            version = int(path.name.split("_", 1)[0])
            if version in applied:
                continue
            conn.execute(path.read_text(encoding="utf-8"))
            conn.execute("INSERT INTO schema_migrations(version) VALUES (%s) ON CONFLICT DO NOTHING",
                         (version,))


def _policy_from_record(data: dict) -> EngagementPolicy:
    record = dict(data)
    for key in ("starts_at", "ends_at"):
        if record.get(key):
            record[key] = datetime.fromisoformat(record[key])
    for key in (
        "allowed_origins", "allowed_personas", "allowed_actions", "authentication_urls",
        "excluded_path_prefixes",
        "allowed_ip_networks",
    ):
        record[key] = tuple(record.get(key, ()))
    if "allowed_methods" in record:
        record["allowed_methods"] = tuple(record["allowed_methods"])
    if "required_request_headers" in record:
        record["required_request_headers"] = tuple(
            tuple(pair) for pair in record["required_request_headers"]
        )
    return EngagementPolicy(**record)


def _json_value(value: dict) -> dict:
    """Normalize tuples to the JSON representation stored by PostgreSQL."""

    return json.loads(json.dumps(value))


def _policy_identity(record: dict) -> tuple[str, str]:
    """Hash the exact admitted JSON policy, independent of JSON key order."""

    canonical = json.dumps(
        _json_value(record), sort_keys=True, separators=(",", ":"),
        ensure_ascii=True, allow_nan=False,
    ).encode("utf-8")
    digest = hashlib.sha256(POLICY_IDENTITY_VERSION.encode() + b"\0" + canonical).hexdigest()
    return POLICY_IDENTITY_VERSION, digest


def _mission_from_record(data: dict) -> MissionTicket:
    record = dict(data)
    for key in (
        "permitted_tools", "permitted_actions", "expected_evidence", "prerequisites", "resource_locks",
    ):
        record[key] = tuple(record.get(key, ()))
    record["request_allowlist"] = tuple(tuple(item) for item in record.get("request_allowlist", ()))
    return MissionTicket(**record)


@dataclass(frozen=True)
class StoredTicket:
    """Canonical ticket plus bounded scheduling parameters for the coordinator."""

    mission: MissionTicket
    max_cost_usd: Decimal = Decimal("0")
    timeout_seconds: float = 60.0
    max_attempts: int = 2
    replay_safe: bool = True
    specialist_key: str | None = None

    def __post_init__(self) -> None:
        if self.max_cost_usd < 0 or self.timeout_seconds <= 0 or self.max_attempts < 1:
            raise ValueError("invalid scheduling bounds")
        if self.mission.persistent_action and self.replay_safe and not self.mission.idempotency_key:
            raise ValueError("replay-safe mutations need an idempotency key")

    @classmethod
    def from_mission(
        cls, mission: MissionTicket, *, max_cost_usd: Decimal = Decimal("0"),
        timeout_seconds: float = 60.0, max_attempts: int = 2,
        replay_safe: bool | None = None,
    ) -> StoredTicket:
        return cls(
            mission=mission, max_cost_usd=max_cost_usd,
            timeout_seconds=timeout_seconds, max_attempts=max_attempts,
            replay_safe=not mission.persistent_action if replay_safe is None else replay_safe,
        )

    @property
    def id(self) -> str:
        return self.mission.ticket_id

    @property
    def priority(self) -> float:
        return float(self.mission.priority)

    @property
    def lock_keys(self) -> tuple[str, ...]:
        return self.mission.resource_locks


def _stored_from_row(row: dict) -> StoredTicket:
    return StoredTicket(
        mission=_mission_from_record(row["payload"]),
        max_cost_usd=Decimal(row["max_cost_usd"]),
        timeout_seconds=row["timeout_seconds"],
        max_attempts=row["max_attempts"],
        replay_safe=row["replay_safe"],
        specialist_key=row.get("specialist_key"),
    )


class PostgresStore:
    """A per-engagement store; connections are short-lived and process-safe."""

    def __init__(self, dsn: str, engagement_id: str, schema: str = "public",
                 artifact_reader: Callable[[str], bytes] | None = None,
                 specialists: Mapping[str, SpecialistRegistration] | None = None) -> None:
        if not engagement_id:
            raise ValueError("engagement_id is required")
        self.dsn = dsn
        self.engagement_id = engagement_id
        self.schema = _validate_schema(schema)
        self.artifact_reader = artifact_reader
        self.specialists = MappingProxyType(dict(specialists or {}))
        if any(key != registration.key for key, registration in self.specialists.items()):
            raise ValueError("specialist registry keys must match their registrations")

    def specialist_worker(self, key: str) -> Worker | None:
        registration = self.specialists.get(key)
        return registration.worker if registration is not None else None

    def _validate_artifact(self, storage_ref: str, expected_hash: str, byte_count: int) -> str:
        if self.artifact_reader is None:
            return _validated_artifact_path(storage_ref, expected_hash, byte_count)
        if not re.fullmatch(r"[0-9a-f]{64}", expected_hash) or not 0 <= byte_count <= MAX_ARTIFACT_BYTES:
            raise ValueError("invalid artifact digest or size")
        path = Path(storage_ref).expanduser().absolute()
        flags = os.O_RDONLY | (os.O_NOFOLLOW if hasattr(os, "O_NOFOLLOW") else 0)
        try:
            fd = os.open(path, flags)
        except OSError as exc:
            raise ValueError("artifact file is not accessible") from exc
        with os.fdopen(fd, "rb") as handle:
            if not stat.S_ISREG(os.fstat(handle.fileno()).st_mode):
                raise ValueError("artifact is not a regular file")
        try:
            raw = self.artifact_reader(expected_hash)
        except (OSError, ValueError) as exc:
            raise ValueError("artifact reader could not authenticate stored bytes") from exc
        if (not isinstance(raw, bytes) or len(raw) != byte_count
                or hashlib.sha256(raw).hexdigest() != expected_hash):
            raise ValueError("artifact reader bytes, size, or SHA-256 disagreed")
        return str(path)

    @contextmanager
    def _connection(self) -> Iterator[psycopg.Connection]:
        with psycopg.connect(self.dsn, row_factory=dict_row) as conn:
            conn.execute(sql.SQL("SET search_path TO {}").format(sql.Identifier(self.schema)))
            yield conn

    @staticmethod
    def _event(conn: psycopg.Connection, engagement_id: str, ticket_id: str | None,
               event_type: str, payload: dict) -> None:
        conn.execute(
            "INSERT INTO events(engagement_id,ticket_id,event_type,payload) VALUES (%s,%s,%s,%s)",
            (engagement_id, ticket_id, event_type, Jsonb(payload)),
        )

    @staticmethod
    def _has_specialist_column(conn: psycopg.Connection) -> bool:
        # Migration tests intentionally write through the 005 schema before
        # applying later migrations. Ordinary admissions still work there;
        # specialist admissions require 007.
        row = conn.execute(
            """SELECT EXISTS (
                 SELECT 1 FROM information_schema.columns
                 WHERE table_schema=current_schema() AND table_name='tickets'
                   AND column_name='specialist_key'
               ) AS present"""
        ).fetchone()
        return bool(row["present"])

    def admit_engagement(self, policy: EngagementPolicy) -> bool:
        if policy.engagement_id != self.engagement_id:
            raise ValueError("policy belongs to another engagement")
        record = policy.to_record()
        max_model_cost = _money(policy.max_model_cost_usd, allow_zero=True)
        with self._connection() as conn:
            existing = conn.execute(
                "SELECT policy FROM engagements WHERE engagement_id=%s FOR UPDATE", (self.engagement_id,)
            ).fetchone()
            if existing:
                # Reconstruct defaults added after an older admission before
                # comparing semantics. The stored JSON remains immutable and
                # retains its original fingerprint.
                if _json_value(_policy_from_record(existing["policy"]).to_record()) != _json_value(record):
                    raise ValueError("engagement policy is immutable after admission")
                return False
            conn.execute(
                """INSERT INTO engagements(engagement_id,policy,max_requests,max_model_cost_usd)
                   VALUES (%s,%s,%s,%s)""",
                (self.engagement_id, Jsonb(record), policy.max_requests, max_model_cost),
            )
            version, digest = _policy_identity(record)
            self._event(conn, self.engagement_id, None, "ENGAGEMENT_ADMITTED", {
                "policy_version": version, "policy_sha256": digest,
            })
        return True

    def policy_identity(self) -> tuple[str, str]:
        """Return the version and SHA-256 of the stored immutable policy JSON."""

        with self._connection() as conn:
            record = self._engagement_row(conn)["policy"]
        return _policy_identity(record)

    def _engagement_row(self, conn: psycopg.Connection) -> dict:
        row = conn.execute(
            "SELECT * FROM engagements WHERE engagement_id=%s FOR UPDATE", (self.engagement_id,)
        ).fetchone()
        if row is None:
            raise ValueError("engagement must be admitted first")
        return row

    def _insert_ticket(self, conn: psycopg.Connection, ticket: StoredTicket,
                       policy: EngagementPolicy, *, proposer_ticket_id: str | None = None,
                       source_evidence_ids: Sequence[str] = (),
                       specialist_key: str | None = None) -> bool:
        mission = ticket.mission
        if ticket.specialist_key is not None:
            raise ValueError("specialist binding is controller-owned")
        if mission.persistent_action and not mission.resource_locks:
            raise ValueError("persistent action requires an explicit resource lock")
        if mission.persistent_action and ticket.replay_safe:
            raise ValueError("persistent actions cannot be auto-retried after ambiguous lease loss")
        enforcer = PolicyEnforcer(policy)
        enforcer.check_ticket(mission)
        for method, url in mission.request_allowlist:
            enforcer.check_url(url)
            if (method not in {"GET", "HEAD", "OPTIONS"} and not policy.allow_mutations
                    and not enforcer.authentication_post_allowed(
                        mission, method, url, "authenticate",
                    )):
                raise ValueError("ticket requests a mutation forbidden by policy")
        if mission.engagement_id != self.engagement_id:
            raise ValueError("ticket belongs to another engagement")
        existing = conn.execute(
            "SELECT * FROM tickets WHERE ticket_id=%s OR (engagement_id=%s AND idempotency_key=%s) FOR UPDATE",
            (mission.ticket_id, self.engagement_id, mission.idempotency_key),
        ).fetchone()
        if existing:
            if proposer_ticket_id is not None:
                # Result replay is handled by lease_outcomes before this method.
                # A child cannot claim an earlier, independently admitted ticket.
                raise ValueError("dynamic child already admitted")
            if existing["ticket_id"] == mission.ticket_id and existing["payload"] == _json_value(mission.to_record()):
                return False
            raise ValueError("ticket ID or idempotency key reused for different work")
        if len(mission.prerequisites) > 16:
            raise AdmissionLimitExceeded("ticket prerequisite fan-in exceeds 16")
        for prerequisite in mission.prerequisites:
            row = conn.execute(
                "SELECT engagement_id FROM tickets WHERE ticket_id=%s", (prerequisite,)
            ).fetchone()
            if row is None or row["engagement_id"] != self.engagement_id:
                raise ValueError(f"unknown or cross-engagement prerequisite: {prerequisite}")
        admitted = conn.execute(
            "SELECT count(*) AS total FROM tickets WHERE engagement_id=%s",
            (self.engagement_id,),
        ).fetchone()["total"]
        if admitted >= policy.max_tickets:
            raise AdmissionLimitExceeded("engagement durable ticket cap reached")
        if mission.prerequisites:
            depth = conn.execute(
                """WITH RECURSIVE ancestors(ticket_id,depth) AS (
                     SELECT unnest(%s::text[]),1
                     -- Distinct (ticket, depth) pairs bound traversal even
                     -- when many prerequisite paths converge on one ticket.
                     UNION
                     SELECT dependency.prerequisite_id,ancestor.depth+1
                     FROM ancestors AS ancestor
                     JOIN ticket_dependencies AS dependency
                       ON dependency.ticket_id=ancestor.ticket_id
                     WHERE ancestor.depth<=%s
                   ) SELECT max(depth) AS depth FROM ancestors""",
                (list(mission.prerequisites), policy.max_ticket_depth),
            ).fetchone()["depth"]
            if depth > policy.max_ticket_depth:
                raise AdmissionLimitExceeded("engagement prerequisite depth cap reached")
        insert_values = (
            mission.ticket_id, self.engagement_id, Jsonb(mission.to_record()), mission.priority,
            mission.request_budget, ticket.max_cost_usd, ticket.timeout_seconds,
            ticket.max_attempts, ticket.replay_safe, mission.idempotency_key,
        )
        if self._has_specialist_column(conn):
            conn.execute(
                """INSERT INTO tickets(ticket_id,engagement_id,payload,status,priority,request_budget,
                       max_cost_usd,timeout_seconds,max_attempts,replay_safe,idempotency_key,specialist_key)
                   VALUES (%s,%s,%s,'READY',%s,%s,%s,%s,%s,%s,%s,%s)""",
                (*insert_values, specialist_key),
            )
        elif specialist_key is None:
            conn.execute(
                """INSERT INTO tickets(ticket_id,engagement_id,payload,status,priority,request_budget,
                       max_cost_usd,timeout_seconds,max_attempts,replay_safe,idempotency_key)
                   VALUES (%s,%s,%s,'READY',%s,%s,%s,%s,%s,%s,%s)""",
                insert_values,
            )
        else:
            raise RuntimeError("specialist tickets require migration 007")
        for prerequisite in mission.prerequisites:
            conn.execute(
                "INSERT INTO ticket_dependencies(ticket_id,prerequisite_id) VALUES (%s,%s)",
                (mission.ticket_id, prerequisite),
            )
        event_payload = {
            "priority": mission.priority, "persona": mission.persona,
            "prerequisites": list(mission.prerequisites), "resource_locks": list(mission.resource_locks),
        }
        if proposer_ticket_id is not None:
            event_payload["proposer_ticket_id"] = proposer_ticket_id
            event_payload["source_evidence_ids"] = list(source_evidence_ids)
        if specialist_key is not None:
            event_payload["specialist_key"] = specialist_key
        self._event(conn, self.engagement_id, mission.ticket_id, "TICKET_ADMITTED", event_payload)
        return True

    def admit_ticket(self, ticket: StoredTicket) -> bool:
        with self._connection() as conn:
            engagement = self._engagement_row(conn)
            return self._insert_ticket(conn, ticket, _policy_from_record(engagement["policy"]))

    def admit_evidence_derived_ticket(
        self, ticket: StoredTicket, source_evidence: Mapping[str, Sequence[str]],
        *, decision: WorkDecision | None = None,
        observed_read_verifier_floor: int = 0,
    ) -> bool:
        """Admit controller-selected work only from completed observed leases.

        Each source artifact must be in its worker's accepted result and have
        provenance from that same lease. Source tickets become prerequisites;
        the immutable admission event records the complete causal basis. This
        path is for post-result decisions, where ``record_result`` cannot add a
        child to an already completed source lease.
        """

        if (type(observed_read_verifier_floor) is not int
                or observed_read_verifier_floor not in {0, 10}):
            raise ValueError("observed-read proof floor must be disabled or ten requests")
        if (not source_evidence or len(source_evidence) > 8
                or any(not ticket_id or not refs or len(refs) > 16
                       or len(set(refs)) != len(refs) for ticket_id, refs in source_evidence.items())):
            raise ValueError("evidence-derived admission needs 1–8 bounded source tickets")
        sources = tuple(sorted(source_evidence))
        if not set(sources).issubset(ticket.mission.prerequisites):
            raise ValueError("every evidence source must be a ticket prerequisite")
        source_payload = {key: sorted(source_evidence[key]) for key in sources}
        decision_payload = None
        if decision is not None:
            if not isinstance(decision, WorkDecision):
                raise ValueError("a typed selected controller decision is required")
            opportunity = decision.opportunity
            if (decision.state is not DecisionState.SELECTED
                    or (opportunity.evidence_tier is not EvidenceTier.OBSERVED
                        and not (opportunity.evidence_tier is EvidenceTier.INFERRED
                                 and opportunity.kind is OpportunityKind.ROUTE_VALIDATION))
                    or opportunity.target_url != ticket.mission.target_url
                    or opportunity.persona != ticket.mission.persona
                    or set(opportunity.prerequisite_ids) != set(sources)
                    or not set(opportunity.source_artifact_ids).issubset(
                        ref for refs in source_evidence.values() for ref in refs
                    )
                    or opportunity.estimated_requests > ticket.mission.request_budget
                    or not decision.reason or len(decision.reason) > 200):
                raise ValueError("selected decision disagrees with observed ticket and source")
            decision_payload = {
                "strategy": ("bounded_route_validation_v1"
                             if opportunity.kind is OpportunityKind.ROUTE_VALIDATION
                             else "bounded_observed_v1"),
                "opportunity_id": opportunity.opportunity_id,
                "kind": opportunity.kind.value,
                "reason": decision.reason,
                "estimated_requests": opportunity.estimated_requests,
                "priority_factors": {
                    "potential_impact": opportunity.potential_impact,
                    "reachability": opportunity.reachability,
                    "information_gain": opportunity.information_gain,
                    "operational_risk": opportunity.operational_risk,
                },
                "source_artifact_ids": list(opportunity.source_artifact_ids),
            }
            if opportunity.kind is OpportunityKind.ROUTE_VALIDATION:
                # Preserve the old payload for other decision kinds so a
                # replayed admission remains idempotent across this upgrade.
                decision_payload["evidence_tier"] = opportunity.evidence_tier.value
        admission_payload = {"source_evidence": source_payload}
        if decision_payload is not None:
            admission_payload["controller_decision"] = decision_payload
        if (observed_read_verifier_floor and (
                decision_payload is None
                or decision_payload["kind"] != OpportunityKind.CROSS_PERSONA_READ.value
                or ticket.mission.request_budget < 1)):
            raise ValueError("proof floor requires an observed cross-persona read decision")
        if observed_read_verifier_floor:
            admission_payload["observed_read_verifier_floor"] = observed_read_verifier_floor
        with self._connection() as conn:
            engagement = self._engagement_row(conn)
            if engagement["stop_reason"]:
                raise PolicyBlocked("engagement has stopped")
            PolicyEnforcer(_policy_from_record(engagement["policy"])).check_window()
            for source_id in sources:
                row = conn.execute(
                    """SELECT status FROM tickets WHERE engagement_id=%s AND ticket_id=%s
                       FOR UPDATE""", (self.engagement_id, source_id),
                ).fetchone()
                if row is None or row["status"] != TicketStatus.OBSERVED:
                    raise ValueError("evidence source is not an observed completed ticket")
                outcomes = conn.execute(
                    """SELECT lease_id,worker_id,payload FROM lease_outcomes
                       WHERE ticket_id=%s AND outcome_type='RESULT'""", (source_id,),
                ).fetchall()
                if len(outcomes) != 1 or outcomes[0]["payload"].get("verdict") != WorkerVerdict.OBSERVED:
                    raise ValueError("evidence source has no unique accepted observation")
                outcome = outcomes[0]
                refs = tuple(source_evidence[source_id])
                if not set(refs).issubset(outcome["payload"].get("evidence_ids") or ()):
                    raise ValueError("source artifact is absent from accepted result")
                self._require_artifacts(conn, refs)
                for ref in refs:
                    provenance = conn.execute(
                        """SELECT 1 FROM artifact_provenance WHERE engagement_id=%s
                           AND sha256=%s AND ticket_id=%s AND lease_id=%s AND worker_id=%s""",
                        (self.engagement_id, ref, source_id,
                         outcome["lease_id"], outcome["worker_id"]),
                    ).fetchone()
                    if provenance is None:
                        raise ValueError("source artifact lacks accepted lease provenance")
            prior = conn.execute(
                """SELECT payload FROM events WHERE engagement_id=%s AND ticket_id=%s
                   AND event_type='TICKET_EVIDENCE_DERIVED'""",
                (self.engagement_id, ticket.id),
            ).fetchall()
            if prior:
                if len(prior) != 1 or prior[0]["payload"] != admission_payload:
                    raise ValueError("evidence-derived ticket admission changed its basis")
                existing = conn.execute(
                    "SELECT payload FROM tickets WHERE engagement_id=%s AND ticket_id=%s",
                    (self.engagement_id, ticket.id),
                ).fetchone()
                if existing is None or existing["payload"] != _json_value(ticket.mission.to_record()):
                    raise ValueError("evidence-derived ticket changed after admission")
                return False
            if observed_read_verifier_floor:
                # The planner's capacity snapshot can race with another
                # reservation. This exact admission owns the engagement row
                # lock, so the new read plus independent proof must fit now.
                existing_hold = self._pending_observed_read_proof_floor(
                    conn, ticket.id, observed_read_verifier_floor,
                )
                required = (ticket.mission.request_budget
                            + observed_read_verifier_floor + existing_hold)
                if engagement["requests_reserved"] + required > engagement["max_requests"]:
                    raise BudgetExceeded("read and independent proof allowance cannot be protected")
            inserted = self._insert_ticket(conn, ticket, _policy_from_record(engagement["policy"]))
            if not inserted:
                raise ValueError("ticket already exists without the same evidence-derived admission")
            self._event(conn, self.engagement_id, ticket.id, "TICKET_EVIDENCE_DERIVED",
                        admission_payload)
            return True

    def list_ticket_ids(self, *, after_ticket_id: str | None = None,
                        limit: int = 128) -> tuple[str, ...]:
        """Page admitted ticket identities without materializing mission secrets."""

        if not isinstance(limit, int) or isinstance(limit, bool) or not 1 <= limit <= 256:
            raise ValueError("ticket ID page limit must be 1–256")
        if after_ticket_id is not None and not isinstance(after_ticket_id, str):
            raise ValueError("ticket cursor must be text")
        with self._connection() as conn:
            rows = conn.execute(
                """SELECT ticket_id FROM tickets WHERE engagement_id=%s AND ticket_id>%s
                   ORDER BY ticket_id LIMIT %s""",
                (self.engagement_id, after_ticket_id or "", limit),
            ).fetchall()
        return tuple(row["ticket_id"] for row in rows)

    def _specialist_ticket(
        self, source: MissionTicket, request: HelpRequest,
        registration: SpecialistRegistration,
    ) -> StoredTicket | None:
        """Materialize only a same-persona, same-target, read-only HTTP mission.

        The worker's question is neither copied into the executable mission nor
        treated as a scope instruction. Authenticated session acquisition is a
        separate specialist implementation responsibility.
        """

        if ("http" not in source.permitted_tools or "read" not in source.permitted_actions
                or registration.request_budget > source.request_budget):
            return None
        safe_allowlist = tuple(
            (method, url) for method, url in source.request_allowlist
            if method in {"GET", "HEAD", "OPTIONS"}
            and url == source.target_url and not urlsplit(url).query
        )
        if not safe_allowlist:
            return None
        signature = json.dumps(
            [self.engagement_id, source.ticket_id, registration.key,
             sorted(set(request.evidence_ids)), hashlib.sha256(request.question.encode()).hexdigest()],
            separators=(",", ":"), ensure_ascii=True,
        )
        identifier = str(uuid5(NAMESPACE_URL, f"swarm-specialist-v1:{signature}"))
        mission = MissionTicket(
            engagement_id=self.engagement_id,
            target_url=source.target_url,
            persona=source.persona,
            hypothesis=f"Read-only {registration.key} review of source ticket {source.ticket_id}",
            permitted_tools=("http",), permitted_actions=("read",),
            expected_evidence=("raw_http", "specialist_review"),
            success_criterion="Evidence-backed specialist observation; no verified effect implied",
            stop_criterion="Stop on scope, session, control, or budget disagreement",
            request_budget=registration.request_budget,
            request_allowlist=safe_allowlist,
            resource_locks=source.resource_locks,
            priority=source.priority,
            persistent_action=False,
            idempotency_key=f"specialist:{identifier}", ticket_id=identifier,
        )
        return StoredTicket.from_mission(
            mission, max_cost_usd=Decimal("0"),
            timeout_seconds=registration.timeout_seconds,
            max_attempts=registration.max_attempts, replay_safe=True,
        )

    def _reap_expired(self, conn: psycopg.Connection) -> None:
        expired = conn.execute(
            """SELECT * FROM tickets WHERE engagement_id=%s AND status='LEASED'
               AND lease_expires_at<=now() FOR UPDATE SKIP LOCKED""",
            (self.engagement_id,),
        ).fetchall()
        for row in expired:
            retry = (not row["payload"].get("persistent_action") and row["replay_safe"]
                     and row["attempt"] < row["max_attempts"])
            status = TicketStatus.READY if retry else TicketStatus.INCOMPLETE
            conn.execute(
                """UPDATE tickets SET status=%s,lease_id=NULL,lease_owner=NULL,lease_expires_at=NULL,
                   updated_at=now() WHERE ticket_id=%s""", (status.value, row["ticket_id"]),
            )
            if status is TicketStatus.INCOMPLETE:
                conn.execute(
                    """UPDATE resource_leases SET quarantined=true,quarantine_reason=%s
                       WHERE ticket_id=%s AND lease_id=%s""",
                    ("lease expired before authoritative recovery", row["ticket_id"], row["lease_id"]),
                )
            else:
                conn.execute("DELETE FROM resource_leases WHERE ticket_id=%s", (row["ticket_id"],))
            self._event(conn, self.engagement_id, row["ticket_id"], "LEASE_EXPIRED", {
                "status": status.value, "attempt": row["attempt"],
            })

    def _list_ready(self) -> Sequence[StoredTicket]:
        with self._connection() as conn:
            self._engagement_row(conn)
            self._reap_expired(conn)
            rows = conn.execute(
                """SELECT * FROM tickets WHERE engagement_id=%s AND status='READY'
                   ORDER BY priority DESC,created_at,ticket_id""", (self.engagement_id,),
            ).fetchall()
            return tuple(_stored_from_row(row) for row in rows)

    async def list_ready(self) -> Sequence[StoredTicket]:
        return await asyncio.to_thread(self._list_ready)

    def _try_lease(self, ticket_id: str, owner: str, lease_seconds: float) -> Lease | None:
        if not owner or lease_seconds <= 0:
            raise ValueError("lease owner and positive duration required")
        with self._connection() as conn:
            engagement = self._engagement_row(conn)
            self._reap_expired(conn)
            if engagement["stop_reason"]:
                return None
            policy = _policy_from_record(engagement["policy"])
            row = conn.execute(
                """SELECT * FROM tickets WHERE ticket_id=%s AND engagement_id=%s
                   AND status='READY' FOR UPDATE SKIP LOCKED""", (ticket_id, self.engagement_id),
            ).fetchone()
            if row is None:
                return None
            if (row.get("specialist_key") is not None
                    and self.specialist_worker(row["specialist_key"]) is None):
                return None
            assignment = conn.execute(
                """SELECT c.hunter_worker_id,c.status,c.ticket_id AS hunter_ticket_id,
                          a.verifier_worker_id
                   FROM verification_assignments a
                   JOIN candidates c ON c.candidate_id=a.candidate_id
                   WHERE a.verifier_ticket_id=%s""", (ticket_id,),
            ).fetchone()
            if assignment:
                if (assignment["hunter_worker_id"] == owner
                        or assignment["verifier_worker_id"] != owner
                        or assignment["status"] != CandidateStatus.NEEDS_VERIFICATION):
                    return None
            mission = _mission_from_record(row["payload"])
            PolicyEnforcer(policy).check_ticket(mission)
            active = conn.execute(
                "SELECT count(*) AS n FROM tickets WHERE engagement_id=%s AND status='LEASED'",
                (self.engagement_id,),
            ).fetchone()["n"]
            if active >= policy.max_concurrency:
                return None
            prereqs = conn.execute(
                """SELECT p.status,p.ticket_id FROM ticket_dependencies d
                   JOIN tickets p ON p.ticket_id=d.prerequisite_id WHERE d.ticket_id=%s""",
                (ticket_id,),
            ).fetchall()
            for prerequisite in prereqs:
                if prerequisite["status"] in {TicketStatus.OBSERVED, TicketStatus.PLANNED,
                                              TicketStatus.CLEAN}:
                    continue
                if (assignment and prerequisite["ticket_id"] == assignment["hunter_ticket_id"]
                        and prerequisite["status"] == TicketStatus.CANDIDATE):
                    continue
                if prerequisite["status"] == TicketStatus.CANDIDATE:
                    verified = conn.execute(
                        "SELECT 1 FROM candidates WHERE ticket_id=%s AND status='VERIFIED' LIMIT 1",
                        (prerequisite["ticket_id"],),
                    ).fetchone()
                    if verified:
                        continue
                return None
            lock_keys = sorted(set(mission.resource_locks))
            if lock_keys:
                held = conn.execute(
                    """SELECT lock_key FROM resource_leases WHERE engagement_id=%s AND lock_key=ANY(%s)""",
                    (self.engagement_id, lock_keys),
                ).fetchall()
                if held:
                    return None
            lease_id = str(uuid4())
            expires_at = datetime.now(timezone.utc) + timedelta(seconds=lease_seconds)
            if policy.ends_at and expires_at > policy.ends_at:
                expires_at = policy.ends_at
            if expires_at <= datetime.now(timezone.utc):
                return None
            attempt = row["attempt"] + 1
            conn.execute(
                """UPDATE tickets SET status='LEASED',attempt=%s,lease_id=%s,lease_owner=%s,
                   lease_expires_at=%s,updated_at=now() WHERE ticket_id=%s""",
                (attempt, lease_id, owner, expires_at, ticket_id),
            )
            for key in lock_keys:
                conn.execute(
                    """INSERT INTO resource_leases(engagement_id,lock_key,ticket_id,lease_id,expires_at)
                       VALUES (%s,%s,%s,%s,%s)""",
                    (self.engagement_id, key, ticket_id, lease_id, expires_at),
                )
            self._event(conn, self.engagement_id, ticket_id, "LEASE_ACQUIRED", {
                "lease_id": lease_id, "owner": owner, "attempt": attempt,
            })
            remaining = max(0.0, (expires_at - datetime.now(timezone.utc)).total_seconds())
            return Lease(_stored_from_row(row), lease_id, owner, attempt,
                         time.monotonic() + remaining, mission.idempotency_key)

    async def try_lease(self, ticket_id: str, owner: str, lease_seconds: float) -> Lease | None:
        return await asyncio.to_thread(self._try_lease, ticket_id, owner, lease_seconds)

    def current_lease_id(
        self, ticket_id: str, expected_ticket: MissionTicket | None = None,
    ) -> str | None:
        """Return a live admitted lease only while its canonical ticket still matches."""

        with self._connection() as conn:
            engagement = self._engagement_row(conn)
            if engagement["stop_reason"]:
                return None
            try:
                PolicyEnforcer(_policy_from_record(engagement["policy"])).check_window()
            except PolicyBlocked:
                return None
            row = conn.execute(
                """SELECT payload,status,lease_id,lease_expires_at FROM tickets
                   WHERE engagement_id=%s AND ticket_id=%s""",
                (self.engagement_id, ticket_id),
            ).fetchone()
            if (row is None or row["status"] != TicketStatus.LEASED
                    or row["lease_expires_at"] <= datetime.now(timezone.utc)):
                return None
            if expected_ticket is not None and row["payload"] != _json_value(expected_ticket.to_record()):
                return None
            return row["lease_id"]

    def _live_lease(self, conn: psycopg.Connection, lease: Lease) -> dict:
        row = conn.execute(
            "SELECT * FROM tickets WHERE ticket_id=%s AND engagement_id=%s FOR UPDATE",
            (lease.ticket.id, self.engagement_id),
        ).fetchone()
        if (row is None or row["status"] != TicketStatus.LEASED or row["lease_id"] != lease.lease_id
                or row["lease_owner"] != lease.owner or row["attempt"] != lease.attempt
                or row["lease_expires_at"] <= datetime.now(timezone.utc)):
            raise StaleLeaseError("lease is absent, expired, or owned by another worker")
        return row

    def _heartbeat(self, lease: Lease, lease_seconds: float) -> bool:
        if lease_seconds <= 0:
            raise ValueError("heartbeat duration must be positive")
        with self._connection() as conn:
            engagement = self._engagement_row(conn)
            if engagement["stop_reason"]:
                return False
            try:
                self._live_lease(conn, lease)
            except StaleLeaseError:
                return False
            policy = _policy_from_record(engagement["policy"])
            expires_at = datetime.now(timezone.utc) + timedelta(seconds=lease_seconds)
            if policy.ends_at and expires_at > policy.ends_at:
                expires_at = policy.ends_at
            if expires_at <= datetime.now(timezone.utc):
                return False
            conn.execute(
                "UPDATE tickets SET lease_expires_at=%s,updated_at=now() WHERE ticket_id=%s",
                (expires_at, lease.ticket.id),
            )
            conn.execute(
                "UPDATE resource_leases SET expires_at=%s WHERE ticket_id=%s AND lease_id=%s",
                (expires_at, lease.ticket.id, lease.lease_id),
            )
            return True

    async def heartbeat(self, lease: Lease, lease_seconds: float) -> bool:
        return await asyncio.to_thread(self._heartbeat, lease, lease_seconds)

    def _record_result(self, lease: Lease, result: WorkerResult) -> None:
        if result.ticket_id != lease.ticket.id or not isinstance(result.verdict, WorkerVerdict):
            raise ValueError("invalid worker result or attempted self-verification")
        payload = {
            "verdict": result.verdict.value,
            "evidence_ids": list(result.evidence_ids),
            "cost_usd": str(result.cost_usd),
            "detail": result.detail,
            "new_tickets": [
                {
                    "mission": _json_value(child.mission.to_record()),
                    "max_cost_usd": str(child.max_cost_usd),
                    "timeout_seconds": child.timeout_seconds,
                    "max_attempts": child.max_attempts,
                    "replay_safe": child.replay_safe,
                }
                for child in result.new_tickets if isinstance(child, StoredTicket)
            ],
            "help_requests": [
                {"specialist": item.specialist,
                 "question_sha256": hashlib.sha256(item.question.encode()).hexdigest(),
                 "evidence_ids": list(item.evidence_ids)} for item in result.help_requests
            ],
            "candidate": _json_value(asdict(result.candidate)) if result.candidate else None,
        }
        if len(payload["new_tickets"]) != len(result.new_tickets):
            raise TypeError("new tickets must use StoredTicket with canonical MissionTicket")
        status = {
            WorkerVerdict.OBSERVED: TicketStatus.OBSERVED,
            WorkerVerdict.PLANNED: TicketStatus.PLANNED,
            WorkerVerdict.CANDIDATE: TicketStatus.CANDIDATE,
            WorkerVerdict.TESTED_NEGATIVE: TicketStatus.CLEAN,
            WorkerVerdict.BLOCKED: TicketStatus.BLOCKED,
            WorkerVerdict.INCOMPLETE: TicketStatus.INCOMPLETE,
            WorkerVerdict.HELP_REQUESTED: TicketStatus.BLOCKED,
        }[result.verdict]
        with self._connection() as conn:
            engagement = self._engagement_row(conn)
            prior = conn.execute(
                "SELECT outcome_type,payload FROM lease_outcomes WHERE lease_id=%s", (lease.lease_id,)
            ).fetchone()
            if prior:
                if prior["outcome_type"] == "RESULT" and prior["payload"] == payload:
                    return
                raise StaleLeaseError("lease already has a different terminal outcome")
            source_row = self._live_lease(conn, lease)
            source_mission = _mission_from_record(source_row["payload"])
            approval_work = "approval_state_freshness_v1" in source_mission.expected_evidence
            if approval_work:
                if not source_mission.persistent_action or lease.ticket.replay_safe:
                    raise ValueError("approval work must be a non-replayable persistent ticket")
                if result.verdict in {WorkerVerdict.CANDIDATE, WorkerVerdict.TESTED_NEGATIVE}:
                    journal = conn.execute(
                        """SELECT * FROM approval_mutation_intents
                           WHERE engagement_id=%s AND ticket_id=%s AND lease_id=%s
                           FOR UPDATE""",
                        (self.engagement_id, lease.ticket.id, lease.lease_id),
                    ).fetchone()
                    expected = ("CLEANED" if result.verdict is WorkerVerdict.CANDIDATE
                                else "NO_CHANGE")
                    if journal is None or journal["outcome"] != expected:
                        raise ValueError("approval result lacks a closed matching mutation journal")
                    journal_refs = {
                        journal["before_ref"], journal["tested_ref"],
                        journal["after_ref"], journal["final_ref"],
                    }
                    if journal["cleanup_ref"]:
                        journal_refs.add(journal["cleanup_ref"])
                    if journal["outcome"] == "CLEANED":
                        receipt = conn.execute(
                            """SELECT payload FROM events WHERE engagement_id=%s AND ticket_id=%s
                               AND event_type='APPROVAL_CONTROLLER_CLEANUP_ATTESTED'
                               AND payload->>'intent_id'=%s""",
                            (self.engagement_id, lease.ticket.id, journal["intent_id"]),
                        ).fetchall()
                        if len(receipt) != 1 or not receipt[0]["payload"].get("control_final_ref"):
                            raise ValueError("approval result lacks controller cleanup receipt")
                        journal_refs.add(receipt[0]["payload"]["control_final_ref"])
                    if not journal_refs.issubset(result.evidence_ids):
                        raise ValueError("approval result omitted mutation and cleanup evidence")
                elif result.verdict not in {WorkerVerdict.BLOCKED, WorkerVerdict.INCOMPLETE}:
                    raise ValueError("approval work cannot claim observation or planning coverage")
            ambiguous_persistent = (source_mission.persistent_action
                                    and result.verdict in {
                                        WorkerVerdict.BLOCKED, WorkerVerdict.HELP_REQUESTED,
                                    })
            if ambiguous_persistent:
                # The worker has not proven the mutation did not land. Keep its
                # resource lock quarantined until authoritative reconciliation.
                status = TicketStatus.INCOMPLETE
            self._require_provenance(conn, lease, result.evidence_ids)
            for help_request in result.help_requests:
                self._require_provenance(conn, lease, help_request.evidence_ids)
            if result.verdict is WorkerVerdict.TESTED_NEGATIVE:
                proof = conn.execute(
                    "SELECT * FROM negative_proofs WHERE lease_id=%s AND ticket_id=%s",
                    (lease.lease_id, lease.ticket.id),
                ).fetchone()
                if proof is None:
                    raise ValueError("TESTED_NEGATIVE requires lease-bound baseline, control and test proof")
                role_refs = (proof["baseline_artifacts"] + proof["control_artifacts"]
                             + proof["tested_artifacts"])
                if not set(role_refs).issubset(result.evidence_ids):
                    raise ValueError("negative proof artifacts are missing from worker result")
                if approval_work and (journal["before_ref"] not in proof["baseline_artifacts"]
                                      or journal["tested_ref"] not in proof["tested_artifacts"]
                                      or not {journal["after_ref"], journal["final_ref"]}.issubset(
                                          proof["control_artifacts"])):
                    raise ValueError("approval negative roles disagree with no-change journal")
            policy = _policy_from_record(engagement["policy"])
            if result.verdict is WorkerVerdict.CANDIDATE:
                candidate = result.candidate
                if candidate is None or candidate.engagement_id != self.engagement_id:
                    raise ValueError("candidate payload does not belong to this engagement")
                if (candidate.ticket_id != lease.ticket.id
                        or candidate.attacker_persona != lease.ticket.mission.persona
                        or candidate.owner_persona not in policy.allowed_personas):
                    raise ValueError("candidate identity or ticket binding disagreed")
                refs = (candidate.baseline_artifacts + candidate.proof_artifacts
                        + candidate.control_artifacts)
                if approval_work and (journal["before_ref"] not in candidate.baseline_artifacts
                                      or not {journal["tested_ref"], journal["after_ref"]}.issubset(
                                          candidate.proof_artifacts)
                                      or not {journal["cleanup_ref"], journal["final_ref"],
                                              receipt[0]["payload"]["control_final_ref"]}.issubset(
                                          candidate.control_artifacts)):
                    raise ValueError("approval candidate proof roles disagree with mutation journal")
                if not set(refs).issubset(result.evidence_ids):
                    raise ValueError("candidate proof refs must be in worker evidence")
                self._require_provenance(conn, lease, refs)
                candidate_status = (CandidateStatus.NEEDS_VERIFICATION
                                    if candidate.baseline_artifacts and candidate.control_artifacts
                                    else CandidateStatus.CANDIDATE)
                conn.execute(
                    """INSERT INTO candidates(candidate_id,engagement_id,ticket_id,protected_effect,
                       baseline_artifacts,proof_artifacts,control_artifacts,owner_persona,attacker_persona,
                       hunter_worker_id,status) VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)""",
                    (candidate.candidate_id, self.engagement_id, candidate.ticket_id,
                     candidate.protected_effect, Jsonb(list(candidate.baseline_artifacts)),
                     Jsonb(list(candidate.proof_artifacts)), Jsonb(list(candidate.control_artifacts)),
                     candidate.owner_persona, candidate.attacker_persona, lease.owner,
                     candidate_status.value),
                )
                self._event(conn, self.engagement_id, candidate.ticket_id, "CANDIDATE_SUBMITTED", {
                    "candidate_id": candidate.candidate_id, "status": candidate_status.value,
                })
            source_evidence = tuple(dict.fromkeys((
                *result.evidence_ids,
                *(ref for request in result.help_requests for ref in request.evidence_ids),
            )))
            if result.new_tickets:
                if not source_evidence:
                    raise ValueError("dynamic child tickets require source evidence")
                self._require_provenance(conn, lease, source_evidence)
            for child in result.new_tickets:
                if ambiguous_persistent:
                    self._event(conn, self.engagement_id, lease.ticket.id,
                                "TICKET_ADMISSION_DECLINED", {
                                    "proposed_ticket_id": child.id,
                                    "reason": "persistent source requires reconciliation",
                                })
                    continue
                try:
                    self._insert_ticket(conn, child, policy,
                                        proposer_ticket_id=lease.ticket.id,
                                        source_evidence_ids=source_evidence)
                except AdmissionLimitExceeded as exc:
                    self._event(conn, self.engagement_id, lease.ticket.id,
                                "TICKET_ADMISSION_DECLINED", {
                                    "proposed_ticket_id": child.id,
                                    "reason": str(exc),
                                })
            provisional_help_requests = 0
            for request in dict.fromkeys(result.help_requests):
                registration = self.specialists.get(request.specialist)
                specialist_ticket = (self._specialist_ticket(source_mission, request, registration)
                                     if registration is not None else None)
                reason = ""
                if source_mission.persistent_action:
                    reason = "persistent source requires reconciliation"
                elif registration is None:
                    reason = "unregistered specialist"
                elif specialist_ticket is None:
                    reason = "no inherited read-only target, tool, action, or budget"
                elif engagement["stop_reason"]:
                    reason = "engagement stopped"
                elif (engagement["requests_reserved"] + provisional_help_requests
                      + specialist_ticket.mission.request_budget > engagement["max_requests"]):
                    reason = "insufficient remaining engagement request budget"
                else:
                    try:
                        PolicyEnforcer(policy).check_window()
                    except PolicyBlocked:
                        reason = "engagement window closed"
                if reason:
                    self._event(conn, self.engagement_id, lease.ticket.id,
                                "HELP_REQUEST_DECLINED", {
                                    "specialist_key": request.specialist,
                                    "reason": reason,
                                    "source_evidence_ids": list(request.evidence_ids),
                                })
                    continue
                assert specialist_ticket is not None
                try:
                    self._insert_ticket(
                        conn, specialist_ticket, policy,
                        proposer_ticket_id=lease.ticket.id,
                        source_evidence_ids=request.evidence_ids,
                        specialist_key=request.specialist,
                    )
                except AdmissionLimitExceeded as exc:
                    self._event(conn, self.engagement_id, lease.ticket.id,
                                "HELP_REQUEST_DECLINED", {
                                    "specialist_key": request.specialist,
                                    "reason": str(exc),
                                    "source_evidence_ids": list(request.evidence_ids),
                                })
                    continue
                provisional_help_requests += specialist_ticket.mission.request_budget
            conn.execute(
                """UPDATE tickets SET status=%s,lease_id=NULL,lease_owner=NULL,
                   lease_expires_at=NULL,updated_at=now() WHERE ticket_id=%s""",
                (status.value, lease.ticket.id),
            )
            if status is TicketStatus.INCOMPLETE:
                conn.execute(
                    """UPDATE resource_leases SET quarantined=true,quarantine_reason=%s
                       WHERE ticket_id=%s AND lease_id=%s""",
                    ("worker reported uncertain completion", lease.ticket.id, lease.lease_id),
                )
            else:
                conn.execute("DELETE FROM resource_leases WHERE ticket_id=%s AND lease_id=%s",
                             (lease.ticket.id, lease.lease_id))
            conn.execute(
                """INSERT INTO lease_outcomes(lease_id,ticket_id,worker_id,outcome_type,payload)
                   VALUES (%s,%s,%s,'RESULT',%s)""",
                (lease.lease_id, lease.ticket.id, lease.owner, Jsonb(payload)),
            )
            self._event(conn, self.engagement_id, lease.ticket.id, "WORKER_RESULT", {
                **payload, "status": status.value,
            })

    async def record_result(self, lease: Lease, result: WorkerResult) -> None:
        await asyncio.to_thread(self._record_result, lease, result)

    def _record_failure(self, lease: Lease, disposition: FailureDisposition, reason: str) -> bool:
        with self._connection() as conn:
            self._engagement_row(conn)
            requested = {"disposition": disposition.value, "reason": reason}
            prior = conn.execute(
                "SELECT outcome_type,payload FROM lease_outcomes WHERE lease_id=%s", (lease.lease_id,)
            ).fetchone()
            if prior:
                if prior["outcome_type"] == "FAILURE" and prior["payload"] == requested:
                    return False
                return False  # A late failure must not undo a committed result.
            row = conn.execute(
                "SELECT * FROM tickets WHERE ticket_id=%s AND engagement_id=%s FOR UPDATE",
                (lease.ticket.id, self.engagement_id),
            ).fetchone()
            same_lease = (row is not None and row["status"] == TicketStatus.LEASED
                          and row["lease_id"] == lease.lease_id
                          and row["lease_owner"] == lease.owner
                          and row["attempt"] == lease.attempt)
            # A reaper may have cleared an expired safe lease to READY before the
            # coordinator reports heartbeat loss. Mark it INCOMPLETE only while
            # the attempt still matches and no successor has taken ownership.
            reaped_without_successor = (row is not None and row["status"] == TicketStatus.READY
                                        and row["lease_id"] is None
                                        and row["attempt"] == lease.attempt)
            if not same_lease and not (reaped_without_successor and disposition is FailureDisposition.INCOMPLETE):
                return False
            if disposition is FailureDisposition.RETRY:
                if (row["payload"].get("persistent_action") or not row["replay_safe"]
                        or row["attempt"] >= row["max_attempts"]):
                    raise ValueError("unsafe or exhausted ticket cannot be retried")
                status = TicketStatus.READY
            elif disposition is FailureDisposition.INCOMPLETE:
                status = TicketStatus.INCOMPLETE
            else:
                raise ValueError("unknown failure disposition")
            conn.execute(
                """UPDATE tickets SET status=%s,lease_id=NULL,lease_owner=NULL,
                   lease_expires_at=NULL,updated_at=now() WHERE ticket_id=%s""",
                (status.value, lease.ticket.id),
            )
            if status is TicketStatus.INCOMPLETE:
                conn.execute(
                    """UPDATE resource_leases SET quarantined=true,quarantine_reason=%s
                       WHERE ticket_id=%s AND lease_id=%s""",
                    (reason, lease.ticket.id, lease.lease_id),
                )
            else:
                conn.execute("DELETE FROM resource_leases WHERE ticket_id=%s AND lease_id=%s",
                             (lease.ticket.id, lease.lease_id))
            conn.execute(
                """INSERT INTO lease_outcomes(lease_id,ticket_id,worker_id,outcome_type,payload)
                   VALUES (%s,%s,%s,'FAILURE',%s)""",
                (lease.lease_id, lease.ticket.id, lease.owner, Jsonb(requested)),
            )
            self._event(conn, self.engagement_id, lease.ticket.id, "WORKER_FAILURE", {
                "status": status.value, "reason": reason,
            })
            return True

    async def record_failure(self, lease: Lease, disposition: FailureDisposition, reason: str) -> bool:
        return await asyncio.to_thread(self._record_failure, lease, disposition, reason)

    def resource_locks_available(self, lock_keys: Sequence[str]) -> bool:
        """Check exact keys against active and quarantined leases.

        A caller must still check policy and admit its ticket transactionally.
        This read model never releases an uncertain lease and is not a lease
        reservation; admission and try_lease recheck locks under the engagement
        row lock.
        """

        if (isinstance(lock_keys, (str, bytes)) or len(lock_keys) > 64
                or any(not isinstance(key, str) or not key or len(key) > 256
                       for key in lock_keys)):
            raise ValueError("lock availability requires bounded resource keys")
        keys = tuple(dict.fromkeys(lock_keys))
        if not keys:
            return True
        with self._connection() as conn:
            self._engagement_row(conn)
            self._reap_expired(conn)
            held = conn.execute(
                "SELECT 1 FROM resource_leases WHERE engagement_id=%s AND lock_key=ANY(%s) LIMIT 1",
                (self.engagement_id, list(keys)),
            ).fetchone()
            return held is None

    def reconcile_local_read_account_lock(
        self, source_ticket_id: str, recovery_lease: Lease,
        login_ref: str, identity_ref: str, *, tenant: str, base_url: str,
    ) -> bool:
        """Release one local read account lock after a later, fresh identity read-back.

        This fixture-only gate is deliberately unavailable for public targets.
        A live controller still needs independently attested relay traffic and
        an isolated recovery mission before it can generalize this operation.
        The original uncertain ticket remains INCOMPLETE, without a retry.
        """

        if (not source_ticket_id or not tenant or not login_ref or not identity_ref
                or login_ref == identity_ref):
            raise SessionFreshnessError("reconciliation needs distinct login and identity evidence")
        base = base_url.rstrip("/")
        parsed = urlsplit(base)
        try:
            loopback = ipaddress.ip_address(parsed.hostname or "").is_loopback
        except ValueError:
            loopback = False
        if (not loopback or parsed.path not in {"", "/"} or parsed.query or parsed.fragment
                or parsed.username or parsed.password):
            raise SessionFreshnessError("read lock reconciliation is limited to loopback fixtures")
        login_url, identity_url = base + "/login", base + "/api/me"
        with self._connection() as conn:
            engagement = self._engagement_row(conn)
            policy = _policy_from_record(engagement["policy"])
            if engagement["stop_reason"]:
                raise PolicyBlocked("engagement has stopped")
            PolicyEnforcer(policy).check_window()
            try:
                local_policy = (policy.allowed_ip_networks
                                and all(ipaddress.ip_network(network).is_loopback
                                        for network in policy.allowed_ip_networks)
                                and all(ipaddress.ip_address(urlsplit(origin).hostname or "").is_loopback
                                        for origin in policy.allowed_origins))
            except ValueError:
                local_policy = False
            if (policy.allow_mutations or not local_policy
                    or base not in policy.allowed_origins
                    or login_url not in policy.authentication_urls):
                raise SessionFreshnessError("reconciliation requires a read-only loopback policy")
            source = conn.execute(
                "SELECT * FROM tickets WHERE engagement_id=%s AND ticket_id=%s FOR UPDATE",
                (self.engagement_id, source_ticket_id),
            ).fetchone()
            if source is None or source["status"] != TicketStatus.INCOMPLETE:
                raise SessionFreshnessError("source ticket is not incomplete")
            source_mission = _mission_from_record(source["payload"])
            lock_key = "account:" + source_mission.persona
            if (not source["replay_safe"] or source_mission.persistent_action
                    or source_mission.persona == "unauthenticated"
                    or lock_key not in source_mission.resource_locks
                    or not set(source_mission.permitted_tools).issubset(
                        {"http_executor", "proxied_http"})
                    or not set(source_mission.permitted_actions).issubset({"authenticate", "read"})
                    or not source_mission.request_allowlist
                    or any(method not in {"GET", "HEAD"}
                           and (method, url) != ("POST", login_url)
                           for method, url in source_mission.request_allowlist)):
                raise SessionFreshnessError("source may have performed non-replayable work")
            held = conn.execute(
                """SELECT * FROM resource_leases WHERE engagement_id=%s AND lock_key=%s
                   FOR UPDATE""", (self.engagement_id, lock_key),
            ).fetchone()
            if (held is None or not held["quarantined"]
                    or held["ticket_id"] != source_ticket_id):
                raise SessionFreshnessError("source account lock is not quarantined")
            failure = conn.execute(
                """SELECT event_id FROM events WHERE engagement_id=%s AND ticket_id=%s
                   AND event_type IN ('LEASE_EXPIRED','WORKER_FAILURE','WORKER_RESULT')
                   AND payload->>'status'='INCOMPLETE' ORDER BY event_id DESC LIMIT 1""",
                (self.engagement_id, source_ticket_id),
            ).fetchone()
            if failure is None:
                raise SessionFreshnessError("source has no durable incomplete transition")
            source_acquired = conn.execute(
                """SELECT event_id,payload->>'owner' AS owner FROM events
                   WHERE engagement_id=%s AND ticket_id=%s
                     AND event_type='LEASE_ACQUIRED' AND payload->>'lease_id'=%s
                   ORDER BY event_id DESC LIMIT 1""",
                (self.engagement_id, source_ticket_id, held["lease_id"]),
            ).fetchone()
            if source_acquired is None or source_acquired["event_id"] >= failure["event_id"]:
                raise SessionFreshnessError("quarantined lock lacks its source lease history")
            recovery = self._live_lease(conn, recovery_lease)
            mission = _mission_from_record(recovery["payload"])
            if (mission.ticket_id == source_ticket_id or mission.persona != source_mission.persona
                    or recovery_lease.owner == source_acquired["owner"]
                    or mission.persistent_action or not recovery["replay_safe"]
                    or mission.resource_locks
                    or not set(mission.permitted_tools).issubset(
                        {"http_executor", "proxied_http"})
                    or set(mission.permitted_actions) != {"authenticate", "read"}
                    or set(mission.request_allowlist) != {
                        ("POST", login_url), ("GET", identity_url),
                    }
                    or mission.target_url != identity_url):
                raise SessionFreshnessError("recovery lease is not a bounded authentication read")
            acquired = conn.execute(
                """SELECT event_id FROM events WHERE engagement_id=%s AND ticket_id=%s
                   AND event_type='LEASE_ACQUIRED' AND payload->>'lease_id'=%s
                   ORDER BY event_id DESC LIMIT 1""",
                (self.engagement_id, mission.ticket_id, recovery_lease.lease_id),
            ).fetchone()
            if acquired is None or acquired["event_id"] <= failure["event_id"]:
                raise SessionFreshnessError("recovery lease did not start after source failure")
            captures = conn.execute(
                """SELECT e.event_id,e.payload->>'evidence_hash' AS ref
                   FROM events e JOIN workflow_captures c
                     ON c.engagement_id=e.engagement_id
                    AND c.capture_id::text=e.payload->>'capture_id'
                   WHERE e.engagement_id=%s AND e.ticket_id=%s
                     AND e.event_type='WORKFLOW_CAPTURE_RECORDED'
                     AND c.ticket_id=%s AND c.lease_id=%s
                     AND c.evidence_hash=ANY(%s)
                   ORDER BY e.event_id""",
                (self.engagement_id, mission.ticket_id, mission.ticket_id,
                 recovery_lease.lease_id, [login_ref, identity_ref]),
            ).fetchall()
            if (len(captures) != 2 or [row["ref"] for row in captures] != [login_ref, identity_ref]
                    or captures[0]["event_id"] <= acquired["event_id"]):
                raise SessionFreshnessError("recovery captures are missing or out of order")
            reused = conn.execute(
                """SELECT 1 FROM artifact_provenance WHERE engagement_id=%s
                   AND sha256=ANY(%s) AND lease_id<>%s LIMIT 1""",
                (self.engagement_id, [login_ref, identity_ref], recovery_lease.lease_id),
            ).fetchone()
            if reused:
                raise SessionFreshnessError("recovery capture repeats bytes from another lease")
            self._session_fingerprint(
                conn, (login_ref, identity_ref), ticket_id=mission.ticket_id,
                lease_id=recovery_lease.lease_id, worker_id=recovery_lease.owner,
                persona=mission.persona, tenant=tenant, base_url=base,
            )
            for ref in (login_ref, identity_ref):
                capture = self._session_capture(
                    conn, ref, ticket_id=mission.ticket_id,
                    lease_id=recovery_lease.lease_id, worker_id=recovery_lease.owner,
                )
                for field in ("request_headers", "response_headers"):
                    headers = capture.get(field)
                    if (not isinstance(headers, list)
                            or any(not isinstance(item, list) or len(item) != 2
                                   or not isinstance(item[0], str)
                                   or item[0].lower() in {"cookie", "set-cookie"}
                                   for item in headers)):
                        raise SessionFreshnessError("recovery must use Bearer without cookies")
            removed = conn.execute(
                """DELETE FROM resource_leases WHERE engagement_id=%s AND lock_key=%s
                   AND ticket_id=%s AND lease_id=%s AND quarantined=true
                   RETURNING lock_key""",
                (self.engagement_id, lock_key, source_ticket_id, held["lease_id"]),
            ).fetchone()
            if removed is None:
                raise SessionFreshnessError("quarantined lock changed during reconciliation")
            self._event(conn, self.engagement_id, source_ticket_id,
                        "READ_ACCOUNT_LOCK_RECONCILED", {
                            "lock_key": lock_key,
                            "source_lease_id": held["lease_id"],
                            "source_failure_event_id": failure["event_id"],
                            "recovery_ticket_id": mission.ticket_id,
                            "recovery_lease_id": recovery_lease.lease_id,
                            "login_ref": login_ref,
                            "identity_ref": identity_ref,
                        })
            return True

    def _pending_observed_read_proof_floor(
        self, conn: psycopg.Connection, requester_ticket_id: str,
        per_path_floor: int,
    ) -> int:
        """Calculate remaining proof capacity held by durable read paths.

        The caller holds the engagement row lock. An active read holds its
        unspent request budget for itself and its independent verifier. The
        read may spend its own read portion but preserves the proof portion.
        An assigned verifier may spend its own path's allowance, but cannot
        spend another pending candidate's allowance. A read ticket holds
        capacity while READY or LEASED; its candidate continues that hold
        until a terminal decision.
        Requests already reserved by another path's verifier reduce that
        path's remaining hold rather than double counting it.
        """

        row = conn.execute(
            """SELECT COALESCE(sum(
                     CASE
                       WHEN c.status IN ('CANDIDATE','NEEDS_VERIFICATION') THEN
                         CASE WHEN a.verifier_ticket_id=%s THEN 0
                              ELSE GREATEST(0, %s - COALESCE(v.requests_reserved, 0))
                         END
                       WHEN t.status IN ('READY','LEASED') THEN
                         %s + CASE WHEN t.ticket_id=%s THEN 0
                                   ELSE GREATEST(0, t.request_budget-t.requests_reserved)
                              END
                       ELSE 0
                     END
                   ), 0) AS held
               FROM tickets t
               JOIN events e ON e.engagement_id=t.engagement_id
                 AND e.ticket_id=t.ticket_id
                 AND e.event_type='TICKET_EVIDENCE_DERIVED'
                 AND e.payload->'controller_decision'->>'strategy'='bounded_observed_v1'
                 AND e.payload->'controller_decision'->>'kind'='CROSS_PERSONA_READ'
               LEFT JOIN candidates c ON c.engagement_id=t.engagement_id
                 AND c.ticket_id=t.ticket_id
               LEFT JOIN verification_assignments a ON a.candidate_id=c.candidate_id
               LEFT JOIN tickets v ON v.engagement_id=t.engagement_id
                 AND v.ticket_id=a.verifier_ticket_id
               WHERE t.engagement_id=%s
                 AND (t.status IN ('READY','LEASED')
                      OR c.status IN ('CANDIDATE','NEEDS_VERIFICATION'))""",
            (requester_ticket_id, per_path_floor, per_path_floor,
             requester_ticket_id, self.engagement_id),
        ).fetchone()
        return int(row["held"])

    def reserve_requests(
        self, lease: Lease, count: int, reservation_key: str, *,
        observed_read_verifier_floor: int = 0,
    ) -> bool:
        """Charge capacity before dispatch; duplicate keys do not charge twice.

        A reviewed observed-read RPC runtime may opt into a ten-request
        verifier floor. It is not a spent reservation or a refund: this
        transaction denies unrelated work that would consume the remaining
        proof allowance. The ordinary store path stays unchanged by default.
        """

        if (count < 1 or not reservation_key
                or type(observed_read_verifier_floor) is not int
                or observed_read_verifier_floor not in {0, 10}):
            raise ValueError("positive count and reservation key required")
        with self._connection() as conn:
            engagement = self._engagement_row(conn)
            row = self._live_lease(conn, lease)
            PolicyEnforcer(_policy_from_record(engagement["policy"])).check_window()
            if engagement["stop_reason"]:
                raise BudgetExceeded("engagement has stopped")
            prior = conn.execute(
                """SELECT count FROM request_reservations WHERE engagement_id=%s
                   AND ticket_id=%s AND reservation_key=%s""",
                (self.engagement_id, lease.ticket.id, reservation_key),
            ).fetchone()
            if prior:
                if prior["count"] != count:
                    raise ValueError("reservation key reused with different count")
                return False
            if row["requests_reserved"] + count > row["request_budget"]:
                raise BudgetExceeded("request budget exhausted")
            if observed_read_verifier_floor:
                held = self._pending_observed_read_proof_floor(
                    conn, lease.ticket.id, observed_read_verifier_floor,
                )
                available = engagement["max_requests"] - held
                if engagement["requests_reserved"] + count > available:
                    raise BudgetExceeded("independent proof request allowance is reserved")
            elif engagement["requests_reserved"] + count > engagement["max_requests"]:
                raise BudgetExceeded("request budget exhausted")
            conn.execute(
                """INSERT INTO request_reservations(engagement_id,ticket_id,reservation_key,count)
                   VALUES (%s,%s,%s,%s)""", (self.engagement_id, lease.ticket.id, reservation_key, count),
            )
            conn.execute(
                "UPDATE engagements SET requests_reserved=requests_reserved+%s WHERE engagement_id=%s",
                (count, self.engagement_id),
            )
            conn.execute(
                "UPDATE tickets SET requests_reserved=requests_reserved+%s WHERE ticket_id=%s",
                (count, lease.ticket.id),
            )
            self._event(conn, self.engagement_id, lease.ticket.id, "REQUESTS_RESERVED", {
                "count": count, "reservation_key": reservation_key,
            })
            return True

    def reserve_controller_requests(self, count: int, reservation_key: str, purpose: str) -> bool:
        """Reserve independent verifier or controller traffic under the same cap."""

        if count < 1 or not reservation_key or not purpose:
            raise ValueError("positive count, reservation key and purpose required")
        with self._connection() as conn:
            engagement = self._engagement_row(conn)
            PolicyEnforcer(_policy_from_record(engagement["policy"])).check_window()
            if engagement["stop_reason"]:
                raise BudgetExceeded("engagement has stopped")
            prior = conn.execute(
                """SELECT count,purpose FROM controller_request_reservations
                   WHERE engagement_id=%s AND reservation_key=%s""",
                (self.engagement_id, reservation_key),
            ).fetchone()
            if prior:
                if prior["count"] != count or prior["purpose"] != purpose:
                    raise ValueError("reservation key reused with different controller request")
                return False
            if engagement["requests_reserved"] + count > engagement["max_requests"]:
                raise BudgetExceeded("engagement request budget exhausted")
            conn.execute(
                """INSERT INTO controller_request_reservations(engagement_id,reservation_key,count,purpose)
                   VALUES (%s,%s,%s,%s)""",
                (self.engagement_id, reservation_key, count, purpose),
            )
            conn.execute(
                "UPDATE engagements SET requests_reserved=requests_reserved+%s WHERE engagement_id=%s",
                (count, self.engagement_id),
            )
            self._event(conn, self.engagement_id, None, "CONTROLLER_REQUESTS_RESERVED", {
                "count": count, "reservation_key": reservation_key, "purpose": purpose,
            })
            return True

    def reserve_model_spend(self, amount_usd: Decimal | float | str, reservation_key: str,
                            purpose: str, ticket_id: str | None = None,
                            *, lease: Lease | None = None) -> bool:
        """Atomically reserve a model-call cost ceiling across coordinators.

        A caller must settle every reservation, including failed provider calls
        (actual cost zero), so unused capacity can be released. An unsettled
        reservation remains charged after a crash, which is conservative.
        """

        amount = _money(amount_usd, allow_zero=False)
        if not reservation_key or not purpose:
            raise ValueError("reservation key and purpose required")
        if (ticket_id is None) != (lease is None):
            raise ValueError("ticket model spend requires its live lease")
        if lease is not None and lease.ticket.id != ticket_id:
            raise ValueError("model spend lease belongs to another ticket")
        with self._connection() as conn:
            engagement = self._engagement_row(conn)
            PolicyEnforcer(_policy_from_record(engagement["policy"])).check_window()
            if engagement["stop_reason"]:
                raise BudgetExceeded("engagement has stopped")
            ticket_row = self._live_lease(conn, lease) if lease is not None else None
            prior = conn.execute(
                """SELECT reserved_usd,purpose,ticket_id,lease_id FROM model_spend_reservations
                   WHERE engagement_id=%s AND reservation_key=%s""",
                (self.engagement_id, reservation_key),
            ).fetchone()
            if prior:
                if (prior["reserved_usd"], prior["purpose"], prior["ticket_id"], prior["lease_id"]) != (
                    amount, purpose, ticket_id, lease.lease_id if lease else None
                ):
                    raise ValueError("model reservation key reused with different work")
                return False
            if ticket_row is not None:
                charged = conn.execute(
                    """SELECT coalesce(sum(coalesce(actual_usd,reserved_usd)),0) AS total
                       FROM model_spend_reservations WHERE engagement_id=%s AND ticket_id=%s""",
                    (self.engagement_id, ticket_id),
                ).fetchone()
                if charged["total"] + amount > ticket_row["max_cost_usd"]:
                    raise BudgetExceeded("ticket model spend cap exhausted")
            if engagement["model_cost_spent"] + engagement["model_cost_reserved"] + amount > engagement["max_model_cost_usd"]:
                raise BudgetExceeded("engagement model spend cap exhausted")
            conn.execute(
                """INSERT INTO model_spend_reservations(engagement_id,reservation_key,ticket_id,
                   purpose,reserved_usd,lease_id) VALUES (%s,%s,%s,%s,%s,%s)""",
                (self.engagement_id, reservation_key, ticket_id, purpose, amount,
                 lease.lease_id if lease else None),
            )
            conn.execute(
                """UPDATE engagements SET model_cost_reserved=model_cost_reserved+%s
                   WHERE engagement_id=%s""", (amount, self.engagement_id),
            )
            self._event(conn, self.engagement_id, ticket_id, "MODEL_SPEND_RESERVED", {
                "reservation_key": reservation_key, "purpose": purpose, "amount_usd": str(amount),
            })
            return True

    def settle_model_spend(self, reservation_key: str, actual_usd: Decimal | float | str) -> bool:
        """Record actual provider cost and release unused reserved capacity."""

        actual = _money(actual_usd, allow_zero=True)
        if not reservation_key:
            raise ValueError("reservation key required")
        with self._connection() as conn:
            self._engagement_row(conn)
            row = conn.execute(
                """SELECT * FROM model_spend_reservations WHERE engagement_id=%s
                   AND reservation_key=%s FOR UPDATE""",
                (self.engagement_id, reservation_key),
            ).fetchone()
            if row is None:
                raise KeyError(reservation_key)
            if row["actual_usd"] is not None:
                if row["actual_usd"] != actual:
                    raise ValueError("model reservation already settled for a different amount")
                return False
            if actual > row["reserved_usd"]:
                raise BudgetExceeded("actual model cost exceeds reserved ceiling")
            conn.execute(
                """UPDATE model_spend_reservations SET actual_usd=%s,settled_at=now()
                   WHERE engagement_id=%s AND reservation_key=%s""",
                (actual, self.engagement_id, reservation_key),
            )
            conn.execute(
                """UPDATE engagements SET model_cost_reserved=model_cost_reserved-%s,
                   model_cost_spent=model_cost_spent+%s WHERE engagement_id=%s""",
                (row["reserved_usd"], actual, self.engagement_id),
            )
            self._event(conn, self.engagement_id, row["ticket_id"], "MODEL_SPEND_SETTLED", {
                "reservation_key": reservation_key, "actual_usd": str(actual),
            })
            return True

    def model_spend_usage(self) -> tuple[Decimal, Decimal, Decimal]:
        """Return (spent, outstanding reservation, cap), all in USD."""

        with self._connection() as conn:
            row = conn.execute(
                """SELECT model_cost_spent,model_cost_reserved,max_model_cost_usd
                   FROM engagements WHERE engagement_id=%s""", (self.engagement_id,),
            ).fetchone()
            if row is None:
                raise ValueError("engagement must be admitted first")
            return row["model_cost_spent"], row["model_cost_reserved"], row["max_model_cost_usd"]

    def record_artifact(self, sha256: str, byte_count: int, content_type: str,
                        storage_ref: str, redacted: bool,
                        *, producer_lease: Lease | None = None) -> bool:
        if not content_type or not storage_ref:
            raise ValueError("invalid artifact metadata")
        verified_path = self._validate_artifact(storage_ref, sha256, byte_count)
        with self._connection() as conn:
            self._engagement_row(conn)
            if producer_lease is not None:
                self._live_lease(conn, producer_lease)
            existing = conn.execute(
                "SELECT * FROM artifacts WHERE engagement_id=%s AND sha256=%s",
                (self.engagement_id, sha256),
            ).fetchone()
            if existing:
                if (existing["byte_count"], existing["content_type"], existing["storage_ref"], existing["redacted"]) != (
                    byte_count, content_type, verified_path, redacted
                ):
                    raise ValueError("artifact hash reused with different metadata")
            else:
                conn.execute(
                    """INSERT INTO artifacts(engagement_id,sha256,byte_count,content_type,storage_ref,redacted)
                       VALUES (%s,%s,%s,%s,%s,%s)""",
                    (self.engagement_id, sha256, byte_count, content_type, verified_path, redacted),
                )
            if producer_lease is not None:
                conn.execute(
                    """INSERT INTO artifact_provenance(engagement_id,sha256,ticket_id,lease_id,worker_id)
                       VALUES (%s,%s,%s,%s,%s) ON CONFLICT DO NOTHING""",
                    (self.engagement_id, sha256, producer_lease.ticket.id,
                     producer_lease.lease_id, producer_lease.owner),
                )
            return existing is None

    def record_observation(self, observation: Observation) -> bool:
        if observation.engagement_id != self.engagement_id:
            raise ValueError("observation belongs to another engagement")
        with self._connection() as conn:
            row = conn.execute(
                "SELECT payload FROM tickets WHERE ticket_id=%s AND engagement_id=%s",
                (observation.ticket_id, self.engagement_id),
            ).fetchone()
            if row is None or row["payload"]["persona"] != observation.persona:
                raise ValueError("observation persona does not match ticket")
            result = conn.execute(
                """INSERT INTO observations(observation_id,engagement_id,ticket_id,persona,source,
                   artifact_sha256,summary,confidence,observed_at)
                   VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s)
                   ON CONFLICT (engagement_id,ticket_id,persona,source,artifact_sha256) DO NOTHING
                   RETURNING observation_id""",
                (observation.observation_id, self.engagement_id, observation.ticket_id,
                 observation.persona, observation.source, observation.artifact_sha256,
                 observation.summary, observation.confidence, observation.observed_at),
            ).fetchone()
            if result:
                self._event(conn, self.engagement_id, observation.ticket_id, "OBSERVATION_RECORDED", {
                    "observation_id": observation.observation_id,
                    "artifact_sha256": observation.artifact_sha256,
                })
            return result is not None

    @staticmethod
    def _workflow_payload(capture: MappedExchange) -> dict:
        """Keep raw request/response data and query values in encrypted artifacts."""

        payload = asdict(capture)
        parsed = urlsplit(capture.url)
        payload["url"] = urlunsplit((parsed.scheme, parsed.netloc, parsed.path or "/", "", ""))
        payload["observed_at"] = capture.observed_at.isoformat()
        return payload

    def record_workflow_capture(self, lease: Lease, capture: MappedExchange) -> bool:
        """Persist one lease-produced mapping fact after checking its exact raw bytes.

        This method records observations only. A 2xx or an ownership hint is
        never promoted to a finding or an authenticated state transition here.
        """

        mission = lease.ticket.mission
        if capture.persona_id != mission.persona or mission.engagement_id != self.engagement_id:
            raise ValueError("workflow capture persona or engagement differs from lease")
        allowed = mission.request_allowlist or (("GET", mission.target_url),)
        if (capture.method, capture.url) not in allowed:
            raise ValueError("workflow capture is outside its exact ticket request allowlist")
        if self.artifact_reader is None:
            raise ValueError("durable workflow capture requires readable protected artifacts")
        refs = tuple({
            capture.evidence_hash, capture.request_artifact_id,
            capture.response_artifact_id,
            *(ref for ref in (
                capture.ownership_artifact_id,
                capture.state_before_artifact_id,
                capture.state_after_artifact_id,
            ) if ref is not None),
        })
        payload = self._workflow_payload(capture)
        with self._connection() as conn:
            engagement = self._engagement_row(conn)
            self._live_lease(conn, lease)
            enforcer = PolicyEnforcer(_policy_from_record(engagement["policy"]))
            enforcer.check_url(capture.url)
            self._require_provenance(conn, lease, refs)
            try:
                raw = json.loads(self.artifact_reader(capture.evidence_hash))
                request = json.loads(self.artifact_reader(capture.request_artifact_id))
                response = json.loads(self.artifact_reader(capture.response_artifact_id))
                response_body = base64.b64decode(raw["response_body_b64"], validate=True)
                pinned_ip = ipaddress.ip_address(raw["pinned_ip"])
            except (OSError, KeyError, TypeError, ValueError, UnicodeDecodeError) as exc:
                raise ValueError("workflow capture artifacts are unreadable") from exc
            if (
                not isinstance(raw, dict) or not isinstance(request, dict)
                or not isinstance(response, dict)
                or (raw.get("method"), raw.get("url"), raw.get("status")) != (
                    capture.method, capture.url, capture.status_code,
                )
                or (request.get("method"), request.get("url")) != (
                    capture.method, capture.url,
                )
                or request.get("headers") != raw.get("request_headers")
                or request.get("body_b64") != raw.get("request_body_b64")
                or response.get("status") != capture.status_code
                or response.get("headers") != raw.get("response_headers")
                or response.get("body_b64") != raw.get("response_body_b64")
                or capture.response_body_sha256 != hashlib.sha256(response_body).hexdigest()
                or not enforcer._ip_allowed(pinned_ip)
            ):
                raise ValueError("workflow capture metadata disagrees with raw exchange artifacts")
            inserted = conn.execute(
                """INSERT INTO workflow_captures(
                       engagement_id,capture_id,evidence_hash,ticket_id,lease_id,payload,observed_at)
                   VALUES (%s,%s,%s,%s,%s,%s,%s)
                   ON CONFLICT (engagement_id,capture_id) DO NOTHING RETURNING capture_id""",
                (self.engagement_id, capture.capture_id, capture.evidence_hash,
                 mission.ticket_id, lease.lease_id, Jsonb(payload), capture.observed_at),
            ).fetchone()
            if inserted is None:
                prior = conn.execute(
                    """SELECT evidence_hash,ticket_id,lease_id,payload FROM workflow_captures
                       WHERE engagement_id=%s AND capture_id=%s""",
                    (self.engagement_id, capture.capture_id),
                ).fetchone()
                if prior is None or (
                    prior["evidence_hash"], prior["ticket_id"], prior["lease_id"], prior["payload"]
                ) != (
                    capture.evidence_hash, mission.ticket_id, lease.lease_id, payload,
                ):
                    raise ValueError("workflow capture ID was reused with different facts")
                return False
            self._event(conn, self.engagement_id, mission.ticket_id, "WORKFLOW_CAPTURE_RECORDED", {
                "capture_id": capture.capture_id,
                "evidence_hash": capture.evidence_hash,
                "persona_id": capture.persona_id,
                "method": capture.method,
                "status_code": capture.status_code,
            })
            return True

    def load_workflow_mapper(self, ticket_id: str | None = None) -> WorkflowMapper:
        """Rehydrate recorded observations without reading raw credential bytes."""

        mapper = WorkflowMapper()
        with self._connection() as conn:
            self._engagement_row(conn)
            rows = conn.execute(
                """SELECT payload FROM workflow_captures
                   WHERE engagement_id=%s AND (%s::text IS NULL OR ticket_id=%s)
                   ORDER BY observed_at,capture_id""",
                (self.engagement_id, ticket_id, ticket_id),
            ).fetchall()
            claims = conn.execute(
                """SELECT payload FROM workflow_prerequisites
                   WHERE engagement_id=%s AND (%s::text IS NULL OR ticket_id=%s)
                   ORDER BY recorded_at,prerequisite_action_id,dependent_action_id""",
                (self.engagement_id, ticket_id, ticket_id),
            ).fetchall()
        for row in rows:
            record = dict(row["payload"])
            record["observed_at"] = datetime.fromisoformat(record["observed_at"])
            mapper.ingest(MappedExchange(**record))
        for row in claims:
            record = dict(row["payload"])
            record["evidence_hashes"] = tuple(record["evidence_hashes"])
            mapper.add_prerequisite(PrerequisiteClaim(**record))
        return mapper

    def record_workflow_prerequisite(self, lease: Lease, claim: PrerequisiteClaim) -> bool:
        """Store a same-lease workflow claim with explicit capture references.

        `supported` here is the mapper's evidence-link label, not a finding or
        proof of causal necessity. The caller must supply a falsifying workflow
        control before interpreting that label as a real prerequisite.
        """

        mission = lease.ticket.mission
        if mission.engagement_id != self.engagement_id or claim.persona_id != mission.persona:
            raise ValueError("workflow prerequisite persona or engagement differs from lease")
        if not claim.evidence_hashes:
            raise ValueError("durable prerequisite needs captured evidence references")
        with self._connection() as conn:
            self._engagement_row(conn)
            self._live_lease(conn, lease)
            rows = conn.execute(
                """SELECT evidence_hash,payload FROM workflow_captures WHERE engagement_id=%s
                   AND ticket_id=%s AND lease_id=%s AND evidence_hash=ANY(%s)""",
                (self.engagement_id, mission.ticket_id, lease.lease_id,
                 list(claim.evidence_hashes)),
            ).fetchall()
            if {row["evidence_hash"] for row in rows} != set(claim.evidence_hashes):
                raise ValueError("workflow prerequisite references missing same-lease captures")
            mapper = WorkflowMapper()
            for row in rows:
                record = dict(row["payload"])
                record["observed_at"] = datetime.fromisoformat(record["observed_at"])
                mapped = MappedExchange(**record)
                if (mapped.persona_id, mapped.tenant_id) != (
                    claim.persona_id, claim.tenant_id,
                ):
                    raise ValueError("workflow prerequisite crosses an identity boundary")
                mapper.ingest(mapped)
            mapper.add_prerequisite(claim)
            payload = asdict(claim)
            inserted = conn.execute(
                """INSERT INTO workflow_prerequisites(
                       engagement_id,ticket_id,lease_id,persona_id,tenant_id,
                       prerequisite_action_id,dependent_action_id,payload)
                   VALUES (%s,%s,%s,%s,%s,%s,%s,%s)
                   ON CONFLICT DO NOTHING RETURNING ticket_id""",
                (self.engagement_id, mission.ticket_id, lease.lease_id,
                 claim.persona_id, claim.tenant_id, claim.prerequisite_action_id,
                 claim.dependent_action_id, Jsonb(payload)),
            ).fetchone()
            if inserted is None:
                prior = conn.execute(
                    """SELECT payload FROM workflow_prerequisites WHERE engagement_id=%s
                       AND ticket_id=%s AND lease_id=%s AND persona_id=%s AND tenant_id=%s
                       AND prerequisite_action_id=%s AND dependent_action_id=%s""",
                    (self.engagement_id, mission.ticket_id, lease.lease_id,
                     claim.persona_id, claim.tenant_id, claim.prerequisite_action_id,
                     claim.dependent_action_id),
                ).fetchone()
                if prior is None or prior["payload"] != _json_value(payload):
                    raise ValueError("workflow prerequisite was reused with different facts")
                return False
            self._event(conn, self.engagement_id, mission.ticket_id,
                        "WORKFLOW_PREREQUISITE_RECORDED", {
                            "prerequisite_action_id": claim.prerequisite_action_id,
                            "dependent_action_id": claim.dependent_action_id,
                            "status": claim.status,
                            "evidence_hashes": list(claim.evidence_hashes),
                        })
            return True

    def _require_artifacts(self, conn: psycopg.Connection, refs: Sequence[str]) -> None:
        for ref in set(refs):
            row = conn.execute(
                "SELECT byte_count,storage_ref FROM artifacts WHERE engagement_id=%s AND sha256=%s",
                (self.engagement_id, ref),
            ).fetchone()
            if row is None:
                raise ValueError(f"artifact is not recorded: {ref}")
            self._validate_artifact(row["storage_ref"], ref, row["byte_count"])

    def _require_provenance(self, conn: psycopg.Connection, lease: Lease,
                            refs: Sequence[str]) -> None:
        self._require_artifacts(conn, refs)
        for ref in set(refs):
            row = conn.execute(
                """SELECT 1 FROM artifact_provenance WHERE engagement_id=%s AND sha256=%s
                   AND ticket_id=%s AND lease_id=%s AND worker_id=%s""",
                (self.engagement_id, ref, lease.ticket.id, lease.lease_id, lease.owner),
            ).fetchone()
            if row is None:
                raise ValueError(f"artifact was not produced under this lease: {ref}")

    def require_lease_artifacts(self, lease: Lease, evidence_ids: Sequence[str]) -> None:
        """Authorize reading recorded bytes from the current producing lease.

        A caller still needs its own content and data-class validation before
        using the bytes, especially before any external model call.
        """

        if not evidence_ids or len(set(evidence_ids)) != len(evidence_ids):
            raise ValueError("unique lease evidence references are required")
        with self._connection() as conn:
            engagement = self._engagement_row(conn)
            self._live_lease(conn, lease)
            if engagement["stop_reason"]:
                raise PolicyBlocked("engagement has stopped")
            PolicyEnforcer(_policy_from_record(engagement["policy"])).check_window()
            self._require_provenance(conn, lease, evidence_ids)

    def require_prerequisite_artifacts(self, lease: Lease, evidence_ids: Sequence[str]) -> None:
        """Require accepted evidence from this planner's direct prerequisites.

        An artifact merely recorded by a worker is insufficient. Every ref
        must appear in that prerequisite's committed terminal result, belong
        to its producing lease, and remain byte-authentic. A candidate parent
        counts only after independent verification.
        """

        if not evidence_ids or len(set(evidence_ids)) != len(evidence_ids):
            raise ValueError("unique prerequisite evidence references are required")
        with self._connection() as conn:
            engagement = self._engagement_row(conn)
            self._live_lease(conn, lease)
            if engagement["stop_reason"]:
                raise PolicyBlocked("engagement has stopped")
            PolicyEnforcer(_policy_from_record(engagement["policy"])).check_window()
            self._require_artifacts(conn, evidence_ids)
            for ref in evidence_ids:
                row = conn.execute(
                    """SELECT 1 FROM ticket_dependencies d
                       JOIN tickets parent ON parent.ticket_id=d.prerequisite_id
                       JOIN artifact_provenance p ON p.engagement_id=parent.engagement_id
                         AND p.ticket_id=parent.ticket_id AND p.sha256=%s
                       JOIN lease_outcomes outcome ON outcome.lease_id=p.lease_id
                         AND outcome.ticket_id=p.ticket_id AND outcome.worker_id=p.worker_id
                       WHERE d.ticket_id=%s AND parent.engagement_id=%s
                         AND outcome.outcome_type='RESULT'
                         AND (outcome.payload->'evidence_ids') ? %s
                         AND (parent.status IN ('OBSERVED','PLANNED','CLEAN')
                              OR (parent.status='CANDIDATE' AND EXISTS (
                                  SELECT 1 FROM candidates c WHERE c.ticket_id=parent.ticket_id
                                  AND c.engagement_id=parent.engagement_id AND c.status='VERIFIED')))
                       LIMIT 1""",
                    (ref, lease.ticket.id, self.engagement_id, ref),
                ).fetchone()
                if row is None:
                    raise ValueError(f"artifact is not accepted prerequisite evidence: {ref}")

    def record_negative_proof(
        self, lease: Lease, *, baseline_artifacts: Sequence[str],
        control_artifacts: Sequence[str], tested_artifacts: Sequence[str],
    ) -> bool:
        """Bind a negative conclusion to lease-produced test occurrences."""

        baseline, control, tested = tuple(baseline_artifacts), tuple(control_artifacts), tuple(tested_artifacts)
        if not baseline or not control or not tested:
            raise ValueError("negative proof needs baseline, falsifying control, and tested response")
        all_refs = baseline + control + tested
        with self._connection() as conn:
            self._engagement_row(conn)
            self._live_lease(conn, lease)
            self._require_provenance(conn, lease, all_refs)
            if len(set(all_refs)) != len(all_refs):
                marker = "approval_state_freshness_v1" in lease.ticket.mission.expected_evidence
                journal = conn.execute(
                    """SELECT * FROM approval_mutation_intents
                       WHERE engagement_id=%s AND ticket_id=%s AND lease_id=%s""",
                    (self.engagement_id, lease.ticket.id, lease.lease_id),
                ).fetchone() if marker else None
                if (journal is None or journal["outcome"] != "NO_CHANGE"
                        or journal["before_ref"] not in baseline
                        or journal["tested_ref"] not in tested
                        or journal["after_ref"] not in control
                        or journal["final_ref"] not in control):
                    raise ValueError("negative proof roles must use distinct artifacts")
                self._require_approval_occurrences(
                    conn, lease, before_ref=journal["before_ref"],
                    after_ref=journal["after_ref"], final_ref=journal["final_ref"],
                )
            prior = conn.execute(
                "SELECT * FROM negative_proofs WHERE lease_id=%s", (lease.lease_id,)
            ).fetchone()
            if prior:
                if (prior["baseline_artifacts"], prior["control_artifacts"], prior["tested_artifacts"]) != (
                    list(baseline), list(control), list(tested)
                ):
                    raise ValueError("negative proof already recorded with different controls")
                return False
            conn.execute(
                """INSERT INTO negative_proofs(lease_id,ticket_id,baseline_artifacts,
                   control_artifacts,tested_artifacts) VALUES (%s,%s,%s,%s,%s)""",
                (lease.lease_id, lease.ticket.id, Jsonb(list(baseline)),
                 Jsonb(list(control)), Jsonb(list(tested))),
            )
            self._event(conn, self.engagement_id, lease.ticket.id, "NEGATIVE_PROOF_RECORDED", {
                "lease_id": lease.lease_id,
            })
            return True

    def admit_verifier_ticket(self, candidate_id: str, ticket: StoredTicket,
                              verifier_worker_id: str,
                              *, registration_key: str | None = None,
                              authorization_basis: ProtectedAccessExpectation | ApprovalAccessExpectation | InputBoundaryExpectation | None = None) -> bool:
        """Admit a verifier mission and bind it to one proof-ready candidate."""

        if not verifier_worker_id:
            raise ValueError("verifier worker identity is required")
        with self._connection() as conn:
            engagement = self._engagement_row(conn)
            candidate = conn.execute(
                "SELECT * FROM candidates WHERE candidate_id=%s AND engagement_id=%s FOR UPDATE",
                (candidate_id, self.engagement_id),
            ).fetchone()
            if candidate is None or candidate["status"] != CandidateStatus.NEEDS_VERIFICATION:
                raise ValueError("candidate is not ready for verifier admission")
            if candidate["hunter_worker_id"] == verifier_worker_id:
                raise ValueError("hunter cannot be assigned its own verification")
            evidence_derived = conn.execute(
                """SELECT 1 FROM events WHERE engagement_id=%s AND ticket_id=%s
                   AND event_type='TICKET_EVIDENCE_DERIVED'""",
                (self.engagement_id, candidate["ticket_id"]),
            ).fetchone() is not None
            if evidence_derived:
                contract = {
                    "observed_read_v1": ("observed_read_freshness_v1", ProtectedAccessExpectation),
                    "approval_state_v1": ("approval_state_freshness_v1", ApprovalAccessExpectation),
                    "observed_input_v1": ("observed_input_freshness_v1", InputBoundaryExpectation),
                }.get(registration_key)
                if (contract is None
                        or contract[0] not in ticket.mission.expected_evidence
                        or not isinstance(authorization_basis, contract[1])):
                    raise ValueError("evidence-derived verifier needs its registered freshness plan")
                if registration_key == "approval_state_v1":
                    journal = conn.execute(
                        """SELECT outcome FROM approval_mutation_intents
                           WHERE engagement_id=%s AND ticket_id=%s""",
                        (self.engagement_id, candidate["ticket_id"]),
                    ).fetchall()
                    if len(journal) != 1 or journal[0]["outcome"] != "CLEANED":
                        raise ValueError("approval verifier requires cleaned hunter mutation")
            elif registration_key in {"observed_read_v1", "approval_state_v1", "observed_input_v1"}:
                raise ValueError("registered verifier lacks evidence-derived hunter admission")
            if ("observed_read_freshness_v1" in ticket.mission.expected_evidence
                    and not evidence_derived):
                raise ValueError("observed-read freshness marker lacks source admission")
            assignment = conn.execute(
                "SELECT verifier_ticket_id,verifier_worker_id FROM verification_assignments WHERE candidate_id=%s",
                (candidate_id,),
            ).fetchone()
            if assignment:
                if (assignment["verifier_ticket_id"], assignment["verifier_worker_id"]) != (
                    ticket.id, verifier_worker_id
                ):
                    raise ValueError("candidate already has another verifier ticket")
                prior = conn.execute(
                    """SELECT payload FROM events WHERE engagement_id=%s AND ticket_id=%s
                       AND event_type='VERIFIER_TICKET_ADMITTED'""",
                    (self.engagement_id, ticket.id),
                ).fetchall()
                if (len(prior) != 1
                        or (evidence_derived and
                            prior[0]["payload"].get("registration_key") != registration_key)
                        or (not evidence_derived
                            and prior[0]["payload"].get("registration_key") not in
                            {None, registration_key})
                        or (evidence_derived and authorization_basis is not None and
                            prior[0]["payload"].get("authorization_basis_sha256")
                            != authorization_basis.sha256)):
                    raise ValueError("verifier registration changed after admission")
                return False
            self._insert_ticket(conn, ticket, _policy_from_record(engagement["policy"]))
            conn.execute(
                """INSERT INTO verification_assignments(candidate_id,verifier_ticket_id,verifier_worker_id)
                   VALUES (%s,%s,%s)""",
                (candidate_id, ticket.id, verifier_worker_id),
            )
            self._event(conn, self.engagement_id, ticket.id, "VERIFIER_TICKET_ADMITTED", {
                "candidate_id": candidate_id,
                "registration_key": registration_key,
                **({
                    "authorization_basis": authorization_basis.to_record(),
                    "authorization_basis_sha256": authorization_basis.sha256,
                } if authorization_basis is not None else {}),
            })
            return True

    def submit_candidate(self, candidate: Candidate, hunter_worker_id: str) -> CandidateStatus:
        """Idempotent readback of a candidate committed with its worker result."""

        if candidate.engagement_id != self.engagement_id or not hunter_worker_id:
            raise ValueError("candidate engagement and hunter are required")
        with self._connection() as conn:
            recorded = conn.execute(
                "SELECT * FROM candidates WHERE candidate_id=%s AND engagement_id=%s",
                (candidate.candidate_id, self.engagement_id),
            ).fetchone()
            if recorded is None:
                raise ValueError("candidate must be committed atomically with worker result")
            if (recorded["ticket_id"], recorded["protected_effect"],
                    recorded["baseline_artifacts"], recorded["proof_artifacts"],
                    recorded["control_artifacts"], recorded["owner_persona"],
                    recorded["attacker_persona"], recorded["hunter_worker_id"]) != (
                candidate.ticket_id, candidate.protected_effect,
                list(candidate.baseline_artifacts), list(candidate.proof_artifacts),
                list(candidate.control_artifacts), candidate.owner_persona,
                candidate.attacker_persona, hunter_worker_id,
            ):
                raise ValueError("candidate readback disagrees with durable worker result")
            return CandidateStatus(recorded["status"])

    def _session_capture(
        self, conn: psycopg.Connection, ref: str, *, ticket_id: str,
        lease_id: str, worker_id: str,
    ) -> dict:
        if self.artifact_reader is None:
            raise SessionFreshnessError("authenticated artifact reader is required for session proof")
        provenance = conn.execute(
            """SELECT 1 FROM artifact_provenance WHERE engagement_id=%s AND sha256=%s
               AND ticket_id=%s AND lease_id=%s AND worker_id=%s""",
            (self.engagement_id, ref, ticket_id, lease_id, worker_id),
        ).fetchone()
        if provenance is None:
            raise SessionFreshnessError("session capture lacks producing-lease provenance")
        artifact = conn.execute(
            "SELECT byte_count,storage_ref FROM artifacts WHERE engagement_id=%s AND sha256=%s",
            (self.engagement_id, ref),
        ).fetchone()
        if artifact is None:
            raise SessionFreshnessError("session capture artifact is missing")
        try:
            self._validate_artifact(artifact["storage_ref"], ref, artifact["byte_count"])
            raw = self.artifact_reader(ref)
        except (OSError, ValueError) as exc:
            raise SessionFreshnessError("session capture could not be authenticated") from exc
        if (not isinstance(raw, bytes) or len(raw) != artifact["byte_count"]
                or hashlib.sha256(raw).hexdigest() != ref):
            raise SessionFreshnessError("session capture bytes changed")
        try:
            capture = json.loads(raw)
            if not isinstance(capture, dict) or not {
                "method", "url", "status", "request_headers", "request_body_b64", "response_body_b64",
            }.issubset(capture):
                raise ValueError("capture shape")
            return capture
        except (UnicodeDecodeError, json.JSONDecodeError, ValueError) as exc:
            raise SessionFreshnessError("session capture is malformed") from exc

    def _input_session_fingerprint(
        self, conn: psycopg.Connection, refs: tuple[str, str], *,
        ticket_id: str, lease_id: str, worker_id: str,
        persona: str, tenant: str, base_url: str,
    ) -> str:
        """Authenticate one observed-input login and identity pair from its lease."""

        login = self._session_capture(
            conn, refs[0], ticket_id=ticket_id, lease_id=lease_id, worker_id=worker_id,
        )
        identity = self._session_capture(
            conn, refs[1], ticket_id=ticket_id, lease_id=lease_id, worker_id=worker_id,
        )
        base = base_url.rstrip("/")
        if ((login.get("method"), login.get("url"), login.get("status")) !=
                ("POST", base + "/login", 200)
                or (identity.get("method"), identity.get("url"), identity.get("status")) !=
                ("GET", base + "/api/me", 200)):
            raise SessionFreshnessError("observed-input login or identity route/status disagreed")
        try:
            request = json.loads(base64.b64decode(login["request_body_b64"], validate=True))
            response = json.loads(base64.b64decode(login["response_body_b64"], validate=True))
            readback = json.loads(base64.b64decode(identity["response_body_b64"], validate=True))
            headers = identity["request_headers"]
        except (KeyError, TypeError, ValueError, UnicodeDecodeError, binascii.Error) as exc:
            raise SessionFreshnessError("observed-input session body is malformed") from exc
        if (not isinstance(request, dict) or request.get("username") != persona
                or not isinstance(request.get("password"), str)
                or not isinstance(response, dict)
                or (response.get("user"), response.get("tenant"), response.get("token_type"))
                   != (persona, tenant, "Bearer")
                or not isinstance(readback, dict)
                or (readback.get("user"), readback.get("tenant")) != (persona, tenant)
                or not isinstance(headers, list)):
            raise SessionFreshnessError("observed-input session persona or tenant disagreed")
        token = response.get("access_token")
        if not isinstance(token, str) or not token:
            raise SessionFreshnessError("observed-input login lacks a Bearer token")
        auth = [
            pair[1] for pair in headers
            if isinstance(pair, list) and len(pair) == 2
            and isinstance(pair[0], str) and pair[0].lower() == "authorization"
        ]
        cookies = [
            pair for pair in headers
            if isinstance(pair, list) and len(pair) == 2
            and isinstance(pair[0], str) and pair[0].lower() == "cookie"
        ]
        if auth != ["Bearer " + token] or cookies:
            raise SessionFreshnessError("observed-input identity did not use only its login token")
        return hashlib.sha256(token.encode()).hexdigest()

    def _input_freshness_payload(
        self, conn: psycopg.Connection, *, candidate_id: str,
        verifier_ticket_id: str, verifier_lease_id: str, verifier_worker_id: str,
        verifier_refs: Mapping[str, str], owner_tenant: str, attacker_tenant: str,
        base_url: str,
    ) -> dict:
        """Recompute six session bindings from accepted source, hunter and verifier bytes."""

        required = {
            "login_alice", "login_bob", "identity_alice", "identity_bob",
            "owner_baseline", "attacker_baseline", "false_predicate_control",
            "wrong_value_control", "protected_route_control",
            "unauthenticated_control", "candidate_read",
        }
        if (set(verifier_refs) != required or len(set(verifier_refs.values())) != len(required)
                or any(not isinstance(ref, str) or not ref for ref in verifier_refs.values())
                or not owner_tenant or not attacker_tenant or owner_tenant == attacker_tenant):
            raise SessionFreshnessError("observed-input verifier evidence or tenants are incomplete")
        candidate = conn.execute(
            "SELECT * FROM candidates WHERE candidate_id=%s AND engagement_id=%s",
            (candidate_id, self.engagement_id),
        ).fetchone()
        mission = conn.execute(
            "SELECT payload FROM tickets WHERE engagement_id=%s AND ticket_id=%s",
            (self.engagement_id, candidate["ticket_id"]),
        ).fetchone() if candidate else None
        verifier_mission = conn.execute(
            "SELECT payload FROM tickets WHERE engagement_id=%s AND ticket_id=%s",
            (self.engagement_id, verifier_ticket_id),
        ).fetchone()
        assigned = conn.execute(
            "SELECT verifier_ticket_id,verifier_worker_id FROM verification_assignments WHERE candidate_id=%s",
            (candidate_id,),
        ).fetchone()
        if (candidate is None or mission is None or verifier_mission is None or assigned is None
                or (candidate["owner_persona"], candidate["attacker_persona"]) != ("alice", "bob")
                or (assigned["verifier_ticket_id"], assigned["verifier_worker_id"])
                   != (verifier_ticket_id, verifier_worker_id)
                or mission["payload"].get("target_url") != verifier_mission["payload"].get("target_url")
                or not mission["payload"].get("target_url", "").startswith(base_url.rstrip("/") + "/")):
            raise SessionFreshnessError("observed-input candidate, route or verifier binding disagreed")
        admitted = conn.execute(
            """SELECT payload FROM events WHERE engagement_id=%s AND ticket_id=%s
               AND event_type='TICKET_EVIDENCE_DERIVED'""",
            (self.engagement_id, candidate["ticket_id"]),
        ).fetchall()
        if len(admitted) != 1:
            raise SessionFreshnessError("observed-input source admission is absent or ambiguous")
        source = admitted[0]["payload"].get("source_evidence")
        if (not isinstance(source, dict) or len(source) != 2
                or set(source) != set(mission["payload"].get("prerequisites", ()))):
            raise SessionFreshnessError("observed-input source prerequisites disagree")
        fingerprints: list[str] = []
        source_refs: dict[str, list[str]] = {}
        source_identities: dict[str, dict] = {}
        personas: set[str] = set()
        for ticket_id, refs in source.items():
            row = conn.execute(
                "SELECT payload,status FROM tickets WHERE engagement_id=%s AND ticket_id=%s",
                (self.engagement_id, ticket_id),
            ).fetchone()
            outcomes = conn.execute(
                "SELECT lease_id,worker_id,payload FROM lease_outcomes WHERE ticket_id=%s AND outcome_type='RESULT'",
                (ticket_id,),
            ).fetchall()
            if (row is None or row["status"] != TicketStatus.OBSERVED
                    or len(outcomes) != 1 or outcomes[0]["payload"].get("verdict") != WorkerVerdict.OBSERVED
                    or not isinstance(refs, list) or len(refs) != 2
                    or len(outcomes[0]["payload"].get("evidence_ids", ())) != 2
                    or set(refs) != set(outcomes[0]["payload"].get("evidence_ids", ()))):
                raise SessionFreshnessError("observed-input source result or evidence disagreed")
            persona = row["payload"].get("persona")
            if persona not in {"alice", "bob"} or persona in personas:
                raise SessionFreshnessError("observed-input source personas are not distinct")
            personas.add(persona)
            ordered_refs = outcomes[0]["payload"]["evidence_ids"]
            fingerprints.append(self._input_session_fingerprint(
                conn, (ordered_refs[0], ordered_refs[1]), ticket_id=ticket_id,
                lease_id=outcomes[0]["lease_id"], worker_id=outcomes[0]["worker_id"],
                persona=persona, tenant=owner_tenant if persona == "alice" else attacker_tenant,
                base_url=base_url,
            ))
            source_identity_capture = self._session_capture(
                conn, ordered_refs[1], ticket_id=ticket_id,
                lease_id=outcomes[0]["lease_id"], worker_id=outcomes[0]["worker_id"],
            )
            try:
                source_identity = json.loads(base64.b64decode(
                    source_identity_capture["response_body_b64"], validate=True,
                ))
            except (KeyError, TypeError, ValueError, UnicodeDecodeError, binascii.Error) as exc:
                raise SessionFreshnessError("observed-input source identity body is malformed") from exc
            if not isinstance(source_identity, dict):
                raise SessionFreshnessError("observed-input source identity is not an object")
            source_identities[persona] = source_identity
            source_refs[ticket_id] = list(ordered_refs)
        if personas != {"alice", "bob"}:
            raise SessionFreshnessError("observed-input source lacks one persona")
        hunter = conn.execute(
            "SELECT lease_id,worker_id,payload FROM lease_outcomes WHERE ticket_id=%s AND outcome_type='RESULT'",
            (candidate["ticket_id"],),
        ).fetchall()
        baseline = candidate["baseline_artifacts"]
        all_names = (
            "login_alice", "login_bob", "identity_alice", "identity_bob",
            "owner_baseline", "attacker_baseline", "unauthenticated_control",
            "protected_route_control", "false_predicate_control",
            "wrong_value_control", "candidate_read",
        )
        hunter_evidence = hunter[0]["payload"].get("evidence_ids", ()) if hunter else ()
        if (len(hunter) != 1 or hunter[0]["payload"].get("verdict") != WorkerVerdict.CANDIDATE
                or hunter[0]["worker_id"] != candidate["hunter_worker_id"]
                or not isinstance(baseline, list) or len(baseline) < 4
                or not isinstance(hunter_evidence, list) or len(hunter_evidence) != len(all_names)):
            raise SessionFreshnessError("observed-input hunter session evidence disagreed")
        hunter_refs = dict(zip(all_names, hunter_evidence, strict=True))
        if (
            tuple(candidate["baseline_artifacts"]) != tuple(hunter_refs[name] for name in (
                "login_alice", "login_bob", "identity_alice", "identity_bob",
                "owner_baseline", "attacker_baseline",
            ))
            or tuple(candidate["proof_artifacts"]) != (hunter_refs["candidate_read"],)
            or tuple(candidate["control_artifacts"]) != tuple(hunter_refs[name] for name in (
                "unauthenticated_control", "protected_route_control",
                "false_predicate_control", "wrong_value_control",
            ))
        ):
            raise SessionFreshnessError("observed-input hunter evidence roles disagree")
        for persona in ("alice", "bob"):
            fingerprints.append(self._input_session_fingerprint(
                conn, (hunter_refs["login_" + persona], hunter_refs["identity_" + persona]),
                ticket_id=candidate["ticket_id"], lease_id=hunter[0]["lease_id"],
                worker_id=hunter[0]["worker_id"], persona=persona,
                tenant=owner_tenant if persona == "alice" else attacker_tenant,
                base_url=base_url,
            ))
            fingerprints.append(self._input_session_fingerprint(
                conn, (verifier_refs["login_" + persona], verifier_refs["identity_" + persona]),
                ticket_id=verifier_ticket_id, lease_id=verifier_lease_id,
                worker_id=verifier_worker_id, persona=persona,
                tenant=owner_tenant if persona == "alice" else attacker_tenant,
                base_url=base_url,
            ))
        if len(set(fingerprints)) != 6:
            raise SessionFreshnessError("observed-input source, hunter or verifier reused a session")
        registered = conn.execute(
            """SELECT payload FROM events WHERE engagement_id=%s AND ticket_id=%s
               AND event_type='VERIFIER_TICKET_ADMITTED'""",
            (self.engagement_id, verifier_ticket_id),
        ).fetchall()
        if len(registered) != 1 or registered[0]["payload"].get("registration_key") != "observed_input_v1":
            raise SessionFreshnessError("observed-input verifier lacks its registered plan")
        try:
            expectation = InputBoundaryExpectation(**registered[0]["payload"]["authorization_basis"])
        except (KeyError, TypeError, ValueError) as exc:
            raise SessionFreshnessError("observed-input authorization basis is invalid") from exc
        if registered[0]["payload"].get("authorization_basis_sha256") != expectation.sha256:
            raise SessionFreshnessError("observed-input authorization basis hash disagreed")
        hunter_captures = {
            name: self._session_capture(
                conn, ref, ticket_id=candidate["ticket_id"],
                lease_id=hunter[0]["lease_id"], worker_id=hunter[0]["worker_id"],
            ) for name, ref in hunter_refs.items()
        }
        verifier_captures = {
            name: self._session_capture(
                conn, ref, ticket_id=verifier_ticket_id,
                lease_id=verifier_lease_id, worker_id=verifier_worker_id,
            ) for name, ref in verifier_refs.items()
        }
        for label, captures in (("hunter", hunter_captures), ("verifier", verifier_captures)):
            try:
                verify_observed_input_effect(
                    source_identities, captures, base_url=base_url,
                    owner_tenant=owner_tenant, attacker_tenant=attacker_tenant,
                    hunter_target_url=mission["payload"]["target_url"],
                    expectation=expectation,
                )
            except (InputProofError, ValueError, KeyError, TypeError) as exc:
                raise SessionFreshnessError(f"observed-input {label} effect/control disagreed") from exc
        return {
            "candidate_id": candidate_id, "verifier_lease_id": verifier_lease_id,
            "base_url": base_url.rstrip("/"),
            "owner_tenant": owner_tenant, "attacker_tenant": attacker_tenant,
            "source_refs": source_refs, "hunter_refs": hunter_refs,
            "verifier_refs": dict(verifier_refs),
        }

    def require_fresh_observed_input_sessions(
        self, candidate_id: str, verifier_lease: Lease,
        verifier_refs: Mapping[str, str], *, owner_tenant: str,
        attacker_tenant: str, base_url: str,
    ) -> None:
        """Journal a lease-bound, six-session freshness proof before VERIFIED."""

        with self._connection() as conn:
            self._engagement_row(conn)
            self._live_lease(conn, verifier_lease)
            self._require_provenance(conn, verifier_lease, tuple(verifier_refs.values()))
            payload = self._input_freshness_payload(
                conn, candidate_id=candidate_id,
                verifier_ticket_id=verifier_lease.ticket.id,
                verifier_lease_id=verifier_lease.lease_id,
                verifier_worker_id=verifier_lease.owner, verifier_refs=verifier_refs,
                owner_tenant=owner_tenant, attacker_tenant=attacker_tenant,
                base_url=base_url,
            )
            prior = conn.execute(
                """SELECT payload FROM events WHERE engagement_id=%s AND ticket_id=%s
                   AND event_type='OBSERVED_INPUT_SESSION_FRESHNESS_CONFIRMED'
                   AND payload->>'candidate_id'=%s""",
                (self.engagement_id, verifier_lease.ticket.id, candidate_id),
            ).fetchall()
            if prior:
                if len(prior) != 1 or prior[0]["payload"] != payload:
                    raise SessionFreshnessError("observed-input freshness event changed its evidence")
            else:
                self._event(
                    conn, self.engagement_id, verifier_lease.ticket.id,
                    "OBSERVED_INPUT_SESSION_FRESHNESS_CONFIRMED", payload,
                )

    def _approval_capture(
        self, conn: psycopg.Connection, ref: str, lease: Lease,
    ) -> tuple[dict, dict]:
        """Authenticate a lease-produced exchange and decode its JSON body."""

        raw = self._session_capture(
            conn, ref, ticket_id=lease.ticket.id,
            lease_id=lease.lease_id, worker_id=lease.owner,
        )
        try:
            body = json.loads(base64.b64decode(raw["response_body_b64"], validate=True))
            if not isinstance(body, dict):
                raise ValueError("approval response is not an object")
        except (KeyError, TypeError, ValueError, UnicodeDecodeError, binascii.Error) as exc:
            raise ValueError("approval response artifact is malformed") from exc
        return raw, body

    def _require_approval_occurrences(
        self, conn: psycopg.Connection, lease: Lease,
        *, before_ref: str, after_ref: str, final_ref: str,
    ) -> None:
        """Distinguish repeated identical state bytes by captured request event."""

        self._require_approval_occurrences_by_ids(
            conn, ticket_id=lease.ticket.id, lease_id=lease.lease_id,
            before_ref=before_ref, after_ref=after_ref, final_ref=final_ref,
        )

    def _require_approval_occurrences_by_ids(
        self, conn: psycopg.Connection, *, ticket_id: str, lease_id: str,
        before_ref: str, after_ref: str, final_ref: str,
    ) -> None:
        """Recheck causal occurrences after the verifier lease has ended."""

        expected = {
            "approval_before": before_ref,
            "approval_after": after_ref,
            "approval_final": final_ref,
        }
        rows = conn.execute(
            """SELECT capture_id,evidence_hash,payload FROM workflow_captures
               WHERE engagement_id=%s AND ticket_id=%s AND lease_id=%s
               AND payload->>'action_id'=ANY(%s)""",
            (self.engagement_id, ticket_id, lease_id, list(expected)),
        ).fetchall()
        if (len(rows) != 3 or len({str(row["capture_id"]) for row in rows}) != 3
                or {row["payload"].get("action_id"): row["evidence_hash"] for row in rows}
                != expected):
            raise ValueError("approval before/after/final need distinct durable capture occurrences")
        ids = [str(row["capture_id"]) for row in rows]
        events = conn.execute(
            """SELECT event_id,payload->>'capture_id' AS capture_id FROM events
               WHERE engagement_id=%s AND ticket_id=%s
               AND event_type='WORKFLOW_CAPTURE_RECORDED'
               AND payload->>'capture_id'=ANY(%s)""",
            (self.engagement_id, ticket_id, ids),
        ).fetchall()
        by_id = {row["capture_id"]: row["event_id"] for row in events}
        role_ids = {row["payload"]["action_id"]: str(row["capture_id"]) for row in rows}
        if (len(events) != 3 or len(by_id) != 3
                or not (by_id[role_ids["approval_before"]]
                        < by_id[role_ids["approval_after"]]
                        < by_id[role_ids["approval_final"]])):
            raise ValueError("approval state read-backs lack causal request order")

    def begin_approval_mutation(
        self, lease: Lease, *, approval_id: str, before_ref: str,
        before_version: int,
    ) -> str:
        """Journal a bounded persistent action before the first approval POST."""

        mission = lease.ticket.mission
        if (not isinstance(approval_id, str) or not 1 <= len(approval_id) <= 128
                or not isinstance(before_version, int) or isinstance(before_version, bool)
                or before_version < 0 or not mission.persistent_action
                or lease.ticket.replay_safe
                or "approval_state_freshness_v1" not in mission.expected_evidence
                or f"approval:{approval_id}" not in mission.resource_locks
                or ("POST", mission.target_url) not in mission.request_allowlist):
            raise ValueError("approval mutation requires an admitted non-replayable lock and plan")
        with self._connection() as conn:
            self._engagement_row(conn)
            self._live_lease(conn, lease)
            before, body = self._approval_capture(conn, before_ref, lease)
            if (before.get("method") != "GET" or before.get("status") != 200
                    or ("GET", before.get("url")) not in mission.request_allowlist
                    or body.get("id") != approval_id
                    or body.get("kind") != "controlled_approval"
                    or body.get("state") != "pending"
                    or body.get("released_units") != 0
                    or body.get("approved_by") is not None
                    or body.get("version") != before_version
                    or type(body.get("version")) is not int
                    or body.get("owner") == mission.persona
                    or not isinstance(body.get("tenant"), str)):
                raise ValueError("approval before-state is not an owned pending object")
            prior = conn.execute(
                "SELECT * FROM approval_mutation_intents WHERE lease_id=%s FOR UPDATE",
                (lease.lease_id,),
            ).fetchone()
            if prior:
                if (prior["engagement_id"], prior["ticket_id"], prior["approval_id"],
                        prior["before_ref"], prior["before_version"]) != (
                    self.engagement_id, lease.ticket.id, approval_id, before_ref, before_version,
                ):
                    raise ValueError("approval mutation intent changed under one lease")
                return prior["intent_id"]
            intent_id = str(uuid4())
            conn.execute(
                """INSERT INTO approval_mutation_intents
                   (intent_id,engagement_id,ticket_id,lease_id,worker_id,
                    approval_id,before_ref,before_version,outcome)
                   VALUES (%s,%s,%s,%s,%s,%s,%s,%s,'IN_FLIGHT')""",
                (intent_id, self.engagement_id, lease.ticket.id, lease.lease_id,
                 lease.owner, approval_id, before_ref, before_version),
            )
            self._event(conn, self.engagement_id, lease.ticket.id,
                        "APPROVAL_MUTATION_IN_FLIGHT", {
                            "intent_id": intent_id, "lease_id": lease.lease_id,
                            "approval_id": approval_id, "before_ref": before_ref,
                            "before_version": before_version,
                        })
            return intent_id

    def close_approval_mutation(
        self, lease: Lease, intent_id: str, *, outcome: str,
        tested_ref: str, after_ref: str, cleanup_ref: str | None,
        final_ref: str, final_version: int,
    ) -> None:
        """Close only after whole authoritative effect and cleanup read-backs."""

        if (outcome not in {"CLEANED", "NO_CHANGE"}
                or not isinstance(final_version, int) or isinstance(final_version, bool)
                or final_version < 0):
            raise ValueError("approval mutation terminal outcome is invalid")
        refs = (tested_ref, after_ref, final_ref) + ((cleanup_ref,) if cleanup_ref else ())
        if outcome == "CLEANED" and len(set(refs)) != len(refs):
            raise ValueError("approval terminal proof roles need distinct artifacts")
        with self._connection() as conn:
            self._engagement_row(conn)
            self._live_lease(conn, lease)
            row = conn.execute(
                """SELECT * FROM approval_mutation_intents
                   WHERE intent_id=%s AND engagement_id=%s FOR UPDATE""",
                (intent_id, self.engagement_id),
            ).fetchone()
            if (row is None or row["ticket_id"] != lease.ticket.id
                    or row["lease_id"] != lease.lease_id
                    or row["worker_id"] != lease.owner):
                raise ValueError("approval intent is not owned by this live lease")
            terminal = (outcome, tested_ref, after_ref, cleanup_ref, final_ref, final_version)
            prior = (row["outcome"], row["tested_ref"], row["after_ref"],
                     row["cleanup_ref"], row["final_ref"], row["final_version"])
            if row["outcome"] != "IN_FLIGHT":
                if terminal == prior:
                    return
                raise ValueError("approval intent already closed with another effect")
            self._require_provenance(conn, lease, refs)
            before, before_body = self._approval_capture(conn, row["before_ref"], lease)
            tested, tested_body = self._approval_capture(conn, tested_ref, lease)
            after, after_body = self._approval_capture(conn, after_ref, lease)
            final, final_body = self._approval_capture(conn, final_ref, lease)
            self._require_approval_occurrences(
                conn, lease, before_ref=row["before_ref"],
                after_ref=after_ref, final_ref=final_ref,
            )
            status_url = before["url"]
            approval_id, version = row["approval_id"], row["before_version"]
            if (tested.get("method"), tested.get("url")) != (
                "POST", lease.ticket.mission.target_url,
            ) or (after.get("method"), after.get("url"), after.get("status")) != (
                "GET", status_url, 200,
            ) or (final.get("method"), final.get("url"), final.get("status")) != (
                "GET", status_url, 200,
            ):
                raise ValueError("approval tested/after/final routes disagree")
            try:
                tested_request = json.loads(base64.b64decode(
                    tested["request_body_b64"], validate=True,
                ))
            except (KeyError, TypeError, ValueError, binascii.Error) as exc:
                raise ValueError("approval decision request body is malformed") from exc
            if tested_request != {"decision": "approve"}:
                raise ValueError("approval tested request was not the admitted decision")
            stable = ("id", "kind", "owner", "tenant")
            if (any(after_body.get(key) != before_body.get(key)
                    or final_body.get(key) != before_body.get(key) for key in stable)
                    or after_body.get("id") != approval_id
                    or final_body.get("version") != final_version):
                raise ValueError("approval identity or final version changed")
            if outcome == "CLEANED":
                if not cleanup_ref or tested.get("status") != 200:
                    raise ValueError("changed approval requires a successful decision and cleanup")
                controller_receipts = conn.execute(
                    """SELECT payload FROM events WHERE engagement_id=%s AND ticket_id=%s
                       AND event_type='APPROVAL_CONTROLLER_CLEANUP_ATTESTED'
                       AND payload->>'intent_id'=%s""",
                    (self.engagement_id, lease.ticket.id, intent_id),
                ).fetchall()
                if (len(controller_receipts) != 1
                        or controller_receipts[0]["payload"].get("cleanup_ref") != cleanup_ref
                        or not controller_receipts[0]["payload"].get("control_final_ref")):
                    raise ValueError("approval cleanup lacks controller-owned attestation")
                control_final_ref = controller_receipts[0]["payload"]["control_final_ref"]
                control_final, control_final_body = self._approval_capture(
                    conn, control_final_ref, lease,
                )
                cleanup, cleanup_body = self._approval_capture(conn, cleanup_ref, lease)
                if ((cleanup.get("method"), cleanup.get("status")) != ("POST", 200)
                        or not str(cleanup.get("url", "")).endswith("/__test__/approval-reset")
                        or (control_final.get("method"), control_final.get("status")) != ("GET", 200)
                        or not str(control_final.get("url", "")).endswith("/__test__/approval-reset")
                        or after_body.get("state") != "approved"
                        or after_body.get("released_units") != 25
                        or after_body.get("approved_by") != lease.ticket.mission.persona
                        or after_body.get("version") != version + 1
                        or cleanup_body != final_body
                        or control_final_body != final_body
                        or final_body.get("state") != "pending"
                        or final_body.get("released_units") != 0
                        or final_body.get("approved_by") is not None
                        or final_version != version + 2):
                    raise ValueError("approval effect or authoritative cleanup disagreed")
            else:
                if (cleanup_ref is not None or tested.get("status") not in {200, 403}
                        or tested.get("status") == 200
                        and tested_body.get("kind") != "decision_preview"
                        or after_body != before_body or final_body != before_body
                        or final_version != version):
                    raise ValueError("approval no-change control is not stable")
            conn.execute(
                """UPDATE approval_mutation_intents SET outcome=%s,tested_ref=%s,
                   after_ref=%s,cleanup_ref=%s,final_ref=%s,final_version=%s,
                   closed_at=now() WHERE intent_id=%s""",
                (outcome, tested_ref, after_ref, cleanup_ref, final_ref,
                 final_version, intent_id),
            )
            self._event(conn, self.engagement_id, lease.ticket.id,
                        "APPROVAL_MUTATION_" + outcome, {
                            "intent_id": intent_id, "approval_id": approval_id,
                            "before_ref": row["before_ref"], "tested_ref": tested_ref,
                            "after_ref": after_ref, "cleanup_ref": cleanup_ref,
                            "final_ref": final_ref, "before_version": version,
                            "final_version": final_version,
                        })

    def attest_approval_cleanup(
        self, lease: Lease, intent_id: str, *, cleanup_ref: str,
        control_final_ref: str,
    ) -> None:
        """Controller-only fixture receipt; never expose this through worker RPC.

        The controller calls this only after its private cleanup broker has
        performed the local reset and captured the final read-back. The
        independent verifier still has to reproduce the protected effect.
        """

        if cleanup_ref == control_final_ref:
            raise ValueError("cleanup and final state require distinct captures")
        with self._connection() as conn:
            self._engagement_row(conn)
            self._live_lease(conn, lease)
            intent = conn.execute(
                """SELECT * FROM approval_mutation_intents
                   WHERE intent_id=%s AND engagement_id=%s FOR UPDATE""",
                (intent_id, self.engagement_id),
            ).fetchone()
            if (intent is None or intent["lease_id"] != lease.lease_id
                    or intent["worker_id"] != lease.owner
                    or intent["ticket_id"] != lease.ticket.id
                    or intent["outcome"] != "IN_FLIGHT"):
                raise ValueError("cleanup receipt lacks a live approval intent")
            self._require_provenance(conn, lease, (cleanup_ref, control_final_ref))
            cleanup, cleanup_body = self._approval_capture(conn, cleanup_ref, lease)
            final, final_body = self._approval_capture(conn, control_final_ref, lease)
            if ((cleanup.get("method"), cleanup.get("status")) != ("POST", 200)
                    or not str(cleanup.get("url", "")).endswith("/__test__/approval-reset")
                    or (final.get("method"), final.get("status")) != ("GET", 200)
                    or not str(final.get("url", "")).endswith("/__test__/approval-reset")
                    or cleanup_body != final_body
                    or final_body.get("id") != intent["approval_id"]
                    or final_body.get("state") != "pending"
                    or final_body.get("released_units") != 0
                    or final_body.get("approved_by") is not None
                    or final_body.get("version") != intent["before_version"] + 2):
                raise ValueError("controller cleanup lacks authoritative final state")
            payload = {
                "intent_id": intent_id, "cleanup_ref": cleanup_ref,
                "control_final_ref": control_final_ref,
            }
            prior = conn.execute(
                """SELECT payload FROM events WHERE engagement_id=%s AND ticket_id=%s
                   AND event_type='APPROVAL_CONTROLLER_CLEANUP_ATTESTED'
                   AND payload->>'intent_id'=%s""",
                (self.engagement_id, lease.ticket.id, intent_id),
            ).fetchall()
            if prior:
                if len(prior) != 1 or prior[0]["payload"] != payload:
                    raise ValueError("controller cleanup receipt changed")
                return
            self._event(conn, self.engagement_id, lease.ticket.id,
                        "APPROVAL_CONTROLLER_CLEANUP_ATTESTED", payload)

    def _session_fingerprint(
        self, conn: psycopg.Connection, refs: tuple[str, str], *, ticket_id: str,
        lease_id: str, worker_id: str, persona: str, tenant: str, base_url: str,
    ) -> str:
        login = self._session_capture(
            conn, refs[0], ticket_id=ticket_id, lease_id=lease_id, worker_id=worker_id,
        )
        identity = self._session_capture(
            conn, refs[1], ticket_id=ticket_id, lease_id=lease_id, worker_id=worker_id,
        )
        base = base_url.rstrip("/")
        if ((login.get("method"), login.get("url"), login.get("status")) !=
                ("POST", base + "/login", 200)
                or (identity.get("method"), identity.get("url"), identity.get("status")) !=
                ("GET", base + "/api/me", 200)):
            raise SessionFreshnessError("login or identity route/status disagreed")
        try:
            login_request = json.loads(base64.b64decode(login["request_body_b64"], validate=True))
            login_response = json.loads(base64.b64decode(login["response_body_b64"], validate=True))
            identity_response = json.loads(base64.b64decode(identity["response_body_b64"], validate=True))
            headers = identity["request_headers"]
        except (KeyError, TypeError, ValueError, UnicodeDecodeError, binascii.Error) as exc:
            raise SessionFreshnessError("login or identity body is malformed") from exc
        if (not isinstance(login_request, dict) or login_request.get("username") != persona
                or not isinstance(login_request.get("password"), str)
                or not isinstance(login_response, dict)
                or login_response.get("user") != persona
                or login_response.get("tenant") != tenant
                or login_response.get("token_type") != "Bearer"
                or identity_response != {"user": persona, "tenant": tenant}
                or not isinstance(headers, list)):
            raise SessionFreshnessError("login or identity persona/tenant disagreed")
        token = login_response.get("access_token")
        if not isinstance(token, str) or not token:
            raise SessionFreshnessError("login lacks a usable bearer session")
        authorization = [
            item[1] for item in headers
            if isinstance(item, list) and len(item) == 2
            and isinstance(item[0], str) and item[0].lower() == "authorization"
        ]
        if authorization != [f"Bearer {token}"]:
            raise SessionFreshnessError("identity request is not bound to the captured login")
        return hashlib.sha256(token.encode()).hexdigest()

    def _completed_session_fingerprint(
        self, conn: psycopg.Connection, ticket_id: str, persona: str,
        tenant: str, base_url: str,
    ) -> tuple[str, tuple[str, str]]:
        rows = conn.execute(
            """SELECT o.lease_id,o.worker_id,o.payload AS outcome,t.payload AS mission
               FROM lease_outcomes o JOIN tickets t ON t.ticket_id=o.ticket_id
               WHERE t.engagement_id=%s AND o.ticket_id=%s AND o.outcome_type='RESULT'
                 AND o.payload->>'verdict' IN ('OBSERVED','CANDIDATE')""",
            (self.engagement_id, ticket_id),
        ).fetchall()
        if len(rows) != 1 or rows[0]["mission"].get("persona") != persona:
            raise SessionFreshnessError("completed session ticket or outcome disagreed")
        row = rows[0]
        evidence = row["outcome"].get("evidence_ids")
        if not isinstance(evidence, list) or len(evidence) < 2:
            raise SessionFreshnessError("completed session lacks login and identity captures")
        refs = (evidence[0], evidence[1])
        if not all(isinstance(ref, str) for ref in refs):
            raise SessionFreshnessError("completed session artifact IDs are malformed")
        return self._session_fingerprint(
            conn, refs, ticket_id=ticket_id, lease_id=row["lease_id"],
            worker_id=row["worker_id"], persona=persona, tenant=tenant,
            base_url=base_url,
        ), refs

    def completed_session_fingerprint(
        self, ticket_id: str, persona: str, tenant: str, base_url: str,
    ) -> str:
        """Hash the login token proven by a completed ticket's durable captures."""

        with self._connection() as conn:
            fingerprint, _ = self._completed_session_fingerprint(
                conn, ticket_id, persona, tenant, base_url,
            )
            return fingerprint

    def require_fresh_verifier_sessions(
        self, candidate_id: str, mapping_ticket_id: str, verifier_lease: Lease,
        verifier_refs: Mapping[str, str], *, owner_persona: str, owner_tenant: str,
        attacker_persona: str, attacker_tenant: str, base_url: str,
        run_id: str | None = None,
    ) -> None:
        """Gate local authz proof on four authenticated, lease-produced sessions.

        A pre-commit call journals the exact source artifact references. A
        post-commit call reauthenticates all bytes and requires that event and
        the matching VERIFIED run. Only SHA-256 token fingerprints are compared;
        bearer strings are never written to the event journal.
        """

        names = (
            f"login_{owner_persona}", f"identity_{owner_persona}",
            f"login_{attacker_persona}", f"identity_{attacker_persona}",
        )
        if set(verifier_refs) != set(names) or any(not verifier_refs[name] for name in names):
            raise SessionFreshnessError("verifier login/identity artifact roles are incomplete")
        with self._connection() as conn:
            candidate = conn.execute(
                "SELECT * FROM candidates WHERE candidate_id=%s AND engagement_id=%s FOR UPDATE",
                (candidate_id, self.engagement_id),
            ).fetchone()
            assignment = conn.execute(
                "SELECT verifier_ticket_id,verifier_worker_id FROM verification_assignments WHERE candidate_id=%s",
                (candidate_id,),
            ).fetchone()
            if (candidate is None or assignment is None
                    or (candidate["owner_persona"], candidate["attacker_persona"]) !=
                    (owner_persona, attacker_persona)
                    or assignment["verifier_ticket_id"] != verifier_lease.ticket.id
                    or assignment["verifier_worker_id"] != verifier_lease.owner):
                raise SessionFreshnessError("candidate/verifier identity binding disagreed")
            prerequisite = conn.execute(
                """SELECT 1 FROM ticket_dependencies WHERE ticket_id=%s AND prerequisite_id=%s""",
                (candidate["ticket_id"], mapping_ticket_id),
            ).fetchone()
            if prerequisite is None:
                raise SessionFreshnessError("hunter is not linked to the mapped owner workflow")
            if run_id is None:
                if candidate["status"] != CandidateStatus.NEEDS_VERIFICATION:
                    raise SessionFreshnessError("candidate is not awaiting independent proof")
                self._live_lease(conn, verifier_lease)
            else:
                run = conn.execute(
                    """SELECT 1 FROM verification_runs WHERE run_id=%s AND candidate_id=%s
                       AND verifier_ticket_id=%s AND verifier_lease_id=%s
                       AND verifier_worker_id=%s AND outcome='VERIFIED'""",
                    (run_id, candidate_id, verifier_lease.ticket.id,
                     verifier_lease.lease_id, verifier_lease.owner),
                ).fetchone()
                if candidate["status"] != CandidateStatus.VERIFIED or run is None:
                    raise SessionFreshnessError("freshness recheck lacks a matching verified run")
            mapped, mapped_refs = self._completed_session_fingerprint(
                conn, mapping_ticket_id, owner_persona, owner_tenant, base_url,
            )
            hunted, hunted_refs = self._completed_session_fingerprint(
                conn, candidate["ticket_id"], attacker_persona, attacker_tenant, base_url,
            )
            owner_refs = (verifier_refs[names[0]], verifier_refs[names[1]])
            attacker_refs = (verifier_refs[names[2]], verifier_refs[names[3]])
            fresh_owner = self._session_fingerprint(
                conn, owner_refs, ticket_id=verifier_lease.ticket.id,
                lease_id=verifier_lease.lease_id, worker_id=verifier_lease.owner,
                persona=owner_persona, tenant=owner_tenant, base_url=base_url,
            )
            fresh_attacker = self._session_fingerprint(
                conn, attacker_refs, ticket_id=verifier_lease.ticket.id,
                lease_id=verifier_lease.lease_id, worker_id=verifier_lease.owner,
                persona=attacker_persona, tenant=attacker_tenant, base_url=base_url,
            )
            if len({mapped, hunted, fresh_owner, fresh_attacker}) != 4:
                raise SessionFreshnessError("verifier reused a prior owner or attacker bearer session")
            event_payload = {
                "candidate_id": candidate_id,
                "mapping_ticket_id": mapping_ticket_id,
                "verifier_lease_id": verifier_lease.lease_id,
                "mapped_refs": list(mapped_refs),
                "hunter_refs": list(hunted_refs),
                "verifier_refs": {name: verifier_refs[name] for name in names},
            }
            prior = conn.execute(
                """SELECT payload FROM events WHERE engagement_id=%s AND ticket_id=%s
                   AND event_type='VERIFIER_SESSION_FRESHNESS_CONFIRMED'
                   AND payload->>'candidate_id'=%s""",
                (self.engagement_id, verifier_lease.ticket.id, candidate_id),
            ).fetchall()
            if run_id is not None:
                if len(prior) != 1 or prior[0]["payload"] != event_payload:
                    raise SessionFreshnessError("verified run lacks durable freshness admission")
            elif prior:
                if len(prior) != 1 or prior[0]["payload"] != event_payload:
                    raise SessionFreshnessError("freshness event was reused for different evidence")
            else:
                self._event(
                    conn, self.engagement_id, verifier_lease.ticket.id,
                    "VERIFIER_SESSION_FRESHNESS_CONFIRMED", event_payload,
                )

    def require_fresh_observed_read_sessions(
        self, candidate_id: str, verifier_lease: Lease, *,
        owner_source_ticket_id: str, owner_source_refs: tuple[str, str],
        peer_source_ticket_id: str, peer_source_refs: tuple[str, str],
        hunter_refs: tuple[str, str],
        verifier_refs: Mapping[str, str],
        verifier_request_refs: Mapping[str, str],
        owner_persona: str, owner_tenant: str,
        peer_persona: str, peer_tenant: str,
        login_url: str, identity_url: str, owner_export_url: str,
        peer_export_url: str, wrong_object_url: str, owner_object_url: str,
        expectation: ProtectedAccessExpectation,
        run_id: str | None = None,
    ) -> None:
        """Prove five distinct Bearer acquisitions for observed-link verification.

        Login/identity routes are explicit inputs instead of the legacy local
        fixture's fixed `/login` shape. Every capture is re-read from its
        producing lease. This gate intentionally supports the documented JSON
        Bearer parser only; cookie sessions need a separate proof contract.
        """

        if not isinstance(expectation, ProtectedAccessExpectation):
            raise SessionFreshnessError("explicit owner-only authorization expectation is required")
        names = ("owner_login", "owner_identity", "peer_login", "peer_identity")
        request_names = ("owner_export", "peer_export", "wrong_object",
                         "unauthenticated", "protected_object", "candidate")
        if (set(verifier_refs) != set(names) or not all(verifier_refs.values())
                or set(verifier_request_refs) != set(request_names)
                or not all(verifier_request_refs.values())
                or len(set(verifier_refs.values())) != 4
                or len(set(verifier_request_refs.values())) != 6
                or any(len(refs) != 2 or refs[0] == refs[1]
                       for refs in (owner_source_refs, peer_source_refs, hunter_refs))):
            raise SessionFreshnessError("observed-read session roles are incomplete")

        def accepted_session(
            conn: psycopg.Connection, ticket_id: str, refs: tuple[str, str],
            persona: str, tenant: str, verdicts: tuple[str, ...],
        ) -> tuple[tuple[str, str], str, str]:
            rows = conn.execute(
                """SELECT o.lease_id,o.worker_id,o.payload,t.payload AS mission
                   FROM lease_outcomes o JOIN tickets t ON t.ticket_id=o.ticket_id
                   WHERE o.ticket_id=%s AND t.engagement_id=%s
                     AND o.outcome_type='RESULT'""",
                (ticket_id, self.engagement_id),
            ).fetchall()
            if (len(rows) != 1 or rows[0]["payload"].get("verdict") not in verdicts
                    or rows[0]["mission"].get("persona") != persona
                    or not set(refs).issubset(rows[0]["payload"].get("evidence_ids") or ())):
                raise SessionFreshnessError("source session is not an accepted persona result")
            row = rows[0]
            return (fingerprint(conn, refs, ticket_id=ticket_id,
                                lease_id=row["lease_id"], worker_id=row["worker_id"],
                                persona=persona, tenant=tenant),
                    row["lease_id"], row["worker_id"])

        def fingerprint(
            conn: psycopg.Connection, refs: tuple[str, str], *, ticket_id: str,
            lease_id: str, worker_id: str, persona: str, tenant: str,
        ) -> tuple[str, str]:
            login = self._session_capture(
                conn, refs[0], ticket_id=ticket_id,
                lease_id=lease_id, worker_id=worker_id,
            )
            identity = self._session_capture(
                conn, refs[1], ticket_id=ticket_id,
                lease_id=lease_id, worker_id=worker_id,
            )
            if ((login.get("method"), login.get("url"), login.get("status")) !=
                    ("POST", login_url, 200)
                    or (identity.get("method"), identity.get("url"), identity.get("status")) !=
                    ("GET", identity_url, 200)):
                raise SessionFreshnessError("login or identity route/status disagreed")
            try:
                request = json.loads(base64.b64decode(login["request_body_b64"], validate=True))
                response = json.loads(base64.b64decode(login["response_body_b64"], validate=True))
                readback = json.loads(base64.b64decode(identity["response_body_b64"], validate=True))
                headers = identity["request_headers"]
                login_headers = login["request_headers"]
            except (KeyError, TypeError, ValueError, UnicodeDecodeError, binascii.Error) as exc:
                raise SessionFreshnessError("Bearer session capture is malformed") from exc
            if (not isinstance(request, dict) or request.get("username") != persona
                    or not isinstance(request.get("password"), str) or not request["password"]
                    or not isinstance(response, dict)
                    or (response.get("user"), response.get("tenant"), response.get("token_type"))
                    != (persona, tenant, "Bearer")
                    or not isinstance(readback, dict)
                    or (readback.get("user"), readback.get("tenant")) != (persona, tenant)
                    or not isinstance(headers, list) or not isinstance(login_headers, list)):
                raise SessionFreshnessError("Bearer session identity or tenant disagreed")
            if any(
                isinstance(item, list) and len(item) == 2
                and isinstance(item[0], str)
                and item[0].lower() in {"authorization", "cookie"}
                for item in login_headers
            ):
                raise SessionFreshnessError("Bearer login reused an existing credential")
            token = response.get("access_token")
            if not isinstance(token, str) or not token:
                raise SessionFreshnessError("login lacks a usable Bearer token")
            authorization = [
                item[1] for item in headers
                if isinstance(item, list) and len(item) == 2
                and isinstance(item[0], str) and item[0].lower() == "authorization"
            ]
            if authorization != [f"Bearer {token}"]:
                raise SessionFreshnessError("identity was not bound to captured login")
            if any(
                isinstance(item, list) and len(item) == 2
                and isinstance(item[0], str) and item[0].lower() == "cookie"
                for item in headers
            ):
                raise SessionFreshnessError("Bearer identity mixed in a cookie")
            return hashlib.sha256(token.encode()).hexdigest(), f"Bearer {token}"

        with self._connection() as conn:
            candidate = conn.execute(
                """SELECT * FROM candidates WHERE candidate_id=%s AND engagement_id=%s
                   FOR UPDATE""", (candidate_id, self.engagement_id),
            ).fetchone()
            assignment = conn.execute(
                """SELECT verifier_ticket_id,verifier_worker_id FROM verification_assignments
                   WHERE candidate_id=%s""", (candidate_id,),
            ).fetchone()
            if (candidate is None or assignment is None
                    or (candidate["owner_persona"], candidate["attacker_persona"])
                    != (owner_persona, peer_persona)
                    or (assignment["verifier_ticket_id"], assignment["verifier_worker_id"])
                    != (verifier_lease.ticket.id, verifier_lease.owner)):
                raise SessionFreshnessError("candidate/verifier identity binding disagreed")
            source_admission = conn.execute(
                """SELECT payload FROM events WHERE engagement_id=%s AND ticket_id=%s
                   AND event_type='TICKET_EVIDENCE_DERIVED'""",
                (self.engagement_id, candidate["ticket_id"]),
            ).fetchall()
            if len(source_admission) != 1:
                raise SessionFreshnessError("hunter lacks unique evidence-derived admission")
            causal_refs = source_admission[0]["payload"].get("source_evidence")
            if (not isinstance(causal_refs, dict)
                    or not set(owner_source_refs).issubset(causal_refs.get(owner_source_ticket_id, ()))
                    or not set(peer_source_refs).issubset(causal_refs.get(peer_source_ticket_id, ()))):
                raise SessionFreshnessError("source sessions are absent from hunter admission")
            if run_id is None:
                if candidate["status"] != CandidateStatus.NEEDS_VERIFICATION:
                    raise SessionFreshnessError("candidate is not awaiting proof")
                self._live_lease(conn, verifier_lease)
            else:
                verified_run = conn.execute(
                    """SELECT 1 FROM verification_runs WHERE run_id=%s AND candidate_id=%s
                       AND verifier_ticket_id=%s AND verifier_lease_id=%s
                       AND verifier_worker_id=%s AND outcome='VERIFIED'""",
                    (run_id, candidate_id, verifier_lease.ticket.id,
                     verifier_lease.lease_id, verifier_lease.owner),
                ).fetchone()
                if candidate["status"] != CandidateStatus.VERIFIED or verified_run is None:
                    raise SessionFreshnessError("freshness recheck lacks verified run")
            source_owner, _, _ = accepted_session(
                conn, owner_source_ticket_id, owner_source_refs,
                owner_persona, owner_tenant, (WorkerVerdict.OBSERVED.value,),
            )
            source_peer, _, _ = accepted_session(
                conn, peer_source_ticket_id, peer_source_refs,
                peer_persona, peer_tenant, (WorkerVerdict.OBSERVED.value,),
            )
            hunter, hunter_lease_id, hunter_worker_id = accepted_session(
                conn, candidate["ticket_id"], hunter_refs,
                peer_persona, peer_tenant, (WorkerVerdict.CANDIDATE.value,),
            )
            verifier_owner = fingerprint(
                conn, (verifier_refs["owner_login"], verifier_refs["owner_identity"]),
                ticket_id=verifier_lease.ticket.id, lease_id=verifier_lease.lease_id,
                worker_id=verifier_lease.owner, persona=owner_persona, tenant=owner_tenant,
            )
            verifier_peer = fingerprint(
                conn, (verifier_refs["peer_login"], verifier_refs["peer_identity"]),
                ticket_id=verifier_lease.ticket.id, lease_id=verifier_lease.lease_id,
                worker_id=verifier_lease.owner, persona=peer_persona, tenant=peer_tenant,
            )
            if len({proof[0] for proof in (
                source_owner, source_peer, hunter, verifier_owner, verifier_peer,
            )}) != 5:
                raise SessionFreshnessError("verifier reused a discovery or hunter session")

            def bound_request(
                ref: str, *, ticket_id: str, lease_id: str, worker_id: str,
                url: str, status: int, authorization: str | None,
            ) -> None:
                raw = self._session_capture(
                    conn, ref, ticket_id=ticket_id,
                    lease_id=lease_id, worker_id=worker_id,
                )
                if (raw.get("method"), raw.get("url"), raw.get("status")) != (
                    "GET", url, status,
                ):
                    raise SessionFreshnessError("Bearer proof/control route or status disagreed")
                headers = raw.get("request_headers")
                if (not isinstance(headers, list) or len(headers) > 64
                        or any(not isinstance(item, list) or len(item) != 2
                               or not all(isinstance(value, str) for value in item)
                               for item in headers)):
                    raise SessionFreshnessError("Bearer proof/control headers are malformed")
                bearer = [value for name, value in headers if name.lower() == "authorization"]
                cookies = [value for name, value in headers if name.lower() == "cookie"]
                if cookies or bearer != ([authorization] if authorization else []):
                    raise SessionFreshnessError("Bearer proof/control used a different session")

            hunter_proof = candidate["proof_artifacts"]
            if not isinstance(hunter_proof, list) or len(hunter_proof) != 1:
                raise SessionFreshnessError("Bearer hunter lacks one decisive proof artifact")
            bound_request(
                hunter_proof[0], ticket_id=candidate["ticket_id"],
                lease_id=hunter_lease_id, worker_id=hunter_worker_id,
                url=owner_export_url, status=200, authorization=hunter[1],
            )
            expected = (
                ("owner_export", verifier_owner[1], owner_export_url, 200),
                ("peer_export", verifier_peer[1], peer_export_url, 200),
                ("wrong_object", verifier_peer[1], wrong_object_url, 404),
                ("protected_object", verifier_peer[1], owner_object_url, 403),
                ("candidate", verifier_peer[1], owner_export_url, 200),
                ("unauthenticated", None, owner_export_url, 401),
            )
            for role, authorization, url, status in expected:
                bound_request(
                    verifier_request_refs[role], ticket_id=verifier_lease.ticket.id,
                    lease_id=verifier_lease.lease_id, worker_id=verifier_lease.owner,
                    url=url, status=status, authorization=authorization,
                )
            payload = {
                "candidate_id": candidate_id,
                "verifier_lease_id": verifier_lease.lease_id,
                "owner_source_ticket_id": owner_source_ticket_id,
                "owner_source_refs": list(owner_source_refs),
                "peer_source_ticket_id": peer_source_ticket_id,
                "peer_source_refs": list(peer_source_refs),
                "hunter_refs": list(hunter_refs),
                "verifier_refs": {name: verifier_refs[name] for name in names},
                "request_refs": {name: verifier_request_refs[name] for name in request_names},
                "authorization_expectation": expectation.to_record(),
                "authorization_expectation_sha256": expectation.sha256,
            }
            prior = conn.execute(
                """SELECT payload FROM events WHERE engagement_id=%s AND ticket_id=%s
                   AND event_type='OBSERVED_READ_SESSION_FRESHNESS_CONFIRMED'
                   AND payload->>'candidate_id'=%s""",
                (self.engagement_id, verifier_lease.ticket.id, candidate_id),
            ).fetchall()
            if run_id is not None:
                if len(prior) != 1 or prior[0]["payload"] != payload:
                    raise SessionFreshnessError("verified run lacks durable freshness gate")
            elif prior:
                if len(prior) != 1 or prior[0]["payload"] != payload:
                    raise SessionFreshnessError("freshness gate reused different evidence")
            else:
                self._event(
                    conn, self.engagement_id, verifier_lease.ticket.id,
                    "OBSERVED_READ_SESSION_FRESHNESS_CONFIRMED", payload,
                )

    def require_fresh_observed_read_cookie_sessions(
        self, candidate_id: str, verifier_lease: Lease, *,
        owner_source_ticket_id: str, owner_source_refs: tuple[str, str],
        peer_source_ticket_id: str, peer_source_refs: tuple[str, str],
        hunter_refs: tuple[str, str], verifier_refs: Mapping[str, str],
        verifier_request_refs: Mapping[str, str],
        owner_persona: str, owner_tenant: str, peer_persona: str, peer_tenant: str,
        login_url: str, identity_url: str, owner_export_url: str,
        peer_export_url: str, wrong_object_url: str, owner_object_url: str,
        recipe: CookieLoginRecipe, expectation: ProtectedAccessExpectation,
        run_id: str | None = None,
    ) -> None:
        """Prove five fresh cookie acquisitions and bind decisive raw requests.

        This intentionally has a distinct event and parser from the Bearer
        gate. Each raw artifact is reopened under its producing lease. The
        precommit event is rechecked after the verified run is committed.
        """

        names = ("owner_login", "owner_identity", "peer_login", "peer_identity")
        request_names = ("owner_export", "peer_export", "wrong_object",
                         "unauthenticated", "protected_object", "candidate")
        if (not isinstance(recipe, CookieLoginRecipe)
                or not isinstance(expectation, ProtectedAccessExpectation)
                or set(verifier_refs) != set(names) or not all(verifier_refs.values())
                or set(verifier_request_refs) != set(request_names)
                or not all(verifier_request_refs.values())
                or len(set(verifier_refs.values())) != 4
                or len(set(verifier_request_refs.values())) != 6
                or any(len(refs) != 2 or refs[0] == refs[1]
                       for refs in (owner_source_refs, peer_source_refs, hunter_refs))):
            raise SessionFreshnessError("cookie session or request roles are incomplete")

        def accepted(
            conn: psycopg.Connection, ticket_id: str, refs: tuple[str, str],
            persona: str, tenant: str, verdict: str,
        ) -> tuple[CookieSessionProof, str, str]:
            rows = conn.execute(
                """SELECT o.lease_id,o.worker_id,o.payload,t.payload AS mission
                   FROM lease_outcomes o JOIN tickets t ON t.ticket_id=o.ticket_id
                   WHERE o.ticket_id=%s AND t.engagement_id=%s AND o.outcome_type='RESULT'""",
                (ticket_id, self.engagement_id),
            ).fetchall()
            if (len(rows) != 1 or rows[0]["payload"].get("verdict") != verdict
                    or rows[0]["mission"].get("persona") != persona
                    or not set(refs).issubset(rows[0]["payload"].get("evidence_ids") or ())):
                raise SessionFreshnessError("cookie source is not an accepted persona result")
            row = rows[0]
            proof = fingerprint(
                conn, refs, ticket_id=ticket_id,
                lease_id=row["lease_id"], worker_id=row["worker_id"],
                persona=persona, tenant=tenant,
            )
            return proof, row["lease_id"], row["worker_id"]

        def fingerprint(
            conn: psycopg.Connection, refs: tuple[str, str], *, ticket_id: str,
            lease_id: str, worker_id: str, persona: str, tenant: str,
        ) -> CookieSessionProof:
            login = self._session_capture(
                conn, refs[0], ticket_id=ticket_id, lease_id=lease_id, worker_id=worker_id,
            )
            identity = self._session_capture(
                conn, refs[1], ticket_id=ticket_id, lease_id=lease_id, worker_id=worker_id,
            )
            try:
                return prove_cookie_session(
                    login, identity, persona=persona, tenant=tenant,
                    login_url=login_url, identity_url=identity_url, recipe=recipe,
                )
            except CookieProofError as exc:
                raise SessionFreshnessError(str(exc)) from exc

        def captured(
            conn: psycopg.Connection, ref: str, *, ticket_id: str,
            lease_id: str, worker_id: str,
        ) -> dict:
            return self._session_capture(
                conn, ref, ticket_id=ticket_id, lease_id=lease_id, worker_id=worker_id,
            )

        with self._connection() as conn:
            candidate = conn.execute(
                """SELECT * FROM candidates WHERE candidate_id=%s AND engagement_id=%s FOR UPDATE""",
                (candidate_id, self.engagement_id),
            ).fetchone()
            assignment = conn.execute(
                """SELECT verifier_ticket_id,verifier_worker_id FROM verification_assignments
                   WHERE candidate_id=%s""", (candidate_id,),
            ).fetchone()
            if (candidate is None or assignment is None
                    or (candidate["owner_persona"], candidate["attacker_persona"])
                    != (owner_persona, peer_persona)
                    or (assignment["verifier_ticket_id"], assignment["verifier_worker_id"])
                    != (verifier_lease.ticket.id, verifier_lease.owner)
                    or verifier_lease.ticket.mission.target_url != owner_export_url):
                raise SessionFreshnessError("cookie candidate/verifier identity or target disagreed")
            admission = conn.execute(
                """SELECT payload FROM events WHERE engagement_id=%s AND ticket_id=%s
                   AND event_type='TICKET_EVIDENCE_DERIVED'""",
                (self.engagement_id, candidate["ticket_id"]),
            ).fetchall()
            if len(admission) != 1:
                raise SessionFreshnessError("cookie hunter lacks unique evidence-derived admission")
            source = admission[0]["payload"].get("source_evidence")
            if (not isinstance(source, dict)
                    or not set(owner_source_refs).issubset(source.get(owner_source_ticket_id, ()))
                    or not set(peer_source_refs).issubset(source.get(peer_source_ticket_id, ()))):
                raise SessionFreshnessError("cookie source identities are absent from hunter admission")
            if run_id is None:
                if candidate["status"] != CandidateStatus.NEEDS_VERIFICATION:
                    raise SessionFreshnessError("cookie candidate is not awaiting proof")
                self._live_lease(conn, verifier_lease)
            else:
                verified_run = conn.execute(
                    """SELECT 1 FROM verification_runs WHERE run_id=%s AND candidate_id=%s
                       AND verifier_ticket_id=%s AND verifier_lease_id=%s
                       AND verifier_worker_id=%s AND outcome='VERIFIED'""",
                    (run_id, candidate_id, verifier_lease.ticket.id,
                     verifier_lease.lease_id, verifier_lease.owner),
                ).fetchone()
                if candidate["status"] != CandidateStatus.VERIFIED or verified_run is None:
                    raise SessionFreshnessError("cookie freshness recheck lacks verified run")
            owner, _, _ = accepted(
                conn, owner_source_ticket_id, owner_source_refs,
                owner_persona, owner_tenant, WorkerVerdict.OBSERVED.value,
            )
            peer, _, _ = accepted(
                conn, peer_source_ticket_id, peer_source_refs,
                peer_persona, peer_tenant, WorkerVerdict.OBSERVED.value,
            )
            hunter, hunter_lease_id, hunter_worker_id = accepted(
                conn, candidate["ticket_id"], hunter_refs,
                peer_persona, peer_tenant, WorkerVerdict.CANDIDATE.value,
            )
            verifier_owner = fingerprint(
                conn, (verifier_refs["owner_login"], verifier_refs["owner_identity"]),
                ticket_id=verifier_lease.ticket.id, lease_id=verifier_lease.lease_id,
                worker_id=verifier_lease.owner, persona=owner_persona, tenant=owner_tenant,
            )
            verifier_peer = fingerprint(
                conn, (verifier_refs["peer_login"], verifier_refs["peer_identity"]),
                ticket_id=verifier_lease.ticket.id, lease_id=verifier_lease.lease_id,
                worker_id=verifier_lease.owner, persona=peer_persona, tenant=peer_tenant,
            )
            if len({proof.fingerprint for proof in (
                owner, peer, hunter, verifier_owner, verifier_peer,
            )}) != 5:
                raise SessionFreshnessError("cookie verifier reused a discovery or hunter session")
            hunter_proof = candidate["proof_artifacts"]
            if not isinstance(hunter_proof, list) or len(hunter_proof) != 1:
                raise SessionFreshnessError("cookie hunter lacks one decisive proof artifact")
            try:
                require_cookie_request(
                    captured(conn, hunter_proof[0], ticket_id=candidate["ticket_id"],
                             lease_id=hunter_lease_id, worker_id=hunter_worker_id),
                    hunter, method="GET", url=owner_export_url, status=200,
                )
                expected = (
                    ("owner_export", verifier_owner, owner_export_url, 200),
                    ("peer_export", verifier_peer, peer_export_url, 200),
                    ("wrong_object", verifier_peer, wrong_object_url, 404),
                    ("protected_object", verifier_peer, owner_object_url, 403),
                    ("candidate", verifier_peer, owner_export_url, 200),
                )
                for role, proof, url, status in expected:
                    require_cookie_request(
                        captured(conn, verifier_request_refs[role],
                                 ticket_id=verifier_lease.ticket.id,
                                 lease_id=verifier_lease.lease_id,
                                 worker_id=verifier_lease.owner),
                        proof, method="GET", url=url, status=status,
                    )
                require_unauthenticated_request(
                    captured(conn, verifier_request_refs["unauthenticated"],
                             ticket_id=verifier_lease.ticket.id,
                             lease_id=verifier_lease.lease_id,
                             worker_id=verifier_lease.owner),
                    method="GET", url=owner_export_url, status=401,
                )
            except CookieProofError as exc:
                raise SessionFreshnessError(str(exc)) from exc
            payload = {
                "candidate_id": candidate_id,
                "verifier_lease_id": verifier_lease.lease_id,
                "mode": "cookie_json_v1",
                "owner_source_ticket_id": owner_source_ticket_id,
                "owner_source_refs": list(owner_source_refs),
                "peer_source_ticket_id": peer_source_ticket_id,
                "peer_source_refs": list(peer_source_refs),
                "hunter_refs": list(hunter_refs),
                "verifier_refs": {name: verifier_refs[name] for name in names},
                "request_refs": {name: verifier_request_refs[name] for name in request_names},
                "authorization_expectation": expectation.to_record(),
                "authorization_expectation_sha256": expectation.sha256,
            }
            prior = conn.execute(
                """SELECT payload FROM events WHERE engagement_id=%s AND ticket_id=%s
                   AND event_type='OBSERVED_READ_COOKIE_SESSION_FRESHNESS_CONFIRMED'
                   AND payload->>'candidate_id'=%s""",
                (self.engagement_id, verifier_lease.ticket.id, candidate_id),
            ).fetchall()
            if run_id is not None:
                if len(prior) != 1 or prior[0]["payload"] != payload:
                    raise SessionFreshnessError("verified run lacks durable cookie freshness gate")
            elif prior:
                if len(prior) != 1 or prior[0]["payload"] != payload:
                    raise SessionFreshnessError("cookie freshness gate reused different evidence")
            else:
                self._event(
                    conn, self.engagement_id, verifier_lease.ticket.id,
                    "OBSERVED_READ_COOKIE_SESSION_FRESHNESS_CONFIRMED", payload,
                )

    def _validate_approval_freshness(
        self, conn: psycopg.Connection, payload: Mapping[str, object], *,
        pending: bool,
        baseline: tuple[str, ...] | None = None,
        proof: tuple[str, ...] | None = None,
        control: tuple[str, ...] | None = None,
    ) -> None:
        """Reopen all five sessions and the exact changed/cleaned state route."""

        session_roles = {"owner_login", "owner_identity", "peer_login", "peer_identity"}
        state_roles = {"owner_before", "owner_after", "owner_final",
                       "peer_before", "peer_after", "peer_final"}
        control_roles = {"peer_detail_control", "wrong_approval_control",
                         "unauthenticated_control", "controller_before",
                         "cleanup_post", "controller_final"}
        refs = payload.get("verifier_refs")
        states = payload.get("state_refs")
        controls = payload.get("control_refs")
        owner_source = payload.get("owner_source_refs")
        peer_source = payload.get("peer_source_refs")
        hunter_refs = payload.get("hunter_refs")
        candidate_id = payload.get("candidate_id")
        verifier_lease_id = payload.get("verifier_lease_id")
        intent_id = payload.get("cleanup_intent_id")
        if (not isinstance(refs, dict) or set(refs) != session_roles
                or not isinstance(states, dict) or set(states) != state_roles
                or not isinstance(controls, dict) or set(controls) != control_roles
                or not all(isinstance(item, str) and item for item in (
                    *refs.values(), *states.values(), *controls.values(),
                    candidate_id, verifier_lease_id, intent_id,
                    payload.get("owner_source_ticket_id"),
                    payload.get("peer_source_ticket_id"),
                ))
                or any(not isinstance(group, list) or len(group) != 2
                       or any(not isinstance(item, str) or not item for item in group)
                       for group in (owner_source, peer_source, hunter_refs))
                or len(set((*refs.values(), *states.values(), *controls.values()))) != 16):
            raise SessionFreshnessError("approval freshness role references are malformed")
        if (payload.get("auth_mode") not in {"bearer_json", "cookie_json"}
                or any(not isinstance(payload.get(key), str) or not payload[key]
                       for key in ("login_url", "identity_url", "approval_url",
                                   "status_url", "decision_url"))):
            raise SessionFreshnessError("approval freshness routes or mode are malformed")
        mode = payload["auth_mode"]
        recipe_record = payload.get("cookie_recipe")
        try:
            recipe = (CookieLoginRecipe(**recipe_record)
                      if mode == "cookie_json" and isinstance(recipe_record, dict)
                      else None)
        except (TypeError, ValueError) as exc:
            raise SessionFreshnessError("approval cookie recipe is invalid") from exc
        if (mode == "cookie_json") != (recipe is not None) or (
            mode == "bearer_json" and recipe_record is not None
        ):
            raise SessionFreshnessError("approval freshness mode and cookie recipe disagree")
        login_url = payload["login_url"]
        identity_url = payload["identity_url"]
        approval_url = payload["approval_url"]
        status_url = payload["status_url"]
        decision_url = payload["decision_url"]
        approval_parts = urlsplit(approval_url)
        if (status_url != approval_url + "/status"
                or decision_url != approval_url + "/decision"
                or approval_parts.query or approval_parts.fragment
                or approval_parts.username or approval_parts.password):
            raise SessionFreshnessError("approval freshness route relation disagreed")
        candidate = conn.execute(
            """SELECT c.*,a.verifier_ticket_id,a.verifier_worker_id AS assigned_worker
               FROM candidates c JOIN verification_assignments a
                 ON a.candidate_id=c.candidate_id
               WHERE c.engagement_id=%s AND c.candidate_id=%s""",
            (self.engagement_id, candidate_id),
        ).fetchone()
        if (candidate is None
                or candidate["status"] != (CandidateStatus.NEEDS_VERIFICATION
                                           if pending else CandidateStatus.VERIFIED)):
            raise SessionFreshnessError("approval candidate is not in the required proof state")
        verifier_id = candidate["verifier_ticket_id"]
        verifier_worker = candidate["assigned_worker"]
        verifier_ticket = conn.execute(
            """SELECT payload,replay_safe FROM tickets
               WHERE engagement_id=%s AND ticket_id=%s""",
            (self.engagement_id, verifier_id),
        ).fetchone()
        hunter_ticket = conn.execute(
            """SELECT payload FROM tickets WHERE engagement_id=%s AND ticket_id=%s""",
            (self.engagement_id, candidate["ticket_id"]),
        ).fetchone()
        if (verifier_ticket is None or hunter_ticket is None
                or verifier_ticket["payload"].get("target_url") != decision_url
                or hunter_ticket["payload"].get("target_url") != decision_url
                or "approval_state_freshness_v1" not in
                verifier_ticket["payload"].get("expected_evidence", ())
                or "approval_state_freshness_v1" not in
                hunter_ticket["payload"].get("expected_evidence", ())
                or not verifier_ticket["payload"].get("persistent_action")
                or verifier_ticket["replay_safe"]
                or candidate["attacker_persona"] != verifier_ticket["payload"].get("persona")):
            raise SessionFreshnessError("approval verifier or hunter mission disagreed")
        admitted = conn.execute(
            """SELECT payload FROM events WHERE engagement_id=%s AND ticket_id=%s
               AND event_type='VERIFIER_TICKET_ADMITTED'""",
            (self.engagement_id, verifier_id),
        ).fetchall()
        if (len(admitted) != 1
                or admitted[0]["payload"].get("candidate_id") != candidate_id
                or admitted[0]["payload"].get("registration_key") != "approval_state_v1"):
            raise SessionFreshnessError("approval verifier registration is absent or ambiguous")
        basis = admitted[0]["payload"].get("authorization_basis")
        try:
            expectation = ApprovalAccessExpectation(**basis) if isinstance(basis, dict) else None
        except (TypeError, ValueError) as exc:
            raise SessionFreshnessError("approval authorization basis is invalid") from exc
        if (expectation is None
                or expectation.sha256 != payload.get("authorization_expectation_sha256")
                or expectation.sha256 != admitted[0]["payload"].get("authorization_basis_sha256")):
            raise SessionFreshnessError("approval authorization contract hash disagreed")
        source = conn.execute(
            """SELECT payload FROM events WHERE engagement_id=%s AND ticket_id=%s
               AND event_type='TICKET_EVIDENCE_DERIVED'""",
            (self.engagement_id, candidate["ticket_id"]),
        ).fetchall()
        if len(source) != 1:
            raise SessionFreshnessError("approval hunter lacks unique observed-source admission")
        source_evidence = source[0]["payload"].get("source_evidence")
        if (not isinstance(source_evidence, dict)
                or not set(owner_source).issubset(source_evidence.get(
                    payload["owner_source_ticket_id"], ()))
                or not set(peer_source).issubset(source_evidence.get(
                    payload["peer_source_ticket_id"], ()))
                or payload["owner_source_ticket_id"] not in
                hunter_ticket["payload"].get("prerequisites", ())
                or payload["peer_source_ticket_id"] not in
                hunter_ticket["payload"].get("prerequisites", ())):
            raise SessionFreshnessError("approval source identities lack accepted causal evidence")
        if (baseline is not None and proof is not None and control is not None):
            if (not set(refs.values()).issubset(baseline)
                    or not {states["owner_before"], states["peer_before"]}.issubset(baseline)
                    or not {states["owner_after"], states["peer_after"]}.issubset(proof)
                    or not {states["owner_final"], states["peer_final"],
                            *controls.values()}.issubset(control)):
                raise SessionFreshnessError("approval event roles disagree with verifier result")

        def accepted_session(
            ticket_id: str, pair: list[str], persona: str, tenant: str,
            verdict: str,
        ) -> tuple[object, str, str]:
            rows = conn.execute(
                """SELECT o.lease_id,o.worker_id,o.payload,t.payload AS mission
                   FROM lease_outcomes o JOIN tickets t ON t.ticket_id=o.ticket_id
                   WHERE o.ticket_id=%s AND t.engagement_id=%s
                     AND o.outcome_type='RESULT'""",
                (ticket_id, self.engagement_id),
            ).fetchall()
            if (len(rows) != 1 or rows[0]["payload"].get("verdict") != verdict
                    or rows[0]["mission"].get("persona") != persona
                    or not set(pair).issubset(rows[0]["payload"].get("evidence_ids") or ())):
                raise SessionFreshnessError("approval source/hunter session is not an accepted result")
            row = rows[0]
            session = session_for(ticket_id, row["lease_id"], row["worker_id"],
                                  pair, persona, tenant)
            return session, row["lease_id"], row["worker_id"]

        def session_for(
            ticket_id: str, lease_id: str, worker_id: str, pair: list[str],
            persona: str, tenant: str,
        ):
            login = self._session_capture(
                conn, pair[0], ticket_id=ticket_id,
                lease_id=lease_id, worker_id=worker_id,
            )
            identity = self._session_capture(
                conn, pair[1], ticket_id=ticket_id,
                lease_id=lease_id, worker_id=worker_id,
            )
            try:
                return prove_approval_session(
                    login, identity, persona=persona, tenant=tenant,
                    login_url=login_url, identity_url=identity_url,
                    mode=mode, recipe=recipe,
                )
            except ApprovalProofError as exc:
                raise SessionFreshnessError(str(exc)) from exc

        owner_persona = candidate["owner_persona"]
        peer_persona = candidate["attacker_persona"]
        if owner_persona == peer_persona:
            raise SessionFreshnessError("approval owner and attacker identities coincide")
        owner_source_ticket = conn.execute(
            """SELECT payload FROM tickets WHERE engagement_id=%s AND ticket_id=%s""",
            (self.engagement_id, payload["owner_source_ticket_id"]),
        ).fetchone()
        if (owner_source_ticket is None
                or owner_source_ticket["payload"].get("target_url") != approval_url):
            raise SessionFreshnessError("approval owner source is not the observed detail route")
        owner_tenant = None
        peer_tenant = None
        for ticket_id, pair, persona in (
            (payload["owner_source_ticket_id"], owner_source, owner_persona),
            (payload["peer_source_ticket_id"], peer_source, peer_persona),
        ):
            identity_raw = self._source_session_identity(
                conn, ticket_id=ticket_id, identity_ref=pair[1],
            )
            try:
                identity_body = approval_body(identity_raw)
            except ApprovalProofError as exc:
                raise SessionFreshnessError(str(exc)) from exc
            tenant = identity_body.get("tenant")
            if not isinstance(tenant, str) or not tenant:
                raise SessionFreshnessError("approval source tenant is missing")
            if persona == owner_persona:
                owner_tenant = tenant
            else:
                peer_tenant = tenant
        if owner_tenant == peer_tenant or not owner_tenant or not peer_tenant:
            raise SessionFreshnessError("approval needs distinct owner and peer tenants")
        source_owner, _, _ = accepted_session(
            payload["owner_source_ticket_id"], owner_source,
            owner_persona, owner_tenant, WorkerVerdict.OBSERVED.value,
        )
        source_peer, _, _ = accepted_session(
            payload["peer_source_ticket_id"], peer_source,
            peer_persona, peer_tenant, WorkerVerdict.OBSERVED.value,
        )
        if (candidate["baseline_artifacts"][:2] != hunter_refs
                or len(candidate["baseline_artifacts"]) < 3):
            raise SessionFreshnessError("approval hunter login/identity baseline changed")
        hunter, hunter_lease_id, hunter_worker_id = accepted_session(
            candidate["ticket_id"], hunter_refs, peer_persona, peer_tenant,
            WorkerVerdict.CANDIDATE.value,
        )
        verifier_owner = session_for(
            verifier_id, verifier_lease_id, verifier_worker,
            [refs["owner_login"], refs["owner_identity"]],
            owner_persona, owner_tenant,
        )
        verifier_peer = session_for(
            verifier_id, verifier_lease_id, verifier_worker,
            [refs["peer_login"], refs["peer_identity"]],
            peer_persona, peer_tenant,
        )
        if (verifier_owner.role != expectation.required_role
                or verifier_peer.role == expectation.required_role
                or len({item.fingerprint for item in (
                    source_owner, source_peer, hunter,
                    verifier_owner, verifier_peer,
                )}) != 5):
            raise SessionFreshnessError("approval identities or independent sessions disagree")

        def captured(ref: str, *, ticket_id: str = verifier_id,
                     lease_id: str = verifier_lease_id,
                     worker_id: str = verifier_worker) -> dict:
            return self._session_capture(
                conn, ref, ticket_id=ticket_id,
                lease_id=lease_id, worker_id=worker_id,
            )

        def checked(ref: str, *, session, method: str, url: str,
                    status: int, request_body: dict | None = None) -> dict:
            try:
                return require_approval_request(
                    captured(ref), session=session, method=method, url=url,
                    status=status, request_body=request_body,
                )
            except ApprovalProofError as exc:
                raise SessionFreshnessError(str(exc)) from exc

        hunter_journals = conn.execute(
            """SELECT * FROM approval_mutation_intents
               WHERE engagement_id=%s AND ticket_id=%s""",
            (self.engagement_id, candidate["ticket_id"]),
        ).fetchall()
        if (len(hunter_journals) != 1 or hunter_journals[0]["outcome"] != "CLEANED"
                or hunter_journals[0]["closed_at"] is None
                or hunter_journals[0]["lease_id"] != hunter_lease_id
                or hunter_journals[0]["worker_id"] != hunter_worker_id):
            raise SessionFreshnessError("approval hunter lacks closed cleaned mutation")
        journal = conn.execute(
            """SELECT * FROM approval_mutation_intents
               WHERE engagement_id=%s AND intent_id=%s""",
            (self.engagement_id, intent_id),
        ).fetchone()
        if (journal is None or journal["ticket_id"] != verifier_id
                or journal["lease_id"] != verifier_lease_id
                or journal["worker_id"] != verifier_worker
                or journal["outcome"] != "CLEANED" or journal["closed_at"] is None
                or journal["approval_id"] != hunter_journals[0]["approval_id"]
                or journal["before_ref"] != states["peer_before"]
                or journal["after_ref"] != states["peer_after"]
                or journal["final_ref"] != states["peer_final"]
                or journal["cleanup_ref"] != controls["cleanup_post"]):
            raise SessionFreshnessError("approval verifier mutation journal disagreed")
        approval_id = journal["approval_id"]
        if (f"approval:{approval_id}" not in
                verifier_ticket["payload"].get("resource_locks", ())
                or f"approval:{approval_id}" not in
                hunter_ticket["payload"].get("resource_locks", ())
                or ("POST", decision_url) not in [tuple(item) for item in
                    verifier_ticket["payload"].get("request_allowlist", ())]):
            raise SessionFreshnessError("approval resource lock or decision admission disagreed")
        receipts = conn.execute(
            """SELECT payload FROM events WHERE engagement_id=%s AND ticket_id=%s
               AND event_type='APPROVAL_CONTROLLER_CLEANUP_ATTESTED'
               AND payload->>'intent_id'=%s""",
            (self.engagement_id, verifier_id, intent_id),
        ).fetchall()
        if (len(receipts) != 1
                or receipts[0]["payload"].get("cleanup_ref") != controls["cleanup_post"]
                or receipts[0]["payload"].get("control_final_ref") != controls["controller_final"]):
            raise SessionFreshnessError("approval verifier lacks controller cleanup receipt")
        self._require_approval_occurrences_by_ids(
            conn, ticket_id=verifier_id, lease_id=verifier_lease_id,
            before_ref=states["peer_before"], after_ref=states["peer_after"],
            final_ref=states["peer_final"],
        )
        self._require_approval_occurrences_by_ids(
            conn, ticket_id=candidate["ticket_id"], lease_id=hunter_lease_id,
            before_ref=hunter_journals[0]["before_ref"],
            after_ref=hunter_journals[0]["after_ref"],
            final_ref=hunter_journals[0]["final_ref"],
        )

        version = journal["before_version"]
        if type(version) is not int or version < 0 or journal["final_version"] != version + 2:
            raise SessionFreshnessError("approval verifier state version transition disagreed")
        before_owner = checked(states["owner_before"], session=verifier_owner,
                               method="GET", url=approval_url, status=200)
        before_peer = checked(states["peer_before"], session=verifier_peer,
                              method="GET", url=status_url, status=200)
        after_owner = checked(states["owner_after"], session=verifier_owner,
                              method="GET", url=approval_url, status=200)
        after_peer = checked(states["peer_after"], session=verifier_peer,
                             method="GET", url=status_url, status=200)
        final_owner = checked(states["owner_final"], session=verifier_owner,
                              method="GET", url=approval_url, status=200)
        final_peer = checked(states["peer_final"], session=verifier_peer,
                             method="GET", url=status_url, status=200)
        try:
            for value in (before_owner, before_peer):
                require_approval_state(
                    value, approval_id=approval_id, owner=owner_persona,
                    tenant=owner_tenant, state="pending", version=version,
                    released_units=0, approved_by=None, approved_by_tenant=None,
                )
            for value in (after_owner, after_peer):
                require_approval_state(
                    value, approval_id=approval_id, owner=owner_persona,
                    tenant=owner_tenant, state="approved", version=version + 1,
                    released_units=expectation.protected_effect_units,
                    approved_by=peer_persona, approved_by_tenant=peer_tenant,
                )
            for value in (final_owner, final_peer):
                require_approval_state(
                    value, approval_id=approval_id, owner=owner_persona,
                    tenant=owner_tenant, state="pending", version=version + 2,
                    released_units=0, approved_by=None, approved_by_tenant=None,
                )
        except ApprovalProofError as exc:
            raise SessionFreshnessError(str(exc)) from exc
        wrong_parts = urlsplit(decision_url)
        wrong_segments = wrong_parts.path.split("/")
        if wrong_segments.count(approval_id) != 1:
            raise SessionFreshnessError("approval ID is not a unique decision path segment")
        wrong_segments[wrong_segments.index(approval_id)] = (
            "missing-control-" + approval_id[-12:]
        )
        wrong_url = urlunsplit((wrong_parts.scheme, wrong_parts.netloc,
                               "/".join(wrong_segments), "", ""))
        checked(controls["peer_detail_control"], session=verifier_peer,
                method="GET", url=approval_url, status=403)
        checked(controls["wrong_approval_control"], session=verifier_peer,
                method="POST", url=wrong_url, status=404,
                request_body={"decision": "approve"})
        checked(controls["unauthenticated_control"], session=None,
                method="POST", url=decision_url, status=401,
                request_body={"decision": "approve"})
        decision = checked(journal["tested_ref"], session=verifier_peer,
                           method="POST", url=decision_url, status=200,
                           request_body={"decision": "approve"})
        try:
            require_approval_state(
                decision, approval_id=approval_id, owner=owner_persona,
                tenant=owner_tenant, state="approved", version=version + 1,
                released_units=expectation.protected_effect_units,
                approved_by=peer_persona, approved_by_tenant=peer_tenant,
            )
        except ApprovalProofError as exc:
            raise SessionFreshnessError(str(exc)) from exc
        if (proof is not None and journal["tested_ref"] not in proof
                or control is not None and not {
                    journal["cleanup_ref"], journal["final_ref"],
                }.issubset(control)
                or not {hunter_journals[0]["before_ref"]}.issubset(
                    candidate["baseline_artifacts"])
                or not {hunter_journals[0]["cleanup_ref"],
                        hunter_journals[0]["final_ref"]}.issubset(
                    candidate["control_artifacts"])
                or not {hunter_journals[0]["tested_ref"],
                        hunter_journals[0]["after_ref"]}.issubset(candidate["proof_artifacts"])):
            raise SessionFreshnessError("approval journal proof roles disagree")

        cleanup_url = urlunsplit((approval_parts.scheme, approval_parts.netloc,
                                  "/__test__/approval-reset", "", ""))
        controller_raw = [captured(controls[name]) for name in (
            "controller_before", "cleanup_post", "controller_final",
        )]
        controller_expected = (("GET", 200), ("POST", 200), ("GET", 200))
        fingerprints: list[str] = []
        controller_bodies: list[dict] = []
        for raw, (method, status), name in zip(
            controller_raw, controller_expected,
            ("controller_before", "cleanup_post", "controller_final"), strict=True,
        ):
            try:
                result = require_approval_request(
                    raw, session=None, method=method, url=cleanup_url,
                    status=status,
                    request_body=({"id": approval_id,
                                   "expected_version": version + 1}
                                  if method == "POST" else None),
                )
                header_values = approval_headers(raw)
                control_hash = [value for key, value in header_values
                                if key == "x-local-test-control-sha256"]
                if (len(control_hash) != 1
                        or re.fullmatch(r"[0-9a-f]{64}", control_hash[0]) is None
                        or any(key == "x-local-test-control" for key, _value in header_values)):
                    raise ApprovalProofError("controller cleanup token was not redacted")
            except ApprovalProofError as exc:
                raise SessionFreshnessError(str(exc)) from exc
            redacted = conn.execute(
                "SELECT redacted FROM artifacts WHERE sha256=%s",
                (controls[name],),
            ).fetchone()
            if redacted is None or not redacted["redacted"]:
                raise SessionFreshnessError("controller cleanup artifact is not marked redacted")
            fingerprints.append(control_hash[0])
            controller_bodies.append(result)
        if len(set(fingerprints)) != 1:
            raise SessionFreshnessError("controller cleanup token fingerprint changed")
        try:
            require_approval_state(
                controller_bodies[0], approval_id=approval_id,
                owner=owner_persona, tenant=owner_tenant, state="approved",
                version=version + 1,
                released_units=expectation.protected_effect_units,
                approved_by=peer_persona, approved_by_tenant=peer_tenant,
            )
            for value in controller_bodies[1:]:
                require_approval_state(
                    value, approval_id=approval_id, owner=owner_persona,
                    tenant=owner_tenant, state="pending", version=version + 2,
                    released_units=0, approved_by=None, approved_by_tenant=None,
                )
        except ApprovalProofError as exc:
            raise SessionFreshnessError(str(exc)) from exc
        if (after_peer != controller_bodies[0]
                or final_peer != controller_bodies[1]
                or final_peer != controller_bodies[2]):
            raise SessionFreshnessError("controller cleanup and peer state bytes disagree")

    def _source_session_identity(
        self, conn: psycopg.Connection, *, ticket_id: str, identity_ref: str,
    ) -> dict:
        rows = conn.execute(
            """SELECT lease_id,worker_id,payload FROM lease_outcomes
               WHERE ticket_id=%s AND outcome_type='RESULT'""",
            (ticket_id,),
        ).fetchall()
        if (len(rows) != 1
                or identity_ref not in (rows[0]["payload"].get("evidence_ids") or ())):
            raise SessionFreshnessError("approval source identity lacks accepted outcome")
        return self._session_capture(
            conn, identity_ref, ticket_id=ticket_id,
            lease_id=rows[0]["lease_id"], worker_id=rows[0]["worker_id"],
        )

    def require_fresh_approval_sessions(
        self, verifier_lease: Lease, *, owner_login_ref: str,
        owner_identity_ref: str, peer_login_ref: str, peer_identity_ref: str,
        hunter_peer_login_ref: str, hunter_peer_identity_ref: str,
        owner_before_ref: str, owner_after_ref: str, owner_final_ref: str,
        peer_before_ref: str, peer_after_ref: str, peer_final_ref: str,
        control_refs: Mapping[str, str], cleanup_intent_id: str,
        contract_hash: str, owner_source_ticket_id: str,
        peer_source_ticket_id: str, owner_source_refs: tuple[str, str],
        peer_source_refs: tuple[str, str], login_url: str,
        identity_url: str, approval_url: str, status_url: str,
        decision_url: str, expectation: ApprovalAccessExpectation,
        auth_mode: str, cookie_recipe: CookieLoginRecipe | None,
    ) -> None:
        """Journal one independent, cleaned approval proof before VERIFIED.

        Raw credentials are reopened only inside the privileged store. The
        durable event contains artifact identities, the operator contract
        hash, and exact role assignments, never session or CSRF values.
        """

        names = {"owner_login", "owner_identity", "peer_login", "peer_identity"}
        state_names = {"owner_before", "owner_after", "owner_final",
                       "peer_before", "peer_after", "peer_final"}
        control_names = {"peer_detail_control", "wrong_approval_control",
                         "unauthenticated_control", "controller_before",
                         "cleanup_post", "controller_final"}
        verifier_refs = {
            "owner_login": owner_login_ref, "owner_identity": owner_identity_ref,
            "peer_login": peer_login_ref, "peer_identity": peer_identity_ref,
        }
        state_refs = {
            "owner_before": owner_before_ref, "owner_after": owner_after_ref,
            "owner_final": owner_final_ref, "peer_before": peer_before_ref,
            "peer_after": peer_after_ref, "peer_final": peer_final_ref,
        }
        if (not isinstance(expectation, ApprovalAccessExpectation)
                or contract_hash != expectation.sha256
                or auth_mode not in {"bearer_json", "cookie_json"}
                or (auth_mode == "cookie_json") != isinstance(cookie_recipe, CookieLoginRecipe)
                or set(verifier_refs) != names or set(state_refs) != state_names
                or set(control_refs) != control_names
                or any(not isinstance(ref, str) or not ref for ref in (
                    *verifier_refs.values(), *state_refs.values(), *control_refs.values(),
                    *owner_source_refs, *peer_source_refs,
                    hunter_peer_login_ref, hunter_peer_identity_ref,
                ))
                or len(set((*verifier_refs.values(), *state_refs.values(),
                            *control_refs.values()))) != 16
                or len(owner_source_refs) != 2 or len(peer_source_refs) != 2):
            raise SessionFreshnessError("approval proof roles or explicit intent are incomplete")
        with self._connection() as conn:
            self._live_lease(conn, verifier_lease)
            assignments = conn.execute(
                """SELECT candidate_id,verifier_worker_id FROM verification_assignments
                   WHERE verifier_ticket_id=%s""", (verifier_lease.ticket.id,),
            ).fetchall()
            if len(assignments) != 1 or assignments[0]["verifier_worker_id"] != verifier_lease.owner:
                raise SessionFreshnessError("approval verifier has no unique assignment")
            payload = {
                "candidate_id": assignments[0]["candidate_id"],
                "verifier_lease_id": verifier_lease.lease_id,
                "cleanup_intent_id": cleanup_intent_id,
                "authorization_expectation_sha256": contract_hash,
                "owner_source_ticket_id": owner_source_ticket_id,
                "owner_source_refs": list(owner_source_refs),
                "peer_source_ticket_id": peer_source_ticket_id,
                "peer_source_refs": list(peer_source_refs),
                "hunter_refs": [hunter_peer_login_ref, hunter_peer_identity_ref],
                "verifier_refs": verifier_refs,
                "state_refs": state_refs,
                "control_refs": dict(control_refs),
                "auth_mode": auth_mode,
                "cookie_recipe": (
                    {"cookie_name": cookie_recipe.cookie_name,
                     "csrf_json_field": cookie_recipe.csrf_json_field,
                     "csrf_header": cookie_recipe.csrf_header}
                    if cookie_recipe is not None else None
                ),
                "login_url": login_url, "identity_url": identity_url,
                "approval_url": approval_url, "status_url": status_url,
                "decision_url": decision_url,
            }
            self._validate_approval_freshness(conn, payload, pending=True)
            prior = conn.execute(
                """SELECT payload FROM events WHERE engagement_id=%s AND ticket_id=%s
                   AND event_type='APPROVAL_SESSION_FRESHNESS_CONFIRMED'""",
                (self.engagement_id, verifier_lease.ticket.id),
            ).fetchall()
            if prior:
                if len(prior) != 1 or prior[0]["payload"] != payload:
                    raise SessionFreshnessError("approval freshness event changed its proof roles")
                return
            self._event(
                conn, self.engagement_id, verifier_lease.ticket.id,
                "APPROVAL_SESSION_FRESHNESS_CONFIRMED", payload,
            )

    def _require_observed_read_freshness_event(
        self, conn: psycopg.Connection, *, candidate_id: str,
        hunter_ticket_id: str, verifier_ticket_id: str, verifier_lease_id: str,
        baseline: tuple[str, ...], proof: tuple[str, ...], control: tuple[str, ...],
    ) -> None:
        """Storage-side gate for evidence-derived observed-read VERIFIED state."""

        source = conn.execute(
            """SELECT 1 FROM events WHERE engagement_id=%s AND ticket_id=%s
               AND event_type='TICKET_EVIDENCE_DERIVED'""",
            (self.engagement_id, hunter_ticket_id),
        ).fetchall()
        admitted = conn.execute(
            """SELECT payload FROM events WHERE engagement_id=%s AND ticket_id=%s
               AND event_type='VERIFIER_TICKET_ADMITTED'""",
            (self.engagement_id, verifier_ticket_id),
        ).fetchall()
        ticket = conn.execute(
            "SELECT payload FROM tickets WHERE engagement_id=%s AND ticket_id=%s",
            (self.engagement_id, verifier_ticket_id),
        ).fetchone()
        observed_marker = (ticket is not None and "observed_read_freshness_v1"
                           in ticket["payload"].get("expected_evidence", ()))
        observed_registration = any(
            row["payload"].get("registration_key") == "observed_read_v1"
            for row in admitted
        )
        if not source:
            if observed_marker or observed_registration:
                raise SessionFreshnessError("observed-read verifier lost its source admission")
            return  # Legacy fixed verifier registrations retain their own gates.
        if len(source) != 1:
            raise SessionFreshnessError("observed-read source admission is ambiguous")
        if (len(admitted) != 1 or admitted[0]["payload"].get("candidate_id") != candidate_id
                or admitted[0]["payload"].get("registration_key") != "observed_read_v1"
                or ticket is None or "observed_read_freshness_v1"
                not in ticket["payload"].get("expected_evidence", ())):
            raise SessionFreshnessError("observed-read verifier lacks registered freshness plan")
        basis = admitted[0]["payload"].get("authorization_basis")
        if not isinstance(basis, dict):
            raise SessionFreshnessError("verifier admission lacks authorization basis")
        try:
            expectation = ProtectedAccessExpectation(**basis)
        except (TypeError, ValueError) as exc:
            raise SessionFreshnessError("verifier authorization basis is invalid") from exc
        if admitted[0]["payload"].get("authorization_basis_sha256") != expectation.sha256:
            raise SessionFreshnessError("verifier authorization basis hash disagreed")
        events = conn.execute(
            """SELECT event_type,payload FROM events WHERE engagement_id=%s AND ticket_id=%s
               AND event_type IN ('OBSERVED_READ_SESSION_FRESHNESS_CONFIRMED',
                                  'OBSERVED_READ_COOKIE_SESSION_FRESHNESS_CONFIRMED')
               AND payload->>'candidate_id'=%s""",
            (self.engagement_id, verifier_ticket_id, candidate_id),
        ).fetchall()
        if len(events) != 1:
            raise SessionFreshnessError("observed-read VERIFIED lacks one durable freshness gate")
        event = events[0]
        payload = event["payload"]
        refs = payload.get("verifier_refs")
        names = {"owner_login", "owner_identity", "peer_login", "peer_identity"}
        expectation = payload.get("authorization_expectation")
        if (payload.get("verifier_lease_id") != verifier_lease_id
                or not isinstance(refs, dict) or set(refs) != names
                or len(set(refs.values())) != 4
                or not set(refs.values()).issubset(baseline)
                or not isinstance(expectation, dict)
                or not isinstance(expectation.get("source"), str)
                or not expectation["source"].strip()
                or expectation.get("href_relation") != "export_href"
                or expectation.get("resource_kind") != "private_export"
                or expectation.get("access_rule") != "OWNER_ONLY"
                or expectation != basis
                or payload.get("authorization_expectation_sha256")
                != admitted[0]["payload"].get("authorization_basis_sha256")):
            raise SessionFreshnessError("freshness roles or authorization contract disagree")
        requests = payload.get("request_refs")
        if (not isinstance(requests, dict)
                or set(requests) != {"owner_export", "peer_export", "wrong_object",
                                     "unauthenticated", "protected_object", "candidate"}
                or not {requests["owner_export"], requests["peer_export"]}.issubset(baseline)
                or requests["candidate"] not in proof
                or not {requests["wrong_object"], requests["unauthenticated"],
                        requests["protected_object"]}.issubset(control)):
            raise SessionFreshnessError("freshness proof/control roles disagree with committed run")

    def _require_observed_input_freshness_event(
        self, conn: psycopg.Connection, *, candidate_id: str,
        verifier_ticket_id: str, verifier_lease_id: str,
        baseline: tuple[str, ...], proof: tuple[str, ...],
        control: tuple[str, ...],
    ) -> bool:
        """Re-read the registered local input session proof at commit/report time."""

        admitted = conn.execute(
            """SELECT payload FROM events WHERE engagement_id=%s AND ticket_id=%s
               AND event_type='VERIFIER_TICKET_ADMITTED'""",
            (self.engagement_id, verifier_ticket_id),
        ).fetchall()
        ticket = conn.execute(
            "SELECT payload FROM tickets WHERE engagement_id=%s AND ticket_id=%s",
            (self.engagement_id, verifier_ticket_id),
        ).fetchone()
        marker = (ticket is not None and "observed_input_freshness_v1"
                  in ticket["payload"].get("expected_evidence", ()))
        registration = any(
            row["payload"].get("registration_key") == "observed_input_v1"
            for row in admitted
        )
        if not marker and not registration:
            return False
        if (len(admitted) != 1 or not marker
                or admitted[0]["payload"].get("registration_key") != "observed_input_v1"
                or admitted[0]["payload"].get("candidate_id") != candidate_id):
            raise SessionFreshnessError("observed-input verifier registration or marker disagreed")
        basis = admitted[0]["payload"].get("authorization_basis")
        try:
            expectation = InputBoundaryExpectation(**basis)
        except (TypeError, ValueError) as exc:
            raise SessionFreshnessError("observed-input authorization basis is invalid") from exc
        if admitted[0]["payload"].get("authorization_basis_sha256") != expectation.sha256:
            raise SessionFreshnessError("observed-input authorization basis hash disagreed")
        events = conn.execute(
            """SELECT payload FROM events WHERE engagement_id=%s AND ticket_id=%s
               AND event_type='OBSERVED_INPUT_SESSION_FRESHNESS_CONFIRMED'
               AND payload->>'candidate_id'=%s""",
            (self.engagement_id, verifier_ticket_id, candidate_id),
        ).fetchall()
        if len(events) != 1:
            raise SessionFreshnessError("observed-input VERIFIED lacks one durable freshness gate")
        payload = events[0]["payload"]
        refs = payload.get("verifier_refs")
        if (payload.get("candidate_id") != candidate_id
                or payload.get("verifier_lease_id") != verifier_lease_id
                or not isinstance(refs, dict)):
            raise SessionFreshnessError("observed-input freshness event has wrong verifier binding")
        if (
            baseline != tuple(refs.get(name) for name in (
                "login_alice", "login_bob", "identity_alice", "identity_bob",
                "owner_baseline", "attacker_baseline",
            ))
            or proof != (refs.get("candidate_read"),)
            or control != tuple(refs.get(name) for name in (
                "false_predicate_control", "wrong_value_control",
                "protected_route_control", "unauthenticated_control",
            ))
        ):
            raise SessionFreshnessError("observed-input verifier proof/control roles disagreed")
        assignment = conn.execute(
            "SELECT verifier_worker_id FROM verification_assignments WHERE candidate_id=%s",
            (candidate_id,),
        ).fetchone()
        if assignment is None:
            raise SessionFreshnessError("observed-input verifier assignment is missing")
        expected = self._input_freshness_payload(
            conn, candidate_id=candidate_id, verifier_ticket_id=verifier_ticket_id,
            verifier_lease_id=verifier_lease_id,
            verifier_worker_id=assignment["verifier_worker_id"],
            verifier_refs=refs, owner_tenant=payload.get("owner_tenant"),
            attacker_tenant=payload.get("attacker_tenant"),
            base_url=payload.get("base_url"),
        )
        if payload != expected:
            raise SessionFreshnessError("observed-input freshness evidence changed")
        return True

    def _require_registered_freshness_event(
        self, conn: psycopg.Connection, *, candidate_id: str,
        hunter_ticket_id: str, verifier_ticket_id: str, verifier_lease_id: str,
        baseline: tuple[str, ...], proof: tuple[str, ...],
        control: tuple[str, ...], pending: bool,
    ) -> None:
        admitted = conn.execute(
            """SELECT payload FROM events WHERE engagement_id=%s AND ticket_id=%s
               AND event_type='VERIFIER_TICKET_ADMITTED'""",
            (self.engagement_id, verifier_ticket_id),
        ).fetchall()
        ticket = conn.execute(
            "SELECT payload FROM tickets WHERE engagement_id=%s AND ticket_id=%s",
            (self.engagement_id, verifier_ticket_id),
        ).fetchone()
        if self._require_observed_input_freshness_event(
            conn, candidate_id=candidate_id,
            verifier_ticket_id=verifier_ticket_id,
            verifier_lease_id=verifier_lease_id,
            baseline=baseline, proof=proof, control=control,
        ):
            return
        approval_marker = (ticket is not None and "approval_state_freshness_v1" in
                           ticket["payload"].get("expected_evidence", ()))
        approval_registration = any(
            row["payload"].get("registration_key") == "approval_state_v1"
            for row in admitted
        )
        if approval_marker or approval_registration:
            if (len(admitted) != 1 or not approval_marker
                    or not approval_registration):
                raise SessionFreshnessError("approval verifier registration or marker disagreed")
            freshness = conn.execute(
                """SELECT payload FROM events WHERE engagement_id=%s AND ticket_id=%s
                   AND event_type='APPROVAL_SESSION_FRESHNESS_CONFIRMED'""",
                (self.engagement_id, verifier_ticket_id),
            ).fetchall()
            if (len(freshness) != 1
                    or freshness[0]["payload"].get("candidate_id") != candidate_id
                    or freshness[0]["payload"].get("verifier_lease_id")
                    != verifier_lease_id):
                raise SessionFreshnessError("approval VERIFIED lacks one durable freshness gate")
            self._validate_approval_freshness(
                conn, freshness[0]["payload"], pending=pending,
                baseline=baseline, proof=proof, control=control,
            )
            return
        self._require_observed_read_freshness_event(
            conn, candidate_id=candidate_id, hunter_ticket_id=hunter_ticket_id,
            verifier_ticket_id=verifier_ticket_id,
            verifier_lease_id=verifier_lease_id,
            baseline=baseline, proof=proof, control=control,
        )

    def record_verification(
        self, candidate_id: str, verifier_worker_id: str, outcome: CandidateStatus,
        *, baseline_artifacts: Sequence[str], proof_artifacts: Sequence[str],
        control_artifacts: Sequence[str], detail: str, verifier_lease: Lease | None = None,
    ) -> str:
        if outcome not in {CandidateStatus.VERIFIED, CandidateStatus.REJECTED, CandidateStatus.BLOCKED}:
            raise ValueError("verifier outcome must be terminal")
        if not verifier_worker_id or not detail:
            raise ValueError("verifier and detail required")
        if verifier_lease is None or verifier_lease.owner != verifier_worker_id:
            raise ValueError("verification requires the matching admitted verifier lease")
        baseline, proof, control = (tuple(baseline_artifacts), tuple(proof_artifacts), tuple(control_artifacts))
        with self._connection() as conn:
            self._engagement_row(conn)
            prior = conn.execute(
                "SELECT * FROM verification_runs WHERE candidate_id=%s AND verifier_lease_id=%s",
                (candidate_id, verifier_lease.lease_id),
            ).fetchone()
            if prior:
                if (prior["verifier_worker_id"], prior["outcome"], prior["baseline_artifacts"],
                        prior["proof_artifacts"], prior["control_artifacts"], prior["detail"]) == (
                    verifier_worker_id, outcome.value, list(baseline), list(proof), list(control), detail,
                ):
                    return prior["run_id"]
                raise ValueError("verifier lease already recorded a different conclusion")
            row = conn.execute(
                "SELECT * FROM candidates WHERE candidate_id=%s AND engagement_id=%s FOR UPDATE",
                (candidate_id, self.engagement_id),
            ).fetchone()
            if row is None or row["status"] != CandidateStatus.NEEDS_VERIFICATION:
                raise ValueError("candidate is not ready for independent verification")
            if row["hunter_worker_id"] == verifier_worker_id:
                raise ValueError("hunter cannot verify its own candidate")
            assignment = conn.execute(
                "SELECT verifier_ticket_id,verifier_worker_id FROM verification_assignments WHERE candidate_id=%s",
                (candidate_id,),
            ).fetchone()
            if (assignment is None or assignment["verifier_ticket_id"] != verifier_lease.ticket.id
                    or assignment["verifier_worker_id"] != verifier_worker_id):
                raise ValueError("verifier lease is not assigned to this candidate")
            self._live_lease(conn, verifier_lease)
            if outcome is CandidateStatus.VERIFIED and (not baseline or not proof or not control):
                raise ValueError("verified outcome requires baseline, protected effect and falsifying control")
            all_refs = baseline + proof + control
            if outcome is CandidateStatus.VERIFIED and len(set(all_refs)) != len(all_refs):
                raise ValueError("verifier proof roles must use distinct artifacts")
            self._require_provenance(conn, verifier_lease, all_refs)
            if outcome is CandidateStatus.VERIFIED:
                self._require_registered_freshness_event(
                    conn, candidate_id=candidate_id,
                    hunter_ticket_id=row["ticket_id"],
                    verifier_ticket_id=verifier_lease.ticket.id,
                    verifier_lease_id=verifier_lease.lease_id,
                    baseline=baseline, proof=proof, control=control,
                    pending=True,
                )
            approval_intents = conn.execute(
                """SELECT outcome FROM approval_mutation_intents
                   WHERE engagement_id=%s AND ticket_id=%s AND lease_id=%s""",
                (self.engagement_id, verifier_lease.ticket.id,
                 verifier_lease.lease_id),
            ).fetchall()
            if len(approval_intents) > 1:
                raise ValueError("verifier lease has ambiguous approval mutation intents")
            approval_registration = conn.execute(
                """SELECT 1 FROM events WHERE engagement_id=%s AND ticket_id=%s
                   AND event_type='VERIFIER_TICKET_ADMITTED'
                   AND payload->>'registration_key'='approval_state_v1'""",
                (self.engagement_id, verifier_lease.ticket.id),
            ).fetchone() is not None
            approval_verifier = (
                approval_registration or "approval_state_freshness_v1" in
                verifier_lease.ticket.mission.expected_evidence
            )
            cleanup_uncertain = bool(
                approval_verifier and (
                    not approval_intents or approval_intents[0]["outcome"] == "IN_FLIGHT"
                )
            )
            if cleanup_uncertain and outcome is CandidateStatus.REJECTED:
                raise SessionFreshnessError(
                    "cannot reject a verifier with an unresolved approval mutation"
                )
            if outcome is CandidateStatus.VERIFIED and (
                not approval_intents or approval_intents[0]["outcome"] != "CLEANED"
            ) and approval_verifier:
                raise SessionFreshnessError("approval VERIFIED requires a cleaned mutation journal")
            run_id = str(uuid4())
            conn.execute(
                """INSERT INTO verification_runs(run_id,candidate_id,verifier_worker_id,outcome,
                   baseline_artifacts,proof_artifacts,control_artifacts,detail,
                   verifier_ticket_id,verifier_lease_id)
                   VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)""",
                (run_id, candidate_id, verifier_worker_id, outcome.value,
                 Jsonb(list(baseline)), Jsonb(list(proof)), Jsonb(list(control)),
                 detail, verifier_lease.ticket.id, verifier_lease.lease_id),
            )
            conn.execute(
                "UPDATE candidates SET status=%s,updated_at=now() WHERE candidate_id=%s",
                (outcome.value, candidate_id),
            )
            ticket_status = {
                CandidateStatus.VERIFIED: TicketStatus.OBSERVED,
                CandidateStatus.REJECTED: TicketStatus.REJECTED,
                CandidateStatus.BLOCKED: TicketStatus.BLOCKED,
            }[outcome]
            if cleanup_uncertain:
                ticket_status = TicketStatus.INCOMPLETE
            conn.execute(
                """UPDATE tickets SET status=%s,lease_id=NULL,lease_owner=NULL,lease_expires_at=NULL,
                   updated_at=now() WHERE ticket_id=%s""",
                (ticket_status.value, verifier_lease.ticket.id),
            )
            if cleanup_uncertain:
                conn.execute(
                    """UPDATE resource_leases SET quarantined=true,quarantine_reason=%s
                       WHERE ticket_id=%s AND lease_id=%s""",
                    ("approval verifier mutation may remain applied",
                     verifier_lease.ticket.id, verifier_lease.lease_id),
                )
            else:
                conn.execute(
                    "DELETE FROM resource_leases WHERE ticket_id=%s AND lease_id=%s",
                    (verifier_lease.ticket.id, verifier_lease.lease_id),
                )
            conn.execute(
                """INSERT INTO lease_outcomes(lease_id,ticket_id,worker_id,outcome_type,payload)
                   VALUES (%s,%s,%s,'RESULT',%s)""",
                (verifier_lease.lease_id, verifier_lease.ticket.id, verifier_worker_id,
                 Jsonb({"verdict": "VERIFICATION", "candidate_id": candidate_id,
                        "outcome": outcome.value, "evidence_ids": list(all_refs)})),
            )
            self._event(conn, self.engagement_id, row["ticket_id"], "VERIFICATION_RECORDED", {
                "candidate_id": candidate_id, "run_id": run_id, "outcome": outcome.value,
                "verifier_ticket_id": verifier_lease.ticket.id,
                "cleanup_uncertain": cleanup_uncertain,
            })
            return run_id

    def require_verified_run(
        self, candidate_id: str, run_id: str, verifier_ticket_id: str,
        *, baseline_artifacts: Sequence[str], proof_artifacts: Sequence[str],
        control_artifacts: Sequence[str],
    ) -> None:
        """Gate reporting on a durable, still-readable independent proof run."""

        baseline, proof, control = (
            tuple(baseline_artifacts), tuple(proof_artifacts), tuple(control_artifacts)
        )
        if not baseline or not proof or not control:
            raise ValueError("a report needs all verification proof roles")
        with self._connection() as conn:
            row = conn.execute(
                """SELECT r.*,c.status AS candidate_status,c.hunter_worker_id,
                          c.ticket_id AS hunter_ticket_id,
                          a.verifier_worker_id AS assigned_worker_id
                   FROM verification_runs r
                   JOIN candidates c ON c.candidate_id=r.candidate_id
                   JOIN verification_assignments a ON a.candidate_id=c.candidate_id
                   WHERE r.run_id=%s AND r.candidate_id=%s AND c.engagement_id=%s""",
                (run_id, candidate_id, self.engagement_id),
            ).fetchone()
            if (row is None or row["outcome"] != CandidateStatus.VERIFIED
                    or row["candidate_status"] != CandidateStatus.VERIFIED
                    or row["verifier_ticket_id"] != verifier_ticket_id
                    or row["verifier_worker_id"] != row["assigned_worker_id"]
                    or row["verifier_worker_id"] == row["hunter_worker_id"]
                    or row["baseline_artifacts"] != list(baseline)
                    or row["proof_artifacts"] != list(proof)
                    or row["control_artifacts"] != list(control)):
                raise ValueError("report is not bound to a verified independent run")
            refs = baseline + proof + control
            self._require_artifacts(conn, refs)
            for ref in set(refs):
                provenance = conn.execute(
                    """SELECT 1 FROM artifact_provenance
                       WHERE engagement_id=%s AND sha256=%s AND ticket_id=%s
                       AND lease_id=%s AND worker_id=%s""",
                    (self.engagement_id, ref, verifier_ticket_id,
                     row["verifier_lease_id"], row["verifier_worker_id"]),
                ).fetchone()
                if provenance is None:
                    raise ValueError("report artifact lacks verifier lease provenance")
            self._require_registered_freshness_event(
                conn, candidate_id=candidate_id,
                hunter_ticket_id=row["hunter_ticket_id"],
                verifier_ticket_id=verifier_ticket_id,
                verifier_lease_id=row["verifier_lease_id"],
                baseline=baseline, proof=proof, control=control,
                pending=False,
            )

    def stop(self, reason: str) -> None:
        if not reason:
            raise ValueError("stop reason required")
        with self._connection() as conn:
            self._engagement_row(conn)
            conn.execute("UPDATE engagements SET stop_reason=%s WHERE engagement_id=%s",
                         (reason, self.engagement_id))
            self._event(conn, self.engagement_id, None, "ENGAGEMENT_STOPPED", {"reason": reason})

    def _list_unfinished(self) -> Sequence[str]:
        with self._connection() as conn:
            self._engagement_row(conn)
            self._reap_expired(conn)
            rows = conn.execute(
                """SELECT ticket_id FROM tickets WHERE engagement_id=%s
                   AND status IN ('READY','LEASED') ORDER BY priority DESC,ticket_id""",
                (self.engagement_id,),
            ).fetchall()
            return tuple(row["ticket_id"] for row in rows)

    async def list_unfinished(self) -> Sequence[str]:
        return await asyncio.to_thread(self._list_unfinished)

    def _stop_requested(self) -> str | None:
        with self._connection() as conn:
            row = conn.execute(
                "SELECT policy,stop_reason FROM engagements WHERE engagement_id=%s",
                (self.engagement_id,),
            ).fetchone()
            if row is None:
                raise ValueError("engagement must be admitted first")
            if row["stop_reason"]:
                return row["stop_reason"]
            policy = _policy_from_record(row["policy"])
            now = datetime.now(timezone.utc)
            if policy.starts_at and now < policy.starts_at:
                return "engagement window has not started"
            if policy.ends_at and now >= policy.ends_at:
                return "engagement window has ended"
            return None

    async def stop_requested(self) -> str | None:
        return await asyncio.to_thread(self._stop_requested)

    def ticket_status(self, ticket_id: str) -> TicketStatus:
        with self._connection() as conn:
            row = conn.execute(
                "SELECT status FROM tickets WHERE ticket_id=%s AND engagement_id=%s",
                (ticket_id, self.engagement_id),
            ).fetchone()
            if row is None:
                raise KeyError(ticket_id)
            return TicketStatus(row["status"])

    def ticket_admitted_at(self, ticket_id: str) -> datetime:
        """Return the one durable admission time for an exact account challenge.

        A restarted controller must not reset mail freshness to its own start
        time after a persistent registration has already occurred.
        """

        if not isinstance(ticket_id, str) or not ticket_id:
            raise ValueError("ticket admission requires an exact ticket ID")
        with self._connection() as conn:
            rows = conn.execute(
                """SELECT occurred_at FROM events
                   WHERE engagement_id=%s AND ticket_id=%s
                     AND event_type='TICKET_ADMITTED'
                   ORDER BY event_id LIMIT 2""",
                (self.engagement_id, ticket_id),
            ).fetchall()
            if len(rows) != 1:
                raise ValueError("ticket lacks one durable admission event")
            return rows[0]["occurred_at"]

    def candidate_status(self, candidate_id: str) -> CandidateStatus:
        with self._connection() as conn:
            row = conn.execute(
                "SELECT status FROM candidates WHERE candidate_id=%s AND engagement_id=%s",
                (candidate_id, self.engagement_id),
            ).fetchone()
            if row is None:
                raise KeyError(candidate_id)
            return CandidateStatus(row["status"])

    def list_candidates_ready_for_verification(
        self, *, after_candidate_id: str | None = None, limit: int = 256,
    ) -> tuple[ReadyVerificationCandidate, ...]:
        """List proof-ready candidates, including assigned work after a restart.

        This is a read model. Admission and verifier assignment are rechecked
        transactionally by ``admit_verifier_ticket``. The stable ID cursor lets
        callers page without silently discarding a large backlog.
        """

        if not isinstance(limit, int) or isinstance(limit, bool) or not 1 <= limit <= 256:
            raise ValueError("verification page limit must be 1–256")
        if after_candidate_id is not None and not isinstance(after_candidate_id, str):
            raise ValueError("candidate cursor must be a string or None")
        with self._connection() as conn:
            rows = conn.execute(
                """SELECT c.*, t.payload, t.max_cost_usd, t.timeout_seconds,
                          t.max_attempts, t.replay_safe, t.specialist_key,
                          a.verifier_ticket_id, a.verifier_worker_id
                   FROM candidates c
                   JOIN tickets t ON t.ticket_id=c.ticket_id AND t.engagement_id=c.engagement_id
                   LEFT JOIN verification_assignments a ON a.candidate_id=c.candidate_id
                   WHERE c.engagement_id=%s AND c.status='NEEDS_VERIFICATION'
                     AND c.candidate_id>%s
                   ORDER BY c.candidate_id LIMIT %s""",
                (self.engagement_id, after_candidate_id or "", limit),
            ).fetchall()
        return tuple(
            ReadyVerificationCandidate(
                candidate_id=row["candidate_id"], engagement_id=row["engagement_id"],
                hunter_ticket_id=row["ticket_id"], hunter_worker_id=row["hunter_worker_id"],
                owner_persona=row["owner_persona"], attacker_persona=row["attacker_persona"],
                protected_effect=row["protected_effect"],
                baseline_artifacts=tuple(row["baseline_artifacts"]),
                proof_artifacts=tuple(row["proof_artifacts"]),
                control_artifacts=tuple(row["control_artifacts"]),
                hunter_ticket=_stored_from_row(row),
                assigned_verifier_ticket_id=row["verifier_ticket_id"],
                assigned_verifier_worker_id=row["verifier_worker_id"],
            ) for row in rows
        )

    def ticket_ancestor_depth(self, ticket_id: str) -> int:
        """Return the longest admitted prerequisite chain for one ticket.

        Discovery uses this read-only durable bound instead of trusting a
        worker-supplied depth label. A cycle or unexpectedly deep graph fails
        closed, though ordinary admission only references existing tickets.
        """

        with self._connection() as conn:
            row = conn.execute(
                "SELECT 1 FROM tickets WHERE engagement_id=%s AND ticket_id=%s",
                (self.engagement_id, ticket_id),
            ).fetchone()
            if row is None:
                raise KeyError("ticket does not belong to this engagement")
            rows = conn.execute(
                """WITH RECURSIVE ancestors(ticket_id,depth,visited) AS (
                     SELECT %s::text,0,ARRAY[%s::text]
                     UNION ALL
                     SELECT d.prerequisite_id,a.depth+1,
                            a.visited || d.prerequisite_id
                     FROM ancestors a JOIN ticket_dependencies d ON d.ticket_id=a.ticket_id
                     WHERE a.depth < 64 AND NOT d.prerequisite_id=ANY(a.visited)
                   ) SELECT max(depth) AS depth FROM ancestors""",
                (ticket_id, ticket_id),
            ).fetchone()
            depth = int(rows["depth"] or 0)
            if depth >= 64:
                raise ValueError("prerequisite graph exceeds bounded depth")
            return depth

    def planning_snapshot(
        self, ticket_ids: tuple[str, ...], *, after_event_id: int = 0, limit: int = 100,
    ) -> PlanningSnapshot:
        """Read a bounded, consistent controller view of selected causal work.

        The capture and observation windows contain the newest ``limit`` rows;
        truncation flags forbid treating them as complete coverage. Events are
        paged forward from a durable sequence. No raw artifact or worker text
        is materialized into the view.
        """

        if (not ticket_ids or len(ticket_ids) > 16 or len(set(ticket_ids)) != len(ticket_ids)
                or any(not isinstance(item, str) or not item for item in ticket_ids)):
            raise ValueError("planning view requires 1–16 distinct ticket IDs")
        if not isinstance(after_event_id, int) or isinstance(after_event_id, bool) or after_event_id < 0:
            raise ValueError("event cursor must be a nonnegative integer")
        if not isinstance(limit, int) or isinstance(limit, bool) or not 1 <= limit <= 200:
            raise ValueError("planning page limit must be 1–200")
        # _connection() starts a transaction for SET search_path. Use an
        # explicit read-only transaction to keep all rows at one MVCC snapshot.
        with psycopg.connect(self.dsn, row_factory=dict_row, autocommit=True) as conn:
            conn.execute("BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY")
            conn.execute(sql.SQL("SET search_path TO {}").format(sql.Identifier(self.schema)))
            engagement = conn.execute(
                "SELECT policy FROM engagements WHERE engagement_id=%s", (self.engagement_id,),
            ).fetchone()
            if engagement is None:
                raise ValueError("engagement must be admitted first")
            generated_at = conn.execute("SELECT transaction_timestamp() AS ts").fetchone()["ts"]
            high_water = conn.execute(
                "SELECT COALESCE(max(event_id),0) AS event_id FROM events WHERE engagement_id=%s",
                (self.engagement_id,),
            ).fetchone()["event_id"]
            tickets = conn.execute(
                """SELECT ticket_id,payload,status,attempt,requests_reserved,request_budget
                   FROM tickets WHERE engagement_id=%s AND ticket_id=ANY(%s)
                   ORDER BY created_at,ticket_id""",
                (self.engagement_id, list(ticket_ids)),
            ).fetchall()
            if len(tickets) != len(ticket_ids):
                raise KeyError("one or more planning tickets do not belong to this engagement")
            outcomes = conn.execute(
                """SELECT outcome.ticket_id,outcome.payload->'evidence_ids' AS evidence_ids
                   FROM lease_outcomes outcome
                   JOIN tickets t ON t.ticket_id=outcome.ticket_id
                   WHERE t.engagement_id=%s AND outcome.ticket_id=ANY(%s)
                     AND outcome.outcome_type='RESULT'""",
                (self.engagement_id, list(ticket_ids)),
            ).fetchall()
            captures = conn.execute(
                """SELECT capture_id,ticket_id,evidence_hash,payload,observed_at
                   FROM workflow_captures WHERE engagement_id=%s AND ticket_id=ANY(%s)
                   ORDER BY observed_at DESC,capture_id DESC LIMIT %s""",
                (self.engagement_id, list(ticket_ids), limit + 1),
            ).fetchall()
            observations = conn.execute(
                """SELECT o.observation_id,o.ticket_id,o.persona,o.source,o.confidence,
                          o.artifact_sha256,o.observed_at,
                          EXISTS (SELECT 1 FROM artifact_provenance p
                                  WHERE p.engagement_id=o.engagement_id
                                    AND p.sha256=o.artifact_sha256
                                    AND p.ticket_id=o.ticket_id) AS lease_bound
                   FROM observations o WHERE o.engagement_id=%s AND o.ticket_id=ANY(%s)
                   ORDER BY o.observed_at DESC,o.observation_id DESC LIMIT %s""",
                (self.engagement_id, list(ticket_ids), limit + 1),
            ).fetchall()
            events = conn.execute(
                """SELECT event_id,ticket_id,event_type,occurred_at FROM events
                   WHERE engagement_id=%s AND event_id>%s
                     AND (ticket_id=ANY(%s) OR ticket_id IS NULL)
                   ORDER BY event_id LIMIT %s""",
                (self.engagement_id, after_event_id, list(ticket_ids), limit + 1),
            ).fetchall()
            conn.execute("COMMIT")
        policy_version, policy_hash = _policy_identity(engagement["policy"])
        result_evidence = {
            row["ticket_id"]: tuple(row["evidence_ids"] or ()) for row in outcomes
        }
        ticket_views = tuple(
            PlanningTicket(
                ticket_id=row["ticket_id"], persona=row["payload"]["persona"],
                status=TicketStatus(row["status"]),
                prerequisites=tuple(row["payload"].get("prerequisites", ())),
                permitted_actions=tuple(row["payload"].get("permitted_actions", ())),
                resource_locks=tuple(row["payload"].get("resource_locks", ())),
                attempt=row["attempt"], requests_reserved=row["requests_reserved"],
                request_budget=row["request_budget"],
                result_evidence_ids=result_evidence.get(row["ticket_id"], ())[:64],
                result_evidence_truncated=len(result_evidence.get(row["ticket_id"], ())) > 64,
            ) for row in tickets
        )
        capture_views = tuple(
            PlanningCapture(
                capture_id=str(row["capture_id"]), ticket_id=row["ticket_id"],
                evidence_hash=row["evidence_hash"], observed_at=row["observed_at"],
                persona_id=row["payload"]["persona_id"],
                tenant_id=row["payload"]["tenant_id"],
                action_id=row["payload"]["action_id"],
                method=row["payload"]["method"],
                status_code=row["payload"]["status_code"],
                route_template=row["payload"].get("route_template"),
                owner_persona_id=row["payload"].get("owner_persona_id"),
                owner_tenant_id=row["payload"].get("owner_tenant_id"),
                ownership_artifact_id=row["payload"].get("ownership_artifact_id"),
                state_before_artifact_id=row["payload"].get("state_before_artifact_id"),
                state_after_artifact_id=row["payload"].get("state_after_artifact_id"),
            ) for row in reversed(captures[:limit])
        )
        observation_views = tuple(
            PlanningObservation(
                observation_id=row["observation_id"], ticket_id=row["ticket_id"],
                persona=row["persona"], source=row["source"],
                confidence=row["confidence"], artifact_sha256=row["artifact_sha256"],
                observed_at=row["observed_at"], lease_bound=row["lease_bound"],
            ) for row in reversed(observations[:limit])
        )
        event_views = tuple(
            PlanningEvent(row["event_id"], row["ticket_id"], row["event_type"], row["occurred_at"])
            for row in events[:limit]
        )
        return PlanningSnapshot(
            engagement_id=self.engagement_id, policy_version=policy_version,
            policy_hash=policy_hash, generated_at=generated_at,
            highest_event_id=high_water, tickets=ticket_views,
            captures=capture_views, observations=observation_views, events=event_views,
            captures_truncated=len(captures) > limit,
            observations_truncated=len(observations) > limit,
            events_truncated=len(events) > limit,
        )

    def request_usage(self) -> tuple[int, int]:
        with self._connection() as conn:
            row = conn.execute(
                "SELECT requests_reserved,max_requests FROM engagements WHERE engagement_id=%s",
                (self.engagement_id,),
            ).fetchone()
            if row is None:
                raise ValueError("engagement must be admitted first")
            return row["requests_reserved"], row["max_requests"]

    def approval_cleanup_debt(self) -> int:
        """Count persistent approval attempts without a terminal read-back."""

        with self._connection() as conn:
            self._engagement_row(conn)
            row = conn.execute(
                """SELECT count(*) AS debt FROM approval_mutation_intents
                   WHERE engagement_id=%s AND outcome='IN_FLIGHT'""",
                (self.engagement_id,),
            ).fetchone()
            return row["debt"]

    def events(self) -> list[dict]:
        with self._connection() as conn:
            return conn.execute(
                "SELECT * FROM events WHERE engagement_id=%s ORDER BY event_id",
                (self.engagement_id,),
            ).fetchall()

    def admission_edges(self, *, after_event_id: int = 0,
                        limit: int = 256) -> tuple[dict, ...]:
        """Page only parent-child admission identity for handler recovery.

        This intentionally omits event payloads, artifact references and
        credentials. A caller must follow the monotonic event cursor rather
        than materializing an entire engagement's event stream.
        """

        if (not isinstance(after_event_id, int) or isinstance(after_event_id, bool)
                or after_event_id < 0 or not isinstance(limit, int)
                or isinstance(limit, bool) or not 1 <= limit <= 256):
            raise ValueError("admission cursor or page limit is invalid")
        with self._connection() as conn:
            rows = conn.execute(
                """SELECT event_id,ticket_id,
                          payload->>'proposer_ticket_id' AS proposer_ticket_id
                   FROM events WHERE engagement_id=%s
                     AND event_type='TICKET_ADMITTED' AND event_id>%s
                   ORDER BY event_id LIMIT %s""",
                (self.engagement_id, after_event_id, limit),
            ).fetchall()
        return tuple({
            "event_id": row["event_id"], "ticket_id": row["ticket_id"],
            "proposer_ticket_id": row["proposer_ticket_id"],
        } for row in rows)

    @staticmethod
    def _route_validation_record(row: dict) -> dict:
        """Reject malformed durable admission metadata before handler recovery."""

        payload = row["admission_payload"]
        decision = payload.get("controller_decision") if isinstance(payload, dict) else None
        sources = payload.get("source_evidence") if isinstance(payload, dict) else None
        if (not isinstance(decision, dict)
                or decision.get("strategy") != "bounded_route_validation_v1"
                or decision.get("kind") != "ROUTE_VALIDATION"
                or decision.get("evidence_tier") not in {"OBSERVED", "INFERRED"}
                or not isinstance(sources, dict) or len(sources) != 1):
            raise ValueError("route validation admission metadata is malformed")
        source_id, refs = next(iter(sources.items()))
        if (not isinstance(source_id, str) or not source_id
                or not isinstance(refs, list) or len(refs) != 1
                or not isinstance(refs[0], str)
                or re.fullmatch(r"[0-9a-f]{64}", refs[0]) is None
                or decision.get("source_artifact_ids") != refs):
            raise ValueError("route validation source evidence is ambiguous")
        ticket = _stored_from_row(row)
        tier = "INFERRED_JS" if decision["evidence_tier"] == "INFERRED" else "HTML_ADVERTISED"
        if (ticket.mission.prerequisites != (source_id,)
                or not ticket.mission.hypothesis.startswith(tier + " route: ")
                or ("GET", ticket.mission.target_url) not in ticket.mission.request_allowlist):
            raise ValueError("route validation mission disagrees with durable decision")
        return {
            "event_id": row["event_id"], "ticket_id": ticket.id,
            "source_ticket_id": source_id, "source_artifact_id": refs[0],
            "tier": tier, "ticket": ticket,
        }

    def route_validation_admissions(self, *, after_event_id: int = 0,
                                    limit: int = 256) -> tuple[dict, ...]:
        """Page controller-selected exact GET admissions for restart recovery."""

        if (not isinstance(after_event_id, int) or isinstance(after_event_id, bool)
                or after_event_id < 0 or not isinstance(limit, int)
                or isinstance(limit, bool) or not 1 <= limit <= 256):
            raise ValueError("route admission cursor or page limit is invalid")
        with self._connection() as conn:
            rows = conn.execute(
                """SELECT e.event_id,e.payload AS admission_payload,t.*
                   FROM events e JOIN tickets t ON t.ticket_id=e.ticket_id
                     AND t.engagement_id=e.engagement_id
                   WHERE e.engagement_id=%s AND e.event_id>%s
                     AND e.event_type='TICKET_EVIDENCE_DERIVED'
                     AND e.payload->'controller_decision'->>'kind'='ROUTE_VALIDATION'
                   ORDER BY e.event_id LIMIT %s""",
                (self.engagement_id, after_event_id, limit),
            ).fetchall()
        return tuple(self._route_validation_record(row) for row in rows)

    def route_validation_admission(self, ticket_id: str) -> dict | None:
        if not isinstance(ticket_id, str) or not ticket_id:
            raise ValueError("route admission needs a ticket ID")
        with self._connection() as conn:
            rows = conn.execute(
                """SELECT e.event_id,e.payload AS admission_payload,t.*
                   FROM events e JOIN tickets t ON t.ticket_id=e.ticket_id
                     AND t.engagement_id=e.engagement_id
                   WHERE e.engagement_id=%s AND e.ticket_id=%s
                     AND e.event_type='TICKET_EVIDENCE_DERIVED'
                     AND e.payload->'controller_decision'->>'kind'='ROUTE_VALIDATION'
                   ORDER BY e.event_id LIMIT 2""",
                (self.engagement_id, ticket_id),
            ).fetchall()
        if len(rows) > 1:
            raise ValueError("route validation admission is not unique")
        return self._route_validation_record(rows[0]) if rows else None

    def observed_read_admissions(self, *, after_event_id: int = 0,
                                 limit: int = 64) -> tuple[dict, ...]:
        """Page exact accepted cross-persona read admissions for controller recovery.

        This returns IDs, hashes and canonical tickets only. Raw captures and
        protected values remain in the controller's local artifact store.
        """

        if (not isinstance(after_event_id, int) or isinstance(after_event_id, bool)
                or after_event_id < 0 or not isinstance(limit, int)
                or isinstance(limit, bool) or not 1 <= limit <= 256):
            raise ValueError("observed read admission cursor or page limit is invalid")
        with self._connection() as conn:
            rows = conn.execute(
                """SELECT e.event_id,e.payload AS admission_payload,t.*
                   FROM events e JOIN tickets t ON t.ticket_id=e.ticket_id
                     AND t.engagement_id=e.engagement_id
                   WHERE e.engagement_id=%s AND e.event_id>%s
                     AND e.event_type='TICKET_EVIDENCE_DERIVED'
                     AND e.payload->'controller_decision'->>'kind'='CROSS_PERSONA_READ'
                   ORDER BY e.event_id LIMIT %s""",
                (self.engagement_id, after_event_id, limit),
            ).fetchall()
        records: list[dict] = []
        for row in rows:
            payload = row["admission_payload"]
            decision = payload.get("controller_decision") if isinstance(payload, dict) else None
            sources = payload.get("source_evidence") if isinstance(payload, dict) else None
            floor = payload.get("observed_read_verifier_floor", 0) if isinstance(payload, dict) else None
            if (not isinstance(decision, dict)
                    or decision.get("strategy") != "bounded_observed_v1"
                    or decision.get("kind") != "CROSS_PERSONA_READ"
                    or type(floor) is not int or floor not in {0, 10}
                    or not isinstance(sources, dict) or not 1 <= len(sources) <= 8
                    or any(not isinstance(key, str) or not key
                           or not isinstance(refs, list) or not 1 <= len(refs) <= 16
                           or any(not isinstance(ref, str)
                                  or re.fullmatch(r"[0-9a-f]{64}", ref) is None
                                  for ref in refs)
                           for key, refs in sources.items())):
                raise ValueError("observed read admission metadata is malformed")
            ticket = _stored_from_row(row)
            if (set(sources) != set(ticket.mission.prerequisites)
                    or decision.get("source_artifact_ids") is None
                    or not set(decision["source_artifact_ids"]).issubset(
                        ref for refs in sources.values() for ref in refs
                    )):
                raise ValueError("observed read admission basis disagrees with mission")
            records.append({
                "event_id": row["event_id"], "ticket": ticket,
                "source_evidence": {key: tuple(refs) for key, refs in sources.items()},
                "observed_read_verifier_floor": floor,
            })
        return tuple(records)
