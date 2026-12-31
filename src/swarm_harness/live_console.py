"""Authenticated, read-only projection of durable engagement state.

This is a loopback operator API, not a public ingress. It never returns raw
event payloads, artifact bytes, request bodies, credentials, or model text.
The React demo can use it in a separate LIVE mode without treating fixtures
as controller state.
"""

from __future__ import annotations

from contextlib import contextmanager
from dataclasses import dataclass, field
from datetime import datetime, timezone
import hashlib
import hmac
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import ipaddress
import json
import mimetypes
from pathlib import Path
import re
from typing import Iterator, Mapping
from urllib.parse import parse_qs, unquote, urlsplit

import psycopg
from psycopg import sql
from psycopg.rows import dict_row

from .contracts import CandidateStatus, TicketStatus
from .controller_decision_journal import DECISION_REASON_CODES, DECISION_STATES
from .dashboard import public_payload
from .dashboard_source import PostgresDashboardSource, _EVENT_KINDS, _surface
from .storage import POLICY_IDENTITY_VERSION, PostgresStore, _policy_identity, _validate_schema


_ID = re.compile(r"[A-Za-z0-9._:-]{1,128}\Z")
_DIGEST = re.compile(r"[0-9a-f]{64}\Z")
_EVENT_STATUS = {item.value for item in TicketStatus} | {item.value for item in CandidateStatus}


def _iso(value: datetime) -> str:
    return value.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def _id(value: str) -> str:
    if _ID.fullmatch(value) is None:
        raise ValueError("Invalid engagement or record ID")
    return value


def _safe_origin(value: str) -> str:
    parsed = urlsplit(value)
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        return "UNSPECIFIED"
    host = parsed.hostname
    if ":" in host:
        host = f"[{host}]"
    try:
        port = f":{parsed.port}" if parsed.port else ""
    except ValueError:
        return "UNSPECIFIED"
    return f"{parsed.scheme}://{host}{port}"


def _refs(value: object) -> list[str]:
    if not isinstance(value, list):
        return []
    return [item for item in value[:64]
            if isinstance(item, str) and _DIGEST.fullmatch(item) is not None]


def _reason_code(kind: str, reason: object) -> str | None:
    if kind != "WORKER_FAILURE" or not isinstance(reason, str):
        return None
    if reason in {"TimeoutError", "ConnectionError", "OSError"} or reason.startswith((
        "TimeoutError:", "ConnectionError:", "OSError:",
    )):
        return "TRANSPORT_FAILURE"
    if reason == "LeaseLost" or reason.startswith("LeaseLost:"):
        return "LEASE_LOST"
    if reason == "CancelledError" or reason.startswith("CancelledError:"):
        return "WORKER_CANCELLED"
    if reason.startswith("IsolationUnavailable:"):
        return "ISOLATION_FAILURE"
    return "UNCLASSIFIED_FAILURE"


@dataclass(frozen=True, slots=True)
class OperatorTokens:
    """Tokens are supplied by the process environment and never serialized."""

    observer: str = field(repr=False)
    triager: str | None = field(default=None, repr=False)

    def __post_init__(self) -> None:
        values = (self.observer,) if self.triager is None else (self.observer, self.triager)
        if any(not isinstance(value, str) or len(value) < 32 or len(value) > 256
               or any(ord(char) < 33 or ord(char) > 126 for char in value)
               for value in values):
            raise ValueError("Operator tokens must be private printable values of 32-256 bytes")
        if self.triager is not None and hmac.compare_digest(self.observer, self.triager):
            raise ValueError("Observer and triager tokens must differ")

    def role(self, authorization: str | None) -> str | None:
        if not authorization or not authorization.startswith("Bearer "):
            return None
        presented = authorization[7:]
        if hmac.compare_digest(presented, self.observer):
            return "observer"
        if self.triager is not None and hmac.compare_digest(presented, self.triager):
            return "triager"
        return None


@dataclass(frozen=True, slots=True)
class LiveConsoleSource:
    dsn: str = field(repr=False)
    schema: str = "public"

    def __post_init__(self) -> None:
        _validate_schema(self.schema)

    @contextmanager
    def _read_tx(self) -> Iterator[psycopg.Connection]:
        with psycopg.connect(self.dsn, row_factory=dict_row, autocommit=True) as conn:
            conn.execute(sql.SQL("SET search_path TO {}").format(sql.Identifier(self.schema)))
            conn.execute("BEGIN TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")
            try:
                yield conn
            finally:
                conn.execute("ROLLBACK")

    def engagements(self) -> dict[str, object]:
        with self._read_tx() as conn:
            rows = conn.execute(
                """SELECT e.engagement_id,e.created_at,e.stop_reason,
                          EXISTS(SELECT 1 FROM tickets t WHERE t.engagement_id=e.engagement_id
                                 AND t.status='LEASED') AS active,
                          EXISTS(SELECT 1 FROM tickets t WHERE t.engagement_id=e.engagement_id
                                 AND t.status='READY') AS ready,
                          EXISTS(SELECT 1 FROM candidates c WHERE c.engagement_id=e.engagement_id
                                 AND c.status IN ('CANDIDATE','NEEDS_VERIFICATION')) AS pending
                   FROM engagements e ORDER BY e.created_at DESC,e.engagement_id LIMIT 101"""
            ).fetchall()
        return {
            "source": "LIVE", "has_more": len(rows) > 100,
            "engagements": [{
                "engagement_id": row["engagement_id"],
                "created_at": _iso(row["created_at"]),
                "run_status": ("STOPPED" if row["stop_reason"] else
                               "RUNNING" if row["active"] else
                               "READY" if row["ready"] else
                               "AWAITING_VERIFICATION" if row["pending"] else "DRAINED"),
            } for row in rows[:100]],
        }

    def snapshot(self, engagement_id: str) -> dict[str, object]:
        engagement_id = _id(engagement_id)
        store = PostgresStore(self.dsn, engagement_id, self.schema)
        with self._read_tx() as conn:
            engagement = conn.execute(
                "SELECT policy FROM engagements WHERE engagement_id=%s", (engagement_id,),
            ).fetchone()
            if engagement is None:
                raise KeyError("Engagement not found")
            base = public_payload(PostgresDashboardSource(store)._snapshot_in_transaction(conn))
            latest = conn.execute(
                """SELECT coalesce(max(event_id),0) AS seq FROM events
                   WHERE engagement_id=%s""", (engagement_id,),
            ).fetchone()
            ticket_rows = conn.execute(
                """SELECT ticket_id,payload,status,attempt,request_budget,
                          requests_reserved,lease_owner FROM tickets
                   WHERE engagement_id=%s ORDER BY updated_at DESC,ticket_id LIMIT 101""",
                (engagement_id,),
            ).fetchall()
            candidate_rows = conn.execute(
                """SELECT candidate_id,ticket_id,status,owner_persona,attacker_persona,
                          baseline_artifacts,proof_artifacts,control_artifacts FROM candidates
                   WHERE engagement_id=%s ORDER BY updated_at DESC,candidate_id LIMIT 51""",
                (engagement_id,),
            ).fetchall()
            policy = engagement["policy"]
            version, digest = _policy_identity(policy)
            tickets = []
            for row in ticket_rows[:100]:
                payload = row["payload"]
                prerequisites = payload.get("prerequisites") or []
                tickets.append({
                    "ticket_id": row["ticket_id"], "status": row["status"],
                    "persona": str(payload.get("persona", ""))[:80],
                    "target_label": _surface(payload.get("target_url")),
                    "attempt": row["attempt"],
                    "request_budget": row["request_budget"],
                    "requests_reserved": row["requests_reserved"],
                    "prerequisites": [_id(item) for item in prerequisites[:32]
                                      if isinstance(item, str) and _ID.fullmatch(item)],
                    "worker_id": ("worker-" + hashlib.sha256(
                        row["lease_owner"].encode()).hexdigest()[:12]
                        if row["lease_owner"] else ""),
                })
            candidates = [{
                "candidate_id": row["candidate_id"], "ticket_id": row["ticket_id"],
                "status": row["status"], "owner_persona": row["owner_persona"],
                "attacker_persona": row["attacker_persona"],
                "baseline_artifacts": _refs(row["baseline_artifacts"]),
                "proof_artifacts": _refs(row["proof_artifacts"]),
                "control_artifacts": _refs(row["control_artifacts"]),
            } for row in candidate_rows[:50]]
            return {
                "source": "LIVE", "engagement_id": engagement_id,
                "snapshot_seq": latest["seq"], "generated_at": _iso(datetime.now(timezone.utc)),
                "policy_version": version, "policy_sha256": digest,
                "scope_origins": [_safe_origin(item) for item in policy.get("allowed_origins", [])],
                "window_ends_at": policy.get("ends_at"),
                "run_status": base["run_status"],
                "coverage_status": base["coverage_status"],
                "counts": base["counts"], "budget": base["budget"],
                "tickets": tickets, "candidates": candidates,
                "has_more_tickets": len(ticket_rows) > 100,
                "has_more_candidates": len(candidate_rows) > 50,
                "last_event_at": base["updated_at"],
            }

    def events(self, engagement_id: str, *, after: int = 0,
               limit: int = 100) -> dict[str, object]:
        engagement_id = _id(engagement_id)
        if (isinstance(after, bool) or not isinstance(after, int) or after < 0
                or isinstance(limit, bool) or not isinstance(limit, int)
                or not 1 <= limit <= 100):
            raise ValueError("Invalid event cursor or limit")
        with self._read_tx() as conn:
            if conn.execute("SELECT 1 FROM engagements WHERE engagement_id=%s",
                            (engagement_id,)).fetchone() is None:
                raise KeyError("Engagement not found")
            latest = conn.execute(
                "SELECT coalesce(max(event_id),0) AS seq FROM events WHERE engagement_id=%s",
                (engagement_id,),
            ).fetchone()["seq"]
            rows = conn.execute(
                """SELECT event_id,occurred_at,event_type,ticket_id,
                          payload->>'status' AS status,payload->>'verdict' AS verdict,
                          payload->>'reason' AS reason,
                          payload->>'opportunity_id' AS opportunity_id,
                          payload->>'state' AS decision_state,
                          payload->>'reason_code' AS decision_reason_code,
                          payload->>'source_artifact_id' AS source_artifact_id,
                          payload->>'source_event_id' AS source_event_id,
                          payload->>'policy_version' AS decision_policy_version,
                          payload->>'policy_sha256' AS decision_policy_sha256
                   FROM events WHERE engagement_id=%s AND event_id>%s
                   ORDER BY event_id LIMIT %s""",
                (engagement_id, after, limit),
            ).fetchall()
        events = []
        for row in rows:
            kind = row["event_type"] if row["event_type"] in _EVENT_KINDS else "OTHER_EVENT"
            status = row["status"] or row["verdict"]
            item = {
                "event_id": row["event_id"], "occurred_at": _iso(row["occurred_at"]),
                "kind": kind, "ticket_id": row["ticket_id"],
                "status": status if status in _EVENT_STATUS else None,
                "reason_code": _reason_code(kind, row["reason"]),
            }
            if kind == "CONTROLLER_DECISION":
                try:
                    source_seq = int(row["source_event_id"])
                except (TypeError, ValueError):
                    source_seq = -1
                if (isinstance(row["opportunity_id"], str)
                        and _DIGEST.fullmatch(row["opportunity_id"])
                        and row["decision_state"] in DECISION_STATES
                        and row["decision_reason_code"] in DECISION_REASON_CODES
                        and (row["source_artifact_id"] is None
                             or _DIGEST.fullmatch(row["source_artifact_id"]))
                        and source_seq >= 0
                        and row["decision_policy_version"] == POLICY_IDENTITY_VERSION
                        and isinstance(row["decision_policy_sha256"], str)
                        and _DIGEST.fullmatch(row["decision_policy_sha256"])):
                    item["decision"] = {
                        "opportunity_id": row["opportunity_id"],
                        "state": row["decision_state"],
                        "reason_code": row["decision_reason_code"],
                        "source_artifact_id": row["source_artifact_id"],
                        "source_event_id": source_seq,
                        "policy_version": row["decision_policy_version"],
                        "policy_sha256": row["decision_policy_sha256"],
                    }
            elif kind == "CONTROLLER_DECISION_LIMIT":
                item["reason_code"] = "DECISION_JOURNAL_LIMIT"
            events.append(item)
        return {
            "source": "LIVE", "after": after,
            "next_seq": rows[-1]["event_id"] if rows else after,
            "snapshot_seq": latest, "events": events,
        }


def create_live_console_server(
    source: LiveConsoleSource, tokens: OperatorTokens, *, host: str = "127.0.0.1",
    port: int = 0, static_root: str | Path | None = None,
) -> ThreadingHTTPServer:
    """Serve the projection on loopback; caller owns shutdown and TLS ingress."""

    if not ipaddress.ip_address(host).is_loopback:
        raise ValueError("Live console API must bind to loopback")
    raw_root = Path(static_root) if static_root is not None else None
    if raw_root is not None and (not raw_root.is_dir() or raw_root.is_symlink()):
        raise ValueError("Static UI root must be a real directory")
    root = raw_root.resolve() if raw_root is not None else None

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            local = f"http://{self.server.server_address[0]}:{self.server.server_port}"
            hosts = self.headers.get_all("Host", [])
            origins = self.headers.get_all("Origin", [])
            if (hosts != [local.removeprefix("http://")]
                    or origins not in ([], [local])):
                self._send_json(403, {"error": "origin_denied"})
                return
            parsed = urlsplit(self.path)
            if not parsed.path.startswith("/api/"):
                self._static(parsed.path)
                return
            headers = self.headers.get_all("Authorization", [])
            if len(headers) != 1 or tokens.role(headers[0]) is None:
                self._send_json(401, {"error": "operator_auth_required"})
                return
            try:
                segments = [unquote(part) for part in parsed.path.strip("/").split("/")]
                if segments[:3] != ["api", "v1", "engagements"]:
                    raise KeyError("Unknown API route")
                if len(segments) == 3:
                    data = source.engagements()
                elif len(segments) == 5 and segments[4] == "snapshot":
                    data = source.snapshot(segments[3])
                elif len(segments) == 5 and segments[4] == "events":
                    query = parse_qs(parsed.query, strict_parsing=True)
                    if set(query) - {"after", "limit"} or any(len(v) != 1 for v in query.values()):
                        raise ValueError("Invalid event query")
                    after = int(query.get("after", ["0"])[0])
                    limit = int(query.get("limit", ["100"])[0])
                    if after < 0 or not 1 <= limit <= 100:
                        raise ValueError("Invalid event cursor or limit")
                    data = source.events(
                        segments[3], after=after, limit=limit,
                    )
                else:
                    raise KeyError("Unknown API route")
            except (ValueError, OverflowError):
                self._send_json(400, {"error": "invalid_request"})
                return
            except KeyError:
                self._send_json(404, {"error": "not_found"})
                return
            except Exception:
                self._send_json(503, {"error": "projection_unavailable"})
                return
            self._send_json(200, data)

        def _static(self, path: str) -> None:
            if root is None:
                self._send_json(404, {"error": "not_found"})
                return
            relative = "index.html" if path == "/" else path.lstrip("/")
            if not (relative == "index.html" or relative.startswith("assets/")):
                self._send_json(404, {"error": "not_found"})
                return
            candidate = root / relative
            if (candidate.is_symlink() or not candidate.is_file()
                    or not candidate.resolve().is_relative_to(root)):
                self._send_json(404, {"error": "not_found"})
                return
            content_type = mimetypes.guess_type(candidate.name)[0] or "application/octet-stream"
            if content_type.startswith("text/") or content_type == "text/javascript":
                content_type += "; charset=utf-8"
            body = candidate.read_bytes()
            self.send_response(200)
            self._headers(content_type, len(body))
            self.end_headers()
            self.wfile.write(body)

        def _send_json(self, status: int, data: Mapping[str, object]) -> None:
            body = json.dumps(data, sort_keys=True, separators=(",", ":")).encode()
            self.send_response(status)
            self._headers("application/json; charset=utf-8", len(body))
            if status == 401:
                self.send_header("WWW-Authenticate", "Bearer")
            self.end_headers()
            self.wfile.write(body)

        def _headers(self, content_type: str, length: int) -> None:
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(length))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("Content-Security-Policy",
                             "default-src 'none'; script-src 'self'; style-src 'self'; "
                             "connect-src 'self'; img-src 'self' data:; font-src 'self'")

        def log_message(self, _format: str, *args: object) -> None:
            pass

    return ThreadingHTTPServer((host, port), Handler)
