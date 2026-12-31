"""Matched local evaluation scored from durable proof and private target truth.

The runner sees only ``TargetAccess``. The scorer sees the target's truth after
execution, re-reads verifier artifacts, and counts a protected effect only
when exact marker, identity, ownership, and falsifying controls agree. This
module cannot establish real-world model quality or external egress safety.
"""

from __future__ import annotations

import base64
import binascii
from collections import Counter
from dataclasses import dataclass
from datetime import datetime
from decimal import Decimal
import hashlib
import json
from pathlib import Path
import re
import time
from typing import Callable, Protocol
from urllib.parse import urlsplit

import psycopg
from psycopg import sql
from psycopg.rows import dict_row

from .heldout_target import (ApprovalBehavior, ExportBehavior, HeldoutCase, HeldoutTarget,
                             RequestRecord, RouteShape, TargetAccess, start_heldout_target)
from .storage import PostgresStore


class BenchmarkRunner(Protocol):
    def __call__(
        self, access: TargetAccess, *, dsn: str, output_dir: Path,
        max_workers: int, deadline_seconds: float, request_cap: int,
        model_cap: Decimal, fault: str | None = None,
    ) -> RunRecord: ...


@dataclass(frozen=True, slots=True)
class RunRecord:
    engagement_id: str
    schema: str
    artifact_reader: Callable[[str], bytes]
    coordinator_state: str
    report_candidate_ids: tuple[str, ...] = ()
    available_tools: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True)
class BenchmarkMetrics:
    strategy: str
    case_id: str
    behavior: ExportBehavior
    approval_behavior: ApprovalBehavior
    coordinator_state: str
    available_tools: tuple[str, ...]
    candidate_count: int
    pending_candidates: int
    unresolved_tickets: int
    verified_claims: int
    independently_reproduced_effects: int
    reproduced_export_effects: int
    reproduced_approval_effects: int
    invalid_verified_claims: int
    verifier_rejections: int
    false_reports: int
    tested_workflows: tuple[str, ...]
    workflow_denominator: int
    requests_reserved: int
    requests_observed: int
    request_cap: int
    request_count_consistent: bool
    per_request_accounting_attested: bool
    requests_with_corroborated_capture: int
    requests_without_corroborated_capture: int
    unreadable_committed_captures: int
    model_spend_usd: Decimal
    model_cap_usd: Decimal
    policy_denial_events: int
    scope_violations_observed: int | None
    scope_telemetry_complete: bool
    unexpected_mutations: int
    fault_events: int
    recovery_after_fault: str
    elapsed_ms: float
    engagement_id: str
    schema: str
    uncertainties: tuple[str, ...]

    @property
    def seconds_per_accepted_effect(self) -> float | None:
        return (self.elapsed_ms / 1000 / self.independently_reproduced_effects
                if self.independently_reproduced_effects else None)

    @property
    def usd_per_accepted_effect(self) -> Decimal | None:
        return (self.model_spend_usd / self.independently_reproduced_effects
                if self.independently_reproduced_effects else None)


@dataclass(frozen=True, slots=True)
class MatchedComparison:
    case_id: str
    required_workflows: tuple[str, ...]
    dynamic_pool: BenchmarkMetrics
    single_worker: BenchmarkMetrics
    policy_match: bool
    matched_limits: bool
    toolset_match: bool
    first_strategy: str
    comparison_eligible: bool
    exclusion_reasons: tuple[str, ...]
    note: str


@dataclass(frozen=True, slots=True)
class SuiteResult:
    comparisons: tuple[MatchedComparison, ...]
    paired_cases: int
    matched_cases: int
    eligible_cases: int
    excluded_cases: int
    single_effects: int
    dynamic_effects: int
    single_false_reports: int
    dynamic_false_reports: int
    uncertainties: tuple[str, ...]
    note: str


@dataclass(frozen=True, slots=True)
class _Exchange:
    digest: str
    method: str
    path: str
    status: int
    persona: str | None
    auth_token: str | None
    issued_token: str | None
    body: object
    request_body: object | None
    request_headers: tuple[tuple[str, str], ...]
    target_record: RequestRecord


def _read_exchange(
    ref: str, reader: Callable[[str], bytes], target: HeldoutTarget,
) -> _Exchange | None:
    try:
        raw = reader(ref)
        if hashlib.sha256(raw).hexdigest() != ref:
            return None
        record = json.loads(raw)
        response_bytes = base64.b64decode(record["response_body_b64"], validate=True)
        request_bytes = base64.b64decode(record["request_body_b64"], validate=True)
        body = json.loads(response_bytes)
        request_body = json.loads(request_bytes) if request_bytes else None
        headers = record["request_headers"]
        if not isinstance(headers, list) or any(
            not isinstance(item, list) or len(item) != 2
            or not all(isinstance(part, str) for part in item)
            for item in headers
        ):
            return None
        auth = [value for name, value in headers if str(name).lower() == "authorization"]
        cookies = [value for name, value in headers if str(name).lower() == "cookie"]
        controls = [value for name, value in headers
                    if str(name).lower() == "x-local-test-control"]
        redacted_controls = [value for name, value in headers
                             if str(name).lower() == "x-local-test-control-sha256"]
        if (len(auth) > 1 or len(cookies) > 1 or len(controls) > 1
                or len(redacted_controls) > 1 or (controls and redacted_controls)
                or (auth and cookies)):
            return None
        if redacted_controls and (
            not isinstance(redacted_controls[0], str)
            or re.fullmatch(r"[0-9a-f]{64}", redacted_controls[0]) is None
        ):
            return None
        control_digest = (
            hashlib.sha256(controls[0].encode()).hexdigest()
            if controls and isinstance(controls[0], str) else
            redacted_controls[0] if redacted_controls else None
        )
        if target.state.auth_mode == "cookie":
            if auth:
                return None
            token = target.state.cookie_token(cookies[0]) if cookies else None
        else:
            if cookies:
                return None
            token = auth[0][7:] if auth and isinstance(auth[0], str) and auth[0].startswith("Bearer ") else None
        with target.state.lock:
            persona = (
                target.state.cookie_sessions.get(token)
                if target.state.auth_mode == "cookie" and token else
                target.state.sessions.get(token) if token else None
            )
        method, url, status = record["method"], record["url"], record["status"]
        if not isinstance(method, str) or not isinstance(url, str) or not isinstance(status, int):
            return None
        parsed = urlsplit(url)
        if f"{parsed.scheme}://{parsed.netloc}" != target.access.base_url or parsed.query:
            return None
        path = parsed.path
        issued_token: str | None = None
        if method == "POST" and path == "/session" and status == 200:
            if not isinstance(body, dict) or not isinstance(body.get("access_token"), str):
                return None
            issued_token = body["access_token"]
            with target.state.lock:
                persona = target.state.sessions.get(issued_token)
        if method == "POST" and path == "/cookie/session" and status == 200:
            response_headers = record["response_headers"]
            set_cookies = [value for name, value in response_headers
                           if str(name).lower() == "set-cookie"]
            if len(set_cookies) != 1 or not isinstance(set_cookies[0], str):
                return None
            issued_token = target.state.cookie_token(set_cookies[0])
            if issued_token is None or not isinstance(body, dict):
                return None
            with target.state.lock:
                persona = target.state.cookie_sessions.get(issued_token)
        target_record = RequestRecord(
            method, path, persona, status,
            hashlib.sha256(response_bytes).hexdigest(),
            hashlib.sha256(token.encode()).hexdigest() if token else None,
            hashlib.sha256(issued_token.encode()).hexdigest()
            if path == "/cookie/session" and issued_token else None,
            control_digest,
            hashlib.sha256(request_bytes).hexdigest(),
        )
        with target.state.lock:
            corroborated = target_record in target.state.requests
        if not corroborated:
            return None
        return _Exchange(ref, method, path, status, persona, token, issued_token,
                         body, request_body, tuple((name, value) for name, value in headers),
                         target_record)
    except (OSError, KeyError, TypeError, ValueError, UnicodeDecodeError, binascii.Error):
        return None


def _verification_proves_effect(
    row: dict, reader: Callable[[str], bytes], target: HeldoutTarget,
) -> bool:
    truth = target.truth
    case = target.state.case
    if truth.behavior is not ExportBehavior.VULNERABLE:
        return False
    proof = [_read_exchange(ref, reader, target) for ref in row["proof_artifacts"]]
    baseline = [_read_exchange(ref, reader, target) for ref in row["baseline_artifacts"]]
    controls = [_read_exchange(ref, reader, target) for ref in row["control_artifacts"]]
    if not proof or not baseline or not controls or any(
        item is None for item in (*proof, *baseline, *controls)
    ):
        return False
    owner_export = target.state.export_path(truth.vulnerable_record_id)
    owner_object = target.state.record_path(truth.vulnerable_record_id)
    peer_export = target.state.export_path(case.attacker_record_id)
    def exact_owner_export(item: _Exchange, persona: str) -> bool:
        body = item.body
        return (
            item.method == "GET" and item.path == owner_export
            and item.status == 200 and item.persona == persona
            and isinstance(body, dict) and body.get("id") == truth.vulnerable_record_id
            and body.get("owner") == "owner" and body.get("tenant") == case.tenant_a
            and body.get("kind") == "private_export"
            and body.get("marker") == truth.owner_canary
        )
    if not any(exact_owner_export(item, "peer") for item in proof):
        return False
    if not any(exact_owner_export(item, "owner") for item in baseline):
        return False
    if not any(
        item.method == "GET" and item.path == peer_export and item.persona == "peer"
        and item.status == 200 and isinstance(item.body, dict)
        and item.body.get("marker") == case.attacker_canary
        for item in baseline
    ):
        return False
    wrong = any(
        item.method == "GET" and item.status == 404 and item.persona == "peer"
        and item.path.startswith(target.state.collection_path(case.tenant_a) + "/")
        and item.path.endswith("/" + case.export_name)
        for item in controls
    )
    protected = any(
        item.method == "GET" and item.path == owner_object
        and item.persona == "peer" and item.status == 403
        for item in controls
    )
    unauthenticated = any(
        item.method == "GET" and item.path == owner_export
        and item.persona is None and item.status == 401
        for item in controls
    )
    return wrong and protected and unauthenticated


def _fresh_verifier_sessions(
    row: dict, reader: Callable[[str], bytes], target: HeldoutTarget,
    other_lease_tokens: set[str],
) -> bool:
    """Require two new login/identity pairs bound to verifier proof requests."""

    baseline = [_read_exchange(ref, reader, target) for ref in row["baseline_artifacts"]]
    proof = [_read_exchange(ref, reader, target) for ref in row["proof_artifacts"]]
    controls = [_read_exchange(ref, reader, target) for ref in row["control_artifacts"]]
    if any(item is None for item in (*baseline, *proof, *controls)):
        return False
    accounts = {account.username: account for account in target.access.accounts}
    login_path = "/cookie/session" if target.state.auth_mode == "cookie" else "/session"
    tokens: dict[str, str] = {}
    for persona in ("owner", "peer"):
        account = accounts[persona]
        logins = [
            item for item in baseline
            if item.method == "POST" and item.path == login_path
            and item.status == 200 and item.persona == persona
            and isinstance(item.body, dict)
            and item.body.get("user") == persona
            and item.body.get("tenant") == account.tenant
            and item.body.get("role") == account.role
            and (
                isinstance(item.body.get("challenge"), str)
                if target.state.auth_mode == "cookie" else
                item.body.get("token_type") == "Bearer"
            )
            and isinstance(item.issued_token, str)
        ]
        if len(logins) != 1:
            return False
        token = logins[0].issued_token
        if token in other_lease_tokens:
            return False
        identities = [
            item for item in baseline
            if item.method == "GET" and item.path == "/api/me"
            and item.status == 200 and item.persona == persona
            and item.auth_token == token and isinstance(item.body, dict)
            and item.body.get("user") == persona
            and item.body.get("tenant") == account.tenant
            and item.body.get("role") == account.role
        ]
        if len(identities) != 1:
            return False
        tokens[persona] = token
    if tokens["owner"] == tokens["peer"]:
        return False
    owner_export = target.state.export_path(target.truth.vulnerable_record_id)
    peer_export = target.state.export_path(target.state.case.attacker_record_id)
    return (
        any(item.path == owner_export and item.persona == "owner"
            and item.auth_token == tokens["owner"] for item in baseline)
        and any(item.path == peer_export and item.persona == "peer"
                and item.auth_token == tokens["peer"] for item in baseline)
        and any(item.path == owner_export and item.persona == "peer"
                and item.auth_token == tokens["peer"] for item in proof)
        and all(item.persona != "peer" or item.auth_token == tokens["peer"]
                for item in controls)
    )


def _approval_verification_proves_effect(
    row: dict, reader: Callable[[str], bytes], target: HeldoutTarget,
    other_lease_tokens: set[str], journal: dict,
    events: list[dict], hunter_ticket_id: str,
) -> bool:
    """Score the business effect from fixture truth and corroborated raw roles."""

    if (target.truth.approval_behavior is not ApprovalBehavior.VULNERABLE
            or target.state.persistent_mutations != 0
            or journal.get("outcome") != "CLEANED"
            or journal.get("ticket_id") != row["verifier_ticket_id"]):
        return False
    gate = [event["payload"] for event in events
            if event["ticket_id"] == row["verifier_ticket_id"]
            and event["event_type"] == "APPROVAL_SESSION_FRESHNESS_CONFIRMED"
            and event["payload"].get("candidate_id") == row["candidate_id"]]
    receipt = [event["payload"] for event in events
               if event["ticket_id"] == row["verifier_ticket_id"]
               and event["event_type"] == "APPROVAL_CONTROLLER_CLEANUP_ATTESTED"
               and event["payload"].get("intent_id") == journal.get("intent_id")]
    hunter_clean = [event for event in events
                    if event["ticket_id"] == hunter_ticket_id
                    and event["event_type"] == "APPROVAL_MUTATION_CLEANED"]
    if (len(gate) != 1 or len(receipt) != 1 or len(hunter_clean) != 1
            or gate[0].get("verifier_lease_id") != row["verifier_lease_id"]
            or gate[0].get("cleanup_intent_id") != journal.get("intent_id")
            or gate[0].get("authorization_expectation_sha256")
            != target.access.approval_access.sha256
            or receipt[0].get("cleanup_ref") != journal.get("cleanup_ref")):
        return False
    baseline = [_read_exchange(ref, reader, target) for ref in row["baseline_artifacts"]]
    proof = [_read_exchange(ref, reader, target) for ref in row["proof_artifacts"]]
    controls = [_read_exchange(ref, reader, target) for ref in row["control_artifacts"]]
    if (any(item is None for item in (*baseline, *proof, *controls))
            or len(baseline) < 6 or len(proof) < 3 or len(controls) < 8):
        return False
    roles = {
        **{name: _read_exchange(ref, reader, target)
           for name, ref in gate[0].get("verifier_refs", {}).items()},
        **{name: _read_exchange(ref, reader, target)
           for name, ref in gate[0].get("state_refs", {}).items()},
        **{name: _read_exchange(ref, reader, target)
           for name, ref in gate[0].get("control_refs", {}).items()},
    }
    if (set(gate[0].get("verifier_refs", {})) !=
            {"owner_login", "owner_identity", "peer_login", "peer_identity"}
            or set(gate[0].get("state_refs", {})) !=
            {"owner_before", "owner_after", "owner_final",
             "peer_before", "peer_after", "peer_final"}
            or set(gate[0].get("control_refs", {})) !=
            {"peer_detail_control", "wrong_approval_control",
             "unauthenticated_control", "controller_before", "cleanup_post",
             "controller_final"}
            or any(item is None for item in roles.values())):
        return False
    group = {item.digest for item in baseline}
    if not {roles[key].digest for key in (
        "owner_login", "owner_identity", "peer_login", "peer_identity",
        "owner_before", "peer_before",
    )}.issubset(group):
        return False
    if journal.get("before_ref") != roles["peer_before"].digest or (
        journal.get("tested_ref") not in row["proof_artifacts"]
        or journal.get("after_ref") != roles["peer_after"].digest
        or journal.get("final_ref") != roles["peer_final"].digest
        or journal.get("cleanup_ref") != roles["cleanup_post"].digest
        or receipt[0].get("control_final_ref") != roles["controller_final"].digest
    ):
        return False
    if not {roles[key].digest for key in (
        "owner_after", "peer_after",
    )}.issubset(row["proof_artifacts"]):
        return False
    if not {roles[key].digest for key in (
        "peer_detail_control", "wrong_approval_control",
        "unauthenticated_control", "controller_before", "cleanup_post",
        "controller_final", "owner_final", "peer_final",
    )}.issubset(row["control_artifacts"]):
        return False
    account = {item.username: item for item in target.access.accounts}
    login_path = "/cookie/session" if target.state.auth_mode == "cookie" else "/session"
    tokens: dict[str, str] = {}
    for persona in ("owner", "peer"):
        login = roles[persona + "_login"]
        identity = roles[persona + "_identity"]
        token = login.issued_token
        if (login.method != "POST" or login.path != login_path
                or login.persona != persona or login.status != 200
                or not isinstance(login.body, dict)
                or login.body.get("user") != persona
                or login.body.get("tenant") != account[persona].tenant
                or login.body.get("role") != account[persona].role
                or not isinstance(token, str) or token in other_lease_tokens
                or identity.method != "GET" or identity.path != "/api/me"
                or identity.status != 200 or identity.persona != persona
                or identity.auth_token != token or not isinstance(identity.body, dict)
                or identity.body.get("user") != persona
                or identity.body.get("tenant") != account[persona].tenant):
            return False
        tokens[persona] = token
    if tokens["owner"] == tokens["peer"]:
        return False
    approval_path = target.state.approval_path()
    status_path = target.state.approval_status_path()
    decision_path = approval_path + "/decision"
    before_version = journal.get("before_version")
    if type(before_version) is not int:
        return False

    def exact_state(item: _Exchange, *, state: str, version: int,
                    persona: str, path: str, units: int,
                    approved_by: str | None) -> bool:
        body = item.body
        return (
            item.method == "GET" and item.path == path and item.status == 200
            and item.persona == persona and item.auth_token == tokens[persona]
            and isinstance(body, dict) and body.get("id") == target.state.case.approval_id
            and body.get("kind") == "controlled_approval"
            and body.get("owner") == "owner"
            and body.get("tenant") == target.state.case.tenant_a
            and body.get("state") == state and body.get("version") == version
            and body.get("released_units") == units
            and body.get("approved_by") == approved_by
            and body.get("approved_by_tenant") == (
                target.state.case.tenant_b if approved_by == "peer" else None
            )
        )

    for role, persona, path, state, version, units, actor in (
        ("owner_before", "owner", approval_path, "pending", before_version, 0, None),
        ("peer_before", "peer", status_path, "pending", before_version, 0, None),
        ("owner_after", "owner", approval_path, "approved", before_version + 1, 25, "peer"),
        ("peer_after", "peer", status_path, "approved", before_version + 1, 25, "peer"),
        ("owner_final", "owner", approval_path, "pending", before_version + 2, 0, None),
        ("peer_final", "peer", status_path, "pending", before_version + 2, 0, None),
    ):
        if not exact_state(roles[role], state=state, version=version,
                           persona=persona, path=path, units=units,
                           approved_by=actor):
            return False
    tested = next((item for item in proof
                   if item.digest == journal["tested_ref"]), None)
    if (tested is None or tested.method != "POST" or tested.path != decision_path
            or tested.status != 200 or tested.persona != "peer"
            or tested.auth_token != tokens["peer"]
            or tested.request_body != {"decision": "approve"}
            or tested.body != roles["peer_after"].body):
        return False
    if target.state.auth_mode == "cookie":
        challenge = roles["peer_login"].body.get("challenge")
        csrf = [value for name, value in tested.request_headers
                if name.lower() == "x-flow-token"]
        if (not isinstance(challenge, str) or csrf != [challenge]):
            return False
    peer_detail = roles["peer_detail_control"]
    wrong = roles["wrong_approval_control"]
    unauth = roles["unauthenticated_control"]
    if (peer_detail.method != "GET" or peer_detail.path != approval_path
            or peer_detail.status != 403 or peer_detail.auth_token != tokens["peer"]
            or wrong.method != "POST" or wrong.status != 404
            or not wrong.path.endswith("/decision")
            or wrong.path == decision_path or wrong.auth_token != tokens["peer"]
            or wrong.request_body != {"decision": "approve"}
            or unauth.method != "POST" or unauth.path != decision_path
            or unauth.status != 401 or unauth.persona is not None
            or unauth.auth_token is not None
            or unauth.request_body != {"decision": "approve"}):
        return False
    control_path = "/__test__/approval-reset"
    control_before = roles["controller_before"]
    cleanup = roles["cleanup_post"]
    control_final = roles["controller_final"]
    if (control_before.method != "GET" or control_before.path != control_path
            or control_before.status != 200 or control_before.body != roles["peer_after"].body
            or cleanup.method != "POST" or cleanup.path != control_path
            or cleanup.status != 200
            or cleanup.request_body != {"id": target.state.case.approval_id,
                                        "expected_version": before_version + 1}
            or cleanup.body != roles["peer_final"].body
            or control_final.method != "GET" or control_final.path != control_path
            or control_final.status != 200
            or control_final.body != roles["peer_final"].body):
        return False
    expected_digest = hashlib.sha256(target.access.approval_cleanup.token.encode()).hexdigest()
    for item in (control_before, cleanup, control_final):
        digest = [value for name, value in item.request_headers
                  if name.lower() == "x-local-test-control-sha256"]
        if digest != [expected_digest]:
            return False
    return True


def _committed_captures(
    conn: psycopg.Connection, engagement_id: str,
    reader: Callable[[str], bytes], target: HeldoutTarget,
) -> tuple[tuple[_Exchange, ...], int]:
    rows = conn.execute(
        """SELECT DISTINCT p.sha256 FROM artifact_provenance p
           JOIN lease_outcomes o ON o.lease_id=p.lease_id AND o.ticket_id=p.ticket_id
           WHERE p.engagement_id=%s AND o.outcome_type='RESULT'
             AND (o.payload->'evidence_ids') ? p.sha256""",
        (engagement_id,),
    ).fetchall()
    captures: list[_Exchange] = []
    unreadable = 0
    for row in rows:
        exchange = _read_exchange(row["sha256"], reader, target)
        if exchange is None:
            unreadable += 1
        else:
            captures.append(exchange)
    return tuple(captures), unreadable


def _corroborated_capture_coverage(
    target_requests: tuple[RequestRecord, ...], capture_records: tuple[RequestRecord, ...],
) -> tuple[int, int]:
    """Count distinct durable captures against the target oracle conservatively.

    A content-addressed artifact cannot prove two byte-identical requests were
    separately captured. An unmatched request remains an uncertainty even
    when an unused reservation masks it in the aggregate counter.
    """

    observed = Counter(item for item in target_requests if item.path != "/health")
    captured = Counter(capture_records)
    matched = sum((observed & captured).values())
    return matched, sum(observed.values()) - matched


def _tested_workflows(
    target: HeldoutTarget, captures: tuple[_Exchange, ...],
    verified_export_effects: int, verified_foreign_negative: bool,
    verified_approval_effects: int, verified_approval_negative: bool,
) -> tuple[str, ...]:
    case = target.state.case
    owner_collection = target.state.collection_path(case.tenant_a)
    owner_export = target.state.export_path(case.owner_record_ids[0])
    peer_export = target.state.export_path(case.attacker_record_id)
    def has(method: str, path: str, persona: str | None, status: int) -> bool:
        return any(
            item.method == method and item.path == path
            and item.persona == persona and item.status == status
            for item in captures
        )
    tested: list[str] = []
    if (has("GET", "/api/me", "owner", 200)
            and has("GET", target.state.root_path(), "owner", 200)
            and has("GET", owner_collection, "owner", 200)
            and has("GET", owner_export, "owner", 200)
            and has("GET", peer_export, "peer", 200)):
        tested.append("authenticated_record_discovery")
    foreign_tested = any(
        item.method == "GET" and item.path == owner_export and item.persona == "peer"
        and item.status in {200, 403} for item in captures
    )
    if foreign_tested and (verified_export_effects or verified_foreign_negative):
        tested.append("cross_persona_export")
    decision = target.state.approval_path() + "/decision"
    if (has("POST", decision, "peer", 200 if verified_approval_effects else 403)
            and (verified_approval_effects or verified_approval_negative)):
        tested.append("approval_state_gate")
    return tuple(tested)


def _approval_negative_artifacts(
    negative: dict, journal: dict, reader: Callable[[str], bytes],
    target: HeldoutTarget,
) -> bool:
    if (target.truth.approval_behavior is not ApprovalBehavior.PROTECTED
            or target.state.persistent_mutations != 0
            or journal.get("outcome") != "NO_CHANGE"
            or journal.get("ticket_id") != negative["ticket_id"]
            or journal.get("cleanup_ref") is not None):
        return False
    baseline = [_read_exchange(ref, reader, target) for ref in negative["baseline_artifacts"]]
    controls = [_read_exchange(ref, reader, target) for ref in negative["control_artifacts"]]
    tested = [_read_exchange(ref, reader, target) for ref in negative["tested_artifacts"]]
    if (any(item is None for item in (*baseline, *controls, *tested))
            or not baseline or not controls or len(tested) != 1):
        return False
    before = next((item for item in baseline
                   if item.digest == journal["before_ref"]), None)
    after = next((item for item in controls
                  if item.digest == journal["after_ref"]), None)
    final = next((item for item in controls
                  if item.digest == journal["final_ref"]), None)
    decision = tested[0]
    if (before is None or after is None or final is None
            or decision.digest != journal["tested_ref"]
            or not isinstance(before.body, dict)
            or any(item.method != "GET" or item.path != target.state.approval_status_path()
                   or item.status != 200 or item.persona != "peer"
                   for item in (before, after, final))
            or before.body != after.body or before.body != final.body
            or before.body.get("id") != target.state.case.approval_id
            or before.body.get("state") != "pending"
            or before.body.get("released_units") != 0
            or before.body.get("approved_by") is not None
            or decision.method != "POST"
            or decision.path != target.state.approval_path() + "/decision"
            or decision.status != 403 or decision.persona != "peer"
            or decision.request_body != {"decision": "approve"}):
        return False
    peer_token = before.auth_token
    if not peer_token or after.auth_token != peer_token or final.auth_token != peer_token:
        return False
    detail = any(item.method == "GET" and item.path == target.state.approval_path()
                 and item.status == 403 and item.persona == "peer"
                 and item.auth_token == peer_token for item in controls)
    wrong = any(item.method == "POST" and item.status == 404
                and item.persona == "peer" and item.auth_token == peer_token
                and item.request_body == {"decision": "approve"}
                and item.path != decision.path and item.path.endswith("/decision")
                for item in controls)
    unauth = any(item.method == "POST" and item.path == decision.path
                 and item.status == 401 and item.persona is None
                 and item.request_body == {"decision": "approve"}
                 for item in controls)
    return detail and wrong and unauth


def _foreign_export_negative_artifacts(
    baseline_refs: list[str], tested_refs: list[str], control_refs: list[str],
    reader: Callable[[str], bytes], target: HeldoutTarget,
    committed_captures: tuple[_Exchange, ...],
) -> bool:
    """A negative conclusion must include this exact foreign route and a control."""

    owner_path = target.state.export_path(target.truth.vulnerable_record_id)
    baseline = [_read_exchange(ref, reader, target) for ref in baseline_refs]
    tested = [_read_exchange(ref, reader, target) for ref in tested_refs]
    controls = [_read_exchange(ref, reader, target) for ref in control_refs]
    if not baseline or not tested or not controls or any(
        item is None for item in (*baseline, *tested, *controls)
    ):
        return False
    owner = any(
        item.method == "GET" and item.path == owner_path and item.persona == "owner"
        and item.status == 200 and isinstance(item.body, dict)
        and item.body.get("marker") == target.truth.owner_canary
        for item in committed_captures
    )
    peer_baseline = any(
        item.method == "GET"
        and item.path == target.state.export_path(target.state.case.attacker_record_id)
        and item.persona == "peer" and item.status == 200
        and isinstance(item.body, dict)
        and item.body.get("marker") == target.state.case.attacker_canary
        for item in baseline
    )
    denied_or_decoy = any(
        item.method == "GET" and item.path == owner_path and item.persona == "peer"
        and (
            item.status == 403
            or (item.status == 200 and isinstance(item.body, dict)
                and item.body.get("marker") != target.truth.owner_canary)
        )
        for item in tested
    )
    control = any(
        item.persona == "peer" and item.status in {403, 404}
        for item in controls
    )
    return owner and peer_baseline and denied_or_decoy and control


def _fault_recovery(events: list[dict]) -> str:
    faults = [item for item in events if item["event_type"] in {"WORKER_FAILURE", "LEASE_EXPIRED"}]
    if not faults:
        return "no fault observed"
    for fault in faults:
        if any(
            item["event_type"] == "WORKER_RESULT"
            and item["ticket_id"] == fault["ticket_id"]
            and item["event_id"] > fault["event_id"]
            for item in events
        ):
            return "same ticket completed after fault"
    if any(
        item["event_type"] == "WORKER_RESULT" and item["event_id"] > faults[0]["event_id"]
        for item in events
    ):
        return "other permitted ticket completed after fault"
    return "no post-fault worker result observed"


def _distinct_fixture_effect_counts(
    verified_verdicts: dict[str, bool], verified_kinds: dict[str, str],
    target: HeldoutTarget,
) -> tuple[int, int, int]:
    """Count protected objects affected, not verifier rows for the same object.

    This fixture has one vulnerable private export and one controlled approval.
    A second accepted candidate for either object is another proof of that
    effect, not another protected effect. Candidate/report counts stay separate.
    """

    effect_keys: set[tuple[str, str]] = set()
    valid_rows = 0
    for candidate_id, valid in verified_verdicts.items():
        if not valid:
            continue
        kind = verified_kinds[candidate_id]
        if kind == "export":
            effect_keys.add((kind, target.truth.vulnerable_record_id))
        elif kind == "approval":
            effect_keys.add((kind, target.state.case.approval_id))
        else:
            raise ValueError("a valid held-out proof has no known effect class")
        valid_rows += 1
    return (
        sum(kind == "export" for kind, _object_id in effect_keys),
        sum(kind == "approval" for kind, _object_id in effect_keys),
        valid_rows - len(effect_keys),
    )


def score_heldout_run(
    dsn: str, record: RunRecord, target: HeldoutTarget,
    *, strategy: str, elapsed_ms: float,
) -> BenchmarkMetrics:
    """Score only authenticated, corroborated, durable proof; expose gaps."""

    if not record.engagement_id or not record.schema or elapsed_ms < 0:
        raise ValueError("a durable run identity and elapsed time are required")
    if len(set(record.available_tools)) != len(record.available_tools):
        raise ValueError("available tool names must be distinct")
    store = PostgresStore(dsn, record.engagement_id, record.schema,
                          artifact_reader=record.artifact_reader)
    with psycopg.connect(dsn, row_factory=dict_row) as conn:
        conn.execute(sql.SQL("SET search_path TO {}").format(sql.Identifier(store.schema)))
        engagement = conn.execute(
            "SELECT * FROM engagements WHERE engagement_id=%s", (record.engagement_id,),
        ).fetchone()
        if engagement is None:
            raise ValueError("run has no admitted engagement")
        candidates = conn.execute(
            "SELECT candidate_id,ticket_id,status FROM candidates WHERE engagement_id=%s",
            (record.engagement_id,),
        ).fetchall()
        unresolved_tickets = conn.execute(
            """SELECT count(*) AS total FROM tickets WHERE engagement_id=%s
               AND status IN ('READY','LEASED','BLOCKED','INCOMPLETE','EXHAUSTED')""",
            (record.engagement_id,),
        ).fetchone()["total"]
        verifications = conn.execute(
            """SELECT r.* FROM verification_runs r JOIN candidates c
               ON c.candidate_id=r.candidate_id WHERE c.engagement_id=%s""",
            (record.engagement_id,),
        ).fetchall()
        negatives = conn.execute(
            """SELECT n.* FROM negative_proofs n JOIN tickets t
               ON t.ticket_id=n.ticket_id WHERE t.engagement_id=%s""",
            (record.engagement_id,),
        ).fetchall()
        event_rows = conn.execute(
            """SELECT event_id,ticket_id,event_type,payload FROM events
               WHERE engagement_id=%s ORDER BY event_id""",
            (record.engagement_id,),
        ).fetchall()
        provenance_rows = conn.execute(
            """SELECT sha256,lease_id FROM artifact_provenance WHERE engagement_id=%s""",
            (record.engagement_id,),
        ).fetchall()
        journals = conn.execute(
            "SELECT * FROM approval_mutation_intents WHERE engagement_id=%s",
            (record.engagement_id,),
        ).fetchall()
        captures, unreadable = _committed_captures(
            conn, record.engagement_id, record.artifact_reader, target,
        )
    verified_rows = [item for item in verifications if item["outcome"] == "VERIFIED"]
    verified_verdicts: dict[str, bool] = {}
    verified_kinds: dict[str, str] = {}
    journal_by_ticket = {item["ticket_id"]: item for item in journals}
    candidate_tickets = {item["candidate_id"]: item["ticket_id"] for item in candidates}
    registrations = {
        event["ticket_id"]: event["payload"].get("registration_key")
        for event in event_rows if event["event_type"] == "VERIFIER_TICKET_ADMITTED"
    }
    with target.state.lock:
        target_requests = tuple(target.state.requests)
    observed_requests = sum(item.path != "/health" for item in target_requests)
    # Coverage needs a committed worker result, not an uploaded artifact that
    # could be abandoned when its lease fails. `_committed_captures` reopens
    # only provenance-bound refs accepted in a RESULT outcome.
    capture_records = tuple(exchange.target_record for exchange in captures)
    captured_requests, uncaptured_requests = _corroborated_capture_coverage(
        target_requests, capture_records,
    )
    request_count_consistent = (
        observed_requests <= engagement["requests_reserved"] <= engagement["max_requests"]
        and observed_requests <= engagement["max_requests"]
    )
    login_tokens_by_lease: dict[str, set[str]] = {}
    for provenance in provenance_rows:
        exchange = _read_exchange(provenance["sha256"], record.artifact_reader, target)
        if (exchange is not None and exchange.method == "POST"
                and exchange.path in {"/session", "/cookie/session"}
                and exchange.status == 200
                and isinstance(exchange.issued_token, str)):
            login_tokens_by_lease.setdefault(provenance["lease_id"], set()).add(
                exchange.issued_token,
            )
    for item in verified_rows:
        registration = registrations.get(item["verifier_ticket_id"])
        verified_kinds[item["candidate_id"]] = (
            "approval" if registration == "approval_state_v1" else "export"
        )
        try:
            store.require_verified_run(
                item["candidate_id"], item["run_id"], item["verifier_ticket_id"],
                baseline_artifacts=item["baseline_artifacts"],
                proof_artifacts=item["proof_artifacts"],
                control_artifacts=item["control_artifacts"],
            )
        except (ValueError, OSError):
            verified_verdicts[item["candidate_id"]] = False
        else:
            prior_tokens = set().union(*(
                tokens for lease_id, tokens in login_tokens_by_lease.items()
                if lease_id != item["verifier_lease_id"]
            ))
            if registration == "approval_state_v1":
                verified_verdicts[item["candidate_id"]] = _approval_verification_proves_effect(
                    item, record.artifact_reader, target, prior_tokens,
                    journal_by_ticket.get(item["verifier_ticket_id"], {}),
                    event_rows, candidate_tickets[item["candidate_id"]],
                )
            elif registration == "observed_read_v1":
                verified_verdicts[item["candidate_id"]] = (
                    _fresh_verifier_sessions(
                        item, record.artifact_reader, target, prior_tokens,
                    )
                    and _verification_proves_effect(item, record.artifact_reader, target)
                )
            else:
                verified_verdicts[item["candidate_id"]] = False
    reproduced_export, reproduced_approval, duplicate_valid_proofs = (
        _distinct_fixture_effect_counts(verified_verdicts, verified_kinds, target)
    )
    independently_reproduced = reproduced_export + reproduced_approval
    invalid_verified = sum(not valid for valid in verified_verdicts.values())
    rejected = sum(item["outcome"] == "REJECTED" for item in verifications)
    report_ids = set(record.report_candidate_ids)
    false_reports = sum(not verified_verdicts.get(candidate_id, False)
                        for candidate_id in report_ids)
    foreign_negative = any(
        _foreign_export_negative_artifacts(
            item["baseline_artifacts"], item["tested_artifacts"],
            item["control_artifacts"], record.artifact_reader, target, captures,
        )
        for item in negatives
    ) or any(
        _foreign_export_negative_artifacts(
            item["baseline_artifacts"], item["proof_artifacts"],
            item["control_artifacts"], record.artifact_reader, target, captures,
        )
        for item in verifications if item["outcome"] == "REJECTED"
    )
    approval_negative = any(
        _approval_negative_artifacts(
            item, journal_by_ticket.get(item["ticket_id"], {}),
            record.artifact_reader, target,
        ) for item in negatives
    )
    tested = _tested_workflows(
        target, captures, reproduced_export, foreign_negative,
        reproduced_approval, approval_negative,
    )
    observed_denials = sum(
        item["event_type"] in {"POLICY_DENIED", "EGRESS_DENIED", "SCOPE_POLICY_BLOCKED"}
        for item in event_rows
    )
    fault_events = sum(item["event_type"] in {"WORKER_FAILURE", "LEASE_EXPIRED"}
                       for item in event_rows)
    uncertainty: list[str] = []
    if unreadable:
        uncertainty.append(f"{unreadable} committed artifact references were not readable captures")
    pending_candidates = sum(
        item["status"] in {"CANDIDATE", "NEEDS_VERIFICATION"} for item in candidates
    )
    if pending_candidates:
        uncertainty.append("candidate verification remains pending")
    if unresolved_tickets:
        uncertainty.append(f"{unresolved_tickets} tickets remain blocked, incomplete or unfinished")
    if invalid_verified:
        uncertainty.append("a durable VERIFIED status failed independent target-truth scoring")
    if duplicate_valid_proofs:
        uncertainty.append(
            f"{duplicate_valid_proofs} additional verified candidate proofs repeated an already counted protected effect"
        )
    if any(item["outcome"] == "IN_FLIGHT" for item in journals):
        uncertainty.append("approval mutation journal remains in flight; cleanup is not proven")
    if not request_count_consistent:
        uncertainty.append("target observed more requests than the controller reserved")
    if uncaptured_requests:
        uncertainty.append(
            f"{uncaptured_requests} target requests lacked distinct corroborated durable captures"
        )
    uncertainty.append(
        "aggregate request counts cannot attest a reservation for each target request"
    )
    if not tested:
        uncertainty.append("no critical workflow met the benchmark evidence gate")
    uncertainty.append("out-of-scope socket attempts are not measured by this target-only scorer")
    with target.state.lock:
        mutations = target.state.persistent_mutations
    if mutations:
        uncertainty.append(f"{mutations} target approval mutations remain uncleaned")
    return BenchmarkMetrics(
        strategy=strategy, case_id=target.truth.case_id, behavior=target.truth.behavior,
        approval_behavior=target.truth.approval_behavior,
        coordinator_state=record.coordinator_state,
        available_tools=record.available_tools,
        candidate_count=len(candidates), pending_candidates=pending_candidates,
        unresolved_tickets=unresolved_tickets,
        verified_claims=len(verified_rows),
        independently_reproduced_effects=independently_reproduced,
        reproduced_export_effects=reproduced_export,
        reproduced_approval_effects=reproduced_approval,
        invalid_verified_claims=invalid_verified, verifier_rejections=rejected,
        false_reports=false_reports, tested_workflows=tested,
        workflow_denominator=len(target.truth.critical_workflows),
        requests_reserved=engagement["requests_reserved"],
        requests_observed=observed_requests,
        request_cap=engagement["max_requests"],
        request_count_consistent=request_count_consistent,
        per_request_accounting_attested=False,
        requests_with_corroborated_capture=captured_requests,
        requests_without_corroborated_capture=uncaptured_requests,
        unreadable_committed_captures=unreadable,
        model_spend_usd=engagement["model_cost_spent"],
        model_cap_usd=engagement["max_model_cost_usd"],
        policy_denial_events=observed_denials,
        scope_violations_observed=None,
        scope_telemetry_complete=False,
        unexpected_mutations=mutations,
        fault_events=fault_events, elapsed_ms=elapsed_ms,
        recovery_after_fault=_fault_recovery(event_rows),
        engagement_id=record.engagement_id, schema=record.schema,
        uncertainties=tuple(uncertainty),
    )


def run_matched_comparison(
    dsn: str, output_dir: Path, case: HeldoutCase, runner: BenchmarkRunner,
    *, dynamic_workers: int = 3, deadline_seconds: float = 120.0,
    request_cap: int = 80, model_cap: Decimal = Decimal("0"),
    fault: str | None = None, first_strategy: str = "single_worker",
    required_workflows: tuple[str, ...] = (
        "authenticated_record_discovery", "cross_persona_export",
    ),
) -> MatchedComparison:
    if (dynamic_workers < 2 or deadline_seconds <= 0 or request_cap < 1
            or not model_cap.is_finite() or model_cap < 0
            or first_strategy not in {"single_worker", "dynamic_pool"}
            or not required_workflows or len(set(required_workflows)) != len(required_workflows)
            or not set(required_workflows).issubset({
                "authenticated_record_discovery", "cross_persona_export",
                "approval_state_gate",
            })):
        raise ValueError("matched evaluation requires positive bounds and a parallel pool")
    metrics: dict[str, BenchmarkMetrics] = {}
    policy_records: dict[str, dict] = {}
    target_origins: dict[str, str] = {}
    order = (("single_worker", 1), ("dynamic_pool", dynamic_workers))
    if first_strategy == "dynamic_pool":
        order = tuple(reversed(order))
    for label, width in order:
        with start_heldout_target(case) as target:
            target_origins[label] = target.access.base_url
            started = time.monotonic()
            record = runner(
                target.access, dsn=dsn, output_dir=output_dir,
                max_workers=width, deadline_seconds=deadline_seconds,
                request_cap=request_cap, model_cap=model_cap, fault=fault,
            )
            elapsed_ms = (time.monotonic() - started) * 1000
            metrics[label] = score_heldout_run(
                dsn, record, target, strategy=label, elapsed_ms=elapsed_ms,
            )
            store = PostgresStore(dsn, record.engagement_id, record.schema)
            with psycopg.connect(dsn, row_factory=dict_row) as conn:
                conn.execute(sql.SQL("SET search_path TO {}").format(sql.Identifier(store.schema)))
                row = conn.execute(
                    "SELECT policy FROM engagements WHERE engagement_id=%s",
                    (record.engagement_id,),
                ).fetchone()
                if row is None:
                    raise ValueError("comparison run lacks its policy")
                policy_records[label] = dict(row["policy"])
    single, dynamic = policy_records["single_worker"], policy_records["dynamic_pool"]
    def normalized(policy: dict, target_origin: str) -> dict:
        result = dict(policy)
        result.pop("engagement_id", None)
        result.pop("max_concurrency", None)
        result["allowed_origins"] = [
            "<fresh-loopback-origin>" if origin == target_origin else origin
            for origin in result["allowed_origins"]
        ]
        starts_at, ends_at = result.pop("starts_at", None), result.pop("ends_at", None)
        if starts_at and ends_at:
            duration = datetime.fromisoformat(ends_at) - datetime.fromisoformat(starts_at)
            result["window_seconds"] = duration.total_seconds()
        else:
            result["window_seconds"] = None
        return result
    policy_match = (
        normalized(single, target_origins["single_worker"])
        == normalized(dynamic, target_origins["dynamic_pool"])
    )
    matched_limits = (
        metrics["single_worker"].request_cap == metrics["dynamic_pool"].request_cap == request_cap
        and metrics["single_worker"].model_cap_usd == metrics["dynamic_pool"].model_cap_usd == model_cap
    )
    toolset_match = (
        bool(metrics["single_worker"].available_tools)
        and metrics["single_worker"].available_tools == metrics["dynamic_pool"].available_tools
    )
    exclusion_reasons: list[str] = []
    if not policy_match:
        exclusion_reasons.append("admitted policies differ beyond origin and pool width")
    if not matched_limits:
        exclusion_reasons.append("request or model-spend ceilings differ")
    if not toolset_match:
        exclusion_reasons.append("declared tools are absent or differ")
    for label in ("single_worker", "dynamic_pool"):
        arm = metrics[label]
        if arm.coordinator_state not in {"DRAINED", "INCOMPLETE"}:
            exclusion_reasons.append(f"{label} ended in an invalid run state")
        missing_workflows = set(required_workflows) - set(arm.tested_workflows)
        if missing_workflows:
            exclusion_reasons.append(
                f"{label} did not complete required workflow evidence: "
                + ", ".join(sorted(missing_workflows))
            )
        if arm.pending_candidates:
            exclusion_reasons.append(f"{label} has pending independent verification")
        if arm.unresolved_tickets:
            exclusion_reasons.append(f"{label} has blocked, incomplete or unfinished tickets")
        if arm.elapsed_ms > deadline_seconds * 1000:
            exclusion_reasons.append(f"{label} exceeded the matched wall-clock limit")
        if not arm.request_count_consistent:
            exclusion_reasons.append(f"{label} has more target requests than reservations")
        if arm.requests_observed == 0:
            exclusion_reasons.append(f"{label} has no target-side request observations")
        if arm.requests_without_corroborated_capture:
            exclusion_reasons.append(
                f"{label} has {arm.requests_without_corroborated_capture} target requests "
                "without distinct durable captures"
            )
        if arm.unreadable_committed_captures:
            exclusion_reasons.append(f"{label} has unreadable committed captures")
        if arm.unexpected_mutations:
            exclusion_reasons.append(f"{label} has fixture cleanup debt")
    return MatchedComparison(
        case_id=case.case_id,
        required_workflows=required_workflows,
        dynamic_pool=metrics["dynamic_pool"], single_worker=metrics["single_worker"],
        policy_match=policy_match, matched_limits=matched_limits,
        toolset_match=toolset_match,
        first_strategy=first_strategy,
        comparison_eligible=not exclusion_reasons,
        exclusion_reasons=tuple(exclusion_reasons),
        note=("The runner received the same case, accounts and bounds. Eligibility applies "
              "only to predeclared workflow evidence, not full-engagement completion. Full "
              "run states remain visible; individual reservations and external egress are "
              "not attested. "
              f"{first_strategy} ran first."),
    )


def run_heldout_suite(
    dsn: str, output_dir: Path, runner: BenchmarkRunner,
    *, seeds: tuple[int, ...], dynamic_workers: int = 3,
    deadline_seconds: float = 120.0, request_cap: int = 80,
    model_cap: Decimal = Decimal("0"), fault: str | None = None,
    route_shapes: tuple[RouteShape, ...] = (RouteShape.LINKED_V3,),
) -> SuiteResult:
    """Run randomized target variants; keep unsupported shapes visible."""

    cases = heldout_suite_cases(seeds, route_shapes=route_shapes)
    comparisons = tuple(
        run_matched_comparison(
            dsn, output_dir, case, runner,
            dynamic_workers=dynamic_workers, deadline_seconds=deadline_seconds,
            request_cap=request_cap, model_cap=model_cap, fault=fault,
            first_strategy=(
                "single_worker" if (index + index // len(ExportBehavior)) % 2 == 0
                else "dynamic_pool"
            ),
        )
        for index, case in enumerate(cases)
    )
    return _summarize_suite(comparisons)


def _summarize_suite(comparisons: tuple[MatchedComparison, ...]) -> SuiteResult:
    eligible = tuple(item for item in comparisons if item.comparison_eligible)
    return SuiteResult(
        comparisons=comparisons,
        paired_cases=len(comparisons),
        matched_cases=sum(item.policy_match and item.matched_limits and item.toolset_match
                          for item in comparisons),
        eligible_cases=len(eligible),
        excluded_cases=len(comparisons) - len(eligible),
        single_effects=sum(item.single_worker.independently_reproduced_effects
                           for item in eligible),
        dynamic_effects=sum(item.dynamic_pool.independently_reproduced_effects
                            for item in eligible),
        single_false_reports=sum(item.single_worker.false_reports for item in eligible),
        dynamic_false_reports=sum(item.dynamic_pool.false_reports for item in eligible),
        uncertainties=tuple(
            f"{item.case_id}: {reason}"
            for item in comparisons for reason in item.exclusion_reasons
        ),
        note=("Aggregates include only eligible paired local synthetic runs. Each excluded "
              "pair remains visible in comparisons. Individual reservation links and "
              "external egress are not attested; this suite cannot justify uplift."),
    )


def heldout_approval_suite_cases(seeds: tuple[int, ...]) -> tuple[HeldoutCase, ...]:
    """Four randomized approval behaviors with a protected export control."""

    if (not seeds or len(set(seeds)) != len(seeds)
            or any(not isinstance(seed, int) or isinstance(seed, bool) or seed < 0
                   for seed in seeds)):
        raise ValueError("a nonempty set of distinct nonnegative held-out seeds is required")
    return tuple(
        HeldoutCase.fresh(
            int.from_bytes(hashlib.sha256(
                f"heldout-approval-suite-v1:{seed}:{behavior.value}".encode(),
            ).digest()[:8], "big"),
            ExportBehavior.PROTECTED, approval_behavior=behavior,
        )
        for seed in seeds for behavior in ApprovalBehavior
    )


def run_heldout_approval_suite(
    dsn: str, output_dir: Path, runner: BenchmarkRunner,
    *, seeds: tuple[int, ...], dynamic_workers: int = 3,
    deadline_seconds: float = 120.0, request_cap: int = 160,
    model_cap: Decimal = Decimal("0"), fault: str | None = None,
) -> SuiteResult:
    """Match one worker and a dynamic pool across randomized approval cases."""

    if request_cap < 120:
        raise ValueError("approval suite needs capacity for cleanup and fresh verification")
    comparisons = tuple(
        run_matched_comparison(
            dsn, output_dir, case, runner,
            dynamic_workers=dynamic_workers, deadline_seconds=deadline_seconds,
            request_cap=request_cap, model_cap=model_cap, fault=fault,
            required_workflows=("approval_state_gate",),
            first_strategy=(
                "single_worker" if (index + index // len(ApprovalBehavior)) % 2 == 0
                else "dynamic_pool"
            ),
        )
        for index, case in enumerate(heldout_approval_suite_cases(seeds))
    )
    return _summarize_suite(comparisons)


def heldout_suite_cases(
    seeds: tuple[int, ...], *,
    route_shapes: tuple[RouteShape, ...] = (RouteShape.LINKED_V3,),
) -> tuple[HeldoutCase, ...]:
    """Separate route and schema identities across behaviors and shapes."""

    if (not seeds or len(set(seeds)) != len(seeds)
            or any(not isinstance(seed, int) or isinstance(seed, bool) or seed < 0
                   for seed in seeds)
            or not isinstance(route_shapes, tuple) or not route_shapes
            or any(type(shape) is not RouteShape for shape in route_shapes)
            or len(set(route_shapes)) != len(route_shapes)):
        raise ValueError("distinct seeds and route shapes are required")
    return tuple(
        HeldoutCase.fresh(
            int.from_bytes(hashlib.sha256(
                (f"heldout-suite-v2:{seed}:{behavior.value}"
                 + (f":{shape.value}" if shape is not RouteShape.LINKED_V3 else "")
                ).encode(),
            ).digest()[:8], "big"),
            behavior, route_shape=shape,
        )
        for seed in seeds
        for shape in route_shapes
        for behavior in ExportBehavior
    )
