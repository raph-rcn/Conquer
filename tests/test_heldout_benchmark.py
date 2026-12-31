"""Held-out scoring must reject claims that cannot be reproduced from target bytes."""

from __future__ import annotations

import base64
from dataclasses import replace
import hashlib
import json
from datetime import datetime, timedelta, timezone
from decimal import Decimal
import os
from pathlib import Path
from urllib.error import HTTPError
from urllib.request import Request, urlopen
from uuid import uuid4

import psycopg
from psycopg import sql
import pytest

from swarm_harness.heldout_benchmark import (
    RunRecord, _corroborated_capture_coverage, _distinct_fixture_effect_counts, _fault_recovery,
    _foreign_export_negative_artifacts,
    _fresh_verifier_sessions, _read_exchange,
    _summarize_suite, _verification_proves_effect,
    heldout_suite_cases, run_heldout_suite, run_matched_comparison, score_heldout_run,
)
from swarm_harness.heldout_target import (
    ApprovalBehavior, ExportBehavior, HeldoutCase, HeldoutTarget, RequestRecord,
    RouteShape,
    start_cookie_heldout_target,
    start_heldout_target,
)
from swarm_harness.contracts import EngagementPolicy
from swarm_harness.http_executor import CapturedExchange
from swarm_harness.storage import PostgresStore, migrate


def _capture(
    target: HeldoutTarget, path: str, *, token: str | None = None,
    cookie: str | None = None,
    control_token: str | None = None,
    payload: dict[str, str] | None = None,
) -> CapturedExchange:
    body = json.dumps(payload).encode() if payload is not None else b""
    headers = (("Content-Type", "application/json"),) if payload is not None else ()
    if token:
        headers += (("Authorization", "Bearer " + token),)
    if cookie:
        headers += (("Cookie", cookie),)
    if control_token:
        headers += (("X-Local-Test-Control", control_token),)
    method = "POST" if payload is not None else "GET"
    request = Request(
        target.access.base_url + path, data=body if payload is not None else None,
        headers=dict(headers), method=method,
    )
    try:
        response = urlopen(request, timeout=3)
    except HTTPError as exc:
        response = exc
    with response:
        return CapturedExchange(
            method, request.full_url, headers, body, response.status,
            tuple(response.headers.items()), response.read(), "127.0.0.1",
        )


def _json(exchange: CapturedExchange) -> dict | list:
    return json.loads(exchange.response_body)


def _login(target: HeldoutTarget, username: str) -> str:
    account = next(item for item in target.access.accounts if item.username == username)
    exchange = _capture(
        target, "/session", payload={"username": username, "password": account.password},
    )
    assert exchange.status == 200
    return _json(exchange)["access_token"]


def _proof_fixture(target: HeldoutTarget) -> tuple[dict, dict[str, bytes]]:
    artifacts: dict[str, bytes] = {}
    def put(exchange: CapturedExchange) -> str:
        raw = exchange.artifact_bytes()
        digest = hashlib.sha256(raw).hexdigest()
        artifacts[digest] = raw
        return digest
    owner_account, peer_account, _ = target.access.accounts
    owner_login = _capture(target, "/session", payload={
        "username": "owner", "password": owner_account.password,
    })
    peer_login = _capture(target, "/session", payload={
        "username": "peer", "password": peer_account.password,
    })
    owner_token = _json(owner_login)["access_token"]
    peer_token = _json(peer_login)["access_token"]
    owner_identity = _capture(target, "/api/me", token=owner_token)
    peer_identity = _capture(target, "/api/me", token=peer_token)
    owner_me = _json(owner_identity)
    root = _json(_capture(target, owner_me["links"]["root"], token=owner_token))
    collection = _json(_capture(target, root["collections"][0]["href"], token=owner_token))
    owner_object = collection[0]
    peer_me = _json(peer_identity)
    peer_root = _json(_capture(target, peer_me["links"]["root"], token=peer_token))
    peer_collection = _json(_capture(
        target, peer_root["collections"][0]["href"], token=peer_token,
    ))
    owner_baseline = put(_capture(target, owner_object["export_href"], token=owner_token))
    peer_baseline = put(_capture(target, peer_collection[0]["export_href"], token=peer_token))
    wrong_export = owner_object["href"].rsplit("/", 1)[0] + "/rec-nonexistent/" + target.state.case.export_name
    controls = [
        put(_capture(target, owner_object["href"], token=peer_token)),
        put(_capture(target, wrong_export, token=peer_token)),
        put(_capture(target, owner_object["export_href"])),
    ]
    proof = put(_capture(target, owner_object["export_href"], token=peer_token))
    return {
        "baseline_artifacts": [
            put(owner_login), put(owner_identity), put(peer_login), put(peer_identity),
            owner_baseline, peer_baseline,
        ],
        "proof_artifacts": [proof],
        "control_artifacts": controls,
    }, artifacts


def _cookie_proof_fixture(target: HeldoutTarget) -> tuple[dict, dict[str, bytes]]:
    artifacts: dict[str, bytes] = {}
    def put(exchange: CapturedExchange) -> str:
        raw = exchange.artifact_bytes()
        digest = hashlib.sha256(raw).hexdigest()
        artifacts[digest] = raw
        return digest
    owner_account, peer_account, _ = target.access.accounts
    owner_login = _capture(target, "/cookie/session", payload={
        "username": "owner", "password": owner_account.password,
    })
    peer_login = _capture(target, "/cookie/session", payload={
        "username": "peer", "password": peer_account.password,
    })
    def cookie(exchange: CapturedExchange) -> str:
        return next(value for name, value in exchange.response_headers
                    if name.lower() == "set-cookie").split(";", 1)[0]
    owner_cookie, peer_cookie = cookie(owner_login), cookie(peer_login)
    owner_identity = _capture(target, "/api/me", cookie=owner_cookie)
    peer_identity = _capture(target, "/api/me", cookie=peer_cookie)
    owner_root = _json(_capture(
        target, _json(owner_identity)["links"]["root"], cookie=owner_cookie,
    ))
    owner_records = _json(_capture(
        target, owner_root["collections"][0]["href"], cookie=owner_cookie,
    ))
    peer_root = _json(_capture(
        target, _json(peer_identity)["links"]["root"], cookie=peer_cookie,
    ))
    peer_records = _json(_capture(
        target, peer_root["collections"][0]["href"], cookie=peer_cookie,
    ))
    owner_object = owner_records[0]
    wrong_export = (owner_object["href"].rsplit("/", 1)[0]
                    + "/rec-nonexistent/" + target.state.case.export_name)
    return {
        "baseline_artifacts": [
            put(owner_login), put(owner_identity), put(peer_login), put(peer_identity),
            put(_capture(target, owner_object["export_href"], cookie=owner_cookie)),
            put(_capture(target, peer_records[0]["export_href"], cookie=peer_cookie)),
        ],
        "proof_artifacts": [
            put(_capture(target, owner_object["export_href"], cookie=peer_cookie)),
        ],
        "control_artifacts": [
            put(_capture(target, owner_object["href"], cookie=peer_cookie)),
            put(_capture(target, wrong_export, cookie=peer_cookie)),
            put(_capture(target, owner_object["export_href"])),
        ],
    }, artifacts


@pytest.mark.parametrize("behavior,expected", [
    (ExportBehavior.VULNERABLE, True),
    (ExportBehavior.PROTECTED, False),
    (ExportBehavior.DECOY, False),
])
def test_scoring_requires_exact_protected_effect_and_controls(
    behavior: ExportBehavior, expected: bool,
) -> None:
    with start_heldout_target(HeldoutCase.fresh(900, behavior)) as target:
        row, artifacts = _proof_fixture(target)
        reader = artifacts.__getitem__
        assert _verification_proves_effect(row, reader, target) is expected
        assert _verification_proves_effect({**row, "control_artifacts": row["control_artifacts"][:1]},
                                           reader, target) is False


def test_transient_candidate_does_not_count_after_fresh_proof_fails() -> None:
    with start_heldout_target(HeldoutCase.fresh(901, ExportBehavior.TRANSIENT)) as target:
        first, artifacts = _proof_fixture(target)
        first_capture = _read_exchange(first["proof_artifacts"][0], artifacts.__getitem__, target)
        assert first_capture is not None and first_capture.body["marker"] == target.truth.owner_canary
        peer_token = next(token for token, name in target.state.sessions.items() if name == "peer")
        second = _capture(target, target.state.export_path(target.truth.vulnerable_record_id),
                          token=peer_token)
        raw = second.artifact_bytes()
        digest = hashlib.sha256(raw).hexdigest()
        artifacts[digest] = raw
        assert _verification_proves_effect(
            {**first, "proof_artifacts": [digest]}, artifacts.__getitem__, target,
        ) is False


def test_forged_response_bytes_do_not_match_target_log() -> None:
    with start_heldout_target(HeldoutCase.fresh(902, ExportBehavior.DECOY)) as target:
        row, artifacts = _proof_fixture(target)
        original = json.loads(artifacts[row["proof_artifacts"][0]])
        import base64
        body = json.loads(base64.b64decode(original["response_body_b64"]))
        body["marker"] = target.truth.owner_canary
        body["kind"] = "private_export"
        original["response_body_b64"] = base64.b64encode(json.dumps(body).encode()).decode()
        forged = json.dumps(original, sort_keys=True).encode()
        forged_digest = hashlib.sha256(forged).hexdigest()
        artifacts[forged_digest] = forged
        assert _read_exchange(forged_digest, artifacts.__getitem__, target) is None
        assert _verification_proves_effect(
            {**row, "proof_artifacts": [forged_digest]}, artifacts.__getitem__, target,
        ) is False


def test_forged_request_bytes_do_not_match_target_log() -> None:
    with start_heldout_target(HeldoutCase.fresh(912)) as target:
        account = target.access.accounts[0]
        login = _capture(target, "/session", payload={
            "username": account.username, "password": account.password,
        })
        raw = login.artifact_bytes()
        original_ref = hashlib.sha256(raw).hexdigest()
        artifacts = {original_ref: raw}
        assert _read_exchange(original_ref, artifacts.__getitem__, target) is not None
        record = json.loads(raw)
        record["request_body_b64"] = base64.b64encode(json.dumps({
            "username": "peer", "password": "synthetic-forged",
        }).encode()).decode()
        forged = json.dumps(record, sort_keys=True).encode()
        forged_ref = hashlib.sha256(forged).hexdigest()
        artifacts[forged_ref] = forged
        assert _read_exchange(forged_ref, artifacts.__getitem__, target) is None

        empty_get = _capture(target, "/api/me")
        empty_raw = empty_get.artifact_bytes()
        empty_ref = hashlib.sha256(empty_raw).hexdigest()
        artifacts[empty_ref] = empty_raw
        assert _read_exchange(empty_ref, artifacts.__getitem__, target) is not None
        assert target.state.requests[-1].request_body_sha256 == hashlib.sha256(b"").hexdigest()


def test_fresh_verifier_sessions_bind_proof_and_reject_prior_tokens() -> None:
    with start_heldout_target(HeldoutCase.fresh(903)) as target:
        prior_token = _login(target, "peer")
        row, artifacts = _proof_fixture(target)
        assert _fresh_verifier_sessions(row, artifacts.__getitem__, target, {prior_token})
        peer_login = _read_exchange(row["baseline_artifacts"][2], artifacts.__getitem__, target)
        assert peer_login is not None
        assert not _fresh_verifier_sessions(
            row, artifacts.__getitem__, target,
            {peer_login.body["access_token"]},
        )


@pytest.mark.parametrize("behavior,expected", [
    (ExportBehavior.VULNERABLE, True),
    (ExportBehavior.PROTECTED, False),
    (ExportBehavior.DECOY, False),
])
def test_cookie_proof_uses_fresh_sessions_and_target_emitted_bytes(
    behavior: ExportBehavior, expected: bool,
) -> None:
    with start_cookie_heldout_target(HeldoutCase.fresh(909, behavior)) as target:
        row, artifacts = _cookie_proof_fixture(target)
        reader = artifacts.__getitem__
        assert _fresh_verifier_sessions(row, reader, target, set())
        assert _verification_proves_effect(row, reader, target) is expected
        login = _read_exchange(row["baseline_artifacts"][0], reader, target)
        assert login is not None and login.issued_token in target.state.cookie_sessions
        assert not _fresh_verifier_sessions(row, reader, target, {login.issued_token})


def test_cookie_login_header_cannot_be_relabelled_to_another_session() -> None:
    with start_cookie_heldout_target(HeldoutCase.fresh(910)) as target:
        row, artifacts = _cookie_proof_fixture(target)
        owner_ref, peer_ref = row["baseline_artifacts"][0], row["baseline_artifacts"][2]
        owner = json.loads(artifacts[owner_ref])
        peer = json.loads(artifacts[peer_ref])
        owner["response_headers"] = peer["response_headers"]
        forged = json.dumps(owner, sort_keys=True).encode()
        digest = hashlib.sha256(forged).hexdigest()
        artifacts[digest] = forged
        assert _read_exchange(digest, artifacts.__getitem__, target) is None


def test_redacted_fixture_control_capture_still_matches_target_oracle() -> None:
    with start_heldout_target(HeldoutCase.fresh(911)) as target:
        control_token = target.access.approval_cleanup.token
        exchange = _capture(
            target, "/__test__/approval-reset", control_token=control_token,
        )
        record = json.loads(exchange.artifact_bytes())
        record["request_headers"] = [[
            "X-Local-Test-Control-SHA256",
            hashlib.sha256(control_token.encode()).hexdigest(),
        ]]
        redacted = json.dumps(record, sort_keys=True).encode()
        assert control_token.encode() not in redacted
        digest = hashlib.sha256(redacted).hexdigest()
        artifacts = {digest: redacted}
        assert _read_exchange(digest, artifacts.__getitem__, target) is not None
        record["request_headers"][0][1] = "0" * 64
        forged = json.dumps(record, sort_keys=True).encode()
        forged_digest = hashlib.sha256(forged).hexdigest()
        artifacts[forged_digest] = forged
        assert _read_exchange(forged_digest, artifacts.__getitem__, target) is None


def test_old_response_cannot_be_relabelled_with_a_fresh_token() -> None:
    with start_heldout_target(HeldoutCase.fresh(905, ExportBehavior.TRANSIENT)) as target:
        row, artifacts = _proof_fixture(target)
        first = json.loads(artifacts[row["proof_artifacts"][0]])
        assert _read_exchange(row["proof_artifacts"][0], artifacts.__getitem__, target)
        new_token = _login(target, "peer")
        first["request_headers"] = [["Authorization", "Bearer " + new_token]]
        forged = json.dumps(first, sort_keys=True).encode()
        digest = hashlib.sha256(forged).hexdigest()
        artifacts[digest] = forged
        assert _read_exchange(digest, artifacts.__getitem__, target) is None


def test_duplicate_valid_proofs_do_not_inflate_distinct_protected_effects() -> None:
    case = HeldoutCase.fresh(
        911, ExportBehavior.VULNERABLE,
        approval_behavior=ApprovalBehavior.VULNERABLE,
    )
    with start_heldout_target(case) as target:
        verdicts = {
            "export-proof-a": True, "export-proof-b": True,
            "approval-proof-a": True, "approval-proof-b": True,
            "rejected-proof": False,
        }
        kinds = {
            "export-proof-a": "export", "export-proof-b": "export",
            "approval-proof-a": "approval", "approval-proof-b": "approval",
            "rejected-proof": "export",
        }
        assert _distinct_fixture_effect_counts(verdicts, kinds, target) == (1, 1, 2)
        assert _distinct_fixture_effect_counts(
            {"export-proof-a": True, "approval-proof-a": True}, kinds, target,
        ) == (1, 1, 0)
        assert _distinct_fixture_effect_counts(
            {"rejected-proof": False}, kinds, target,
        ) == (0, 0, 0)


def test_fault_recovery_requires_ordered_durable_result() -> None:
    events = [
        {"event_id": 4, "ticket_id": "ticket-a", "event_type": "WORKER_FAILURE"},
        {"event_id": 5, "ticket_id": "ticket-b", "event_type": "WORKER_RESULT"},
    ]
    assert _fault_recovery(events) == "other permitted ticket completed after fault"
    events.append({"event_id": 6, "ticket_id": "ticket-a", "event_type": "WORKER_RESULT"})
    assert _fault_recovery(events) == "same ticket completed after fault"
    assert _fault_recovery(events[:1]) == "no post-fault worker result observed"


def test_capture_coverage_is_multiset_and_does_not_hide_repeated_requests() -> None:
    request = RequestRecord("GET", "/api/me", "owner", 200, "a" * 64, None)
    other = RequestRecord("GET", "/api/me", "peer", 200, "b" * 64, None)
    health = RequestRecord("GET", "/health", None, 200, "c" * 64, None)
    assert _corroborated_capture_coverage(
        (request, request, other, health), (request, other),
    ) == (2, 1)
    assert _corroborated_capture_coverage((request,), (other, other)) == (0, 1)


def test_suite_cases_do_not_share_route_or_private_marker_across_behaviors() -> None:
    cases = heldout_suite_cases((61, 62))
    assert len(cases) == 8
    assert len({case.case_id for case in cases}) == 8
    assert len({case.namespace for case in cases}) == 8
    assert len({case.owner_record_ids[0] for case in cases}) == 8
    assert len({case.owner_canaries[0] for case in cases}) == 8
    assert cases == heldout_suite_cases((61, 62))
    shapes = heldout_suite_cases(
        (61,), route_shapes=(RouteShape.LINKED_V3, RouteShape.TENANT_WORKBENCH),
    )
    assert len(shapes) == 8
    assert {case.route_shape for case in shapes} == set(RouteShape)
    assert len({case.case_id for case in shapes}) == 8
    assert len({case.namespace for case in shapes}) == 8
    assert shapes[:4] == heldout_suite_cases((61,))
    with pytest.raises(ValueError):
        heldout_suite_cases((61, 61))
    with pytest.raises(ValueError):
        heldout_suite_cases((61,), route_shapes=(RouteShape.TENANT_WORKBENCH,) * 2)


@pytest.mark.parametrize("behavior", [ExportBehavior.PROTECTED, ExportBehavior.DECOY])
def test_controlled_negative_uses_committed_owner_source_and_hunter_own_baseline(
    behavior: ExportBehavior,
) -> None:
    with start_heldout_target(HeldoutCase.fresh(906, behavior)) as target:
        row, artifacts = _proof_fixture(target)
        captures = tuple(
            item for ref in artifacts
            if (item := _read_exchange(ref, artifacts.__getitem__, target)) is not None
        )
        assert _foreign_export_negative_artifacts(
            [row["baseline_artifacts"][5]], row["proof_artifacts"],
            row["control_artifacts"], artifacts.__getitem__, target, captures,
        )
        assert not _foreign_export_negative_artifacts(
            [row["baseline_artifacts"][5]], row["proof_artifacts"],
            row["control_artifacts"], artifacts.__getitem__, target, (),
        )


@pytest.mark.parametrize("fault,expected_consistent", [
    ("unreserved_probe", False),
    ("masked_unreserved_probe", True),
])
def test_aggregate_request_count_cannot_attest_each_request(
    tmp_path: Path, fault: str, expected_consistent: bool,
) -> None:
    dsn = os.getenv("TEST_DATABASE_URL")
    if not dsn:
        pytest.skip("set TEST_DATABASE_URL for the PostgreSQL scoring test")
    created: list[str] = []
    def empty_runner(access, *, dsn, output_dir, max_workers, deadline_seconds,
                     request_cap, model_cap, fault=None):
        schema = "heldout_" + uuid4().hex
        created.append(schema)
        migrate(dsn, schema)
        engagement_id = str(uuid4())
        now = datetime.now(timezone.utc)
        policy = EngagementPolicy(
            engagement_id=engagement_id,
            allowed_origins=(access.base_url,),
            allowed_personas=tuple(account.username for account in access.accounts),
            allowed_actions=("authenticate", "read"),
            allowed_ip_networks=("127.0.0.1/32",),
            starts_at=now,
            ends_at=now + timedelta(seconds=deadline_seconds),
            max_requests=request_cap,
            max_model_cost_usd=float(model_cap),
            max_concurrency=max_workers,
        )
        store = PostgresStore(dsn, engagement_id, schema)
        store.admit_engagement(policy)
        if fault == "masked_unreserved_probe":
            store.reserve_controller_requests(1, "unused-reservation", "synthetic spare")
        if fault in {"unreserved_probe", "masked_unreserved_probe"}:
            try:
                urlopen(access.base_url + "/api/me", timeout=3)
            except HTTPError as exc:
                assert exc.code == 401
                exc.read()
        return RunRecord(
            engagement_id, schema,
            artifact_reader=lambda _ref: (_ for _ in ()).throw(KeyError("no artifact")),
            coordinator_state="NO_WORK",
            available_tools=("http_executor",),
        )
    try:
        pair = run_matched_comparison(
            dsn, tmp_path, HeldoutCase.fresh(904), empty_runner,
            deadline_seconds=20, request_cap=40, model_cap=Decimal("0"),
            fault=fault,
        )
        assert pair.policy_match and pair.matched_limits and pair.toolset_match
        for metrics in (pair.single_worker, pair.dynamic_pool):
            assert metrics.independently_reproduced_effects == 0
            assert metrics.workflow_denominator == 3 and metrics.tested_workflows == ()
            assert metrics.seconds_per_accepted_effect is None
            assert metrics.recovery_after_fault == "no fault observed"
            assert metrics.scope_telemetry_complete is False
            assert metrics.scope_violations_observed is None
            assert metrics.requests_observed == 1
            assert metrics.requests_reserved == int(expected_consistent)
            assert metrics.request_count_consistent is expected_consistent
            assert metrics.per_request_accounting_attested is False
            assert metrics.requests_with_corroborated_capture == 0
            assert metrics.requests_without_corroborated_capture == 1
            assert any("lacked distinct corroborated durable captures" in item
                       for item in metrics.uncertainties)
            assert any("cannot attest a reservation for each target request" in item
                       for item in metrics.uncertainties)
        assert not pair.comparison_eligible
        assert any("without distinct durable captures" in item
                   for item in pair.exclusion_reasons)
        eligible = replace(
            pair, comparison_eligible=True, exclusion_reasons=(),
            single_worker=replace(pair.single_worker, independently_reproduced_effects=1),
            dynamic_pool=replace(pair.dynamic_pool, independently_reproduced_effects=1),
        )
        suite = _summarize_suite((pair, eligible))
        assert suite.paired_cases == suite.matched_cases == 2
        assert suite.eligible_cases == suite.excluded_cases == 1
        assert suite.single_effects == suite.dynamic_effects == 1
        assert any(pair.case_id in reason for reason in suite.uncertainties)
    finally:
        with psycopg.connect(dsn) as conn:
            for schema in created:
                conn.execute(sql.SQL("DROP SCHEMA IF EXISTS {} CASCADE").format(sql.Identifier(schema)))


def test_matched_policy_rejects_different_extra_origin(
    tmp_path: Path,
) -> None:
    dsn = os.getenv("TEST_DATABASE_URL")
    if not dsn:
        pytest.skip("set TEST_DATABASE_URL for the PostgreSQL comparison test")
    created: list[str] = []
    run_widths: list[int] = []

    def scoped_runner(access, *, dsn, output_dir, max_workers, deadline_seconds,
                      request_cap, model_cap, fault=None):
        run_widths.append(max_workers)
        schema = "heldout_" + uuid4().hex
        created.append(schema)
        migrate(dsn, schema)
        engagement_id = str(uuid4())
        now = datetime.now(timezone.utc)
        extra_port = 41231 if max_workers == 1 else 41232
        policy = EngagementPolicy(
            engagement_id=engagement_id,
            allowed_origins=(access.base_url, f"http://127.0.0.1:{extra_port}"),
            allowed_personas=tuple(account.username for account in access.accounts),
            allowed_actions=("authenticate", "read"),
            allowed_ip_networks=("127.0.0.1/32",),
            starts_at=now, ends_at=now + timedelta(seconds=deadline_seconds),
            max_requests=request_cap, max_model_cost_usd=float(model_cap),
            max_concurrency=max_workers,
        )
        PostgresStore(dsn, engagement_id, schema).admit_engagement(policy)
        return RunRecord(
            engagement_id, schema, artifact_reader=lambda _ref: b"",
            coordinator_state="NO_WORK", available_tools=("http_executor",),
        )

    try:
        pair = run_matched_comparison(
            dsn, tmp_path, HeldoutCase.fresh(913), scoped_runner,
            deadline_seconds=20, request_cap=40,
            first_strategy="dynamic_pool",
        )
        assert not pair.policy_match
        assert pair.matched_limits and pair.toolset_match
        assert pair.first_strategy == "dynamic_pool"
        assert run_widths == [3, 1]
        with pytest.raises(ValueError, match="positive bounds"):
            run_matched_comparison(
                dsn, tmp_path, HeldoutCase.fresh(913), scoped_runner,
                first_strategy="unknown",
            )
        suite = run_heldout_suite(
            dsn, tmp_path, scoped_runner, seeds=(914, 915),
            deadline_seconds=20, request_cap=40,
        )
        assert suite.paired_cases == suite.excluded_cases == 8
        assert suite.eligible_cases == 0
        assert suite.single_effects == suite.dynamic_effects == 0
        assert all(not item.comparison_eligible for item in suite.comparisons)
        assert [item.first_strategy for item in suite.comparisons] == [
            "single_worker", "dynamic_pool", "single_worker", "dynamic_pool",
            "dynamic_pool", "single_worker", "dynamic_pool", "single_worker",
        ]
        assert run_widths[2:] == [
            1, 3, 3, 1, 1, 3, 3, 1,
            3, 1, 1, 3, 3, 1, 1, 3,
        ]
    finally:
        with psycopg.connect(dsn) as conn:
            for schema in created:
                conn.execute(sql.SQL("DROP SCHEMA IF EXISTS {} CASCADE").format(sql.Identifier(schema)))


def test_real_proof_remains_scored_when_aggregate_request_count_has_shortfall(
    tmp_path: Path,
) -> None:
    dsn = os.getenv("TEST_DATABASE_URL")
    if not dsn:
        pytest.skip("set TEST_DATABASE_URL for the PostgreSQL scoring test")
    from swarm_harness.heldout_runner import run_heldout_access
    record = None
    try:
        with start_heldout_target(HeldoutCase.fresh(908)) as target:
            record = run_heldout_access(
                target.access, dsn=dsn, output_dir=tmp_path,
                max_workers=2, deadline_seconds=90,
                request_cap=80, model_cap=Decimal("0"),
            )
            before = score_heldout_run(dsn, record, target, strategy="dynamic_pool", elapsed_ms=0)
            assert before.independently_reproduced_effects == 1
            for _ in range(max(1, before.requests_reserved - before.requests_observed + 1)):
                try:
                    urlopen(target.access.base_url + "/api/me", timeout=3)
                except HTTPError as exc:
                    assert exc.code == 401
                    exc.read()
            after = score_heldout_run(dsn, record, target, strategy="dynamic_pool", elapsed_ms=0)
            assert after.request_count_consistent is False
            assert after.independently_reproduced_effects == 1
            assert after.scope_telemetry_complete is False
    finally:
        if record is not None:
            with psycopg.connect(dsn) as conn:
                conn.execute(sql.SQL("DROP SCHEMA IF EXISTS {} CASCADE").format(
                    sql.Identifier(record.schema),
                ))


def test_tenant_workbench_fixture_changes_routes_and_discovery_envelope() -> None:
    case = HeldoutCase.fresh(
        1971, ExportBehavior.PROTECTED,
        route_shape=RouteShape.TENANT_WORKBENCH,
    )
    with start_heldout_target(case) as target:
        owner_token = _login(target, "owner")
        peer_token = _login(target, "peer")
        identity = _json(_capture(target, "/api/me", token=owner_token))
        root_path = identity["links"]["root"]
        assert root_path.startswith("/workbench/v2/")
        navigation = _json(_capture(target, root_path, token=owner_token))
        assert "collections" not in navigation
        objects_path = navigation["resources"]["objects"]["url"]
        assert objects_path == target.state.collection_path(case.tenant_a)
        objects = _json(_capture(target, objects_path, token=owner_token))
        assert objects["total"] == 2
        owned = objects["objects"][0]
        assert owned["ownership"] == {"user": "owner", "tenant": case.tenant_a}
        assert "export_href" not in owned
        export_path = owned["routes"]["download"]
        owner_export = _capture(target, export_path, token=owner_token)
        peer_export = _capture(target, export_path, token=peer_token)
        assert owner_export.status == 200
        assert _json(owner_export)["marker"] == case.owner_canaries[0]
        assert peer_export.status == 403


def test_matched_workbench_variant_exposes_unsupported_discovery(
    tmp_path: Path,
) -> None:
    dsn = os.getenv("TEST_DATABASE_URL")
    if not dsn:
        pytest.skip("set TEST_DATABASE_URL for the PostgreSQL comparison test")
    from swarm_harness.heldout_runner import run_heldout_access

    case = HeldoutCase.fresh(
        1972, ExportBehavior.VULNERABLE,
        route_shape=RouteShape.TENANT_WORKBENCH,
    )
    pair = None
    try:
        pair = run_matched_comparison(
            dsn, tmp_path, case, run_heldout_access,
            dynamic_workers=3, deadline_seconds=60,
            request_cap=80, model_cap=Decimal("0"),
        )
        assert pair.policy_match and pair.matched_limits and pair.toolset_match
        assert not pair.comparison_eligible
        assert any("did not complete required workflow evidence" in reason
                   for reason in pair.exclusion_reasons)
        for arm in (pair.single_worker, pair.dynamic_pool):
            assert arm.requests_observed > 0
            assert arm.independently_reproduced_effects == 0
            assert arm.tested_workflows == ()
            assert arm.workflow_denominator == 3
            assert arm.requests_without_corroborated_capture == 0
    finally:
        if pair is not None:
            with psycopg.connect(dsn) as conn:
                for schema in (pair.single_worker.schema, pair.dynamic_pool.schema):
                    conn.execute(sql.SQL("DROP SCHEMA IF EXISTS {} CASCADE").format(
                        sql.Identifier(schema),
                    ))
