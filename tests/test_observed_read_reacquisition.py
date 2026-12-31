"""A held-out local app expires hunter sessions at each proof-control step."""

from __future__ import annotations

import asyncio
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from decimal import Decimal
import hashlib
import json
import os
from pathlib import Path
import time
from urllib.request import Request, urlopen

import psycopg
from psycopg import sql
import pytest

import swarm_harness.heldout_target as heldout_target
from swarm_harness.artifacts import ArtifactStore
from swarm_harness.auth_discovery import AuthPlan, ObservedProtectedObject
from swarm_harness.authz_worker import ObservedReadWorker, build_observed_read_ticket
from swarm_harness.brokered_http import CookieLoginRecipe
from swarm_harness.contracts import EngagementPolicy
from swarm_harness.coordination import Lease, WorkerVerdict
from swarm_harness.egress_proxy import EgressLimits, start_egress_proxy
from swarm_harness.heldout_target import (
    ExportBehavior, HeldoutCase, start_cookie_heldout_target, start_heldout_target,
)
from swarm_harness.heldout_benchmark import score_heldout_run
from swarm_harness.heldout_runner import run_heldout_access
from swarm_harness.http_executor import CapturedExchange
from swarm_harness.proxied_http import ProxiedHttpExecutor


class _CaptureStore:
    def __init__(self) -> None:
        self.reservations: list[str] = []
        self.artifacts: list[str] = []
        self.negative_proofs: list[dict] = []

    def reserve_requests(self, _lease, count: int, reservation_key: str) -> bool:
        assert count == 1 and reservation_key not in self.reservations
        self.reservations.append(reservation_key)
        return True

    def record_artifact(self, sha256: str, byte_count: int, _content_type: str,
                        _storage_ref: str, _redacted: bool, *, producer_lease: Lease) -> bool:
        assert len(sha256) == 64 and byte_count > 0 and producer_lease.lease_id
        self.artifacts.append(sha256)
        return True

    def record_negative_proof(self, _lease, **refs) -> bool:
        self.negative_proofs.append(refs)
        return True


@dataclass(slots=True)
class _Injected:
    count: int = 0
    first_peer_token: str = ""


def _inject_target_status(monkeypatch: pytest.MonkeyPatch, *, route: str,
                          status: int, persistent: bool = False) -> _Injected:
    """Change one real local HTTP response, leaving link paths randomized."""

    original = heldout_target._handler_type
    observed = _Injected()

    def factory(state):
        parent = original(state)

        class Handler(parent):
            def do_GET(self):  # noqa: N802
                paths = {
                    "own": state.export_path(state.case.attacker_record_id),
                    "wrong": "",  # Filled by the admitted mission below.
                    "protected": state.record_path(state.case.owner_record_ids[0]),
                    "candidate": state.export_path(state.case.owner_record_ids[0]),
                }
                if route == "wrong":
                    own_export = state.export_path(state.case.owner_record_ids[0])
                    sentinel = "missing-control-" + hashlib.sha256(
                        (f"http://127.0.0.1:{self.server.server_port}" + own_export).encode(),
                    ).hexdigest()[:20]
                    paths["wrong"] = own_export.replace(
                        state.case.owner_record_ids[0], sentinel,
                    )
                if self.path == paths[route]:
                    account = self._account()
                    if account is not None and account.username == "peer":
                        token = (state.cookie_token(self.headers.get("Cookie"))
                                 if state.auth_mode == "cookie" else
                                 self.headers.get("Authorization", "").removeprefix("Bearer "))
                        if not observed.first_peer_token:
                            observed.first_peer_token = token or ""
                        if (status != 401 or persistent
                                or token == observed.first_peer_token):
                            observed.count += 1
                            headers = (("Retry-After", "7"),) if status == 429 else ()
                            self._send(status, {"error": "controlled local fault"},
                                       "peer", extra_headers=headers)
                            return
                super().do_GET()

        return Handler

    monkeypatch.setattr(heldout_target, "_handler_type", factory)
    return observed


def _capture_owner_export(base: str, case: HeldoutCase, mode: str,
                          artifacts: ArtifactStore) -> tuple[str, str]:
    login_url = base + ("/cookie/session" if mode == "cookie" else "/session")
    body = json.dumps({
        "username": "owner", "password": case.accounts[0].password,
    }).encode()
    request = Request(login_url, data=body, method="POST",
                      headers={"Content-Type": "application/json"})
    with urlopen(request, timeout=5) as response:
        login = json.loads(response.read())
        cookie = response.headers.get("Set-Cookie", "").split(";", 1)[0]
    headers = ({"Cookie": cookie} if mode == "cookie" else
               {"Authorization": "Bearer " + login["access_token"]})
    candidate_url = base + f"/api/v3/{case.namespace}/workspaces/" + \
        f"{case.tenant_a}/{case.collection_name}/{case.owner_record_ids[0]}/{case.export_name}"
    request = Request(candidate_url, headers=headers)
    with urlopen(request, timeout=5) as response:
        response_body = response.read()
        response_headers = tuple(response.headers.items())
        status = response.status
    assert status == 200
    capture = CapturedExchange(
        "GET", candidate_url, tuple(headers.items()), b"", status,
        response_headers, response_body, "127.0.0.1",
    )
    return artifacts.put(capture.artifact_bytes()), hashlib.sha256(response_body).hexdigest()


def _read_capture(artifacts: ArtifactStore, ref: str) -> dict:
    return json.loads(artifacts.get(ref))


def _session_header(capture: dict) -> str:
    return next(value for name, value in capture["request_headers"]
                if name.lower() in {"authorization", "cookie"})


def _run_hunter(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, *, mode: str,
                route: str, status: int, persistent: bool = False):
    case = HeldoutCase.fresh(2600 + len(route) + status, ExportBehavior.VULNERABLE)
    observed = _inject_target_status(
        monkeypatch, route=route, status=status, persistent=persistent,
    )
    starter = start_cookie_heldout_target if mode == "cookie" else start_heldout_target
    with starter(case) as target:
        base = target.access.base_url
        artifacts = ArtifactStore(tmp_path / "artifacts")
        owner_ref, owner_body_hash = _capture_owner_export(base, case, mode, artifacts)
        owner_id = case.owner_record_ids[0]
        peer_id = case.attacker_record_id
        owner_object = base + target.state.record_path(owner_id)
        peer_object = base + target.state.record_path(peer_id)
        descriptor = ObservedProtectedObject(
            owner_persona="owner", owner_tenant=case.tenant_a,
            attacker_persona="peer", attacker_tenant=case.tenant_b,
            owner_object_id=owner_id, attacker_object_id=peer_id,
            owner_object_url=owner_object, attacker_object_url=peer_object,
            candidate_url=base + target.state.export_path(owner_id),
            attacker_candidate_url=base + target.state.export_path(peer_id),
            protected_value=case.owner_canaries[0],
            owner_candidate_ref=owner_ref, candidate_response_sha256=owner_body_hash,
            source_ticket_ids=("accepted-owner-route", "accepted-peer-route"),
        )
        accounts = {item.username: item for item in target.access.accounts}
        plan = AuthPlan(
            login_url=base + ("/cookie/session" if mode == "cookie" else "/session"),
            identity_url=base + "/api/me",
            tenant_by_persona={name: accounts[name].tenant for name in ("owner", "peer")},
            password_for_persona=lambda name: accounts[name].password,
            mode="cookie_json" if mode == "cookie" else "bearer_json",
            cookie_recipe=(CookieLoginRecipe("proof_session", "challenge", "X-Flow-Token")
                           if mode == "cookie" else None),
        )
        policy = EngagementPolicy(
            engagement_id="local-evidence-read", allowed_origins=(base,),
            allowed_personas=("owner", "peer"),
            allowed_actions=("authenticate", "read"),
            allowed_ip_networks=("127.0.0.1/32",),
            max_requests=32, allow_mutations=True,
        )
        ticket = build_observed_read_ticket(policy, plan, descriptor)
        lease = Lease(ticket, "heldout-local-read-lease", "local-controller", 1,
                      time.monotonic() + 30, ticket.mission.idempotency_key)
        store = _CaptureStore()
        limits = EgressLimits(
            allowed_methods=("GET", "POST"), max_requests=32,
            requests_per_second=100, burst=20,
        )
        with start_egress_proxy(
            policy, limits, strict_grants=True,
            ticket_admission=lambda mission: mission == ticket.mission,
            grant_active=lambda ticket_id: lease.lease_id if ticket_id == ticket.id else False,
        ) as proxy:
            grant = proxy.issue_grant(
                ticket.mission, lease_id=lease.lease_id,
                expires_at=datetime.now(timezone.utc) + timedelta(seconds=29),
                max_requests=ticket.mission.request_budget,
            )
            factory = lambda _lease: lambda enforcer, reserve, guard: ProxiedHttpExecutor(
                enforcer, proxy, reserve_request=reserve,
                grant_for_ticket=lambda _mission: grant, auth_guard=guard,
            )
            worker = ObservedReadWorker(
                policy, plan, descriptor, artifacts,
                lambda digest: str(artifacts.root / digest), store, factory,
            )
            result = asyncio.run(worker.execute(lease))
            proxy_count = proxy.request_count
        return result, store, artifacts, observed, proxy_count


@pytest.mark.parametrize("mode", ["bearer", "cookie"])
@pytest.mark.parametrize("route", ["own", "wrong", "protected", "candidate"])
def test_hunter_reacquires_once_and_rebinds_every_proof_control(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, mode: str, route: str,
) -> None:
    result, store, artifacts, observed, proxy_count = _run_hunter(
        tmp_path, monkeypatch, mode=mode, route=route, status=401,
    )
    assert result.verdict is WorkerVerdict.CANDIDATE
    assert result.candidate is not None
    assert observed.count == 1
    assert len(store.reservations) == proxy_count <= 12
    assert proxy_count == 9 + ("own", "wrong", "protected", "candidate").index(route)
    login_ref, identity_ref = result.evidence_ids[:2]
    login = _read_capture(artifacts, login_ref)
    identity = _read_capture(artifacts, identity_ref)
    assert login["method"] == "POST" and identity["status"] == 200
    fresh_header = _session_header(identity)
    assert result.candidate.baseline_artifacts[0] == identity_ref
    decisive_refs = (
        *result.candidate.baseline_artifacts[1:],
        *result.candidate.control_artifacts,
        *result.candidate.proof_artifacts,
    )
    assert len(decisive_refs) == 4
    assert all(_session_header(_read_capture(artifacts, ref)) == fresh_header
               for ref in decisive_refs)
    assert any(_read_capture(artifacts, ref)["status"] == 401
               for ref in result.evidence_ids[2:])
    assert all(ref in result.evidence_ids for ref in decisive_refs)


@pytest.mark.parametrize("status", [403, 429])
def test_hunter_does_not_refresh_denial_or_rate_backoff(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, status: int,
) -> None:
    result, store, artifacts, observed, proxy_count = _run_hunter(
        tmp_path, monkeypatch, mode="bearer", route="own", status=status,
    )
    assert result.verdict is WorkerVerdict.BLOCKED
    assert result.candidate is None
    assert observed.count == 1
    assert len(store.reservations) == proxy_count == 3
    assert len([ref for ref in result.evidence_ids
                if _read_capture(artifacts, ref)["method"] == "POST"]) == 1
    if status == 429:
        assert "Retry-After=7" in result.detail
    else:
        assert "forbidden" in result.detail


@pytest.mark.parametrize("mode", ["bearer", "cookie"])
def test_hunter_blocks_after_second_401_without_a_third_login(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, mode: str,
) -> None:
    result, store, artifacts, observed, proxy_count = _run_hunter(
        tmp_path, monkeypatch, mode=mode, route="candidate",
        status=401, persistent=True,
    )
    assert result.verdict is WorkerVerdict.BLOCKED
    assert result.candidate is None
    assert observed.count == 2
    assert len(store.reservations) == proxy_count == 9
    assert len([ref for ref in result.evidence_ids
                if _read_capture(artifacts, ref)["method"] == "POST"]) == 2


def test_refreshed_hunter_proof_passes_independent_durable_verifier(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    dsn = os.getenv("TEST_DATABASE_URL")
    if not dsn:
        pytest.skip("set TEST_DATABASE_URL for PostgreSQL proof integration")
    observed = _inject_target_status(monkeypatch, route="candidate", status=401)
    schema = None
    try:
        with start_heldout_target(HeldoutCase.fresh(2691, ExportBehavior.VULNERABLE)) as target:
            record = run_heldout_access(
                target.access, dsn=dsn, output_dir=tmp_path,
                max_workers=2, deadline_seconds=120, request_cap=100,
                model_cap=Decimal("0"),
            )
            schema = record.schema
            metrics = score_heldout_run(
                dsn, record, target, strategy="dynamic_pool", elapsed_ms=0,
            )
        assert observed.count == 1
        assert metrics.candidate_count == 1
        assert metrics.independently_reproduced_effects == 1
        assert metrics.invalid_verified_claims == 0
        assert metrics.false_reports == 0
        assert metrics.requests_reserved <= metrics.request_cap
    finally:
        if schema is not None:
            assert schema.startswith("heldout_run_")
            with psycopg.connect(dsn) as conn:
                conn.execute(sql.SQL("DROP SCHEMA {} CASCADE").format(sql.Identifier(schema)))
