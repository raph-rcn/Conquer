"""Disposable relay receipts bind controller-accepted captures to real bytes."""

from __future__ import annotations

from contextlib import contextmanager
from dataclasses import asdict
from datetime import datetime, timezone
from decimal import Decimal
import base64
import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
from threading import Thread
import time

import pytest

from swarm_harness.contracts import EngagementPolicy, MissionTicket
from swarm_harness.coordination import Lease
from swarm_harness.egress_proxy import EgressLimits, start_egress_proxy
from swarm_harness.isolated_rpc_controller import LeaseRpcAuthority, LeaseRpcDenied
from swarm_harness.mapping import CapturedExchange as MappedExchange
from swarm_harness.policy import PolicyEnforcer
from swarm_harness.proxied_http import ProxiedHttpExecutor, ProxyTransportError
from swarm_harness.relay_digest_journal import RelayDigestJournal
from swarm_harness.secure_artifacts import SecureArtifactStore
from swarm_harness.storage import StoredTicket


@contextmanager
def target():
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *_args):
            pass

        def do_GET(self):  # noqa: N802
            data = b'{"private":"synthetic-relay-response-secret"}'
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{server.server_port}"
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=3)


class Store:
    def __init__(self) -> None:
        self.active = "relay-lease"
        self.reserved: set[str] = set()
        self.captures: list[MappedExchange] = []
        self.artifact_refs: list[str] = []

    def current_lease_id(self, *_args):
        return self.active

    def reserve_requests(self, _lease, count, key):
        assert count == 1
        if key in self.reserved:
            return False
        self.reserved.add(key)
        return True

    def record_workflow_capture(self, _lease, capture):
        self.captures.append(capture)
        return True

    def record_artifact(self, digest, _size, _content_type, _path, _redacted,
                        *, producer_lease):
        assert producer_lease.lease_id == self.active
        self.artifact_refs.append(digest)
        return True


class Artifacts:
    def __init__(self) -> None:
        self.raw: dict[str, bytes] = {}

    def get(self, digest: str) -> bytes:
        return self.raw[digest]


def scenario(tmp_path: Path, base: str):
    path = tmp_path / "relay.sqlite3"
    key = b"local-controller-key-not-in-the-database!!"
    journal = RelayDigestJournal(path, key=key)
    url = base + "/private?opaque=synthetic-url-secret"
    policy = EngagementPolicy(
        engagement_id="local-relay-integrity", allowed_origins=(base,),
        allowed_personas=("tester",), allowed_actions=("read",),
        allowed_ip_networks=("127.0.0.1/32",), max_requests=3,
    )
    mission = MissionTicket(
        engagement_id=policy.engagement_id, target_url=url, persona="tester",
        hypothesis="Capture one synthetic response", permitted_tools=("proxied_http",),
        permitted_actions=("read",), expected_evidence=("raw_http",),
        success_criterion="exact response", stop_criterion="capture disagreement",
        request_budget=1, request_allowlist=(("GET", url),),
    )
    lease = Lease(
        StoredTicket.from_mission(mission, max_cost_usd=Decimal("0")),
        "relay-lease", "controller", 1, time.monotonic() + 30,
        mission.idempotency_key,
    )
    store, artifacts = Store(), Artifacts()
    return path, key, journal, url, policy, mission, lease, store, artifacts


def capture_payload(raw: bytes, mission: MissionTicket):
    source = json.loads(raw)
    mapped = MappedExchange(
        evidence_hash=hashlib.sha256(raw).hexdigest(),
        observed_at=datetime.now(timezone.utc),
        persona_id=mission.persona, tenant_id="tenant-local",
        session_id="session-local", action_id="read", method="GET",
        url=mission.target_url, status_code=source["status"],
        request_artifact_id="a" * 64, response_artifact_id="b" * 64,
        source="brokered_http",
    )
    payload = asdict(mapped)
    payload["observed_at"] = mapped.observed_at.isoformat()
    return payload


def test_relay_journal_reconciles_exact_local_capture_after_reopen(tmp_path: Path) -> None:
    with target() as base:
        path, key, journal, url, policy, mission, lease, store, artifacts = scenario(tmp_path, base)
        limits = EgressLimits(max_requests=3)
        secure = SecureArtifactStore(tmp_path / "artifacts", key=b"0" * 32)
        with start_egress_proxy(
            policy, limits, strict_grants=True, ticket_admission=lambda ticket: ticket == mission,
            grant_active=lambda _ticket_id: store.active, journal=journal,
        ) as proxy:
            authority = LeaseRpcAuthority(
                store, policy, proxy, secure, relay_journal=journal,
            )
            capability = authority.register(
                lease, mode="authenticated_discovery", password="synthetic-test-password",
                tenant="tenant-local", login_url=base + "/login", identity_url=url,
            )
            reservation = authority.dispatch(mission.ticket_id, lease.lease_id, capability, "reserve", {
                "method": "GET", "url": url, "action": "read", "reservation_key": "exact-reservation-1",
            })
            executor = ProxiedHttpExecutor(
                PolicyEnforcer(policy), proxy, reserve_request=lambda *_args: None,
                grant_for_ticket=lambda _ticket: reservation["grant"],
            )
            exchange = executor.request(mission, method="GET", url=url, action="read")
            raw = exchange.artifact_bytes()
            payload = capture_payload(raw, mission)
            uploaded = authority.dispatch(mission.ticket_id, lease.lease_id, capability,
                                          "artifact_put", {
                "body_b64": base64.b64encode(raw).decode(),
            })
            assert uploaded["sha256"] == payload["evidence_hash"]

            # The journal survives a relay/controller process restart when the
            # private key is reprovisioned; the worker's grant does not.
            reopened = RelayDigestJournal(path, key=key)
            authority.relay_journal = reopened
            proxy._state.journal = reopened
            assert authority.dispatch(mission.ticket_id, lease.lease_id, capability,
                                      "workflow_record", {"capture": payload}) == {"accepted": True}
            assert len(store.captures) == 1
            assert store.artifact_refs == [payload["evidence_hash"]]
            assert proxy.request_count == 1
            restarted_authority = LeaseRpcAuthority(
                store, policy, proxy, secure, relay_journal=reopened,
            )
            with pytest.raises(LeaseRpcDenied, match="Unknown lease capability"):
                restarted_authority.dispatch(
                    mission.ticket_id, lease.lease_id, capability,
                    "workflow_record", {"capture": payload},
                )
            raw_db = path.read_bytes()
            for secret in (
                b"synthetic-relay-response-secret", b"synthetic-url-secret",
                b"synthetic-test-password", reservation["grant"].encode(),
            ):
                assert secret not in raw_db
            assert path.stat().st_mode & 0o077 == 0


def test_result_and_negative_refs_require_receipted_uploaded_exchange(tmp_path: Path) -> None:
    with target() as base:
        _path, _key, journal, url, policy, mission, lease, store, _artifacts = scenario(tmp_path, base)
        secure = SecureArtifactStore(tmp_path / "artifacts", key=b"1" * 32)
        with start_egress_proxy(
            policy, strict_grants=True, ticket_admission=lambda ticket: ticket == mission,
            grant_active=lambda _ticket_id: store.active, journal=journal,
        ) as proxy:
            authority = LeaseRpcAuthority(store, policy, proxy, secure, relay_journal=journal)
            capability = authority.register(
                lease, mode="authenticated_discovery", password="synthetic-test-password",
                tenant="tenant-local", login_url=base + "/login", identity_url=url,
            )
            reservation = authority.dispatch(mission.ticket_id, lease.lease_id, capability, "reserve", {
                "method": "GET", "url": url, "action": "read", "reservation_key": "exact-reservation-1",
            })
            executor = ProxiedHttpExecutor(
                PolicyEnforcer(policy), proxy, reserve_request=lambda *_args: None,
                grant_for_ticket=lambda _ticket: reservation["grant"],
            )
            raw = executor.request(mission, method="GET", url=url, action="read").artifact_bytes()
            valid = authority.dispatch(mission.ticket_id, lease.lease_id, capability,
                                       "artifact_put", {"body_b64": base64.b64encode(raw).decode()})["sha256"]
            authority.assert_relay_result_evidence(lease, (valid,))

            forged = authority.dispatch(mission.ticket_id, lease.lease_id, capability,
                                        "artifact_put", {"body_b64": base64.b64encode(
                                            b'{"worker_claim":"synthetic private data"}').decode()})["sha256"]
            assert forged in store.artifact_refs  # Provenance alone is insufficient.
            with pytest.raises(LeaseRpcDenied, match="matching relay bytes"):
                authority.assert_relay_result_evidence(lease, (valid, forged))

            changed = json.loads(raw)
            changed["response_body_b64"] = base64.b64encode(b"forged response").decode()
            forged_receipt = authority.dispatch(
                mission.ticket_id, lease.lease_id, capability, "artifact_put",
                {"body_b64": base64.b64encode(json.dumps(changed).encode()).decode()},
            )["sha256"]
            with pytest.raises(LeaseRpcDenied, match="matching relay bytes"):
                authority.assert_relay_result_evidence(lease, (forged_receipt,))

            # Exercise the observed-read negative-proof RPC gate with the same
            # active lease. Its production registration requires an accepted
            # descriptor, which this transport fixture does not construct.
            authority._sessions[lease.lease_id].mode = "observed_read"
            with pytest.raises(LeaseRpcDenied, match="matching relay bytes"):
                authority.dispatch(mission.ticket_id, lease.lease_id, capability,
                                   "negative_proof", {
                                       "baseline_artifacts": [valid],
                                       "control_artifacts": [forged],
                                       "tested_artifacts": [valid],
                                   })
            with pytest.raises(LeaseRpcDenied, match="typed artifact roles"):
                authority.dispatch(mission.ticket_id, lease.lease_id, capability,
                                   "negative_proof", {
                                       "baseline_artifacts": valid,
                                       "control_artifacts": [valid],
                                       "tested_artifacts": [valid],
                                   })


def test_missing_or_changed_relay_bytes_never_become_accepted_capture(tmp_path: Path) -> None:
    with target() as base:
        path, key, journal, url, policy, mission, lease, store, artifacts = scenario(tmp_path, base)
        with start_egress_proxy(
            policy, strict_grants=True, ticket_admission=lambda ticket: ticket == mission,
            grant_active=lambda _ticket_id: store.active, journal=journal,
        ) as proxy:
            authority = LeaseRpcAuthority(store, policy, proxy, artifacts, relay_journal=journal)
            capability = authority.register(
                lease, mode="authenticated_discovery", password="synthetic-test-password",
                tenant="tenant-local", login_url=base + "/login", identity_url=url,
            )
            reservation = authority.dispatch(mission.ticket_id, lease.lease_id, capability, "reserve", {
                "method": "GET", "url": url, "action": "read", "reservation_key": "exact-reservation-1",
            })
            executor = ProxiedHttpExecutor(
                PolicyEnforcer(policy), proxy, reserve_request=lambda *_args: None,
                grant_for_ticket=lambda _ticket: reservation["grant"],
            )
            raw = executor.request(mission, method="GET", url=url, action="read").artifact_bytes()
            payload = capture_payload(raw, mission)
            with pytest.raises(LeaseRpcDenied, match="matching relay bytes"):
                authority.dispatch(mission.ticket_id, lease.lease_id, capability,
                                   "workflow_record", {"capture": payload})
            assert not store.captures

            missing_receipt = json.loads(raw)
            missing_receipt["response_headers"] = [
                pair for pair in missing_receipt["response_headers"]
                if pair[0].lower() != "x-swarm-egress-receipt"
            ]
            artifacts.raw[payload["evidence_hash"]] = json.dumps(missing_receipt).encode()
            with pytest.raises(LeaseRpcDenied, match="matching relay bytes"):
                authority.dispatch(mission.ticket_id, lease.lease_id, capability,
                                   "workflow_record", {"capture": payload})
            assert not store.captures

            wrong_receipt = json.loads(raw)
            for pair in wrong_receipt["response_headers"]:
                if pair[0].lower() == "x-swarm-egress-receipt":
                    pair[1] = "A" * 32
            artifacts.raw[payload["evidence_hash"]] = json.dumps(wrong_receipt).encode()
            with pytest.raises(LeaseRpcDenied, match="matching relay bytes"):
                authority.dispatch(mission.ticket_id, lease.lease_id, capability,
                                   "workflow_record", {"capture": payload})
            assert not store.captures

            changed = json.loads(raw)
            changed["request_headers"].append(["X-Claimed-Control", "forged"])
            artifacts.raw[payload["evidence_hash"]] = json.dumps(changed).encode()
            with pytest.raises(LeaseRpcDenied, match="matching relay bytes"):
                authority.dispatch(mission.ticket_id, lease.lease_id, capability,
                                   "workflow_record", {"capture": payload})
            assert not store.captures

            changed = json.loads(raw)
            changed["response_body_b64"] = "Zm9yZ2Vk"
            artifacts.raw[payload["evidence_hash"]] = json.dumps(changed).encode()
            with pytest.raises(LeaseRpcDenied, match="matching relay bytes"):
                authority.dispatch(mission.ticket_id, lease.lease_id, capability,
                                   "workflow_record", {"capture": payload})
            assert not store.captures

            artifacts.raw[payload["evidence_hash"]] = raw
            wrong_key = RelayDigestJournal(path, key=b"another-controller-key-not-for-this-run!")
            authority.relay_journal = wrong_key
            with pytest.raises(LeaseRpcDenied, match="matching relay bytes"):
                authority.dispatch(mission.ticket_id, lease.lease_id, capability,
                                   "workflow_record", {"capture": payload})
            assert not store.captures

            authority.relay_journal = journal
            assert authority.dispatch(mission.ticket_id, lease.lease_id, capability,
                                      "workflow_record", {"capture": payload}) == {"accepted": True}
            duplicate = dict(payload)
            from uuid import uuid4
            duplicate["capture_id"] = str(uuid4())
            with pytest.raises(LeaseRpcDenied, match="matching relay bytes"):
                authority.dispatch(mission.ticket_id, lease.lease_id, capability,
                                   "workflow_record", {"capture": duplicate})
            assert len(store.captures) == 1


def test_relay_journal_outage_fails_closed_before_capture(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    with target() as base:
        _path, _key, journal, url, policy, mission, lease, store, artifacts = scenario(tmp_path, base)
        with start_egress_proxy(
            policy, strict_grants=True, ticket_admission=lambda ticket: ticket == mission,
            grant_active=lambda _ticket_id: store.active, journal=journal,
        ) as proxy:
            authority = LeaseRpcAuthority(store, policy, proxy, artifacts, relay_journal=journal)
            capability = authority.register(
                lease, mode="authenticated_discovery", password="synthetic-test-password",
                tenant="tenant-local", login_url=base + "/login", identity_url=url,
            )
            reservation = authority.dispatch(mission.ticket_id, lease.lease_id, capability, "reserve", {
                "method": "GET", "url": url, "action": "read", "reservation_key": "exact-reservation-1",
            })
            monkeypatch.setattr(journal, "record_forward", lambda **_kwargs: (_ for _ in ()).throw(OSError()))
            executor = ProxiedHttpExecutor(
                PolicyEnforcer(policy), proxy, reserve_request=lambda *_args: None,
                grant_for_ticket=lambda _ticket: reservation["grant"],
            )
            with pytest.raises(ProxyTransportError, match="RELAY_JOURNAL_UNAVAILABLE"):
                executor.request(mission, method="GET", url=url, action="read")
            assert not store.captures
            assert proxy.decisions[-1].reason == "RELAY_JOURNAL_UNAVAILABLE"
