"""The operator projection never turns durable state into demo or raw evidence."""

from __future__ import annotations

from contextlib import contextmanager
import json
import os
from pathlib import Path
from threading import Thread
from urllib.error import HTTPError
from urllib.request import Request, urlopen
from uuid import uuid4

import psycopg
from psycopg import sql
from psycopg.types.json import Jsonb
import pytest

from swarm_harness.contracts import EngagementPolicy
from swarm_harness.auth_discovery import AuthPlan, discovery_seed
from swarm_harness.live_console import (
    LiveConsoleSource, OperatorTokens, create_live_console_server,
)
from swarm_harness.storage import PostgresStore, migrate


OBSERVER = "operator-observer-" + "a" * 40
TRIAGER = "operator-triager-" + "b" * 40


@contextmanager
def _served(source, *, static_root: Path | None = None):
    server = create_live_console_server(
        source, OperatorTokens(OBSERVER, TRIAGER), static_root=static_root,
    )
    thread = Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{server.server_port}"
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=3)


def _get(url: str, *, token: str | None = None,
         headers: dict[str, str] | None = None):
    supplied = dict(headers or {})
    if token is not None:
        supplied["Authorization"] = "Bearer " + token
    return urlopen(Request(url, headers=supplied), timeout=5)


class FakeSource:
    private_secret = "PRIVATE_NOT_FOR_API"

    def engagements(self):
        return {"source": "LIVE", "engagements": [{
            "engagement_id": "eng-1", "created_at": "2027-01-01T10:00:00Z",
            "run_status": "READY",
        }]}

    def snapshot(self, engagement_id: str):
        if engagement_id != "eng-1":
            raise KeyError(engagement_id)
        return {"source": "LIVE", "engagement_id": engagement_id, "snapshot_seq": 2}

    def events(self, engagement_id: str, *, after: int, limit: int):
        if engagement_id != "eng-1":
            raise KeyError(engagement_id)
        return {"source": "LIVE", "after": after, "next_seq": after,
                "snapshot_seq": 2, "events": [], "limit_used": limit}


def test_live_api_requires_operator_token_and_same_origin(tmp_path: Path) -> None:
    root = tmp_path / "dist"
    (root / "assets").mkdir(parents=True)
    (root / "index.html").write_text("<main>Live shell</main>")
    (root / "assets" / "app.js").write_text("console.log('shell')")
    with _served(FakeSource(), static_root=root) as base:
        with pytest.raises(HTTPError) as missing:
            _get(base + "/api/v1/engagements")
        assert missing.value.code == 401
        with pytest.raises(HTTPError) as wrong:
            _get(base + "/api/v1/engagements", token="x" * 32)
        assert wrong.value.code == 401
        with pytest.raises(HTTPError) as cross_origin:
            _get(base + "/api/v1/engagements", token=OBSERVER,
                 headers={"Origin": "https://unrelated.example"})
        assert cross_origin.value.code == 403
        with _get(base + "/api/v1/engagements", token=OBSERVER) as response:
            data = json.load(response)
            assert response.headers["Cache-Control"] == "no-store"
            assert response.headers["Access-Control-Allow-Origin"] is None
        assert data["engagements"][0]["engagement_id"] == "eng-1"
        with _get(base + "/api/v1/engagements/eng-1/snapshot", token=TRIAGER) as response:
            assert json.load(response)["snapshot_seq"] == 2
        with _get(base + "/api/v1/engagements/eng-1/events?after=2", token=OBSERVER) as response:
            assert json.load(response)["next_seq"] == 2
        with pytest.raises(HTTPError) as malformed:
            _get(base + "/api/v1/engagements/eng-1/events?after=-1", token=OBSERVER)
        assert malformed.value.code == 400
        with _get(base + "/") as response:
            assert b"Live shell" in response.read()
        with _get(base + "/assets/app.js") as response:
            assert b"shell" in response.read()
        with pytest.raises(HTTPError) as traversal:
            _get(base + "/assets/../../private", token=OBSERVER)
        assert traversal.value.code == 404
    assert OBSERVER not in repr(OperatorTokens(OBSERVER, TRIAGER))
    with pytest.raises(ValueError, match="loopback"):
        create_live_console_server(FakeSource(), OperatorTokens(OBSERVER), host="0.0.0.0")


@pytest.fixture
def db_store():
    dsn = os.environ.get("TEST_DATABASE_URL")
    if not dsn:
        pytest.skip("set TEST_DATABASE_URL for PostgreSQL projection test")
    schema = "live_console_" + uuid4().hex
    migrate(dsn, schema)
    engagement_id = str(uuid4())
    store = PostgresStore(dsn, engagement_id, schema)
    policy = EngagementPolicy(
        engagement_id=engagement_id,
        allowed_origins=("http://127.0.0.1:12345",),
        allowed_personas=("owner", "peer"),
        allowed_actions=("authenticate", "read"),
        allowed_ip_networks=("127.0.0.1/32",),
        max_requests=20, max_model_cost_usd=1.0, allow_mutations=True,
    )
    store.admit_engagement(policy)
    try:
        yield store, policy
    finally:
        with psycopg.connect(dsn) as conn:
            conn.execute(sql.SQL("DROP SCHEMA {} CASCADE").format(sql.Identifier(schema)))


def test_live_projection_pages_durable_events_without_payload_leak(db_store) -> None:
    store, policy = db_store
    secret = "QUERY_SECRET_NOT_FOR_PROJECTION"
    plan = AuthPlan(
        "http://127.0.0.1:12345/session",
        "http://127.0.0.1:12345/api/me",
        {"owner": "tenant-a"}, lambda _persona: "synthetic-password",
    )
    ticket = discovery_seed(policy, plan, "owner")
    store.admit_ticket(ticket)
    with psycopg.connect(store.dsn) as conn:
        conn.execute(sql.SQL("SET search_path TO {}").format(sql.Identifier(store.schema)))
        conn.execute(
            """INSERT INTO events(engagement_id,ticket_id,event_type,payload)
               VALUES (%s,%s,'UNTRUSTED_EVENT',%s)""",
            (store.engagement_id, ticket.id, Jsonb({"secret": secret,
                                                   "reason": "private " + secret})),
        )
    source = LiveConsoleSource(store.dsn, store.schema)
    listed = source.engagements()
    assert any(item["engagement_id"] == store.engagement_id for item in listed["engagements"])
    snapshot = source.snapshot(store.engagement_id)
    assert snapshot["source"] == "LIVE"
    assert snapshot["counts"]["ready"] == 1
    assert snapshot["coverage_status"] == "UNASSESSED"
    assert snapshot["policy_sha256"] == store.policy_identity()[1]
    assert snapshot["tickets"][0]["ticket_id"] == ticket.id
    assert snapshot["tickets"][0]["target_label"] == "127.0.0.1/api/me"
    assert snapshot["snapshot_seq"] >= 3
    events = source.events(store.engagement_id, after=0, limit=2)
    assert len(events["events"]) == 2
    assert events["next_seq"] == events["events"][-1]["event_id"]
    later = source.events(store.engagement_id, after=events["next_seq"])
    assert later["events"][-1]["kind"] == "OTHER_EVENT"
    assert secret not in json.dumps((snapshot, events, later))
    empty = source.events(store.engagement_id, after=later["next_seq"])
    assert empty["events"] == [] and empty["next_seq"] == later["next_seq"]
    with pytest.raises(ValueError):
        source.events(store.engagement_id, limit=101)
    with pytest.raises(KeyError):
        source.snapshot("absent-engagement")


def test_failure_projection_classifies_fixed_and_legacy_reasons(db_store) -> None:
    store, policy = db_store
    plan = AuthPlan(
        "http://127.0.0.1:12345/session",
        "http://127.0.0.1:12345/api/me",
        {"owner": "tenant-a"}, lambda _persona: "synthetic-password",
    )
    ticket = discovery_seed(policy, plan, "owner")
    store.admit_ticket(ticket)
    cases = (
        ("TimeoutError", "TRANSPORT_FAILURE"),
        ("OSError", "TRANSPORT_FAILURE"),
        ("LeaseLost", "LEASE_LOST"),
        ("CancelledError", "WORKER_CANCELLED"),
        ("ConnectionError: legacy private detail", "TRANSPORT_FAILURE"),
        ("WorkerException", "UNCLASSIFIED_FAILURE"),
    )
    with psycopg.connect(store.dsn) as conn:
        conn.execute(sql.SQL("SET search_path TO {}").format(sql.Identifier(store.schema)))
        for reason, _expected in cases:
            conn.execute(
                """INSERT INTO events(engagement_id,ticket_id,event_type,payload)
                   VALUES (%s,%s,'WORKER_FAILURE',%s)""",
                (store.engagement_id, ticket.id, Jsonb({"reason": reason})),
            )
    projected = LiveConsoleSource(store.dsn, store.schema).events(store.engagement_id)
    failure_codes = [item["reason_code"] for item in projected["events"]
                     if item["kind"] == "WORKER_FAILURE"]
    assert failure_codes == [expected for _reason, expected in cases]
    assert "legacy private detail" not in json.dumps(projected)
