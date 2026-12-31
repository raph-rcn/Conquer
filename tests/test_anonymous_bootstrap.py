"""Local-only bounds and redaction checks for anonymous first-origin capture."""

from __future__ import annotations

import asyncio
import base64
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from decimal import Decimal
import hashlib
import json
from pathlib import Path
import time
from types import SimpleNamespace
from uuid import uuid4

import pytest

from swarm_harness.anonymous_bootstrap import (
    AnonymousBootstrapWorker, bootstrap_seed, redacted_bootstrap_artifact,
    require_bootstrap_ticket, validate_redacted_bootstrap_artifact,
)
from swarm_harness.bootstrap_entry import (
    admit_bootstrap, load_bootstrap_config, review_bootstrap,
)
from swarm_harness.coordination import Lease, RunState, RunSummary, WorkerVerdict
from swarm_harness.http_executor import CapturedExchange
from swarm_harness.isolated_rpc_controller import LeaseRpcAuthority, LeaseRpcDenied
from swarm_harness.program_brief import BriefGateDenied, TRUSTED_SKINCLUB_PROFILE_SHA256
from swarm_harness.proxied_http import ProxyBlocked, ProxyTransportError


_PROFILE = Path(__file__).resolve().parents[1] / "engagements" / "skinclub-public.profile.json"


def _doc() -> dict:
    now = datetime.now(timezone.utc)
    return {
        "version": 1,
        "engagement_id": "bootstrap-" + uuid4().hex,
        "origin": "http://127.0.0.1:8000",
        "pinned_ips": ["127.0.0.1"],
        "starts_at": (now - timedelta(minutes=1)).isoformat(),
        "ends_at": (now + timedelta(minutes=10)).isoformat(),
        "max_requests_per_second": 0.5,
        "researcher_marker": "SyntheticPilot",
        "program_brief": {
            "source_url": "https://example.test/authorized-synthetic-brief",
            "sha256": "a" * 64,
        },
    }


def _config(tmp_path: Path, row: dict):
    path = tmp_path / "bootstrap.json"
    path.write_text(json.dumps(row), encoding="utf-8")
    return load_bootstrap_config(path, allow_loopback_fixture=True)


def _exchange(url: str) -> CapturedExchange:
    body = (b'<a href="/signup">Sign up</a><form method="post" action="/login">'
            b'</form><a href="https://steamcommunity.com/login">Steam</a>'
            b'<a href="/auth?token=private">Query</a><a href="/about">About</a>')
    return CapturedExchange(
        "GET", url, (("X-Bug-Bounty", "SyntheticPilot"),), b"", 200,
        (("Content-Type", "text/html; charset=utf-8"), ("Set-Cookie", "session=private")),
        body, "127.0.0.1",
    )


def test_seed_is_exact_one_get_and_public_loader_requires_https(tmp_path: Path) -> None:
    row = _doc()
    path = tmp_path / "bootstrap.json"
    path.write_text(json.dumps(row), encoding="utf-8")
    with pytest.raises(ValueError, match="HTTPS"):
        load_bootstrap_config(path)
    config = load_bootstrap_config(path, allow_loopback_fixture=True)
    seed = config.seed
    assert seed.id == bootstrap_seed(config.policy).id
    assert seed.mission.persona == "anonymous"
    assert seed.mission.request_allowlist == (("GET", "http://127.0.0.1:8000/"),)
    assert seed.mission.request_budget == config.policy.max_requests == 1
    assert seed.max_attempts == 1 and not seed.replay_safe
    assert config.policy.allowed_methods == ("GET",)
    assert config.policy.allowed_actions == ("read",)
    require_bootstrap_ticket(config.policy, seed)
    with pytest.raises(BriefGateDenied, match="scope"):
        review_bootstrap(config, _PROFILE)
    with pytest.raises(BriefGateDenied, match="review is required"):
        admit_bootstrap(config, object(), review=None)


def test_code_pinned_review_accepts_only_the_selected_public_contract(tmp_path: Path) -> None:
    row = _doc()
    # Shape validation only: DNS pinning would reject this unrelated IP before I/O.
    # This test never provisions a relay or sends a public request.
    row.update(
        origin="https://www.skin.club", pinned_ips=["8.8.8.8", "1.1.1.1"],
        researcher_marker="CobaltStrike7",
        program_brief={
            "source_url": "https://bugcrowd.com/engagements/skinclub-public",
            "sha256": TRUSTED_SKINCLUB_PROFILE_SHA256,
        },
    )
    config = _config(tmp_path, row)
    review = review_bootstrap(config, _PROFILE)
    assert review.config_sha256 == config.config_sha256
    assert config.policy.allowed_origins == ("https://www.skin.club:443",)
    assert config.policy.allowed_ip_networks == ("8.8.8.8/32", "1.1.1.1/32")
    row["researcher_marker"] = "wrong"
    changed = _config(tmp_path, row)
    with pytest.raises(BriefGateDenied):
        review_bootstrap(changed, _PROFILE)


@pytest.mark.parametrize("field,value,match", [
    ("origin", "https://skin.club.evil.example", "globally routable"),
    ("pinned_ips", ["127.0.0.1/24"], "exact IP"),
    ("pinned_ips", ["127.0.0.1", "127.0.0.1"], "unique"),
    ("max_requests_per_second", 1, "rate"),
    ("researcher_marker", "bad\r\nheader", "marker"),
])
def test_bootstrap_config_rejects_unbounded_inputs(
    tmp_path: Path, field: str, value: object, match: str,
) -> None:
    row = _doc()
    row[field] = value
    with pytest.raises(ValueError, match=match):
        _config(tmp_path, row)


def test_redacted_artifact_never_contains_body_cookie_or_third_party_url(tmp_path: Path) -> None:
    config = _config(tmp_path, _doc())
    raw = redacted_bootstrap_artifact(_exchange(config.seed.mission.target_url), config.policy)
    row = validate_redacted_bootstrap_artifact(raw, config.policy)
    assert row["body_omitted"] is True
    assert row["schema"] == "anonymous-bootstrap-redacted-v2"
    assert row["redirect_location_state"] == "not_redirect"
    assert row["redirect_path_hint"] is None
    assert row["route_hints"] == [
        {"path": "/signup", "method": "GET", "source": "a", "tier": "HTML_ADVERTISED"},
        {"path": "/login", "method": "POST", "source": "form", "tier": "HTML_ADVERTISED"},
    ]
    assert b"session=private" not in raw
    assert b"steamcommunity" not in raw
    assert b"token=private" not in raw
    assert b"<a href" not in raw
    assert row["body_sha256"] == hashlib.sha256(_exchange(config.seed.mission.target_url).response_body).hexdigest()
    row["response_body"] = "secret"
    with pytest.raises(ValueError, match="unapproved fields"):
        validate_redacted_bootstrap_artifact(json.dumps(row).encode(), config.policy)
    with pytest.raises(ValueError, match="not JSON"):
        validate_redacted_bootstrap_artifact(
            raw.replace(b'"body_omitted":true',
                        b'"body_omitted":"private", "body_omitted":true'), config.policy,
        )


def test_in_scope_redirect_keeps_only_bounded_path_metadata(tmp_path: Path) -> None:
    config = _config(tmp_path, _doc())
    url = config.seed.mission.target_url
    redirected = CapturedExchange(
        "GET", url, (("X-Bug-Bounty", "SyntheticPilot"),), b"", 308,
        (("Location", "/en"), ("Set-Cookie", "session=private"),
         ("Content-Type", "text/html")),
        b'<a href="/signup">Not a landing-page observation</a>', "127.0.0.1",
    )
    raw = redacted_bootstrap_artifact(redirected, config.policy)
    row = validate_redacted_bootstrap_artifact(raw, config.policy)
    assert row["redirect_location_state"] == "safe_path"
    assert row["redirect_path_hint"] == "/en"
    assert row["route_hints"] == []
    assert b"session=private" not in raw and b"signup" not in raw
    private = CapturedExchange(
        "GET", url, (), b"", 302,
        (("Location", "/login?token=private"),), b"", "127.0.0.1",
    )
    redacted = validate_redacted_bootstrap_artifact(
        redacted_bootstrap_artifact(private, config.policy), config.policy,
    )
    assert redacted["redirect_location_state"] == "redacted"
    assert redacted["redirect_path_hint"] is None
    with pytest.raises(ValueError, match="exact origin"):
        redacted_bootstrap_artifact(CapturedExchange(
            "GET", url, (), b"", 302,
            (("Location", "https://outside.example/steal"),), b"", "127.0.0.1",
        ), config.policy)
    row["redirect_path_hint"] = "/api/../../secret"
    with pytest.raises(ValueError, match="unapproved fields"):
        validate_redacted_bootstrap_artifact(json.dumps(row).encode(), config.policy)
    row["redirect_location_state"] = ["safe_path"]
    with pytest.raises(ValueError, match="unapproved fields"):
        validate_redacted_bootstrap_artifact(json.dumps(row).encode(), config.policy)


def test_worker_uses_one_exact_get_and_returns_redacted_evidence(tmp_path: Path) -> None:
    config = _config(tmp_path, _doc())
    seed = config.seed
    lease = Lease(seed, "lease-synthetic", "worker-local", 1, time.monotonic() + 60,
                  seed.mission.idempotency_key)
    calls: list[tuple[str, str, str]] = []
    artifact: list[bytes] = []

    class Executor:
        def request(self, ticket, *, method, url, action, headers):
            assert ticket == seed.mission and headers == {}
            calls.append((method, url, action))
            return _exchange(url)

    def put(raw: bytes) -> str:
        artifact.append(raw)
        return hashlib.sha256(raw).hexdigest()

    worker = AnonymousBootstrapWorker(config.policy, lambda _lease: Executor(), put)
    result = asyncio.run(worker.execute(lease))
    assert calls == [("GET", seed.mission.target_url, "read")]
    assert result.verdict is WorkerVerdict.OBSERVED
    assert result.evidence_ids == (hashlib.sha256(artifact[0]).hexdigest(),)
    assert "untested" in result.detail


@pytest.mark.parametrize("error,verdict", [
    (ProxyBlocked("SCOPE_REDIRECT_BLOCKED"), WorkerVerdict.BLOCKED),
    (ProxyTransportError("UPSTREAM_UNAVAILABLE"), WorkerVerdict.INCOMPLETE),
])
def test_one_request_bootstrap_records_relay_block_without_artifact(
    tmp_path: Path, error: Exception, verdict: WorkerVerdict,
) -> None:
    config = _config(tmp_path, _doc())
    seed = config.seed
    lease = Lease(seed, "lease-synthetic", "worker-local", 1,
                  time.monotonic() + 60, seed.mission.idempotency_key)

    class Executor:
        def request(self, *_args, **_kwargs):
            raise error

    worker = AnonymousBootstrapWorker(
        config.policy, lambda _lease: Executor(),
        lambda _raw: pytest.fail("a blocked response has no accepted artifact"),
    )
    result = asyncio.run(worker.execute(lease))
    assert result.verdict is verdict
    assert result.evidence_ids == ()
    assert "bootstrap" in result.detail.lower()


def test_worker_records_redirect_without_a_second_request(tmp_path: Path) -> None:
    config = _config(tmp_path, _doc())
    seed = config.seed
    lease = Lease(seed, "lease-redirect", "worker-local", 1, time.monotonic() + 60,
                  seed.mission.idempotency_key)
    calls: list[str] = []
    captured: list[bytes] = []

    class Executor:
        def request(self, _ticket, *, method, url, action, headers):
            assert (method, action, headers) == ("GET", "read", {})
            calls.append(url)
            return CapturedExchange("GET", url, (), b"", 308,
                                    (("Location", "/en"),), b"", "127.0.0.1")

    def put(raw: bytes) -> str:
        captured.append(raw)
        return hashlib.sha256(raw).hexdigest()

    result = asyncio.run(AnonymousBootstrapWorker(
        config.policy, lambda _lease: Executor(), put,
    ).execute(lease))
    assert calls == [seed.mission.target_url]
    assert result.verdict is WorkerVerdict.OBSERVED
    assert "not fetched" in result.detail
    assert json.loads(captured[0])["redirect_path_hint"] == "/en"


def test_controller_mints_no_auth_and_accepts_only_one_redacted_artifact(tmp_path: Path) -> None:
    config = _config(tmp_path, _doc())
    seed = config.seed
    lease = Lease(seed, "lease-synthetic", "worker-local", 1, time.monotonic() + 60,
                  seed.mission.idempotency_key)

    class Store:
        def __init__(self) -> None:
            self.recorded: list[tuple] = []

        def current_lease_id(self, *_args):
            return lease.lease_id

        def record_artifact(self, *args, **kwargs):
            self.recorded.append((*args, kwargs))

    class Artifacts:
        objects = tmp_path / "objects"

        def put(self, raw):
            self.raw = raw
            return hashlib.sha256(raw).hexdigest()

    store, artifacts = Store(), Artifacts()
    authority = LeaseRpcAuthority(store, config.policy, SimpleNamespace(), artifacts)
    capability = authority.register_anonymous(lease)
    context = authority.dispatch(seed.id, lease.lease_id, capability, "context", {})
    assert context["mode"] == "anonymous_bootstrap" and context["auth"] is None
    with pytest.raises(LeaseRpcDenied, match="raw artifacts"):
        authority.dispatch(seed.id, lease.lease_id, capability, "artifact_put", {
            "body_b64": base64.b64encode(b"private response").decode(),
        })
    raw = redacted_bootstrap_artifact(_exchange(seed.mission.target_url), config.policy)
    reply = authority.dispatch(seed.id, lease.lease_id, capability, "bootstrap_redacted_put", {
        "body_b64": base64.b64encode(raw).decode(),
    })
    assert reply["sha256"] == hashlib.sha256(raw).hexdigest()
    assert artifacts.raw == raw and store.recorded[0][4] is True
    assert store.recorded[0][5]["producer_lease"] is lease
    with pytest.raises(LeaseRpcDenied, match="One redacted"):
        authority.dispatch(seed.id, lease.lease_id, capability, "bootstrap_redacted_put", {
            "body_b64": base64.b64encode(raw).decode(),
        })
    authority.revoke(lease.lease_id)
    with pytest.raises(LeaseRpcDenied, match="Unknown lease"):
        authority.dispatch(seed.id, lease.lease_id, capability, "context", {})


def test_cli_reviews_before_artifact_key_or_database(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    from swarm_harness import cli

    row = _doc()
    row.update(
        origin="https://www.skin.club", pinned_ips=["8.8.8.8"],
        researcher_marker="wrong",
        program_brief={
            "source_url": "https://bugcrowd.com/engagements/skinclub-public",
            "sha256": TRUSTED_SKINCLUB_PROFILE_SHA256,
        },
    )
    path = tmp_path / "bootstrap.json"
    path.write_text(json.dumps(row))
    monkeypatch.setattr(cli, "migrate", lambda *_args: pytest.fail("migration before review"))
    monkeypatch.setattr(cli, "read_external_artifact_key",
                        lambda *_args: pytest.fail("key read before review"))
    with pytest.raises(SystemExit) as stopped:
        cli.main([
            "engagement-bootstrap", "--config", str(path),
            "--program-profile", str(_PROFILE),
            "--database-url", "postgresql://unused.invalid/none",
            "--compose-file", str(_PROFILE), "--project", "noiofixture",
            "--pinned-image", "local.test/worker@sha256:" + "a" * 64,
            "--artifact-root", str(tmp_path / "artifacts"),
            "--artifact-key-file", str(tmp_path / "nonexistent"),
        ])
    assert stopped.value.code == 2


@pytest.mark.parametrize("observed,blocked,incomplete,expected_exit", [
    (1, 0, 0, 0),
    (0, 1, 0, 1),
    (0, 0, 1, 1),
])
def test_cli_bootstrap_exit_reflects_capture_not_drained_queue(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str], observed: int, blocked: int,
    incomplete: int, expected_exit: int,
) -> None:
    from swarm_harness import cli

    config = _config(tmp_path, _doc())
    monkeypatch.setattr(cli, "load_bootstrap_config", lambda _path: config)
    monkeypatch.setattr(cli, "review_bootstrap", lambda *_args: SimpleNamespace(
        profile_sha256="a" * 64,
    ))
    monkeypatch.setattr(cli, "DockerComposeBoundary", lambda *_args: object())
    monkeypatch.setattr(cli, "validate_pinned_image_reference", lambda *_args: None)
    monkeypatch.setattr(cli, "read_external_artifact_key", lambda *_args: b"0" * 32)
    monkeypatch.setattr(cli, "migrate", lambda *_args: None)
    monkeypatch.setattr(cli, "PostgresStore", lambda *_args, **_kwargs: object())
    monkeypatch.setattr(cli, "admit_bootstrap", lambda *_args, **_kwargs: None)

    @contextmanager
    def provision(*_args, **_kwargs):
        yield SimpleNamespace(worker=object(), proxy=SimpleNamespace(decisions=()))

    async def run(*_args, **_kwargs):
        return RunSummary(RunState.DRAINED, observed, 0, 0, blocked,
                          incomplete, 0, Decimal("0"), (), observed=observed)

    monkeypatch.setattr(cli, "provision_local_live_runtime", provision)
    monkeypatch.setattr(cli, "run_prepared_bootstrap", run)
    result = cli.main([
        "engagement-bootstrap", "--config", str(tmp_path / "bootstrap.json"),
        "--program-profile", str(_PROFILE),
        "--database-url", "postgresql://unused.invalid/none",
        "--compose-file", str(_PROFILE), "--project", "bootstrapoutcometest",
        "--pinned-image", "local.test/worker@sha256:" + "a" * 64,
        "--artifact-root", str(tmp_path / "artifacts"),
        "--artifact-key-file", str(tmp_path / "unused-key"),
    ])
    payload = json.loads(capsys.readouterr().out)
    assert result == expected_exit
    assert payload["state"] == "DRAINED"
    assert (payload["observed"], payload["blocked"], payload["incomplete"]) == (
        observed, blocked, incomplete,
    )
