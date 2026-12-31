"""Secret-free local admission tests for the first live-pilot contract."""

from __future__ import annotations

import asyncio
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from decimal import Decimal
import json
import os
from pathlib import Path
import sys
from types import SimpleNamespace
from uuid import uuid4

import psycopg
from psycopg import sql
import pytest

import swarm_harness.live_engagement as live_engagement
import swarm_harness.cli as cli
from swarm_harness.cli import main
from swarm_harness.coordination import RunState, RunSummary
from swarm_harness.egress_proxy import EgressLimits, start_egress_proxy
from swarm_harness.isolated_coordination import (
    DockerComposeBoundary, DockerComposeRpcLeaseWorker, IsolationUnavailable,
    RpcTicketModes,
)
from swarm_harness.isolated_rpc_controller import LeaseRpcAuthority
from swarm_harness.live_engagement import (
    LiveConfigError, admit_live_engagement, load_live_config,
    review_live_engagement, run_prepared_engagement,
)
from swarm_harness.program_brief import (
    BriefGateDenied, TRUSTED_SKINCLUB_PROFILE_SHA256,
)
from swarm_harness.relay_digest_journal import RelayDigestJournal
from swarm_harness.storage import PostgresStore, migrate
from swarm_harness.secure_artifacts import SecureArtifactStore


def _document(*, engagement_id: str | None = None) -> dict:
    now = datetime.now(timezone.utc)
    base = "http://127.0.0.1:8000"
    return {
        "version": 1,
        "program_brief": {
            "source_url": "https://example.test/authorized-program-brief",
            "sha256": "a" * 64,
        },
        "policy": {
            "engagement_id": engagement_id or "pilot-" + uuid4().hex,
            "allowed_origins": [base],
            "allowed_personas": ["owner", "peer"],
            "allowed_actions": ["authenticate", "read"],
            "allowed_methods": ["GET", "POST"],
            "required_request_headers": {"X-Bug-Bounty": "SyntheticPilot"},
            "allowed_ip_networks": ["127.0.0.1/32"],
            "excluded_path_prefixes": ["/excluded"],
            "starts_at": (now - timedelta(minutes=1)).isoformat(),
            "ends_at": (now + timedelta(hours=1)).isoformat(),
            "max_requests": 80,
            "max_model_cost_usd": 0,
            "max_concurrency": 2,
            "max_requests_per_second": 2.0,
            "max_request_burst": 4,
            "allow_mutations": False,
            "artifact_retention_days": 7,
            "max_tickets": 100,
            "max_ticket_depth": 8,
        },
        "authentication": {
            "mode": "bearer_json",
            "login_url": base + "/session",
            "identity_url": base + "/api/me",
            "personas": {
                "owner": {"tenant": "tenant-owner", "password_env": "PILOT_OWNER_PASSWORD"},
                "peer": {"tenant": "tenant-peer", "password_env": "PILOT_PEER_PASSWORD"},
            },
        },
        "cleanup": {"persistent_effects": "forbidden"},
    }


def _write(path: Path, document: dict) -> Path:
    path.write_text(json.dumps(document, sort_keys=True), encoding="utf-8")
    return path


def _synthetic_test_review(
    monkeypatch: pytest.MonkeyPatch, config: live_engagement.LiveEngagementConfig,
):
    """Explicit loopback-only fake review; production always loads a code-pinned profile."""

    class LoopbackTestProfile:
        source_url = config.program_brief.source_url
        sha256 = config.program_brief.sha256

        @staticmethod
        def select_exact_origins(origins):
            if origins != ("http://127.0.0.1:8000",):
                raise BriefGateDenied("synthetic review accepts loopback only")
            return origins

        @staticmethod
        def check_researcher_header(headers, _username):
            if headers != {"X-Bug-Bounty": "SyntheticPilot"}:
                raise BriefGateDenied("synthetic marker differs")

        @staticmethod
        def check_pilot_bounds(**bounds):
            if bounds["allow_mutations"] or bounds["max_requests"] > 80:
                raise BriefGateDenied("synthetic bounds exceeded")

    monkeypatch.setattr(
        live_engagement, "load_trusted_skinclub_profile", lambda _path: LoopbackTestProfile(),
    )
    return review_live_engagement(config, "synthetic-loopback-test-profile")


def _reviewed_document() -> dict:
    """Synthetic config-shaped review check; no request is sent to this hostname."""

    document = _document()
    base = "https://api.skin.club"
    document["program_brief"] = {
        "source_url": "https://bugcrowd.com/engagements/skinclub-public",
        "sha256": TRUSTED_SKINCLUB_PROFILE_SHA256,
    }
    document["policy"].update(
        allowed_origins=[base], allowed_ip_networks=["203.0.113.1/32"],
        required_request_headers={"X-Bug-Bounty": "CobaltStrike7"},
        max_requests_per_second=0.5, max_request_burst=1,
    )
    document["authentication"]["login_url"] = base + "/session"
    document["authentication"]["identity_url"] = base + "/api/me"
    return document


_PINNED_PROFILE = Path(__file__).resolve().parents[1] / "engagements" / "skinclub-public.profile.json"


def test_review_requires_code_pinned_profile_and_exact_public_pilot_bounds(tmp_path: Path) -> None:
    document = _reviewed_document()
    config = load_live_config(_write(tmp_path / "pilot.json", document))
    review = review_live_engagement(config, _PINNED_PROFILE)
    assert review.config_sha256 == config.config_sha256
    assert review.profile_sha256 == TRUSTED_SKINCLUB_PROFILE_SHA256

    ipv6_document = {**document, "policy": {
        **document["policy"], "allowed_ip_networks": ["2001:db8::1/128"],
    }}
    ipv6_config = load_live_config(_write(tmp_path / "ipv6.json", ipv6_document))
    assert review_live_engagement(ipv6_config, _PINNED_PROFILE).config_sha256 == ipv6_config.config_sha256

    for changed in (
        {"program_brief": {**document["program_brief"], "sha256": "a" * 64}},
        {"policy": {**document["policy"], "allowed_origins": ["https://skin.club"]}},
        {"policy": {**document["policy"], "required_request_headers": {"X-Bug-Bounty": "wrong"}}},
        {"policy": {**document["policy"], "max_requests_per_second": 0.6}},
        {"policy": {**document["policy"], "allowed_ip_networks": ["203.0.113.0/24"]}},
        {"authentication": {**document["authentication"], "personas": {
            **document["authentication"]["personas"],
            "peer": {"tenant": "tenant-peer", "password_env": "PILOT_OWNER_PASSWORD"},
        }}},
    ):
        candidate_document = {**document, **changed}
        if "allowed_origins" in changed.get("policy", {}):
            base = candidate_document["policy"]["allowed_origins"][0]
            candidate_document["authentication"] = {
                **document["authentication"],
                "login_url": base + "/session", "identity_url": base + "/api/me",
            }
        candidate = load_live_config(_write(tmp_path / "changed.json", candidate_document))
        with pytest.raises(BriefGateDenied):
            review_live_engagement(candidate, _PINNED_PROFILE)

    altered_profile = tmp_path / "altered-profile.json"
    altered_profile.write_bytes(_PINNED_PROFILE.read_bytes() + b" ")
    with pytest.raises(BriefGateDenied, match="code-pinned"):
        review_live_engagement(config, altered_profile)


def test_admission_and_run_cannot_skip_or_reuse_review(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    config = load_live_config(_write(tmp_path / "pilot.json", _document()))
    with pytest.raises(BriefGateDenied, match="review is required"):
        admit_live_engagement(config, object())
    with pytest.raises(BriefGateDenied, match="review is required"):
        asyncio.run(run_prepared_engagement(
            config, object(), object(), object(), owner="operator",
        ))
    review = _synthetic_test_review(monkeypatch, config)
    changed = _document()
    changed["policy"]["engagement_id"] = config.policy.engagement_id
    changed["policy"]["max_requests"] = 79
    changed_config = load_live_config(_write(tmp_path / "changed.json", changed))
    with pytest.raises(BriefGateDenied, match="review is required"):
        admit_live_engagement(changed_config, object(), review=review)


def test_live_config_is_secret_free_and_seeds_are_restart_stable(tmp_path: Path) -> None:
    config = load_live_config(_write(tmp_path / "pilot.json", _document()))
    with pytest.raises(LiveConfigError, match="unset for persona owner"):
        config.auth_plan({})
    plan = config.auth_plan({
        "PILOT_OWNER_PASSWORD": "private-synthetic-owner",
        "PILOT_PEER_PASSWORD": "private-synthetic-peer",
    })
    assert "private-synthetic-owner" not in repr(config)
    assert "private-synthetic-owner" not in repr(plan)
    first, second = config.seed_tickets(plan), config.seed_tickets(plan)
    assert tuple(item.id for item in first) == tuple(item.id for item in second)
    assert len(first) == 2
    assert all(item.mission.request_allowlist == (
        ("POST", config.login_url), ("GET", config.identity_url),
    ) for item in first)
    assert all(item.mission.permitted_actions == ("authenticate", "read")
               for item in first)
    assert config.policy.engagement_contract_sha256 == config.config_sha256
    assert config.program_brief.source_url == "https://example.test/authorized-program-brief"


def test_live_html_seeds_are_exact_and_part_of_contract(tmp_path: Path) -> None:
    document = _document()
    home = "http://127.0.0.1:8000/home"
    document["html_discovery"] = {
        "seeds": [{"persona": "owner", "url": home}],
        "allowed_followup_prefixes": ["/api/", "/static/"],
    }
    config = load_live_config(_write(tmp_path / "html.json", document))
    plan = config.auth_plan({
        "PILOT_OWNER_PASSWORD": "private-synthetic-owner",
        "PILOT_PEER_PASSWORD": "private-synthetic-peer",
    })
    first, second = config.html_seed_tickets(plan), config.html_seed_tickets(plan)
    assert first == second and len(first) == 1
    assert first[0].mission.persona == "owner"
    assert first[0].mission.request_allowlist == (
        ("POST", config.login_url), ("GET", config.identity_url), ("GET", home),
    )
    assert first[0].mission.permitted_tools == ("proxied_http",)
    assert first[0].mission.request_budget == 6
    assert config.html_followup_prefixes == ("/api/", "/static/")
    assert first[0].id not in {seed.id for seed in config.seed_tickets(plan)}
    document["html_discovery"]["seeds"][0]["url"] = home + "/changed"
    assert load_live_config(_write(tmp_path / "changed.json", document)).config_sha256 != config.config_sha256


@pytest.mark.parametrize("change,match", [
    (lambda data: data["html_discovery"]["seeds"].append(
        {"persona": "owner", "url": "http://127.0.0.1:8000/home"}), "distinct"),
    (lambda data: data["html_discovery"]["seeds"][0].update(
        url="http://127.0.0.1:8000/home?session=x"), "route contract"),
    (lambda data: data["html_discovery"]["seeds"][0].update(
        url="https://outside.example/home"), "route contract"),
    (lambda data: data["html_discovery"]["seeds"][0].update(
        url="http://127.0.0.1:8000/excluded/private"), "route contract"),
    (lambda data: data["html_discovery"]["seeds"][0].update(
        persona="other"), "distinct"),
    (lambda data: data["html_discovery"].update(allowed_followup_prefixes=["/"]),
     "narrow"),
    (lambda data: data["html_discovery"].update(allowed_followup_prefixes=["/excluded/"]),
     "excluded"),
])
def test_live_html_contract_rejects_ambiguous_or_unisolated_seeds(
    tmp_path: Path, change, match: str,
) -> None:
    document = _document()
    document["html_discovery"] = {
        "seeds": [{"persona": "owner", "url": "http://127.0.0.1:8000/home"}],
        "allowed_followup_prefixes": ["/api/", "/static/"],
    }
    change(document)
    with pytest.raises(LiveConfigError, match=match):
        load_live_config(_write(tmp_path / "invalid-html.json", document))


def test_live_html_form_seed_preserves_csrf_preflight_and_nonreplayable_lease(
    tmp_path: Path,
) -> None:
    document = _document()
    home = "http://127.0.0.1:8000/home"
    preflight = "http://127.0.0.1:8000/sign-in/form"
    login = "http://127.0.0.1:8000/sign-in"
    document["authentication"].update(
        mode="cookie_form", login_url=login,
        form_recipe={
            "username_field": "username", "password_field": "password",
            "session_cookie_name": "session_cookie", "preflight_url": preflight,
            "csrf_input_name": "csrf", "csrf_form_field": "csrf",
            "preflight_cookie_name": "csrf_cookie",
        },
    )
    document["html_discovery"] = {
        "seeds": [{"persona": "owner", "url": home}],
        "allowed_followup_prefixes": ["/api/", "/static/"],
    }
    config = load_live_config(_write(tmp_path / "form-html.json", document))
    plan = config.auth_plan({
        "PILOT_OWNER_PASSWORD": "private-synthetic-owner",
        "PILOT_PEER_PASSWORD": "private-synthetic-peer",
    })
    seed, = config.html_seed_tickets(plan)
    assert seed.max_attempts == 1 and seed.replay_safe is False
    assert seed.mission.request_budget == 8
    assert seed.mission.request_allowlist == (
        ("GET", preflight), ("POST", login),
        ("GET", config.identity_url), ("GET", home),
    )
    document["policy"]["max_requests"] = 17
    with pytest.raises(LiveConfigError, match="reserved run capacity"):
        load_live_config(_write(tmp_path / "underbudgeted-form-html.json", document))


def test_explicit_form_recipe_keeps_preflight_within_admitted_methods(tmp_path: Path) -> None:
    document = _document()
    document["authentication"]["mode"] = "cookie_form"
    document["authentication"]["login_url"] = "http://127.0.0.1:8000/sign-in"
    document["authentication"]["form_recipe"] = {
        "username_field": "username", "password_field": "password",
        "session_cookie_name": "session_cookie",
        "preflight_url": "http://127.0.0.1:8000/sign-in/form",
        "csrf_input_name": "csrf", "csrf_form_field": "csrf",
        "preflight_cookie_name": "csrf_cookie",
    }
    config = load_live_config(_write(tmp_path / "form.json", document))
    plan = config.auth_plan({
        "PILOT_OWNER_PASSWORD": "private-synthetic-owner",
        "PILOT_PEER_PASSWORD": "private-synthetic-peer",
    })
    seeds = config.seed_tickets(plan)
    assert len(seeds) == 2
    assert all(item.replay_safe is False and item.max_attempts == 1 for item in seeds)
    assert all(item.mission.request_allowlist == (
        ("GET", "http://127.0.0.1:8000/sign-in/form"),
        ("POST", "http://127.0.0.1:8000/sign-in"),
        ("GET", "http://127.0.0.1:8000/api/me"),
    ) for item in seeds)


@pytest.mark.parametrize("change,match", [
    (lambda data: data["policy"].update(allowed_origins=["http://outside.test"]), "HTTPS"),
    (lambda data: data["policy"].update(allowed_methods=["GET", "POST", "DELETE"]), "GET and login POST"),
    (lambda data: data["policy"].update(allow_mutations=True), "allow_mutations=false"),
    (lambda data: data["program_brief"].update(sha256="untrusted"), "Program brief needs"),
    (lambda data: data["policy"].update(required_request_headers={"Authorization": "token"}),
     "unsupported fields"),
    (lambda data: data["policy"].update(allowed_ip_networks=["0.0.0.0/0"]), "default-route"),
    (lambda data: data["authentication"]["personas"]["owner"].update(password="inline"),
     "unsupported fields"),
    (lambda data: data["cleanup"].update(persistent_effects="best_effort"), "forbids"),
    (lambda data: data["policy"].update(max_requests_per_second=100.0), "budget"),
    (lambda data: data["authentication"].update(login_url="http://127.0.0.1:8000/session?token=x"),
     "query credentials"),
])
def test_live_config_rejects_unbounded_or_secret_contracts(
    tmp_path: Path, change, match: str,
) -> None:
    document = _document()
    change(document)
    with pytest.raises(LiveConfigError, match=match):
        load_live_config(_write(tmp_path / "pilot.json", document))


def test_duplicate_json_key_is_rejected(tmp_path: Path) -> None:
    path = tmp_path / "duplicate.json"
    path.write_text('{"version":1,"version":1}', encoding="utf-8")
    with pytest.raises(LiveConfigError, match="Duplicate"):
        load_live_config(path)


def test_program_brief_reference_is_part_of_immutable_contract(tmp_path: Path) -> None:
    document = _document()
    first = load_live_config(_write(tmp_path / "pilot.json", document))
    document["program_brief"]["sha256"] = "b" * 64
    second = load_live_config(_write(tmp_path / "pilot.json", document))
    assert first.config_sha256 != second.config_sha256


def test_run_requires_real_isolated_adapter_before_any_database_or_target_io(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    config = load_live_config(_write(tmp_path / "pilot.json", _document()))
    review = _synthetic_test_review(monkeypatch, config)
    plan = config.auth_plan({
        "PILOT_OWNER_PASSWORD": "private-synthetic-owner",
        "PILOT_PEER_PASSWORD": "private-synthetic-peer",
    })
    with pytest.raises(IsolationUnavailable, match="exact isolated controller"):
        asyncio.run(run_prepared_engagement(
            config, object(), plan, object(), owner="operator", review=review,
        ))


def test_cli_run_requires_explicit_runtime_inputs(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str],
) -> None:
    path = _write(tmp_path / "pilot.json", _document())
    _synthetic_test_review(monkeypatch, load_live_config(path))
    monkeypatch.setenv("PILOT_OWNER_PASSWORD", "private-synthetic-owner")
    monkeypatch.setenv("PILOT_PEER_PASSWORD", "private-synthetic-peer")
    with pytest.raises(SystemExit) as stopped:
        main(["engagement-run", "--config", str(path),
              "--program-profile", "synthetic-loopback-test-profile",
              "--database-url", "postgresql://unused.invalid/none"])
    assert stopped.value.code == 2
    error = capsys.readouterr().err
    assert "--compose-file" in error
    assert "private-synthetic" not in error


@pytest.mark.parametrize("blocked,incomplete,expected_exit", [
    (0, 0, 0), (1, 0, 1), (0, 1, 1),
])
def test_cli_run_wires_reviewed_local_runtime_without_target_io(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    blocked: int, incomplete: int, expected_exit: int,
) -> None:
    path = _write(tmp_path / "pilot.json", _document())
    _synthetic_test_review(monkeypatch, load_live_config(path))
    monkeypatch.setenv("PILOT_OWNER_PASSWORD", "private-synthetic-owner")
    monkeypatch.setenv("PILOT_PEER_PASSWORD", "private-synthetic-peer")
    key_path = tmp_path / "external-key.bin"
    key_path.write_bytes(os.urandom(32))
    key_path.chmod(0o600)
    steps: list[str] = []
    worker = object()

    original_review = cli.review_live_engagement
    original_read_key = cli.read_external_artifact_key

    def review(config, profile_path):
        steps.append("review")
        return original_review(config, profile_path)

    def read_key(file_path):
        steps.append("key")
        return original_read_key(file_path)

    def migrate_without_database(_dsn, _schema):
        steps.append("migrate")

    def admit(config, store, *, review):
        steps.append("admit")
        assert review.config_sha256 == config.config_sha256
        assert store.artifact_reader is not None
        return True, "v1", "synthetic-policy-hash"

    @contextmanager
    def provision(config, store, artifacts, plan, *, review, compose_file, project,
                  pinned_image, relay_journal_key):
        steps.append("provision")
        assert review.config_sha256 == config.config_sha256
        assert store.artifact_reader is not None
        assert artifacts.retention_days == config.policy.artifact_retention_days
        assert plan.password_for_persona("owner") == "private-synthetic-owner"
        assert compose_file.is_file() and project == "syntheticpilot"
        assert pinned_image.endswith("a" * 64)
        assert relay_journal_key == cli.derive_relay_journal_key(key_path.read_bytes())
        yield SimpleNamespace(worker=worker)

    async def run(config, store, plan, selected_worker, *, owner, review):
        steps.append("run")
        assert selected_worker is worker and owner == "local-controller"
        assert review.config_sha256 == config.config_sha256
        return RunSummary(RunState.DRAINED, 2, 0, 0, blocked, incomplete, 0,
                          Decimal("0"), (), observed=2 - blocked - incomplete)

    monkeypatch.setattr(cli, "review_live_engagement", review)
    monkeypatch.setattr(cli, "read_external_artifact_key", read_key)
    monkeypatch.setattr(cli, "migrate", migrate_without_database)
    monkeypatch.setattr(cli, "admit_live_engagement", admit)
    monkeypatch.setattr(cli, "provision_local_live_runtime", provision)
    monkeypatch.setattr(cli, "run_prepared_engagement", run)
    assert main([
        "engagement-run", "--config", str(path),
        "--program-profile", "synthetic-loopback-test-profile",
        "--database-url", "postgresql://unused.invalid/none",
        "--compose-file", str(Path(__file__).resolve().parents[1] / "compose.local-live.yaml"),
        "--project", "syntheticpilot", "--pinned-image", "local.test/worker@sha256:" + "a" * 64,
        "--artifact-root", str(tmp_path / "artifacts"),
        "--artifact-key-file", str(key_path),
    ]) == expected_exit
    output = capsys.readouterr().out
    assert json.loads(output)["state"] == "DRAINED"
    assert "private-synthetic" not in output
    assert steps == ["review", "key", "migrate", "admit", "provision", "run"]


def test_cli_run_rejects_missing_image_key_and_persona_before_database(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    path = _write(tmp_path / "pilot.json", _document())
    _synthetic_test_review(monkeypatch, load_live_config(path))
    monkeypatch.delenv("PILOT_OWNER_PASSWORD", raising=False)
    monkeypatch.delenv("PILOT_PEER_PASSWORD", raising=False)
    monkeypatch.setattr(cli, "migrate", lambda *_args: pytest.fail("database must not be used"))
    key_path = tmp_path / "external-key.bin"
    args = [
        "engagement-run", "--config", str(path),
        "--program-profile", "synthetic-loopback-test-profile",
        "--database-url", "postgresql://unused.invalid/none",
        "--compose-file", str(Path(__file__).resolve().parents[1] / "compose.local-live.yaml"),
        "--project", "syntheticpilot", "--pinned-image", "unpinned:latest",
        "--artifact-root", str(tmp_path / "artifacts"),
        "--artifact-key-file", str(key_path),
    ]
    with pytest.raises(SystemExit) as stopped:
        main(args)
    assert stopped.value.code == 2
    assert "manifest-digest" in capsys.readouterr().err

    image_index = args.index("--pinned-image") + 1
    args[image_index] = "local.test/worker@sha256:" + "a" * 64
    with pytest.raises(SystemExit) as stopped:
        main(args)
    assert stopped.value.code == 2
    assert "External artifact key is unavailable" in capsys.readouterr().err

    key_path.write_bytes(os.urandom(32))
    key_path.chmod(0o600)
    with pytest.raises(SystemExit) as stopped:
        main(args)
    assert stopped.value.code == 2
    assert "Credential reference is unset" in capsys.readouterr().err


def test_cli_requires_review_before_database_or_credential_access(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    path = _write(tmp_path / "pilot.json", _document())
    for command in ("engagement-init", "engagement-run"):
        with pytest.raises(SystemExit) as stopped:
            main([command, "--config", str(path),
                  "--database-url", "postgresql://unused.invalid/none"])
        assert stopped.value.code == 2
        assert "--program-profile" in capsys.readouterr().err

    # A self-declared matching digest is not a trusted reviewed profile.
    for command in ("engagement-init", "engagement-run"):
        runtime_args = ([
            "--compose-file", str(Path(__file__).resolve().parents[1] / "compose.local-live.yaml"),
            "--project", "syntheticpilot",
            "--pinned-image", "local.test/worker@sha256:" + "a" * 64,
            "--artifact-root", str(tmp_path / "artifacts"),
            "--artifact-key-file", str(tmp_path / "missing-key.bin"),
        ] if command == "engagement-run" else [])
        with pytest.raises(SystemExit) as stopped:
            main([command, "--config", str(path),
                  "--program-profile", str(_PINNED_PROFILE),
                  "--database-url", "postgresql://unused.invalid/none", *runtime_args])
        assert stopped.value.code == 2
        error = capsys.readouterr().err
        assert "brief reference differs" in error
        assert "Credential reference is unset" not in error


def test_console_cli_uses_loopback_and_never_prints_operator_token(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str],
) -> None:
    calls: dict[str, object] = {}

    class Server:
        server_port = 8766

        def serve_forever(self):
            calls["served"] = True

        def server_close(self):
            calls["closed"] = True

    def source(dsn: str, schema: str):
        calls["source"] = (dsn, schema)
        return object()

    def tokens(observer: str, triager: str | None):
        calls["tokens"] = (observer, triager)
        return object()

    def server(_source, _tokens, *, host: str, port: int, static_root):
        calls["binding"] = (host, port, static_root)
        return Server()

    monkeypatch.setitem(sys.modules, "swarm_harness.live_console", SimpleNamespace(
        LiveConsoleSource=source, OperatorTokens=tokens,
        create_live_console_server=server,
    ))
    monkeypatch.setenv("CONQUER_OPERATOR_TOKEN", "private-operator-token")
    monkeypatch.setenv("CONQUER_TRIAGER_TOKEN", "private-triager-token")
    assert main(["serve-console-api", "--database-url", "postgresql://unused.invalid/none",
                 "--port", "8766"]) == 0
    output = capsys.readouterr().out
    assert "127.0.0.1:8766" in output
    assert "private-operator-token" not in output
    assert calls["source"] == ("postgresql://unused.invalid/none", "public")
    assert calls["tokens"] == ("private-operator-token", "private-triager-token")
    assert calls["binding"] == ("127.0.0.1", 8766, None)
    assert calls["served"] is True and calls["closed"] is True


def test_engagement_init_persists_immutable_auth_contract_without_secrets(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    dsn = os.environ.get("TEST_DATABASE_URL")
    if not dsn:
        pytest.skip("set TEST_DATABASE_URL for PostgreSQL admission proof")
    schema = "live_entry_" + uuid4().hex
    document = _document()
    path = _write(tmp_path / "pilot.json", document)
    try:
        migrate(dsn, schema)
        config = load_live_config(path)
        review = _synthetic_test_review(monkeypatch, config)
        store = PostgresStore(dsn, config.policy.engagement_id, schema)
        assert admit_live_engagement(config, store, review=review)[0] is True
        assert admit_live_engagement(config, store, review=review)[0] is False
        assert main(["engagement-init", "--config", str(path),
                     "--program-profile", "synthetic-loopback-test-profile",
                     "--database-url", dsn, "--schema", schema]) == 0
        output = json.loads(capsys.readouterr().out)
        assert output["status"] == "EXISTING"
        assert output["config_sha256"] == config.config_sha256
        assert output["program_profile_sha256"] == config.program_brief.sha256
        assert [event["event_type"] for event in store.events()] == ["ENGAGEMENT_ADMITTED"]
        assert "PILOT_OWNER_PASSWORD" not in repr(store.events())
        document["authentication"]["personas"]["owner"]["tenant"] = "changed-tenant"
        changed = load_live_config(_write(path, document))
        with pytest.raises(ValueError, match="immutable"):
            admit_live_engagement(changed, store, review=_synthetic_test_review(monkeypatch, changed))
    finally:
        with psycopg.connect(dsn) as conn:
            conn.execute(sql.SQL("DROP SCHEMA IF EXISTS {} CASCADE").format(sql.Identifier(schema)))


def test_prepared_run_admits_stable_seeds_only_after_isolation_preflight(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    dsn = os.environ.get("TEST_DATABASE_URL")
    if not dsn:
        pytest.skip("set TEST_DATABASE_URL for PostgreSQL admission proof")
    config = load_live_config(_write(tmp_path / "pilot.json", _document()))
    review = _synthetic_test_review(monkeypatch, config)
    credential_environ = {
        "PILOT_OWNER_PASSWORD": "private-synthetic-owner",
        "PILOT_PEER_PASSWORD": "private-synthetic-peer",
    }
    monkeypatch.delenv("PILOT_OWNER_PASSWORD", raising=False)
    monkeypatch.delenv("PILOT_PEER_PASSWORD", raising=False)
    plan = config.auth_plan(credential_environ)
    schema = "live_run_" + uuid4().hex
    migrate(dsn, schema)
    store = PostgresStore(dsn, config.policy.engagement_id, schema)
    artifacts = SecureArtifactStore(tmp_path / "artifacts", key=os.urandom(32))
    journal = RelayDigestJournal(artifacts.root / "relay-digest.sqlite3", key=os.urandom(32))
    expected_ids = tuple(ticket.id for ticket in config.seed_tickets(plan))
    boundary = DockerComposeBoundary(
        Path(__file__).resolve().parents[1] / "compose.isolated-rpc-adapter-lab.yaml",
        "liveentrytest",
    )
    calls: list[tuple[int, int]] = []

    async def fake_run(run_store, _worker, *, max_workers, max_processed_tickets, **_kwargs):
        ready = await run_store.list_ready()
        assert tuple(sorted(ticket.id for ticket in ready)) == tuple(sorted(expected_ids))
        calls.append((max_workers, max_processed_tickets))
        return RunSummary(RunState.DRAINED, 0, 0, 0, 0, 0, 0, 0, ())

    monkeypatch.setattr(boundary.__class__, "verify", lambda *_args, **_kwargs: "pinned")
    monkeypatch.setattr(live_engagement, "run_isolated_coordinator", fake_run)
    try:
        with start_egress_proxy(
            config.policy,
            EgressLimits(allowed_methods=("GET", "POST"), max_requests=80,
                         requests_per_second=2.0, burst=4),
            strict_grants=True, ticket_admission=lambda _ticket: True,
            grant_active=lambda _ticket_id: True,
            journal=journal,
        ) as proxy:
            authority = LeaseRpcAuthority(
                store, config.policy, proxy, artifacts, relay_journal=journal,
            )
            worker = DockerComposeRpcLeaseWorker(
                store, boundary, authority, plan, RpcTicketModes(expected_ids),
            )
            assert asyncio.run(run_prepared_engagement(
                config, store, plan, worker, owner="operator", review=review,
                credential_environ=credential_environ,
            )).state is RunState.DRAINED
            assert asyncio.run(run_prepared_engagement(
                config, store, plan, worker, owner="operator", review=review,
                credential_environ=credential_environ,
            )).state is RunState.DRAINED
        assert calls == [(2, 100), (2, 100)]
        assert len([event for event in store.events()
                    if event["event_type"] == "TICKET_ADMITTED"]) == 2
    finally:
        with psycopg.connect(dsn) as conn:
            conn.execute(sql.SQL("DROP SCHEMA IF EXISTS {} CASCADE").format(sql.Identifier(schema)))
