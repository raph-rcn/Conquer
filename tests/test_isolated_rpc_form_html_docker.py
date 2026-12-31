"""Disposable Docker proof of form-cookie HTML follow-up and session rotation."""

from __future__ import annotations

import asyncio
from contextlib import ExitStack
from datetime import datetime, timedelta, timezone
from decimal import Decimal
import os
from pathlib import Path
import shutil
import subprocess
from threading import Thread
import time
from uuid import uuid4

import pytest

from swarm_harness.auth_discovery import AuthPlan, DiscoveryBlocked
from swarm_harness.autonomous_html import AutonomousHtmlRouteController, HtmlLoopLimits
from swarm_harness.contracts import EngagementPolicy
from swarm_harness.egress_proxy import EgressLimits, start_egress_proxy
from swarm_harness.form_target import FormCase, FormReadBehavior, start_form_target
from swarm_harness.html_discovery import RouteTier, html_seed
from swarm_harness.isolated_coordination import (
    DockerComposeBoundary, DockerComposeRpcLeaseWorker, RpcTicketModes,
    run_isolated_coordinator,
)
from swarm_harness.isolated_rpc_controller import LeaseRpcAuthority, LeaseRpcServer
from swarm_harness.isolated_worker_lab import _BridgeServer, _bridge_type
from swarm_harness.secure_artifacts import SecureArtifactStore
from swarm_harness.storage import PostgresStore, migrate

from test_isolated_rpc_adapter_docker import (
    COMPOSE, _drop_schema, _fixture_containers, _pinned_image, _run,
)


def test_digest_pinned_form_html_reacquisition_and_restart(tmp_path: Path) -> None:
    if shutil.which("docker") is None or subprocess.run(
        ["docker", "info"], capture_output=True, timeout=15,
    ).returncode:
        pytest.skip("Docker daemon is unavailable")
    for image in ("registry:2", "postgres:17-alpine", "python:3.12-slim"):
        if subprocess.run(["docker", "image", "inspect", image],
                          capture_output=True, timeout=15).returncode:
            pytest.skip("Local disposable Docker images are unavailable")

    project = "swarmformhtml" + uuid4().hex[:8]
    with _fixture_containers() as (dsn, registry, _database_port, _database_ip):
        pinned = _pinned_image(registry, project)
        try:
            with start_form_target(FormCase.fresh(
                417, advertise_html=True, read_behavior=FormReadBehavior.EXPIRE_ONCE,
            )) as target:
                access = target.access
                policy = EngagementPolicy(
                    engagement_id=str(uuid4()), allowed_origins=(access.base_url,),
                    allowed_personas=("bob",),
                    allowed_actions=("authenticate", "read"),
                    allowed_ip_networks=("127.0.0.1/32",),
                    max_requests=24, max_concurrency=1, allow_mutations=True,
                    ends_at=datetime.now(timezone.utc) + timedelta(seconds=360),
                )
                schema = "form_html_rpc_" + uuid4().hex
                migrate(dsn, schema)
                artifacts = SecureArtifactStore(tmp_path / "artifacts", key=os.urandom(32))
                store = PostgresStore(dsn, policy.engagement_id, schema,
                                      artifact_reader=artifacts.get)
                store.admit_engagement(policy)
                plan = AuthPlan(
                    access.login_url, access.identity_url,
                    {"bob": access.peer_tenant},
                    lambda persona: access.peer_password if persona == "bob" else "",
                    mode="cookie_form", form_recipe=access.recipe,
                )
                seed = html_seed(policy, plan, "bob", access.base_url + "/home")
                assert store.admit_ticket(seed)
                limits = HtmlLoopLimits(max_depth=2, max_total_tickets=4,
                                        max_new_per_decision=1, reserve_requests=0)
                controller = AutonomousHtmlRouteController(
                    store, artifacts.get, policy, plan, (seed,), limits=limits,
                )
                with ExitStack() as stack:
                    stack.callback(_drop_schema, dsn, schema)
                    proxy = stack.enter_context(start_egress_proxy(
                        policy, EgressLimits(
                            allowed_methods=("GET", "POST"), max_requests=24,
                            requests_per_second=100.0, burst=24,
                        ), strict_grants=True,
                        ticket_admission=lambda ticket: store.current_lease_id(
                            ticket.ticket_id, ticket,
                        ) is not None,
                        grant_active=lambda ticket_id: store.current_lease_id(ticket_id),
                    ))
                    bridge = _BridgeServer(("0.0.0.0", 0), _bridge_type(proxy.url))
                    bridge_thread = Thread(target=bridge.serve_forever, daemon=True)
                    bridge_thread.start()
                    stack.callback(lambda: (bridge.shutdown(), bridge.server_close(),
                                            bridge_thread.join(timeout=3)))
                    authority = LeaseRpcAuthority(store, policy, proxy, artifacts)
                    stack.enter_context(LeaseRpcServer(authority))
                    compose_env = {
                        **os.environ,
                        "ISOLATED_PINNED_IMAGE": pinned,
                        "ISOLATED_HOST_RELAY_PORT": str(bridge.server_address[1]),
                        "ISOLATED_HOST_RPC_PORT": "8082",
                    }
                    command = ("docker", "compose", "-f", str(COMPOSE), "-p", project)
                    stack.callback(lambda: subprocess.run(
                        [*command, "down", "--volumes", "--remove-orphans"],
                        capture_output=True, env=compose_env, timeout=60, check=False,
                    ))
                    boundary = DockerComposeBoundary(COMPOSE, project, environment=compose_env)
                    assert boundary.verify(rpc_worker=True) == pinned
                    _run(*command, "up", "--detach", "--no-build", "--pull", "never",
                         "relay", env=compose_env, timeout=90)
                    deadline = time.monotonic() + 20
                    while "ISOLATED_RPC_GATEWAY_READY" not in _run(
                        *command, "logs", "relay", env=compose_env, timeout=10,
                    ):
                        assert time.monotonic() < deadline
                        time.sleep(0.1)

                    modes = RpcTicketModes((), html_seed_ids=(seed.id,))
                    adapter = DockerComposeRpcLeaseWorker(
                        store, boundary, authority, plan, modes,
                    )
                    first = asyncio.run(run_isolated_coordinator(
                        store, adapter, owner="isolated-form-html", max_workers=1,
                        max_spend_usd=Decimal("0"), deadline_seconds=90,
                        max_processed_tickets=1, stop_check_interval_seconds=0.25,
                        on_committed_result=controller.on_committed_result,
                        on_committed_failure=controller.on_committed_failure,
                    ))
                    assert first.observed == 1 and first.incomplete == 0, first
                    assert store.request_usage() == (8, 24)
                    assert target.state.login_successes == 2
                    assert len(target.state.issued_csrf) == 2
                    assert target.state.issued_csrf[0] != target.state.issued_csrf[1]
                    assert [(row.method, row.path, row.status) for row in target.state.requests] == [
                        ("GET", target.state.preflight_path, 200),
                        ("POST", target.state.login_path, 200),
                        ("GET", "/api/me", 200),
                        ("GET", "/home", 401),
                        ("GET", target.state.preflight_path, 200),
                        ("POST", target.state.login_path, 200),
                        ("GET", "/api/me", 200),
                        ("GET", "/home", 200),
                    ]
                    assert len(controller.admissions) == 1
                    assert controller.admissions[0].exact_url == access.base_url + "/static/app.js"
                    assert controller.admissions[0].tier is RouteTier.HTML_ADVERTISED

                    # A new controller and mode registry must recover the
                    # accepted source and route before dispatching more work.
                    recovered = AutonomousHtmlRouteController(
                        store, artifacts.get, policy, plan, (seed,), limits=limits,
                    )
                    recovered_modes = RpcTicketModes((), html_seed_ids=(seed.id,))
                    recovered_modes.recover_from_store(store)
                    assert recovered.admissions == controller.admissions
                    assert recovered_modes.html_source_for(recovered.admissions[0].ticket_id)
                    resumed = asyncio.run(run_isolated_coordinator(
                        store, DockerComposeRpcLeaseWorker(
                            store, boundary, authority, plan, recovered_modes,
                        ), owner="isolated-form-html-restart", max_workers=1,
                        max_spend_usd=Decimal("0"), deadline_seconds=120,
                        max_processed_tickets=2, stop_check_interval_seconds=0.25,
                        on_committed_result=recovered.on_committed_result,
                        on_committed_failure=recovered.on_committed_failure,
                    ))
                    assert resumed.observed == 2 and resumed.incomplete == 0, resumed
                    assert len(recovered.admissions) == 2
                    assert recovered.admissions[1].tier is RouteTier.INFERRED_JS
                    assert recovered.admissions[1].exact_url == access.base_url + "/api/home"
                    assert target.state.requests[-1].path == "/api/home"
                    assert store.request_usage() == (16, 24)
                    assert proxy.request_count == 16
                    assert all(row.reason == "FORWARDED" for row in proxy.decisions)
                    assert authority._sessions == {}
                    assert access.peer_password not in repr(first) + repr(resumed)

                    source = recovered_modes.html_source_for(recovered.admissions[0].ticket_id)
                    assert source is not None
                    (artifacts.objects / source.source_artifact_id).unlink()
                    with pytest.raises(DiscoveryBlocked):
                        AutonomousHtmlRouteController(
                            store, artifacts.get, policy, plan, (seed,), limits=limits,
                        )
        finally:
            subprocess.run(
                ["docker", "image", "rm", registry + "/swarm/lease:" + project,
                 "swarm-adapter-image-" + project],
                capture_output=True, timeout=30, check=False,
            )
