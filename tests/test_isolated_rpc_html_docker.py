"""Local-only autonomous HTML/JS loop through the real isolated RPC worker."""

from __future__ import annotations

import asyncio
from contextlib import ExitStack
from datetime import datetime, timedelta, timezone
from decimal import Decimal
import os
from pathlib import Path
import shutil
import socket
import subprocess
from threading import Lock, Thread
import time
from uuid import uuid4

import pytest

from swarm_harness.auth_discovery import AuthPlan, DiscoveryBlocked
from swarm_harness.autonomous_html import AutonomousHtmlRouteController, HtmlLoopLimits
from swarm_harness.contracts import EngagementPolicy
from swarm_harness.egress_proxy import EgressLimits, start_egress_proxy
from swarm_harness.html_discovery import RouteTier, html_seed
from swarm_harness.isolated_coordination import (
    DockerComposeBoundary, DockerComposeRpcLeaseWorker, IsolationUnavailable, RpcTicketModes,
    run_isolated_coordinator,
)
from swarm_harness.isolated_rpc_controller import LeaseRpcAuthority, LeaseRpcServer
from swarm_harness import isolated_rpc_controller as rpc_controller
from swarm_harness.isolated_worker_lab import _BridgeServer, _bridge_type
from swarm_harness.secure_artifacts import SecureArtifactStore
from swarm_harness.storage import PostgresStore, migrate

from test_html_discovery import _html_target
from test_isolated_rpc_adapter_docker import (
    COMPOSE, _drop_schema, _fixture_containers, _pinned_image, _run,
)


def test_real_isolated_autonomous_html_loop_and_restart_registry(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    if shutil.which("docker") is None or subprocess.run(
        ["docker", "info"], capture_output=True, timeout=15,
    ).returncode:
        pytest.skip("Docker daemon is unavailable")
    for image in ("registry:2", "postgres:17-alpine", "python:3.12-slim"):
        if subprocess.run(["docker", "image", "inspect", image],
                          capture_output=True, timeout=15).returncode:
            pytest.skip("Local disposable Docker images are unavailable")

    project = "swarmhtml" + uuid4().hex[:10]
    with _fixture_containers() as (dsn, registry, _database_port, _database_ip):
        pinned = _pinned_image(registry, project)
        try:
            with _html_target() as (local_base, requests):
                port = int(local_base.rsplit(":", 1)[1])
                base = f"http://target.invalid:{port}"
                resolver = socket.getaddrinfo

                def local_resolver(host: str, port_arg: object, *args: object, **kwargs: object):
                    return resolver("127.0.0.1" if host == "target.invalid" else host,
                                    port_arg, *args, **kwargs)

                monkeypatch.setattr(socket, "getaddrinfo", local_resolver)
                policy = EngagementPolicy(
                    engagement_id=str(uuid4()), allowed_origins=(base,),
                    allowed_personas=("owner", "peer"),
                    allowed_actions=("authenticate", "read"),
                    excluded_path_prefixes=("/excluded",),
                    allowed_ip_networks=("127.0.0.1/32",),
                    max_requests=80, max_concurrency=2, allow_mutations=True,
                    ends_at=datetime.now(timezone.utc) + timedelta(seconds=360),
                )
                schema = "html_rpc_" + uuid4().hex
                migrate(dsn, schema)
                artifacts = SecureArtifactStore(tmp_path / "artifacts", key=os.urandom(32))
                store = PostgresStore(dsn, policy.engagement_id, schema,
                                      artifact_reader=artifacts.get)
                store.admit_engagement(policy)
                plan = AuthPlan(base + "/session", base + "/api/me",
                                {"owner": "tenant-owner", "peer": "tenant-peer"},
                                lambda persona: f"local-{persona}-password")
                seeds = tuple(html_seed(policy, plan, persona, base + "/home")
                              for persona in ("owner", "peer"))
                for seed in seeds:
                    assert store.admit_ticket(seed)
                controller = AutonomousHtmlRouteController(
                    store, artifacts.get, policy, plan, seeds,
                    limits=HtmlLoopLimits(max_depth=2, max_total_tickets=10,
                                          max_new_per_decision=4, reserve_requests=4),
                )
                with ExitStack() as stack:
                    stack.callback(_drop_schema, dsn, schema)
                    proxy = stack.enter_context(start_egress_proxy(
                        policy, EgressLimits(
                            allowed_methods=("GET", "POST"), max_requests=80,
                            requests_per_second=100.0, burst=80,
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
                    accepted_connections = 0
                    connection_lock = Lock()
                    handler_factory = rpc_controller._handler_type

                    def counted_handler_factory(authority_arg: LeaseRpcAuthority):
                        base_handler = handler_factory(authority_arg)

                        class CountedHandler(base_handler):
                            def setup(self) -> None:
                                nonlocal accepted_connections
                                with connection_lock:
                                    accepted_connections += 1
                                super().setup()

                        return CountedHandler

                    monkeypatch.setattr(rpc_controller, "_handler_type", counted_handler_factory)
                    stack.enter_context(LeaseRpcServer(authority))
                    compose_env = {
                        **os.environ,
                        "ISOLATED_PINNED_IMAGE": pinned,
                        "ISOLATED_HOST_RELAY_PORT": str(bridge.server_address[1]),
                        "ISOLATED_HOST_RPC_PORT": "8082",
                    }
                    stack.callback(lambda: subprocess.run(
                        ["docker", "compose", "-f", str(COMPOSE), "-p", project,
                         "down", "--volumes", "--remove-orphans"],
                        capture_output=True, env=compose_env, timeout=60, check=False,
                    ))
                    boundary = DockerComposeBoundary(COMPOSE, project, environment=compose_env)
                    assert boundary.verify(rpc_worker=True) == pinned
                    command = ("docker", "compose", "-f", str(COMPOSE), "-p", project)
                    _run(*command, "up", "--detach", "--no-build", "--pull", "never",
                         "relay", env=compose_env, timeout=90)
                    deadline = time.monotonic() + 20
                    while "ISOLATED_RPC_GATEWAY_READY" not in _run(
                        *command, "logs", "relay", env=compose_env, timeout=10,
                    ):
                        assert time.monotonic() < deadline
                        time.sleep(0.1)
                    modes = RpcTicketModes((), html_seed_ids=tuple(seed.id for seed in seeds))
                    adapter = DockerComposeRpcLeaseWorker(
                        store, boundary, authority, plan, modes,
                    )
                    summary = asyncio.run(run_isolated_coordinator(
                        store, adapter, owner="isolated-html-local", max_workers=2,
                        max_spend_usd=Decimal("0"), deadline_seconds=180,
                        max_processed_tickets=10, stop_check_interval_seconds=0.25,
                        on_committed_result=controller.on_committed_result,
                        on_committed_failure=controller.on_committed_failure,
                    ))
                    assert summary.observed == 8 and summary.incomplete == 0, (
                        summary, controller.issues, accepted_connections,
                        [(event["event_type"], event["ticket_id"],
                          event["payload"].get("reason"), event["payload"].get("status"))
                         for event in store.events()
                         if event["event_type"] in {"WORKER_FAILURE", "TICKET_RESULT",
                                                    "TICKET_BLOCKED"}],
                    )
                    # The dispatcher checks the context once; the job reuses
                    # one controller socket for all subsequent RPC operations.
                    assert accepted_connections <= 3 * summary.processed
                    assert len(controller.admissions) == 6
                    assert len([item for item in controller.admissions
                                if item.tier is RouteTier.INFERRED_JS]) == 2
                    for persona in ("owner", "peer"):
                        for path in ("/home", "/static/app.js", "/api/owned", "/api/internal"):
                            assert (persona, path) in requests
                    assert not any(path.startswith(("/excluded", "/api/signed", "/api/secret"))
                                   for _persona, path in requests)
                    recovered_modes = RpcTicketModes(
                        (), html_seed_ids=tuple(seed.id for seed in seeds),
                    )
                    recovered_modes.recover_from_store(store)
                    for admission in controller.admissions:
                        assert recovered_modes.mode_for(admission.ticket_id) == "html_resource_capture"
                        source = recovered_modes.html_source_for(admission.ticket_id)
                        assert source is not None and source.source_ticket_id == admission.source_ticket_id
                        assert source.tier is admission.tier
                    with pytest.raises(IsolationUnavailable):
                        recovered_modes.mode_for("unadmitted-target")
                    recovered_controller = AutonomousHtmlRouteController(
                        store, artifacts.get, policy, plan, seeds,
                        limits=controller.limits,
                    )
                    assert recovered_controller.admissions == controller.admissions
                    assert ("owner", base + "/api/secret") not in recovered_controller.targets
                    assert store.request_usage()[0] <= policy.max_requests
                    accepted = recovered_modes.html_source_for(controller.admissions[-1].ticket_id)
                    assert accepted is not None
                    (artifacts.objects / accepted.source_artifact_id).unlink()
                    with pytest.raises(DiscoveryBlocked):
                        AutonomousHtmlRouteController(
                            store, artifacts.get, policy, plan, seeds,
                            limits=controller.limits,
                        )
        finally:
            subprocess.run(
                ["docker", "image", "rm", registry + "/swarm/lease:" + project,
                 "swarm-adapter-image-" + project],
                capture_output=True, timeout=30, check=False,
            )
