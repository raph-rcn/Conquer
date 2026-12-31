"""Controller-owned local Docker runtime for a reviewed live engagement.

This composes the existing lease RPC authority, strict HTTP relay and
digest-pinned worker topology. The controller, credential resolver, database,
and artifact key stay on the host. A worker sees only its one-lease RPC
capability and the two fixed gateway ports. Provisioning sends no target HTTP.
"""

from __future__ import annotations

from contextlib import ExitStack, contextmanager
from dataclasses import dataclass
import hashlib
import hmac
import os
from pathlib import Path
import re
import socket
import socketserver
import sqlite3
import stat
import subprocess
import sys
from threading import Thread
import time
from typing import Iterator

from .auth_discovery import AuthPlan
from .bootstrap_entry import BootstrapConfig, BootstrapReview, _check_review as _check_bootstrap_review
from .egress_proxy import EgressLimits, ScopedEgressProxy, start_egress_proxy
from .isolated_coordination import (
    DockerComposeBoundary, DockerComposeRpcLeaseWorker, IsolationUnavailable,
    RpcTicketModes,
)
from .isolated_rpc_controller import LeaseRpcAuthority, LeaseRpcServer
from .live_engagement import LiveEngagementConfig, LiveEngagementReview, _check_review as _check_live_review
from .relay_digest_journal import RelayDigestJournal
from .secure_artifacts import SecureArtifactStore
from .storage import PostgresStore


_IMAGE_DIGEST = re.compile(r"[^\s]+@sha256:[0-9a-f]{64}\Z")
_HOST_BIND = "127.0.0.1"


def validate_pinned_image_reference(value: str) -> str:
    if not isinstance(value, str) or _IMAGE_DIGEST.fullmatch(value) is None:
        raise IsolationUnavailable("A prebuilt manifest-digest worker image is required")
    return value


def read_external_artifact_key(path: str | Path) -> bytes:
    """Read an existing owner-only raw AES-256 key without following a symlink."""

    key_path = Path(path).expanduser()
    if not key_path.is_absolute() or not hasattr(os, "O_NOFOLLOW"):
        raise IsolationUnavailable("An absolute, no-follow external artifact key path is required")
    try:
        fd = os.open(key_path, os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0))
    except OSError as exc:
        raise IsolationUnavailable("External artifact key is unavailable") from exc
    with os.fdopen(fd, "rb") as handle:
        info = os.fstat(handle.fileno())
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid()
                or info.st_mode & 0o077 or info.st_size != 32):
            raise IsolationUnavailable("External artifact key must be an owner-only 32-byte regular file")
        key = handle.read(33)
    if len(key) != 32:
        raise IsolationUnavailable("External artifact key changed while reading")
    return key


def derive_relay_journal_key(artifact_key: bytes) -> bytes:
    """Domain-separate a durable receipt key from the external artifact key."""

    if not isinstance(artifact_key, bytes) or len(artifact_key) != 32:
        raise IsolationUnavailable("An external 32-byte artifact key is required")
    return hmac.new(
        artifact_key, b"conquer/relay-digest-journal/v1", hashlib.sha256,
    ).digest()


def _copy(source: socket.socket, destination: socket.socket) -> None:
    try:
        while chunk := source.recv(65536):
            destination.sendall(chunk)
    except OSError:
        pass
    try:
        destination.shutdown(socket.SHUT_WR)
    except OSError:
        pass


def _relay_bridge(proxy_url: str) -> type[socketserver.BaseRequestHandler]:
    # The scoped relay binds loopback and is never published directly.
    from urllib.parse import urlsplit

    address = urlsplit(proxy_url)
    if address.scheme != "http" or address.hostname != "127.0.0.1" or not address.port:
        raise IsolationUnavailable("Host relay bridge requires a loopback scoped relay")

    class Bridge(socketserver.BaseRequestHandler):
        def handle(self) -> None:
            self.request.settimeout(25)
            try:
                with socket.create_connection(("127.0.0.1", address.port), timeout=25) as upstream:
                    upstream.settimeout(25)
                    forward = Thread(target=_copy, args=(self.request, upstream), daemon=True)
                    forward.start()
                    _copy(upstream, self.request)
                    forward.join(timeout=2)
            except OSError:
                pass

    return Bridge


class _BridgeServer(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


@dataclass(frozen=True, slots=True)
class LocalLiveRuntime:
    worker: DockerComposeRpcLeaseWorker
    authority: LeaseRpcAuthority
    proxy: ScopedEgressProxy
    boundary: DockerComposeBoundary
    relay_port: int
    rpc_port: int
    relay_bind_host: str
    rpc_bind_host: str


def _docker(command: list[str], environment: dict[str, str], *, timeout: float) -> str:
    try:
        completed = subprocess.run(
            command, capture_output=True, text=True, timeout=timeout,
            env=environment, check=True,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        # Docker stderr can contain host paths, proxy URLs, or environment
        # expansion. Keep the public exception bounded and secret-free.
        raise IsolationUnavailable("Local digest-pinned relay could not start or be inspected") from exc
    if len(completed.stdout) > 1024 * 1024:
        raise IsolationUnavailable("Docker control output exceeded one MiB")
    return completed.stdout


@contextmanager
def provision_local_live_runtime(
    config: LiveEngagementConfig | BootstrapConfig, store: PostgresStore,
    artifacts: SecureArtifactStore, plan: AuthPlan | None, *,
    review: LiveEngagementReview | BootstrapReview | None,
    compose_file: Path, project: str, pinned_image: str,
    relay_journal_key: bytes | None = None,
    startup_seconds: float = 30.0,
) -> Iterator[LocalLiveRuntime]:
    """Start, attest and tear down the local relay-only worker boundary.

    The caller must independently review the program profile; this factory
    checks the minted review before opening its bridge. Pass the same review
    to ``run_prepared_engagement``. This function starts no
    worker and makes no target request. It does not build or pull an image.
    """

    if type(config) is BootstrapConfig:
        _check_bootstrap_review(config, review)
        if plan is not None:
            raise IsolationUnavailable("Anonymous bootstrap cannot carry an authentication plan")
    elif type(config) is LiveEngagementConfig:
        _check_live_review(config, review)
        if (not isinstance(plan, AuthPlan)
                or plan.login_url != config.login_url
                or plan.identity_url != config.identity_url
                or plan.mode != config.auth_mode):
            raise IsolationUnavailable("Live runtime needs the reviewed authentication plan")
    else:
        raise IsolationUnavailable("Live runtime needs a reviewed configuration")
    validate_pinned_image_reference(pinned_image)
    if (type(store) is not PostgresStore
            or type(artifacts) is not SecureArtifactStore
            or store.engagement_id != config.policy.engagement_id
            or not 1 <= startup_seconds <= 120):
        raise IsolationUnavailable("Live runtime needs matching canonical authority and pinned image")
    if type(config) is LiveEngagementConfig and (
        not isinstance(relay_journal_key, bytes) or len(relay_journal_key) < 32
    ):
        raise IsolationUnavailable("Reviewed live runtime requires a controller-held relay journal key")
    # Checking the exact persona/password values is delegated to the run
    # preflight; this factory never logs or serializes them.
    with ExitStack() as stack:
        journal = None
        if type(config) is LiveEngagementConfig:
            try:
                journal = RelayDigestJournal(
                    artifacts.root / "relay-digest.sqlite3", key=relay_journal_key,
                )
            except (OSError, sqlite3.Error, ValueError) as exc:
                raise IsolationUnavailable("Private relay digest journal is unavailable") from exc
        proxy = stack.enter_context(start_egress_proxy(
            config.policy,
            EgressLimits(
                allowed_methods=config.policy.allowed_methods,
                max_requests=config.policy.max_requests,
                requests_per_second=config.policy.max_requests_per_second or 1.0,
                burst=config.policy.max_request_burst or 1,
                wait_for_rate_slot=True,
                max_rate_wait_seconds=10.0,
            ),
            strict_grants=True,
            ticket_admission=lambda ticket: store.current_lease_id(
                ticket.ticket_id, ticket,
            ) is not None,
            grant_active=lambda ticket_id: store.current_lease_id(ticket_id),
            journal=journal,
        ))
        # Docker Desktop's host.docker.internal forwards to host loopback.
        # Keep both controller listeners off every LAN interface.
        bridge = _BridgeServer((_HOST_BIND, 0), _relay_bridge(proxy.url))
        bridge_thread = Thread(target=bridge.serve_forever, daemon=True)
        bridge_thread.start()

        def close_bridge() -> None:
            bridge.shutdown()
            bridge.server_close()
            bridge_thread.join(timeout=3)

        stack.callback(close_bridge)
        authority = LeaseRpcAuthority(
            store, config.policy, proxy, artifacts, relay_journal=journal,
            observed_read_verifier_floor=(
                10 if type(config) is LiveEngagementConfig
                and config.observed_json_read is not None else 0
            ),
        )
        rpc = stack.enter_context(LeaseRpcServer(authority, host=_HOST_BIND, port=0))
        compose_env = {
            **os.environ,
            "ISOLATED_PINNED_IMAGE": pinned_image,
            "ISOLATED_HOST_RELAY_PORT": str(bridge.server_address[1]),
            "ISOLATED_HOST_RPC_PORT": str(rpc.server_port),
        }
        boundary = DockerComposeBoundary(compose_file, project, environment=compose_env)
        verified_image, render = boundary.verified_snapshot(rpc_worker=True)
        if verified_image != pinned_image:
            raise IsolationUnavailable("Validated worker image differs from the requested digest")
        folder, snapshot = boundary.private_snapshot_file(render)
        stack.callback(folder.cleanup)
        # Use the exact validated render to start and later remove the relay.
        # The source Compose file may change after preflight.
        command = ["docker", "compose", "-f", str(snapshot), "-p", project]

        def stop_relay() -> None:
            try:
                _docker([*command, "down", "--volumes", "--remove-orphans"],
                        compose_env, timeout=45)
            except IsolationUnavailable:
                # Teardown must not hide an earlier worker failure. Report the
                # orphan risk without printing Docker stderr or environment.
                print("LOCAL_LIVE_RUNTIME_CLEANUP_FAILED", file=sys.stderr, flush=True)

        stack.callback(stop_relay)
        _docker([*command, "up", "--detach", "--no-build", "--pull", "never",
                 "relay"], compose_env, timeout=90)
        deadline = time.monotonic() + startup_seconds
        while True:
            logs = _docker([*command, "logs", "--no-color", "relay"],
                           compose_env, timeout=10)
            if "ISOLATED_RPC_GATEWAY_READY" in logs:
                break
            if time.monotonic() >= deadline:
                raise IsolationUnavailable("Pinned relay did not report readiness")
            time.sleep(0.1)
        boundary.attest_running_relay(snapshot)
        modes = (RpcTicketModes((), anonymous_seed_ids=(config.seed.id,))
                 if type(config) is BootstrapConfig else
                 RpcTicketModes(
                     tuple(seed.id for seed in config.seed_tickets(plan)),
                     html_seed_ids=tuple(seed.id for seed in config.html_seed_tickets(plan)),
                 ))
        worker = DockerComposeRpcLeaseWorker(store, boundary, authority, plan, modes)
        yield LocalLiveRuntime(
            worker, authority, proxy, boundary,
            bridge.server_address[1], rpc.server_port,
            bridge.server_address[0], rpc.server.server_address[0],
        )
