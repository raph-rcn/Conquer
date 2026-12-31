"""Fail-closed coordinator entry point for container-only worker execution.

Existing local demos deliberately use :class:`DynamicCoordinator` directly.
Production callers must use ``make_isolated_coordinator``; it rejects raw
in-process workers and validates the Docker network boundary before leasing.
The RPC adapter accepts only an explicit typed handler registry, a current
canonical lease, and a digest-pinned relay-only worker image.
"""

from __future__ import annotations

import asyncio
from dataclasses import dataclass, field
from decimal import Decimal
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile
from threading import RLock
from types import MappingProxyType
from typing import Mapping

from .auth_discovery import AuthPlan, ObservedProtectedObject
from .account_acquisition import AccountRpcContext
from .contracts import Candidate
from .coordination import DynamicCoordinator, HelpRequest, Lease, RunSummary, WorkerResult, WorkerVerdict
from .form_login import FormLoginRecipe
from .html_discovery import RouteTier
from .isolated_rpc_controller import HtmlSourceRef, LeaseRpcAuthority
from .isolated_read_verifier import VERIFIER_ROLES
from .verifier_followup import ProofReadyCandidate
from .storage import PostgresStore, StoredTicket, _mission_from_record


class IsolationUnavailable(RuntimeError):
    """The requested ticket cannot run under the configured container boundary."""


_IMAGE_DIGEST = re.compile(r"[^\s]+@sha256:[0-9a-f]{64}\Z")
_MODE = re.compile(r"[a-z][a-z0-9_]{0,63}\Z")
_SHA256 = re.compile(r"[0-9a-f]{64}\Z")
_WORKER_MARKER = "SWARM_WORKER_RESULT_V1 "
_RPC_WORKER_FIELDS = frozenset({
    "cap_drop", "command", "entrypoint", "image", "networks", "read_only",
    "security_opt", "tmpfs", "user",
    # Compose versions may include these as empty normalized fields. Their
    # nonempty forms are rejected below for this credential-free RPC worker.
    "environment", "volumes", "secrets", "configs",
})


@dataclass(frozen=True, slots=True)
class DockerComposeBoundary:
    """Validate one immutable, relay-only Compose service before every launch."""

    compose_file: Path
    project: str
    worker_service: str = "worker"
    relay_service: str = "relay"
    worker_network: str = "worker_net"
    read_only_mount_targets: tuple[str, ...] = ("/run/secrets",)
    writable_mount_targets: tuple[str, ...] = ("/exchange",)
    environment: Mapping[str, str] = field(default_factory=dict, repr=False)

    def __post_init__(self) -> None:
        if not self.compose_file.is_file() or not re.fullmatch(r"[a-z][a-z0-9_-]{1,39}", self.project):
            raise IsolationUnavailable("An existing Compose file and bounded project name are required")
        targets = (*self.read_only_mount_targets, *self.writable_mount_targets)
        if len(set(targets)) != len(targets) or any(not item.startswith("/") for item in targets):
            raise IsolationUnavailable("Worker mount targets must be distinct absolute paths")
        object.__setattr__(self, "environment", MappingProxyType(dict(self.environment)))

    def _command(self) -> tuple[str, ...]:
        return ("docker", "compose", "-f", str(self.compose_file.absolute()), "-p", self.project)

    def _environment(self) -> dict[str, str]:
        return {**os.environ, **self.environment}

    @staticmethod
    def validate_config(config: dict, *, worker_service: str = "worker",
                        relay_service: str = "relay", worker_network: str = "worker_net",
                        read_only_mount_targets: tuple[str, ...] = ("/run/secrets",),
                        writable_mount_targets: tuple[str, ...] = ("/exchange",),
                        rpc_worker: bool = False) -> str:
        """Return the pinned image reference or fail before any ticket is leased."""

        services = config.get("services")
        networks = config.get("networks")
        if not isinstance(services, dict) or not isinstance(networks, dict):
            raise IsolationUnavailable("Compose topology is missing")
        worker = services.get(worker_service)
        relay = services.get(relay_service)
        network = networks.get(worker_network)
        if not isinstance(worker, dict) or not isinstance(relay, dict) or not isinstance(network, dict):
            raise IsolationUnavailable("Required worker, relay, or network is missing")
        image = worker.get("image")
        if not isinstance(image, str) or _IMAGE_DIGEST.fullmatch(image) is None or "build" in worker:
            raise IsolationUnavailable("Production worker image must be digest-pinned and prebuilt")
        if set(worker.get("networks", {})) != {worker_network}:
            raise IsolationUnavailable("Worker must join only its relay network")
        if (network.get("internal") is not True or network.get("driver") != "bridge"
                or network.get("driver_opts", {}).get("com.docker.network.bridge.gateway_mode_ipv4") != "isolated"):
            raise IsolationUnavailable("Worker network must have an isolated gateway")
        if (worker_network not in relay.get("networks", {})
                or len(relay.get("networks", {})) < 2
                or not isinstance(relay.get("image"), str)
                or _IMAGE_DIGEST.fullmatch(relay["image"]) is None
                or "build" in relay):
            raise IsolationUnavailable("Relay must mediate the worker and target networks")
        if any(worker_network in service.get("networks", {})
               for name, service in services.items() if name not in {worker_service, relay_service}):
            raise IsolationUnavailable("Another service shares the worker network")
        if any("ports" in service or service.get("network_mode") or service.get("privileged")
               for service in services.values()):
            raise IsolationUnavailable("Published ports, host networking, or privileged mode are forbidden")
        if (worker.get("read_only") is not True or "ALL" not in worker.get("cap_drop", ())
                or worker.get("cap_add")
                or worker.get("security_opt") != ["no-new-privileges:true"]):
            raise IsolationUnavailable("Worker filesystem and capability restrictions are missing")
        # Compose also accepts pid/ipc: service:relay. That joins the privileged
        # relay's namespace without adding another network or mount to the
        # worker, so checking only the literal "host" leaves a credential path.
        # Compose volumes_from inherits another service's mounts without adding
        # entries to worker.volumes. Inheriting relay mounts exposes its secrets
        # even when the worker network and direct mount allowlist are correct.
        if (any(key in worker for key in (
                "pid", "ipc", "uts", "userns_mode", "cgroup", "volumes_from"))
                or worker.get("devices")):
            raise IsolationUnavailable(
                "Worker namespace overrides, inherited mounts, or device access are forbidden"
            )
        if worker.get("dns") or worker.get("extra_hosts"):
            raise IsolationUnavailable("Worker DNS or host aliases may not override isolation")
        user = str(worker.get("user", ""))
        if re.fullmatch(r"[1-9][0-9]*(?::[0-9]+)?", user) is None:
            raise IsolationUnavailable("Production worker must use a non-root identity")
        env = worker.get("environment", {})
        if any("DATABASE" in name.upper() or "POSTGRES" in name.upper() or "DOCKER_HOST" in name.upper()
               for name in env):
            raise IsolationUnavailable("Worker receives a database or Docker control environment")
        for mount in worker.get("volumes", ()):
            if not isinstance(mount, dict):
                raise IsolationUnavailable("Worker mounts must be normalized Compose records")
            source, target = str(mount.get("source", "")), str(mount.get("target", ""))
            if mount.get("type") != "volume":
                raise IsolationUnavailable("Worker host bind mounts are forbidden")
            if "docker.sock" in source or "docker.sock" in target:
                raise IsolationUnavailable("Docker socket mount is forbidden")
            accepted = (read_only_mount_targets if mount.get("read_only", False)
                        else writable_mount_targets)
            if target not in accepted:
                raise IsolationUnavailable("Unexpected worker mount")
        if rpc_worker:
            unknown = set(worker) - _RPC_WORKER_FIELDS
            if unknown:
                raise IsolationUnavailable("RPC worker has unapproved Compose fields: "
                                           + ", ".join(sorted(unknown)))
            if env or worker.get("volumes") or worker.get("secrets") or worker.get("configs"):
                raise IsolationUnavailable("RPC worker must receive no Compose secrets, environment, or mounts")
        return image

    def verified_snapshot(self, *, rpc_worker: bool = False) -> tuple[str, bytes]:
        """Return the exact validated Compose render for the subsequent launch.

        Re-reading the caller's mutable Compose file during ``compose run``
        would reopen image, network, and mount decisions after preflight.
        """

        command = self._command()
        try:
            config = subprocess.run(
                [*command, "config", "--format", "json"], capture_output=True,
                text=True, env=self._environment(), timeout=20, check=True,
            )
            topology = json.loads(config.stdout)
            image = self.validate_config(
                topology, worker_service=self.worker_service,
                relay_service=self.relay_service, worker_network=self.worker_network,
                read_only_mount_targets=self.read_only_mount_targets,
                writable_mount_targets=self.writable_mount_targets,
                rpc_worker=rpc_worker,
            )
            subprocess.run(["docker", "image", "inspect", image, topology["services"][self.relay_service]["image"]], capture_output=True,
                           env=self._environment(), timeout=20, check=True)
        except (OSError, ValueError, subprocess.SubprocessError) as exc:
            raise IsolationUnavailable("Container topology or pinned worker image is unavailable") from exc
        return image, json.dumps(topology, sort_keys=True, separators=(",", ":")).encode()

    def verify(self, *, rpc_worker: bool = False) -> str:
        return self.verified_snapshot(rpc_worker=rpc_worker)[0]

    def private_snapshot_file(self, render: bytes) -> tuple[tempfile.TemporaryDirectory[str], Path]:
        """Keep the verified launch config private until the worker exits."""

        if not isinstance(render, bytes) or len(render) > 1024 * 1024:
            raise IsolationUnavailable("Verified Compose render exceeds one MiB")
        folder = tempfile.TemporaryDirectory(prefix="swarm-verified-compose-")
        path = Path(folder.name) / "compose.json"
        try:
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "wb") as handle:
                handle.write(render)
                handle.flush()
                os.fsync(handle.fileno())
            return folder, path
        except BaseException:
            folder.cleanup()
            raise

    def attest_running_relay(self, snapshot: Path) -> None:
        """Fail if the live relay drifted from the validated Compose render.

        Docker control is a trusted controller operation. The live container
        is inspected immediately before launching a worker; Docker control
        plane compromise or replacement after this check is outside the
        boundary and must be prevented by deployment access controls.
        """

        try:
            topology = json.loads(snapshot.read_bytes())
            relay = topology["services"][self.relay_service]
            if (relay.get("read_only") is not True
                    or relay.get("cap_drop") != ["ALL"]
                    or relay.get("security_opt") != ["no-new-privileges:true"]
                    or re.fullmatch(r"[1-9][0-9]*(?::[0-9]+)?", str(relay.get("user", ""))) is None
                    or relay.get("volumes") or relay.get("secrets") or relay.get("configs")
                    or relay.get("privileged") or relay.get("ports")):
                raise IsolationUnavailable("Validated relay lacks a mountless restricted runtime")
            command = ("docker", "compose", "-f", str(snapshot), "-p", self.project)
            service = self.relay_service
            ps = subprocess.run(
                [*command, "ps", "--all", "-q", service], capture_output=True,
                text=True, env=self._environment(), timeout=20, check=True,
            )
            ids = ps.stdout.strip().splitlines()
            if len(ids) != 1 or not re.fullmatch(r"[0-9a-f]{12,64}", ids[0]):
                raise IsolationUnavailable("Exactly one live relay container is required")
            image_ref = relay["image"]
            images = json.loads(subprocess.run(
                ["docker", "image", "inspect", image_ref], capture_output=True,
                text=True, env=self._environment(), timeout=20, check=True,
            ).stdout)
            containers = json.loads(subprocess.run(
                ["docker", "inspect", "--type", "container", ids[0]],
                capture_output=True, text=True, env=self._environment(),
                timeout=20, check=True,
            ).stdout)
            if len(images) != 1 or len(containers) != 1:
                raise IsolationUnavailable("Relay image or container inventory is ambiguous")
            image, running = images[0], containers[0]
            hash_line = subprocess.run(
                [*command, "config", "--hash", service], capture_output=True,
                text=True, env=self._environment(), timeout=20, check=True,
            ).stdout.strip().split()
            expected_hash = hash_line[1] if len(hash_line) == 2 and hash_line[0] == service else ""
            labels = running["Config"].get("Labels") or {}
            state = running["State"]
            if (not state.get("Running") or state.get("Paused") or state.get("Restarting")
                    or running["Config"].get("Image") != image_ref
                    or running.get("Image") != image.get("Id")
                    or labels.get("com.docker.compose.project") != self.project
                    or labels.get("com.docker.compose.service") != service
                    or labels.get("com.docker.compose.config-hash") != expected_hash):
                raise IsolationUnavailable("Running relay identity, image, or Compose hash drifted")
            expected_networks = {
                topology["networks"][name]["name"] for name in relay["networks"]
            }
            if set(running["NetworkSettings"]["Networks"]) != expected_networks:
                raise IsolationUnavailable("Running relay network membership drifted")
            host = running["HostConfig"]
            config = running["Config"]
            if (running.get("Mounts") or host.get("Binds") or host.get("Mounts")
                    or host.get("Privileged") or host.get("PortBindings")
                    or host.get("Devices") or host.get("CapAdd")
                    or host.get("CapDrop") != ["ALL"]
                    or host.get("SecurityOpt") != ["no-new-privileges:true"]
                    or host.get("ReadonlyRootfs") is not True
                    or config.get("User") != str(relay["user"])):
                raise IsolationUnavailable("Running relay mounts or privilege settings drifted")
            expected_command = relay.get("command")
            if expected_command is None:
                expected_command = image["Config"].get("Cmd")
            if (config.get("Entrypoint") != relay.get("entrypoint")
                    or config.get("Cmd") != expected_command
                    or host.get("NetworkMode") == "host"):
                raise IsolationUnavailable("Running relay command or network mode drifted")

            def environment(rows: object) -> dict[str, str]:
                if not isinstance(rows, list) or any(
                    not isinstance(row, str) or "=" not in row for row in rows
                ):
                    raise IsolationUnavailable("Relay environment inventory is malformed")
                pairs = [row.split("=", 1) for row in rows]
                if len({name for name, _ in pairs}) != len(pairs):
                    raise IsolationUnavailable("Relay environment contains duplicate names")
                return dict(pairs)

            expected_env = environment(image["Config"].get("Env") or [])
            expected_env.update(relay.get("environment") or {})
            if environment(config.get("Env") or []) != expected_env:
                raise IsolationUnavailable("Running relay environment drifted")
            expected_tmpfs = {}
            for record in relay.get("tmpfs") or []:
                mount, separator, options = record.partition(":")
                if not separator or mount in expected_tmpfs:
                    raise IsolationUnavailable("Relay tmpfs specification is ambiguous")
                expected_tmpfs[mount] = set(options.split(","))
            actual_tmpfs = host.get("Tmpfs") or {}
            if (set(actual_tmpfs) != set(expected_tmpfs)
                    or any(set(actual_tmpfs[path].split(",")) != options
                           for path, options in expected_tmpfs.items())):
                raise IsolationUnavailable("Running relay tmpfs settings drifted")
        except IsolationUnavailable:
            raise
        except (OSError, KeyError, TypeError, ValueError, subprocess.SubprocessError) as exc:
            raise IsolationUnavailable("Running relay could not be attested") from exc


def _result_from_wire(
    raw: bytes, lease: Lease, *, mode: str | None = None,
) -> WorkerResult:
    if len(raw) > 1024 * 1024:
        raise IsolationUnavailable("Container result exceeded one MiB")
    try:
        lines = raw.decode("utf-8", "strict").splitlines()
    except UnicodeDecodeError as exc:
        raise IsolationUnavailable("Container result is not UTF-8") from exc
    matches = [line[len(_WORKER_MARKER):] for line in lines if line.startswith(_WORKER_MARKER)]
    if len(matches) != 1:
        raise IsolationUnavailable("Container returned no unique typed result")
    try:
        payload = json.loads(matches[0])
        if not isinstance(payload, dict) or set(payload) != {
            "ticket_id", "lease_id", "verdict", "evidence_ids", "cost_usd", "detail",
            "new_tickets", "help_requests", "candidate",
        }:
            raise ValueError("result fields disagree")
        if payload["ticket_id"] != lease.ticket.id or payload["lease_id"] != lease.lease_id:
            raise ValueError("result lease binding disagreed")
        evidence = payload["evidence_ids"]
        if not isinstance(evidence, list) or len(evidence) > 100 or any(
            not isinstance(item, str) or _SHA256.fullmatch(item) is None for item in evidence
        ):
            raise ValueError("artifact references are invalid")
        if not isinstance(payload["detail"], str) or len(payload["detail"]) > 2000:
            raise ValueError("result detail is invalid")
        children = []
        for row in payload["new_tickets"]:
            if not isinstance(row, dict) or set(row) != {
                "mission", "max_cost_usd", "timeout_seconds", "max_attempts", "replay_safe",
            }:
                raise ValueError("child ticket record is invalid")
            children.append(StoredTicket(
                mission=_mission_from_record(row["mission"]),
                max_cost_usd=Decimal(row["max_cost_usd"]),
                timeout_seconds=row["timeout_seconds"],
                max_attempts=row["max_attempts"], replay_safe=row["replay_safe"],
            ))
        help_requests = tuple(
            HelpRequest(
                source_ticket_id=row["source_ticket_id"], specialist=row["specialist"],
                question=row["question"], evidence_ids=tuple(row["evidence_ids"]),
            ) for row in payload["help_requests"]
        )
        candidate_row = payload["candidate"]
        candidate = (
            Candidate(
                engagement_id=candidate_row["engagement_id"],
                ticket_id=candidate_row["ticket_id"],
                protected_effect=candidate_row["protected_effect"],
                proof_artifacts=tuple(candidate_row["proof_artifacts"]),
                control_artifacts=tuple(candidate_row["control_artifacts"]),
                baseline_artifacts=tuple(candidate_row["baseline_artifacts"]),
                owner_persona=candidate_row["owner_persona"],
                attacker_persona=candidate_row["attacker_persona"],
                candidate_id=candidate_row["candidate_id"],
            ) if candidate_row is not None else None
        )
        verdict = WorkerVerdict(payload["verdict"])
        detail = {
            WorkerVerdict.OBSERVED: "Isolated worker observed admitted action; inspect evidence",
            WorkerVerdict.PLANNED: "Isolated worker proposed bounded work; controller admission required",
            WorkerVerdict.CANDIDATE: "Isolated worker submitted candidate; independent proof required",
            WorkerVerdict.TESTED_NEGATIVE: "Isolated worker reported tested negative; inspect evidence",
            WorkerVerdict.BLOCKED: "Isolated worker blocked; inspect policy and evidence events",
            WorkerVerdict.INCOMPLETE: "Isolated worker incomplete; inspect evidence and lease events",
            WorkerVerdict.HELP_REQUESTED: "Isolated worker requested help; inspect typed request",
        }[verdict]
        if mode == "observed_read_verifier":
            if verdict not in {WorkerVerdict.OBSERVED, WorkerVerdict.BLOCKED,
                               WorkerVerdict.INCOMPLETE}:
                raise ValueError("verifier returned an unsupported verdict")

            def unique_pairs(pairs: list[tuple[str, object]]) -> dict[str, object]:
                value: dict[str, object] = {}
                for key, item in pairs:
                    if key in value:
                        raise ValueError("verifier detail repeats a field")
                    value[key] = item
                return value

            typed = json.loads(payload["detail"], object_pairs_hook=unique_pairs)
            refs = typed.get("verifier_refs") if isinstance(typed, dict) else None
            if (not isinstance(typed, dict) or set(typed) != {"verifier_refs"}
                    or not isinstance(refs, dict)
                    or any(role not in VERIFIER_ROLES
                           and re.fullmatch(r"failed_auth_[0-7]", role) is None
                           for role in refs)
                    or any(not isinstance(ref, str) or _SHA256.fullmatch(ref) is None
                           for ref in refs.values())
                    or len(refs) != len(set(refs.values()))
                    or len(refs) != len(evidence)
                    or set(refs.values()) != set(evidence)
                    or (verdict is WorkerVerdict.OBSERVED
                        and set(refs) != set(VERIFIER_ROLES))):
                raise ValueError("verifier detail is not a digest-only role map")
            detail = json.dumps({"verifier_refs": refs}, sort_keys=True,
                                separators=(",", ":"))
        return WorkerResult(
            ticket_id=payload["ticket_id"], verdict=verdict,
            evidence_ids=tuple(evidence), cost_usd=Decimal(payload["cost_usd"]),
            detail=detail, new_tickets=tuple(children),
            help_requests=help_requests, candidate=candidate,
        )
    except (KeyError, TypeError, ValueError, ArithmeticError) as exc:
        raise IsolationUnavailable("Container result failed typed lease validation") from exc


@dataclass(frozen=True, slots=True)
class DockerComposeLeaseWorker:
    """Launch one canonical lease via a pinned, isolated Compose worker image.

    ``modes`` is an explicit ticket-ID-to-container-mode admission map. The
    image must contain a dispatcher that consumes the stdin envelope and emits
    one typed result marker. This repository does not yet ship that dispatcher
    for authenticated discovery or observed reads; those modes fail closed.
    """

    store: PostgresStore
    boundary: DockerComposeBoundary
    modes: Mapping[str, str]

    def __post_init__(self) -> None:
        if type(self.store) is not PostgresStore or not self.modes or any(
            not isinstance(ticket_id, str) or not ticket_id or not isinstance(mode, str)
            or _MODE.fullmatch(mode) is None for ticket_id, mode in self.modes.items()
        ):
            raise IsolationUnavailable("Canonical PostgreSQL authority and explicit container modes are required")
        object.__setattr__(self, "modes", MappingProxyType(dict(self.modes)))

    async def execute(self, lease: Lease) -> WorkerResult:
        mode = self.modes.get(lease.ticket.id)
        if mode is None:
            raise IsolationUnavailable("Ticket has no admitted isolated worker mode")
        mission = getattr(lease.ticket, "mission", None)
        if mission is None or self.store.current_lease_id(lease.ticket.id, mission) != lease.lease_id:
            raise IsolationUnavailable("Container launch requires the current canonical lease")
        _image, render = await asyncio.to_thread(self.boundary.verified_snapshot)
        if self.store.current_lease_id(lease.ticket.id, mission) != lease.lease_id:
            raise IsolationUnavailable("Lease expired while verifying the container boundary")
        folder, snapshot = self.boundary.private_snapshot_file(render)
        name = "swarm-lease-" + hashlib.sha256(lease.lease_id.encode()).hexdigest()[:20]
        envelope = json.dumps({
            "protocol": "swarm-worker-v1", "ticket": mission.to_record(),
            "lease_id": lease.lease_id, "worker_id": lease.owner,
            "mode": mode,
        }, sort_keys=True, separators=(",", ":")).encode() + b"\n"
        command = [
            "docker", "compose", "-f", str(snapshot), "-p", self.boundary.project,
            "run", "--no-deps", "--rm", "--pull", "never", "-T",
            "--name", name, self.boundary.worker_service, mode,
        ]
        process: asyncio.subprocess.Process | None = None
        try:
            process = await asyncio.create_subprocess_exec(
                *command, stdin=asyncio.subprocess.PIPE,
                stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE,
                env=self.boundary._environment(),
            )
            stdout, _stderr = await process.communicate(envelope)
            if process.returncode != 0:
                raise IsolationUnavailable("Container worker exited without a valid result")
            if self.store.current_lease_id(lease.ticket.id, mission) != lease.lease_id:
                raise IsolationUnavailable("Container result arrived after its lease was lost")
            return _result_from_wire(stdout, lease)
        except asyncio.CancelledError:
            await asyncio.to_thread(subprocess.run, ["docker", "rm", "-f", name],
                                    capture_output=True, timeout=15, check=False)
            if process is not None and process.returncode is None:
                try:
                    process.terminate()
                except ProcessLookupError:
                    pass
                await process.wait()
            raise
        except OSError as exc:
            raise IsolationUnavailable("Container launch or I/O unavailable") from exc
        finally:
            folder.cleanup()


class RpcTicketModes:
    """Controller-owned typed modes, with discovery children recovered from events.

    Observed-read descriptors are supplied by the controller's evidence
    planner. An absent descriptor or mode never falls back to ticket prose.
    """

    def __init__(self, discovery_seeds: tuple[str, ...],
                 read_descriptors: Mapping[str, ObservedProtectedObject] | None = None,
                 *, html_seed_ids: tuple[str, ...] = (),
                 anonymous_seed_ids: tuple[str, ...] = (),
                 account_seeds: Mapping[str, AccountRpcContext] | None = None) -> None:
        if (not discovery_seeds and not read_descriptors and not html_seed_ids
                and not anonymous_seed_ids and not account_seeds):
            raise IsolationUnavailable("At least one controller-owned handler mode is required")
        all_seeds = (*discovery_seeds, *html_seed_ids, *anonymous_seed_ids,
                     *(account_seeds or {}))
        if (any(not isinstance(item, str) or not item
                for item in all_seeds)
                or len(set(all_seeds)) != len(all_seeds)):
            raise IsolationUnavailable("Controller-owned seed modes must be distinct")
        if any(type(context) is not AccountRpcContext
               for context in (account_seeds or {}).values()):
            raise IsolationUnavailable("Account modes require typed local contexts")
        self._lock = RLock()
        self._modes = {ticket_id: "authenticated_discovery" for ticket_id in discovery_seeds}
        self._modes.update({ticket_id: "html_resource_capture" for ticket_id in html_seed_ids})
        self._modes.update({ticket_id: "anonymous_bootstrap" for ticket_id in anonymous_seed_ids})
        self._modes.update({ticket_id: "account_" + context.phase
                            for ticket_id, context in (account_seeds or {}).items()})
        self._account_contexts = dict(account_seeds or {})
        self._descriptors: dict[str, ObservedProtectedObject] = {}
        self._verifier_candidates: dict[str, ProofReadyCandidate] = {}
        self._html_sources: dict[str, HtmlSourceRef] = {}
        self._proposers: dict[str, str] = {}
        self._admission_cursor = 0
        self._html_cursor = 0
        for ticket_id, descriptor in (read_descriptors or {}).items():
            self.admit_read(ticket_id, descriptor)

    def admit_read(self, ticket_id: str, descriptor: ObservedProtectedObject) -> None:
        if (not isinstance(ticket_id, str) or not ticket_id
                or not isinstance(descriptor, ObservedProtectedObject)):
            raise IsolationUnavailable("Read mode requires a typed observed descriptor")
        with self._lock:
            previous = self._modes.get(ticket_id)
            if previous not in {None, "observed_read"}:
                raise IsolationUnavailable("Read mode conflicts with a discovery ticket")
            if previous == "observed_read" and self._descriptors[ticket_id] != descriptor:
                raise IsolationUnavailable("Read descriptor cannot change after admission")
            self._modes[ticket_id] = "observed_read"
            self._descriptors[ticket_id] = descriptor

    def admit_verifier(
        self, ticket_id: str, descriptor: ObservedProtectedObject,
        candidate: ProofReadyCandidate,
    ) -> None:
        if (not isinstance(ticket_id, str) or not ticket_id
                or not isinstance(descriptor, ObservedProtectedObject)
                or not candidate.candidate_id):
            raise IsolationUnavailable("Verifier mode needs a bound admitted candidate")
        with self._lock:
            previous = self._modes.get(ticket_id)
            if previous not in {None, "observed_read_verifier"}:
                raise IsolationUnavailable("Verifier mode conflicts with another handler")
            if (previous is not None
                    and (self._descriptors[ticket_id] != descriptor
                         or self._verifier_candidates[ticket_id].candidate_id
                            != candidate.candidate_id)):
                raise IsolationUnavailable("Verifier candidate cannot change after admission")
            self._modes[ticket_id] = "observed_read_verifier"
            self._descriptors[ticket_id] = descriptor
            self._verifier_candidates[ticket_id] = candidate

    def verifier_candidate_for(self, ticket_id: str) -> ProofReadyCandidate:
        with self._lock:
            candidate = self._verifier_candidates.get(ticket_id)
            mode = self._modes.get(ticket_id)
        if mode != "observed_read_verifier" or candidate is None:
            raise IsolationUnavailable("Verifier ticket lacks a controller-bound candidate")
        return candidate

    def mode_for(self, ticket_id: str) -> str:
        with self._lock:
            mode = self._modes.get(ticket_id)
        if mode is None:
            raise IsolationUnavailable("Ticket has no controller-owned isolated worker mode")
        return mode

    def anonymous_only(self) -> bool:
        with self._lock:
            return bool(self._modes) and set(self._modes.values()) == {"anonymous_bootstrap"}

    def descriptor_for(self, ticket_id: str) -> ObservedProtectedObject | None:
        mode = self.mode_for(ticket_id)
        with self._lock:
            descriptor = self._descriptors.get(ticket_id)
        if mode in {"observed_read", "observed_read_verifier"} and descriptor is None:
            raise IsolationUnavailable("Read ticket lacks a controller-owned descriptor")
        return descriptor

    def account_context_for(self, ticket_id: str) -> AccountRpcContext | None:
        mode = self.mode_for(ticket_id)
        with self._lock:
            context = self._account_contexts.get(ticket_id)
        if mode.startswith("account_") and context is None:
            raise IsolationUnavailable("Account ticket lacks its controller phase context")
        return context

    def html_source_for(self, ticket_id: str) -> HtmlSourceRef | None:
        mode = self.mode_for(ticket_id)
        if mode != "html_resource_capture":
            return None
        with self._lock:
            return self._html_sources.get(ticket_id)

    def recover_children(self, edges: tuple[dict, ...] | list[dict]) -> None:
        with self._lock:
            for edge in sorted(edges, key=lambda item: item["event_id"]):
                self._admission_cursor = max(self._admission_cursor, edge["event_id"])
                parent = edge["proposer_ticket_id"]
                if self._modes.get(parent) != "authenticated_discovery":
                    continue
                child = edge["ticket_id"]
                if self._modes.get(child) not in {None, "authenticated_discovery"}:
                    raise IsolationUnavailable("Durable child handler mode conflicts with read admission")
                self._modes[child] = "authenticated_discovery"
                self._proposers[child] = parent

    def recover_from_store(self, store: PostgresStore) -> None:
        """Replay only bounded admission edges, never full event payloads."""

        while True:
            with self._lock:
                cursor = self._admission_cursor
            page = store.admission_edges(after_event_id=cursor, limit=256)
            if not page:
                break
            self.recover_children(page)
            if len(page) < 256:
                break
        with self._lock:
            if "html_resource_capture" not in self._modes.values():
                return
        while True:
            with self._lock:
                cursor = self._html_cursor
            page = store.route_validation_admissions(after_event_id=cursor, limit=256)
            if not page:
                return
            with self._lock:
                for record in page:
                    source = record["source_ticket_id"]
                    child = record["ticket_id"]
                    if self._modes.get(source) != "html_resource_capture":
                        raise IsolationUnavailable("HTML route lacks a recovered HTML source mode")
                    if self._modes.get(child) not in {None, "html_resource_capture"}:
                        raise IsolationUnavailable("HTML route conflicts with another handler mode")
                    ref = HtmlSourceRef(source, record["source_artifact_id"],
                                        RouteTier(record["tier"]))
                    if child in self._html_sources and self._html_sources[child] != ref:
                        raise IsolationUnavailable("HTML route source changed after admission")
                    self._modes[child] = "html_resource_capture"
                    self._html_sources[child] = ref
                    self._html_cursor = record["event_id"]
            if len(page) < 256:
                return

    def register_committed(self, lease: Lease, result: WorkerResult,
                           store: PostgresStore) -> None:
        mode = self.mode_for(lease.ticket.id)
        children = {child.id for child in result.new_tickets}
        if children and mode != "authenticated_discovery":
            raise IsolationUnavailable("Only authenticated discovery can propose worker children")
        if not children:
            return
        self.recover_from_store(store)
        with self._lock:
            admitted = all(self._proposers.get(child) == lease.ticket.id for child in children)
        if not admitted:
            raise IsolationUnavailable("Worker child mode lacks durable admission provenance")


async def _bounded_communicate(
    process: asyncio.subprocess.Process, envelope: bytes,
) -> tuple[bytes, int]:
    """Drain both streams with fixed host-memory bounds."""

    if process.stdin is None or process.stdout is None or process.stderr is None:
        raise IsolationUnavailable("Container stdio is unavailable")
    process.stdin.write(envelope)
    await process.stdin.drain()
    process.stdin.close()

    async def read_bounded(stream: asyncio.StreamReader, limit: int) -> bytes:
        data = bytearray()
        while chunk := await stream.read(65536):
            if len(data) + len(chunk) > limit:
                raise IsolationUnavailable("Container output exceeded its byte limit")
            data.extend(chunk)
        return bytes(data)

    tasks = (
        asyncio.create_task(read_bounded(process.stdout, 1024 * 1024)),
        asyncio.create_task(read_bounded(process.stderr, 64 * 1024)),
        asyncio.create_task(process.wait()),
    )
    try:
        stdout, stderr, returncode = await asyncio.gather(*tasks)
        if returncode != 0:
            # The dispatcher emits only a class name. Never include Docker's
            # raw stderr, which can contain secrets or target response text.
            match = re.search(rb"(?:^|\n)ISOLATED_RPC_JOB_FAILURE ([A-Za-z_][A-Za-z0-9_]{0,79})\r?(?:\n|$)", stderr)
            kind = match.group(1).decode("ascii") if match else "unknown"
            category = re.search(
                rb"(?:^|\n)ISOLATED_RPC_FAILURE_CATEGORY ([a-z][a-z0-9_]{0,79})\r?(?:\n|$)",
                stderr,
            )
            code = ":" + category.group(1).decode("ascii") if category else ""
            raise IsolationUnavailable(
                f"RPC container worker exited without a valid result ({kind}{code})"
            )
        return stdout, returncode
    finally:
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)


@dataclass(frozen=True, slots=True)
class DockerComposeRpcLeaseWorker:
    """Launch one real typed worker via pinned Compose and lease RPC."""

    store: PostgresStore
    boundary: DockerComposeBoundary
    authority: LeaseRpcAuthority
    plan: AuthPlan | None
    modes: RpcTicketModes

    def __post_init__(self) -> None:
        if (type(self.store) is not PostgresStore
                or type(self.boundary) is not DockerComposeBoundary
                or type(self.authority) is not LeaseRpcAuthority
                or type(self.modes) is not RpcTicketModes
                or self.boundary.relay_service != "relay"
                or self.authority.store is not self.store
                or self.authority.policy.engagement_id != self.store.engagement_id
                or not self.authority.proxy.requires_grant
                or (self.plan is None and not self.modes.anonymous_only())
                or (self.plan is not None and (
                    not isinstance(self.plan, AuthPlan)
                    or self.modes.anonymous_only()
                    or self.plan.mode not in {"bearer_json", "cookie_form"}
                    or (self.plan.mode == "cookie_form"
                        and type(self.plan.form_recipe) is not FormLoginRecipe)
                    or (self.plan.mode == "bearer_json" and self.plan.form_recipe is not None)))):
            raise IsolationUnavailable("RPC adapter requires one strict canonical controller authority")

    async def execute(self, lease: Lease) -> WorkerResult:
        mission = getattr(lease.ticket, "mission", None)
        if mission is None:
            raise IsolationUnavailable("Container launch requires a canonical mission")
        try:
            mode = self.modes.mode_for(lease.ticket.id)
        except IsolationUnavailable:
            self.modes.recover_from_store(self.store)
            mode = self.modes.mode_for(lease.ticket.id)
        if (self.plan is not None and self.plan.mode == "cookie_form"
                and mode not in {"authenticated_discovery", "html_resource_capture"}):
            raise IsolationUnavailable("Form RPC adapter supports discovery and HTML capture only")
        descriptor = self.modes.descriptor_for(lease.ticket.id)
        html_source = self.modes.html_source_for(lease.ticket.id)
        account_context = self.modes.account_context_for(lease.ticket.id)
        if self.store.current_lease_id(lease.ticket.id, mission) != lease.lease_id:
            raise IsolationUnavailable("Container launch requires the current canonical lease")
        _image, render = await asyncio.to_thread(
            self.boundary.verified_snapshot, rpc_worker=True,
        )
        if self.store.current_lease_id(lease.ticket.id, mission) != lease.lease_id:
            raise IsolationUnavailable("Lease expired while verifying the RPC container boundary")
        # Keep registration synchronous: asyncio cannot cancel halfway through
        # minting a capability and leave an untracked live session behind.
        if mode == "anonymous_bootstrap":
            if self.plan is not None:
                raise IsolationUnavailable("Anonymous bootstrap cannot receive an authentication plan")
            token = self.authority.register_anonymous(lease)
        else:
            if self.plan is None:
                raise IsolationUnavailable("Authenticated worker lacks a controller auth plan")
            persona = mission.persona
            try:
                password = self.plan.password_for_persona(persona)
                tenant = self.plan.tenant_by_persona[persona]
            except (KeyError, ValueError) as exc:
                raise IsolationUnavailable("Canonical persona has no controller-owned auth context") from exc
            if mode.startswith("account_"):
                if account_context is None or account_context.recipe.expected_tenant != tenant:
                    raise IsolationUnavailable("Account phase lacks matching controller tenant")
                token = self.authority.register_account(
                    lease, context=account_context, password=password,
                )
            elif mode == "observed_read_verifier":
                if descriptor is None:
                    raise IsolationUnavailable("Verifier lacks a selected read descriptor")
                token = self.authority.register_verifier(
                    lease, plan=self.plan, descriptor=descriptor,
                    candidate=self.modes.verifier_candidate_for(lease.ticket.id),
                )
            else:
                token = self.authority.register(
                    lease, mode=mode, password=password, tenant=tenant,
                    login_url=self.plan.login_url, identity_url=self.plan.identity_url,
                    auth_mode=self.plan.mode, form_recipe=self.plan.form_recipe,
                    descriptor=descriptor, html_source=html_source,
                )
        name = "swarm-rpc-lease-" + hashlib.sha256(lease.lease_id.encode()).hexdigest()[:20]
        canonical = json.dumps(mission.to_record(), sort_keys=True,
                               separators=(",", ":")).encode()
        envelope = json.dumps({
            "protocol": "swarm-rpc-worker-v1", "ticket_id": lease.ticket.id,
            "lease_id": lease.lease_id, "mode": mode, "capability": token,
            "mission_sha256": hashlib.sha256(canonical).hexdigest(),
        }, sort_keys=True, separators=(",", ":")).encode() + b"\n"
        folder: tempfile.TemporaryDirectory[str] | None = None
        process: asyncio.subprocess.Process | None = None
        try:
            folder, snapshot = self.boundary.private_snapshot_file(render)
            await asyncio.to_thread(self.boundary.attest_running_relay, snapshot)
            if self.store.current_lease_id(lease.ticket.id, mission) != lease.lease_id:
                raise IsolationUnavailable("Lease expired while attesting the running relay")
            command = [
                "docker", "compose", "-f", str(snapshot), "-p", self.boundary.project,
                "run", "--no-deps", "--rm", "--pull", "never",
                "-T", "--name", name, "--entrypoint", "python",
                self.boundary.worker_service, "-m", "swarm_harness.isolated_rpc_dispatcher",
            ]
            process = await asyncio.create_subprocess_exec(
                *command, stdin=asyncio.subprocess.PIPE,
                stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE,
                env=self.boundary._environment(),
            )
            stdout, code = await _bounded_communicate(process, envelope)
            if code != 0:
                raise IsolationUnavailable("RPC container worker exited without a valid result")
            if self.store.current_lease_id(lease.ticket.id, mission) != lease.lease_id:
                raise IsolationUnavailable("RPC container result arrived after its lease was lost")
            result = _result_from_wire(stdout, lease, mode=mode)
            if self.authority.relay_journal is not None and mode != "anonymous_bootstrap":
                refs = [*result.evidence_ids]
                if result.candidate is not None:
                    refs.extend((*result.candidate.baseline_artifacts,
                                 *result.candidate.proof_artifacts,
                                 *result.candidate.control_artifacts))
                refs.extend(ref for request in result.help_requests
                            for ref in request.evidence_ids)
                await asyncio.to_thread(
                    self.authority.assert_relay_result_evidence,
                    lease, tuple(dict.fromkeys(refs)),
                )
            return result
        except OSError as exc:
            raise IsolationUnavailable("RPC container launch or I/O unavailable") from exc
        finally:
            try:
                self.authority.revoke(lease.lease_id)
            finally:
                try:
                    if process is None or process.returncode is None:
                        await asyncio.to_thread(
                            subprocess.run, ["docker", "rm", "-f", name],
                            capture_output=True, timeout=15, check=False,
                        )
                finally:
                    if folder is not None:
                        folder.cleanup()


def make_isolated_coordinator(
    store: PostgresStore, worker: DockerComposeRpcLeaseWorker, *, owner: str,
    max_workers: int, max_spend_usd: Decimal, **kwargs: object,
) -> DynamicCoordinator:
    """The production coordinator entry point; no implicit in-process fallback."""

    if type(worker) is DockerComposeLeaseWorker:
        raise IsolationUnavailable(
            "Legacy DockerComposeLeaseWorker is fixture-only; production requires the RPC adapter"
        )
    if type(store) is not PostgresStore or type(worker) is not DockerComposeRpcLeaseWorker:
        raise IsolationUnavailable("Production coordination requires a container lease worker")
    if worker.store is not store:
        raise IsolationUnavailable("Container worker and coordinator must share authority")
    if any(type(registration.worker) is not DockerComposeRpcLeaseWorker
           or registration.worker.store is not store
           for registration in store.specialists.values()):
        raise IsolationUnavailable("Every specialist must use the same RPC container boundary")
    workers = (worker, *(item.worker for item in store.specialists.values()))
    for assigned in workers:
        assigned.boundary.verify(rpc_worker=True)
        assigned.modes.recover_from_store(store)
    planner = kwargs.pop("on_committed_result", None)
    if planner is not None and not callable(planner):
        raise IsolationUnavailable("Committed-result planner must be callable")

    async def on_committed_result(lease: Lease, result: WorkerResult) -> None:
        specialist_key = getattr(lease.ticket, "specialist_key", None)
        assigned = store.specialist_worker(specialist_key) if specialist_key else worker
        if type(assigned) is not DockerComposeRpcLeaseWorker:
            raise IsolationUnavailable("Committed result lacks an admitted RPC specialist")
        assigned.modes.register_committed(lease, result, store)
        if planner is not None:
            await planner(lease, result)

    return DynamicCoordinator(
        store, worker, owner=owner, max_workers=max_workers,
        max_spend_usd=max_spend_usd, on_committed_result=on_committed_result, **kwargs,
    )


async def run_isolated_coordinator(
    store: PostgresStore, worker: DockerComposeRpcLeaseWorker, *, owner: str,
    max_workers: int, max_spend_usd: Decimal, **kwargs: object,
) -> RunSummary:
    """Preflight ready ticket modes before giving the coordinator any lease."""

    coordinator = make_isolated_coordinator(
        store, worker, owner=owner, max_workers=max_workers,
        max_spend_usd=max_spend_usd, **kwargs,
    )
    for ticket in await store.list_ready():
        specialist_key = getattr(ticket, "specialist_key", None)
        assigned = store.specialist_worker(specialist_key) if specialist_key else worker
        if type(assigned) is not DockerComposeRpcLeaseWorker:
            raise IsolationUnavailable("Ready ticket has no admitted RPC worker")
        assigned.modes.descriptor_for(ticket.id)
    return await coordinator.run_until_idle()
