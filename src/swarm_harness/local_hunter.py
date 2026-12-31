"""One bounded active authorization hypothesis on the isolated local target."""

from __future__ import annotations

import asyncio
import json
import secrets
from dataclasses import dataclass
from decimal import Decimal
from threading import RLock
from typing import Callable

from .artifacts import ArtifactStore
from .brokered_http import BrokeredAuthenticationError, BrokeredHttpAdapter, ExecutorFactory
from .contracts import Candidate, EngagementPolicy, MissionTicket
from .coordination import Lease, WorkerResult, WorkerVerdict, safe_failure_category
from .persona_sessions import PersonaSessionBroker
from .policy import PolicyBlocked, PolicyEnforcer


@dataclass(frozen=True, slots=True)
class LocalHunterConfig:
    base_url: str
    attacker_password: str
    expected_owner_canary: str
    owner_persona: str = "alice"
    attacker_persona: str = "bob"
    owner_tenant: str = "tenant-a"
    attacker_tenant: str = "tenant-b"
    owner_object_id: str = "project-a"
    attacker_object_id: str = "project-b"


class LocalAuthzHunter:
    """Returns a CANDIDATE only; the separate verifier owns VERIFIED."""

    def __init__(
        self,
        policy: EngagementPolicy,
        mission: MissionTicket,
        artifacts: ArtifactStore,
        config: LocalHunterConfig,
        reserve_request: Callable[[Lease, MissionTicket, str, str, str], None] | None = None,
        record_artifact: Callable[[Lease, str, int], None] | None = None,
        record_negative_proof: Callable[[Lease, tuple[str, ...], tuple[str, ...], tuple[str, ...]], None] | None = None,
        session_broker: PersonaSessionBroker | None = None,
        executor_factory: ExecutorFactory | None = None,
    ):
        self.policy = policy
        self.mission = mission
        self.artifacts = artifacts
        self.config = config
        self.reserve_request = reserve_request
        self.record_artifact = record_artifact
        self.record_negative_proof = record_negative_proof
        self.session_broker = session_broker
        self.executor_factory = executor_factory
        self._candidates: dict[str, Candidate] = {}
        self._lock = RLock()

    def candidate_for(self, ticket_id: str) -> Candidate | None:
        with self._lock:
            return self._candidates.get(ticket_id)

    async def execute(self, lease: Lease) -> WorkerResult:
        return await asyncio.to_thread(self._execute_sync, lease)

    def _execute_sync(self, lease: Lease) -> WorkerResult:
        if lease.ticket.id != self.mission.ticket_id:
            raise ValueError("Unknown mission ticket")
        enforcer = PolicyEnforcer(self.policy)
        enforcer.check_ticket(self.mission)
        def reserve(ticket: MissionTicket, method: str, url: str, action: str) -> None:
            if self.reserve_request is not None:
                self.reserve_request(lease, ticket, method, url, action)

        client = BrokeredHttpAdapter(
            self.policy, self.session_broker, reserve_request=reserve,
            executor_factory=self.executor_factory,
        )
        base = self.config.base_url.rstrip("/")
        evidence: list[str] = []
        authenticated = None

        def capture_exchange(exchange):
            raw = exchange.artifact_bytes()
            digest = self.artifacts.put(raw)
            if self.record_artifact is not None:
                self.record_artifact(lease, digest, len(raw))
            evidence.append(digest)
            return exchange

        def capture(method: str, path: str, action: str, body: bytes = b""):
            if authenticated is None:
                raise ValueError("Hunter session is not authenticated")
            return capture_exchange(client.request(
                authenticated.key, self.mission, method=method, url=base + path,
                action=action, body=body,
            ))

        try:
            authenticated = client.authenticate(
                self.mission,
                session_id=f"{self.config.attacker_persona}-{secrets.token_hex(12)}",
                expected_tenant=self.config.attacker_tenant,
                password=self.config.attacker_password,
                login_url=base + "/login", identity_url=base + "/api/me",
            )
            capture_exchange(authenticated.login_exchange)
            capture_exchange(authenticated.identity_exchange)
            own = capture("GET", f"/api/projects/{self.config.attacker_object_id}", "read")
            if own.status != 200:
                return WorkerResult(self.mission.ticket_id, WorkerVerdict.INCOMPLETE, tuple(evidence), detail="Own-object baseline failed")
            own_body = json.loads(own.response_body)
            if own_body.get("owner") != self.config.attacker_persona or own_body.get("tenant") != self.config.attacker_tenant:
                return WorkerResult(self.mission.ticket_id, WorkerVerdict.INCOMPLETE, tuple(evidence), detail="Own-object ownership disagreed")
            wrong = capture("GET", "/api/projects/missing-control/vulnerable", "read")
            protected = capture("GET", f"/api/projects/{self.config.owner_object_id}", "read")
            if wrong.status != 404 or protected.status != 403:
                return WorkerResult(self.mission.ticket_id, WorkerVerdict.INCOMPLETE, tuple(evidence), detail="Falsifying controls disagreed")
            proof = capture("GET", f"/api/projects/{self.config.owner_object_id}/vulnerable", "read")
            if proof.status == 403:
                if self.record_negative_proof is None:
                    return WorkerResult(
                        self.mission.ticket_id, WorkerVerdict.INCOMPLETE, tuple(evidence),
                        detail="Cross-tenant read denied, but no durable negative-proof recorder is configured",
                    )
                self.record_negative_proof(
                    lease, (evidence[1], evidence[2]), (evidence[-3], evidence[-2]),
                    (evidence[-1],),
                )
                return WorkerResult(self.mission.ticket_id, WorkerVerdict.TESTED_NEGATIVE, tuple(evidence), detail="Cross-tenant read denied")
            if proof.status != 200:
                return WorkerResult(self.mission.ticket_id, WorkerVerdict.INCOMPLETE, tuple(evidence), detail="Candidate route unavailable")
            proof_body = json.loads(proof.response_body)
            if (
                proof_body.get("id") != self.config.owner_object_id
                or proof_body.get("owner") != self.config.owner_persona
                or proof_body.get("tenant") != self.config.owner_tenant
                or proof_body.get("secret") != self.config.expected_owner_canary
            ):
                return WorkerResult(self.mission.ticket_id, WorkerVerdict.INCOMPLETE, tuple(evidence), detail="Protected effect did not match")
            candidate = Candidate(
                engagement_id=self.policy.engagement_id,
                ticket_id=self.mission.ticket_id,
                protected_effect="Attacker reads another tenant's private project canary",
                proof_artifacts=(evidence[-1],),
                control_artifacts=(evidence[-3], evidence[-2]),
                baseline_artifacts=(evidence[1], evidence[2]),
                owner_persona=self.config.owner_persona,
                attacker_persona=self.config.attacker_persona,
            )
            with self._lock:
                self._candidates[self.mission.ticket_id] = candidate
            return WorkerResult(
                self.mission.ticket_id, WorkerVerdict.CANDIDATE, tuple(evidence), Decimal("0"),
                "Exact controlled cross-tenant read; independent verification required",
                candidate=candidate,
            )
        except BrokeredAuthenticationError as exc:
            for exchange in exc.exchanges:
                capture_exchange(exchange)
            return WorkerResult(
                self.mission.ticket_id, WorkerVerdict.INCOMPLETE, tuple(evidence),
                detail="Hunter authentication incomplete (BrokeredAuthenticationError)",
            )
        except (PolicyBlocked, OSError, TimeoutError, ValueError, json.JSONDecodeError) as exc:
            return WorkerResult(
                self.mission.ticket_id, WorkerVerdict.BLOCKED, tuple(evidence),
                detail=f"Hunter blocked ({safe_failure_category(exc)})",
            )
        finally:
            if authenticated is not None:
                client.close_session(authenticated.key)
