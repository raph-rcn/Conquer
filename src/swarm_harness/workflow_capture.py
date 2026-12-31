"""Bind captured traffic to explicit authenticated workflow context."""

from __future__ import annotations

import base64
import hashlib
import json
from datetime import datetime
from typing import Callable

from .artifacts import ArtifactStore
from .contracts import utc_now
from .http_executor import CapturedExchange as RawExchange
from .mapping import CapturedExchange as MappedExchange
from .mapping import WorkflowMapper


def _encoded_bytes(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


class WorkflowRecorder:
    def __init__(
        self,
        artifacts: ArtifactStore,
        mapper: WorkflowMapper,
        record_artifact: Callable[[str, int], None] | None = None,
        record_capture: Callable[[MappedExchange], None] | None = None,
    ):
        self.artifacts = artifacts
        self.mapper = mapper
        self.record_artifact = record_artifact
        self.record_capture = record_capture

    def _put(self, data: bytes) -> str:
        digest = self.artifacts.put(data)
        if self.record_artifact is not None:
            self.record_artifact(digest, len(data))
        return digest

    def record(
        self,
        exchange: RawExchange,
        *,
        persona_id: str,
        tenant_id: str,
        session_id: str,
        action_id: str,
        source: str,
        route_template: str | None = None,
        object_id: str | None = None,
        owner_persona_id: str | None = None,
        owner_tenant_id: str | None = None,
        ownership_artifact_id: str | None = None,
        owner_response_is_ownership_artifact: bool = False,
        state_before: str | None = None,
        state_after: str | None = None,
        state_before_artifact_id: str | None = None,
        state_after_artifact_id: str | None = None,
        observed_at: datetime | None = None,
    ) -> MappedExchange:
        request = json.dumps(
            {
                "method": exchange.method,
                "url": exchange.url,
                "headers": exchange.request_headers,
                "body_b64": _encoded_bytes(exchange.request_body),
            },
            sort_keys=True,
        ).encode()
        response = json.dumps(
            {
                "status": exchange.status,
                "headers": exchange.response_headers,
                "body_b64": _encoded_bytes(exchange.response_body),
            },
            sort_keys=True,
        ).encode()
        request_id = self._put(request)
        response_id = self._put(response)
        evidence_hash = self._put(exchange.artifact_bytes())
        if owner_response_is_ownership_artifact:
            if ownership_artifact_id is not None or not (owner_persona_id and owner_tenant_id):
                raise ValueError("Owner response proof requires owner identity and no separate ownership artifact")
            ownership_artifact_id = response_id
        mapped = MappedExchange(
            evidence_hash=evidence_hash,
            observed_at=observed_at or utc_now(),
            persona_id=persona_id,
            tenant_id=tenant_id,
            session_id=session_id,
            action_id=action_id,
            method=exchange.method,
            url=exchange.url,
            status_code=exchange.status,
            request_artifact_id=request_id,
            response_artifact_id=response_id,
            source=source,
            route_template=route_template,
            object_id=object_id,
            owner_persona_id=owner_persona_id,
            owner_tenant_id=owner_tenant_id,
            ownership_artifact_id=ownership_artifact_id,
            state_before=state_before,
            state_after=state_after,
            state_before_artifact_id=state_before_artifact_id,
            state_after_artifact_id=state_after_artifact_id,
            response_body_sha256=hashlib.sha256(exchange.response_body).hexdigest(),
        )
        if self.record_capture is not None:
            self.record_capture(mapped)
        self.mapper.ingest(mapped)
        return mapped
