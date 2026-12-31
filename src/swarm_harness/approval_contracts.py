"""Explicit authorization intent and local cleanup control for approval tests.

These are operator supplied inputs, not facts inferred from response status or
the held-out evaluator's private truth. The cleanup token is local-fixture
control material and must never be shown to an external model.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from dataclasses import asdict
import hashlib
import ipaddress
import json
from urllib.parse import urlsplit


@dataclass(frozen=True, slots=True)
class ApprovalAccessExpectation:
    source: str
    decision_relation: str = "decision_href"
    required_role: str = "admin"
    tenant_rule: str = "OWNER_TENANT_ONLY"
    protected_effect_field: str = "released_units"
    protected_effect_units: int = 25

    def __post_init__(self) -> None:
        if (not isinstance(self.source, str) or not self.source.strip()
                or len(self.source) > 200
                or self.decision_relation != "decision_href"
                or self.required_role != "admin"
                or self.tenant_rule != "OWNER_TENANT_ONLY"
                or self.protected_effect_field != "released_units"
                or self.protected_effect_units != 25):
            raise ValueError("explicit admin-only approval contract is required")

    def to_record(self) -> dict[str, str | int]:
        return asdict(self)

    @property
    def sha256(self) -> str:
        canonical = json.dumps(self.to_record(), sort_keys=True,
                               separators=(",", ":")).encode()
        return hashlib.sha256(canonical).hexdigest()


@dataclass(frozen=True, slots=True)
class ApprovalCleanupControl:
    url: str
    token: str = field(repr=False)

    def __post_init__(self) -> None:
        parts = urlsplit(self.url)
        try:
            loopback = ipaddress.ip_address(parts.hostname or "").is_loopback
        except ValueError:
            loopback = False
        if (parts.scheme != "http" or not loopback or not parts.port
                or parts.username or parts.password or parts.query or parts.fragment
                or parts.path != "/__test__/approval-reset"
                or not isinstance(self.token, str) or len(self.token) < 24):
            raise ValueError("cleanup control needs an exact local URL and private token")
