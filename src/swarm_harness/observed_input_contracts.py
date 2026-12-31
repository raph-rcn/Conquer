"""Operator authorization basis for the bounded local input boundary."""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
import json
import re


@dataclass(frozen=True, slots=True)
class InputBoundaryExpectation:
    """The owner record is private to its tenant in this authorized fixture."""

    source: str
    controlled_marker_sha256: str
    href_relation: str = "candidate_search"
    resource_kind: str = "private_record"
    access_rule: str = "TENANT_SCOPED"

    def __post_init__(self) -> None:
        if (not isinstance(self.source, str) or not self.source.strip()
                or len(self.source) > 200
                or not isinstance(self.controlled_marker_sha256, str)
                or re.fullmatch(r"[0-9a-f]{64}", self.controlled_marker_sha256) is None
                or self.href_relation != "candidate_search"
                or self.resource_kind != "private_record"
                or self.access_rule != "TENANT_SCOPED"):
            raise ValueError("explicit tenant-scoped private-record contract is required")

    def to_record(self) -> dict[str, str]:
        return {
            "source": self.source, "href_relation": self.href_relation,
            "resource_kind": self.resource_kind, "access_rule": self.access_rule,
            "controlled_marker_sha256": self.controlled_marker_sha256,
        }

    @property
    def sha256(self) -> str:
        canonical = json.dumps(self.to_record(), sort_keys=True, separators=(",", ":"))
        return hashlib.sha256(canonical.encode()).hexdigest()
