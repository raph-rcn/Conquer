"""Optional AES-GCM encrypted, content-addressed evidence storage.

The caller supplies and retains a 32-byte key. The digest and filename are the
SHA-256 of plaintext; bytes on disk are encrypted with an independent random
nonce on first publication. Metadata is authenticated separately. Reference
labels are monotonic, so expiry never removes evidence still marked in use.
"""

from __future__ import annotations

from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from enum import StrEnum
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import stat
from typing import Iterator
from uuid import uuid4

try:
    from cryptography.exceptions import InvalidTag
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
except ImportError:  # Keep the optional backend importable without the extra.
    AESGCM = None  # type: ignore[assignment,misc]
    InvalidTag = None  # type: ignore[assignment,misc]


_DIGEST = re.compile(r"[0-9a-f]{64}\Z")
_OBJECT_MAGIC = b"SAE1"
_METADATA_MAGIC = b"SAM1"
_NONCE_BYTES = 12
_TAG_BYTES = 16
_SENSITIVITY_RANK = {"public": 0, "internal": 1, "confidential": 2, "restricted": 3}


class Sensitivity(StrEnum):
    PUBLIC = "public"
    INTERNAL = "internal"
    CONFIDENTIAL = "confidential"
    RESTRICTED = "restricted"


@dataclass(frozen=True, slots=True)
class ArtifactMetadata:
    sensitivity: Sensitivity
    retain_until: datetime | None = None
    reference_ids: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        if not isinstance(self.sensitivity, Sensitivity):
            raise ValueError("Invalid sensitivity label")
        if self.retain_until is not None and (
            not isinstance(self.retain_until, datetime) or self.retain_until.tzinfo is None
        ):
            raise ValueError("retain_until must be timezone aware")
        if len(self.reference_ids) > 1000 or any(
            not isinstance(ref, str) or not ref or len(ref) > 200
            or any(ord(char) < 32 or ord(char) == 127 for char in ref)
            for ref in self.reference_ids
        ):
            raise ValueError("Invalid artifact reference ID")


class SecureArtifactStore:
    """Store encrypted evidence with cross-process atomic publication.

    Requires the optional ``cryptography`` package and an externally managed
    AES-256 key. ``prune_expired`` only removes explicitly expired, unreferenced
    objects. The caller must add reference IDs for reports or other retained
    evidence before considering an artifact eligible for pruning.
    """

    def __init__(
        self, root: str | Path, *, key: bytes, max_artifact_bytes: int = 16 * 1024 * 1024,
        retention_days: int | None = None,
    ):
        if AESGCM is None:
            raise RuntimeError("SecureArtifactStore requires the optional cryptography package")
        if not isinstance(key, bytes) or len(key) != 32:
            raise ValueError("An externally supplied 32-byte AES-256 key is required")
        if max_artifact_bytes < 1:
            raise ValueError("max_artifact_bytes must be positive")
        if retention_days is not None and retention_days < 1:
            raise ValueError("retention_days must be positive")
        self.root = Path(root)
        self.objects = self.root / "objects"
        self.metadata_dir = self.root / "metadata"
        self.locks = self.root / "locks"
        for directory in (self.root, self.objects, self.metadata_dir, self.locks):
            if directory.is_symlink():
                raise ValueError("Artifact directories cannot be symlinks")
            directory.mkdir(parents=True, exist_ok=True, mode=0o700)
            if not directory.is_dir() or directory.is_symlink():
                raise ValueError("Artifact path is not a private directory")
            directory.chmod(0o700)
        self._aead = AESGCM(key)
        self.max_artifact_bytes = max_artifact_bytes
        self.retention_days = retention_days

    @staticmethod
    def _checked_digest(sha256: str) -> str:
        if not isinstance(sha256, str) or _DIGEST.fullmatch(sha256) is None:
            raise ValueError("Invalid artifact digest")
        return sha256

    @staticmethod
    def _normalize_references(reference_ids: tuple[str, ...] | list[str]) -> tuple[str, ...]:
        if not isinstance(reference_ids, (tuple, list)):
            raise ValueError("Artifact reference IDs must be a tuple or list")
        refs = tuple(reference_ids)
        ArtifactMetadata(Sensitivity.RESTRICTED, reference_ids=refs)
        return tuple(sorted(set(refs)))

    @contextmanager
    def _locked(self, sha256: str) -> Iterator[None]:
        lock_path = self.locks / (sha256 + ".lock")
        flags = os.O_RDWR | os.O_CREAT
        if hasattr(os, "O_NOFOLLOW"):
            flags |= os.O_NOFOLLOW
        fd = os.open(lock_path, flags, 0o600)
        try:
            if not stat.S_ISREG(os.fstat(fd).st_mode):
                raise OSError("Artifact lock is not a regular file")
            os.fchmod(fd, 0o600)
            fcntl.flock(fd, fcntl.LOCK_EX)
            try:
                yield
            finally:
                fcntl.flock(fd, fcntl.LOCK_UN)
        finally:
            os.close(fd)

    @staticmethod
    def _read_private(path: Path, maximum: int) -> bytes:
        flags = os.O_RDONLY
        if hasattr(os, "O_NOFOLLOW"):
            flags |= os.O_NOFOLLOW
        fd = os.open(path, flags)
        try:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode) or info.st_size > maximum:
                raise OSError("Artifact file is not a bounded regular file")
            with os.fdopen(fd, "rb", closefd=False) as handle:
                raw = handle.read(maximum + 1)
            if len(raw) > maximum:
                raise OSError("Artifact file exceeded the size limit")
            return raw
        finally:
            os.close(fd)

    @staticmethod
    def _fsync_directory(directory: Path) -> None:
        fd = os.open(directory, os.O_RDONLY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)

    @classmethod
    def _publish(cls, destination: Path, raw: bytes, *, replace: bool) -> None:
        temporary = destination.parent / (".pending-" + uuid4().hex)
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
        if hasattr(os, "O_NOFOLLOW"):
            flags |= os.O_NOFOLLOW
        fd = os.open(temporary, flags, 0o600)
        try:
            with os.fdopen(fd, "wb") as handle:
                handle.write(raw)
                handle.flush()
                os.fsync(handle.fileno())
            if replace:
                os.replace(temporary, destination)
            else:
                os.link(temporary, destination)
            cls._fsync_directory(destination.parent)
        finally:
            temporary.unlink(missing_ok=True)

    def _encrypt(self, magic: bytes, sha256: str, plaintext: bytes) -> bytes:
        nonce = os.urandom(_NONCE_BYTES)
        associated = magic + bytes.fromhex(sha256)
        return magic + nonce + self._aead.encrypt(nonce, plaintext, associated)

    def _decrypt(self, magic: bytes, sha256: str, raw: bytes) -> bytes:
        if len(raw) < len(magic) + _NONCE_BYTES + _TAG_BYTES or not raw.startswith(magic):
            raise OSError("Invalid encrypted artifact format")
        nonce = raw[len(magic):len(magic) + _NONCE_BYTES]
        ciphertext = raw[len(magic) + _NONCE_BYTES:]
        try:
            return self._aead.decrypt(nonce, ciphertext, magic + bytes.fromhex(sha256))
        except InvalidTag as exc:
            raise OSError("Encrypted artifact authentication failed") from exc

    def _get_locked(self, sha256: str) -> bytes:
        raw = self._read_private(
            self.objects / sha256,
            self.max_artifact_bytes + len(_OBJECT_MAGIC) + _NONCE_BYTES + _TAG_BYTES,
        )
        plaintext = self._decrypt(_OBJECT_MAGIC, sha256, raw)
        if len(plaintext) > self.max_artifact_bytes or hashlib.sha256(plaintext).hexdigest() != sha256:
            raise OSError("Artifact plaintext SHA-256 mismatch")
        return plaintext

    def get(self, sha256: str) -> bytes:
        self._checked_digest(sha256)
        with self._locked(sha256):
            plaintext = self._get_locked(sha256)
            if self._metadata_locked(sha256) is None:
                raise OSError("Artifact metadata is missing")
            return plaintext

    def _metadata_locked(self, sha256: str) -> ArtifactMetadata | None:
        path = self.metadata_dir / sha256
        try:
            raw = self._read_private(path, 64 * 1024)
        except FileNotFoundError:
            return None
        plaintext = self._decrypt(_METADATA_MAGIC, sha256, raw)
        try:
            value = json.loads(plaintext)
            if not isinstance(value, dict) or set(value) != {"sensitivity", "retain_until", "reference_ids"}:
                raise ValueError("Metadata fields disagree")
            expiry = datetime.fromisoformat(value["retain_until"]) if value["retain_until"] is not None else None
            refs = value["reference_ids"]
            if not isinstance(refs, list):
                raise ValueError("Invalid reference list")
            return ArtifactMetadata(Sensitivity(value["sensitivity"]), expiry, tuple(refs))
        except (TypeError, ValueError, UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise OSError("Invalid authenticated artifact metadata") from exc

    def get_metadata(self, sha256: str) -> ArtifactMetadata:
        self._checked_digest(sha256)
        with self._locked(sha256):
            self._get_locked(sha256)
            metadata = self._metadata_locked(sha256)
            if metadata is None:
                raise OSError("Artifact metadata is missing")
            return metadata

    def _write_metadata_locked(self, sha256: str, metadata: ArtifactMetadata) -> None:
        record = {
            "sensitivity": metadata.sensitivity.value,
            "retain_until": metadata.retain_until.astimezone(timezone.utc).isoformat() if metadata.retain_until else None,
            "reference_ids": list(metadata.reference_ids),
        }
        raw = json.dumps(record, sort_keys=True, separators=(",", ":")).encode()
        self._publish(self.metadata_dir / sha256, self._encrypt(_METADATA_MAGIC, sha256, raw), replace=True)

    @staticmethod
    def _merge(
        existing: ArtifactMetadata | None,
        sensitivity: Sensitivity | None,
        retain_until: datetime | None,
        reference_ids: tuple[str, ...],
    ) -> ArtifactMetadata:
        previous = existing or ArtifactMetadata(Sensitivity.PUBLIC)
        label = sensitivity or previous.sensitivity
        if _SENSITIVITY_RANK[label.value] < _SENSITIVITY_RANK[previous.sensitivity.value]:
            label = previous.sensitivity
        expiry = previous.retain_until
        if retain_until is not None and (expiry is None or retain_until > expiry):
            expiry = retain_until
        references = tuple(sorted(set(previous.reference_ids).union(reference_ids)))
        return ArtifactMetadata(label, expiry, references)

    def put(
        self, data: bytes, *, sensitivity: Sensitivity = Sensitivity.RESTRICTED,
        retain_until: datetime | None = None, reference_ids: tuple[str, ...] = (),
    ) -> str:
        if not isinstance(data, bytes) or len(data) > self.max_artifact_bytes:
            raise ValueError("Artifact must be bounded bytes")
        if not isinstance(sensitivity, Sensitivity):
            raise ValueError("Invalid sensitivity label")
        if retain_until is None and self.retention_days is not None:
            retain_until = datetime.now(timezone.utc) + timedelta(days=self.retention_days)
        refs = self._normalize_references(reference_ids)
        ArtifactMetadata(sensitivity, retain_until, refs)
        sha256 = hashlib.sha256(data).hexdigest()
        with self._locked(sha256):
            destination = self.objects / sha256
            if destination.exists() or destination.is_symlink():
                if self._get_locked(sha256) != data:
                    raise OSError("Artifact digest collision or existing content mismatch")
            else:
                self._publish(destination, self._encrypt(_OBJECT_MAGIC, sha256, data), replace=False)
            old = self._metadata_locked(sha256)
            merged = self._merge(old, sensitivity, retain_until, refs)
            if old != merged:
                self._write_metadata_locked(sha256, merged)
        return sha256

    def label(
        self, sha256: str, *, sensitivity: Sensitivity | None = None,
        retain_until: datetime | None = None, reference_ids: tuple[str, ...] = (),
    ) -> ArtifactMetadata:
        self._checked_digest(sha256)
        if sensitivity is not None and not isinstance(sensitivity, Sensitivity):
            raise ValueError("Invalid sensitivity label")
        refs = self._normalize_references(reference_ids)
        ArtifactMetadata(sensitivity or Sensitivity.PUBLIC, retain_until, refs)
        with self._locked(sha256):
            self._get_locked(sha256)
            old = self._metadata_locked(sha256)
            if old is None:
                raise OSError("Artifact metadata is missing")
            merged = self._merge(old, sensitivity, retain_until, refs)
            if merged != old:
                self._write_metadata_locked(sha256, merged)
            return merged

    def prune_expired(self, *, now: datetime | None = None) -> tuple[str, ...]:
        now = now or datetime.now(timezone.utc)
        if now.tzinfo is None:
            raise ValueError("now must be timezone aware")
        removed: list[str] = []
        for path in self.metadata_dir.iterdir():
            sha256 = path.name
            if _DIGEST.fullmatch(sha256) is None:
                continue
            with self._locked(sha256):
                metadata = self._metadata_locked(sha256)
                if metadata is None or metadata.retain_until is None or metadata.reference_ids:
                    continue
                if metadata.retain_until > now:
                    continue
                try:
                    self._get_locked(sha256)
                except FileNotFoundError:
                    # A prior prune may have crashed after unlinking the object.
                    path.unlink()
                    self._fsync_directory(self.metadata_dir)
                    continue
                (self.objects / sha256).unlink()
                path.unlink()
                self._fsync_directory(self.objects)
                self._fsync_directory(self.metadata_dir)
                removed.append(sha256)
        return tuple(sorted(removed))
