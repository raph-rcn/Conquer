from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
import hashlib
import os
from pathlib import Path

import pytest

from swarm_harness.secure_artifacts import SecureArtifactStore, Sensitivity


def store_at(root: Path, *, key: bytes | None = None) -> SecureArtifactStore:
    return SecureArtifactStore(root, key=key or os.urandom(32))


def test_encrypted_round_trip_uses_plaintext_digest_and_private_files(tmp_path: Path) -> None:
    key = os.urandom(32)
    store = store_at(tmp_path / "encrypted", key=key)
    plaintext = b"Authorization: Bearer controlled-secret\nprivate evidence bytes"
    digest = store.put(plaintext, sensitivity=Sensitivity.CONFIDENTIAL)

    assert digest == hashlib.sha256(plaintext).hexdigest()
    assert store.get(digest) == plaintext
    assert store.get_metadata(digest).sensitivity is Sensitivity.CONFIDENTIAL
    assert plaintext not in (store.objects / digest).read_bytes()
    assert b"controlled-secret" not in (store.objects / digest).read_bytes()
    assert (store.objects / digest).stat().st_mode & 0o777 == 0o600
    assert (store.metadata_dir / digest).stat().st_mode & 0o777 == 0o600
    for directory in (store.root, store.objects, store.metadata_dir, store.locks):
        assert directory.stat().st_mode & 0o777 == 0o700

    with pytest.raises(OSError, match="authentication failed"):
        store_at(store.root, key=os.urandom(32)).get(digest)


def test_tampering_with_ciphertext_or_metadata_is_rejected(tmp_path: Path) -> None:
    store = store_at(tmp_path / "encrypted")
    digest = store.put(b"sensitive proof", reference_ids=("report-1",))
    object_path = store.objects / digest
    raw = bytearray(object_path.read_bytes())
    raw[-1] ^= 1
    object_path.write_bytes(raw)
    with pytest.raises(OSError, match="authentication failed"):
        store.get(digest)

    second = store.put(b"other proof")
    metadata_path = store.metadata_dir / second
    raw_metadata = bytearray(metadata_path.read_bytes())
    raw_metadata[-1] ^= 1
    metadata_path.write_bytes(raw_metadata)
    with pytest.raises(OSError, match="authentication failed"):
        store.get_metadata(second)
    with pytest.raises(OSError, match="authentication failed"):
        store.prune_expired(now=datetime.now(timezone.utc) + timedelta(days=1))
    assert (store.objects / second).exists()


def test_concurrent_identical_puts_publish_one_complete_object_and_merge_references(tmp_path: Path) -> None:
    store = store_at(tmp_path / "encrypted")
    plaintext = b"concurrent controlled exchange" * 10_000
    digest = hashlib.sha256(plaintext).hexdigest()

    def put_and_read(index: int) -> str:
        result = store.put(
            plaintext,
            sensitivity=Sensitivity.CONFIDENTIAL,
            reference_ids=(f"report-{index}",),
        )
        assert store.get(result) == plaintext
        return result

    with ThreadPoolExecutor(max_workers=12) as pool:
        digests = list(pool.map(put_and_read, range(40)))

    assert digests == [digest] * 40
    assert [path.name for path in store.objects.iterdir()] == [digest]
    assert [path.name for path in store.metadata_dir.iterdir()] == [digest]
    assert store.get_metadata(digest).reference_ids == tuple(f"report-{i}" for i in sorted(range(40), key=lambda x: f"report-{x}"))
    assert not list(store.objects.glob(".pending-*"))
    assert not list(store.metadata_dir.glob(".pending-*"))


def test_retention_labels_never_prune_referenced_evidence(tmp_path: Path) -> None:
    store = store_at(tmp_path / "encrypted")
    expiry = datetime(2026, 1, 1, tzinfo=timezone.utc)
    referenced = store.put(
        b"report evidence", sensitivity=Sensitivity.INTERNAL,
        retain_until=expiry, reference_ids=("report-1",),
    )
    metadata = store.label(
        referenced, sensitivity=Sensitivity.PUBLIC,
        retain_until=expiry - timedelta(days=1), reference_ids=("report-2",),
    )
    assert metadata.sensitivity is Sensitivity.INTERNAL
    assert metadata.retain_until == expiry
    assert metadata.reference_ids == ("report-1", "report-2")
    unreferenced = store.put(b"unreferenced evidence", retain_until=expiry)
    no_expiry = store.put(b"evidence without an expiry")

    removed = store.prune_expired(now=expiry + timedelta(days=1))
    assert removed == (unreferenced,)
    assert store.get(referenced) == b"report evidence"
    assert store.get(no_expiry) == b"evidence without an expiry"
    with pytest.raises(FileNotFoundError):
        store.get(unreferenced)


def test_missing_metadata_fails_closed_and_retry_repairs_interrupted_put(tmp_path: Path) -> None:
    store = store_at(tmp_path / "encrypted")
    digest = store.put(b"recoverable proof")
    (store.metadata_dir / digest).unlink()
    with pytest.raises(OSError, match="metadata is missing"):
        store.get(digest)
    assert store.put(b"recoverable proof") == digest
    assert store.get(digest) == b"recoverable proof"


def test_prune_recovers_orphan_metadata_after_interrupted_unlink(tmp_path: Path) -> None:
    store = store_at(tmp_path / "encrypted")
    expiry = datetime(2026, 1, 1, tzinfo=timezone.utc)
    digest = store.put(b"expired evidence", retain_until=expiry)
    (store.objects / digest).unlink()
    assert store.prune_expired(now=expiry + timedelta(days=1)) == ()
    assert not (store.metadata_dir / digest).exists()


def test_key_digest_size_and_symlink_boundaries(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="32-byte"):
        SecureArtifactStore(tmp_path / "bad-key", key=b"short")
    store = SecureArtifactStore(tmp_path / "encrypted", key=os.urandom(32), max_artifact_bytes=4)
    with pytest.raises(ValueError, match="bounded bytes"):
        store.put(b"12345")
    with pytest.raises(ValueError, match="digest"):
        store.get("../not-a-digest")
    with pytest.raises(ValueError, match="timezone aware"):
        store.put(b"ok", retain_until=datetime(2026, 1, 1))

    digest = store.put(b"safe")
    object_path = store.objects / digest
    object_path.unlink()
    object_path.symlink_to(tmp_path / "outside")
    with pytest.raises(OSError):
        store.get(digest)
