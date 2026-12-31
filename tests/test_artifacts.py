from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
import hashlib
from pathlib import Path

from swarm_harness.artifacts import ArtifactStore


def test_concurrent_artifact_publication_is_atomic(tmp_path: Path) -> None:
    store = ArtifactStore(tmp_path / "artifacts")
    raw = b"controlled raw exchange" * 10000
    expected = hashlib.sha256(raw).hexdigest()
    with ThreadPoolExecutor(max_workers=12) as pool:
        digests = list(pool.map(store.put, [raw] * 100))
    assert digests == [expected] * 100
    assert store.get(expected) == raw
    assert list(store.root.iterdir()) == [store.root / expected]
    assert store.root.stat().st_mode & 0o777 == 0o700
    assert (store.root / expected).stat().st_mode & 0o777 == 0o600
