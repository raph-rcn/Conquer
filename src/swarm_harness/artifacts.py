"""Content-addressed, access-restricted evidence artifacts."""

from __future__ import annotations

import hashlib
import os
from pathlib import Path
from uuid import uuid4


class ArtifactStore:
    def __init__(self, root: str | Path):
        self.root = Path(root)
        self.root.mkdir(parents=True, exist_ok=True, mode=0o700)
        self.root.chmod(0o700)

    def put(self, data: bytes) -> str:
        sha256 = hashlib.sha256(data).hexdigest()
        destination = self.root / sha256
        if destination.exists():
            if hashlib.sha256(destination.read_bytes()).hexdigest() != sha256:
                raise OSError("Artifact hash collision or disk corruption")
            return sha256
        temporary = self.root / f".pending-{uuid4().hex}"
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
        if hasattr(os, "O_NOFOLLOW"):
            flags |= os.O_NOFOLLOW
        fd = os.open(temporary, flags, 0o600)
        try:
            with os.fdopen(fd, "wb") as handle:
                handle.write(data)
                handle.flush()
                os.fsync(handle.fileno())
            try:
                os.link(temporary, destination)
            except FileExistsError:
                if hashlib.sha256(destination.read_bytes()).hexdigest() != sha256:
                    raise OSError("Artifact hash collision or disk corruption")
            directory_fd = os.open(self.root, os.O_RDONLY)
            try:
                os.fsync(directory_fd)
            finally:
                os.close(directory_fd)
        finally:
            temporary.unlink(missing_ok=True)
        return sha256

    def get(self, sha256: str) -> bytes:
        if len(sha256) != 64 or any(c not in "0123456789abcdef" for c in sha256):
            raise ValueError("Invalid artifact digest")
        data = (self.root / sha256).read_bytes()
        if hashlib.sha256(data).hexdigest() != sha256:
            raise OSError("Artifact hash mismatch")
        return data
