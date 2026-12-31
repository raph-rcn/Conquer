"""One-shot, stdin-only dispatcher for digest-pinned isolated worker images.

The envelope contains a short-lived lease capability, not a credential or
artifact key. The controller RPC supplies the canonical mission and one
persona auth context only while that lease remains current.
"""

from __future__ import annotations

import hashlib
import json
import re
import sys

from .isolated_rpc_worker import LeaseRpcClient, WorkerRpcError, execute_job


_ID = re.compile(r"[A-Za-z0-9._:-]{1,128}\Z")
_SHA256 = re.compile(r"[0-9a-f]{64}\Z")


def dispatch(envelope: bytes) -> dict:
    if len(envelope) > 4096 or not envelope.endswith(b"\n") or envelope.count(b"\n") != 1:
        raise WorkerRpcError("One bounded lease envelope is required")
    try:
        row = json.loads(envelope)
    except (ValueError, UnicodeDecodeError) as exc:
        raise WorkerRpcError("Lease envelope is malformed") from exc
    if not isinstance(row, dict) or set(row) != {
        "protocol", "ticket_id", "lease_id", "mode", "capability", "mission_sha256",
    }:
        raise WorkerRpcError("Lease envelope fields disagree")
    ticket_id, lease_id, mode, digest = (
        row["ticket_id"], row["lease_id"], row["mode"], row["mission_sha256"],
    )
    if (row["protocol"] != "swarm-rpc-worker-v1"
            or not isinstance(ticket_id, str) or _ID.fullmatch(ticket_id) is None
            or not isinstance(lease_id, str) or _ID.fullmatch(lease_id) is None
            or not isinstance(mode, str)
            or mode not in {"authenticated_discovery", "observed_read",
                            "observed_read_verifier", "html_resource_capture",
                            "anonymous_bootstrap", "account_register",
                            "account_verify", "account_identity"}
            or not isinstance(row["capability"], str)
            or not isinstance(digest, str) or _SHA256.fullmatch(digest) is None):
        raise WorkerRpcError("Lease envelope identity or mode is invalid")
    rpc = LeaseRpcClient(ticket_id, lease_id, row["capability"])
    try:
        context = rpc.call("context")
    finally:
        rpc.close()
    try:
        mission = context["ticket"]["mission"]
        canonical = json.dumps(mission, sort_keys=True, separators=(",", ":")).encode()
        if (context["lease_id"] != lease_id or mission["ticket_id"] != ticket_id
                or context["mode"] != mode
                or hashlib.sha256(canonical).hexdigest() != digest):
            raise WorkerRpcError("Controller context differs from the lease envelope")
    except (KeyError, TypeError, ValueError) as exc:
        raise WorkerRpcError("Controller context is malformed") from exc
    result = execute_job(ticket_id, lease_id, row["capability"])
    if result.get("ticket_id") != ticket_id or result.get("lease_id") != lease_id:
        raise WorkerRpcError("Worker result differs from the lease envelope")
    return result


def main() -> int:
    try:
        result = dispatch(sys.stdin.buffer.read(4097))
        print("SWARM_WORKER_RESULT_V1 " + json.dumps(result, sort_keys=True,
                                                      separators=(",", ":")), flush=True)
        return 0
    except Exception as exc:
        # Never render the capability, persona password, raw traffic, or DB text.
        if isinstance(exc, WorkerRpcError):
            print("ISOLATED_RPC_FAILURE_CATEGORY " + exc.code,
                  file=sys.stderr, flush=True)
        print("ISOLATED_RPC_JOB_FAILURE " + type(exc).__name__, file=sys.stderr, flush=True)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
