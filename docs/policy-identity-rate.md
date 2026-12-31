# Policy identity and relay rate ceiling

`PostgresStore.policy_identity()` returns a version label and SHA-256 digest of
the policy JSON stored at engagement admission. The digest is computed from
sorted compact JSON prefixed with `policy-json-v1` and a NUL separator. The
`ENGAGEMENT_ADMITTED` event carries the same version and digest. A later
admission with changed policy is rejected. Older policy records lacking the
new optional rate fields are compared with their default values for idempotent
replay, while their digest continues to describe their exact stored JSON.

An engagement may set both `max_requests_per_second` and `max_request_burst`.
The scope relay refuses to start if its configured refill rate or burst exceeds
either immutable policy ceiling. Its token bucket rejects requests above the
configured local rate with `429 EGRESS_RATE_OR_BUDGET_LIMIT`; the existing
total request ceiling still applies. These fields are optional to preserve
existing fixture policies.

This is a **per-relay** limit. Multiple relay processes do not share one token
bucket, and a process with unrestricted sockets can bypass a relay entirely.
The worker network boundary and any cross-relay/global rate authority must be
implemented and tested before using this as an engagement-wide live rate
guarantee.

Focused checks:

```bash
TEST_DATABASE_URL='postgresql://postgres:postgres@127.0.0.1:55432/swarm_test' \
  PYTHONPATH=src .venv/bin/pytest -q tests/test_egress_proxy.py tests/test_storage.py
```
