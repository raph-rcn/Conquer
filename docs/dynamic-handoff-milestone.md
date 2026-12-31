# Evidence-linked dynamic ticket handoff

This document records the earlier handoff milestone. The local fixture now has a separate durable planning lane and automatic registered verifier follow-up; see [orchestration milestone](orchestration-milestone.md). The narrow specialist admission contract described below has not become a general authenticated specialist runtime.

When a worker result proposes new mission tickets, the controller now requires at least one source artifact in the result or a typed help request. PostgreSQL verifies every source was produced under that worker's current ticket lease. Child admission, the parent's terminal result and `TICKET_ADMITTED` provenance are one transaction. The child event records `proposer_ticket_id` and `source_evidence_ids`; it contains artifact IDs, not raw request bytes or credentials.

A forged or cross-lease artifact aborts the whole transition: the parent remains leased, no child exists, and the worker cannot treat the attempted handoff as complete. Exact terminal replay remains idempotent. A worker cannot claim a ticket that was independently admitted earlier as its newly spawned child. A typed `HELP_REQUESTED` result may source an independent specialist ticket from the help request's captured artifact even if its own result evidence list is empty; it is still policy-admitted and lease-bound.

This establishes an auditable causal *proposal*, not that the source proves the child's hypothesis, that the specialist executed, or that a candidate is verified. The current local planner still derives one fixture-specific hypothesis, and independent verifier admission remains an explicit controller step. General target planning, task-aware specialist execution and cross-run evaluation are open.

## Registered help requests

A controller may now construct `PostgresStore` with an explicit mapping of versioned `SpecialistRegistration` keys to worker implementations and fixed request/timeout bounds. A typed `HelpRequest` is checked against that mapping and source-artifact provenance. The generated child receives the same persona and target as the source, only an explicit query-free GET/HEAD/OPTIONS allowlist for that exact target, `http`/`read` permissions, a zero model-cost ceiling, and the source resource locks. The worker's question is hashed in the durable result; it is not copied into an executable instruction or URL. Admission records the specialist key, proposing ticket, and source artifact IDs. The source result and child admission commit atomically, and exact result replay does not add another child.

Unregistered specialists, missing read-only scope, stopped or expired engagements, and insufficient *currently available* request budget produce a durable `HELP_REQUEST_DECLINED` event and no child. Admission checks budget but does not reserve it; the existing request reservation gate remains authoritative when traffic is dispatched. A specialist ticket cannot be leased by a `PostgresStore` instance without its registration, and `DynamicCoordinator` never sends it to the generic worker. A worker cannot attach its own `new_tickets` to a typed help result. Registrations are process-local; a restarted coordinator must be explicitly configured with the same versioned key and implementation.

This is a bounded **admission and dispatch contract**, not a demonstrated authenticated specialist capability. No existing `http_executor` or `proxied_http` mission auto-routes through this deliberately narrow `http` path. The current generated ticket does not carry login POST requests, credentials, an authenticated session, or the worker's question text. A future specialist must independently obtain a ticket-bound session and retrieve the source artifacts before claiming task-aware analysis. The synthetic routing test proves no generic fallback; it does not prove a real specialist can use the target. Verified findings remain behind independent verification.

For persistent-action sources, `BLOCKED` and `HELP_REQUESTED` are conservatively stored as `INCOMPLETE`; their resource locks stay quarantined. No help child is admitted until a separate authoritative reconciliation path establishes safety. This also applies when the source listed a safe GET alongside a possible mutation. The run summary counts a help request separately and does not treat it as observed coverage or a negative test.

Local checks use a disposable PostgreSQL schema per test and the loopback two-tenant fixture:

```sh
TEST_DATABASE_URL='postgresql://postgres:postgres@127.0.0.1:55432/swarm_test' \
  PYTHONPATH=src .venv/bin/pytest -q \
  tests/test_coordination.py tests/test_storage.py tests/test_dynamic_end_to_end.py
```

The storage tests check missing evidence, another lease's artifact, atomic rollback, exact replay, a preadmitted-child conflict, registered and unregistered help, the no-fallback lease gate, budget denial, and persistent-action quarantine. The coordinator test checks registered-worker routing and separate help-request accounting. A pre-007 migration regression remains supported for ordinary ticket writes. The local end-to-end test checks that an authenticated mapping/baseline fan-in still admits the evidence-derived hunt ticket and reaches a separate verifier. These tests are on disposable local fixtures only.
