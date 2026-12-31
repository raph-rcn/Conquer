# Durable reactive observed-read controller

`ReactiveObservedReadPlanner` is an opt-in controller component for a bounded
authenticated JSON ownership route. The reviewed live entry can wire it only
when its immutable `observed_json_read` owner-only private-export contract is
present. See [the live pilot contract](live-observed-read.md). It does not
provide generic exploitation or model-driven planning.

After a committed discovery result or terminal failure, the controller reopens
accepted raw captures and joins owner and peer identity, object ownership,
and export links. Its `TacticalDecisionEngine` considers only
`CROSS_PERSONA_READ` opportunities. It builds an exact, read-only ticket with
falsifying controls, then `PostgresStore.admit_evidence_derived_ticket` checks
policy, prerequisites, accepted result artifacts, and producer-lease
provenance in one transaction. This is a proposed test, not a finding or
coverage result. The separately leased worker and verifier make later claims.

The production-facing API is the existing constructor with `mode_for` and
`register_read` callbacks. A controller creates it before coordinator
leasing, calls `await planner.reconcile()` to recover a missed post-commit
hook, and calls `on_committed_result`, `on_committed_failure`, or
`on_peer_progress` after each corresponding durable transition. The
`register_read` callback must install an isolated `observed_read` worker mode;
the planner verifies this for PostgreSQL and stops the engagement if a
durably admitted ticket has no mode. It is the caller's responsibility to
rehydrate discovery modes and to provide an isolated worker and a strict
lease-bound relay. No public target is enabled by this component.

Restart recovery pages `TICKET_EVIDENCE_DERIVED` read admissions, re-derives
the descriptor from the exact accepted source tickets, compares the canonical
ticket and full source hash set, and registers the mode before dispatch. A
concurrent controller's duplicate admission is recovered from PostgreSQL.
Selected, lock-waiting, budget-denied, policy-denied, and fan-out decisions
are source-anchored `CONTROLLER_DECISION` events. They contain only source
IDs/hashes, state, fixed reason, policy identity, and a hashed opportunity
ID. The decision journal deduplicates unchanged state and never records a
URL, protected value, credentials, or raw artifact.

The planner pages admitted IDs but joins at most 64 authenticated discovery
source tickets, scans at most 4,096 ticket IDs, and refuses truncated capture
or verification-backlog projections. It selects at most one read at a time
and at most eight per controller. A bound exceeded is an incomplete planning
state, never a statement that the remaining surface was tested. Model cost is
zero; RouterHub proposal templates are not connected to this controller.

`tests/test_durable_reactive_planner.py` runs a disposable loopback multi-tenant
target with PostgreSQL, restarts the controller after two actual admissions,
and checks redacted decision deduplication. `tests/test_reactive_reads.py`
checks disjoint progress under a quarantined lock, registration failure,
restart idempotency, changed-basis rejection, budget denial, policy denial,
and paged source selection. None of these tests probes a public target.
