# Leased local transition worker milestone

`LocalDraftTransitionWorker` exercises one authorized, authenticated draft
workflow on the fresh loopback target. It requires a canonical persistent
mission ticket with exact login, identity, create, read and submit URLs, plus
the object resource lock. The worker does not infer a new route or widen its
allowlist when the created object ID differs from the pre-admitted ID.

For each execution, PostgreSQL supplies a live non-replayable lease. A strict
`ScopedEgressProxy` grant is bound to that lease and revoked when the worker
finishes. `ProxiedHttpExecutor` handles all worker HTTP requests in this local
integration. Each request consumes a durable reservation. Encrypted artifacts
and mapped captures are registered under the same lease before their hashes
can appear in a `WorkerResult`. The local test forbids the direct `HttpExecutor`
path and checks forwarded relay decisions. Process network isolation still
has to force an actual deployed worker to use the relay; this in-process
integration cannot prevent an unrestricted process from opening other sockets.

The worker logs in as the configured persona, reads back identity, creates a
canary draft, checks its returned ID, owner, tenant and initial state, then
calls `observe_state_transition`. That operation captures a before GET, submit
POST and after GET. A successful worker verdict is `OBSERVED`, with a durable
`observed_readback` transition and no candidate or finding. A successful
state change in this fixture is a workflow observation, not an access-control
or business-impact claim.

Any ambiguity after a persistent action returns `INCOMPLETE`. This includes
a lost mutation response, relay `ProxyBlocked` after dispatch, missing or
disagreeing after read-back, and artifact/capture callback failure. The
`PostgresStore.record_result` path quarantines the ticket's account and object
locks so a scheduler cannot silently retry the persistent action. The result
includes only artifact IDs successfully registered under its lease. Protected
local fallback bytes from a failed callback do not become result evidence
without lease provenance. A blocked login before either mutation is reported
as `BLOCKED`.

The reconciliation exception carries a digest of the local request descriptor
and a random attempt ID. The digest includes the exact URL, method, body
digest and canonical header digest, including an `Idempotency-Key` when present.
The random attempt ID is neither target-visible nor durably recorded before
dispatch. The digest distinguishes local attempts; it is **not** authoritative
target-log correlation or proof that the target received the request. The
target-visible `Idempotency-Key` is the useful controlled correlation when the
target records it. An HTTP error and an unchanged declared state field cannot
rule out other persistent effects, so they also require reconciliation.

`tests/test_transition_worker.py` runs success and post-response relay
ambiguity against fresh loopback targets and disposable PostgreSQL schemas.
It checks the target actually changed, exact relay request counts, durable
capture reload, no transition in the ambiguous case, no candidate or
verification, lease-produced result evidence, and lock quarantine. Fixture
teardown removes the test draft. The local target does not expose a general
draft cleanup endpoint; cleanup of persistent actions on an external target
remains a separate capability.
