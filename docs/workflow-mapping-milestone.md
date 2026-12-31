# Authenticated workflow mapping milestone

`AuthenticatedWorkflowCapture` records exact policy-admitted HTTP requests under
separate, identity-verified persona sessions. It is currently limited to
loopback fixtures. Sessions can use the fixture's JSON Bearer login, acquire
the second fixture's cookie and CSRF token under an admitted login ticket, or
use operator-supplied Bearer/cookie credentials with an exact identity read-back.
For cookie mutations, the broker can attach a supplied CSRF token under an
owned header; callers cannot override it. General credential acquisition and
refresh are outside this milestone. The caller supplies one mission ticket per persona
with an exact request allowlist. The broker owns credentials; the mapper sees
persona, tenant, session, action, route and artifact references.

For object reads, `read_owned_object` requires an HTTP 200 response whose JSON
`id`, `owner` and `tenant` match the declared object and active session. It
records that response as the ownership artifact. `read_object_as` then uses a
different authenticated persona to request the exact same endpoint and object.
The authorization matrix reports status, owner evidence, raw request/response
artifact IDs and whether the full response body equals the owner's body. It
removes query values from its endpoint display. Every row remains
`observation_only`; it cannot produce a finding or infer a cross-tenant protected
effect from an HTTP status or body hash. A separate verifier still has to test
identity, ownership, wrong-object, unauthenticated and protected-route controls
before a security claim can become verified.

`observe_state_transition` adds one bounded, caller-configured stateful mapping
operation. The caller supplies exact read and mutation URLs, a mutating method,
ticket action, object ID, expected before/after string states, top-level JSON
field names, successful HTTP statuses, and the ticket's exact resource lock.
It uses one identity-verified persona session to GET the object, make the
policy-admitted mutation, and GET the object again. Both read-backs must be
HTTP 200 JSON with the declared object, owner persona and tenant. A before-state
mismatch prevents the mutation. A denied action, wrong object/identity, missing
after-read, or unexpected after-state retains the available raw observations
without asserting a transition. A missing after-read after the mutation calls
for reconciliation of that persistent action. `WorkflowReconciliationRequired`
also covers a lost mutation response or a failed artifact/capture callback
after dispatch. It carries the request fingerprint, available evidence hashes,
and a protected local raw action artifact ID when a response was captured.
That local artifact alone is not proof of a lease-bound durable capture; the
controller must reconcile the action before retrying it.
The fingerprint hashes the mutation headers (including any Idempotency-Key),
body digest, exact URL and a random local attempt ID. The attempt ID is not
sent to the target or durably recorded before dispatch, so the fingerprint
is only a local disambiguator, not proof of target receipt or an authoritative
target-log correlation key.
A definitive
local pre-dispatch policy block remains a policy error; a relay `ProxyBlocked`
after mutation dispatch is treated as outcome-unknown. An unchanged declared
state field following a denied mutation also needs reconciliation because it
cannot rule out other persistent effects. The transition is an observed
workflow change, not a vulnerability finding or independent verification.
This API does not infer a workflow, discover its parameters, or choose safe
mutation semantics; the exact ticket and expected states must come from an
authorized caller. A per-session lock prevents interleaved calls through this
capture instance from corrupting the before/action/after sequence.

`tests/test_workflow_mapping_session.py` runs against a fresh two-tenant
loopback target. Alice's owner read establishes `project-a` ownership. Bob's
read of the protected endpoint returns 403; his read of the deliberately
vulnerable variant returns 200 with the exact fixture canary. The tests also
check failed authentication, a mismatched object claim, a forged owner proof,
same-persona comparison, exact ticket allowlisting and rejection of a
non-loopback login. `tests/test_mapping.py` checks that the matrix cannot link
an owner proof until the owner read is present and that query secrets stay out
of snapshots. A second loopback fixture test maps Bob's ticket-admitted cookie+CSRF message
creation and Alice's authenticated inbox read as observed requests. It does
not promote their temporal order to a prerequisite or a security finding.
Controlled transition tests use a fresh local draft target: a matching
`draft` → `submitted` read-back is recorded with its before/after artifact IDs;
before-state mismatch, wrong-object read-back, denied mutation, and missing
after-read do not assert a transition. The latter case exhausts the request
budget after mutation to exercise the reconciliation boundary. Additional
controls simulate a lost mutation response, a relay rejection after dispatch,
and callback failures after the
target changed; each exposes reconciliation provenance without a transition.

Migrations `005_workflow_captures.sql` and `006_workflow_capture_occurrences.sql`
and `PostgresStore` now retain a local
capture only when its raw, request and response artifacts are produced under
the same live ticket lease and agree on method, exact URL, status and response
body hash. PostgreSQL stores a query-stripped mapping payload; encrypted
artifacts retain the original exchange. A capture occurrence ID keeps separate
requests distinct even when their raw bytes have the same artifact hash.
Replaying the same occurrence is idempotent; changing its facts is rejected.
A supported prerequisite cannot cite a content hash that maps to multiple
actions. The fixture planner conservatively rejects an action with multiple
captures until it can select an exact occurrence. The local demo records its draft
captures and prerequisite this way before exposing them through its mapper.
`load_workflow_mapper` reconstructs the observation view after a process
restart. This does not turn a temporal or caller-labelled prerequisite into
proof of causality.
The capture constructor accepts a `record_capture` callback for binding each
exchange to the same live lease and durable occurrence checks. A PostgreSQL
test reloads the three-step transition and confirms protected artifact
references and the redacted snapshot.

The raw local artifacts include login credentials and Bearer tokens, stored in
the restricted local `ArtifactStore`. Do not use this capture class with a live
target or real credentials. Production use requires an approved login parser,
encrypted artifact storage and data handling policy, durable request
reservations, and a worker network boundary. A route discovered after ticket
admission needs a new exact allowlisted ticket; this module does not widen
scope automatically. The existing fixed draft worker remains a local fixture
workflow and its draft-ID assumption is not general workflow traversal.
