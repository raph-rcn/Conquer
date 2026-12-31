# Accepted JSON ownership to independent read proof

`ObservedJsonPathController` is a narrow, controller-owned path after authenticated
JSON discovery. It accepts up to 64 discovery ticket IDs and at most four
owner routes per invocation. The target's object IDs and export URLs come from
lease-accepted owner and peer captures, not a held-out fixture manifest or a
model's proposed URL. The operator supplies an explicit `OWNER_ONLY`
`ProtectedAccessExpectation`; response codes and JSON field names do not
establish that contract.

For each route, the controller re-reads the raw owner object, owner export,
peer object, and peer export captures. Missing, conflicting, unowned, or
multiply paired captures do not become test tickets. PostgreSQL then checks
that every source artifact came from the accepted result and producing lease
before it admits a ticket. The admitted ticket permits exact GETs for the
owner's object/export, the peer's own export, a deliberately wrong object, and
the identity read-back. The only POST is the policy-declared login URL. A
strict relay grant and live lease are required for every request.
The focused hunter coordinator leases only its selected ticket; unrelated
ready work remains available to other workers.
Replaying the controller with the same accepted evidence reuses the durable
admission and does not repeat a completed read; a changed evidence basis is
rejected by PostgreSQL.
The outcome's `untested_descriptor_count` counts every observed descriptor
without a durable `CANDIDATE` or `CLEAN` hunter result. Admission alone does
not count as a test; a blocked, incomplete, ready, or exhausted ticket leaves
that route untested.

`ObservedReadWorker` can produce a candidate only after fresh peer identity,
peer own-export baseline, wrong-object and protected-route controls, and whole
value equality with the owner's captured export. A candidate is not a finding.
`ObservedReadVerifier` obtains separately leased fresh owner and peer sessions
and repeats the effect and falsifying controls. Only durable verifier state can
become `VERIFIED`. The randomized local tests cover vulnerable, protected,
decoy, and transient target behavior. They also fault-inject changed ownership,
conflicting peer baselines, and a mutating ticket, all rejected before test
egress. No external target is contacted by these tests.

The supported parser is deliberately limited to JSON Bearer or configured JSON
cookie authentication and `id` / `owner` / `tenant` / `kind` / `marker` objects
with an `export_href` protected resource. It does not derive arbitrary
application ownership rules, infer missing object links, handle SSO/MFA or
form-session read verification, claim complete coverage, or auto-mutate target
state. The original `ObservedJsonPathController` runs its hunter and verifier
in the host process. Its local tests send every target request through a
strict lease-granted relay and reserve a request in PostgreSQL, but that is
not an enforced network boundary for host code. The separate
`IsolatedObservedJsonPathController` runs both capture phases in isolated RPC
workers and reopens their artifacts in the controller before verdict; see
[isolated observed proof](isolated-observed-proof.md). That path has passed
disposable Docker vulnerable and transient cases, but a deployed
digest-pinned topology and general techniques remain unproved. An
operator-reviewed scope and owner-only access contract are still required.
