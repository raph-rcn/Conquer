# Evidence-derived authenticated local run

This path tests two registered techniques on a fresh, randomized loopback
application: a cross-persona private JSON export and a controlled approval
state transition. It is a local evaluation runner, not an external engagement
launcher. The runner receives only `TargetAccess` (origin, synthetic accounts,
explicit authorization contracts and a private local cleanup capability);
the evaluator keeps hidden target truth and scores after execution. A
controller-owned cleanup callback performs the reset and redacts its token
from stored captures. Because this runner is in-process, the callback is a
code boundary, not isolation against malicious worker code.

## Causal path

1. `AuthenticatedLinkDiscoveryWorker` obtains a fresh ticket-scoped JSON
   Bearer or configured cookie/CSRF session, captures login and identity
   read-back, then follows explicit query-free JSON links. A returned URL is
   inferred until its own admitted ticket captures a successful response.
   It scans at most 64 advertised hrefs, filters invalid, duplicate, self,
   login and out-of-scope URLs, then proposes at most eight child tickets.
   Its result detail records scan truncation and safe links omitted by the
   fan-out cap; those routes are not counted as tested. Depth, tickets and
   capture windows are also bounded. Duplicate
   links from different parents retain distinct ticket provenance and can
   consume additional request budget.
2. `derive_observed_objects` joins accepted owner and peer object and export
   captures. It checks same-ticket identity/authentication, exact self links,
   ownership, tenant, private kind and readable artifact hashes. It does not
   read `HeldoutTruth` or synthesize the candidate URL.
3. After each durable discovery result, the controller reprojects accepted
   captures and lets `TacticalDecisionEngine` rank observed opportunities.
   It admits a bounded cross-persona read as soon as its sources agree while
   unrelated discovery tickets continue in the same worker pool. The
   persistent approval test waits for this bounded discovery frontier to
   drain, so an incomplete mutation cannot quarantine the peer account and
   suppress unrelated mapping solely due to scheduling order. A
   controller lock and stable route key prevent duplicate decisions; unknown
   ticket modes fail closed. The selected handler is deterministic and local.
   It selects only observed, in-scope, budgeted opportunities.
   PostgreSQL `admit_evidence_derived_ticket` revalidates each completed
   source ticket, accepted result, producing lease and raw artifact. The
   admission event stores the source references; every source is a ticket
   prerequisite. An advertised approval `decision_href` remains an inferred
   route until the admitted test sends its own request. Unsupported techniques
   remain unsupported decisions.
4. `ObservedReadWorker` sends six exact admitted requests: login, identity,
   peer-owned export, deliberately missing object, owner object and owner
   export. It compares the peer response with the entire owner-authenticated
   JSON export. A denial with agreeing controls is a tested negative; an exact
   cross-tenant read is only a candidate; an HTTP 200 preview or wrong marker
   is incomplete.
5. `ObservedReadVerifier` receives a separate lease and strict relay grant.
   It logs in owner and peer again, captures both identity read-backs and
   exports, then repeats the wrong-object, unauthenticated, protected-route
   and candidate controls. `require_fresh_observed_read_sessions` authenticates
   the producing lease of five distinct Bearer acquisitions: source owner,
   source peer, hunter peer, verifier owner and verifier peer. Cookie sessions
   have an analogous five-acquisition gate that binds the decisive request
   to the newly issued cookie. An explicit operator-owned owner-only export
   contract is recorded at verifier admission and checked against the proof.
   A `VERIFIED` status requires the matching precommit gate, the verifier's
   own evidence and a postcommit readback. A later report must pass
   `require_verified_run` and recheck that gate.
6. `ObservedApprovalWorker` requires an owner-observed queue and detail,
   same-session owner identity, peer identity, an advertised decision link and
   an explicit admin/owner-tenant-only expectation. It runs one non-replayable,
   approval-object-locked POST under a strict relay. A durable mutation intent
   precedes that POST. The peer reads pending→approved state, while wrong ID,
   inaccessible detail and unauthenticated controls test simpler explanations.
   A candidate requires an exact 25-unit release and a separate local
   controller reset, followed by authoritative final read-back. The reset
   token is never put in the worker's ticket or stored raw capture. A protected
   denial can close as a negative; a preview response remains incomplete.
   A crash or uncertain cleanup quarantines the lock and cannot report.
7. `ObservedApprovalVerifier` receives a separate lease, fresh owner and peer
   identities, its own state-transition journal and controller reset. It
   reproduces owner and peer before/after/final state with the same controls.
   Only a durable session/proof gate can admit `VERIFIED` and later reporting.
   The transient first-hit target fails this clean-context verification.
8. `heldout_benchmark` independently checks target-emitted response hashes,
   persona token fingerprints, durable artifacts, request reservations,
   verifier controls and hidden protected effects. It reports the seeded
   three-workflow denominator. A request cap of 80 admits only the export
   path; approval needs a separately budgeted 160-request comparison.

## Run

Use a disposable local PostgreSQL database and synthetic fixture only:

```bash
DATABASE_URL='postgresql://USER:PASSWORD@127.0.0.1:5432/DB' \
  .venv/bin/swarm-harness evaluate-heldout-local \
  --output-dir artifacts/heldout --seed 7 --seed 31
```

Each seed runs vulnerable, protected, decoy and transient variants in matched
one-worker and dynamic-pool configurations. `--inject-pre-request-crash`
checks a read-only retry. Output is JSON metrics and private encrypted
artifacts under fresh per-run schemas. The synthetic artifact key is stored
beside those artifacts with file mode `0600`; production key custody is open.
The command never probes a user-supplied target.

For the distinct approval behavior suite, use the same local-only command
with `--approval-suite --seed 71`. It uses a 160-request default cap and keeps
the export path protected as a control. The decision engine admits the
approval mutation only after its bounded discovery frontier drains. Both
suites leave raw artifacts in private per-run directories for review.

Focused integration verification:

```bash
TEST_DATABASE_URL='postgresql://USER:PASSWORD@127.0.0.1:5432/DB' \
  PYTHONPATH=src .venv/bin/python -m pytest -q \
  tests/test_auth_discovery.py tests/test_heldout_runner.py
```

## Capability limits

The matched local runner uses in-process workers behind strict ticket grants.
That process could still open a socket outside the relay. A separate disposable
Docker integration runs the actual discovery/read workers through lease-scoped
controller RPC and a relay-only network; another isolated lab runs the actual
baseline worker and Chromium. A digest-pinned per-lease RPC adapter is
accepted by the coordinator gate; one-shot Docker discovery and observed-read
execution are locally proven, but deployment through that adapter with pinned
images and a mediated controller/relay topology is not. Do not use the matched
runner as a production egress boundary. Bearer JSON and configured cookie/CSRF
proof gates are locally tested. Discovery GET can reacquire once after 401;
hunter/verifier refresh, SSO and MFA are not implemented.

Cross-persona JSON export and this particular approval transition are
registered for evidence-derived active testing. Other business workflows,
input, client, file, protocol and race handlers have separate fixed local
fixtures; their general evidence-derived selection and held-out verification
remain open. The decision engine uses deterministic
priority factors and zero model spend. The local comparison tests scheduling
and evidence custody, not model reasoning or market superiority. Aggregate
request-count consistency cannot attest every request; external scope
violation telemetry remains unknown.
The current benchmark's report list comes from the runner's verified outcome
IDs; no durable report-emission table exists yet.
