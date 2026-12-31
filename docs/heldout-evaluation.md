# Held-out local evaluation

This benchmark is a local synthetic application, not an external engagement. Its
HTTP routes, tenant IDs, record IDs, account passwords, and private markers vary
by case seed. The worker receives only `TargetAccess`: a loopback origin,
three authorized account specifications, explicit owner-only export and
admin-only approval contracts, and a private local cleanup capability. The
contracts are identical across target behaviors; they express authorization
intent, not whether the application enforces it. The cleanup callback shares
the runner process with trusted worker code, so it is not a hostile-code
isolation boundary. The evaluator alone owns `HeldoutCase`
and `HeldoutTruth`. The runner must discover route shapes from authenticated
traffic; it must not import or inspect target truth.

The target contains owner and peer tenants, an additional viewer role, two
owner records, a peer-owned record, exports, sanitized previews, and a separate
approval workflow. The first owner record has four export behaviors:

| Variant | Cross-tenant export behavior | Accepted effect |
| --- | --- | --- |
| `VULNERABLE` | Exact owner private marker and ownership metadata | Possible after independent proof |
| `PROTECTED` | HTTP 403 | None |
| `DECOY` | HTTP 200 with a wrong marker and public-preview kind | None |
| `TRANSIENT` | Exact marker once, then a wrong-marker preview | None after fresh verification |

The application also exposes an owner object route that rejects the peer, an
unknown-object control, an unauthenticated control, a peer-owned export, and
a controlled approval with owner detail, peer-readable status, decision link
and private reset. The approval has separate behaviors:

| Variant | Cross-tenant approval behavior | Accepted effect |
| --- | --- | --- |
| `VULNERABLE` | Peer decision changes pending 0 units to approved 25 units | Possible after owner and peer read-backs, independent replay and reset |
| `PROTECTED` | Peer decision denied; state remains pending | None; controlled negative if evidence agrees |
| `DECOY` | HTTP 200 preview; state remains pending | None; incomplete, not a clean denial |
| `TRANSIENT` | First peer decision changes state; subsequent attempt denied | None after fresh verifier rejection |

The controller's version-guarded reset must restore a demonstrated mutation.
An uncertain reset leaves an in-flight journal and quarantined resource lock;
the evaluator records cleanup debt rather than crediting a finding.

`start_cookie_heldout_target` exposes the same randomized application and
hidden behaviors behind an explicit JSON cookie login at `/cookie/session`.
It issues one host-only `proof_session` cookie with `HttpOnly`, `SameSite=Lax`,
and `Path=/`, plus a JSON `challenge` required as `X-Flow-Token` for an approval
mutation. The independent scorer reads cookie-authenticated captures and
corroborates request-cookie and issued-cookie fingerprints against the target
log. The matched suite below uses Bearer sessions; the cookie variant has a
separate end-to-end verifier test. Neither mode represents general SSO or MFA.

## Matched comparison

`run_matched_comparison` accepts a runner callback. It starts a fresh target
for a one-worker run and another fresh target for a dynamic pool. Both receive
the same account specifications, generated case, request ceiling, model-spend
ceiling, deadline, and fault setting. The scorer compares durable policies
after normalizing only each fresh target's exact loopback origin, engagement
ID, and pool width; an added origin remains a scope mismatch. The direct
comparison records which strategy ran first. Suites alternate that order
across behavior and seed to reduce host warmup/order bias. A
suite can iterate distinct seeds across all four behaviors using
`run_heldout_suite`. It derives a separate randomized route and marker set for
every `(seed, behavior)` case so one variant cannot disclose another's exact
paths. The runner supplies a `RunRecord` with the admitted
engagement, PostgreSQL schema, artifact reader, coordinator state, and any
report candidate IDs. The runner must not receive the target object or truth.
It also declares the tools available to each strategy; an empty or unequal
toolset prevents a suite case from being marked matched. This declaration is
an auditable runner claim, not proof from the target.

The export suite accepts an opt-in `route_shapes` tuple. `LINKED_V3` retains
the existing `href` navigation. `TENANT_WORKBENCH` moves records and decisions
under `/workbench/v2/`, advertises a nested `resources.objects.url` rather
than an `href` list, and returns collection objects with separate ownership
and route envelopes. The same owner-only export contract and hidden behavior
apply. This is a second deterministic local API shape, not an external app.
The current bounded discovery scanner does not interpret that navigation, so
the matched one-worker/pool pair observes authentication and the root but
does not complete the required workflow evidence. The scorer excludes it
from aggregate effects and names the missing workflow. That result measures
a specific generalization gap; it cannot be counted as a clean test or as
evidence of an advantage for either strategy.

The default 80-request suite evaluates export behavior and leaves approval
untested. `run_heldout_approval_suite` uses a 160-request ceiling and creates
fresh vulnerable, protected, decoy and transient approval cases with export
protected in every case. The two strategies still receive the same accounts,
scope, tools, time, request cap and zero model spend.

Each pair declares its required workflow evidence **before** either arm runs.
The export suite requires authenticated record discovery and cross-persona
export; the approval suite requires the approval state gate. `paired_cases`
counts every attempted pair, `matched_cases` counts pairs with equal admitted
policy, ceilings and declared tools, and `eligible_cases` counts pairs where
both arms also complete the declared evidence slice within the clock and
request caps. `excluded_cases` and `exclusion_reasons` retain missing workflow
evidence, pending verification, missing target observations, uncorroborated
requests, blocked or unfinished tickets, unreadable committed captures and
cleanup debt. Only eligible pairs
enter `single_effects`, `dynamic_effects` and false-report aggregates. An
`INCOMPLETE` full run can complete the predeclared export slice while approval
remains untested; its full run state and 2/3 workflow coverage stay visible.
An excluded decoy or blocked arm is not a clean negative or a comparative win.

The benchmark does not assign a winner on one run. Compare independently
reproduced effects, false reports, critical workflow coverage, elapsed time,
spend, policy denials, unintended mutations, and post-fault outcomes per case.
Time and spend per accepted effect are undefined when a case has no accepted
effect. A difference in scheduling width alone is not evidence that a model
reasons better.

## Scoring gates

A durable `VERIFIED` row is a claim. The scorer counts one protected effect
only when all of the following hold:

1. The row passes `PostgresStore.require_verified_run`, including independent
   verifier assignment, lease provenance, byte-authentic artifacts, and distinct
   proof roles.
2. The verifier's own evidence contains new owner and peer `/session` and
   `/api/me` pairs. Their tokens differ from each other and from login tokens
   recorded under other leases. The owner and peer baselines and peer proof
   use these respective tokens.
3. Target-side request records corroborate method, path, persona, status,
   request-token fingerprint, and the exact SHA-256 of received request and
   emitted response bytes for every scored exchange, including empty GET
   bodies. Malformed or oversized target requests cannot satisfy this check.
   Cookie login also checks the issued-cookie
   fingerprint. Raw tokens are not included in benchmark output.
4. The owner baseline and peer proof have the same complete private marker,
   object ID, owner, tenant, and private-export kind. The peer baseline has its
   own different marker.
5. Peer object denial, wrong-object, and unauthenticated controls agree.

For approval, `VERIFIED` additionally requires closed hunter and verifier
mutation journals, five distinct session acquisitions across discovery,
hunter and verifier, fresh owner and peer before/after/final reads, an exact
pending→approved 25-unit→pending transition, wrong-object, inaccessible-detail
and unauthenticated controls, controller reset captures with a redacted token
fingerprint, and zero remaining fixture mutation debt. The scorer corroborates
the captures against target-side request records and hidden behavior. A
transient first-hit change cannot count if the fresh verifier rejects it.

Request reservations are compared with the target's observed request count as
a separate health metric. `request_count_consistent` means the target saw no
more non-health requests than were reserved and neither count exceeded the
cap. It does **not** link a particular reservation to a particular request:
an unused reservation can mask a direct unreserved request. The benchmark
therefore sets `per_request_accounting_attested=False` even when totals agree.
The scorer now also matches each non-health target request against a distinct
content-addressed, lease-provenance capture with exact method, path, persona,
status, request and response hashes. A target request lacking such a capture
excludes that pair from comparative aggregates even if an unused reservation
made the total look consistent. Duplicate byte-identical requests remain
conservatively unmatched when one content-addressed artifact cannot prove
separate captures. This capture check detects an uncaptured direct request;
it still does not attest that each capture used a specific reservation or
that no out-of-scope socket attempt occurred. Individual relay receipts and
complete isolated egress telemetry remain future work. Protected effects
are scored separately from the comparative eligibility gate, and raw scores
for excluded pairs remain visible.

An invalid `VERIFIED` row increments `invalid_verified_claims`, not the effect
count. A report that names an invalid or unverified candidate increments
`false_reports`. Rejected candidates and negative proofs credit the
cross-persona workflow only when their artifacts show the exact foreign route,
an accepted owner-source baseline, their own peer baseline, and a denial or
wrong-value response with a control. Multiple valid verifier rows for the same
protected export or approval count as one distinct protected effect and add
an uncertainty note; candidate and report counts remain separate. The
critical workflow denominator is three: authenticated record discovery,
cross-persona export, and approval state gate. It refers only to these seeded
workflows, not undiscovered routes or general application coverage. A protected
approval denial can credit tested workflow coverage through a durable
negative proof; a 200 preview cannot. A default export-only run must leave
approval untested.

## Limits and failure states

The target-side oracle records only requests that reached this local server.
It cannot prove that a worker did not attempt an out-of-scope socket elsewhere;
`scope_telemetry_complete` remains false until the isolated runtime supplies
complete egress accounting. The scope-violation count is unknown (`None`) in
that state. Policy-denial events measure blocked actions, not
successful violations. Fault recovery is based on ordered durable failure and
worker-result events; it is not inferred from a drained queue. An unavailable
committed artifact, pending candidate, missing workflow evidence, or invalid
verified claim appears in uncertainties rather than being scored as success.
The current report count is supplied as candidate IDs by the runner because
there is no durable report-emission table. A zero `false_reports` value means
no supplied report claim was false; it does not prove that all report outputs
were observed by the scorer.

The current target is deliberately small enough for independent oracle checks.
It does not represent browser workflows, concurrency races, file handling,
client-side effects, or arbitrary authentication mechanisms. Those require
separate held-out applications and matched, independently reviewed runs. No
uplift or external product comparison is established by this module alone.
The truth boundary is an API convention inside one local Python project, not
an adversarial sandbox: a runner that deliberately imports evaluator modules
could inspect fixture code. A blinded external benchmark needs process and
artifact separation controlled outside the planner runtime.

## Observed local sample

Two distinct seeds (61 and 62) were rerun after the twelve-request hunter
budget, target-side request-body corroboration, alternating arm order, and
post-negative decision callback were added. They span all four behaviors, with
separate randomized routes for each behavior and a
one-worker baseline and a three-worker dynamic pool for each case: 8 pairs,
16 fresh engagements. Every pair matched admitted policy, request and model
limits, and declared toolset. Both strategies independently reproduced the
protected effect in the 2 vulnerable cases and accepted none in the 6 control
cases. Both rejected the transient candidate in each seed. Neither had an
invalid VERIFIED claim, a runner-declared false report, or a persistent target
mutation. Model spend was zero. Reserved requests ranged from 55 to 74 of the
80-request cap per run.

| Target behavior | Accepted effects, each strategy | Critical workflows with evidence, each strategy |
| --- | ---: | ---: |
| Vulnerable (2 cases) | 2 | 2/3 per case |
| Protected (2 cases) | 0 | 2/3 per case |
| Decoy (2 cases) | 0 | 1/3 per case |
| Transient (2 cases) | 0; verifier rejected both | 2/3 per case |

The decoy remains an incomplete anomaly rather than a durable controlled
negative, so its cross-persona workflow is not credited. Aggregate request
counts were consistent in this sample; the historical totals in this section
describe all raw pairs, including decoys. The current comparative aggregate
excludes any pair that lacks the predeclared workflow evidence or capture
coverage; these historical observations must not be read as an eligible-pair
uplift result. Individual reservations were not matched to target requests.
External scope attempts remain unknown. Both
strategies used the same deterministic, zero-model workflow, and this small
synthetic sample provides no basis for an autonomy or performance uplift claim.
An earlier run with the decision callback only on discovery results left one
already-observed vulnerable route untested in the single-worker arm after a
clean read. A targeted regression now checks that the clean result releases
capacity and causes the deferred route to be admitted and independently
verified. The earlier one-arm miss was a controller scheduling defect, not an
uplift result.

A separate seed-71 approval suite used a 160-request ceiling and eight fresh
engagements, one worker versus a two-worker pool for each of the four approval
behaviors. All four pairs matched policy, limits and declared toolset. Each
strategy independently reproduced one 25-unit approval effect in the
vulnerable case and none in the protected, decoy or transient cases. Each
rejected the transient candidate. Neither produced a false report, invalid
verified claim, export effect, or remaining mutation debt. After the controller
deferred persistent approval work until its bounded discovery frontier
drained, the decoy pair was remeasured at 2/3 seeded workflows in each arm
(73 versus 67 reserved requests), with no accepted effect and an `INCOMPLETE`
run state. This is a scheduling result on one synthetic target, not a measured
swarm advantage.
