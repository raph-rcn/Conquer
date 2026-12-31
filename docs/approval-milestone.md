# Local approval workflow milestone

This is a bounded **synthetic, local** business-logic technique. It does not
authorize testing a real payment or approval system. The controller receives
an operator-supplied rule that approving another tenant's controlled release
requires the owner tenant's admin role. It does not learn this rule from the
fixture's hidden vulnerable/protected behavior.

## Causal path

1. Authenticated owner discovery captures the queue, approval detail, identity,
   and advertised status/decision links. Peer identity is captured separately.
   `derive_observed_approvals` reads only accepted durable artifacts. An
   advertised link is an observed **link**, not an observed successful action.
2. The decision engine admits one non-replayable `WORKFLOW_GATE` ticket with an
   `approval:<id>` lock. The peer worker logs in under its own persona and
   captures pending state, owner-detail denial, wrong-ID denial, and
   unauthenticated denial. It journals mutation intent **before** its decision
   POST. A 200 response or preview alone cannot become a candidate.
3. A candidate requires the peer decision and fresh peer status readback to
   agree on `pending/0/version N` → `approved/25/version N+1`, with the peer
   named as approver. A controller-only local broker checks the changed state,
   performs a version-guarded reset, and reads back `pending/0/version N+2`.
   The peer reads that same final state. The journal closes `CLEANED` only
   after the controller receipt and peer readback agree. The reset token is
   removed from stored captures; its SHA-256 digest is retained for local
   evaluator corroboration. The broker is single-use per invocation.
4. An independent verifier receives a separate lease and obtains fresh owner
   and peer sessions. It repeats the controls and decision, checks the effect
   from both the owner detail and peer status routes, and repeats controller
   reset plus owner/peer final readbacks. Storage binds the authorization
   contract hash, session freshness, capture roles, journal, and controller
   receipt before a `VERIFIED` result can be reported.

Three distinct durable `workflow_captures.capture_id` occurrences record the
peer's before, after, and final GETs. Those IDs preserve causal order even
when a protected case returns identical bytes for all three reads. A worker
lease that loses state before journal closure remains incomplete and requires
controller reconciliation; the decision POST is never replayed automatically.

## Held-out evaluation

`heldout_approval_suite_cases(seeds)` randomizes route and object identities
across VULNERABLE, PROTECTED, DECOY, and TRANSIENT approval behaviors. The
private export stays protected as a control. `run_heldout_approval_suite` pairs
one-worker and dynamic-pool runs with the same case, accounts, scope, toolset,
window, request cap (default 160), and zero model spend. The older 80-request
export suite remains separate.

The evaluator alone reads fixture truth. It counts an approval effect only if
the verifier has a durable `VERIFIED` run, a matching fresh-session event,
cleaned hunter and verifier journals, target-corroborated raw captures,
exact owner and peer before/after/final state, falsifying controls, controller
reset receipt, and zero remaining mutation debt. A protected negative credits
workflow coverage only with a closed `NO_CHANGE` journal and durable controls.
Decoy and transient outcomes do not count as protected effects.

The coverage denominator is the fixture's three critical workflows:
authenticated record discovery, cross-persona private export, and the approval
state gate. This is measured coverage of this local app, not discovered
coverage of an arbitrary target. The aggregate request counter cannot attest
that each individual request was reserved, and target-only telemetry cannot
establish zero egress bypasses. The local cleanup broker runs in the trusted
controller process; its token is not passed as an argument or stored in worker
evidence, but this in-process design is not a hostile-code boundary. The
technique covers only the explicit Bearer JSON and cookie/CSRF fixture login
recipes and this exact reversible 25-unit approval contract. It does not
implement general business-logic testing, browser workflow execution, or
cleanup for an unknown real-world mutation.
