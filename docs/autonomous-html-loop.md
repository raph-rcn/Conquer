# Autonomous HTML/JS route follow-up

`AutonomousHtmlRouteController` consumes only accepted, lease-bound `html_target` captures. After a durable result, it reparses each observed source with `route_candidates_from_capture`, checks the policy window, account lock, pending request allowance, fan-out and depth, then admits exact GET validation tickets through `admit_evidence_derived_ticket`. `DynamicCoordinator` dispatches the new tickets. The local `RegisteredHtmlCaptureWorker` rejects tickets outside the controller's registry. For isolated execution, `DockerComposeRpcLeaseWorker` uses an explicit `html_resource_capture` mode in the digest-pinned disposable worker. The strict egress relay remains the network authority.

HTML links and script sources are **HTML_ADVERTISED**: the advertisement is observed, but the destination is not an observed endpoint until its own GET succeeds. JS string literals are **INFERRED_JS**. They can only enter the new `ROUTE_VALIDATION` decision kind, which admits a read-only exact GET. The durable decision records `evidence_tier=INFERRED`; the ticket hypothesis records `INFERRED_JS`. Neither tier produces a finding or coverage credit. Model-proposed URLs are not inputs to this controller.

The controller defaults to two route generations, twelve total tickets, four new tickets per decision, and four reserved requests. It subtracts worst-case remaining requests for unfinished registered tickets before selection. An active or quarantined account lock pauses that persona's fan-out; a later committed result can re-evaluate accepted captures. Selected admissions retain their source artifacts in `TICKET_EVIDENCE_DERIVED`. A separate bounded `CONTROLLER_DECISION` journal records selection attempts, excluded follow-up prefixes, budget and lock waits, peer work waits, source-validation blocks and missing accepted captures. Entries contain source artifact hashes, the exact accepted `WORKER_RESULT` event ID, fixed reason codes and immutable policy identity, never raw route URLs or exception text. The journal does not claim that every dynamic lock or budget input can be reconstructed from that source event. Unchanged states deduplicate across unrelated events. At its 8,192-entry ceiling it emits one `CONTROLLER_DECISION_LIMIT` marker and lets valid work continue; individual decisions after the marker are unavailable. `SELECTED` means an admission was attempted; only `TICKET_EVIDENCE_DERIVED` means the ticket was admitted.

The `tests/test_html_discovery.py` local fixture exercises two authenticated personas and a strict relay. It proves automatic HTML → script → JS-literal reads, no excluded/signed/outside requests, durable inferred-tier admission, low-budget refusal, and one-persona lock backoff. `tests/test_isolated_rpc_html_docker.py` repeats the route chain through the real relay-only Docker worker and verifies restart recovery. Both use local targets and no model.

## Current boundary

The HTML mode is opt-in in the reviewed live CLI contract through explicit,
per-persona seed URLs. `RpcTicketModes` and the controller reconstruct route
registrations from durable admission events and re-derive each accepted source
artifact before a resumed run. The reviewed live entry re-evaluates accepted
captures before dispatch, covering a crash after a `WORKER_RESULT` commit but
before its controller callback. The controller RPC also revalidates the exact
source and canonical mission at every new lease. Isolated HTML capture accepts
explicit Bearer JSON or cookie-form authentication. The form path is
non-replayable and has a disposable Docker proof of CSRF rotation after 401;
its combined reviewed-live path has passed a separate disposable Docker test
alongside JSON discovery. This loop discovers and validates routes only; it
does not automatically test cross-persona access or independently verify
protected effects. The separate opt-in observed JSON read pilot supplies one
fixed owner-only proof shape; form-cookie observed reads remain unsupported.

`tests/test_controller_decision_journal.py` exercises a missed callback, a
synthetic crash after a selected decision but before admission, restart
idempotence, a budget exclusion, forged source-ref denial and the redacted
read-only projection. All traffic stays on a loopback fixture.
