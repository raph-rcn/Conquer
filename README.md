# Swarm pentest harness

Python research harness for explicitly authorized, scope-locked black-box web tests. The controller owns policy, tickets, leases, budgets and finding status. Workers return evidence-linked observations or candidates; an independent verifier must reproduce a protected effect before a finding is marked verified.

## Run the local proof path

Use Python 3.12+ and a disposable PostgreSQL database:

```bash
python3.12 -m venv .venv
.venv/bin/pip install '.[test]'
DATABASE_URL='postgresql://USER:PASSWORD@127.0.0.1:5432/DB' \
  .venv/bin/swarm-harness local-demo --output-dir artifacts
```

The demo creates its own PostgreSQL schema and starts a fresh two-tenant target bound to `127.0.0.1`. Alice's authenticated draft mapping and Bob's authenticated own-project baseline run as independent tickets. A separate planner ticket reloads their durable evidence, checks identity and object read-backs, and writes a synthetic summary under its own lease. A deterministic local proposal provider selects a controller-approved cross-tenant read ticket; no external model is called. The child waits for mapping, baseline and planning. A registered verifier follow-up then admits and dispatches a separate proof ticket when the hunter commits a candidate, and the verifier checks the exact canary with controls. Alice's workflow captures and prerequisite claim are persisted under her lease and can be reloaded from PostgreSQL without raw HTTP bytes in the map. The demo writes a private `report.md` and encrypted, content-addressed HTTP artifacts under `artifacts/<schema>/`. Mapping, hunt and the independent verifier each use strict relays with live-lease grants; the verifier uses fresh identity sessions. The disposable demo key is stored beside those artifacts as `artifact-key.bin` with mode `0600`; production use needs an external key source. The target stops when the command exits. The output is a proof of this local slice, not an assessment of an external application.

For the PostgreSQL integration suite:

```bash
TEST_DATABASE_URL='postgresql://USER:PASSWORD@127.0.0.1:5432/DB' \
  .venv/bin/pytest -q
```

The development container configuration is `compose.dev.yaml`. It is not a production egress boundary for untrusted workers.

`compose.isolation.yaml` is a disposable Docker experiment: a worker on a bridge with Docker's isolated gateway mode fails tested direct target, public-IP and host-gateway socket paths. It executes a two-route read mission and a synthetic Alice/Bob read-and-control sequence through exact HTTP relay grants bound to live leases. `tests/test_isolated_worker_lab.py` validates that topology and removes its own containers, networks and volumes. It does not run the general worker lifecycle, bind credentials to a grant, or isolate a browser. See [isolated verifier topology](docs/isolated-verifier-topology.md).

To inspect an existing engagement's operational state locally, run:

```bash
DATABASE_URL='postgresql://USER:PASSWORD@127.0.0.1:5432/DB' \
  .venv/bin/swarm-harness serve-dashboard \
  --engagement-id ENGAGEMENT_ID --schema DEMO_SCHEMA --port 8765
```

The dashboard binds to loopback and excludes raw requests, credentials and artifact bodies.

Run the paired local dispatch evaluation with `swarm-harness evaluate-local --database-url ...`; use `--protected-control`, `--decoy-control`, or `--inject-transient-fault` for the separate control cases. See [evaluation design and limits](docs/evaluation.md).

Run randomized authenticated discovery and independent cross-persona export proof with `swarm-harness evaluate-heldout-local --database-url ... --seed 7 --seed 31`. It follows observed JSON links and can admit evidence-derived tickets after each durable observation while other discovery continues. Add `--approval-suite` for four matched controlled-approval variants with a default 160-request cap, exact state proof, private controller cleanup and a fresh verifier. The default 80-request suite evaluates the export path; it does not claim approval coverage. This is a local synthetic benchmark with zero model calls. See [evidence-derived path](docs/evidence-derived-heldout.md) and [held-out scoring](docs/heldout-evaluation.md).

Run the independently verified local credit replay pipeline with `swarm-harness business-local --database-url ...`. The `--protected-control` and `--invalid-cleanup-token` options exercise its negative and uncertain-cleanup paths on fresh fixtures.

Run the local search-input pipeline with `swarm-harness input-local --database-url ...`. Its protected and deliberately noisy controls must reject candidate reporting. Run the concurrent one-time-credit pipeline with `swarm-harness race-local --database-url ...`; its cleanup-failure control quarantines the persistent action and writes no report. Both use fresh loopback targets, separate verifier tickets, and encrypted artifacts.

Run the local controlled-file pipeline with `swarm-harness file-local --database-url ...`; the `--protected-control` and `--invalid-cleanup-token` paths exercise denial and persistent-change quarantine. Run the local SSE authorization pipeline with `swarm-harness protocol-local --database-url ...`; `--protected-control` and `--verifier-denial-control` test its negative and independent-verifier gates. These commands create disposable targets and do not probe external applications.

Run the fixed loopback browser proof with `swarm-harness client-local --database-url ...` (headless Chrome required). It persists the stored-XSS hunter, independent verifier, controls, cleanup read-back and encrypted evidence. `--protected-control` records a negative; `--verifier-denial-control` rejects a candidate after the renderer is protected. Its browser runs on the host without an enforceable network boundary, so this command is limited to the disposable target it starts itself.

`swarm-harness engagement-init --config ... --program-profile ... --database-url ...` admits a strict, secret-free first-pilot policy only after the program profile passes a code-pinned review of scope, marker, methods, IP pins, window, and caps. `engagement-run` requires the same review, owned-account credential refs, an external AES key, a prebuilt digest-pinned image, and a local isolated Docker runtime. It can dispatch target requests under that contract; only synthetic loopback runtime tests have been executed. See [first-pilot entry](docs/live-engagement-entry.md) and [local live runtime](docs/local-live-runtime.md).

The reviewed live config can opt into bounded, per-persona authenticated HTML seed URLs. The isolated HTML controller follows accepted same-origin HTML and JS routes under new exact GET tickets, with durable restart recovery; route hints and inferred JS are not findings. Cookie-form HTML capture remains blocked. See [autonomous HTML loop](docs/autonomous-html-loop.md).

`swarm-harness engagement-bootstrap` is a separate, reviewed anonymous one-GET path for a single exact HTTPS origin. It stores only redacted metadata and untested same-origin authentication route hints, never fetches discovered routes or third-party resources, and has passed a disposable local Docker test. Three bounded public-program bootstrap attempts were made on 31 December 2026: one transport/RPC failure with no trustworthy target response, one scope-blocked redirect, and one HTTP 308 passed by the relay but not followed; its `Location` was not retained. No authenticated session or finding resulted. The private local attempt record is outside the repository. See [anonymous bootstrap](docs/anonymous-bootstrap.md).

`swarm-harness serve-console-api --database-url ...` exposes a loopback-only, token-authenticated read-only projection of durable PostgreSQL state. It has no raw-artifact endpoint or run controls; see [live console API](docs/live-console-api.md). The standalone `record-review/` screens still require a live client integration before they can present that projection.

## Current boundaries

- PostgreSQL migrations store immutable engagement policies, typed tickets, events, leases, locks, request and model spend reservations, artifacts, observations, candidates and verification runs.
- Admission checks exact origins, personas, actions, permitted method/URL pairs, engagement windows and budgets. The stored policy has a canonical version/hash; optional request-rate and burst caps constrain a relay. The HTTP transport pins a policy-checked resolved IP and does not follow redirects. Rate buckets are per relay, not engagement-wide across processes.
- Workflow mapping keeps observed traffic separate from inferred route shapes and temporal sequence. The local mapping and hunt workers share a persona broker that requires fresh login and identity read-back before sending scoped credentials. Configured Bearer JSON, JSON cookie/CSRF, and explicit local HTML form/cookie acquisition are tested. A discovery GET may reacquire once after 401 with a fresh identity; the form path also rotates a one-use CSRF preflight. The cross-persona hunter may reacquire once and repeat its controls. General SSO/MFA acquisition, arbitrary forms, background refresh, and refresh across other handlers remain open. The local demo persists its mapping under a live lease. `OBSERVED` mapping results do not imply a negative security test. See [authenticated discovery](docs/authenticated-discovery.md), [form login milestone](docs/form-login-milestone.md), [authenticated session boundary](docs/authenticated-session-boundary.md), and [mapping milestone](docs/workflow-mapping-milestone.md).
- A controlled draft transition worker uses a non-replayable lease, exact relay grant, encrypted capture and authoritative before/after state read-backs. Ambiguous post-mutation outcomes become `INCOMPLETE` with quarantined locks. This is a fixed local workflow observation, not general traversal or a finding. See [transition worker milestone](docs/transition-worker-milestone.md).
- Dynamic handoff records the proposing lease and source artifacts atomically with a child ticket. A separate local planning lane can select a bounded proposal from a durable evidence slice; its `PLANNED` result is distinct from observed target behavior. A committed terminal worker failure can trigger another controller decision, but only independent read work with available resource locks is eligible; uncertain account and object locks remain quarantined. A registered verifier controller admits and dispatches proof-ready candidates under separate leases. The local provider is deterministic, and the general specialist path remains limited to read-only admission. Persistent actions with blocked or help outcomes become incomplete and keep quarantined locks. See [orchestration milestone](docs/orchestration-milestone.md) and [dynamic handoff milestone](docs/dynamic-handoff-milestone.md).
- The coordinator fans out independent tickets within locks and budgets, handles heartbeat loss and bounded retries, polls durable stops and deadlines while workers run, and cannot accept a worker `VERIFIED` verdict. Immutable policy also bounds admitted ticket count and prerequisite depth across coordinator restarts; excessive worker-proposed children are declined with durable events while their source result commits.
- The local proof path uses AES-256-GCM encrypted artifacts and lease-bound artifact provenance. Its mapping, hunt and verifier HTTP calls use strict relays with exact admitted grants and live lease checks. General host-process handlers still need an enforced process boundary; browser HTTPS and raw protocol paths need their own enforced egress. A bounded RouterHub proposal adapter has passed local mock tests and two capped real provider calls against synthetic local data. One paid choice was executed through the local planner, hunter and independent verifier. It has not been used by a live-target planning lane, and no model-quality improvement is established. The private cross-run wallet limits total RouterHub spend to $3. Production key management, general login and refresh flows, task-specific model evaluation, and VPS recovery procedures remain required before deployment. See [verifier relay milestone](docs/verifier-relay-milestone.md), [model adapter milestone](docs/model-adapter-milestone.md), and [budgeted local execution](docs/routerhub-local-execution.md).
- Separate disposable Docker paths run the actual persona baseline worker and Chromium, and authenticated discovery/read workers, on relay-only networks. The browser test proves a fresh Chromium request with the old grant is denied after its lease closes. The RPC path uses lease-scoped controller authority, exact one-use request grants and controller-owned artifact encryption. A locally pushed digest-pinned image, attested running relay and per-lease worker adapter completed Bearer discovery, evidence-derived reads and independent verification on randomized synthetic cases. A separate bounded observed JSON path now isolates both hunter and verifier capture, with controller-side artifact adjudication; its Docker proof used a disposable local image tag. The reviewed live entry also admits bounded Bearer-authenticated HTML/JS route follow-up. Form discovery is admitted by the adapter at the code boundary and passes mocked launch tests; its real Docker path, the production browser boundary, persistent-action worker isolation and other worker classes remain open. The matched held-out effectiveness runner still uses local in-process workers. See [runtime isolation](docs/runtime-isolation.md), [isolated observed proof](docs/isolated-observed-proof.md), [isolated form RPC](docs/isolated-form-rpc.md), and [browser lease control](docs/isolated-browser-lease.md).

The current local target suite demonstrates specific access-control, business-logic, input-handling, file-handling, SSE authorization, client-side and race/state effects. The capability ledger distinguishes durable pipelines from standalone proofs. None implies full class coverage on other applications. See [capability accounting](docs/capabilities.md).

For the tested local paths, the bounded public bootstrap outcome, and the remaining live gates as of 31 December 2026, see the [backend readiness snapshot](docs/live-readiness-2026-12-31.md).
