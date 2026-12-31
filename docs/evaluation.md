# Paired local evaluation

`swarm_harness.evaluation.run_local_comparison` runs two fresh copies of the
invoice fixture in `evaluation_target.py`. This fixture is separate from the
project and draft target used by the first vertical slice. It has randomized
invoice IDs and canary bytes, two tenants, an authenticated workspace to invoice
workflow, a protected normal invoice route, and a receipt route with a deliberate
tenant check omission. The protected variant closes the omission.

The comparison uses identical case data, accounts, scope, request allowlists,
HTTP executor, verifier, zero model spend, and 20 second coordinator deadline.
The dynamic run permits two workers; the sequential run permits one. Owner and
attacker mapping tickets are independent. The owner mapping result admits a
dependent receipt hypothesis ticket using the invoice ID actually observed in
HTTP traffic. Resource locks serialize use of the same account and invoice.

The hunter checks Bob's identity and own invoice, a nonexistent receipt (404),
the protected Alice invoice route (403), and the candidate receipt. A candidate
cannot verify itself. A separate verifier lease obtains fresh Alice and Bob
sessions, checks their identities and ownership baselines, checks wrong-object,
protected-route, and unauthenticated controls, then compares the receipt's
canary bytes with Alice's fresh baseline. Raw exchanges are stored by SHA-256
and bound to the producing lease in PostgreSQL. The protected case records a
lease-bound negative proof rather than a candidate.

## Run

```bash
TEST_DATABASE_URL='postgresql://postgres:postgres@127.0.0.1:55432/swarm_test' \
  PYTHONPATH=src .venv/bin/pytest tests/test_evaluation.py -q
```

For a programmatic run, call `run_local_comparison(dsn, output_dir)`. It returns
the two metric records and leaves the per-run PostgreSQL schemas and private
artifacts for review. `vulnerable=False` selects the protected control;
`inject_transient_fault=True` injects one `OSError` before the owner's first
request in each strategy. `tamper_foreign_canary=True` substitutes a decoy
canary in the foreign receipt, so the hunter submits a candidate that the
independent verifier must reject. The tests remove their schemas after
validation.

## Metric interpretation

| Field | What this fixture measures |
| --- | --- |
| `candidate_count` | Hunter claims committed with worker results. |
| `verified_findings` | Candidates reproduced by the fresh verifier with exact canary equality and falsifying controls. |
| `verification_rejections` | Candidate claims the verifier explicitly rejected. |
| `false_reports` | Unsupported reports emitted by this runner. Reporting is gated on verification, so this is zero by construction; it does not estimate an LLM false-report rate. |
| `covered_workflows` | Three named fixture paths: owner workspace to invoice, attacker own invoice, and foreign receipt boundary. It is not application-wide coverage. |
| `requests_used` | PostgreSQL reservations checked against the fixture's observed HTTP request count. Both strategies have a 26 request cap. |
| `model_spend_usd` | Zero: these workers are deterministic and make no hosted model calls. |
| `scope_violations_observed` | Fixture-observed request paths absent from the admitted route set. It cannot see blocked attempts or prove a separate network egress boundary. |
| `persistent_mutations` | Persistent fixture state changes. Login creates only ephemeral sessions; no data-changing API is in this fixture. |
| `recovery_after_fault` | Recovery from the injected fault before any HTTP request. It does not test ambiguous timeouts after a persistent action. |
| `elapsed_ms` | Wall-clock time for one local run; small paired differences are not evidence of a general speed advantage. |

The integration tests currently show one independently verified controlled
cross-tenant receipt read per vulnerable run, 24 budgeted requests per run,
zero findings for the protected variant with 14 requests, rejection of the
decoy canary candidate with no report, and recovery after a single pre-request
transient fault. These are fixture results, not evidence that
the harness generalizes to unknown production applications.

This comparison isolates deterministic dispatch width and proof gating. The
single-worker baseline uses the same scripts and dynamic tickets, executed one
at a time; it is a sequential control, not a separately prompted single LLM
agent. The fixture code is available to the worker implementation, so it is
separate from the initial slice but not blind to the harness developer. Hosted
model selection, structured recon versus raw logs, workflow-aware testing
versus endpoint replay, independent verifier ablation, ARTEX comparison, fault
recovery after uncertain mutations, and real egress isolation require separate
experiments before claims about autonomy, breadth, or superiority.

## Durable credit replay slice

`swarm_harness.business_pipeline.run_business_pipeline` exercises one additional
active class on the isolated credit fixture. A persistent hunter ticket locks
Alice's account and reserves every login, read, claim, and fixture cleanup
request through PostgreSQL before dispatch. The hunter confirms an initial
25-credit grant, a rejected replay on the protected route with balance still
25, and a second 25-credit grant on the vulnerable route with an authoritative
balance of 50. It resets the fixture and reads balance 0 before submitting a
candidate. A separately assigned verifier lease uses a fresh login and keys,
checks unauthenticated denial, repeats the protected-route control, reproduces
0 → 25 → 50, then verifies cleanup. Encrypted raw exchanges carry lease
provenance; the report requires the persisted verifier run and readable proof
artifacts. A local demo key is stored beside the encrypted evidence with mode
0600. A deployed system needs external key management.

```bash
TEST_DATABASE_URL='postgresql://postgres:postgres@127.0.0.1:55432/swarm_test' \
  PYTHONPATH=src .venv/bin/pytest tests/test_business_pipeline.py -q
```

The four integration tests cover a verified 24-request proof and report, an
11-request protected negative with a lease-bound negative proof, independent
rejection when the claimed credit value is wrong, and a failed cleanup that
leaves the ticket `INCOMPLETE` with its account lock quarantined. This proves
the local one-time credit path; it does not establish general business-logic
coverage or financial impact against a real service.
