# Budgeted model choice in a local proof run

`run_local_demo` can now accept a `proposal_provider_factory` and an explicit positive model budget. The factory receives the just-created engagement's `PostgresStore`, so its `RouterHubChatAdapter` charges the current planner lease rather than a separate synthetic probe engagement. A paid provider must be wrapped in `BudgetedRouterHubProvider`, which reserves the shared private local wallet **before** the adapter's own PostgreSQL reserve and remote call. The planner ticket, engagement policy, and coordinator each carry the same model cap. Missing wallet, ambiguous charge, invalid model output, or budget exhaustion does not admit a child test.

The planner reloads accepted owner and peer captures, writes a synthetic summary under its own lease, and offers only `test_cross_tenant_read` or `defer`. The model returns one JSON label and the summary artifact ID. Conquer's `ProposalBroker` verifies the result, rechecks source evidence, and builds the exact bounded child mission in code. The child uses the strict HTTP relay. An independent verifier then checks the protected effect and falsifying controls. Model text never supplies a URL, method, finding, or raw exploit request.

`tests/test_routerhub_local_execution.py` uses a fake RouterHub HTTP response but runs the rest of the PostgreSQL, relay, planner, hunter, independent verifier, and report path against a synthetic loopback target. It proves the model-selection wiring, not paid-provider reasoning quality. The separate [RouterHub pilot](routerhub-live-pilot.md) made one real paid synthetic request but did not execute its suggestion. A real paid model-driven local run should be scored against the deterministic path under matched seeds, tools, time, request cap, and model spend before any claim of improved autonomy.

The path remains a fixture demonstration: its mapping and child mission are tailored to the local draft/project app, its workers run in the host process, and the model sees only synthetic text. It is not a production SKIN.CLUB agent or a general autonomous pentest. The local wallet at `~/.conquer/routerhub-wallet.jsonl` has the first pilot's $0.00021120 settled charge seeded; use that same file for further paid local experiments to preserve the user's $3 aggregate cap.

An accepted planner result now references a second, encrypted redacted
decision artifact. It records the selected or deferred label, exact source and
summary hashes, model ID, durable reservation key, charged amount, and
controller-built child ticket ID. It omits free-form model text, prompts, raw
responses, target URLs, credentials, and hidden reasoning. This artifact is
produced under the planner lease; the later PostgreSQL result event is what
actually admits a child. Invalid provider identity or a claimed charge above
the planner ticket cap is rejected before that result. An uncertain paid call
still stops the engagement for spend reconciliation, while a definite rejected
output leaves the planner incomplete without admitting a child.

## Paid local observation, 31 December 2026

One real RouterHub call through this execution path selected `test_cross_tenant_read` from the two controller-owned labels. The local planner admitted the exact derived ticket; the synthetic hunter captured a candidate; the separate verifier accepted one controlled effect and the report gate wrote a local report. PostgreSQL schema `routerhub_execution_c0f683d4eea94f49bb5532a1242a9e56` retains the audit: 27/60 requests reserved, one model reservation, $0.00017540 settled, zero model outstanding, one verification run, and one `VERIFIED` candidate. The shared local wallet now records $0.00038660 total charged across this run and the earlier pilot, leaving $2.99961340 of the $3 cap. This is a fixed synthetic target with a model choice; it is not evidence that the model can find a vulnerability on a new application.
