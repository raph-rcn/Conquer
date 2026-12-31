# Evidence-bound local planning and verifier follow-up

This milestone addresses one bounded part of note2's orchestration gap. The local two-tenant proof path now runs four distinct ticket roles: authenticated workflow mapping and attacker baseline in parallel, a dependent planner, then a cross-persona hunter. A registered verifier controller reads a proof-ready candidate from durable PostgreSQL state, admits a deterministic verifier ticket, leases it under a separate worker ID, and dispatches the existing fresh proof sequence. The planner and verifier are short-lived work owners; there is no agent group chat.

The planner reads a consistent, bounded `planning_snapshot` containing ticket states, artifact references, capture metadata and event headers. It reloads encrypted source captures locally and checks owner identity/project bytes and attacker identity/own-object bytes. Its four source artifact IDs must appear in successful direct-prerequisite results with producing-lease provenance and authentic bytes. It writes a synthetic, redacted planning summary as an encrypted artifact under its own lease. `ProposalBroker` verifies that artifact before calling a provider. The provider may select only a registered label or `defer`; a controller template constructs the actual URL, persona, tools, request allowlist and budget. PostgreSQL rechecks the planner's artifact provenance, policy and dependencies when the `PLANNED` result and child ticket commit atomically. A deferral records `INCOMPLETE` and does not unlock dependent work. `PLANNED` never counts as observed target behavior or negative coverage. Model-only tickets are barred from HTTP requests by policy even if a transport is mistakenly given their mission.

The local demo uses `DeterministicLocalProposalProvider`. It makes no paid call and demonstrates the control-plane interface, not model reasoning quality. `RouterHubChatAdapter` remains separately tested with a loopback mock; real provider use requires an external data-class decision and provider spend controls. A proposal reservation key is stable across planner lease retries, so an ambiguous paid call cannot be silently repeated under a new lease.

`VerifierFollowupController` pages durable `NEEDS_VERIFICATION` candidates, including assigned work after a restart. Exactly one code-registered plan must match. A malformed plan is deferred without starving unrelated candidates. The store binds a deterministic verifier ticket and distinct worker identity, and the controller checks that the leased mission matches the registered version before execution. It renews the lease while a proof handler runs, checks stop state, and leaves uncertain proof incomplete. A rejected verifier ticket has a separate `REJECTED` state and cannot unlock descendants that require accepted proof. The local handler still owns the vulnerability-specific owner/attacker baselines, wrong-object, unauthenticated and protected-route controls, fresh sessions, exact canary comparison, artifacts, and durable verification. A worker cannot return `VERIFIED` through `WorkerResult`.

The randomized held-out runner adds a second, event-driven controller path.
After each committed discovery result it reads accepted capture provenance,
selects bounded cross-persona reads, and can admit them while other discovery
tickets continue. A separately budgeted approval workflow is selected from
owner-observed queue/detail links and peer identity, then admitted after the
bounded discovery frontier drains because an uncertain persistent action can
quarantine its account lock. The selected decision and source artifact IDs are
stored in the ticket admission event; neither a link nor a worker assertion is
a finding. These are deterministic registered handlers on one synthetic app,
not an LLM chain architect or general vulnerability planner.

Fan-out is capped at eight child tickets per result. The immutable engagement
policy now also caps total admitted tickets (default 1,000), prerequisite
fan-in (16), and dependency depth (default 32) in PostgreSQL under the
engagement row lock. These bounds survive coordinator restarts and concurrent
admission; a worker result still commits when its proposed child exceeds a
bound, with a durable decline event. The 1,000-processed-ticket coordinator
limit remains a per-invocation watchdog. These structural bounds do not detect
semantic repetition of equivalent tool calls or guarantee useful coverage.
A drained queue means only that no currently eligible work remains.

## Still open

- General route and workflow planning on held-out authenticated applications. The local planner and hunter still know the fixture's `/api/projects` shape and Alice/Bob personas.
- A real task-evaluated model architect, genuinely task-aware specialist implementations, and durable worker implementation registration across process restarts. The narrow help-request path is admission and dispatch only.
- Automatically generated verifier plans for all capability classes. The held-out controller registers local cross-tenant read and controlled approval verifiers; other local pipelines retain their own proof orchestration.
- A read-only coverage auditor, graph-triggered chaining, durable global loop/depth caps, and adaptive session/rate backoff controllers.
- General process isolation, production credential custody, global rate enforcement, external key management and deployed recovery. The local verifier's synchronous handler requires a strict lease-checked relay because a timed-out Python thread cannot be forcibly killed.

The tests use disposable PostgreSQL schemas and loopback fixtures, with no external target or paid provider. Run `TEST_DATABASE_URL=... PYTHONPATH=src .venv/bin/pytest -q tests/test_coordination.py tests/test_storage.py tests/test_proposal_admission.py tests/test_verifier_followup.py tests/test_dynamic_end_to_end.py`.
