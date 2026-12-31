# Reviewed live entry: observed JSON read pilot

`observed_json_read` is an optional section of the versioned, reviewed live
configuration. Absence of the section leaves the discovery-only behavior
unchanged. Its full contents contribute to `config_sha256`; a later change
requires a new review. This is one supported owner-only private-export proof
shape, not a generic authorization-testing engine.

```json
"observed_json_read": {
  "owner_persona": "owner",
  "attacker_persona": "peer",
  "authorization_source": "engagement owner confirms exports are owner only",
  "href_relation": "export_href",
  "resource_kind": "private_export",
  "access_rule": "OWNER_ONLY",
  "max_reads": 2
}
```

The two configured personas must have distinct tenant IDs and explicit Bearer
login recipes. The policy must also explicitly allow the `unauthenticated`
persona for the falsifying GET control; this persona has no credential row,
discovery seed, or login. The supported JSON has `id`, `owner`, `tenant`, `export_href`,
`kind: private_export`, and a nonempty `marker`; identity read-backs have
`user` and `tenant`. The authorization source is an operator-supplied
assertion in the reviewed config, not an inference from a 200 response or a
route name. A different schema or access rule needs its own proof adapter and
validation. Form-cookie observed reads remain rejected.

After accepted discovery captures, `ReactiveObservedReadPlanner` joins exact
owner and peer identity, object, and export artifacts. It checks policy,
source provenance, resource locks, request budget, and a bounded fan-out
before admitting an exact cross-persona GET ticket. A controller-owned RPC
mode registry launches only the digest-pinned isolated worker. A candidate
triggers a separate verifier lease immediately; the verifier uses fresh
identities and wrong-object, protected-route, unauthenticated, peer-owned,
and whole-value controls. The controller reopens the captures and records the
terminal finding state. A worker assertion never promotes itself to
`VERIFIED`.

On restart, discovery child modes and read admissions are reloaded from
durable events; each selected read is re-derived from the accepted source
artifacts before it can be leased. An already committed candidate is offered
to the independent verifier before ordinary ready work resumes. Unknown
ready modes fail the coordinator preflight. A pending candidate or deferred
proof makes the CLI run state `INCOMPLETE`, not successful coverage.

This opt-in path guards admission and RPC request reservations with a durable
ten-request verifier floor. Under the engagement row lock, a new observed
read must fit its full request budget, the verifier allowance, and existing
held capacity after competing reservations. READY or LEASED reads hold their
unspent read budget and verifier allowance; accepted pending candidates keep
the remaining verifier portion. The assigned verifier may spend its own
allowance. This is a reservation floor, not an upfront charge or a guarantee
that verification succeeds. Policy, session, artifact, network, or lease
failures can still leave a candidate `INCOMPLETE`. Controller reservation
paths outside this RPC authority are not covered. An earlier unguarded
80-request fixture run reached 71 reserved requests before a ten-request
verifier ticket and remained `INCOMPLETE`; the floor addresses that specific
competition path. The guarded reviewed-entry recovery case completed
independent verification at the same cap. See
[verifier budget floor](verifier-budget-floor.md).
The route join also stops at 64 discovery sources and reports an incomplete
planning state above its bounded projection.

The after-drain restart path has a disposable Docker proof: a committed
candidate misses verifier dispatch, then a fresh controller and mode registry
re-derive its read source and independently verify the effect. A crash while
parallel discovery leases are still active is a different state. Those
uncertain leases retain quarantined locks until authoritative reconciliation;
this pilot does not automatically unlock them.

No public target is exercised by this implementation. The disposable fixture
recovery test is `tests/test_live_reactive_entry.py`; the separate isolated
observed proof and held-out tests exercise the underlying worker and verifier.
