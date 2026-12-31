# Authenticated HTML and JS route discovery slice

This slice captures one exact, operator-supplied URL per ticket through an
authenticated `BrokeredHttpAdapter` and the existing strict egress relay. It
does not crawl automatically or claim that a link is a working endpoint.

## Controller sequence

1. Construct an explicit `AuthPlan` for the allowed personas, login URL,
   identity read-back URL, tenant identities, and credential callback.
2. Admit `html_seed(policy, plan, persona, exact_url)` as a read-only ticket.
   Its allowlist contains only the exact login, identity, optional form
   preflight, and target requests. The worker must receive a strict relay
   executor factory for the active lease.
3. Run `AuthenticatedResourceCaptureWorker`. A successful result contains
   accepted lease-bound login, identity, and target capture references. It
   proposes **no child tickets**. A failed login, authorization denial,
   429, or non-200 target does not become an observed route source.
4. The privileged controller calls
   `route_candidates_from_capture(store, artifacts.get, policy, plan,
   source_ticket_id, source_artifact_id)` on a selected accepted target
   artifact. The function checks result status, artifact membership, capture
   persona and tenant, and matching brokered credential in an accepted
   identity read-back. The returned `RouteCandidate` records the exact source
   ticket/artifact and one of two tiers:
   - `HTML_ADVERTISED`: an anchor href or external script src was present in
     the captured HTML. Its destination has **not** been observed.
   - `INFERRED_JS`: a literal `/api/...` string was found in captured JS. It
     may be a dead, conditional, or unrelated route.
5. A controller planning decision constructs `ApprovedReadRoute` with one
   exact candidate URL and a short reason. `admit_approved_read_route(...)`
   recomputes the candidate set, checks exact equality, and calls the durable
   `admit_evidence_derived_ticket` gate. The source ticket becomes a
   prerequisite and its accepted artifact is the admission basis. A planner
   may make this selection autonomously under policy; parser output never
   dispatches traffic by itself.
6. Only a separate, completed GET ticket can promote a candidate URL to an
   observed response. This promotion says nothing about a vulnerability or
   protected effect; those need independent testing and verification.

The parser bounds a response to 128 KiB, a raw capture to 512 KiB, HTML to
2,048 tags, and the projection to 32 candidates. It refuses a partial
projection when a limit is exceeded. It skips query-bearing, credential-
bearing, off-origin, excluded, ambiguous, or normalized JS routes. It handles
one same-origin HTML `<base href>` and refuses multiple bases.

## Local verification

```
TEST_DATABASE_URL='postgresql://postgres:postgres@127.0.0.1:55432/swarm_test' \
PYTHONPATH=src .venv/bin/pytest -q tests/test_html_discovery.py
```

The test uses a loopback two-persona target, disposable PostgreSQL schema,
encrypted local artifacts, and per-lease strict relay grants. It proves no
request follows the HTML or JS candidate until exact admission. It also
checks a forged URL, cross-persona artifact, excluded/signed URL, missing
artifact, invalid login, candidate cap, body cap, and HTML base resolution.
No external target is contacted.

## Limits

- This module is a backend building block. It is not wired to a general live
  brief-to-policy or long-running orchestration CLI yet. An isolated worker
  deployment must supply the strict relay factory; this module does not
  itself establish process or network-namespace isolation.
- Authentication uses the existing explicit Bearer JSON, cookie JSON, or
  cookie form parser. It does not create accounts, solve OTP/CAPTCHA, execute
  browser JavaScript, refresh arbitrary OAuth/SSO flows, or discover login
  contracts from an unknown app.
- Only anchors, script sources, and literal JS `/api/...` strings are
  recognized. Inline JS, forms, dynamically composed paths, WebSockets,
  source maps, redirects, and non-UTF-8 route extraction are unimplemented.
- Candidate URLs and raw captures can contain application data. Keep raw
  artifacts in the privileged encrypted store; do not forward them to an
  external model without a separate redaction and data-class decision.
- This local fixture is not held-out proof of broad authenticated discovery.
  The observed endpoint denominator is only the exact responses captured.
