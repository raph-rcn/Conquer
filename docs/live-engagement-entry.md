# First-pilot engagement entry

`engagement-init` parses an explicit JSON contract, migrates the selected
PostgreSQL schema, and admits one immutable engagement policy. It does not
resolve passwords, issue tickets, resolve target DNS, or contact the target.
See [`examples/live-engagement.example.json`](../examples/live-engagement.example.json)
for the schema. Replace its documentation origin, IP range, identities, and
window with the exact terms of one authorized staging engagement.

```sh
swarm-harness engagement-init --database-url "$DATABASE_URL" \
  --schema public --config /path/to/authorized-engagement.json \
  --program-profile engagements/skinclub-public.profile.json
```

The first-pilot contract is deliberately bounded: one exact origin, two to
eight named personas, exact `/32` or `/128` IP addresses, a timezone-aware window of at most
24 hours, GET plus login POST, and only `authenticate` and `read` actions.
The durable policy includes the allowed methods and a SHA-256 of the entire
secret-free configuration. A changed tenant, login URL, credential reference,
or cap cannot silently resume an admitted engagement. Inline passwords or
API keys are unsupported; `password_env` names identify controller-local
environment variables. The example contains no credentials.

`program_brief` records the public source URL and SHA-256 of a separately
reviewed local profile. Its presence in the config does not itself establish
authorization. Both CLI entry points require `--program-profile`; the loader
checks its bytes against a code-pinned SHA-256, then checks the config's source
URL and digest, exact selected origin, `X-Bug-Bounty: CobaltStrike7`, pilot
actions and budgets, and single-address IP pins before database or credential
access. Direct Python admission and execution require a controller-issued
review bound to the exact config hash. The example uses a placeholder source
and digest that are not valid for a real engagement. Credential references
alone do not prove account ownership; the operator must establish that
separately before admission.

`allow_mutations=false` forbids general state changes. The single exception
is a POST to the exact admitted login URL under an `authenticate` ticket and
one-use relay grant. Each discovery ticket permits exact login and identity
URLs only. A program request marker such as `X-Bug-Bounty` is bound into the
policy, added to captured requests, and checked by the relay. Non-loopback
pilot origins must use HTTPS.

`engagement-run` now accepts an explicit local runtime. It reviews the program
profile before loading credentials or the artifact key, checks the active
window and Compose file, requires a prebuilt manifest-digest image, and reads
an existing owner-only 32-byte raw AES key from an absolute path. Keep that key
outside the repository. It migrates PostgreSQL, admits the immutable policy, provisions
the relay-only Docker worker, and passes the same review to
`run_prepared_engagement`. Missing Docker, image, key, account secret, or
handler fails closed. It does not build or pull an image.

```sh
swarm-harness engagement-run --database-url "$DATABASE_URL" \
  --schema public --config /path/to/authorized-engagement.json \
  --program-profile engagements/skinclub-public.profile.json \
  --compose-file compose.local-live.yaml --project approvedpilot01 \
  --pinned-image 'registry.example/worker@sha256:<prebuilt-manifest-digest>' \
  --artifact-root /private/conquer-artifacts \
  --artifact-key-file /private/conquer-artifact-key.bin
```

Set each named `password_env` to an owned account credential in the controller
environment. The artifact key file must contain exactly 32 raw bytes and have
owner-only permissions (`0600` or `0400`). Keep it outside version control.
The host bridge and lease RPC server bind only to `127.0.0.1`; Docker Desktop
reaches them through `host.docker.internal`. Verify this gateway behavior
before using another Docker platform.
The command is capable of target requests when supplied a reviewed engagement
and a running isolated worker; our tests exercised only synthetic loopback
targets. A drained queue does not mean complete coverage.

`html_discovery` is an optional, immutable opt-in with one to four explicit
`{persona, url}` seeds and one to four narrow
`allowed_followup_prefixes` (for example `/api/` and `/static/`). Each seed
URL must be an exact, query-free, in-scope route;
signed paths, exclusions, login and identity URLs are refused. Only the
configured persona receives a seed. This mode accepts explicit Bearer JSON or
form-cookie auth and reserves enough ticket/request capacity for the seed and
bounded follow-up, including a form CSRF preflight when configured. The local
runtime registers a distinct `html_resource_capture` RPC mode, then the live
entry admits those seeds alongside authenticated JSON discovery. After each
durable result **or failure**, the route controller reevaluates accepted raw
HTML and JS captures. It waits while independent discovery work is unfinished;
that work's terminal event wakes the controller, so a completed HTML seed is
not stranded. Its registry and the RPC mode map re-derive previously admitted
exact routes from durable events on restart and reject recovered routes outside
the reviewed follow-up prefixes. A prefix is a routing bound, not a proof that
every GET under it is free of side effects; the operator must review the
application's paths and exclusions. Advertised links and inferred JS
routes remain untested until their own exact GET succeeds; none becomes a
finding or coverage credit. See [autonomous HTML loop](autonomous-html-loop.md).

`observed_json_read` is a separate, explicit opt-in for the fixed owner-only
private-export JSON proof shape. The controller joins accepted owner and peer
captures into bounded cross-persona read tickets, replays admissions after
restart, and sends candidates to a separate isolated verifier. It requires a
reviewed access-rule source, Bearer personas in distinct tenants, and an
explicit unauthenticated policy persona for the falsifying GET control. This
opt-in uses guarded ticket admission and a ten-request verifier allowance in
its RPC request reservations. It does not guard other controller request
paths. Unknown schemas and form-cookie observed reads remain unsupported. A
pending proof makes the run `INCOMPLETE`; no candidate is treated as verified
by the CLI.
See [observed read pilot](live-observed-read.md).

Form-cookie login requires an explicit `form_recipe`. A disposable digest-pinned
Docker test exercises form-cookie HTML/JS follow-up, one 401 reacquisition, and
route recovery after restart. A second disposable Docker test exercises that
form seed through the combined reviewed live entry, alongside JSON discovery.
The observed-read pilot has a separate local Docker after-drain restart proof
from candidate to independent verification. General login discovery, SSO,
MFA, background refresh, browser state, arbitrary proof shapes, and production
relay/controller transport remain open. A configured model budget does not
imply any model call in this entry path.
