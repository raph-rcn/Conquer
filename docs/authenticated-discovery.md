# Authenticated link discovery milestone

`AuthenticatedLinkDiscoveryWorker` executes admitted, read-focused tickets
against an explicitly scoped local application. Each ticket obtains a fresh
persona session, captures login and identity read-back, then reads one exact
target URL. Its only automatic follow-up is a bounded set of `GET` tickets for
same-origin links present in the captured JSON. Child admission is atomic with
an accepted `OBSERVED` parent result, tied to the parent's lease evidence and
prerequisite. PostgreSQL determines prerequisite depth; retries are allowed
only for these replay-safe tickets. A strict relay factory is supplied by the
runner; no worker bypasses policy, durable request reservations, DNS/IP checks,
or the ticket's exact request allowlist.

Child IDs include their parent ticket ID. Duplicate links within one response
are collapsed, while the same URL advertised by different parents is observed
under each causal prerequisite. This can spend additional requests. Depth,
per-response fan-out, ticket processing, and engagement request caps bound that
cost; repeated URL observations do not imply additional coverage.

`AuthPlan` describes the known login and identity URLs, tenant expected for
each persona, and a private password callback. Bearer JSON login recognizes
`username/password` and a response containing `access_token`, `token_type`,
`user`, and `tenant`. `CookieLoginRecipe` supports one explicitly named,
host-only, `HttpOnly; SameSite=Lax; Path=/` cookie and a configured JSON CSRF
field/header. The cookie route may differ from the original disposable
fixture. A discovery ticket permits one reacquisition when its authenticated
target `GET` returns 401 or local credential expiry prevents dispatch. It
captures the unauthorized response when present, performs a new configured
login and identity read-back, then retries the same exact `GET` once. The
child ticket allows six requests for that worst case (login, identity, first
GET, new login, new identity, retried GET). The relay, exact allowlist,
per-ticket reservation and engagement cap still gate each request;
insufficient remaining capacity blocks before reacquisition. A new cookie
login replaces its CSRF token. A second 401, wrong-tenant read-back, failed
login, and 429 with captured `Retry-After` are blocked without further retry.
An independent persona's ticket can continue. This path never retries a
mutation or a persistent-action ticket. These parsers do not handle SSO,
MFA, OAuth refresh, arbitrary browser login, or out-of-band CSRF renewal.
Blocked states do not imply coverage or a finding.

The evidence-derived cross-persona read hunter uses the same bounded
reacquisition for its four exact admitted `GET` routes. If any read returns
401, it obtains one new login and identity, retries that read once, and
repeats the other three controls under the new session. Older reads remain
audit artifacts but cannot become proof roles for the candidate. A second
401, own-export 403, or 429 blocks without further refresh; a mutation is
never replayed. Its ticket reserves up to twelve requests for a fourth-read
expiry, and controller selection now uses that same worst-case amount. A
PostgreSQL and strict-relay integration test proves that a refreshed hunter
candidate can pass a separately leased fresh verifier. This is confined to
the configured Bearer JSON and cookie JSON login contracts; background
watchdogs and arbitrary authentication remain open.

`derive_observed_objects` is a privileged local controller projection. It
pages at most 64 admitted ticket IDs in 16-ticket repeatable-read snapshots,
rejects truncated captures or mixed policy versions, reopens hash-checked
restricted artifacts, and requires `OBSERVED` results containing exact capture
hashes. An object needs a same-ticket authenticated identity, an owner/tenant
read-back and a self-link. Its export href must be query-free and must have a
separate owner-authenticated successful export capture containing a private
marker. The peer must independently own and export its own object. The
returned `ObservedProtectedObject` carries exact source ticket IDs and
artifact references for subsequent provenance-gated admission. When a
successful object read uses a reacquired credential, its identity and login
references come from that credential generation. The marker is
kept in memory for local control comparisons and hidden from `repr`; it must
not be sent to a model or logged. A discovered link by itself remains
inferred. No status code or worker assertion becomes a finding here.

Current proof uses two randomized held-out target seeds with distinct tenants,
several personas, randomized route prefixes, collection names, export names,
and object IDs. The worker receives only `TargetAccess`, not target truth or
state. Through a strict local relay and PostgreSQL it produced more than 16
dynamic tickets per case with parallel workers and durable captures. Tests
also show wrong Bearer password blocks before identity, configured cookie and
CSRF work on a different local route, and an unavailable export artifact or
missing export ticket suppresses the descriptor. Separate local rotation
tests exercise Bearer and cookie 401 reacquisition, fresh identity, CSRF
replacement, local expiry, wrong-tenant denial, 429 backoff, request caps and
continued independent tickets. Durable variants use PostgreSQL and the
strict relay. This establishes authenticated JSON link discovery and bounded
read reacquisition for these local contracts. It does not establish general
web crawling, browser state reconstruction, arbitrary API schemas, mutation
replay safety, or complete coverage of undiscovered endpoints.
