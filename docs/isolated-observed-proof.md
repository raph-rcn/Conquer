# Isolated observed JSON read and verifier capture

`IsolatedObservedJsonPathController` reuses the accepted-capture checks and
exact read admission from `ObservedJsonPathController`. It requires a
`DockerComposeRpcLeaseWorker` with an explicit Bearer plan, strict relay
authority, digest-pinned image, isolated worker network, and attested running
relay. It has no host-worker fallback. Each selected read ticket is leased
through the pinned RPC adapter while unrelated ready tickets remain untouched.

A read candidate is still unverified. The follow-up admits the existing
`observed_read_v1` verifier ticket and supplies a short-lived RPC capability
to a separate isolated worker. The controller supplies fresh owner and peer
credentials only through the live lease context; neither credential, the DB
DSN, nor the artifact key is mounted into the worker or put in its environment.
The worker receives both persona passwords for this one proof lease. It makes
two fresh login and identity read-backs, owner and peer exports, wrong-object,
unauthenticated, protected-route, and candidate reads. Each request reserves
budget in PostgreSQL before a one-use, exact method/URL relay grant is issued.

The worker uploads encrypted capture bytes through controller RPC and returns
only artifact hashes. It cannot emit `VERIFIED`. The controller reopens the
captures, checks whole-value equality and falsifying controls, then invokes
the existing source/hunter/verifier session-freshness gate and durable
`record_verification`/`require_verified_run` gates. A worker assertion, an HTTP
200, or an artifact hash by itself cannot become a finding. Replayed source
admission does not repeat completed reads; a changed evidence basis is denied.

The supported slice is deliberately narrow: two JSON Bearer personas,
owner-only `private_export` objects, exact observed `export_href` GETs, and an
operator-supplied authorization contract. Form login, SSO/MFA, cookies in the
isolated verifier, other techniques, and direct live target use remain outside
this path. The disposable Docker test uses a local build tag and synthetic
target; it is not a production image-pinning attestation. Production must
supply a real digest-pinned image and relay topology before any lease.

Local Docker validation demonstrated a vulnerable randomized case reaching
durable `VERIFIED` and a transient false candidate reaching durable `REJECTED`,
with verifier traffic inside the isolated worker. Each case passed one
post-fix run; verifier repeatability and a deployed digest-pinned topology have
not been established. No external target was contacted.
