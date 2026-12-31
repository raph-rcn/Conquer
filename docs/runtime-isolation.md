# Disposable real-runtime isolation slice

`compose.runtime-isolation.yaml` runs the existing `LocalPersonaBaselineWorker`
and a real Chromium process in a worker container attached only to an internal,
isolated-gateway network. The target and PostgreSQL are on a different internal
network. The relay is the only service on both. Nothing publishes a host port.

The relay admits two exact tickets under a disposable engagement, obtains live
PostgreSQL leases, reserves each ticket's whole request budget, and issues
short-lived grants bound to the canonical ticket and lease. The baseline worker
uses `RemoteRelayExecutor`, which reuses the checked request path in
`ProxiedHttpExecutor`; it cannot instantiate a local target connection. The
browser's local HTTP proxy forwards only the exact page, script, CSP-control,
cookie-control, and redirect URLs on its ticket. All other subresources,
CONNECT, and Upgrade requests fail locally. For admitted HTTP responses it forwards ordered
end-to-end headers, including separate `Set-Cookie` fields, CSP, and content
encoding; it removes hop-by-hop and relay-private fields and rebuilds framing.
For admitted requests it forwards a single Cookie, Authorization, and application
headers, but replaces Host and relay grant fields. Duplicate browser request
header names, ambiguous Host, and GET framing are rejected before reaching the relay.
The Docker network is the boundary against a worker bypassing these clients.

The fixture credentials and AES-256 artifact key are generated per test run and
mounted at runtime. Neither is copied into the image or printed in result
markers. The worker stores encrypted HTTP captures. The controller reads and
authenticates them, records producing-lease provenance, then commits the worker
result. The three browser DOM captures are also encrypted and recorded under their
producing lease, although they are not client-side findings. The fixture contains
no external target or real credential.

Run the test with Docker available:

```sh
PYTHONPATH=src /path/to/pytest -q tests/test_runtime_isolation.py
```

The test checks topology, denied direct target/database/public DNS, denied
target/public/host-gateway sockets, the real authenticated baseline, durable
OBSERVED results and artifact count, Chromium's admitted script, denied
subresources, and a second admitted page with `Content-Security-Policy:
script-src 'none'` where that same script must not execute. A third admitted
page sets two synthetic HttpOnly cookies; its script marks success only when
the target receives both cookies through the relay. The test also checks a
direct Chromium launch without its proxy, CONNECT/Upgrade, duplicate Host,
duplicate request header, and GET framing rejection, plus redirect rejection. A direct
socket failure is meaningful only with a listening host-gateway probe, which
the test provides.

## Explicit limits

This is a bounded vertical slice, not a production launcher for every handler.
The existing general coordinator still launches many workers in the host
process. Chromium runs with `--no-sandbox` because this container proof relies
on the Docker network boundary; that is not a substitute for a hardened
browser sandbox. The worker can read its own disposable fixture password and
the shared artifact key. The controller pre-reserves complete grant budgets,
so unused requests remain charged. The main browser fixture is HTTP-only.
A separate disposable HTTPS fixture below terminates one exact Chromium
CONNECT and validates two certificate boundaries; it is not wired into the
reviewed production launcher. The controller and worker exchange files are
a local test handoff, not a multi-host authenticated RPC
protocol. The header-integrity check is limited to this local HTTP fixture;
it does not establish production HTTPS browser fidelity. No live target,
credential, or browser proof pipeline is exercised.
The relay currently rejects duplicate request field names and reconstructs
upstream request headers from a mapping. The browser proxy therefore rejects
duplicate request headers locally; this slice does not establish general
duplicate-header fidelity.

### Disposable HTTPS Chromium boundary

`compose.https-browser-isolation.yaml` adds a local TLS target on port 8443
and an independent, lease-bound HTTPS browser ticket. The worker's internal
browser proxy admits only `CONNECT target:8443`, terminates TLS with a
short-lived fixture certificate, and reconstructs only exact allowlisted
`GET` URLs. It denies other CONNECT authorities, cleartext proxy requests,
off-ticket subresources, and direct target sockets. No opaque tunnel reaches
the relay. Chromium trusts the proxy fixture CA only while it is installed in
the non-root worker's private tmpfs HOME/NSS database. Compose maps the
disposable fixture owner's UID/GID into the worker so it can read its owner-only
test mounts without root. The worker rejects UID zero or a different HOME
before it reads the manifest. The test removes that CA before a fresh negative
profile and requires failure before forwarding a GET.
This follows [Chromium's Linux certificate-store guidance](https://chromium.googlesource.com/chromium/src/%2B/master/docs/linux/cert_management.md);
`--user-data-dir` alone does not select the NSS shared database.
The relay separately opens a pinned-IP TLS connection to the target using a
controller-supplied CA and normal hostname validation. The existing relay
test also confirms that an untrusted target certificate returns 502.

Run the disposable Docker proof with:

```sh
PYTHONPATH=src .venv/bin/pytest -q tests/test_https_browser_isolation.py
```

The proof uses generated local certificates and no external target. The HTTPS
worker and Chromium run non-root, but Chromium still uses `--no-sandbox` under
the container's dropped capabilities and `no-new-privileges`. A direct
Chromium launch without that flag under this exact Docker profile failed with
`No usable sandbox`; this does not establish a native Chromium sandbox. The
worker holds synthetic fixture credentials and a shared artifact key, and
handles only a fixed GET page and script. The proxy certificate key is confined
to this worker fixture, but the code does not establish a production certificate
provisioning or hardened browser boundary. Browser DOM bytes are still a
worker upload and are not matched to a relay digest journal in this fixture.
General authenticated browser
workflows, WebSockets, service workers, uploads, and production HTTPS
mediation remain open.

## Fail-closed coordinator entry point

`run_isolated_coordinator` in `isolated_coordination.py` is the production
entry point for coordinator execution. It rejects a raw in-process generic
worker or specialist before leasing anything. It admits only
`DockerComposeRpcLeaseWorker`, which requires a live canonical lease and
prebuilt digest-pinned worker and relay images. Every launch rechecks the
isolated worker network, non-root and read-only execution, dropped
capabilities, exact confinement options, and a relay on the worker and target
networks. Worker namespace overrides and inherited mounts fail closed. For
RPC workers, unknown normalized Compose service fields also fail closed;
environment, secrets, and mounts are forbidden. Cancellation removes the
named container. The result parser requires one bounded typed marker bound
to the exact ticket and lease. A missing mode, missing image, changed
topology, failed container, or malformed result raises `IsolationUnavailable`;
there is no in-process fallback. The older `DockerComposeLeaseWorker` remains
a disposable test helper and is excluded from this production gate because
its configurable named mounts cannot establish credential isolation.
Ready tickets without an explicit container mode are rejected before leasing;
newly admitted children are checked again by the adapter at dispatch.

This entry point is not yet wired into the local demos or held-out runner. The
disposable `compose.runtime-isolation.yaml` also does not qualify as a
production Compose file: its image is locally tagged and Chromium runs as
root with `--no-sandbox`. Existing coordinator calls remain local in-process
unless their caller opts into this entry point. Production deployments must
not treat the local evaluation path as enforcing worker isolation.

### Typed controller RPC for authenticated discovery and read workers

`compose.isolated-heldout.yaml` now exercises the actual
`AuthenticatedLinkDiscoveryWorker` and `ObservedReadWorker` in a non-root,
read-only worker container on an isolated internal network. The controller
owns PostgreSQL, the artifact encryption key, scope policy, and a bounded
fixture account file. The worker has no database DSN, key mount, target-network
membership, or host port. It obtains only its current persona's credential
through a capability bound to the exact canonical lease. The controller
rechecks that lease on every RPC. The worker tests its own network namespace
for a default route, direct target socket, target DNS, and database DNS before
executing any ticket. The Docker test also checks the Compose topology.
This isolation fixture uses a 120-request cap so both randomized observed
export routes can be tested before checking the seeded vulnerable effect.
The separate matched in-process benchmark retains its 80-request cap. If an
isolation run cannot admit every observed route, its result reports
`untested_observed_routes` and `overall_state=INCOMPLETE`; a clean result on
one route cannot stand in for the other.

The implemented lease RPC operations are:

| Operation | Request fields | Controller checks and durable response |
| --- | --- | --- |
| `context` | Lease capability, ticket ID, lease ID | Return the canonical mission, redacted policy and mode-specific context. Discovery and read modes receive their current persona auth recipe; isolated verifier mode also receives a second, owner persona credential for that proof lease. Any descriptor must exactly rebuild the admitted read ticket from accepted raw captures; its protected value is blanked. Anonymous bootstrap receives no credential. |
| `ancestor_depth` | Current ticket ID | Return the authoritative discovery depth. |
| `reserve` | Idempotency key, method, exact URL, action | Check canonical ticket and policy, charge one durable request before issuing a one-use grant restricted to that operation. Replays cannot reset a spent budget or change the operation. |
| `artifact_put` and `artifact_assert` | Bounded bytes, then digest and metadata | Encrypt under controller custody and record producing-lease provenance; the worker's storage path is ignored. |
| `bootstrap_redacted_put` | One bounded base64 metadata artifact | Only anonymous bootstrap may upload once; validate the redacted schema before controller encryption and lease provenance. Raw artifact upload is denied in that mode. |
| `artifact_get_parent` | Parent digest | Require the selected owner capture in the read descriptor and recheck accepted source-ticket provenance before returning bounded bytes. |
| `workflow_record` | Captured exchange and digests | Validate the capture and its producing lease in the controller store. |
| `negative_proof` | Baseline, control, and tested digests | Permit only the observed-read worker and validate producer provenance through the controller store. |

The disposable service dispatcher receives only a lease capability and ticket ID;
its controller context supplies the canonical mission. Its bounded result is
parsed against the same lease before durable commit. Dynamically admitted
discovery children inherit a typed handler mode only after the parent result
commits, and the registry can recover that mapping from durable proposer
events. A read mode is assigned by the controller when it admits an observed
descriptor, never inferred from ticket prose. A missing mode or controller RPC
fails closed. Cancellation revokes the capability and all outstanding grants
immediately, even while the worker HTTP thread drains. The relay checks the
lease again after request reservation, immediately before opening the upstream
connection. A request already in flight at revocation can still complete; it
cannot be recalled by this protocol. A redirect is returned to the worker,
not followed by the relay. Following it requires a new exact reservation and
grant, and the original one-use grant cannot authorize a different URL.

Run the randomized disposable integration with Docker:

```sh
PYTHONPATH=src /path/to/pytest -q tests/test_isolated_heldout_runtime.py
```

It covers a cross-tenant read accepted by the independent verifier and a
transient false candidate rejected by that verifier. Both use a single
overall policy window through verification. Results are marked
`fixture_only` and `evaluation_comparable: false`: this is an isolation
integration test, not a matched held-out effectiveness measurement.

The RPC service adapter is wired to the disposable held-out Compose runner. The older
`compose.runtime-isolation.yaml` lab still gives its baseline worker a
fixture artifact key and whole-ticket grant; this newer RPC path does not.

## Digest-pinned, per-lease RPC adapter

`DockerComposeRpcLeaseWorker` is now an explicitly admitted type at the
`run_isolated_coordinator` gate. It requires the canonical PostgreSQL store,
the same controller-owned `LeaseRpcAuthority`, an explicit Bearer JSON or
form-cookie discovery `AuthPlan`, and `RpcTicketModes`. Form mode is rejected
for observed-read work before image inspection or launch; its pinned launch
contract has only mocked tests, not a Docker proof. It rechecks the live
lease, then validates
both worker and relay image digests and the isolated Compose topology before
launching each ticket. Both container adapters launch from the exact
validated, normalized Compose render in a mode-0600 temporary file, removed
after the process exits or is cancelled. They never reparse the caller's
mutable source file after preflight. A test changes that source file between
validation and launch and confirms the launched snapshot retains the pinned
worker image. The RPC worker may have no Compose environment,
secrets, configurations, or mounts. It is non-root and read-only with no
direct target or database network. The adapter sends a short-lived capability,
mode, ticket/lease IDs, and a digest of the canonical mission over stdin; no
persona password or artifact key is placed in argv, the image, or the worker
environment. `isolated_rpc_dispatcher.py` checks the mode and mission digest
against live controller RPC context before calling the actual discovery or
observed-read handler. The adapter caps stdout and stderr, checks the typed
result and current lease again, and revokes the capability on every exit. On
cancellation it revokes first, then removes the named container.

The registry never infers mode from hypothesis text. It assigns read mode
only when the controller supplies a typed observed descriptor; the RPC
authority still requires that descriptor to rebuild the canonical mission
and match accepted raw source captures. Discovery child modes are registered
only after durable result commit and can be recovered after restart from
`PostgresStore.admission_edges`, a cursor-paged projection of at most 256
event ID, child ID, and proposer ID records per query. Missing or conflicting
mode and missing descriptor fail closed before worker execution. A committed
child must have a durable admission edge to its typed parent. Read descriptor
reconstruction after a controller restart remains the caller's responsibility;
an absent descriptor is never synthesized by the adapter.

`tests/test_isolated_rpc_dispatcher.py` covers the strict pinned topology,
per-lease launch envelope, read-mode and admission gates, bounded restart
recovery, cancellation/revocation, malformed or mismatched controller context,
and the absence of an in-process fallback. Its Docker case runs a **real
one-shot authenticated discovery worker** against a randomized disposable
target through the private RPC and relay; it confirms an observed result,
durable evidence, exact request reservations, a discovered child, and the
worker's denied direct target/database paths. Its full-route case continues
through owner and peer discovery, selects distinct observed objects without
target truth, admits an evidence-derived read ticket, and runs the actual
`ObservedReadWorker` through a new one-shot container and lease RPC. The
controller independently verifies a vulnerable cross-tenant read and rejects
a transient false candidate in separate randomized fixtures. The route can
record a clean `TESTED_NEGATIVE` before trying another observed object.

This Docker lab uses a **locally tagged image** and a host test that passes
the controller's short-lived stdin job envelope to `docker compose run`.
The disposable controller and host launcher publish job and result files by
renaming complete mode-0600 temporary files, so existence never exposes a
partial RPC envelope or result to the other side.
It exercises the dispatcher and relay path, including real observed-read
mode, but does **not** call `DockerComposeRpcLeaseWorker` inside the relay
container. The adapter's digest verification, launch, result handling, and
cancel/revoke behavior are unit tested with mocked Docker. The earlier
long-lived RPC worker service integration remains a separate proof.

```sh
PYTHONPATH=src /path/to/pytest -q tests/test_isolated_rpc_dispatcher.py
```

`compose.isolated-rpc-adapter-lab.yaml` and
`tests/test_isolated_rpc_adapter_docker.py` additionally exercise the **actual
per-lease adapter** with a locally built image pushed to a disposable Docker
registry, then referenced by its registry manifest digest. The test starts
disposable PostgreSQL and a randomized local authenticated target. The host
controller owns the store, policy, account secret, encrypted artifact key,
strict request relay, and lease RPC authority. It calls
`run_isolated_coordinator`, which validates the normalized pinned topology,
attests the running relay against that exact snapshot, launches
`DockerComposeRpcLeaseWorker`, commits one real authenticated
discovery result, and revokes its capability. Two requests are durably
reserved, raw evidence is captured, and a discovered child ticket is
admitted. That first bounded run deliberately leaves further work unfinished.
The same test then resumes owner and peer discovery through additional
per-lease containers, derives two candidate routes from accepted captures,
admits an evidence-derived observed-read ticket, and launches the real
`ObservedReadWorker` through the pinned adapter. A separate controller-owned
`ObservedReadVerifier` independently reproduces the protected effect and
records one VERIFIED result. For seed 31 the test observed 18 completed
discovery tickets, one read candidate, one verified effect, and 68 of 80
requests reserved. It is a seeded synthetic integration proof, not a
coverage estimate or matched effectiveness measurement.

Repeated local Docker Desktop runs exposed intermittent RPC timeouts at
`context`, `artifact_put`, and `artifact_assert`. Instrumentation showed the
relay accepted the worker connection, but a new TCP connection to the host
RPC listener could stall before controller dispatch. The worker now reuses a
single HTTP/1.1 controller connection per lease, resets it before the bridge
idle deadline, and closes it explicitly. It does not retry an uncertain RPC
operation or increase the 20-second timeout. Fifteen repeated real Docker
HTML runs passed with this change, followed by one run with an accepted
connection-count assertion. This measures a substantial local improvement;
the initial Docker Desktop host-gateway connection can still fail, and a
deployed transport has not been tested. A transport timeout remains
`INCOMPLETE`, never an authentication denial or a finding.

The worker has no Compose environment, secret, configuration, mount, Docker
socket, database DSN, or artifact key. Its only network is the isolated
`worker_net`. The pinned relay joins that network and `host_net`, then forwards
only TCP ports 8081 and 8082 to the host controller. This relay-to-host bridge
is an **explicit trusted boundary** in the local test: the host RPC server and
proxy bridge listen for the relay, and the controller remains the sole owner
of policy, credential, lease, and artifact decisions. Worker probes check
that the relay RPC port is reachable while target, PostgreSQL, and host names
do not resolve; direct target, PostgreSQL container-IP, host gateway
RPC/relay, host gateway target/database, and public sockets fail. The target
itself listens on host loopback, so the host-gateway target probe alone is not
a positive listening control. The host RPC and relay bridge ports are positive
listening controls for the denied direct route. A live negative test connects
the relay to an extra Docker network and confirms attestation rejects the
drift; it then disconnects that network and confirms the authorized route runs.

The local registry runs in Docker's host-network namespace only to issue a
manifest digest; it is outside the worker/relay Compose topology and is
removed after the test. The test uses no external target or real account.
Run the adapter proof with local Docker images available:

```sh
PYTHONPATH=src /path/to/pytest -q tests/test_isolated_rpc_adapter_docker.py
```

**Deployment gate still open:** the digest-pinned adapter and relay-to-host
bridge now have a bounded disposable proof, but the host controller is not a
pinned, deployed service, and the bridge is not a hardened authenticated
multi-host control channel. Before each worker launch, the adapter compares
the running relay's image reference and ID, Compose service hash, network
membership, environment, mounts, command, and confinement settings to the
validated snapshot. This is a point-in-time Docker-daemon attestation; a
compromised Docker control plane or replacement after inspection remains
outside this boundary and requires deployment access control. The pinned
adapter test exercises authenticated discovery, one evidence-derived
observed-read ticket, and its independent verifier against one seeded
synthetic vulnerability; it does not prove every randomized case or worker
class. The adapter is not yet the configured default for the generic harness.
Browser workers, SSO, MFA, remote credential brokering, and live targets remain
outside this adapter proof. The local Docker fixtures and held-out results are
not matched production evaluation.

## Reactive read planning gate

`ReactiveObservedReadPlanner` is a controller-side, bounded follow-up for the
digest-pinned adapter. After a discovery or read result commits, it can re-read
accepted capture artifacts, score observed cross-persona routes, and ask
PostgreSQL to admit one exact read ticket with its source provenance. It
reconsiders deferred routes after a clean or blocked result. A committed
terminal failure may also trigger a decision, but every route is checked
against active and quarantined account/object locks on **every** callback.
It generates no mutation, and a mode-registration failure after durable
admission stops the engagement. `tests/test_reactive_reads.py` covers the
quarantine check across later normal callbacks and this fail-closed orphan
case. These focused unit tests pass.

The planner has **not** passed an end-to-end reactive proof under the real
digest-pinned adapter. An exploratory Docker run completed 16 observed
discovery results, one clean read and one candidate with no worker failures,
but its read admission followed the final discovery result; it did not prove
overlap. A later test-controlled ordering run exceeded the bounded runtime
while one-shot Compose workers were slow, and was interrupted without a
completed verifier outcome. The original, previously passing pinned adapter
acceptance test was restored. Event-driven isolated overlap, restart
reconstruction of selected read descriptors, and robust concurrent container
launch remain open gates. The planner's 64-ticket projection is a deliberate
local bound, not a scale or coverage claim.
