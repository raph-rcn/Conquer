# Disposable multi-persona relay experiment

`compose.isolation.yaml` runs an isolated Docker worker network, a target network,
and a relay attached to both. The target is a synthetic HTTP fixture in
`isolated_worker_lab.py`. The worker receives read-only grant manifests, has no
database connection string, and cannot share a target-network socket. This is a
bounded topology and policy-relay experiment, not the general worker runtime.

Run the integration check with Docker available:

```sh
PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=src python -m pytest -q -p no:cacheprovider tests/test_isolated_worker_lab.py
```

The test creates a unique Compose project and removes its containers, networks,
and volumes in a `finally` block, including after an assertion failure. It
publishes no container ports. A host-side local TCP positive control first
proves that the host gateway address can be reached from an ordinary Docker
container; the isolated worker must then fail a TCP connection to that same
service. It also must fail direct target and public-IP TCP connections and
have no default route. The public-IP check is a socket-connect attempt inside
the isolated network, not an HTTP probe of an external target.

The relay admits three tickets under one disposable PostgreSQL engagement:

| Ticket persona | Exact admitted reads | Reserved requests |
| --- | --- | ---: |
| worker | `/canary`, `/profile` | 2 |
| alice, owner of tenant-a project-a | `/api/me`, `/api/projects/project-a` | 2 |
| bob, tenant-b attacker | `/api/me`, own project-b, nonexistent project-z, protected project-a route, unauthenticated project-a route, authenticated vulnerable project-a route | 6 |

All admitted requests are GETs. Each ticket has a live database lease and a
separate exact URL/method grant. The relay reserves all 10 requests in the
database before publishing the grants. The worker runs its original two-route
mission, then a verifier-like control sequence using **synthetic** Alice and
Bob bearer strings. It checks full response bytes and SHA-256 digests, not just
HTTP status:

1. Alice's identity says tenant-a; Alice reads project-a and its private
   fixture value.
2. Bob's identity says tenant-b; Bob reads his own project-b baseline.
3. Bob's nonexistent object returns 404, the protected route returns 403,
   and the unauthenticated vulnerable route returns 401.
4. Bob's authenticated request to the vulnerable project-a route returns the
   exact same whole object and private value Alice read. The fixture value is
   `fixture-tenant-a-private-value`; this is controlled local output, not a
   reportable finding against another application.
5. Bob's grant cannot request the direct project-a URL (403
   `GRANT_SCOPE_MISMATCH`). Owner and attacker grants each reject another
   allowed URL after their budgets are used (429 `GRANT_EXHAUSTED`). CONNECT
   and Upgrade requests are also rejected by the original mission checks.

`ISOLATION_RESULT`, `ISOLATION_VERIFIER_RESULT`, and
`ISOLATION_RELAY_AUDIT` records are emitted to the Compose output and asserted
by the test. The expected audit is 10 reserved, cap 10, and 10 forwarded.
Denied requests must not increase the forwarded count.

## Claim boundary

This demonstrates a controlled local cross-tenant read and negative controls
through the admitted relay, while tested direct socket routes from this Docker
worker fail. It does **not** show that arbitrary agents or Chrome are isolated,
that all bypass routes are closed, or that a real target has been tested. Both
synthetic persona credentials are part of the lab source and available in the
worker image. The proxy grant constrains method and URL but does not bind an
`Authorization` header to a persona. The verifier-like sequence is performed
by the lab worker, not by the production independent verifier; it does not
create durable proof artifacts or an accepted finding. Production identity
binding, artifact custody, and general worker isolation require separate
implementation and validation.
