# Lease-bound relay for the local independent verifier

The first local dynamic access-control slice previously dispatched mapping and
hunter HTTP through strict egress grants, then used a direct `HttpExecutor` for
the independent verifier. The local verifier now accepts a ticket-aware
transport. `run_local_demo` starts a separate strict scoped relay for the
verifier's already-admitted PostgreSQL ticket and live lease, issues a grant
for that ticket's exact method/URL allowlist and ten-request budget, and
revokes it on exit.

The verifier still uses distinct fresh Alice and Bob logins and an
unauthenticated control. Its three logical persona tickets are constructed by
the trusted verifier code. Before returning the parent grant, the local demo
checks each logical ticket ID, expected persona, engagement, action and
method/URL subset against the admitted verifier mission. `ProxiedHttpExecutor` checks each logical ticket's
policy, action and exact allowlist, reserves a request against the live parent
lease before dispatch, and sends an absolute-form request to the relay. The
relay checks the parent ticket and lease again, resolves and pins the target,
rejects redirects and enforces the grant budget. The pseudotickets do not
create extra durable missions; the persisted verifier assignment remains the
single authority for proof status and artifact provenance.

In `test_dynamic_end_to_end.py`, the disposable two-tenant loopback target
produces the same exact canary proof and controls. The local slice forwards
27 requests through scoped relays, matching 27 PostgreSQL reservations;
10 forwarded requests belong to the separate verifier relay. The test also
denies verifier grant issuance: the verifier ticket becomes `INCOMPLETE`, the
candidate remains `NEEDS_VERIFICATION`, no verification run is recorded,
no report is written, and only the 17 earlier requests are reserved. A reused
session-token control still blocks the clean-context claim without a report.
A revoked grant before the decisive verifier read leaves the candidate
unverified, the verifier ticket incomplete and no report. The attempted read
consumes a durable reservation before the relay rejects it: 27 requests are
reserved, while the verifier relay forwards only its first nine.

This is a **local transport gate**, not production network isolation. All
general workers and the verifier still run in a host process capable of
opening sockets outside the relay; the browser path has the same broader
problem. Separate relay instances also do not share one global rate bucket.
Before a live engagement, isolate each worker/verifier process so direct
target sockets are impossible, enforce the same policy for browser and other
transports, and rehearse lease loss while a verifier request is in flight.
The code does not establish general authentication, discovery or proof on
arbitrary applications.
The single durable verifier grant has Bob's parent ticket identity while its
trusted code executes Alice, Bob and unauthenticated logical requests. The
relay itself sees the exact method, URL, grant and lease; it does not bind each
request's credentials to a logical persona. A production verifier needs
separate enforced persona capabilities and credential custody.

Focused local check:

```bash
TEST_DATABASE_URL='postgresql://postgres:postgres@127.0.0.1:55432/swarm_test' \
  PYTHONPATH=src .venv/bin/pytest -q \
  tests/test_dynamic_end_to_end.py tests/test_verification.py
```
