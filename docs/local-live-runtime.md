# Local isolated runtime factory

`provision_local_live_runtime` composes the existing lease-scoped controller RPC, strict request relay, and digest-pinned Docker worker into one local lifecycle. The controller retains the PostgreSQL DSN, credential resolver, and encrypted artifact key. The worker receives a one-lease capability through stdin, joins only an isolated gateway network, and can ask the controller for exact one-use HTTP grants. The relay is the only container with a path to the host controller. It performs scope, IP, method, mandatory-header, lease, request-budget, rate, redirect, and certificate checks before target HTTPS I/O.

The caller supplies a prebuilt manifest-digest image and [`compose.local-live.yaml`](../compose.local-live.yaml). The factory validates the normalized Compose render, starts the relay from that **same private render**, waits for its readiness marker, and attests the running container image, command, environment, mounts, capabilities, and networks. Every worker lease repeats its own attestation. On exit, the factory stops the Compose project and closes the host bridges, RPC server, and relay. A teardown failure emits `LOCAL_LIVE_RUNTIME_CLEANUP_FAILED` without leaking Docker output.

The host HTTP relay, Docker bridge, and lease RPC server bind only to `127.0.0.1`. Docker Desktop's `host.docker.internal` gateway can reach these loopback listeners; the local isolated Docker test exercises that path. An unintended LAN client cannot connect to the controller listeners through a host network interface. Worker access still requires a current capability and one-use grant. This binding is a Docker Desktop local-host design; another Docker platform must prove loopback gateway reachability before use. No image is built or pulled by the factory, and no target request is made while provisioning. The live CLI requires a concrete prebuilt image, owner-only external artifact key file, approved owned accounts, and a reviewed engagement config before it can dispatch.

The runtime enables pacing in its own relay: when a low program rate is reached, it waits up to ten seconds for a token, then rechecks the grant and lease. It does not silently increase the configured rate. A longer queue becomes a visible rate block; a durable request reservation may remain spent. This rate is local to one relay and does not coordinate multiple local relay instances.

`tests/test_live_runtime.py` checks the lifecycle without Docker and runs one real isolated authenticated discovery lease against a fresh **local synthetic** application with a pinned image built into a disposable local registry. It verifies two relayed requests, accepted evidence, and no lingering controller lease capability. The test does not touch SKIN.CLUB or an external mailbox. A single lease is a runtime proof, not a held-out assessment or a production readiness claim.

`tests/test_live_html_entry_docker.py` opts a reviewed local config into one
exact Bearer-authenticated HTML seed alongside JSON discovery. It runs the
real pinned worker/relay, injects a terminal synthetic peer worker crash,
checks that the owner's same-origin HTML/JS route work continues through the
failure callback, and reconstructs the controller and mode registry from
durable decisions.
`tests/test_live_form_html_entry_docker.py` exercises a reviewed form-cookie
HTML seed on the combined live entry, including JSON discovery, CSRF/session
reacquisition and recovered route modes. Both use disposable loopback targets.

`tests/test_live_reactive_entry.py` exercises a separate opt-in owner-only
private-export JSON read. A committed candidate is left pending after the
main coordinator drains; a fresh controller re-derives its accepted source,
dispatches an isolated verifier, and records the local protected effect.
The reviewed observed-read path guards admission and RPC request reservations
with a ten-request verifier allowance. A crash while unrelated leases are
still active can leave account locks quarantined. Other controller request
paths are outside this floor. These tests do not establish a general live
vulnerability-testing lane or production recovery.
