# Form discovery through the lease RPC worker path

The one-shot `isolated_rpc_dispatcher_lab` and digest-pinned `DockerComposeRpcLeaseWorker` adapter can register `authenticated_discovery` and `html_resource_capture` leases with `auth_mode="cookie_form"` and an explicit `FormLoginRecipe`. `LeaseRpcAuthority` checks the current canonical lease, one-attempt non-replayable ticket, exact preflight/login/identity/read allowlist, and request budget before returning context. For HTML capture it also rederives a seed or accepted route from durable source evidence. Form mode remains unavailable for `observed_read` and its verifier.

The dispatcher envelope still contains only the ticket and lease IDs, mode, capability and canonical mission hash. The recipe in lease-scoped controller context has only field names, cookie names and an optional preflight URL. The persona password remains in the existing lease-scoped auth field and is never placed in the recipe or dispatcher envelope. The worker reconstructs and checks the same recipe/ticket contract before it uses `ReservedRelayExecutor`; each request receives a separate controller reservation and one-use relay grant. Raw preflight, login and identity captures go to controller-owned encrypted artifact storage under the producing lease.

Focused local test:

```sh
TEST_DATABASE_URL='postgresql://USER:PASSWORD@127.0.0.1:5432/DB' \
  PYTHONPATH=src .venv/bin/pytest -q tests/test_isolated_rpc_form.py
```

The test invokes the real dispatcher and worker code against a disposable loopback form target, PostgreSQL and strict relay. It substitutes direct in-process RPC calls and bypasses the worker network-boundary probe for this local test. It verifies successful `/login` form acquisition, exact controller-owned artifact and request accounting, and rejection of changed modes, recipe fields, routes and budgets. **It is not a Docker isolation proof.**

The separate `tests/test_form_rpc_adapter.py` suite mocks the digest-pinned image snapshot and one-shot container launch. It checks canonical form recipe forwarding in lease-scoped context, a credential-free stdin envelope, rejection of unsupported form read mode before image work, and changed recipe or ticket denial before launch.

`tests/test_isolated_rpc_form_html_docker.py` runs a disposable form target, PostgreSQL, strict relay and digest-pinned worker container. A one-use hidden CSRF preflight, form POST and identity read-back precede the selected HTML GET. On a captured 401, the read path reacquires a fresh preflight token and cookie, repeats the identity read-back, then retries the same exact GET once. After a simulated controller restart, recovered source evidence admits a script and its inferred API route under separate read leases. Each request consumes a controller reservation and one-use relay grant; no target socket, database credential, artifact key or Docker socket is given to the worker. These are local synthetic paths, not arbitrary form parsing or production credential isolation. Browser login, SSO/MFA, CAPTCHA, cross-handler session reuse, form-session export verification, mutations and real-target behavior remain unsupported.
