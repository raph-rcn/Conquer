# Form discovery through the lease RPC worker path

The one-shot `isolated_rpc_dispatcher_lab` and digest-pinned `DockerComposeRpcLeaseWorker` adapter can register an `authenticated_discovery` lease with `auth_mode="cookie_form"` and an explicit `FormLoginRecipe`. `LeaseRpcAuthority` checks the current canonical lease, one-attempt non-replayable ticket, exact preflight/login/identity/read allowlist, and request budget before returning context. Both adapter and authority reject form mode for `observed_read`; that handler has not been extended for form sessions.

The dispatcher envelope still contains only the ticket and lease IDs, mode, capability and canonical mission hash. The recipe in lease-scoped controller context has only field names, cookie names and an optional preflight URL. The persona password remains in the existing lease-scoped auth field and is never placed in the recipe or dispatcher envelope. The worker reconstructs and checks the same recipe/ticket contract before it uses `ReservedRelayExecutor`; each request receives a separate controller reservation and one-use relay grant. Raw preflight, login and identity captures go to controller-owned encrypted artifact storage under the producing lease.

Focused local test:

```sh
TEST_DATABASE_URL='postgresql://USER:PASSWORD@127.0.0.1:5432/DB' \
  PYTHONPATH=src .venv/bin/pytest -q tests/test_isolated_rpc_form.py
```

The test invokes the real dispatcher and worker code against a disposable loopback form target, PostgreSQL and strict relay. It substitutes direct in-process RPC calls and bypasses the worker network-boundary probe for this local test. It verifies successful `/login` form acquisition, exact controller-owned artifact and request accounting, and rejection of changed modes, recipe fields, routes and budgets. **It is not a Docker isolation proof.**

The separate `tests/test_form_rpc_adapter.py` suite mocks the digest-pinned image snapshot and one-shot container launch. It checks canonical form recipe forwarding in lease-scoped context, a credential-free stdin envelope, rejection of form read mode before image work, and changed recipe or ticket denial before launch. The adapter accepts canonical form discovery **at code level**; a real Docker form run and its network isolation remain unproved. Browser login, arbitrary forms, SSO/MFA and production credential isolation remain open.
