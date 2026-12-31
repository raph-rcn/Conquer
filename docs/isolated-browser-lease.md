# Browser grant after lease closure: disposable Docker control

`tests/test_runtime_isolation.py::test_real_worker_and_chromium_are_relay_bound` now exercises the browser grant on both sides of a durable lease transition. The existing positive path renders three local HTTP pages in real Chromium through the ticket's local proxy and a relay grant tied to a live PostgreSQL lease. It records the DOM captures under that producing lease and commits the browser ticket as `OBSERVED`.

The browser ticket reserves seven requests while its positive pages and redirect control can use at most six. After the controller commits the result, it confirms the browser has no current lease and keeps the relay running. The worker starts a **second Chromium process with a fresh profile** and navigates to the same admitted `/browser` URL through a new local proxy carrying the original grant. The controller requires a relay decision of `GET /browser` → `403 GRANT_INACTIVE`, with the upstream request count unchanged. The worker also requires its proxy to see the lease denial and rejects a successful page render. This spare request separates lease denial from budget exhaustion; the fresh profile prevents a cached DOM from satisfying the control.

Run the bounded test with Docker available:

```sh
PYTHONPATH=src .venv/bin/pytest -q tests/test_runtime_isolation.py
```

This establishes post-commit grant invalidation for one disposable HTTP browser ticket on the tested Docker network. It does not exercise a mid-request lease loss, HTTPS navigation, a general client-side finding pipeline, production image or network attestation, a hardened Chromium sandbox, or arbitrary target credentials. The host `client-local` proof still has no enforced browser egress boundary. No live target is used.
