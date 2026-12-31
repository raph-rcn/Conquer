# Authenticated session boundary

`BrokeredHttpAdapter.adopt_session` accepts a supplied Bearer token, cookie
mapping, or both for a canonical mission ticket. It sends a policy-checked GET
to the configured identity endpoint and requires the captured response to match
the ticket persona and expected tenant before protected requests are available.
The broker rejects a credential reused for another persona, enforces the
authenticated origin, and expires the identity proof and credentials. Failed
read-backs close the session while retaining the attempted exchange for review.

The direct and proxied HTTP executors accept broker-owned credentials only
through an explicit auth guard. Without that guard, cookie requests are still
rejected and Bearer tokens must have the fixture's persona binding. Callers of
`BrokeredHttpAdapter.request` cannot set `Authorization` or `Cookie`. If a
supplied CSRF header and token are configured, the adapter adds them to state
changing requests and refuses caller overrides. The cookie and CSRF fixture
tests show a denied mutation without the token and a successful, cleaned-up
mutation with it, including a request through the scope relay.

`authenticate_cookie_fixture` adds a second, fixed local acquisition path. It
uses the admitted ticket to POST JSON credentials to the disposable fixture's
`/login`, requires one exact `session` Set-Cookie value and a CSRF token in the
captured response, then proves persona and tenant through a fresh cookie GET
`/api/me`. The workflow capture integration records that login and identity
exchange before mapping Bob's message and Alice's inbox read. See the
[cookie acquisition milestone](cookie-acquisition-milestone.md).

This is a bounded local capability. The adapter does not acquire or refresh
cookies for arbitrary applications, solve SSO/MFA, parse arbitrary login responses, rotate CSRF tokens, or
establish that a credential came from an authorized account. The caller must
supply a valid session and accurate identity schema. A non-loopback request
requires a durable request reservation callback, and production workers still
need a network boundary that forces all egress through the relay. The
`AuthenticatedWorkflowCapture` integration remains loopback-only and uses a
local artifact store containing raw fixture credentials; it must not be used
with live secrets.

Focused checks:

```bash
PYTHONPATH=src .venv/bin/pytest -q tests/test_brokered_http.py tests/test_workflow_mapping_session.py
```
