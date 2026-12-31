# Controlled cookie and CSRF acquisition

`BrokeredHttpAdapter.authenticate_cookie_fixture` performs a ticket-admitted
JSON `POST /login` on the disposable loopback browser fixture. It accepts one
`session` cookie with the fixture's exact attributes and a `csrf_token` from
the captured login JSON. The broker owns both values, then sends a fresh,
cookie-authenticated `GET /api/me`. The session becomes ready only if that
captured response matches the ticket persona and expected tenant. A failed
login or identity check closes the session; completed exchanges remain
available for restricted evidence storage.

The mutation test shows `POST /api/messages` and `DELETE /api/messages/{id}`
return 403 without the CSRF token. With the broker-owned header, message
creation succeeds. The in-memory relay test records reservation callbacks and
forwards login, identity and message requests under exact method/URL actions.
The default executor still rejects caller-supplied cookies; the adapter
rejects caller overrides of its cookie or CSRF header.

`test_durable_cookie_workflow.py` admits separate Alice and Bob mapping tickets
in PostgreSQL and acquires their cookie sessions under live leases. A strict
relay grant and a durable reservation precede each request. Bob's controlled
message appears in Alice's safe inbox; a later exact, separately admitted Bob
cleanup ticket deletes it, and Alice reads back its absence. The nine captured
requests are encrypted, tied to their producing leases, and rehydrated from
PostgreSQL without raw cookie, CSRF or password values in the mapping snapshot.
The test claims observed workflow and cleanup, not a vulnerability.

This parser is deliberately limited to the fixture's response and cookie
shape. It does not acquire sessions from arbitrary apps, parse OAuth or SAML,
handle MFA, refresh cookies or rotate CSRF tokens. Raw login evidence contains
the disposable password and session values; live use requires encrypted
lease-bound artifacts, external key management and enforced worker egress. See
[authenticated session boundary](authenticated-session-boundary.md).

Focused checks:

```bash
TEST_DATABASE_URL='postgresql://USER:PASSWORD@127.0.0.1:5432/DB' \
  PYTHONPATH=src .venv/bin/pytest -q \
  tests/test_brokered_http.py tests/test_durable_cookie_workflow.py
```
