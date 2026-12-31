# Bounded form-login discovery slice

`AuthPlan(mode="cookie_form", form_recipe=FormLoginRecipe(...))` now accepts an operator-specified form contract for the existing authenticated link discovery worker. The recipe names the username, password and session-cookie fields. It may also name an exact preflight GET, a hidden CSRF input, its POST field and one preflight cookie. The parser accepts one bounded UTF-8 hidden value and one host-only `Path=/; HttpOnly; SameSite=Lax` cookie per response. It does not interpret scripts or infer field names.

The form ticket admits only its preflight GET (when configured), login POST, identity GET and discovered target GET. Every request goes through the strict relay grant and durable request reservation in the PostgreSQL test. The broker owns the resulting session cookie and requires a fresh persona-and-tenant identity read-back before discovery. Preflight, form POST, identity and read exchanges are encrypted and recorded under the producing lease. Form tickets have one attempt and are not replay safe.

After a **confirmed 401 on a nonpersistent GET**, one bounded reacquisition obtains a new preflight token and cookie, posts the form once, verifies identity again and retries that exact GET once. A 403 or 429 never triggers reacquisition. An uncertain POST is not replayed. The local fixture rotates one-use preflight tokens and supports both a randomized session path and `/login`; the latter uses broker-owned persona checks while unguarded JSON `/login` binding remains strict.

Run the focused checks against disposable PostgreSQL:

```sh
TEST_DATABASE_URL='postgresql://USER:PASSWORD@127.0.0.1:5432/DB' \
  PYTHONPATH=src .venv/bin/pytest -q tests/test_form_discovery.py
```

This is a loopback-only, explicit HTML form and cookie contract. It does not handle arbitrary form discovery, JavaScript-generated tokens, redirects, multiple or domain-scoped cookies, SSO, MFA, anti-bot challenges, background renewal, or production worker network isolation. It observes authenticated workflow links and makes no vulnerability finding or coverage claim. Raw captures contain disposable passwords and session values; live use needs external key management and an enforced worker runtime.
