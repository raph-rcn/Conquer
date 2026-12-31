# Bounded local account and session acquisition

`account_acquisition.py` connects the controller-owned mailbox prerequisite
to one explicit JSON registration recipe on a disposable local target. It is
a backend integration slice, not a generic account creator or a live signup
runner.

## Exact sequence

1. `AccountIntent` identifies an authorized persona and an operator-owned
   mailbox. `AliasLedger` reserves `local+tagN@domain` under a cap of three
   accounts per engagement. Its private ledger stores a mailbox digest and
   persona/index, never the address. `GeneratedCredentialVault` creates a
   fresh 32-byte random password per persona in a 0600 no-follow file under a
   0700 directory **outside the repository**. It returns an opaque
   `SecretReference`. The controller may turn that reference into a named
   environment binding for a separately reviewed read-only
   `LiveEngagementConfig`; no global environment variable is set here.
2. The controller admits a persistent, one-attempt registration ticket with
   exactly `POST /register`. A strict relay issues a lease-bound grant;
   request reservation and artifact provenance are durable. Only the exact
   local response contract (`201`, `registration=pending_verification`, and
   matching user) marks this step OBSERVED. It does not mark the account
   authenticated.
3. `MailChallengeController` accepts one fresh code from the exact recipient
   alias and allowed sender/domain. A 200 registration response cannot
   substitute for delivered mail. The controller admits an OTP ticket derived
   from the accepted registration artifact, consumes the code once, and sends
   exactly `POST /verify` through its own grant. The accepted local response
   marks an observed verification step, not a session. Mail polling is bounded
   to six attempts with at least five seconds between attempts; no mail or a
   mailbox failure leaves an INCOMPLETE result.
4. An identity ticket is admitted from the accepted verification artifact.
   `BrokeredHttpAdapter` performs a **fresh** exact login and GET identity
   read-back through the relay. The account is `AUTHENTICATED` only after the
   broker matches user and tenant and the resulting identity capture is in a
   completed OBSERVED ticket. A wrong-tenant response or expired session
   remains BLOCKED even after OTP success.
5. Registration, OTP, and login exchanges are redacted before artifact
   recording: request/response headers, request bodies, and responses that
   may carry tokens are replaced. The successful identity artifact retains
   only the matched user and tenant. Raw network bytes exist transiently in
   the controller executor and encrypted fixture target; passwords, OTPs,
   bearer tokens, and aliases do not enter durable events or account
   artifacts. `AccountProvenance` records hashed alias/reference, ticket IDs,
   accepted identity artifact ID, and outcome in a private fsynced JSONL file.

## Controller restart and peer isolation

Each phase now dispatches through a ticket-filtered coordinator view. A ready
ticket for another persona cannot be leased by the current phase worker, and
the worker independently checks the entire canonical ticket before resolving
its executor or using a credential. Registration and OTP remain single-attempt
non-replayable persistent actions.

After a controller restart, a completed registration is recognized only from
its accepted `OBSERVED` capture. The mailbox challenge uses the original
durable `TICKET_ADMITTED` time, so restarting cannot make an old email appear
new or discard a valid message by resetting issuance. An accepted OTP step is
reused without rereading mail. An accepted identity step is reused only while
its redacted identity artifact remains readable and exactly matches the
persona, tenant, method, URL, and status. Missing evidence is `INCOMPLETE`;
an in-flight or uncertain persistent phase is never sent again. Independent
persona work can continue under its own ticket and lock. A missing credential
reference becomes a fixed `INCOMPLETE` reason without copying resolver error
text into the provenance record. The controller asks PostgreSQL to reconcile
expired leases before reading phase status: an expired safe identity read may
be retried, while an uncertain registration or OTP lease is quarantined.

`tests/test_account_acquisition.py` injects controller crashes after each
committed phase, reopens a fresh controller and mailbox reader, and requires
four total target requests with no repeated registration, verification, or
login. It also checks a preexisting peer ticket stays ready during owner work
and a leased registration returns `INCOMPLETE` without target traffic.

`assess_account_bootstrap(policy, recipe)` is the future CLI admission
interface. An absent recipe returns structured `BLOCKED` with the required
signup, OTP, login, and browser-gate capture artifacts. An explicit CAPTCHA,
legal acceptance, SSO, or WebAuthn gate returns `MANUAL_REQUIRED`; the flow
records a handoff and does not register or resolve a password. It never
solves a challenge or accepts terms on a person's behalf. A non-loopback
recipe remains structured `BLOCKED` even if policy allows the origin: this
milestone does not dispatch live registration requests.

## Local verification

```
TEST_DATABASE_URL='postgresql://postgres:postgres@127.0.0.1:55432/swarm_test' \
PYTHONPATH=src .venv/bin/pytest -q tests/test_account_acquisition.py
```

The test uses disposable PostgreSQL schemas, a synthetic two-persona HTTP
server, fake mailbox, encrypted artifact store, and strict per-ticket relay
grants. It checks the full request order, rejected wrong-tenant identity,
expired owner identity with an independent peer continuing, manual legal
handoff without a target request, generated credential file permissions,
durable causal ticket events, and absence of secrets in decrypted account
artifacts and event summaries. No external account or target is contacted.

## Optional isolated local phase worker

`IsolatedLocalAccountPhaseFactory` can run each of the same three exact
tickets through the digest-pinned, relay-only RPC container. The host keeps
the mailbox reader, alias ledger, generated credential vault, database, and
artifact key. One current lease receives only its transient alias/password
or OTP context over controller RPC, and each target request needs a durable
reservation and one-use strict relay grant. The controller accepts only
redacted account artifact shapes, including a minimal matched identity
read-back. `tests/test_isolated_account_runtime_docker.py` demonstrates
direct target/database socket denial, no mailbox or credential environment
in the worker, a restart after committed registration without a second
registration, then OTP and fresh identity through separate container leases.

This remains a **local fixture boundary**. Redaction happens in the worker,
so these account artifacts cannot be reconciled against the existing raw-byte
relay HMAC journal. The account RPC mode therefore rejects a journal-equipped
authority and does not claim independent traffic attestation. Public signup,
browser/SSO, IMAP, CAPTCHA, and hardware-factor automation are not provided.

## Remaining limits

- The runnable recipe is deliberately fixed to local JSON fields:
  `username/email/password`, `email/code`, `username/password`, then
  `user/tenant` identity. A real target needs an exact reviewed contract and
  a separate controller integration. `assess_account_bootstrap` blocks
  unknown signup shapes; it does not infer a form from HTML or JS.
- The original in-process local worker remains available for compatibility;
  callers must explicitly select the isolated phase factory for the Docker
  proof. Neither path is wired into the reviewed read-only live entry.
- `GeneratedCredentialVault.env_binding` can supply a controller-only
  password environment mapping, but this flow does not build or authorize a
  `LiveEngagementConfig`, whose present reviewed pilot policy is read-only.
  No live account bootstrap or secret handoff into that pilot has been made.
- In-flight OTP material is memory only. A `READY` verification ticket with no
  prior lease can reacquire a still-fresh message after restart; a leased or
  uncertain verification remains `INCOMPLETE`. Registration and OTP tickets
  are non-replayable. An expired challenge window requires review rather than
  resetting its issue time or resending registration.
- Only a local fake mailbox was used. A real IMAP provider, signup target,
  CAPTCHA, legal step, or Steam account remains untested and untouched.
