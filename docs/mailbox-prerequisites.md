# Controller-owned mailbox prerequisite

`mailbox_prerequisites.py` supplies one bounded piece of an autonomous
account/session loop: receiving a fresh email OTP or confirmation link for an
authorized persona. It has no target HTTP client, signup form, browser,
CAPTCHA solver, or session jar. It does not declare an account authenticated.

## Flow

1. Configure `ImapAccess` with an exact permitted IMAP host, mailbox folder,
   and `SecretReference` values for the username and password. A controller
   secret resolver supplies the values inside `ImapTlsMailboxReader`. The
   reader uses certificate-validating IMAP TLS, selects the folder read-only,
   searches a recent bounded UID window, and fetches at most 16 messages with
   a 64 KiB partial-read cap. Neither secret value is placed in a mission
   ticket, returned to a worker, or written to audit.
2. The controller creates `ChallengeRequest` with an engagement, persona,
   exact recipient alias, exact sender addresses and domains, expected
   action-link origin and path prefixes, issuance time, challenge kind,
   and poll bounds. `MailChallengeController.collect` checks the current
   engagement policy and window. It accepts a message only if the IMAP
   server receipt time is fresh, the alias matches a recipient header
   exactly, the sender is allowed, and exactly one OTP or link matches.
3. A `READY` receipt carries a controller-only opaque `material_ref`. The
   code or full link is held only in controller memory, excluded from `repr`,
   and consumed once with the same engagement, persona, and kind.
   `JsonlMailboxAudit` appends private, fsynced records containing only
   redacted decisions, UID, sender domain, and SHA-256 of the source message.
   It never records the alias, code, full action link, mailbox credentials,
   or message body.
4. The controller must pass consumed material to a separate policy-admitted,
   exact request through the brokered strict relay, then perform a fresh
   identity/protected-resource read-back. A received code, followed link,
   cookie, or HTTP 200 is not proof of an authenticated account.
5. CAPTCHA, legal acceptance, SSO consent, WebAuthn, or an unknown browser
   step uses `require_manual` with a typed reason. This only records the
   handoff; the person must complete the browser step through the approved
   computer-use workflow.

`NOT_FOUND` means no valid mail in the **bounded inspected window**, not that
the message was never delivered. The same challenge may poll again after at
least five seconds, up to six polls by default and for at most ten minutes.
Two valid fresh messages are `AMBIGUOUS`; the component does not guess which
code is current.

## Local checks

```
PYTHONPATH=src .venv/bin/pytest -q tests/test_mailbox_prerequisites.py
```

Tests use a fake mailbox and fake IMAP connection; no provider or target
traffic occurs. They cover exact alias and sender filtering, unrelated
postal codes, action-link origin and path restrictions, one-use consumption,
ambiguous mail, bounded retry, TLS configuration, and audit redaction.

## Current limits

- The live IMAP adapter is implemented but has not been exercised against a
  real mailbox or wired to the live controller/CLI. Secret-reference
  resolution and a durable audit directory must be supplied by the owning
  controller deployment. The in-memory material handle does not survive a
  controller restart.
- Header `From` and recipient checks restrict selection but do not
  cryptographically authenticate a sender. A real mailbox integration should
  evaluate trusted provider authentication results or forwarding rules before
  automatically submitting material. Until then, a target-side identity
  read-back remains mandatory after any verification attempt.
- This component recognizes one contextual 4–8 digit OTP or one exact-origin
  link. It does not support provider-specific markup, arbitrary OAuth/MFA,
  SMS, redirects, or mailbox alias equivalence. Links with userinfo,
  fragments, ambiguous paths, unsupported origins, or multiple matches are
  rejected. It does not follow links or submit OTPs.
- Account registration, target-specific signup parsing, legal acceptance,
  CAPTCHA handling, and session acquisition remain separate unfinished
  capabilities. No Steam account was created and no external target was
  contacted for this milestone.
