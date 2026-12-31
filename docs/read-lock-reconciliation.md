# Read account lock reconciliation: local proof boundary

An uncertain lease keeps its resource locks quarantined. `PostgresStore.reconcile_local_read_account_lock` provides a narrow controller operation for a disposable loopback engagement whose policy forbids mutations. It releases **only** `account:<persona>` after a separate, later lease records a fresh Bearer login and identity read-back. The source ticket stays `INCOMPLETE`; other locks, including object locks, stay quarantined. No uncertain request or persistent action is retried.

The transaction checks the immutable policy and window, incomplete source transition, source lock and lease history, read-only replay classification, distinct worker ownership, later recovery lease, exact two-request recovery allowlist, ordered workflow capture events, producing-lease artifact provenance, authenticated bytes, matching persona and tenant, and binding of the identity request to the captured login token. A capture digest already seen under another lease is rejected. A missing, reversed, or inconsistent proof leaves the lock in place. The successful release and exact evidence references become a durable `READ_ACCOUNT_LOCK_RECONCILED` event.

This operation is **not wired into live recovery**. It accepts only loopback origins and networks with a read-only policy and the local fixture's `/login` and `/api/me` JSON Bearer contract. The current live controller does not yet admit and execute a dedicated recovery mission after a crash. Its relay digest journal also does not currently issue a durable independent attestation for a later recovery pair. Artifact provenance and body agreement alone cannot establish that an adversarial worker actually sent those bytes. Until those boundaries are implemented and tested, public-target account locks remain quarantined and dependent work stays blocked. Form-cookie or non-replayable sources, persistent actions, and uncertain object locks have no release path here.

The focused local PostgreSQL test performs a real loopback login and identity read-back, proves failed and mismatched evidence cannot release the account lock, proves the original ticket and object lock remain incomplete/quarantined, and proves a non-replayable or persistent source cannot use this gate. Run it with `TEST_DATABASE_URL` against a disposable database:

```sh
PYTHONPATH=src .venv/bin/pytest -q tests/test_read_lock_reconciliation.py
```
