# Relay digest receipt for disposable isolated captures

`RelayDigestJournal` is a controller-owned check for the reviewed isolated
`engagement-run` path. It binds one exact, durable request reservation to one relay
grant and a response receipt. The relay records keyed digests of the request
method, exact URL, ordered headers and body, and of the status, ordered headers,
body and pinned IP **before** sending the response to the worker. The worker's
normal encrypted HTTP capture includes the relay receipt header. The
controller opens that uploaded capture and requires the same lease, ticket,
grant, reservation key and bytes before accepting `workflow_record`. In the
reviewed RPC worker modes, every result, candidate, help-request, and negative
proof reference also has to be uploaded by the current lease and match such a
receipt before it can support a durable conclusion. A forged worker assertion
or altered response cannot pass this local comparison. The anonymous bootstrap
mode has a separate typed redacted-metadata contract and no HTTP result refs.

The SQLite file stores receipt and grant digests, HMACs, ticket/lease IDs and
the claimed capture ID. It stores no URL, header value, body, credential,
grant token or HMAC key. A 32-byte or longer HMAC key must be provisioned by
the controller separately from the file and reused after a journal reopen.
The parent directory must be private and the database is owner-only. A journal
write failure returns `RELAY_JOURNAL_UNAVAILABLE` instead of forwarded content;
the transport treats that as an error. Missing, mismatched and duplicate
receipts deny workflow acceptance. Repeating the same capture ID is
idempotent; another ID cannot claim its receipt.

The reviewed live runtime instantiates
`RelayDigestJournal(artifacts.root / "relay-digest.sqlite3", key=key)` and passes
the same object to `start_egress_proxy(..., journal=journal)` and
`LeaseRpcAuthority(..., relay_journal=journal)`. The CLI derives the receipt
key from the external artifact key with a distinct HMAC label, so it remains
stable across restarts without a new secret file. The runtime fails before
opening the bridge if the key or private journal is unavailable;
`run_prepared_engagement` rejects an unjournaled authority. This requires
strict, lease-bound **one-use** grants. Other local fixtures may still use
the relay without this optional check and must not claim byte attestation.

The isolated verifier's result retains only a bounded map from known capture
roles to artifact digests. It carries no freeform rationale or traffic text;
the controller's existing finalization step reopens the referenced captures.
Incomplete verifier traffic may use the explicit `failed_auth_0` through
`failed_auth_7` roles. Unknown roles, duplicate fields and mismatched refs fail
closed.

The local test uses a disposable loopback HTTP target, a real strict relay,
controller RPC reservation and encrypted artifact upload. It checks matching
acceptance, missing/mismatched receipts, changed request and response bytes,
forged result and negative-proof refs, wrong key, duplicate claim, journal
outage and absence of synthetic secrets
from the SQLite file. The runtime tests also require a journal and exercise
the isolated discovery and HTML entry. Reopening the journal with the correct key retains its
receipt. A newly constructed RPC authority cannot reuse an old in-memory
lease capability; interrupted work needs the controller's existing recovery
and reconciliation path. The test does not perform a full controller process
crash, a durable PostgreSQL workflow commit or an external HTTPS request.

The relay attests the bytes it handled. It does not independently establish
that the upstream application generated them, that a target-side mutation was
reconciled, or that a browser's HTTPS traffic is mediated. Journal claims and
PostgreSQL workflow commits are not one atomic transaction; a crash between
them may leave an unusable claimed receipt and must remain incomplete. This
slice does not qualify every general worker or browser path for production.
