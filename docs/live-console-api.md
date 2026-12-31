# Loopback live console projection

`swarm_harness.live_console` serves a redacted, read-only projection of
PostgreSQL state to the separate Live mode in `record-review/`. It does not
load demo fixtures, take engagement actions, or send target requests.

The server binds a loopback IP only. API calls require one bearer token supplied
to the process as `OperatorTokens`; tokens are never put in URLs, JSON, access
logs, or static assets. The React client keeps its token in memory only. Static
assets may be served from a built `record-review/dist` directory on the same
origin. The API checks Host and Origin, sends no CORS approval, and disables
caching. This local token gate is not a hosted identity/SSO solution; a future
ingress needs TLS, operator identity, role audit, token rotation, and a
server-authorized artifact service.

Endpoints:

- `GET /api/v1/engagements`: up to 100 engagements, with queue state.
- `GET /api/v1/engagements/{id}/snapshot`: a repeatable-read projection with
  snapshot event sequence, generation time, immutable policy identity, scope
  origins and window, request/model budgets, ticket/candidate statuses, and
  provenance references. Tickets are capped at 100 and candidates at 50; the
  response marks truncation. No percentage of undiscovered surface is shown.
- `GET /api/v1/engagements/{id}/events?after=N&limit=100`: ordered durable
  event metadata for reconnect/backfill. `next_seq` is the last returned event
  ID, or `after` when empty. Event IDs are global to the schema; gaps can belong
  to other engagements and do not by themselves mean missed events. HTML route
  `CONTROLLER_DECISION` events include a fixed state/reason code, hashed
  opportunity and source artifact IDs, the exact accepted source-result event
  ID, and immutable policy identity. A selected decision is distinct from an
  admitted ticket; inspect the later `TICKET_EVIDENCE_DERIVED` event for
  admission. `CONTROLLER_DECISION_LIMIT` explicitly marks journal saturation;
  later individual decisions may be omitted without stopping the assessment.

The projection does not serialize raw event payloads, hypotheses, protected
effect text, credentials, query strings, request/response bodies, or artifact
bytes. Worker identities are stable short hashes; route labels hide object IDs
and signed values. Failure reason codes are limited to controller-originated
classes. Exact evidence inspection, historical snapshot reconstruction, and
pause/stop controls remain unavailable through this API and must not be
rendered as live capabilities. The client must retain its last successful
snapshot with an explicit stale/disconnected indicator on request failure.

`tests/test_live_console.py` covers token and origin denial, bounded event
paging, immutable policy identity, no raw payload leakage, and loopback
binding. Existing dashboard tests continue to cover queue-versus-coverage
semantics.
