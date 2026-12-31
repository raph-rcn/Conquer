# Cookie and CSRF proof gate

The observed-read verifier now has separate Bearer and cookie freshness paths.
The cookie path accepts one explicit local JSON contract: a username/password
login, one host-only `HttpOnly; SameSite=Lax; Path=/` cookie named by
`CookieLoginRecipe`, and a configured JSON CSRF field/header. It checks login
and identity responses for the expected persona and tenant, rejects mixed
Authorization/Cookie headers and cookie rotation, and fingerprints the cookie
without putting its value in an event. Expiry requires a fresh login and
identity read-back; automatic rotation is not inferred.

The storage gate reopens each encrypted, hash-checked raw artifact under its
producing lease. It requires five distinct acquisitions: owner and peer
discovery, peer hunter, and fresh owner and peer verifier. It also binds the
hunter's decisive request and the verifier's owner baseline, peer baseline,
wrong-object, protected-object, candidate, and unauthenticated controls to
those exact cookie sessions and expected routes/statuses. A precommit event
records only artifact references, session roles, the access-rule identifier,
and the SHA-256 of the operator-supplied authorization expectation. The same
event is required on postcommit report readback.

The `OWNER_ONLY` private-export expectation must be supplied as an authorized
engagement contract. It is not inferred from a 200/403 difference or from the
held-out target's hidden vulnerability setting. The controller persists the
contract source, rule and hash when it admits the verifier ticket. PostgreSQL
refuses `VERIFIED` if an evidence-derived observed-read verifier lacks the
registered plan, that contract, or exactly one matching freshness event with
four baseline identity artifacts and matching proof/control roles. Legacy
fixed verifiers use their existing gates.

The local held-out cookie target varies route prefixes, collection names,
export names, object IDs, tenants, and export behavior. Its operator-visible
access contract is identical across vulnerable, protected, decoy and transient
cases. The end-to-end test reaches `VERIFIED` only for the vulnerable case,
with independent verifier sessions and controls; a missing precommit gate is
rejected by storage. This demonstrates the supported local cookie contract.
It does not establish support for SSO, MFA, arbitrary browser cookies,
cross-site cookie policy, rotating CSRF tokens, or credential refresh in a
general application.

Held-out runs now use one absolute engagement window. The policy and strict
relay stop requests at `ends_at`, and a run with insufficient time for the
independent verifier remains pending and `INCOMPLETE`. `DRAINED` still means
only that the actionable queue finished, not that undiscovered application
surface was covered.
