# Durable observed-read proof allowance

The reviewed isolated read path can opt into a ten-request verifier floor by
constructing `LeaseRpcAuthority(..., observed_read_verifier_floor=10)`. The
default is zero and leaves all other local pipelines unchanged. This option
does not launch a verifier or authorize a new action; the configured live entry
must still register its independent verifier and preserve its policy review.

`ReactiveObservedReadPlanner(..., verifier_budget_floor=10)` passes the same
option into evidence-derived ticket admission. That transaction locks the
engagement row and checks that the new read's full request budget, its ten
verifier requests, and all existing held capacity still fit after any
competing request reservations. A failed check records a budget decision and
admits no ticket. A replay of an already accepted exact admission remains
idempotent even if the remaining budget has since changed.

Before each one-use grant, `PostgresStore.reserve_requests` locks that same
engagement row and calculates the remaining allowance for durably admitted
`CROSS_PERSONA_READ` tickets. A READY or LEASED read holds its unspent request
budget plus ten verifier requests. The read itself may spend its own read
budget, but unrelated work cannot. When it commits a candidate, a `CANDIDATE`
or `NEEDS_VERIFICATION` candidate keeps the verifier portion until a terminal
decision. An assigned verifier may consume its own proof allowance; it cannot
consume a second candidate's allowance. Its committed reservations reduce
its path's remaining hold. The request cap, per-ticket budget, idempotency
key and lease checks remain in the same reservation transaction. A denied
unrelated request gets `BudgetExceeded` before a relay grant is minted.

This is a **reservation floor**, not an upfront charge or a refund. It is
recomputed from PostgreSQL state after restart and never counts a planned
ticket, an inferred route, or a worker assertion as a verified effect. A
candidate can still become `INCOMPLETE` if the cap was already exhausted before
the guarded read admission, if another controller has a separately approved budget
path outside this RPC authority, or if the verifier fails for policy, session,
artifact, network or lease reasons. The caller must set the option only for
the reviewed observed-read engagement. This component does not establish a
general proof budget for other technique families.

`tests/test_verifier_budget_floor.py` exercises two pending reads in a fresh
PostgreSQL schema: unrelated discovery cannot spend their read or proof
allowance, each
assigned verifier can spend only its own share, already spent verifier
requests are not held a second time, and duplicate reservation keys do not
charge again. A separate case commits an accepted source artifact, lets an
unrelated request reservation win before read admission, and proves the
guarded admission declines the oversized read without a ticket. It then
admits a smaller read, keeps its unspent read/proof capacity protected, and
checks exact replay after usage changes. No target HTTP request is sent.
