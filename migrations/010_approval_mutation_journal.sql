-- A state-changing approval attempt remains visible even if its worker dies.
CREATE TABLE IF NOT EXISTS approval_mutation_intents (
    intent_id text PRIMARY KEY,
    engagement_id text NOT NULL REFERENCES engagements(engagement_id),
    ticket_id text NOT NULL REFERENCES tickets(ticket_id),
    lease_id text NOT NULL UNIQUE,
    worker_id text NOT NULL,
    approval_id text NOT NULL,
    before_ref text NOT NULL,
    before_version integer NOT NULL CHECK (before_version >= 0),
    outcome text NOT NULL CHECK (outcome IN ('IN_FLIGHT', 'CLEANED', 'NO_CHANGE')),
    tested_ref text,
    after_ref text,
    cleanup_ref text,
    final_ref text,
    final_version integer,
    created_at timestamptz NOT NULL DEFAULT now(),
    closed_at timestamptz
);
CREATE INDEX IF NOT EXISTS approval_mutation_engagement_idx
    ON approval_mutation_intents(engagement_id, outcome, ticket_id);
