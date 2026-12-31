CREATE TABLE IF NOT EXISTS workflow_captures (
    engagement_id text NOT NULL REFERENCES engagements(engagement_id),
    evidence_hash char(64) NOT NULL,
    ticket_id text NOT NULL REFERENCES tickets(ticket_id),
    lease_id text NOT NULL,
    payload jsonb NOT NULL,
    observed_at timestamptz NOT NULL,
    recorded_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (engagement_id, evidence_hash)
);

CREATE INDEX IF NOT EXISTS workflow_captures_ticket_time_idx
    ON workflow_captures (engagement_id, ticket_id, observed_at, evidence_hash);

CREATE TABLE IF NOT EXISTS workflow_prerequisites (
    engagement_id text NOT NULL REFERENCES engagements(engagement_id),
    ticket_id text NOT NULL REFERENCES tickets(ticket_id),
    lease_id text NOT NULL,
    persona_id text NOT NULL,
    tenant_id text NOT NULL,
    prerequisite_action_id text NOT NULL,
    dependent_action_id text NOT NULL,
    payload jsonb NOT NULL,
    recorded_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (
        engagement_id, ticket_id, lease_id, persona_id, tenant_id,
        prerequisite_action_id, dependent_action_id
    )
);
