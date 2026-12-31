CREATE TABLE IF NOT EXISTS schema_migrations (
    version integer PRIMARY KEY,
    applied_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS engagements (
    engagement_id text PRIMARY KEY,
    policy jsonb NOT NULL,
    max_requests integer NOT NULL CHECK (max_requests > 0),
    requests_reserved integer NOT NULL DEFAULT 0 CHECK (requests_reserved >= 0),
    stop_reason text,
    created_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS tickets (
    ticket_id text PRIMARY KEY,
    engagement_id text NOT NULL REFERENCES engagements(engagement_id),
    payload jsonb NOT NULL,
    status text NOT NULL DEFAULT 'READY' CHECK (status IN
        ('READY', 'LEASED', 'CANDIDATE', 'CLEAN', 'BLOCKED', 'INCOMPLETE', 'EXHAUSTED')),
    priority integer NOT NULL DEFAULT 0,
    request_budget integer NOT NULL CHECK (request_budget > 0),
    requests_reserved integer NOT NULL DEFAULT 0 CHECK (requests_reserved >= 0),
    max_cost_usd numeric(18, 8) NOT NULL DEFAULT 0 CHECK (max_cost_usd >= 0),
    timeout_seconds double precision NOT NULL CHECK (timeout_seconds > 0),
    max_attempts integer NOT NULL CHECK (max_attempts > 0),
    replay_safe boolean NOT NULL,
    attempt integer NOT NULL DEFAULT 0 CHECK (attempt >= 0),
    lease_id text,
    lease_owner text,
    lease_expires_at timestamptz,
    idempotency_key text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE (engagement_id, ticket_id),
    UNIQUE (engagement_id, idempotency_key)
);

CREATE INDEX IF NOT EXISTS tickets_ready_idx
    ON tickets(engagement_id, status, priority DESC, created_at);
CREATE INDEX IF NOT EXISTS tickets_expired_idx
    ON tickets(engagement_id, lease_expires_at) WHERE status = 'LEASED';

CREATE TABLE IF NOT EXISTS ticket_dependencies (
    ticket_id text NOT NULL REFERENCES tickets(ticket_id) ON DELETE CASCADE,
    prerequisite_id text NOT NULL REFERENCES tickets(ticket_id),
    PRIMARY KEY (ticket_id, prerequisite_id),
    CHECK (ticket_id <> prerequisite_id)
);

CREATE TABLE IF NOT EXISTS resource_leases (
    engagement_id text NOT NULL REFERENCES engagements(engagement_id),
    lock_key text NOT NULL,
    ticket_id text NOT NULL REFERENCES tickets(ticket_id),
    lease_id text NOT NULL,
    expires_at timestamptz NOT NULL,
    PRIMARY KEY (engagement_id, lock_key)
);

CREATE TABLE IF NOT EXISTS request_reservations (
    engagement_id text NOT NULL REFERENCES engagements(engagement_id),
    ticket_id text NOT NULL REFERENCES tickets(ticket_id),
    reservation_key text NOT NULL,
    count integer NOT NULL CHECK (count > 0),
    created_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (engagement_id, ticket_id, reservation_key)
);

CREATE TABLE IF NOT EXISTS controller_request_reservations (
    engagement_id text NOT NULL REFERENCES engagements(engagement_id),
    reservation_key text NOT NULL,
    count integer NOT NULL CHECK (count > 0),
    purpose text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (engagement_id, reservation_key)
);

CREATE TABLE IF NOT EXISTS lease_outcomes (
    lease_id text PRIMARY KEY,
    ticket_id text NOT NULL REFERENCES tickets(ticket_id),
    worker_id text NOT NULL,
    outcome_type text NOT NULL CHECK (outcome_type IN ('RESULT', 'FAILURE')),
    payload jsonb NOT NULL,
    recorded_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS artifacts (
    engagement_id text NOT NULL REFERENCES engagements(engagement_id),
    sha256 text NOT NULL CHECK (sha256 ~ '^[0-9a-f]{64}$'),
    byte_count bigint NOT NULL CHECK (byte_count >= 0),
    content_type text NOT NULL,
    storage_ref text NOT NULL,
    redacted boolean NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (engagement_id, sha256)
);

CREATE TABLE IF NOT EXISTS observations (
    observation_id text PRIMARY KEY,
    engagement_id text NOT NULL,
    ticket_id text NOT NULL REFERENCES tickets(ticket_id),
    persona text NOT NULL,
    source text NOT NULL,
    artifact_sha256 text NOT NULL,
    summary text NOT NULL,
    confidence text NOT NULL,
    observed_at timestamptz NOT NULL,
    FOREIGN KEY (engagement_id, artifact_sha256)
        REFERENCES artifacts(engagement_id, sha256),
    UNIQUE (engagement_id, ticket_id, persona, source, artifact_sha256)
);

CREATE TABLE IF NOT EXISTS candidates (
    candidate_id text PRIMARY KEY,
    engagement_id text NOT NULL REFERENCES engagements(engagement_id),
    ticket_id text NOT NULL REFERENCES tickets(ticket_id),
    protected_effect text NOT NULL,
    baseline_artifacts jsonb NOT NULL,
    proof_artifacts jsonb NOT NULL,
    control_artifacts jsonb NOT NULL,
    owner_persona text NOT NULL,
    attacker_persona text NOT NULL,
    hunter_worker_id text NOT NULL,
    status text NOT NULL CHECK (status IN
        ('CANDIDATE', 'NEEDS_VERIFICATION', 'VERIFIED', 'REJECTED', 'BLOCKED')),
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS verification_runs (
    run_id text PRIMARY KEY,
    candidate_id text NOT NULL REFERENCES candidates(candidate_id),
    verifier_worker_id text NOT NULL,
    outcome text NOT NULL CHECK (outcome IN ('VERIFIED', 'REJECTED', 'BLOCKED')),
    baseline_artifacts jsonb NOT NULL,
    proof_artifacts jsonb NOT NULL,
    control_artifacts jsonb NOT NULL,
    detail text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS events (
    event_id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    engagement_id text NOT NULL REFERENCES engagements(engagement_id),
    ticket_id text,
    event_type text NOT NULL,
    payload jsonb NOT NULL DEFAULT '{}'::jsonb,
    occurred_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS events_engagement_idx ON events(engagement_id, event_id);

INSERT INTO schema_migrations(version) VALUES (1) ON CONFLICT DO NOTHING;
