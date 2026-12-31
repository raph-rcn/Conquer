CREATE TABLE IF NOT EXISTS artifact_provenance (
    engagement_id text NOT NULL,
    sha256 text NOT NULL,
    ticket_id text NOT NULL REFERENCES tickets(ticket_id),
    lease_id text NOT NULL,
    worker_id text NOT NULL,
    recorded_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (engagement_id, sha256, lease_id),
    FOREIGN KEY (engagement_id, sha256) REFERENCES artifacts(engagement_id, sha256)
);
CREATE INDEX IF NOT EXISTS artifact_provenance_lease_idx
    ON artifact_provenance(lease_id, ticket_id);

ALTER TABLE resource_leases
    ADD COLUMN IF NOT EXISTS quarantined boolean NOT NULL DEFAULT false,
    ADD COLUMN IF NOT EXISTS quarantine_reason text;

CREATE TABLE IF NOT EXISTS negative_proofs (
    lease_id text PRIMARY KEY,
    ticket_id text NOT NULL REFERENCES tickets(ticket_id),
    baseline_artifacts jsonb NOT NULL,
    control_artifacts jsonb NOT NULL,
    tested_artifacts jsonb NOT NULL,
    recorded_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS verification_assignments (
    candidate_id text PRIMARY KEY REFERENCES candidates(candidate_id),
    verifier_ticket_id text NOT NULL UNIQUE REFERENCES tickets(ticket_id),
    verifier_worker_id text NOT NULL,
    admitted_at timestamptz NOT NULL DEFAULT now()
);

ALTER TABLE verification_runs
    ADD COLUMN IF NOT EXISTS verifier_ticket_id text REFERENCES tickets(ticket_id),
    ADD COLUMN IF NOT EXISTS verifier_lease_id text;
CREATE UNIQUE INDEX IF NOT EXISTS verification_runs_lease_idx
    ON verification_runs(candidate_id, verifier_lease_id)
    WHERE verifier_lease_id IS NOT NULL;

ALTER TABLE model_spend_reservations
    ADD COLUMN IF NOT EXISTS lease_id text;

-- Historical verdicts cannot be retroactively given lease-bound evidence.
UPDATE candidates SET status='BLOCKED',updated_at=now()
WHERE status IN ('VERIFIED','NEEDS_VERIFICATION');
UPDATE tickets SET status='INCOMPLETE',updated_at=now()
WHERE status='CLEAN';
