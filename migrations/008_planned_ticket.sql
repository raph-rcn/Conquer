-- Planning is not an observation; verifier rejection cannot unlock descendants.
ALTER TABLE tickets DROP CONSTRAINT IF EXISTS tickets_status_check;
ALTER TABLE tickets ADD CONSTRAINT tickets_status_check CHECK (status IN
    ('READY', 'LEASED', 'OBSERVED', 'PLANNED', 'REJECTED', 'CANDIDATE', 'CLEAN', 'BLOCKED', 'INCOMPLETE', 'EXHAUSTED'));
