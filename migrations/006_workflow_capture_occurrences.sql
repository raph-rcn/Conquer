-- A raw exchange hash identifies bytes, not a request occurrence. Preserve
-- existing rows with a stable legacy UUID and allow repeated identical traffic.
ALTER TABLE workflow_captures ADD COLUMN capture_id uuid;

UPDATE workflow_captures
SET capture_id = md5(engagement_id || ':' || ticket_id || ':' || lease_id || ':' || evidence_hash)::uuid
WHERE capture_id IS NULL;

UPDATE workflow_captures
SET payload = jsonb_set(payload, '{capture_id}', to_jsonb(capture_id::text))
WHERE NOT (payload ? 'capture_id');

ALTER TABLE workflow_captures ALTER COLUMN capture_id SET NOT NULL;
ALTER TABLE workflow_captures DROP CONSTRAINT workflow_captures_pkey;
ALTER TABLE workflow_captures ADD CONSTRAINT workflow_captures_pkey
    PRIMARY KEY (engagement_id, capture_id);

CREATE INDEX workflow_captures_lease_hash_idx
    ON workflow_captures (engagement_id, ticket_id, lease_id, evidence_hash);
