ALTER TABLE engagements
    ADD COLUMN IF NOT EXISTS max_model_cost_usd numeric(18, 8) NOT NULL DEFAULT 0
        CHECK (max_model_cost_usd >= 0),
    ADD COLUMN IF NOT EXISTS model_cost_reserved numeric(18, 8) NOT NULL DEFAULT 0
        CHECK (model_cost_reserved >= 0),
    ADD COLUMN IF NOT EXISTS model_cost_spent numeric(18, 8) NOT NULL DEFAULT 0
        CHECK (model_cost_spent >= 0);

UPDATE engagements
SET max_model_cost_usd = COALESCE((policy->>'max_model_cost_usd')::numeric(18, 8), 0);

CREATE TABLE IF NOT EXISTS model_spend_reservations (
    engagement_id text NOT NULL REFERENCES engagements(engagement_id),
    reservation_key text NOT NULL,
    ticket_id text REFERENCES tickets(ticket_id),
    purpose text NOT NULL,
    reserved_usd numeric(18, 8) NOT NULL CHECK (reserved_usd > 0),
    actual_usd numeric(18, 8) CHECK (actual_usd >= 0),
    created_at timestamptz NOT NULL DEFAULT now(),
    settled_at timestamptz,
    PRIMARY KEY (engagement_id, reservation_key),
    CHECK ((actual_usd IS NULL AND settled_at IS NULL)
        OR (actual_usd IS NOT NULL AND settled_at IS NOT NULL))
);
