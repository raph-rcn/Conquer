-- A controller retry may evaluate the same durable state after a process death.
-- Keep one redacted decision event per causal basis and opportunity.
CREATE UNIQUE INDEX IF NOT EXISTS events_html_decision_key_idx
    ON events(engagement_id, (payload->>'decision_key'))
    WHERE event_type='CONTROLLER_DECISION';
