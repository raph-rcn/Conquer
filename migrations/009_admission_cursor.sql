-- Keep isolated handler-mode recovery bounded as engagements accumulate events.
CREATE INDEX IF NOT EXISTS events_admission_cursor_idx
    ON events(engagement_id, event_id)
    WHERE event_type = 'TICKET_ADMITTED';
