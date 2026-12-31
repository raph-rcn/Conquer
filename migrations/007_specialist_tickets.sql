ALTER TABLE tickets ADD COLUMN IF NOT EXISTS specialist_key text;

INSERT INTO schema_migrations(version) VALUES (7) ON CONFLICT DO NOTHING;
