-- The sessions of people (section 8.3). The idle end moves on renewal, but
-- never past max_end_ms. ended_ms is NULL while the session was not ended.
CREATE TABLE sessions (
  sid text PRIMARY KEY CHECK (sid <> ''),
  subject subject_name NOT NULL CHECK (subject LIKE 'user:%'),
  name text NOT NULL DEFAULT '',
  started_ms bigint NOT NULL,
  idle_end_ms bigint NOT NULL,
  max_end_ms bigint NOT NULL,
  ended_ms bigint,
  CHECK (started_ms <= idle_end_ms AND idle_end_ms <= max_end_ms)
);
CREATE INDEX sessions_subject ON sessions (subject);
