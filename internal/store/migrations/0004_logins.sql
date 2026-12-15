-- Pending sign-ins (section 8.1). linkchain keeps only hashes of login_id,
-- the start token, lk_state, the browser cookie, and the poll code. A hash
-- is NULL until the flow sets it. credential is the session credential
-- until the poller takes it, one time; then it is NULL again.
CREATE TABLE logins (
  login_hash text PRIMARY KEY CHECK (login_hash <> ''),
  start_hash text NOT NULL UNIQUE CHECK (start_hash <> ''),
  state_hash text UNIQUE CHECK (state_hash <> ''),
  cookie_hash text UNIQUE CHECK (cookie_hash <> ''),
  code_hash text CHECK (code_hash <> ''),
  client audience_name NOT NULL,
  return_url text NOT NULL DEFAULT '',
  status text NOT NULL CHECK (status IN ('pending', 'started', 'completing', 'complete', 'delivered', 'failed')),
  subject subject_name,
  credential text,
  created_ms bigint NOT NULL,
  expires_ms bigint NOT NULL
);
