-- choose_identity of begin-login (section 8.1): true when the start page
-- must show an empty identity field, also when the browser remembers an
-- identity.
ALTER TABLE logins
  ADD COLUMN choose_identity boolean NOT NULL DEFAULT false;
