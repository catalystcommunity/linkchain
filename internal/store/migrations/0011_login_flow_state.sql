-- The LinkKeys state of a sign-in (section 8.1), bound to the browser of the
-- login: identity is the identity hint ("user@domain" or "domain"; empty
-- when the browser gives it). domain, nonce, and api_base are the identity
-- domain that the start selected and the LinkKeys request of the start; the
-- callback verifies the assertion with them. They are NULL until the
-- start. The callback URL of the request is not kept: it has lk_state.
-- sid is the session that the sign-in made.
ALTER TABLE logins
  ADD COLUMN identity text NOT NULL DEFAULT '',
  ADD COLUMN domain text CHECK (domain <> ''),
  ADD COLUMN nonce text CHECK (nonce <> ''),
  ADD COLUMN api_base text CHECK (api_base <> ''),
  ADD COLUMN sid text CHECK (sid <> '');
