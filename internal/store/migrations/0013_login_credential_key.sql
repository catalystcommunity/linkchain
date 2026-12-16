-- The credential key of a sign-in (section 8.1): the ML-KEM-768
-- encapsulation key of begin-login, in base64url without padding. poll-login
-- seals the credential to it. NULL when begin-login had no key, and after
-- the login is delivered, failed, or expired.
ALTER TABLE logins
  ADD COLUMN credential_key text CHECK (credential_key <> '');
