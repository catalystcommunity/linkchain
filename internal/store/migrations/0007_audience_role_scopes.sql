-- The role map (section 6.2): the scopes that each role gives in each
-- audience. A scope can have the variable {owner} (section 6.5).
CREATE TABLE audience_role_scopes (
  audience audience_name NOT NULL REFERENCES audiences (name),
  role role_name NOT NULL,
  scope scope_text NOT NULL,
  granted_by text NOT NULL,
  granted_ms bigint NOT NULL,
  PRIMARY KEY (audience, role, scope)
);
CREATE INDEX audience_role_scopes_role ON audience_role_scopes (role, audience);
