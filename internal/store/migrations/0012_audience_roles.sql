-- The roles of each audience (section 6.2): a row for each role that
-- set-role-scopes mapped in the audience, also to an empty list. A role
-- with a row here is a role of the audience: an exchange gives its subject
-- a token with the scopes of audience_role_scopes, and with an empty scope
-- when the role maps to no scopes. A role with no row here is not a role
-- of the audience. The rows of audience_role_scopes before this migration
-- give the first rows: the earliest grant of each role.
CREATE TABLE audience_roles (
  audience audience_name NOT NULL REFERENCES audiences (name),
  role role_name NOT NULL,
  granted_by text NOT NULL,
  granted_ms bigint NOT NULL,
  PRIMARY KEY (audience, role)
);
CREATE INDEX audience_roles_role ON audience_roles (role, audience);

INSERT INTO audience_roles (audience, role, granted_by, granted_ms)
SELECT audience, role, (array_agg(granted_by ORDER BY granted_ms, scope))[1], min(granted_ms)
FROM audience_role_scopes GROUP BY audience, role;

ALTER TABLE audience_role_scopes
  ADD FOREIGN KEY (audience, role) REFERENCES audience_roles (audience, role);
