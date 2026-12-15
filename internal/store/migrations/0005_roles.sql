-- The roles of each subject (section 6.1).
CREATE TABLE roles (
  subject subject_name NOT NULL,
  role role_name NOT NULL,
  granted_by text NOT NULL,
  granted_ms bigint NOT NULL,
  PRIMARY KEY (subject, role)
);
CREATE INDEX roles_role ON roles (role);
