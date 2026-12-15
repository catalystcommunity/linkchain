-- The name grammars of docs/design.md as domains, so that each column of a
-- name has the same CHECK. An array of a domain checks each element.
--
-- subject_name (section 3.1): lowercase ASCII <kind>:<rest>. A user is
-- user:<UUID>@<domain>, with an IDNA A-label domain and no trailing dot.
-- service, runner, inference, and bridge take a name of [a-z0-9-]{1,64}.
-- The kind app is reserved and not accepted.
CREATE DOMAIN subject_name AS text CHECK (
  VALUE ~ '^user:[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}@[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$'
  OR VALUE ~ '^(service|runner|inference|bridge):[a-z0-9-]{1,64}$'
);

-- domain_name (sections 3.1 and 6.2): a LinkKeys domain, lowercase ASCII
-- (an IDNA A-label), no trailing dot.
CREATE DOMAIN domain_name AS text CHECK (
  length(VALUE) <= 253
  AND VALUE ~ '^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$'
);

-- role_name (section 6.1): 1 to 64 characters of a-z 0-9 . _ -
CREATE DOMAIN role_name AS text CHECK (VALUE ~ '^[a-z0-9._-]{1,64}$');

-- audience_name (section 6.2): 1 to 64 characters of a-z 0-9 . -
CREATE DOMAIN audience_name AS text CHECK (VALUE ~ '^[a-z0-9.-]{1,64}$');

-- scope_text (section 6.3): 1 to 256 printable ASCII characters, no space.
CREATE DOMAIN scope_text AS text CHECK (length(VALUE) <= 256 AND VALUE ~ '^[!-~]+$');

-- owner_slug (section 6.5): [a-z0-9-]{1,32}
CREATE DOMAIN owner_slug AS text CHECK (VALUE ~ '^[a-z0-9-]{1,32}$');
