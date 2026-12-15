-- The audiences (section 6.2), with the redirect_uris of section 8.2.
-- max_ttl_ms is at most 24 hours (section 4.5). policy_ref is empty in
-- slice 1.
CREATE TABLE audiences (
  name audience_name PRIMARY KEY,
  alg text NOT NULL CHECK (alg IN ('ML-DSA-44', 'EdDSA')),
  max_ttl_ms bigint NOT NULL CHECK (max_ttl_ms > 0 AND max_ttl_ms <= 86400000),
  allowed_domains domain_name[] NOT NULL DEFAULT '{}',
  strong_scopes scope_text[] NOT NULL DEFAULT '{}',
  owners subject_name[] NOT NULL DEFAULT '{}',
  redirect_uris text[] NOT NULL DEFAULT '{}',
  policy_ref text NOT NULL DEFAULT '',
  created_ms bigint NOT NULL,
  created_by text NOT NULL
);
