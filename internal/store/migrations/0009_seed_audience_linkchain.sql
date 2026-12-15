-- The audience linkchain: the audience of credentials (section 4.5) and of
-- the scopes linkchain:admin and linkchain:roles (section 7.2).
INSERT INTO audiences (name, alg, max_ttl_ms, allowed_domains, strong_scopes, owners, redirect_uris, policy_ref, created_ms, created_by)
VALUES ('linkchain', 'ML-DSA-44', 3600000, '{}', '{}', '{}', '{}', '',
  (extract(epoch FROM clock_timestamp()) * 1000)::bigint, 'migration');
