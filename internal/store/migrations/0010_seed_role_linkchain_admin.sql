-- The role linkchain.admin gives linkchain:admin and linkchain:roles in the
-- audience linkchain.
INSERT INTO audience_role_scopes (audience, role, scope, granted_by, granted_ms)
SELECT 'linkchain', 'linkchain.admin', s, 'migration', (extract(epoch FROM clock_timestamp()) * 1000)::bigint
FROM unnest(ARRAY['linkchain:admin', 'linkchain:roles']) AS s;
