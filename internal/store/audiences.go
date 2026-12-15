package store

import (
	"context"
	"slices"

	"github.com/jackc/pgx/v5"
)

// Audience is a named system that gets tokens (section 6.2).
// RedirectURIs are the origins and reverse-DNS schemes of section 8.2.
type Audience struct {
	Name           string
	Alg            string
	MaxTTLMs       int64
	AllowedDomains []string
	StrongScopes   []string
	Owners         []string
	RedirectURIs   []string
	PolicyRef      string
	CreatedMs      int64
	CreatedBy      string
}

// The arrays are read as text[]: their element types are domains, which
// pgx does not know.
const audienceCols = `name, alg, max_ttl_ms, allowed_domains::text[], strong_scopes::text[],
  owners::text[], redirect_uris, policy_ref, created_ms, created_by`

func scanAudience(row pgx.Row) (Audience, error) {
	var a Audience
	err := row.Scan(&a.Name, &a.Alg, &a.MaxTTLMs, &a.AllowedDomains, &a.StrongScopes,
		&a.Owners, &a.RedirectURIs, &a.PolicyRef, &a.CreatedMs, &a.CreatedBy)
	return a, notFound(err)
}

// ListAudiences lists all audiences, by name.
func (db *DB) ListAudiences(ctx context.Context) ([]Audience, error) {
	rows, err := db.pool.Query(ctx, `SELECT `+audienceCols+` FROM audiences ORDER BY name`)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (Audience, error) { return scanAudience(r) })
}

// GetAudience gives the audience name.
func (db *DB) GetAudience(ctx context.Context, name string) (Audience, error) {
	return scanAudience(db.pool.QueryRow(ctx, `SELECT `+audienceCols+` FROM audiences WHERE name = $1`, name))
}

// PutAudience creates the audience a.Name, or replaces its fields. An
// audience that exists keeps its created_ms and created_by. It gives the
// audience as stored.
func (db *DB) PutAudience(ctx context.Context, a Audience) (Audience, error) {
	return scanAudience(db.pool.QueryRow(ctx, `INSERT INTO audiences (name, alg, max_ttl_ms, allowed_domains,
	  strong_scopes, owners, redirect_uris, policy_ref, created_ms, created_by)
	  VALUES ($1, $2, $3, $4::text[], $5::text[], $6::text[], $7::text[], $8, $9, $10)
	  ON CONFLICT (name) DO UPDATE SET alg = EXCLUDED.alg, max_ttl_ms = EXCLUDED.max_ttl_ms,
	    allowed_domains = EXCLUDED.allowed_domains, strong_scopes = EXCLUDED.strong_scopes,
	    owners = EXCLUDED.owners, redirect_uris = EXCLUDED.redirect_uris, policy_ref = EXCLUDED.policy_ref
	  RETURNING `+audienceCols,
		a.Name, a.Alg, a.MaxTTLMs, list(a.AllowedDomains), list(a.StrongScopes), list(a.Owners),
		list(a.RedirectURIs), a.PolicyRef, a.CreatedMs, a.CreatedBy))
}

// AddAllowedDomains adds each domain of domains that allowed_domains of
// audience does not have, at its end, in one transaction; the domains that
// it has stay as they are. With onlyWhenEmpty, it changes nothing when
// allowed_domains has a domain. It gives the audience as stored and the
// domains that it added, in order. An audience that does not exist gives
// ErrNotFound.
func (db *DB) AddAllowedDomains(ctx context.Context, audience string, domains []string, onlyWhenEmpty bool) (Audience, []string, error) {
	var out Audience
	var added []string
	err := pgx.BeginFunc(ctx, db.pool, func(tx pgx.Tx) error {
		// The lock keeps the row until the commit, so two callers never
		// both see the old list.
		a, err := scanAudience(tx.QueryRow(ctx, `SELECT `+audienceCols+` FROM audiences WHERE name = $1 FOR UPDATE`, audience))
		if err != nil {
			return err
		}
		out = a
		if onlyWhenEmpty && len(a.AllowedDomains) > 0 {
			return nil
		}
		for _, d := range domains {
			if !slices.Contains(a.AllowedDomains, d) && !slices.Contains(added, d) {
				added = append(added, d)
			}
		}
		if len(added) == 0 {
			return nil
		}
		out, err = scanAudience(tx.QueryRow(ctx, `UPDATE audiences SET allowed_domains = allowed_domains::text[] || $2::text[]
		  WHERE name = $1 RETURNING `+audienceCols, audience, added))
		return err
	})
	if err != nil {
		return Audience{}, nil, err
	}
	return out, added, nil
}

// SetOwnerSlug gives subject the owner slug slug (section 6.5), in place of
// any slug it had. A slug of another subject gives ErrConflict.
func (db *DB) SetOwnerSlug(ctx context.Context, subject, slug string) error {
	_, err := db.pool.Exec(ctx, `INSERT INTO owners (slug, subject) VALUES ($1, $2)
	  ON CONFLICT (subject) DO UPDATE SET slug = EXCLUDED.slug`, slug, subject)
	return conflict(err)
}

// OwnerSlug gives the owner slug of subject. A subject with no slug gives
// ErrNotFound.
func (db *DB) OwnerSlug(ctx context.Context, subject string) (string, error) {
	var slug string
	err := db.pool.QueryRow(ctx, `SELECT slug FROM owners WHERE subject = $1`, subject).Scan(&slug)
	return slug, notFound(err)
}
