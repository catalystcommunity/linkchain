// Package store keeps the state of linkchain in PostgreSQL: subjects,
// sessions, logins, roles, audiences, the role map, and owner slugs
// (docs/design.md sections 3.2, 6, and 8). Times are milliseconds since
// the Unix epoch.
package store

import (
	"context"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

// ErrNotFound means that no row matches, or that the row is not in the
// required state.
var ErrNotFound = errors.New("not found")

// ErrConflict means that the change would give a unique value (for example
// an owner slug) to a second row.
var ErrConflict = errors.New("conflict")

// DB is the store.
type DB struct{ pool *pgxpool.Pool }

// Open connects to the database at url and applies the migrations.
func Open(ctx context.Context, url string) (*DB, error) {
	pool, err := pgxpool.New(ctx, url)
	if err != nil {
		return nil, err
	}
	if _, err := Migrate(ctx, pool); err != nil {
		pool.Close()
		return nil, fmt.Errorf("migrate: %w", err)
	}
	return &DB{pool: pool}, nil
}

// Close closes the connections.
func (db *DB) Close() { db.pool.Close() }

// Ping checks that the database answers.
func (db *DB) Ping(ctx context.Context) error { return db.pool.Ping(ctx) }

// notFound changes pgx.ErrNoRows to ErrNotFound.
func notFound(err error) error {
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrNotFound
	}
	return err
}

// conflict changes a unique violation to ErrConflict.
func conflict(err error) error {
	var pe *pgconn.PgError
	if errors.As(err, &pe) && pe.Code == "23505" {
		return fmt.Errorf("%w: %s", ErrConflict, pe.Message)
	}
	return err
}

// list makes a nil slice empty. A nil slice goes to SQL as NULL; an empty
// list must stay an empty array.
func list(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}
