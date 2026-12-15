package store

import (
	"context"
	"embed"
	"fmt"
	"io/fs"
	"path"
	"regexp"
	"sort"
	"strings"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// The migrations: ordered SQL files with one change in each file (section
// 13). A file is never changed after a release; a change is a new file.
//
//go:embed migrations/*.sql
var migrationFiles embed.FS

// migrationLock is the key of the PostgreSQL advisory lock that all
// migration runners of a database take. It is "lcmigr" in ASCII.
const migrationLock int64 = 0x6c636d696772

// migrationName is the form of a migration file name: a 4-digit number,
// then a name. The number orders the files.
var migrationName = regexp.MustCompile(`^([0-9]{4})_[a-z0-9_]+\.sql$`)

type migration struct {
	version string // the file name without .sql, for example 0001_name_grammars
	sql     string
}

// loadMigrations reads the migration files of dir in fsys, in the order of
// their numbers. Two files with one number are an error.
func loadMigrations(fsys fs.FS, dir string) ([]migration, error) {
	entries, err := fs.ReadDir(fsys, dir)
	if err != nil {
		return nil, err
	}
	var out []migration
	seen := map[string]string{}
	for _, e := range entries {
		m := migrationName.FindStringSubmatch(e.Name())
		if m == nil || e.IsDir() {
			return nil, fmt.Errorf("migration file %q: the name is not NNNN_name.sql", e.Name())
		}
		if other, ok := seen[m[1]]; ok {
			return nil, fmt.Errorf("migration files %q and %q have the same number", other, e.Name())
		}
		seen[m[1]] = e.Name()
		b, err := fs.ReadFile(fsys, path.Join(dir, e.Name()))
		if err != nil {
			return nil, err
		}
		out = append(out, migration{version: strings.TrimSuffix(e.Name(), ".sql"), sql: string(b)})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].version < out[j].version })
	return out, nil
}

// migrator applies migrations. afterPending, when set, runs after the
// pending check and before the first migration; tests use it to pause a
// runner there.
type migrator struct {
	migrations   []migration
	afterPending func()
}

// Migrate applies the migrations that the database does not have yet, in
// order, each file in its own transaction, and records each one in
// schema_migrations. It gives the versions that it applied. A second run
// applies nothing.
func Migrate(ctx context.Context, pool *pgxpool.Pool) ([]string, error) {
	ms, err := loadMigrations(migrationFiles, "migrations")
	if err != nil {
		return nil, err
	}
	return migrator{migrations: ms}.run(ctx, pool)
}

func (m migrator) run(ctx context.Context, pool *pgxpool.Pool) ([]string, error) {
	pc, err := pool.Acquire(ctx)
	if err != nil {
		return nil, err
	}
	// The connection holds a session advisory lock. It leaves the pool and
	// closes at the end, so the lock never stays on a pooled connection,
	// also when the context ends while the lock is held.
	conn := pc.Hijack()
	defer conn.Close(context.Background())

	// One lock for all runners of this database, from the pending check
	// until the last migration commits: two runners never both find a
	// migration pending.
	if _, err := conn.Exec(ctx, "SELECT pg_advisory_lock($1)", migrationLock); err != nil {
		return nil, fmt.Errorf("migration lock: %w", err)
	}
	if _, err := conn.Exec(ctx, `CREATE TABLE IF NOT EXISTS schema_migrations (
	  version text PRIMARY KEY,
	  applied_ms bigint NOT NULL)`); err != nil {
		return nil, fmt.Errorf("create schema_migrations: %w", err)
	}
	rows, err := conn.Query(ctx, "SELECT version FROM schema_migrations")
	if err != nil {
		return nil, err
	}
	have, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return nil, err
	}
	done := map[string]bool{}
	for _, v := range have {
		done[v] = true
	}
	var pending []migration
	for _, mg := range m.migrations {
		if !done[mg.version] {
			pending = append(pending, mg)
		}
	}
	if m.afterPending != nil {
		m.afterPending()
	}

	var applied []string
	for _, mg := range pending {
		err := pgx.BeginFunc(ctx, conn, func(tx pgx.Tx) error {
			if _, err := tx.Exec(ctx, mg.sql); err != nil {
				return err
			}
			_, err := tx.Exec(ctx, `INSERT INTO schema_migrations (version, applied_ms)
			  VALUES ($1, (extract(epoch FROM clock_timestamp()) * 1000)::bigint)`, mg.version)
			return err
		})
		if err != nil {
			return applied, fmt.Errorf("migration %s: %w", mg.version, err)
		}
		applied = append(applied, mg.version)
	}
	if _, err := conn.Exec(ctx, "SELECT pg_advisory_unlock($1)", migrationLock); err != nil {
		return applied, fmt.Errorf("migration unlock: %w", err)
	}
	return applied, nil
}
