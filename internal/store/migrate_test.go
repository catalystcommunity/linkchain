package store

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"net/url"
	"os"
	"reflect"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// testURL makes a new empty database on the server of
// LINKCHAIN_TEST_DATABASE_URL and gives its URL. The database goes at the
// end of the test. The test skips without the variable.
func testURL(t *testing.T) string {
	t.Helper()
	base := os.Getenv("LINKCHAIN_TEST_DATABASE_URL")
	if base == "" {
		t.Skip("LINKCHAIN_TEST_DATABASE_URL is not set")
	}
	ctx := context.Background()
	admin, err := pgx.Connect(ctx, base)
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	b := make([]byte, 8)
	rand.Read(b)
	name := "linkchain_test_" + hex.EncodeToString(b)
	if _, err := admin.Exec(ctx, "CREATE DATABASE "+name); err != nil {
		admin.Close(ctx)
		t.Fatalf("create database: %v", err)
	}
	t.Cleanup(func() {
		admin.Exec(ctx, "DROP DATABASE IF EXISTS "+name+" WITH (FORCE)")
		admin.Close(ctx)
	})
	u, err := url.Parse(base)
	if err != nil {
		t.Fatal(err)
	}
	u.Path = "/" + name
	return u.String()
}

// testPool connects to a new empty database.
func testPool(t *testing.T) *pgxpool.Pool {
	t.Helper()
	pool, err := pgxpool.New(context.Background(), testURL(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	return pool
}

// testDB opens the store on a new database, with the migrations applied.
func testDB(t *testing.T) *DB {
	t.Helper()
	db, err := Open(context.Background(), testURL(t))
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	t.Cleanup(db.Close)
	return db
}

func allVersions(t *testing.T) []string {
	t.Helper()
	ms, err := loadMigrations(migrationFiles, "migrations")
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, m := range ms {
		out = append(out, m.version)
	}
	return out
}

// The embedded migrations load, in the order of their numbers, and the
// numbers have no gap.
func TestMigrationFiles(t *testing.T) {
	vs := allVersions(t)
	if len(vs) == 0 {
		t.Fatal("no migration files")
	}
	for i, v := range vs {
		want := fmt.Sprintf("%04d_", i+1)
		if !strings.HasPrefix(v, want) {
			t.Fatalf("migration %d is %q, want the prefix %q", i, v, want)
		}
	}
}

func TestLoadMigrationsRefusesBadFiles(t *testing.T) {
	cases := map[string]fstest.MapFS{
		"bad name":   {"m/1_x.sql": {Data: []byte("SELECT 1")}},
		"not sql":    {"m/0001_x.txt": {Data: []byte("SELECT 1")}},
		"same order": {"m/0001_a.sql": {Data: []byte("SELECT 1")}, "m/0001_b.sql": {Data: []byte("SELECT 1")}},
	}
	for name, fsys := range cases {
		if _, err := loadMigrations(fsys, "m"); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
	ms, err := loadMigrations(fstest.MapFS{
		"m/0002_b.sql": {Data: []byte("B")},
		"m/0001_a.sql": {Data: []byte("A")},
	}, "m")
	if err != nil {
		t.Fatal(err)
	}
	if len(ms) != 2 || ms[0].version != "0001_a" || ms[0].sql != "A" || ms[1].version != "0002_b" {
		t.Fatalf("migrations = %+v", ms)
	}
}

// snapshot gives the schema and the rows that migrations make: columns,
// constraints, indexes, domains, schema_migrations, and the seeded rows.
func snapshot(t *testing.T, pool *pgxpool.Pool) []string {
	t.Helper()
	ctx := context.Background()
	var out []string
	for _, q := range []string{
		`SELECT table_name || '.' || column_name || ' ' || data_type || ' ' || COALESCE(domain_name, '') || ' ' ||
		   is_nullable || ' ' || COALESCE(column_default, '')
		 FROM information_schema.columns WHERE table_schema = 'public' ORDER BY table_name, ordinal_position`,
		`SELECT conrelid::regclass::text || ' ' || conname || ' ' || pg_get_constraintdef(oid)
		 FROM pg_constraint WHERE connamespace = 'public'::regnamespace ORDER BY 1`,
		`SELECT indexdef FROM pg_indexes WHERE schemaname = 'public' ORDER BY indexname`,
		`SELECT version || ' ' || applied_ms FROM schema_migrations ORDER BY version`,
		`SELECT name || ' ' || alg || ' ' || max_ttl_ms || ' ' || owners::text || ' ' || created_ms || ' ' || created_by FROM audiences ORDER BY name`,
		`SELECT audience || ' ' || role || ' ' || scope || ' ' || granted_by || ' ' || granted_ms FROM audience_role_scopes ORDER BY 1`,
	} {
		rows, err := pool.Query(ctx, q)
		if err != nil {
			t.Fatalf("%s: %v", q, err)
		}
		lines, err := pgx.CollectRows(rows, pgx.RowTo[string])
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, lines...)
	}
	return out
}

// The first run applies every migration; a second run applies none and
// changes nothing.
func TestMigrateTwice(t *testing.T) {
	pool := testPool(t)
	ctx := context.Background()
	want := allVersions(t)

	applied, err := Migrate(ctx, pool)
	if err != nil {
		t.Fatalf("first run: %v", err)
	}
	if !reflect.DeepEqual(applied, want) {
		t.Fatalf("first run applied %v, want %v", applied, want)
	}
	before := snapshot(t, pool)
	for _, table := range []string{"subjects", "sessions", "logins", "roles", "audiences", "audience_roles", "audience_role_scopes", "owners", "schema_migrations"} {
		found := false
		for _, line := range before {
			if strings.HasPrefix(line, table+".") {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("no table %s after the migrations", table)
		}
	}

	applied, err = Migrate(ctx, pool)
	if err != nil {
		t.Fatalf("second run: %v", err)
	}
	if len(applied) != 0 {
		t.Fatalf("second run applied %v, want nothing", applied)
	}
	after := snapshot(t, pool)
	if !reflect.DeepEqual(before, after) {
		t.Fatalf("the second run changed the database:\nbefore:\n%s\nafter:\n%s",
			strings.Join(before, "\n"), strings.Join(after, "\n"))
	}
}

// Each file runs in its own transaction: a file that fails leaves no part
// of itself, and the files before it stay applied.
func TestMigrateFileInOwnTransaction(t *testing.T) {
	pool := testPool(t)
	ctx := context.Background()
	m := migrator{migrations: []migration{
		{version: "0001_a", sql: "CREATE TABLE a (x int)"},
		{version: "0002_b", sql: "CREATE TABLE b (x int); SELECT 1/0"},
	}}
	applied, err := m.run(ctx, pool)
	if err == nil {
		t.Fatal("no error from a failing migration")
	}
	if !reflect.DeepEqual(applied, []string{"0001_a"}) {
		t.Fatalf("applied %v, want [0001_a]", applied)
	}
	var a, b *string
	if err := pool.QueryRow(ctx, "SELECT to_regclass('a')::text, to_regclass('b')::text").Scan(&a, &b); err != nil {
		t.Fatal(err)
	}
	if a == nil || b != nil {
		t.Fatalf("table a = %v, table b = %v; want a and no b", a, b)
	}
	var versions []string
	rows, _ := pool.Query(ctx, "SELECT version FROM schema_migrations ORDER BY version")
	if versions, err = pgx.CollectRows(rows, pgx.RowTo[string]); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(versions, []string{"0001_a"}) {
		t.Fatalf("schema_migrations = %v", versions)
	}
}

// Two runners on one database: the first pauses after its pending check
// while the second tries the same upgrade. The second waits for the lock,
// then finds nothing pending; each migration is applied exactly once.
func TestMigrateConcurrentRunners(t *testing.T) {
	url := testURL(t)
	ctx := context.Background()
	ms, err := loadMigrations(migrationFiles, "migrations")
	if err != nil {
		t.Fatal(err)
	}
	newPool := func() *pgxpool.Pool {
		p, err := pgxpool.New(ctx, url)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(p.Close)
		return p
	}
	poolA, poolB, watch := newPool(), newPool(), newPool()

	paused, resume := make(chan struct{}), make(chan struct{})
	type result struct {
		applied []string
		err     error
	}
	doneA, doneB := make(chan result, 1), make(chan result, 1)
	go func() {
		applied, err := migrator{migrations: ms, afterPending: func() {
			close(paused)
			<-resume
		}}.run(ctx, poolA)
		doneA <- result{applied, err}
	}()
	select {
	case <-paused:
	case r := <-doneA:
		t.Fatalf("runner A ended before its pause: %v", r.err)
	case <-time.After(30 * time.Second):
		t.Fatal("runner A did not reach its pending check")
	}

	go func() {
		applied, err := migrator{migrations: ms}.run(ctx, poolB)
		doneB <- result{applied, err}
	}()
	// Runner B waits for the advisory lock while A holds it.
	deadline := time.Now().Add(30 * time.Second)
	for {
		var waiting int
		err := watch.QueryRow(ctx, `SELECT count(*) FROM pg_locks
		  WHERE locktype = 'advisory' AND NOT granted AND database = (SELECT oid FROM pg_database WHERE datname = current_database())`).Scan(&waiting)
		if err != nil {
			t.Fatal(err)
		}
		if waiting == 1 {
			break
		}
		select {
		case r := <-doneB:
			t.Fatalf("runner B ended while runner A held the lock: applied %v, err %v", r.applied, r.err)
		default:
		}
		if time.Now().After(deadline) {
			t.Fatal("runner B does not wait for the migration lock")
		}
		time.Sleep(20 * time.Millisecond)
	}

	close(resume)
	a, b := <-doneA, <-doneB
	if a.err != nil || b.err != nil {
		t.Fatalf("runner A: %v; runner B: %v", a.err, b.err)
	}
	if want := allVersions(t); !reflect.DeepEqual(a.applied, want) {
		t.Fatalf("runner A applied %v, want %v", a.applied, want)
	}
	if len(b.applied) != 0 {
		t.Fatalf("runner B applied %v, want nothing", b.applied)
	}
	var n, seeded int
	if err := watch.QueryRow(ctx, "SELECT count(*) FROM schema_migrations").Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != len(ms) {
		t.Fatalf("schema_migrations has %d rows, want %d", n, len(ms))
	}
	if err := watch.QueryRow(ctx, "SELECT count(*) FROM audiences WHERE name = 'linkchain'").Scan(&seeded); err != nil {
		t.Fatal(err)
	}
	if seeded != 1 {
		t.Fatalf("%d audiences linkchain, want 1", seeded)
	}
}

// A migration run whose context ends does not leave the lock behind: the
// next run gets it.
func TestMigrateReleasesLockOnError(t *testing.T) {
	pool := testPool(t)
	ctx := context.Background()
	m := migrator{migrations: []migration{{version: "0001_bad", sql: "SELECT 1/0"}}}
	if _, err := m.run(ctx, pool); err == nil {
		t.Fatal("no error")
	}
	done := make(chan error, 1)
	go func() {
		_, err := migrator{migrations: []migration{{version: "0001_ok", sql: "SELECT 1"}}}.run(ctx, pool)
		done <- err
	}()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(30 * time.Second):
		t.Fatal("the second run waits for a lock that the failed run kept")
	}
}

// The seed: the audience linkchain and the role map of linkchain.admin.
func TestSeed(t *testing.T) {
	db := testDB(t)
	ctx := context.Background()
	a, err := db.GetAudience(ctx, "linkchain")
	if err != nil {
		t.Fatal(err)
	}
	if a.Alg != "ML-DSA-44" || a.MaxTTLMs != 3600000 || len(a.Owners) != 0 || a.CreatedBy != "migration" ||
		len(a.AllowedDomains) != 0 || len(a.StrongScopes) != 0 || len(a.RedirectURIs) != 0 || a.PolicyRef != "" || a.CreatedMs <= 0 {
		t.Fatalf("audience linkchain = %+v", a)
	}
	rs, err := db.RoleScopes(ctx, "linkchain", "")
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, r := range rs {
		if r.GrantedBy != "migration" {
			t.Errorf("%+v: granted_by is not migration", r)
		}
		got = append(got, r.Role+" -> "+r.Scope)
	}
	want := []string{"linkchain.admin -> linkchain:admin", "linkchain.admin -> linkchain:roles"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("role map of linkchain = %v, want %v", got, want)
	}
}
