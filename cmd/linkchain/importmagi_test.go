package main

import (
	"bytes"
	"context"
	"io"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/catalystcommunity/linkchain/internal/store"
	"github.com/catalystcommunity/linkchain/internal/testenv"
	"github.com/jackc/pgx/v5"
)

// The tables of Magi's identity database that import-magi reads.
const magiSchema = `
CREATE TABLE identity_roles (subject text, role text, granted_by text, granted_ms bigint, PRIMARY KEY (subject, role));
CREATE TABLE identity_machines (subject text PRIMARY KEY, first_ms bigint, renewed_ms bigint, not_before_ms bigint DEFAULT 0);
-- Magi has more tables; import-magi copies none of them.
CREATE TABLE identity_sessions (sid text PRIMARY KEY, subject text);
INSERT INTO identity_sessions VALUES ('s1', '` + firstAdmin + `');
`

// fakeMagi makes a second test database with Magi's tables and rows
// (each row a list of SQL values), and gives the path of its URL file.
func fakeMagi(t *testing.T, roles, machines []string) (string, *pgx.Conn) {
	t.Helper()
	dbURL := testenv.Database(t)
	ctx := context.Background()
	conn, err := pgx.Connect(ctx, dbURL)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close(context.Background()) })
	if _, err := conn.Exec(ctx, magiSchema); err != nil {
		t.Fatal(err)
	}
	for _, r := range roles {
		if _, err := conn.Exec(ctx, `INSERT INTO identity_roles VALUES (`+r+`)`); err != nil {
			t.Fatal(err)
		}
	}
	for _, m := range machines {
		if _, err := conn.Exec(ctx, `INSERT INTO identity_machines VALUES (`+m+`)`); err != nil {
			t.Fatal(err)
		}
	}
	return writeURLFile(t, dbURL), conn
}

// The rows of Magi of the tests: roles of a person, a service, and a
// runner; two machines, inference:gpu stopped at 5000.
var (
	magiRoles = []string{
		`'` + firstAdmin + `', 'magi.admin', 'bootstrap', 1000`,
		`'service:release', 'svc.release', '` + firstAdmin + `', 2000`,
		`'service:release', 'magi.reader', 'magi:ops', 1500`,
		`'runner:r1', 'magi.runner', NULL, 3000`,
	}
	magiMachines = []string{
		`'runner:r1', 100, 200, 0`,
		`'inference:gpu', 150, 250, 5000`,
	}
)

// linkchainRows gives the import rows of linkchain: each role and each
// subject record.
func linkchainRows(t *testing.T, db *store.DB) (roles []store.RoleAssignment, subjects []store.Subject) {
	t.Helper()
	ctx := context.Background()
	for _, s := range []string{firstAdmin, "service:release", "runner:r1", "inference:gpu"} {
		rs, err := db.RolesOfSubject(ctx, s)
		if err != nil {
			t.Fatal(err)
		}
		roles = append(roles, rs...)
		if strings.HasPrefix(s, "user:") {
			continue
		}
		rec, err := db.GetSubject(ctx, s)
		if err == store.ErrNotFound {
			continue
		}
		if err != nil {
			t.Fatal(err)
		}
		subjects = append(subjects, rec)
	}
	return roles, subjects
}

// countRows gives the number of rows of a table of linkchain.
func countRows(t *testing.T, dbURL, table string) int {
	t.Helper()
	conn, err := pgx.Connect(context.Background(), dbURL)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close(context.Background())
	var n int
	if err := conn.QueryRow(context.Background(), `SELECT count(*) FROM `+table).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// import-magi copies the roles (granted_by with "magi:" when it is not a
// subject), a machine record for each machine with its stop, and a service
// record for each service with a role. It prints equal counts. A second
// run changes nothing and says so. Magi stays as it was.
func TestImportMagi(t *testing.T) {
	from, magi := fakeMagi(t, magiRoles, magiMachines)
	dbURL := testenv.Database(t)
	file := writeURLFile(t, dbURL)
	var out bytes.Buffer
	if err := command([]string{"import-magi", "--from-url-file", from, "--database-url-file", file}, &out, io.Discard); err != nil {
		t.Fatalf("import-magi: %v\n%s", err, out.String())
	}
	want := "identity_roles -> roles: read 4, written 4 (new 4)\n" +
		"identity_machines -> subjects (machine): read 2, written 2 (new 2)\n" +
		"service subjects of identity_roles -> subjects (service): read 1, written 1 (new 1)\n" +
		"imported: 7 new rows\n"
	if out.String() != want {
		t.Fatalf("printed\n%s\nwant\n%s", out.String(), want)
	}
	ctx := context.Background()
	db, err := store.Open(ctx, dbURL)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	roles, subjects := linkchainRows(t, db)
	stop := int64(5000)
	wantRoles := []store.RoleAssignment{
		{Subject: firstAdmin, Role: "magi.admin", GrantedBy: "magi:bootstrap", GrantedMs: 1000},
		{Subject: "service:release", Role: "magi.reader", GrantedBy: "magi:ops", GrantedMs: 1500},
		{Subject: "service:release", Role: "svc.release", GrantedBy: firstAdmin, GrantedMs: 2000},
		{Subject: "runner:r1", Role: "magi.runner", GrantedBy: "magi:", GrantedMs: 3000},
	}
	wantSubjects := []store.Subject{
		{Subject: "service:release", Class: store.ClassService, CreatedMs: 1500, CreatedBy: store.ImportedFromMagi},
		{Subject: "runner:r1", Class: store.ClassMachine, Renews: true, CreatedMs: 100, CreatedBy: store.ImportedFromMagi},
		{Subject: "inference:gpu", Class: store.ClassMachine, Renews: true, StoppedMs: &stop, CreatedMs: 150, CreatedBy: store.ImportedFromMagi},
	}
	if !reflect.DeepEqual(roles, wantRoles) {
		t.Fatalf("roles = %+v\nwant %+v", roles, wantRoles)
	}
	if !reflect.DeepEqual(subjects, wantSubjects) {
		t.Fatalf("subjects = %+v\nwant %+v", subjects, wantSubjects)
	}
	// No record for a person; no sessions or logins.
	if n := countRows(t, dbURL, "subjects"); n != 3 {
		t.Fatalf("linkchain has %d subject records, want 3", n)
	}
	for _, table := range []string{"sessions", "logins"} {
		if n := countRows(t, dbURL, table); n != 0 {
			t.Fatalf("linkchain has %d rows in %s, want none", n, table)
		}
	}

	// A second run changes nothing and says so.
	out.Reset()
	if err := command([]string{"import-magi", "--from-url-file", from, "--database-url-file", file}, &out, io.Discard); err != nil {
		t.Fatalf("second import-magi: %v\n%s", err, out.String())
	}
	want = "identity_roles -> roles: read 4, written 4 (new 0)\n" +
		"identity_machines -> subjects (machine): read 2, written 2 (new 0)\n" +
		"service subjects of identity_roles -> subjects (service): read 1, written 1 (new 0)\n" +
		"nothing changed: linkchain has each row of Magi already\n"
	if out.String() != want {
		t.Fatalf("second run printed\n%s\nwant\n%s", out.String(), want)
	}
	roles2, subjects2 := linkchainRows(t, db)
	if !reflect.DeepEqual(roles2, wantRoles) || !reflect.DeepEqual(subjects2, wantSubjects) {
		t.Fatalf("after a second run: roles %+v, subjects %+v", roles2, subjects2)
	}

	// Magi did not change.
	var n int
	if err := magi.QueryRow(ctx, `SELECT (SELECT count(*) FROM identity_roles) + (SELECT count(*) FROM identity_machines) + (SELECT count(*) FROM identity_sessions)`).Scan(&n); err != nil || n != 7 {
		t.Fatalf("Magi has %d rows (%v), want 7", n, err)
	}
}

// Without --database-url-file, import-magi writes to the database of
// LINKCHAIN_DATABASE_URL.
func TestImportMagiDatabaseURLFromEnvironment(t *testing.T) {
	from, _ := fakeMagi(t, magiRoles[:1], nil)
	dbURL := testenv.Database(t)
	var out bytes.Buffer
	if err := importMagi([]string{"--from-url-file", from}, &out, io.Discard, getenvOf(map[string]string{"LINKCHAIN_DATABASE_URL": dbURL})); err != nil {
		t.Fatalf("import-magi: %v", err)
	}
	if !strings.Contains(out.String(), "identity_roles -> roles: read 1, written 1 (new 1)\n") {
		t.Fatalf("printed %q", out.String())
	}
	if n := countRows(t, dbURL, "roles WHERE subject = '"+firstAdmin+"'"); n != 1 {
		t.Fatalf("linkchain has %d imported roles, want 1", n)
	}
}

// A role name or subject that linkchain does not accept refuses the whole
// import: the error lists each such row, and nothing is written.
func TestImportMagiRefusesBadRows(t *testing.T) {
	from, _ := fakeMagi(t, append([]string{
		`'runner:r1', 'Magi.Admin', 'x', 1`,
		`'runner:r1', 'magi admin', 'x', 1`,
		`'service:Release', 'svc.release', 'x', 1`,
	}, magiRoles...), append([]string{`'bridge:mail', 1, 1, 0`}, magiMachines...))
	dbURL := testenv.Database(t)
	file := writeURLFile(t, dbURL)
	var out bytes.Buffer
	err := command([]string{"import-magi", "--from-url-file", from, "--database-url-file", file}, &out, io.Discard)
	if err == nil {
		t.Fatalf("import-magi of bad rows passed:\n%s", out.String())
	}
	for _, want := range []string{
		"import-magi: linkchain does not accept 4 rows of Magi; nothing was written:",
		`identity_roles ("runner:r1", "Magi.Admin"): role: "Magi.Admin" is not a role name`,
		`identity_roles ("runner:r1", "magi admin"): role: "magi admin" is not a role name`,
		`identity_roles ("service:Release", "svc.release"): subject: "service:Release" is not a subject`,
		`identity_machines ("bridge:mail"): not runner:<name> or inference:<name>`,
	} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("the error has no %q:\n%v", want, err)
		}
	}
	if out.Len() != 0 {
		t.Errorf("printed %q, want nothing", out.String())
	}
	// Nothing was written: the database of linkchain was not even opened,
	// so a store opened now sees no imported row.
	db, err := store.Open(context.Background(), dbURL)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if roles, subjects := linkchainRows(t, db); len(roles) != 0 || len(subjects) != 0 {
		t.Fatalf("after a refused import: roles %+v, subjects %+v", roles, subjects)
	}
}

// A row that linkchain has already, and that differs from Magi (here a
// record of inference:gpu with no stop, where Magi has a stop), makes the
// counts unequal: the command fails, and the whole write rolls back.
func TestImportMagiCountsNotEqual(t *testing.T) {
	from, _ := fakeMagi(t, magiRoles, magiMachines)
	dbURL := testenv.Database(t)
	ctx := context.Background()
	db, err := store.Open(ctx, dbURL)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.PutSubject(ctx, store.Subject{Subject: "inference:gpu", Class: store.ClassMachine, Renews: true, CreatedMs: 1, CreatedBy: "user:x"}); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	err = command([]string{"import-magi", "--from-url-file", from, "--database-url-file", writeURLFile(t, dbURL)}, &out, io.Discard)
	if err == nil || !strings.Contains(err.Error(), "the counts read and written are not equal") || !strings.Contains(err.Error(), "rolled back") {
		t.Fatalf("err = %v, want unequal counts", err)
	}
	if !strings.Contains(out.String(), "identity_machines -> subjects (machine): read 2, written 1 (new 1)\n  not as read: inference:gpu\n") {
		t.Fatalf("printed\n%s", out.String())
	}
	roles, subjects := linkchainRows(t, db)
	if len(roles) != 0 || len(subjects) != 1 || subjects[0].CreatedBy != "user:x" || subjects[0].StoppedMs != nil {
		t.Fatalf("after the rollback: roles %+v, subjects %+v", roles, subjects)
	}
}

// import-magi checks its arguments, and a Magi database that does not
// answer is an error that does not show its password.
func TestImportMagiErrors(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "nope")
	file := writeURLFile(t, "postgres://linkchain@127.0.0.1:1/linkchain?sslmode=disable&connect_timeout=2")
	magi := writeURLFile(t, "postgres://magi:pw-7f3a@127.0.0.1:1/identity?sslmode=disable&connect_timeout=2")
	for name, tc := range map[string]struct {
		args []string
		env  map[string]string
		want string
	}{
		"no --from-url-file":    {[]string{"--database-url-file", file}, nil, "usage: linkchain import-magi --from-url-file FILE [--database-url-file FILE]"},
		"no linkchain database": {[]string{"--from-url-file", magi}, nil, "import-magi: give --database-url-file FILE, or set LINKCHAIN_DATABASE_URL"},
		"extra argument":        {[]string{"--from-url-file", magi, "--database-url-file", file, "more"}, nil, `import-magi: unexpected argument "more"`},
		"missing Magi URL file": {[]string{"--from-url-file", missing, "--database-url-file", file}, nil, "import-magi: Magi database URL file: open " + missing},
		"Magi does not answer":  {[]string{"--from-url-file", magi, "--database-url-file", file}, nil, "import-magi: Magi database: "},
	} {
		var out bytes.Buffer
		err := importMagi(tc.args, &out, io.Discard, getenvOf(tc.env))
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: err = %v, want %q", name, err, tc.want)
			continue
		}
		if strings.Contains(err.Error(), "pw-7f3a") {
			t.Errorf("%s: the error has the password: %v", name, err)
		}
		if out.Len() != 0 {
			t.Errorf("%s: printed %q", name, out.String())
		}
	}
}
