package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/catalystcommunity/linkchain/internal/server"
	"github.com/catalystcommunity/linkchain/internal/store"
	"github.com/jackc/pgx/v5"
)

// importTimeout limits the whole import-magi: the read of Magi, the
// migrations of linkchain, and the write.
const importTimeout = 5 * time.Minute

// magiGrantor is the prefix of a granted_by of Magi that is not a subject.
const magiGrantor = "magi:"

// magiData is what import-magi reads from Magi's identity database.
type magiData struct {
	roles    []store.RoleAssignment
	machines []magiMachine
}

// magiMachine is one row of identity_machines.
type magiMachine struct {
	subject     string
	firstMs     int64
	notBeforeMs int64
}

// importMagi copies Magi's roles and machines into linkchain
// (docs/design.md section 12.3, step 3). It reads identity_roles and
// identity_machines of Magi in one read-only transaction, and refuses all
// rows that linkchain does not accept, each one named, before it opens the
// database of linkchain. Then it writes in one transaction: each role row
// (granted_by as in Magi when it is a subject, else with the prefix
// "magi:"), a machine record for each machine (its not_before_ms as the
// stop time, section 5.6), and a service record for each service: subject
// that has a role. It copies no logins, sessions, grants, or credentials.
// A row that linkchain has already stays as it is, so a second run changes
// nothing. It prints the counts read and written of each table; when they
// are not equal, the write rolls back and the command fails. The database
// URL of linkchain comes from --database-url-file, else from
// LINKCHAIN_DATABASE_URL.
func importMagi(args []string, stdout, stderr io.Writer, getenv func(string) string) error {
	fs := flag.NewFlagSet("import-magi", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fromFile := fs.String("from-url-file", "", "a file with the PostgreSQL URL of Magi's identity database (read only)")
	urlFile := fs.String("database-url-file", "", "a file with the PostgreSQL URL of linkchain (default: LINKCHAIN_DATABASE_URL)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		return fmt.Errorf("import-magi: unexpected argument %q", fs.Arg(0))
	}
	if *fromFile == "" {
		return errors.New("usage: linkchain import-magi --from-url-file FILE [--database-url-file FILE]")
	}
	if *urlFile == "" && getenv("LINKCHAIN_DATABASE_URL") == "" {
		return errors.New("import-magi: give --database-url-file FILE, or set LINKCHAIN_DATABASE_URL")
	}
	fromURL, err := readURLFile("import-magi", "Magi database URL file", *fromFile)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), importTimeout)
	defer cancel()
	m, err := readMagi(ctx, fromURL)
	if err != nil {
		return fmt.Errorf("import-magi: Magi database: %w", err)
	}
	in, problems := magiImport(m, time.Now().UnixMilli())
	if len(problems) > 0 {
		return fmt.Errorf("import-magi: linkchain does not accept %d rows of Magi; nothing was written:\n  %s",
			len(problems), strings.Join(problems, "\n  "))
	}
	var db *store.DB
	if *urlFile != "" {
		db, err = openURLFile(ctx, "import-magi", *urlFile)
	} else if db, err = store.Open(ctx, getenv("LINKCHAIN_DATABASE_URL")); err != nil {
		err = fmt.Errorf("import-magi: database: %w", err)
	}
	if err != nil {
		return err
	}
	defer db.Close()
	res, err := db.ImportMagi(ctx, in)
	if err != nil && !errors.Is(err, store.ErrImportCounts) {
		return fmt.Errorf("import-magi: %w", err)
	}
	for _, t := range []struct {
		name string
		c    store.ImportCount
	}{
		{"identity_roles -> roles", res.Roles},
		{"identity_machines -> subjects (machine)", res.Machines},
		{"service subjects of identity_roles -> subjects (service)", res.Services},
	} {
		fmt.Fprintf(stdout, "%s: read %d, written %d (new %d)\n", t.name, t.c.Read, t.c.Written, t.c.Added)
		for _, name := range t.c.Mismatched {
			fmt.Fprintf(stdout, "  not as read: %s\n", name)
		}
	}
	if err != nil {
		return errors.New("import-magi: the counts read and written are not equal (a row that linkchain has already differs from Magi); rolled back, nothing was written")
	}
	if !res.Changed() {
		_, err = fmt.Fprintln(stdout, "nothing changed: linkchain has each row of Magi already")
		return err
	}
	_, err = fmt.Fprintf(stdout, "imported: %d new rows\n", res.Roles.Added+res.Machines.Added+res.Services.Added)
	return err
}

// readURLFile reads the database URL of the file path, for the command
// name. what names the file in errors.
func readURLFile(name, what, path string) (string, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return "", fmt.Errorf("%s: %s: %w", name, what, err)
	}
	u := strings.TrimSpace(string(b))
	if u == "" {
		return "", fmt.Errorf("%s: the %s %s is empty", name, what, path)
	}
	return u, nil
}

// readMagi reads identity_roles and identity_machines of Magi in one
// read-only transaction, so both come from one snapshot and nothing in
// Magi changes. pgx leaves the password out of its errors.
func readMagi(ctx context.Context, url string) (magiData, error) {
	var m magiData
	conn, err := pgx.Connect(ctx, url)
	if err != nil {
		return m, err
	}
	defer conn.Close(context.Background())
	tx, err := conn.Begin(ctx)
	if err != nil {
		return m, err
	}
	defer tx.Rollback(context.Background())
	if _, err := tx.Exec(ctx, `SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY`); err != nil {
		return m, err
	}
	rows, err := tx.Query(ctx, `SELECT subject, role, COALESCE(granted_by, ''), COALESCE(granted_ms, 0)
	  FROM identity_roles ORDER BY subject, role`)
	if err != nil {
		return m, fmt.Errorf("identity_roles: %w", err)
	}
	m.roles, err = pgx.CollectRows(rows, func(r pgx.CollectableRow) (store.RoleAssignment, error) {
		var a store.RoleAssignment
		err := r.Scan(&a.Subject, &a.Role, &a.GrantedBy, &a.GrantedMs)
		return a, err
	})
	if err != nil {
		return m, fmt.Errorf("identity_roles: %w", err)
	}
	rows, err = tx.Query(ctx, `SELECT subject, COALESCE(first_ms, 0), COALESCE(not_before_ms, 0)
	  FROM identity_machines ORDER BY subject`)
	if err != nil {
		return m, fmt.Errorf("identity_machines: %w", err)
	}
	m.machines, err = pgx.CollectRows(rows, func(r pgx.CollectableRow) (magiMachine, error) {
		var x magiMachine
		err := r.Scan(&x.subject, &x.firstMs, &x.notBeforeMs)
		return x, err
	})
	if err != nil {
		return m, fmt.Errorf("identity_machines: %w", err)
	}
	return m, tx.Commit(ctx)
}

// magiImport turns the rows of Magi into the rows of linkchain, and lists
// each row that linkchain does not accept: a role name or subject that is
// not of the grammars of sections 6.1 and 3.1, and a machine that is not
// runner:<name> or inference:<name>.
func magiImport(m magiData, nowMs int64) (store.MagiImport, []string) {
	var in store.MagiImport
	var problems []string
	services := map[string]int{} // subject -> index in in.Services
	for _, r := range m.roles {
		row := fmt.Sprintf("identity_roles (%q, %q)", r.Subject, r.Role)
		bad := false
		if err := server.CheckRoleName(r.Role); err != nil {
			problems = append(problems, row+": "+err.Error())
			bad = true
		}
		if err := server.CheckSubjectName(r.Subject); err != nil {
			problems = append(problems, row+": "+err.Error())
			bad = true
		}
		if bad {
			continue
		}
		if server.CheckSubjectName(r.GrantedBy) != nil && !strings.HasPrefix(r.GrantedBy, magiGrantor) {
			r.GrantedBy = magiGrantor + r.GrantedBy
		}
		in.Roles = append(in.Roles, r)
		if strings.HasPrefix(r.Subject, "service:") {
			if i, ok := services[r.Subject]; ok {
				in.Services[i].CreatedMs = min(in.Services[i].CreatedMs, r.GrantedMs)
				continue
			}
			services[r.Subject] = len(in.Services)
			in.Services = append(in.Services, store.Subject{Subject: r.Subject, Class: store.ClassService,
				CreatedMs: r.GrantedMs, CreatedBy: store.ImportedFromMagi})
		}
	}
	for _, x := range m.machines {
		kind, _, _ := strings.Cut(x.subject, ":")
		if (kind != "runner" && kind != "inference") || server.CheckSubjectName(x.subject) != nil {
			problems = append(problems, fmt.Sprintf("identity_machines (%q): not runner:<name> or inference:<name> (a name of [a-z0-9-]{1,64})", x.subject))
			continue
		}
		s := store.Subject{Subject: x.subject, Class: store.ClassMachine, Renews: true, CreatedMs: x.firstMs, CreatedBy: store.ImportedFromMagi}
		if s.CreatedMs <= 0 {
			s.CreatedMs = nowMs
		}
		if x.notBeforeMs > 0 {
			stop := x.notBeforeMs
			s.StoppedMs = &stop
		}
		in.Machines = append(in.Machines, s)
	}
	return in, problems
}
