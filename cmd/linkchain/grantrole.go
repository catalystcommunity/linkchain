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
)

// bootstrapGrantor is the granted_by of a role that grant-role adds.
const bootstrapGrantor = "bootstrap"

// grantTimeout limits the whole grant-role or allow-domain: connect,
// migrations, and the change.
const grantTimeout = time.Minute

// grantRole adds one role row directly in the database, with granted_by
// "bootstrap": the first admin gets linkchain.admin this way, before any
// admin exists that could call set-subject-roles. It refuses a subject or
// a role name that is not of the grammars of sections 3.1 and 6.1 before
// it reads the database URL. The database URL comes from a file, never
// from the command line or the environment: it can have the password. The
// migrations run first, so it works on a new database too. A role that the
// subject already has stays as it is.
func grantRole(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("grant-role", flag.ContinueOnError)
	fs.SetOutput(stderr)
	urlFile := fs.String("database-url-file", "", "a file with the PostgreSQL URL of linkchain")
	subject := fs.String("subject", "", "the subject that gets the role, for example user:<uuid>@<domain>")
	role := fs.String("role", "", "the role, for example linkchain.admin")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		return fmt.Errorf("grant-role: unexpected argument %q", fs.Arg(0))
	}
	if *urlFile == "" || *subject == "" || *role == "" {
		return errors.New("usage: linkchain grant-role --database-url-file FILE --subject SUBJECT --role ROLE")
	}
	if err := server.CheckSubjectName(*subject); err != nil {
		return fmt.Errorf("grant-role: %w", err)
	}
	if err := server.CheckRoleName(*role); err != nil {
		return fmt.Errorf("grant-role: %w", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), grantTimeout)
	defer cancel()
	db, err := openURLFile(ctx, "grant-role", *urlFile)
	if err != nil {
		return err
	}
	defer db.Close()
	r, added, err := db.GrantRole(ctx, *subject, *role, bootstrapGrantor, time.Now().UnixMilli())
	if err != nil {
		return fmt.Errorf("grant-role: %w", err)
	}
	if !added {
		_, err = fmt.Fprintf(stdout, "%s already has the role %s (granted_by %s); nothing changed\n", r.Subject, r.Role, r.GrantedBy)
		return err
	}
	_, err = fmt.Fprintf(stdout, "granted the role %s to %s (granted_by %s)\n", r.Role, r.Subject, r.GrantedBy)
	return err
}

// openURLFile opens the database of the database URL file path for the
// command name, and applies the migrations, so a command works on a new
// database too. The URL comes from a file, never from the command line or
// the environment: it can have the password.
func openURLFile(ctx context.Context, name, path string) (*store.DB, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("%s: database URL file: %w", name, err)
	}
	dbURL := strings.TrimSpace(string(b))
	if dbURL == "" {
		return nil, fmt.Errorf("%s: the database URL file %s is empty", name, path)
	}
	// pgx leaves the password out of its errors.
	db, err := store.Open(ctx, dbURL)
	if err != nil {
		return nil, fmt.Errorf("%s: database: %w", name, err)
	}
	return db, nil
}
