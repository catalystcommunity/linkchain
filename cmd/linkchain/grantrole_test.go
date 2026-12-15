package main

import (
	"bytes"
	"context"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/catalystcommunity/linkchain/internal/store"
	"github.com/catalystcommunity/linkchain/internal/testenv"
)

const firstAdmin = "user:0190d2c1-0000-7000-8000-00000000a11c@example.local"

// writeURLFile writes a database URL file and gives its path.
func writeURLFile(t *testing.T, dbURL string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "database-url")
	if err := os.WriteFile(path, []byte(dbURL+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// grant-role on a new database runs the migrations and adds one role row
// with granted_by "bootstrap": the subject gets the scopes of
// linkchain.admin in the audience linkchain. A second run changes nothing.
func TestGrantRole(t *testing.T) {
	dbURL := testenv.Database(t)
	file := writeURLFile(t, dbURL)
	before := time.Now().UnixMilli()
	var out bytes.Buffer
	if err := command([]string{"grant-role", "--database-url-file", file, "--subject", firstAdmin, "--role", "linkchain.admin"}, &out, io.Discard); err != nil {
		t.Fatal(err)
	}
	after := time.Now().UnixMilli()
	if want := "granted the role linkchain.admin to " + firstAdmin + " (granted_by bootstrap)\n"; out.String() != want {
		t.Fatalf("printed %q, want %q", out.String(), want)
	}
	ctx := context.Background()
	db, err := store.Open(ctx, dbURL)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	rs, err := db.RolesOfSubject(ctx, firstAdmin)
	if err != nil {
		t.Fatal(err)
	}
	if len(rs) != 1 || rs[0].Role != "linkchain.admin" || rs[0].GrantedBy != "bootstrap" || rs[0].GrantedMs < before || rs[0].GrantedMs > after {
		t.Fatalf("roles = %+v, want one linkchain.admin row granted by bootstrap between %d and %d", rs, before, after)
	}
	scopes, err := db.ScopesFor(ctx, firstAdmin, "linkchain")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(scopes, " ") != "linkchain:admin linkchain:roles" {
		t.Fatalf("scopes in linkchain = %v, want linkchain:admin linkchain:roles", scopes)
	}

	out.Reset()
	if err := command([]string{"grant-role", "--database-url-file", file, "--subject", firstAdmin, "--role", "linkchain.admin"}, &out, io.Discard); err != nil {
		t.Fatal(err)
	}
	if want := firstAdmin + " already has the role linkchain.admin (granted_by bootstrap); nothing changed\n"; out.String() != want {
		t.Fatalf("second run printed %q, want %q", out.String(), want)
	}
	again, err := db.RolesOfSubject(ctx, firstAdmin)
	if err != nil || len(again) != 1 || again[0] != rs[0] {
		t.Fatalf("roles after a second run = %+v, %v, want %+v", again, err, rs)
	}
}

// grant-role refuses a bad subject or role name before it reads the
// database URL, and each refusal names its reason.
func TestGrantRoleRefuses(t *testing.T) {
	// A good URL file of a database that does not answer: a name check
	// that did not run would fail later, with a database error.
	file := writeURLFile(t, "postgres://linkchain@127.0.0.1:1/linkchain?sslmode=disable&connect_timeout=2")
	empty := writeURLFile(t, "  ")
	missing := filepath.Join(t.TempDir(), "nope")
	for name, tc := range map[string]struct {
		args []string
		want string
	}{
		"bad subject":      {[]string{"--database-url-file", file, "--subject", "user:alice@example.local", "--role", "linkchain.admin"}, `grant-role: subject: "user:alice@example.local" is not a subject`},
		"reserved kind":    {[]string{"--database-url-file", file, "--subject", "app:magi", "--role", "linkchain.admin"}, `grant-role: subject: "app:magi" is not a subject`},
		"bad role":         {[]string{"--database-url-file", file, "--subject", firstAdmin, "--role", "Linkchain.Admin"}, `grant-role: role: "Linkchain.Admin" is not a role name`},
		"role with space":  {[]string{"--database-url-file", file, "--subject", firstAdmin, "--role", "linkchain admin"}, `grant-role: role: "linkchain admin" is not a role name`},
		"no subject":       {[]string{"--database-url-file", file, "--role", "linkchain.admin"}, "usage: linkchain grant-role"},
		"no role":          {[]string{"--database-url-file", file, "--subject", firstAdmin}, "usage: linkchain grant-role"},
		"no URL file":      {[]string{"--subject", firstAdmin, "--role", "linkchain.admin"}, "usage: linkchain grant-role"},
		"extra argument":   {[]string{"--database-url-file", file, "--subject", firstAdmin, "--role", "linkchain.admin", "more"}, `grant-role: unexpected argument "more"`},
		"missing URL file": {[]string{"--database-url-file", missing, "--subject", firstAdmin, "--role", "linkchain.admin"}, "grant-role: database URL file: open " + missing},
		"empty URL file":   {[]string{"--database-url-file", empty, "--subject", firstAdmin, "--role", "linkchain.admin"}, "grant-role: the database URL file " + empty + " is empty"},
	} {
		var out bytes.Buffer
		err := command(append([]string{"grant-role"}, tc.args...), &out, io.Discard)
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: err = %v, want %q", name, err, tc.want)
		}
		if out.Len() != 0 {
			t.Errorf("%s: printed %q, want nothing", name, out.String())
		}
	}
	err := command([]string{"grant-role", "--database-url-file", missing, "--subject", firstAdmin, "--role", "linkchain.admin"}, io.Discard, io.Discard)
	if !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("missing URL file: %v, want an error of a missing file", err)
	}
}

// A database that does not answer is an error that names the database, and
// it does not show the password of the URL file.
func TestGrantRoleDatabaseError(t *testing.T) {
	file := writeURLFile(t, "postgres://linkchain:pw-7f3a@127.0.0.1:1/linkchain?sslmode=disable&connect_timeout=2")
	err := command([]string{"grant-role", "--database-url-file", file, "--subject", firstAdmin, "--role", "linkchain.admin"}, io.Discard, io.Discard)
	if err == nil || !strings.HasPrefix(err.Error(), "grant-role: database: ") {
		t.Fatalf("err = %v, want a database error", err)
	}
	if strings.Contains(err.Error(), "pw-7f3a") {
		t.Fatalf("the error has the password: %v", err)
	}
}
