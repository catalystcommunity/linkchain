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
)

// allow-domain on a new database runs the migrations and adds the domain to
// allowed_domains of the seed audience linkchain. A second run changes
// nothing; a second domain goes at the end and keeps the first.
func TestAllowDomain(t *testing.T) {
	dbURL := testenv.Database(t)
	file := writeURLFile(t, dbURL)
	var out bytes.Buffer
	if err := command([]string{"allow-domain", "--database-url-file", file, "--audience", "linkchain", "--domain", "example.local"}, &out, io.Discard); err != nil {
		t.Fatal(err)
	}
	if want := "added the domain example.local to the audience linkchain (allowed_domains: example.local)\n"; out.String() != want {
		t.Fatalf("printed %q, want %q", out.String(), want)
	}
	ctx := context.Background()
	db, err := store.Open(ctx, dbURL)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	a, err := db.GetAudience(ctx, "linkchain")
	if err != nil || !reflect.DeepEqual(a.AllowedDomains, []string{"example.local"}) {
		t.Fatalf("audience = %+v, %v, want allowed_domains [example.local]", a, err)
	}

	out.Reset()
	if err := command([]string{"allow-domain", "--database-url-file", file, "--audience", "linkchain", "--domain", "example.local"}, &out, io.Discard); err != nil {
		t.Fatal(err)
	}
	if want := "the audience linkchain already allows example.local; nothing changed\n"; out.String() != want {
		t.Fatalf("second run printed %q, want %q", out.String(), want)
	}
	again, err := db.GetAudience(ctx, "linkchain")
	if err != nil || !reflect.DeepEqual(again, a) {
		t.Fatalf("audience after a second run = %+v, %v, want %+v", again, err, a)
	}

	out.Reset()
	if err := command([]string{"allow-domain", "--database-url-file", file, "--audience", "linkchain", "--domain", "corp.example"}, &out, io.Discard); err != nil {
		t.Fatal(err)
	}
	if want := "added the domain corp.example to the audience linkchain (allowed_domains: example.local,corp.example)\n"; out.String() != want {
		t.Fatalf("second domain printed %q, want %q", out.String(), want)
	}
	if a, err = db.GetAudience(ctx, "linkchain"); err != nil || !reflect.DeepEqual(a.AllowedDomains, []string{"example.local", "corp.example"}) {
		t.Fatalf("audience = %+v, %v, want allowed_domains [example.local corp.example]", a, err)
	}
}

// allow-domain names an audience that does not exist, and changes nothing.
func TestAllowDomainUnknownAudience(t *testing.T) {
	dbURL := testenv.Database(t)
	file := writeURLFile(t, dbURL)
	var out bytes.Buffer
	err := command([]string{"allow-domain", "--database-url-file", file, "--audience", "nope", "--domain", "example.local"}, &out, io.Discard)
	if err == nil || err.Error() != "allow-domain: the audience nope does not exist" {
		t.Fatalf("err = %v, want the audience nope does not exist", err)
	}
	if out.Len() != 0 {
		t.Fatalf("printed %q, want nothing", out.String())
	}
	ctx := context.Background()
	db, err := store.Open(ctx, dbURL)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	auds, err := db.ListAudiences(ctx)
	if err != nil || len(auds) != 1 || auds[0].Name != "linkchain" || len(auds[0].AllowedDomains) != 0 {
		t.Fatalf("audiences = %+v, %v, want only linkchain with no domain", auds, err)
	}
}

// allow-domain refuses a domain that put-audience refuses before it reads
// the database URL, and each refusal names its reason.
func TestAllowDomainRefuses(t *testing.T) {
	// A good URL file of a database that does not answer: a domain check
	// that did not run would fail later, with a database error.
	file := writeURLFile(t, "postgres://linkchain@127.0.0.1:1/linkchain?sslmode=disable&connect_timeout=2")
	empty := writeURLFile(t, "  ")
	missing := filepath.Join(t.TempDir(), "nope")
	// A domain is at most 253 characters; this one has 254.
	long := strings.Repeat(strings.Repeat("a", 63)+".", 3) + strings.Repeat("b", 62)
	const grammar = " is not a domain (lowercase ASCII, no trailing dot)"
	for name, tc := range map[string]struct {
		args []string
		want string
	}{
		"upper case":       {[]string{"--database-url-file", file, "--audience", "linkchain", "--domain", "Example.local"}, `allow-domain: domain: "Example.local"` + grammar},
		"trailing dot":     {[]string{"--database-url-file", file, "--audience", "linkchain", "--domain", "example.local."}, `allow-domain: domain: "example.local."` + grammar},
		"an identity":      {[]string{"--database-url-file", file, "--audience", "linkchain", "--domain", "alice@example.local"}, `allow-domain: domain: "alice@example.local"` + grammar},
		"254 characters":   {[]string{"--database-url-file", file, "--audience", "linkchain", "--domain", long}, `allow-domain: domain: "` + long + `"` + grammar},
		"no domain":        {[]string{"--database-url-file", file, "--audience", "linkchain"}, "usage: linkchain allow-domain"},
		"no audience":      {[]string{"--database-url-file", file, "--domain", "example.local"}, "usage: linkchain allow-domain"},
		"no URL file":      {[]string{"--audience", "linkchain", "--domain", "example.local"}, "usage: linkchain allow-domain"},
		"extra argument":   {[]string{"--database-url-file", file, "--audience", "linkchain", "--domain", "example.local", "more"}, `allow-domain: unexpected argument "more"`},
		"missing URL file": {[]string{"--database-url-file", missing, "--audience", "linkchain", "--domain", "example.local"}, "allow-domain: database URL file: open " + missing},
		"empty URL file":   {[]string{"--database-url-file", empty, "--audience", "linkchain", "--domain", "example.local"}, "allow-domain: the database URL file " + empty + " is empty"},
	} {
		var out bytes.Buffer
		err := command(append([]string{"allow-domain"}, tc.args...), &out, io.Discard)
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: err = %v, want %q", name, err, tc.want)
		}
		if out.Len() != 0 {
			t.Errorf("%s: printed %q, want nothing", name, out.String())
		}
	}
}

// A database that does not answer is an error that names the database, and
// it does not show the password of the URL file.
func TestAllowDomainDatabaseError(t *testing.T) {
	file := writeURLFile(t, "postgres://linkchain:pw-7f3a@127.0.0.1:1/linkchain?sslmode=disable&connect_timeout=2")
	err := command([]string{"allow-domain", "--database-url-file", file, "--audience", "linkchain", "--domain", "example.local"}, io.Discard, io.Discard)
	if err == nil || !strings.HasPrefix(err.Error(), "allow-domain: database: ") {
		t.Fatalf("err = %v, want a database error", err)
	}
	if strings.Contains(err.Error(), "pw-7f3a") {
		t.Fatalf("the error has the password: %v", err)
	}
}
