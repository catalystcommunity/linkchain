// Package testenv gives tests a disposable database and test signing keys.
// It is the port of Magi's internal/testenv.
package testenv

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/catalystcommunity/linkchain/internal/token"
	"github.com/jackc/pgx/v5"
)

// Database creates a uniquely named database and returns its URL. The
// database is dropped when the test ends. The test is skipped when
// LINKCHAIN_TEST_DATABASE_URL is not set.
func Database(t testing.TB) string {
	t.Helper()
	base := os.Getenv("LINKCHAIN_TEST_DATABASE_URL")
	if base == "" {
		t.Skip("LINKCHAIN_TEST_DATABASE_URL is not set")
	}
	ctx := context.Background()
	admin, err := pgx.Connect(ctx, base)
	if err != nil {
		t.Fatalf("connect test database: %v", err)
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

// Keys is a test signing key: a new ML-DSA-44 key, with its key file in
// Dir (a LINKCHAIN_KEYS_DIR).
type Keys struct {
	Signing *token.Key
	Dir     string
}

// NewKeys writes a new ML-DSA-44 key file in a temporary directory.
func NewKeys(t testing.TB) Keys {
	t.Helper()
	k, err := token.GenerateKey(token.MLDSA44)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err := token.WriteKeyFile(filepath.Join(dir, k.KID()+".json"), k); err != nil {
		t.Fatal(err)
	}
	return Keys{Signing: k, Dir: dir}
}

// Token issues a token of one hour for subject at the audience aud with
// scopes, as the issuer iss would. Its client_id is aud.
func (k Keys) Token(t testing.TB, iss, subject, aud string, scopes ...string) string {
	t.Helper()
	now := time.Now()
	tok, err := token.Issue(token.Claims{Iss: iss, Sub: subject, Aud: aud, ClientID: aud,
		Scope: strings.Join(scopes, " "), Iat: now.Unix(), Exp: now.Add(time.Hour).Unix()}, k.Signing)
	if err != nil {
		t.Fatal(err)
	}
	return tok
}
