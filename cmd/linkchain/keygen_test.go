package main

import (
	"bytes"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/catalystcommunity/linkchain/internal/token"
)

// keygen writes a key file of mode 600 that loads and signs, and prints its
// kid.
func TestKeygen(t *testing.T) {
	for _, alg := range []string{token.MLDSA44, token.EdDSA} {
		t.Run(alg, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "key.jwk")
			var out bytes.Buffer
			if err := command([]string{"keygen", "--alg", alg, "--out", path}, &out, io.Discard); err != nil {
				t.Fatal(err)
			}
			st, err := os.Stat(path)
			if err != nil {
				t.Fatal(err)
			}
			if st.Mode().Perm() != 0o600 {
				t.Fatalf("mode %o, want 600", st.Mode().Perm())
			}
			k, err := token.LoadKeyFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if k.Alg() != alg {
				t.Fatalf("alg %q, want %q", k.Alg(), alg)
			}
			if out.String() != k.KID()+"\n" {
				t.Fatalf("printed %q, want the kid %q", out.String(), k.KID()+"\n")
			}
			now := time.Now()
			tok, err := token.Issue(token.Claims{Iss: "https://l.example", Sub: "service:magi", Aud: "magi", ClientID: "magi",
				Iat: now.Unix(), Exp: now.Add(time.Hour).Unix()}, k)
			if err != nil {
				t.Fatal(err)
			}
			cfg := token.Config{Alg: alg, Issuer: "https://l.example", Audience: "magi", Keys: []*token.Key{k.Public()}}
			if _, err := token.Verify(tok, cfg); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestKeygenDoesNotReplace(t *testing.T) {
	path := filepath.Join(t.TempDir(), "key.jwk")
	if err := os.WriteFile(path, []byte("keep me\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	err := command([]string{"keygen", "--alg", token.EdDSA, "--out", path}, &out, io.Discard)
	if !errors.Is(err, fs.ErrExist) {
		t.Fatalf("keygen over a file: %v, want an error of an existing file", err)
	}
	if b, _ := os.ReadFile(path); string(b) != "keep me\n" {
		t.Fatalf("the file changed: %q", b)
	}
	if out.Len() != 0 {
		t.Fatalf("printed %q, want nothing", out.String())
	}
}

func TestKeygenRefuses(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "key.jwk")
	for name, args := range map[string][]string{
		"unknown alg": {"keygen", "--alg", "HS256", "--out", path},
		"no alg":      {"keygen", "--out", path},
		"no out":      {"keygen", "--alg", token.EdDSA},
		"extra arg":   {"keygen", "--alg", token.EdDSA, "--out", path, "more"},
		"unknown cmd": {"keygen2"},
	} {
		if err := command(args, io.Discard, io.Discard); err == nil {
			t.Errorf("%s: no error", name)
		}
		if _, err := os.Stat(path); !errors.Is(err, fs.ErrNotExist) {
			t.Fatalf("%s: a file was written (%v)", name, err)
		}
	}
}
