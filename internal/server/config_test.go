package server_test

import (
	"strings"
	"testing"
	"time"

	lk "github.com/catalystcommunity/linkchain/internal/linkkeys"
	"github.com/catalystcommunity/linkchain/internal/server"
	"github.com/catalystcommunity/linkchain/internal/store"
	"github.com/catalystcommunity/linkchain/internal/token"
)

func TestNewChecksConfig(t *testing.T) {
	ml, err := token.GenerateKey(token.MLDSA44)
	if err != nil {
		t.Fatal(err)
	}
	bare, err := token.GenerateKey(token.EdDSA) // a key with no audience
	if err != nil {
		t.Fatal(err)
	}
	ed, err := token.GenerateKey(token.EdDSA)
	if err != nil {
		t.Fatal(err)
	}
	if ed, err = ed.ForAudience("nats"); err != nil {
		t.Fatal(err)
	}
	good := func() server.Config {
		return server.Config{DB: &store.DB{}, LinkKeys: &lk.Client{RPDomain: "example.local"}, PublicURL: public,
			Keys: []*token.Key{ml, ed}, SigningKIDs: map[string]string{token.MLDSA44: ml.KID(), "nats": ed.KID()},
			SessionIdle: 24 * time.Hour, SessionMax: 720 * time.Hour}
	}
	if _, err := server.New(good()); err != nil {
		t.Fatalf("good config: %v", err)
	}
	for name, tc := range map[string]struct {
		change func(*server.Config)
		want   string
	}{
		"http public URL":      {func(c *server.Config) { c.PublicURL = "http://linkchain.example.local" }, "is not an https origin"},
		"public URL with path": {func(c *server.Config) { c.PublicURL = public + "/auth" }, "is not an https origin"},
		"public URL off the RP domain": {func(c *server.Config) { c.PublicURL = "https://linkchain.example.org" },
			"is not on the RP domain example.local or a subdomain"},
		"public URL on a lookalike domain": {func(c *server.Config) { c.PublicURL = "https://notexample.local" },
			"is not on the RP domain example.local or a subdomain"},
		"no ML-DSA kid":       {func(c *server.Config) { delete(c.SigningKIDs, token.MLDSA44) }, "no active ML-DSA-44 key in the signing kids"},
		"unknown kid":         {func(c *server.Config) { c.SigningKIDs[token.MLDSA44] = "nope" }, `signing kid "nope" of ML-DSA-44 is not in the keys directory`},
		"EdDSA key as ML-DSA": {func(c *server.Config) { c.SigningKIDs[token.MLDSA44] = ed.KID() }, "of ML-DSA-44 is a EdDSA key, want ML-DSA-44"},
		"ML-DSA key of an EdDSA audience": {func(c *server.Config) { c.SigningKIDs["nats"] = ml.KID() },
			"of nats is a ML-DSA-44 key, want EdDSA"},
		"EdDSA key with no audience": {func(c *server.Config) { c.Keys = append(c.Keys, bare) },
			"server: EdDSA key " + bare.KID() + " has no audience (linkchain_aud)"},
		"EdDSA key of another audience": {func(c *server.Config) { c.SigningKIDs["third"] = ed.KID() },
			`of third is a key of the audience "nats"`},
		"public key only": {func(c *server.Config) { c.Keys = []*token.Key{ml.Public(), ed} }, "the key has no private part"},
		"no session idle": {func(c *server.Config) { c.SessionIdle = 0 }, "at least 1 second"},
		"no database":     {func(c *server.Config) { c.DB = nil }, "a database and a LinkKeys client are required"},
		"legacy keys with no end": {func(c *server.Config) {
			c.LegacyKeys = []server.LegacyKey{{Issuer: "magi", KID: "k1", PublicKey: make([]byte, 32)}}
		}, "legacy keys need the end of the legacy renewal (LINKCHAIN_LEGACY_UNTIL)"},
		"legacy key with no issuer": {func(c *server.Config) {
			c.LegacyKeys, c.LegacyUntil = []server.LegacyKey{{KID: "k1", PublicKey: make([]byte, 32)}}, time.Now()
		}, `legacy key "k1" needs an issuer, a kid, and an Ed25519 public key`},
	} {
		t.Run(name, func(t *testing.T) {
			c := good()
			tc.change(&c)
			if _, err := server.New(c); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want %q", err, tc.want)
			}
		})
	}
}

// A service that New gave has its signing keys; no service has none.
func TestKeysLoaded(t *testing.T) {
	ml, err := token.GenerateKey(token.MLDSA44)
	if err != nil {
		t.Fatal(err)
	}
	svc, err := server.New(server.Config{DB: &store.DB{}, LinkKeys: &lk.Client{RPDomain: "example.local"}, PublicURL: public,
		Keys: []*token.Key{ml}, SigningKIDs: map[string]string{token.MLDSA44: ml.KID()},
		SessionIdle: time.Hour, SessionMax: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	if !svc.KeysLoaded() {
		t.Fatal("KeysLoaded of a new service is false")
	}
	var none *server.Service
	if none.KeysLoaded() {
		t.Fatal("KeysLoaded of no service is true")
	}
}

func TestCheckNames(t *testing.T) {
	for _, s := range []string{"user:" + aliceID + "@example.local", "service:ops", "runner:a-1"} {
		if err := server.CheckSubjectName(s); err != nil {
			t.Errorf("CheckSubjectName(%q): %v", s, err)
		}
	}
	for _, s := range []string{"user:alice@example.local", "app:x", "Service:ops", ""} {
		if err := server.CheckSubjectName(s); err == nil || !strings.Contains(err.Error(), "subject: \""+s+"\" is not a subject") {
			t.Errorf("CheckSubjectName(%q) = %v, want \"is not a subject\"", s, err)
		}
	}
	for _, r := range []string{"linkchain.admin", "a_b-c.1"} {
		if err := server.CheckRoleName(r); err != nil {
			t.Errorf("CheckRoleName(%q): %v", r, err)
		}
	}
	for _, r := range []string{"Linkchain.Admin", "a b", "a:b", "", strings.Repeat("r", 65)} {
		if err := server.CheckRoleName(r); err == nil || !strings.Contains(err.Error(), "role: \""+r+"\" is not a role name") {
			t.Errorf("CheckRoleName(%q) = %v, want \"is not a role name\"", r, err)
		}
	}
	// A domain is at most 253 characters: labels of 63, 63, 63, and 61.
	long := strings.Repeat(strings.Repeat("a", 63)+".", 3) + strings.Repeat("b", 61)
	if len(long) != 253 {
		t.Fatalf("the long domain has %d characters, want 253", len(long))
	}
	for _, d := range []string{"example.local", "a", "xn--bcher-kva.example", long} {
		if err := server.CheckDomain(d); err != nil {
			t.Errorf("CheckDomain(%q): %v", d, err)
		}
	}
	for _, d := range []string{"Example.local", "example.local.", "-a.example", "a_b.example", "user@example.local", "", long + "b"} {
		if err := server.CheckDomain(d); err == nil || err.Error() != "domain: \""+d+"\" is not a domain (lowercase ASCII, no trailing dot)" {
			t.Errorf("CheckDomain(%q) = %v, want \"is not a domain\"", d, err)
		}
	}
}
