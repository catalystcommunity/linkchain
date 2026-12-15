package main

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	api "github.com/catalystcommunity/linkchain/api"
	"github.com/catalystcommunity/linkchain/internal/fakelk"
	"github.com/catalystcommunity/linkchain/internal/rpc"
	"github.com/catalystcommunity/linkchain/internal/testenv"
	"github.com/catalystcommunity/linkchain/internal/token"
)

const publicURL = "https://linkchain.example.local"

func getenvOf(env map[string]string) func(string) string {
	return func(k string) string { return env[k] }
}

// testConfig gives the required variables, with a key directory of one
// ML-DSA-44 key and a runtime file in temporary directories.
func testConfig(t *testing.T) map[string]string {
	t.Helper()
	keys := testenv.NewKeys(t)
	rt, err := json.Marshal(map[string]any{"rp_domain": "example.local", "tcp_address": "127.0.0.1:4987",
		"fingerprints": []string{strings.Repeat("ab", 32)}, "api_key": "the-api-key"})
	if err != nil {
		t.Fatal(err)
	}
	runtime := filepath.Join(t.TempDir(), "runtime.json")
	if err := os.WriteFile(runtime, rt, 0o600); err != nil {
		t.Fatal(err)
	}
	return map[string]string{
		"LINKCHAIN_PUBLIC_URL":       publicURL,
		"LINKCHAIN_DATABASE_URL":     "postgres://linkchain@127.0.0.1:1/linkchain?sslmode=disable",
		"LINKCHAIN_KEYS_DIR":         keys.Dir,
		"LINKCHAIN_SIGNING_KIDS":     "ML-DSA-44=" + keys.Signing.KID(),
		"LINKCHAIN_LINKKEYS_RUNTIME": runtime,
	}
}

func TestLoadConfigDefaults(t *testing.T) {
	env := testConfig(t)
	c, err := loadConfig(getenvOf(env))
	if err != nil {
		t.Fatal(err)
	}
	kid := strings.TrimPrefix(env["LINKCHAIN_SIGNING_KIDS"], "ML-DSA-44=")
	if c.listen != ":8080" || c.databaseURL != env["LINKCHAIN_DATABASE_URL"] || c.signin.PublicURL != publicURL ||
		len(c.signin.Keys) != 1 || c.signin.Keys[0].KID() != kid || c.signin.SigningKIDs[token.MLDSA44] != kid ||
		c.runtime.RPDomain != "example.local" || c.runtime.APIKey != "the-api-key" ||
		c.signin.SessionIdle != 24*time.Hour || c.signin.SessionMax != 720*time.Hour || len(c.signin.TrustedProxies) != 0 {
		t.Fatalf("config = %+v", c)
	}
}

func TestLoadConfigAllVariables(t *testing.T) {
	env := testConfig(t)
	ed, err := token.GenerateKey(token.EdDSA)
	if err != nil {
		t.Fatal(err)
	}
	if ed, err = ed.ForAudience("nats"); err != nil {
		t.Fatal(err)
	}
	if err := token.WriteKeyFile(filepath.Join(env["LINKCHAIN_KEYS_DIR"], "nats.json"), ed); err != nil {
		t.Fatal(err)
	}
	// A Kubernetes secret volume has directories and dot names; they are
	// not key files.
	if err := os.Mkdir(filepath.Join(env["LINKCHAIN_KEYS_DIR"], "..data"), 0o700); err != nil {
		t.Fatal(err)
	}
	env["LINKCHAIN_LISTEN"] = "127.0.0.1:9999"
	env["LINKCHAIN_SIGNING_KIDS"] += " , nats=" + ed.KID()
	env["LINKCHAIN_SESSION_IDLE"] = "2h"
	env["LINKCHAIN_SESSION_MAX"] = "48h"
	env["LINKCHAIN_TRUSTED_PROXIES"] = "10.0.0.0/8, 192.0.2.7,fd00::/8, ::ffff:198.51.100.1"
	c, err := loadConfig(getenvOf(env))
	if err != nil {
		t.Fatal(err)
	}
	wantProxies := []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8"), netip.MustParsePrefix("192.0.2.7/32"),
		netip.MustParsePrefix("fd00::/8"), netip.MustParsePrefix("198.51.100.1/32")}
	if c.listen != "127.0.0.1:9999" || len(c.signin.Keys) != 2 || c.signin.SigningKIDs["nats"] != ed.KID() || c.signin.Keys[1].Audience() != "nats" ||
		c.signin.SessionIdle != 2*time.Hour || c.signin.SessionMax != 48*time.Hour || !reflect.DeepEqual(c.signin.TrustedProxies, wantProxies) {
		t.Fatalf("config = %+v", c)
	}
}

func TestLoadConfigErrors(t *testing.T) {
	for name, tc := range map[string]struct {
		change func(env map[string]string)
		want   string
	}{
		"no public URL":   {func(env map[string]string) { delete(env, "LINKCHAIN_PUBLIC_URL") }, "LINKCHAIN_PUBLIC_URL is required"},
		"no database URL": {func(env map[string]string) { delete(env, "LINKCHAIN_DATABASE_URL") }, "LINKCHAIN_DATABASE_URL is required"},
		"no keys dir":     {func(env map[string]string) { delete(env, "LINKCHAIN_KEYS_DIR") }, "LINKCHAIN_KEYS_DIR is required"},
		"no signing kids": {func(env map[string]string) { delete(env, "LINKCHAIN_SIGNING_KIDS") }, "LINKCHAIN_SIGNING_KIDS is required"},
		"no runtime":      {func(env map[string]string) { delete(env, "LINKCHAIN_LINKKEYS_RUNTIME") }, "LINKCHAIN_LINKKEYS_RUNTIME is required"},
		"password in the database URL": {func(env map[string]string) {
			env["LINKCHAIN_DATABASE_URL"] = "postgres://linkchain:pw-7f3a@db/linkchain"
		}, "LINKCHAIN_DATABASE_URL has a password"},
		"password parameter in the database URL": {func(env map[string]string) {
			env["LINKCHAIN_DATABASE_URL"] = "postgres://linkchain@db/linkchain?password=pw-7f3a"
		}, "LINKCHAIN_DATABASE_URL has a password"},
		"password in a key=value string": {func(env map[string]string) {
			env["LINKCHAIN_DATABASE_URL"] = "host=db user=linkchain password=pw-7f3a"
		}, "LINKCHAIN_DATABASE_URL has a password"},
		"empty keys dir": {func(env map[string]string) { env["LINKCHAIN_KEYS_DIR"] = t.TempDir() }, "LINKCHAIN_KEYS_DIR: no key files"},
		"bad key file": {func(env map[string]string) {
			os.WriteFile(filepath.Join(env["LINKCHAIN_KEYS_DIR"], "bad.json"), []byte("{}"), 0o600)
		}, "bad.json: token: JWK: unsupported key"},
		"EdDSA key file with no audience": {func(env map[string]string) {
			// A good Ed25519 JWK with no linkchain_aud: only the audience
			// is missing.
			ed, err := token.GenerateKey(token.EdDSA)
			if err != nil {
				t.Fatal(err)
			}
			b, err := ed.MarshalJWK()
			if err != nil {
				t.Fatal(err)
			}
			os.WriteFile(filepath.Join(env["LINKCHAIN_KEYS_DIR"], "nats.json"), b, 0o600)
			env["LINKCHAIN_SIGNING_KIDS"] += ",nats=" + ed.KID()
		}, "nats.json: token: an EdDSA key file needs the member linkchain_aud"},
		"signing kids without ML-DSA": {func(env map[string]string) { env["LINKCHAIN_SIGNING_KIDS"] = "nats=abc" }, "LINKCHAIN_SIGNING_KIDS: no ML-DSA-44=<kid> entry"},
		"bad signing kids entry":      {func(env map[string]string) { env["LINKCHAIN_SIGNING_KIDS"] += ",nats" }, `LINKCHAIN_SIGNING_KIDS: entry "nats" is not NAME=KID`},
		"signing kids twice":          {func(env map[string]string) { env["LINKCHAIN_SIGNING_KIDS"] += ",ML-DSA-44=x" }, "LINKCHAIN_SIGNING_KIDS: ML-DSA-44 comes twice"},
		"bad runtime": {func(env map[string]string) {
			os.WriteFile(env["LINKCHAIN_LINKKEYS_RUNTIME"], []byte(`{"rp_domain":"example.local"}`), 0o600)
		}, "LINKCHAIN_LINKKEYS_RUNTIME: linkkeys runtime: tcp_address is required"},
		"bad session idle": {func(env map[string]string) { env["LINKCHAIN_SESSION_IDLE"] = "soon" }, `LINKCHAIN_SESSION_IDLE: "soon" is not a duration`},
		"bad session max":  {func(env map[string]string) { env["LINKCHAIN_SESSION_MAX"] = "0s" }, `LINKCHAIN_SESSION_MAX: "0s" is not a duration`},
		"bad proxy":        {func(env map[string]string) { env["LINKCHAIN_TRUSTED_PROXIES"] = "10.0.0.0/8,proxy" }, `LINKCHAIN_TRUSTED_PROXIES: "proxy" is not an address`},
	} {
		t.Run(name, func(t *testing.T) {
			env := testConfig(t)
			tc.change(env)
			_, err := loadConfig(getenvOf(env))
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want %q", err, tc.want)
			}
			if strings.Contains(err.Error(), "the-api-key") || strings.Contains(err.Error(), "pw-7f3a") {
				t.Fatalf("the error has a secret: %v", err)
			}
		})
	}
}

// The server of cmd/linkchain mounts the sign-in: begin-login, the start
// page, and who-am-i with a token of LINKCHAIN_PUBLIC_URL and the keys of
// LINKCHAIN_KEYS_DIR.
func TestRunServesSignIn(t *testing.T) {
	env := testConfig(t)
	env["LINKCHAIN_DATABASE_URL"] = testenv.Database(t)
	d := fakelk.New(t, "example.local")
	rt, err := json.Marshal(map[string]any{"rp_domain": d.Name, "tcp_address": d.Addr, "fingerprints": d.Pins, "api_key": d.APIKey})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(env["LINKCHAIN_LINKKEYS_RUNTIME"], rt, 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := loadConfig(getenvOf(env))
	if err != nil {
		t.Fatal(err)
	}
	oldDelay, oldTimeout := rpc.DrainDelay, rpc.DrainTimeout
	rpc.DrainDelay, rpc.DrainTimeout = 10*time.Millisecond, 5*time.Second
	defer func() { rpc.DrainDelay, rpc.DrainTimeout = oldDelay, oldTimeout }()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- runOn(ctx, l, cfg, quietLog()) }()
	defer func() {
		cancel()
		if err := <-done; err != nil {
			t.Errorf("runOn: %v", err)
		}
	}()
	base := "http://" + l.Addr().String()
	ready := false
	for range 100 {
		if code, _ := request(t, http.MethodGet, base+"/healthz"); code == 200 {
			ready = true
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if !ready {
		t.Fatal("the server did not start")
	}

	// The seeded audience linkchain is a client.
	tc := api.NewTokenClient(rpc.NewClient(base, nil))
	r, err := tc.BeginLogin(ctx, api.BeginLoginRequest{Client: "linkchain"})
	if err != nil || !strings.HasPrefix(r.Url, publicURL+"/login/start?t=lst_") {
		t.Fatalf("begin-login = %+v, %v", r, err)
	}
	if code, page := request(t, http.MethodGet, base+strings.TrimPrefix(r.Url, publicURL)); code != 200 || !strings.Contains(page, "Continue") {
		t.Fatalf("start page: %d %s", code, page)
	}
	if code, _ := request(t, http.MethodGet, base+"/login/callback?lk_state=x"); code != http.StatusConflict {
		t.Fatalf("callback route: %d", code)
	}
	keys, err := loadKeys(env["LINKCHAIN_KEYS_DIR"])
	if err != nil {
		t.Fatal(err)
	}
	tok := testenv.Keys{Signing: keys[0]}.Token(t, publicURL, "service:ops", "linkchain")
	who, err := api.NewTokenClient(rpc.NewClient(base, rpc.StaticToken(tok))).WhoAmI(ctx, api.WhoAmIRequest{})
	if err != nil || who.Subject != "service:ops" || who.Audience != "linkchain" {
		t.Fatalf("who-am-i = %+v, %v", who, err)
	}
	// The key routes are mounted: the ML-DSA-44 key of LINKCHAIN_KEYS_DIR,
	// public only.
	for _, path := range []string{"/.well-known/jwks.json", "/jwks/linkchain.json"} {
		code, body := request(t, http.MethodGet, base+path)
		if code != 200 || !strings.Contains(body, `"kid":"`+keys[0].KID()+`"`) || !strings.Contains(body, `"use":"sig"`) || strings.Contains(body, `"priv"`) {
			t.Fatalf("GET %s: %d %s", path, code, body)
		}
	}
	if code, _ := request(t, http.MethodGet, base+"/jwks/nope.json"); code != 404 {
		t.Fatalf("GET /jwks/nope.json: %d, want 404", code)
	}
	// A body over 64 KB is refused before decoding.
	resp, err := http.Post(base+"/rpc/TokenService/begin-login", "application/cbor", strings.NewReader(strings.Repeat("a", 65<<10)))
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusRequestEntityTooLarge || !strings.Contains(string(body), "request body larger than 65536 bytes") {
		t.Fatalf("body over 64 KB: %d %s", resp.StatusCode, body)
	}
}
