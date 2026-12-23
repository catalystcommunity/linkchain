package linkkeys_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	rpctransport "github.com/catalystcommunity/csilgen/transports/go"
	regularrp "github.com/catalystcommunity/linkkeys/sdks/regular-rp/go"
	api "github.com/catalystcommunity/linkkeys/sdks/regular-rp/go/generated"

	"github.com/catalystcommunity/linkchain/internal/fakelk"
	lk "github.com/catalystcommunity/linkchain/internal/linkkeys"
)

// signRequest calls Rp/sign-request through the SDK transport of rt.
func signRequest(t *testing.T, rt lk.Runtime) error {
	t.Helper()
	c, err := rt.Client()
	if err != nil {
		t.Fatal(err)
	}
	_, err = c.RP.SignRequest(context.Background(), api.RpSignRequest{CallbackUrl: "https://linkchain.example.local/cb", Nonce: "nonce-123456"})
	return err
}

// The transport of the runtime file talks to a server that answers the
// Handshake/bind frame: the first frame of the connection is the bind, the
// server proves the RP domain with its ML-DSA-65 key over the TLS
// exporter, and only then does the request go, with the API key.
func TestTransportBind(t *testing.T) {
	d := fakelk.New(t, "example.local")
	if err := signRequest(t, d.Runtime()); err != nil {
		t.Fatalf("sign-request: %v", err)
	}
	if d.Binds() != 1 || !slices.Equal(d.Calls(), []string{"Rp/sign-request"}) {
		t.Fatalf("binds %d, calls %v: want one bind, then the request", d.Binds(), d.Calls())
	}
	// Each call opens a new connection with its own bind.
	if err := signRequest(t, d.Runtime()); err != nil || d.Binds() != 2 {
		t.Fatalf("second call: %v, binds %d", err, d.Binds())
	}
}

// The fingerprints of the runtime file are the fp= set of the RP domain. A
// proof by a key that is not in the set is refused, and no request goes to
// the server.
func TestTransportRefusesKeyNotInFingerprints(t *testing.T) {
	d := fakelk.New(t, "example.local")
	rt := d.Runtime()
	rt.Fingerprints = []string{strings.Repeat("0", 64)}
	var be *regularrp.ChannelBindingError
	if err := signRequest(t, rt); !errors.As(err, &be) || !strings.Contains(err.Error(), "not in the pinned fingerprint set") {
		t.Fatalf("err = %v: want a refused binding", err)
	}
	if len(d.Calls()) != 0 {
		t.Fatalf("calls %v: the request went to a server that was not proven", d.Calls())
	}
}

// The runtime passes rp_domain as the domain that the server must prove: a
// server with a pinned key that proves another domain is refused.
func TestTransportRefusesOtherDomain(t *testing.T) {
	d := fakelk.New(t, "example.local")
	d.ProofDomain = "evil.example"
	var be *regularrp.ChannelBindingError
	if err := signRequest(t, d.Runtime()); !errors.As(err, &be) || !strings.Contains(err.Error(), "another domain") {
		t.Fatalf("err = %v: want a refused binding", err)
	}
	if len(d.Calls()) != 0 {
		t.Fatalf("calls %v: the request went to a server of another domain", d.Calls())
	}
	// The fp= values are compared without case.
	d.ProofDomain = ""
	rt := d.Runtime()
	rt.Fingerprints = []string{strings.ToUpper(rt.Fingerprints[0])}
	if err := signRequest(t, rt); err != nil {
		t.Fatalf("upper-case fingerprint: %v", err)
	}
}

// The API key goes in the envelope of the request after the bind. A wrong
// key gets the status unauthenticated of the server.
func TestTransportAPIKey(t *testing.T) {
	d := fakelk.New(t, "example.local")
	rt := d.Runtime()
	rt.APIKey = "wrong"
	var se *regularrp.ServerError
	if err := signRequest(t, rt); !errors.As(err, &se) || se.Status != rpctransport.StatusUnauthenticated.Code() {
		t.Fatalf("err = %v: want unauthenticated", err)
	}
	if d.Binds() != 1 {
		t.Fatalf("binds %d", d.Binds())
	}
}

// The runtime file: fingerprints are fp= values (64 hex characters).
func TestLoadRuntime(t *testing.T) {
	dir := t.TempDir()
	write := func(body string) string {
		p := filepath.Join(dir, "rt.json")
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	fp := strings.Repeat("ab", 32)
	rt, err := lk.LoadRuntime(write(`{"rp_domain":" Example.Local ","tcp_address":"rp.example.local","fingerprints":["` + fp + `"],"api_key":"k"}`))
	if err != nil || rt.RPDomain != "example.local" || rt.TCPAddress != "rp.example.local:4987" || !slices.Equal(rt.Fingerprints, []string{fp}) {
		t.Fatalf("runtime %+v, %v", rt, err)
	}
	for name, bad := range map[string]string{
		"short":   strings.Repeat("a", 63),
		"not hex": strings.Repeat("z", 64),
	} {
		_, err := lk.LoadRuntime(write(`{"rp_domain":"example.local","tcp_address":"rp:1","fingerprints":["` + bad + `"],"api_key":"secret-key"}`))
		if err == nil || !strings.Contains(err.Error(), "fp=") || strings.Contains(err.Error(), "secret-key") {
			t.Errorf("%s: err = %v", name, err)
		}
	}
	if _, err := lk.LoadRuntime(write(`{"rp_domain":"example.local","tcp_address":"rp:1","fingerprints":[],"api_key":"k"}`)); err == nil {
		t.Error("no fingerprints accepted")
	}
}
