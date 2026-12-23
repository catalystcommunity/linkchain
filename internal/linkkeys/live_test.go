package linkkeys

import (
	"context"
	"os"
	"strings"
	"testing"
)

// TestLiveRP calls a real RP server through the channel-bound transport of
// the SDK. It needs LINKCHAIN_TEST_LINKKEYS=1 and
// LINKCHAIN_LINKKEYS_RUNTIME. It does not sign in.
func TestLiveRP(t *testing.T) {
	if os.Getenv("LINKCHAIN_TEST_LINKKEYS") != "1" {
		t.Skip("LINKCHAIN_TEST_LINKKEYS is not 1")
	}
	rt, err := LoadRuntime(os.Getenv("LINKCHAIN_LINKKEYS_RUNTIME"))
	if err != nil {
		t.Fatal(err)
	}
	c, err := rt.Client()
	if err != nil {
		t.Fatal(err)
	}
	a, p, err := c.Begin(context.Background(), Identity{Username: "myuser", Domain: rt.RPDomain}, "https://linkchain."+rt.RPDomain+"/login/callback")
	if err != nil {
		t.Fatal(Why(err))
	}
	if !strings.HasSuffix(a.Action, "/auth/authorize") || a.Form.Get("signed_request") == "" || p.State == "" {
		t.Fatalf("authorize = %+v", a)
	}
	t.Logf("browser base %s; signed request of %d bytes", p.APIBase, len(a.Form.Get("signed_request")))
}
