package linkkeys

import (
	"context"
	"os"
	"strings"
	"testing"
)

// TestLiveRP calls a real RP server. It needs LINKCHAIN_TEST_LINKKEYS=1 and
// LINKCHAIN_LINKKEYS_RUNTIME. It does not sign in.
func TestLiveRP(t *testing.T) {
	if os.Getenv("LINKCHAIN_TEST_LINKKEYS") != "1" {
		t.Skip("LINKCHAIN_TEST_LINKKEYS is not 1")
	}
	rt, err := LoadRuntime(os.Getenv("LINKCHAIN_LINKKEYS_RUNTIME"))
	if err != nil {
		t.Fatal(err)
	}
	c := &Client{RP: NewRpClient(rt.Transport()), RPDomain: rt.RPDomain}
	ctx := context.Background()
	url, p, err := c.Begin(ctx, Identity{Username: "myuser", Domain: rt.RPDomain}, "https://linkchain."+rt.RPDomain+"/login/callback")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(url, "/auth/authorize?") || !strings.Contains(url, "signed_request=") || p.State == "" {
		t.Fatalf("redirect = %s", url)
	}
	keys, err := c.DomainKeys(ctx, rt.RPDomain)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("browser base %s; %d pinned domain keys", p.APIBase, len(keys))
}
