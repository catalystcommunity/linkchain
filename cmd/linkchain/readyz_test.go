package main

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/catalystcommunity/linkchain/internal/rpc"
	"github.com/catalystcommunity/linkchain/internal/testenv"
	"github.com/jackc/pgx/v5"
)

// pingFunc is a pinger.
type pingFunc func(context.Context) error

func (f pingFunc) Ping(ctx context.Context) error { return f(ctx) }

func loaded() bool    { return true }
func notLoaded() bool { return false }

// GET /readyz is 200 only when the database answers and the signing keys
// loaded; otherwise 503 with a short reason. /healthz stays 200.
func TestReadyz(t *testing.T) {
	ok := pingFunc(func(context.Context) error { return nil })
	down := pingFunc(func(context.Context) error { return errors.New("dial tcp 10.0.0.1:5432: connection refused") })
	for name, tc := range map[string]struct {
		ready func(context.Context) error
		code  int
		body  string
	}{
		"ready":              {readiness(ok, loaded), 200, "ready"},
		"database down":      {readiness(down, loaded), 503, "not ready: database does not answer"},
		"keys not loaded":    {readiness(ok, notLoaded), 503, "not ready: signing keys not loaded"},
		"no keys check":      {readiness(ok, nil), 503, "not ready: signing keys not loaded"},
		"no database":        {readiness(nil, loaded), 503, "not ready: no database"},
		"no readiness check": {nil, 503, "not ready: signing keys not loaded"},
	} {
		t.Run(name, func(t *testing.T) {
			hs := httptest.NewServer(newHandler(nil, tc.ready))
			defer hs.Close()
			code, body := request(t, http.MethodGet, hs.URL+"/readyz")
			if code != tc.code || body != tc.body {
				t.Fatalf("GET /readyz: %d %q, want %d %q", code, body, tc.code, tc.body)
			}
			if code, body := request(t, http.MethodGet, hs.URL+"/healthz"); code != 200 || body != "ok" {
				t.Fatalf("GET /healthz: %d %q, want 200 \"ok\"", code, body)
			}
			if code, _ := request(t, http.MethodPost, hs.URL+"/readyz"); code != http.StatusMethodNotAllowed {
				t.Fatalf("POST /readyz: %d, want 405", code)
			}
		})
	}
}

// The database ping of /readyz has a 2 s deadline: a database that does not
// answer gives 503 near 2 s after the request, also when the ping itself
// does not return.
func TestReadyzPingTimeout(t *testing.T) {
	for name, ping := range map[string]pingFunc{
		"ping that keeps its context": func(ctx context.Context) error {
			dl, ok := ctx.Deadline()
			if !ok || time.Until(dl) > readyTimeout || time.Until(dl) < readyTimeout-500*time.Millisecond {
				return errors.New("no deadline of 2 s")
			}
			<-ctx.Done()
			return ctx.Err()
		},
		"ping that never returns": func(context.Context) error { select {} },
	} {
		t.Run(name, func(t *testing.T) {
			hs := httptest.NewServer(newHandler(nil, readiness(ping, loaded)))
			defer hs.Close()
			start := time.Now()
			code, body := request(t, http.MethodGet, hs.URL+"/readyz")
			took := time.Since(start)
			if code != 503 || body != "not ready: database did not answer within 2s" {
				t.Fatalf("GET /readyz: %d %q, want 503 \"not ready: database did not answer within 2s\"", code, body)
			}
			if took < readyTimeout-100*time.Millisecond || took > readyTimeout+time.Second {
				t.Fatalf("GET /readyz took %s, want about %s", took, readyTimeout)
			}
		})
	}
}

// The server of cmd/linkchain: /readyz is 200 with its database, and 503
// when the database is gone; /healthz stays 200.
func TestRunReadyz(t *testing.T) {
	env := testConfig(t)
	dbURL := testenv.Database(t)
	env["LINKCHAIN_DATABASE_URL"] = dbURL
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
	code, body := 0, ""
	for range 100 {
		if code, body = request(t, http.MethodGet, base+"/readyz"); code == 200 {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if code != 200 || body != "ready" {
		t.Fatalf("GET /readyz with the database: %d %q, want 200 \"ready\"", code, body)
	}

	// Drop the database under the server.
	u, err := url.Parse(dbURL)
	if err != nil {
		t.Fatal(err)
	}
	admin, err := pgx.Connect(context.Background(), os.Getenv("LINKCHAIN_TEST_DATABASE_URL"))
	if err != nil {
		t.Fatal(err)
	}
	defer admin.Close(context.Background())
	if _, err := admin.Exec(context.Background(), "DROP DATABASE "+strings.TrimPrefix(u.Path, "/")+" WITH (FORCE)"); err != nil {
		t.Fatal(err)
	}
	if code, body := request(t, http.MethodGet, base+"/readyz"); code != 503 || body != "not ready: database does not answer" {
		t.Fatalf("GET /readyz without the database: %d %q, want 503 \"not ready: database does not answer\"", code, body)
	}
	if code, body := request(t, http.MethodGet, base+"/healthz"); code != 200 || body != "ok" {
		t.Fatalf("GET /healthz without the database: %d %q, want 200 \"ok\"", code, body)
	}
}
