package main

import (
	"context"
	"io"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/catalystcommunity/linkchain/internal/rpc"
)

func quietLog() *slog.Logger { return slog.New(slog.NewJSONHandler(io.Discard, nil)) }

// startServer serves the production handler on a real TCP listener until
// ctx ends. The returned channel gives the result of serve.
func startServer(t *testing.T, ctx context.Context) (string, <-chan error) {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- serve(ctx, l, quietLog()) }()
	return "http://" + l.Addr().String(), done
}

func request(t *testing.T, method, url string) (int, string) {
	t.Helper()
	req, err := http.NewRequest(method, url, nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("%s %s: %v", method, url, err)
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return resp.StatusCode, string(b)
}

func TestHealthz(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	base, _ := startServer(t, ctx)

	if code, body := request(t, http.MethodGet, base+"/healthz"); code != http.StatusOK || body != "ok" {
		t.Fatalf("GET /healthz: %d %q, want 200 \"ok\"", code, body)
	}
	if code, _ := request(t, http.MethodPost, base+"/healthz"); code != http.StatusMethodNotAllowed {
		t.Fatalf("POST /healthz: %d, want 405", code)
	}
	if code, _ := request(t, http.MethodGet, base+"/nothing"); code != http.StatusNotFound {
		t.Fatalf("GET /nothing: %d, want 404", code)
	}
}

func TestListenAddr(t *testing.T) {
	env := func(v string) func(string) string {
		return func(k string) string {
			if k == "LINKCHAIN_LISTEN" {
				return v
			}
			return ""
		}
	}
	if got := listenAddr(env("")); got != ":8080" {
		t.Fatalf("default: %q, want \":8080\"", got)
	}
	if got := listenAddr(env("127.0.0.1:9999")); got != "127.0.0.1:9999" {
		t.Fatalf("set: %q, want \"127.0.0.1:9999\"", got)
	}
}

// run listens on LINKCHAIN_LISTEN: an address that is in use is an error.
func TestRunUsesListenAddr(t *testing.T) {
	busy, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer busy.Close()
	getenv := func(k string) string {
		if k == "LINKCHAIN_LISTEN" {
			return busy.Addr().String()
		}
		return ""
	}
	err = run(context.Background(), getenv, quietLog())
	if err == nil || !strings.Contains(err.Error(), "address already in use") {
		t.Fatalf("run on a busy address: %v, want \"address already in use\"", err)
	}
}

// On SIGTERM the server stops cleanly: serve returns nil, and the port
// accepts no more connections.
func TestStopsOnSIGTERM(t *testing.T) {
	oldDelay, oldTimeout := rpc.DrainDelay, rpc.DrainTimeout
	rpc.DrainDelay, rpc.DrainTimeout = 50*time.Millisecond, 5*time.Second
	defer func() { rpc.DrainDelay, rpc.DrainTimeout = oldDelay, oldTimeout }()

	ctx, stop := signalContext()
	defer stop()
	base, done := startServer(t, ctx)
	if code, body := request(t, http.MethodGet, base+"/healthz"); code != http.StatusOK || body != "ok" {
		t.Fatalf("before SIGTERM: %d %q", code, body)
	}
	if err := syscall.Kill(syscall.Getpid(), syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("serve after SIGTERM: %v, want nil", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the server did not stop after SIGTERM")
	}
	if _, err := http.Get(base + "/healthz"); err == nil {
		t.Fatal("the server accepts requests after it stopped")
	}
}
