package rpc

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

// testPrincipal and testVerifier stand in for the token verifier of a later
// task.
type testPrincipal struct{ subject, token string }

func (p testPrincipal) Subject() string { return p.subject }
func (p testPrincipal) Token() string   { return p.token }

type testVerifier map[string]string // token -> subject

func (v testVerifier) Verify(token string) (Principal, error) {
	sub, ok := v[token]
	if !ok {
		return nil, errors.New("token invalid")
	}
	return testPrincipal{subject: sub, token: token}, nil
}

// nilVerifier accepts each token but gives no caller.
type nilVerifier struct{}

func (nilVerifier) Verify(string) (Principal, error) { return nil, nil }

func TestRoundTrip(t *testing.T) {
	tok := "tok-a"
	s := &Server{Verifier: testVerifier{tok: "user:a@x"}}
	s.Register("EchoService", map[string]func(context.Context, []byte) ([]byte, error){
		"echo": func(ctx context.Context, b []byte) ([]byte, error) {
			p, err := Caller(ctx)
			if err != nil {
				return nil, err
			}
			return append([]byte(p.Subject()+":"), b...), nil
		},
		"fail": func(ctx context.Context, b []byte) ([]byte, error) { return nil, NotFound("no %s", "thing") },
	})
	srv := httptest.NewServer(Mux(s, nil))
	defer srv.Close()
	c := NewClient(srv.URL, StaticToken(tok))
	out, err := c.Call(context.Background(), "EchoService", "echo", []byte("hi"))
	if err != nil || string(out) != "user:a@x:hi" {
		t.Fatalf("echo: %q %v", out, err)
	}
	if _, err := c.Call(context.Background(), "EchoService", "fail", nil); CodeOf(err) != 404 {
		t.Fatalf("fail: %v", err)
	}
	if _, err := NewClient(srv.URL, nil).Call(context.Background(), "EchoService", "echo", nil); CodeOf(err) != 401 {
		t.Fatalf("anon: %v", err)
	}
	if _, err := c.Call(context.Background(), "EchoService", "nope", nil); CodeOf(err) != 404 {
		t.Fatalf("unknown: %v", err)
	}
}

// The server refuses a call when the verifier refuses the token, when no
// verifier is configured, and when the verifier gives no caller. The
// operation does not run.
func TestAuthenticateRefuses(t *testing.T) {
	cases := []struct {
		name     string
		verifier Verifier
		token    string
		want     string
	}{
		{"bad token", testVerifier{"good": "service:magi"}, "bad", "token invalid"},
		{"no verifier", nil, "good", "authentication is not configured"},
		{"no caller", nilVerifier{}, "good", "the verifier gave no caller"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ran := false
			s := &Server{Verifier: tc.verifier}
			s.Register("EchoService", map[string]Op{
				"echo": func(ctx context.Context, b []byte) ([]byte, error) { ran = true; return b, nil },
			})
			srv := httptest.NewServer(Mux(s, nil))
			defer srv.Close()
			_, err := NewClient(srv.URL, StaticToken(tc.token)).Call(context.Background(), "EchoService", "echo", nil)
			if CodeOf(err) != 401 || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("got %v, want 401 with %q", err, tc.want)
			}
			if ran {
				t.Fatal("the operation ran for a refused call")
			}
		})
	}
}

// An operation that is in Anonymous runs with no token, and it has no
// caller.
func TestAnonymousOperation(t *testing.T) {
	s := &Server{Anonymous: map[string]bool{"EchoService/open": true}}
	s.Register("EchoService", map[string]Op{
		"open": func(ctx context.Context, b []byte) ([]byte, error) {
			if _, err := Caller(ctx); CodeOf(err) != 401 || !strings.Contains(err.Error(), "no caller") {
				return nil, Invalid("caller: %v", err)
			}
			return []byte("open"), nil
		},
	})
	srv := httptest.NewServer(Mux(s, nil))
	defer srv.Close()
	out, err := NewClient(srv.URL, nil).Call(context.Background(), "EchoService", "open", nil)
	if err != nil || string(out) != "open" {
		t.Fatalf("open: %q %v", out, err)
	}
}

// Forward sends the token of the caller to the next service.
func TestForwardSendsCallerToken(t *testing.T) {
	next := &Server{Verifier: testVerifier{"tok-user": "user:a@x", "tok-svc": "service:magi"}}
	next.Register("Next", map[string]Op{
		"who": func(ctx context.Context, b []byte) ([]byte, error) {
			p, err := Caller(ctx)
			if err != nil {
				return nil, err
			}
			return []byte(p.Subject()), nil
		},
	})
	nextSrv := httptest.NewServer(Mux(next, nil))
	defer nextSrv.Close()
	// The front service calls the next service with its own token, but
	// forwards the token of its caller.
	nextClient := NewClient(nextSrv.URL, StaticToken("tok-svc"))
	front := &Server{Verifier: testVerifier{"tok-user": "user:a@x"}}
	front.Register("Front", map[string]Op{
		"forward": func(ctx context.Context, b []byte) ([]byte, error) {
			return nextClient.Call(Forward(ctx), "Next", "who", nil)
		},
		"own": func(ctx context.Context, b []byte) ([]byte, error) {
			return nextClient.Call(ctx, "Next", "who", nil)
		},
	})
	frontSrv := httptest.NewServer(Mux(front, nil))
	defer frontSrv.Close()
	c := NewClient(frontSrv.URL, StaticToken("tok-user"))
	if out, err := c.Call(context.Background(), "Front", "forward", nil); err != nil || string(out) != "user:a@x" {
		t.Fatalf("forward: %q %v", out, err)
	}
	if out, err := c.Call(context.Background(), "Front", "own", nil); err != nil || string(out) != "service:magi" {
		t.Fatalf("own: %q %v", out, err)
	}
}

// The missing scopes of an error go to the client, and an error without
// them has none.
func TestErrorMissingScopes(t *testing.T) {
	s := &Server{Verifier: testVerifier{"tok": "service:magi"}}
	s.Register("EchoService", map[string]func(context.Context, []byte) ([]byte, error){
		"scopes": func(context.Context, []byte) ([]byte, error) {
			e := Denied("scope_not_allowed: not permitted")
			e.MissingScopes = []string{"a:write", "b:read"}
			return nil, e
		},
		"plain": func(context.Context, []byte) ([]byte, error) { return nil, Denied("no") },
	})
	srv := httptest.NewServer(Mux(s, nil))
	defer srv.Close()
	c := NewClient(srv.URL, StaticToken("tok"))
	_, err := c.Call(context.Background(), "EchoService", "scopes", nil)
	var e *Error
	if !errors.As(err, &e) || e.Code != 403 || e.Message != "scope_not_allowed: not permitted" ||
		strings.Join(e.MissingScopes, " ") != "a:write b:read" {
		t.Fatalf("scopes: %#v", err)
	}
	_, err = c.Call(context.Background(), "EchoService", "plain", nil)
	if !errors.As(err, &e) || e.Code != 403 || e.MissingScopes != nil {
		t.Fatalf("plain: %#v", err)
	}
}

// syncBuffer collects the log lines of a server.
type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

// A client that cancels a long poll is not a server fault: the server logs
// one INFO line "rpc canceled by the client" with the op, and no ERROR line.
func TestClientCancelIsNotAnError(t *testing.T) {
	logs := &syncBuffer{}
	s := &Server{Anonymous: map[string]bool{"EchoService/wait": true}, Log: slog.New(slog.NewJSONHandler(logs, nil))}
	started := make(chan struct{})
	s.Register("EchoService", map[string]Op{
		"wait": func(ctx context.Context, b []byte) ([]byte, error) {
			close(started)
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-time.After(10 * time.Second):
				return nil, errors.New("the request context was not canceled")
			}
		},
	})
	srv := httptest.NewServer(Mux(s, nil))
	defer srv.Close()
	ctx, cancel := context.WithCancel(context.Background())
	go func() { <-started; cancel() }()
	if _, err := NewClient(srv.URL, nil).Call(ctx, "EchoService", "wait", nil); !errors.Is(err, context.Canceled) {
		t.Fatalf("call: %v, want context canceled", err)
	}
	// The handler ends after the client is gone.
	const want = `"level":"INFO","msg":"rpc canceled by the client","op":"EchoService/wait"`
	for deadline := time.Now().Add(5 * time.Second); !strings.Contains(logs.String(), want); {
		if time.Now().After(deadline) {
			t.Fatalf("no line %s in the log:\n%s", want, logs)
		}
		time.Sleep(10 * time.Millisecond)
	}
	srv.Close() // waits for the handler
	log := logs.String()
	if strings.Count(log, "\n") != 1 || strings.Contains(log, `"level":"ERROR"`) || strings.Contains(log, "rpc internal") {
		t.Fatalf("want only the canceled line, got:\n%s", log)
	}
}

// A context.Canceled that does not come from the request context (the
// client is still there) stays an internal error.
func TestOtherCancelIsAnError(t *testing.T) {
	logs := &syncBuffer{}
	s := &Server{Anonymous: map[string]bool{"EchoService/inner": true}, Log: slog.New(slog.NewJSONHandler(logs, nil))}
	s.Register("EchoService", map[string]Op{
		"inner": func(ctx context.Context, b []byte) ([]byte, error) {
			inner, cancel := context.WithCancel(ctx)
			cancel()
			return nil, inner.Err()
		},
	})
	srv := httptest.NewServer(Mux(s, nil))
	defer srv.Close()
	_, err := NewClient(srv.URL, nil).Call(context.Background(), "EchoService", "inner", nil)
	if CodeOf(err) != 500 || !strings.Contains(err.Error(), "internal error") {
		t.Fatalf("inner: %v, want 500 internal error", err)
	}
	log := logs.String()
	if !strings.Contains(log, `"level":"ERROR","msg":"rpc internal","op":"EchoService/inner","err":"context canceled"`) ||
		strings.Contains(log, "rpc canceled by the client") {
		t.Fatalf("log:\n%s", log)
	}
}
