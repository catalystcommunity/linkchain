// Package rpc carries CSIL-encoded calls over HTTP.
//
// A call is POST /rpc/{Service}/{op} with a CBOR request body. A success
// returns 200 and a CBOR response body. A failure returns a non-2xx status
// and a JSON Error body. Generated CSIL clients use Transport; servers
// register the operation maps that dispatchgen writes.
package rpc

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"time"
)

// Principal is the identity of an authenticated caller. The token verifier
// gives it.
type Principal interface {
	// Subject is the subject of the caller, for example "service:magi".
	Subject() string
	// Token is the raw bearer token. Forward sends it to the next service.
	// An empty token is not forwarded.
	Token() string
}

// Verifier authenticates a bearer token and gives the identity of its
// caller.
type Verifier interface {
	Verify(token string) (Principal, error)
}

type principalKey struct{}

func withPrincipal(ctx context.Context, p Principal) context.Context {
	return context.WithValue(ctx, principalKey{}, p)
}

func principalFrom(ctx context.Context) (Principal, bool) {
	p, ok := ctx.Value(principalKey{}).(Principal)
	return p, ok && p != nil
}

// Error is a service error. Code uses HTTP status values. MissingScopes
// lists the requested scopes that are not permitted (the missing_scopes of
// the linkchain error shape); it is absent for other errors.
type Error struct {
	Code          int      `json:"code"`
	Message       string   `json:"message"`
	MissingScopes []string `json:"missing_scopes,omitempty"`
}

func (e *Error) Error() string { return fmt.Sprintf("rpc %d: %s", e.Code, e.Message) }

func Errorf(code int, format string, args ...any) *Error {
	return &Error{Code: code, Message: fmt.Sprintf(format, args...)}
}

func Invalid(format string, args ...any) *Error {
	return Errorf(http.StatusBadRequest, format, args...)
}
func NotFound(format string, args ...any) *Error {
	return Errorf(http.StatusNotFound, format, args...)
}
func Denied(format string, args ...any) *Error {
	return Errorf(http.StatusForbidden, format, args...)
}
func Conflict(format string, args ...any) *Error {
	return Errorf(http.StatusConflict, format, args...)
}
func Unavailable(format string, args ...any) *Error {
	return Errorf(http.StatusServiceUnavailable, format, args...)
}

// CodeOf returns the service error code of err, or 0.
func CodeOf(err error) int {
	var e *Error
	if errors.As(err, &e) {
		return e.Code
	}
	return 0
}

// Op handles one encoded request. It is an alias, so the tables that
// dispatchgen writes are map[string]Op without conversion.
type Op = func(ctx context.Context, req []byte) ([]byte, error)

// Server dispatches calls to registered services.
type Server struct {
	// Verifier authenticates bearer tokens. A nil Verifier rejects every call.
	Verifier Verifier
	// Anonymous lists "Service/op" names that need no token.
	Anonymous map[string]bool
	// MaxBody limits request size. The default is 16 MiB.
	MaxBody  int64
	Log      *slog.Logger
	services map[string]map[string]Op
}

// Register adds the operations of one service. ops is usually the table
// that dispatchgen writes, such as api.ArtifactServiceOps(impl).
func (s *Server) Register(service string, ops map[string]Op) {
	if s.services == nil {
		s.services = map[string]map[string]Op{}
	}
	s.services[service] = ops
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	parts := strings.Split(strings.TrimPrefix(r.URL.Path, "/rpc/"), "/")
	if r.Method != http.MethodPost || len(parts) != 2 {
		writeError(w, Invalid("expected POST /rpc/{service}/{op}"))
		return
	}
	op, ok := s.services[parts[0]][parts[1]]
	if !ok {
		writeError(w, NotFound("unknown operation %s/%s", parts[0], parts[1]))
		return
	}
	ctx := r.Context()
	if !s.Anonymous[parts[0]+"/"+parts[1]] {
		p, err := s.authenticate(r)
		if err != nil {
			writeError(w, Errorf(http.StatusUnauthorized, "%v", err))
			return
		}
		ctx = withPrincipal(ctx, p)
	}
	limit := s.MaxBody
	if limit == 0 {
		limit = 16 << 20
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, limit+1))
	if err != nil || int64(len(body)) > limit {
		writeError(w, Invalid("request body unreadable or too large"))
		return
	}
	start := time.Now()
	resp, err := op(ctx, body)
	if errors.Is(err, context.Canceled) && r.Context().Err() == context.Canceled {
		// The client canceled the request (for example a long poll): this
		// is not a fault of the server, and the client reads no reply.
		if s.Log != nil {
			s.Log.Info("rpc canceled by the client", "op", parts[0]+"/"+parts[1], "ms", time.Since(start).Milliseconds())
		}
		return
	}
	if s.Log != nil {
		s.Log.Info("rpc", "op", parts[0]+"/"+parts[1], "ms", time.Since(start).Milliseconds(), "code", CodeOf(err), "err", errString(err))
	}
	if err != nil {
		var e *Error
		var sc interface{ StatusCode() int }
		if !errors.As(err, &e) && errors.As(err, &sc) {
			e = Errorf(sc.StatusCode(), "%v", err)
		}
		if e == nil {
			e = Errorf(http.StatusInternalServerError, "internal error")
			if s.Log != nil {
				s.Log.Error("rpc internal", "op", parts[0]+"/"+parts[1], "err", err)
			}
		}
		writeError(w, e)
		return
	}
	w.Header().Set("Content-Type", "application/cbor")
	w.Write(resp)
}

func (s *Server) authenticate(r *http.Request) (Principal, error) {
	if s.Verifier == nil {
		return nil, errors.New("authentication is not configured")
	}
	h := r.Header.Get("Authorization")
	if !strings.HasPrefix(h, "Bearer ") {
		return nil, errors.New("bearer token required")
	}
	p, err := s.Verifier.Verify(strings.TrimPrefix(h, "Bearer "))
	if err != nil {
		return nil, err
	}
	if p == nil {
		return nil, errors.New("the verifier gave no caller")
	}
	return p, nil
}

func errString(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

func writeError(w http.ResponseWriter, e *Error) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(e.Code)
	json.NewEncoder(w).Encode(e)
}

// Caller returns the authenticated principal of a call.
func Caller(ctx context.Context) (Principal, error) {
	p, ok := principalFrom(ctx)
	if !ok {
		return nil, Errorf(http.StatusUnauthorized, "no caller")
	}
	return p, nil
}

type tokenKey struct{}

// WithToken makes calls with ctx use token. A service uses it to forward
// the caller's own token, so the next service authorizes the original caller.
func WithToken(ctx context.Context, token string) context.Context {
	return context.WithValue(ctx, tokenKey{}, token)
}

// Forward returns a context that forwards the current caller's token.
func Forward(ctx context.Context) context.Context {
	if p, ok := principalFrom(ctx); ok && p.Token() != "" {
		return WithToken(ctx, p.Token())
	}
	return ctx
}

// Client is an HTTP Transport for generated CSIL clients.
type Client struct {
	Base  string
	Token func() string
	HTTP  *http.Client
}

// NewClient returns a client for base, such as "http://artifacts:8080".
func NewClient(base string, token func() string) *Client {
	return &Client{Base: strings.TrimRight(base, "/"), Token: token, HTTP: &http.Client{Timeout: 10 * time.Minute}}
}

// StaticToken returns a token function for a fixed token.
func StaticToken(t string) func() string { return func() string { return t } }

func (c *Client) Call(ctx context.Context, service, op string, req []byte) ([]byte, error) {
	r, err := http.NewRequestWithContext(ctx, http.MethodPost, c.Base+"/rpc/"+service+"/"+op, bytes.NewReader(req))
	if err != nil {
		return nil, err
	}
	r.Header.Set("Content-Type", "application/cbor")
	tok, _ := ctx.Value(tokenKey{}).(string)
	if tok == "" && c.Token != nil {
		tok = c.Token()
	}
	if tok != "" {
		r.Header.Set("Authorization", "Bearer "+tok)
	}
	resp, err := c.HTTP.Do(r)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 256<<20))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		e := &Error{}
		if json.Unmarshal(body, e) != nil || e.Code == 0 {
			e = Errorf(resp.StatusCode, "%s", strings.TrimSpace(string(body)))
		}
		return nil, e
	}
	return body, nil
}

// Mux returns a handler with the RPC server at /rpc/ and a health check at
// /healthz. ready reports readiness; nil means always ready.
func Mux(s *Server, ready func() error) *http.ServeMux {
	m := http.NewServeMux()
	m.Handle("/rpc/", s)
	m.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) {
		if ready != nil {
			if err := ready(); err != nil {
				http.Error(w, err.Error(), http.StatusServiceUnavailable)
				return
			}
		}
		w.Write([]byte("ok\n"))
	})
	return m
}

// DrainDelay is how long a stopping server continues to accept requests,
// so that load balancers and kube-proxy can stop sending new requests to
// it first.
var DrainDelay = 5 * time.Second

// DrainTimeout is how long a stopping server waits for open requests to
// finish. It is longer than the longest long poll (25 s). The pod
// termination grace period must be longer than DrainDelay + DrainTimeout.
var DrainTimeout = 35 * time.Second

// ListenAndServe serves h until ctx ends. Then it drains: responses close
// their connections, so clients connect again (to another pod), and the
// server accepts requests for DrainDelay. Then it stops accepting and waits
// for open requests (long polls too) for up to DrainTimeout. A restart thus
// drops no request. Kubernetes removes a stopping pod from the Service
// endpoints, so /healthz stays 200 for clients outside the cluster.
func ListenAndServe(ctx context.Context, addr string, h http.Handler) error {
	l, err := net.Listen("tcp", addr)
	if err != nil {
		return err
	}
	return Serve(ctx, l, h)
}

// Serve is ListenAndServe on a listener.
func Serve(ctx context.Context, l net.Listener, h http.Handler) error {
	srv := &http.Server{Handler: h, ReadHeaderTimeout: 10 * time.Second}
	errc := make(chan error, 1)
	go func() { errc <- srv.Serve(l) }()
	select {
	case err := <-errc:
		return err
	case <-ctx.Done():
	}
	srv.SetKeepAlivesEnabled(false)
	select {
	case err := <-errc:
		return err
	case <-time.After(DrainDelay):
	}
	sctx, cancel := context.WithTimeout(context.Background(), DrainTimeout)
	defer cancel()
	return srv.Shutdown(sctx)
}
