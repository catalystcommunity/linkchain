// Package tokensource holds a linkchain credential and gives audience tokens
// (docs/design.md sections 4.5, 5.4, and 7.4).
//
//   - The credential (a token of the audience linkchain) is in a file. At
//     2/3 of its life, the Source renews it by exchange to linkchain and
//     writes the new credential to the file atomically, with mode 600.
//   - Token gives a token of an audience by exchange of the credential. It
//     keeps the token, and gets a new one at 2/3 of its life, before it
//     expires.
//
// A credential that does not renew (a service credential, section 5.4)
// stays in use until it expires: a refused renewal is tried again after
// RefusedRetry, and a renewal that fails for another reason after
// FailedRetry. An admin mints a new service credential and writes the file.
//
// A magi1. token of Magi in the file (the cutover from Magi, docs/design.md
// section 12.3, step 5) is always due: Credential and Token renew it first
// (the legacy renewal, an exchange to linkchain), write the new linkchain
// credential to the file, and then use it; the normal rules apply to the
// new credential. The machine config points the credential file at a copy
// of its magi1. token file, and the first start converts it. While the
// legacy renewal fails, the Source never uses the magi1. token: Credential
// and Token give the error of the renewal, which is tried again after
// RefusedRetry or FailedRetry.
//
// OpenSealedCredential opens the sealed_credential of poll-login: the
// credential sealed to the one-time ML-KEM-768 key of begin-login
// (docs/design.md section 8.1).
//
// The calls use the generated client of the contract (package api of
// linkchain) over HTTPS (http only for 127.0.0.1, ::1, or localhost, in
// tests). A Source is safe for concurrent use.
package tokensource

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	api "github.com/catalystcommunity/linkchain/api"
)

const (
	// Audience is the audience of credentials. An exchange for it is a
	// renewal.
	Audience = "linkchain"
	// CredentialType is the subject_token_type of a credential.
	CredentialType = "urn:linkchain:token-type:credential"
	// RefusedRetry is the wait after linkchain refused a renewal (an HTTP
	// 4xx), and FailedRetry after another failure.
	RefusedRetry = time.Hour
	FailedRetry  = time.Minute
	// CallTimeout is the longest time of one call with the default HTTP
	// client.
	CallTimeout = 30 * time.Second
	// magi1Prefix starts each magi1. token of Magi. Such a credential is
	// always due: only its legacy renewal takes it.
	magi1Prefix = "magi1."
)

// Option changes a Source at New.
type Option func(*Source)

// WithHTTPClient makes the Source call linkchain with c.
func WithHTTPClient(c *http.Client) Option { return func(s *Source) { s.http = c } }

// WithClock makes the Source take the time from now. A test gives a fake
// clock.
func WithClock(now func() time.Time) Option { return func(s *Source) { s.now = now } }

// Source holds a credential file and gives audience tokens.
type Source struct {
	base string
	path string
	http *http.Client
	now  func() time.Time
	api  *api.TokenClient

	mu         sync.Mutex
	cred       held
	renewAfter time.Time // no renewal before this time after a failure
	legacyErr  error     // the last failure of the legacy renewal of a magi1. token
	tokens     map[string]held
}

// held is a token and its life.
type held struct {
	token      string
	start, exp time.Time
}

// due reports whether now is at or after 2/3 of the life of h.
func (h held) due(now time.Time) bool {
	return !now.Before(h.start.Add(h.exp.Sub(h.start) * 2 / 3))
}

// New gives a Source that calls the linkchain at baseURL (its public URL,
// for example https://linkchain.example.com) with the credential in the
// file credentialFile.
func New(baseURL, credentialFile string, opts ...Option) (*Source, error) {
	u, err := url.Parse(baseURL)
	if err != nil || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return nil, fmt.Errorf("tokensource: base URL %q is not an absolute URL with a host", baseURL)
	}
	switch {
	case u.Scheme == "https":
	case u.Scheme == "http" && loopback(u.Hostname()):
	default:
		return nil, fmt.Errorf("tokensource: base URL %q is not https (http only for 127.0.0.1 or localhost)", baseURL)
	}
	s := &Source{base: strings.TrimRight(baseURL, "/"), path: credentialFile, now: time.Now, tokens: map[string]held{}}
	for _, o := range opts {
		o(s)
	}
	if s.http == nil {
		s.http = &http.Client{Timeout: CallTimeout}
	}
	s.api = api.NewTokenClient(transport{s})
	b, err := os.ReadFile(credentialFile)
	if err != nil {
		return nil, fmt.Errorf("tokensource: credential file: %w", err)
	}
	if s.cred, err = parseHeld(strings.TrimSpace(string(b))); err != nil {
		return nil, fmt.Errorf("tokensource: credential file %s: %w", credentialFile, err)
	}
	return s, nil
}

func loopback(host string) bool {
	switch strings.ToLower(host) {
	case "127.0.0.1", "::1", "localhost":
		return true
	}
	return false
}

// parseHeld reads iat and exp of a token. The Source does not check the
// signature: linkchain checks it at each exchange.
func parseHeld(tok string) (held, error) {
	parts := strings.Split(tok, ".")
	if len(parts) != 3 {
		return held{}, errors.New("not a token (want 3 parts)")
	}
	b, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return held{}, fmt.Errorf("token claims: %w", err)
	}
	var c struct {
		Iat *int64 `json:"iat"`
		Exp *int64 `json:"exp"`
	}
	if err := json.Unmarshal(b, &c); err != nil {
		return held{}, fmt.Errorf("token claims: %w", err)
	}
	if c.Iat == nil || c.Exp == nil || *c.Exp <= *c.Iat {
		return held{}, errors.New("the token has no iat and exp with exp after iat")
	}
	return held{token: tok, start: time.Unix(*c.Iat, 0), exp: time.Unix(*c.Exp, 0)}, nil
}

// Credential gives the credential. At 2/3 of its life it renews it first,
// and writes the new credential to the file. When the renewal fails, it
// gives the current credential while it is still valid. A magi1. token is
// always due, and while its renewal fails, Credential gives the error of
// the renewal, never the magi1. token.
func (s *Source) Credential(ctx context.Context) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.credential(ctx)
}

func (s *Source) credential(ctx context.Context) (string, error) {
	now := s.now()
	legacy := strings.HasPrefix(s.cred.token, magi1Prefix)
	if now.Before(s.renewAfter) || (!legacy && !s.cred.due(now)) {
		if legacy {
			return "", s.legacyErr
		}
		if !now.Before(s.cred.exp) {
			return "", fmt.Errorf("tokensource: the credential expired at %s", s.cred.exp.UTC().Format(time.RFC3339))
		}
		return s.cred.token, nil
	}
	err := s.renew(ctx)
	if err == nil {
		s.renewAfter, s.legacyErr = time.Time{}, nil
		return s.cred.token, nil
	}
	wait := FailedRetry
	var ce *api.ClientError
	if errors.As(err, &ce) && ce.Err == nil && ce.Code >= 400 && ce.Code < 500 && ce.Code != http.StatusTooManyRequests {
		wait = RefusedRetry
	}
	s.renewAfter = now.Add(wait)
	if legacy {
		s.legacyErr = fmt.Errorf("tokensource: the legacy renewal of the magi1. token failed (next try at %s): %w",
			s.renewAfter.UTC().Format(time.RFC3339), err)
		return "", s.legacyErr
	}
	if now.Before(s.cred.exp) {
		return s.cred.token, nil
	}
	return "", fmt.Errorf("tokensource: the credential expired, and its renewal failed: %w", err)
}

// renew exchanges the credential for a new one, and writes it to the file
// before it uses it.
func (s *Source) renew(ctx context.Context) error {
	r, err := s.api.Exchange(ctx, api.ExchangeRequest{SubjectToken: s.cred.token, SubjectTokenType: CredentialType, Audience: Audience})
	if err != nil {
		return fmt.Errorf("tokensource: renewal: %w", err)
	}
	h, err := parseHeld(r.Token)
	if err != nil {
		return fmt.Errorf("tokensource: renewal: %w", err)
	}
	if err := writeAtomic(s.path, []byte(r.Token+"\n")); err != nil {
		return fmt.Errorf("tokensource: write the credential file: %w", err)
	}
	s.cred = h
	return nil
}

// Token gives a token of the audience. It gets one by exchange of the
// credential, keeps it, and gets a new one at 2/3 of its life, before it
// expires. When a new one fails, it gives the kept token while it is still
// valid. The audience linkchain gives the credential. A magi1. token
// renews first (see Credential); it never exchanges for another audience.
func (s *Source) Token(ctx context.Context, audience string) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if audience == Audience {
		return s.credential(ctx)
	}
	now := s.now()
	kept, ok := s.tokens[audience]
	if ok && !kept.due(now) {
		return kept.token, nil
	}
	tok, err := s.exchange(ctx, audience, now)
	if err == nil {
		return tok, nil
	}
	if ok && now.Before(kept.exp) {
		return kept.token, nil
	}
	return "", err
}

func (s *Source) exchange(ctx context.Context, audience string, now time.Time) (string, error) {
	cred, err := s.credential(ctx)
	if err != nil {
		return "", err
	}
	r, err := s.api.Exchange(ctx, api.ExchangeRequest{SubjectToken: cred, SubjectTokenType: CredentialType, Audience: audience})
	if err != nil {
		return "", fmt.Errorf("tokensource: token of %s: %w", audience, err)
	}
	exp := time.UnixMilli(int64(r.ExpiresMs))
	if !exp.After(now) {
		return "", fmt.Errorf("tokensource: token of %s: it expires at once", audience)
	}
	s.tokens[audience] = held{token: r.Token, start: now, exp: exp}
	return r.Token, nil
}

// writeAtomic writes data to a new file of mode 600 in the directory of
// path, and renames it to path: a reader sees the old file or the new one,
// never a part.
func writeAtomic(path string, data []byte) (err error) {
	f, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".tmp-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer func() {
		if err != nil {
			f.Close()
			os.Remove(tmp)
		}
	}()
	// The umask can only remove bits; Chmod makes the mode exact.
	if err = f.Chmod(0o600); err != nil {
		return err
	}
	if _, err = f.Write(data); err != nil {
		return err
	}
	if err = f.Sync(); err != nil {
		return err
	}
	if err = f.Close(); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// transport is the api.Transport of the Source: POST
// <base>/rpc/<service>/<op> with the CBOR request. exchange needs no bearer
// token: its subject_token is the proof.
type transport struct{ s *Source }

func (t transport) Call(ctx context.Context, service, op string, req []byte) ([]byte, error) {
	r, err := http.NewRequestWithContext(ctx, http.MethodPost, t.s.base+"/rpc/"+service+"/"+op, bytes.NewReader(req))
	if err != nil {
		return nil, &api.ClientError{Err: err}
	}
	r.Header.Set("Content-Type", "application/cbor")
	resp, err := t.s.http.Do(r)
	if err != nil {
		return nil, &api.ClientError{Err: err}
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, &api.ClientError{Err: err}
	}
	if resp.StatusCode != http.StatusOK {
		var e struct {
			Code    int64  `json:"code"`
			Message string `json:"message"`
		}
		if json.Unmarshal(body, &e) != nil || e.Code == 0 {
			e.Code, e.Message = int64(resp.StatusCode), strings.TrimSpace(string(body))
		}
		return nil, &api.ClientError{Code: e.Code, Message: e.Message}
	}
	return body, nil
}
