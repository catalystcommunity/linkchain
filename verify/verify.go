// Package verify verifies linkchain audience tokens (docs/design.md
// sections 4.4 and 7.4) for one audience, with the keys of the JWK set of
// that audience (GET <linkchain>/jwks/<audience>.json).
//
// It applies all rules of section 4.4:
//
//  1. It refuses a token longer than 8,192 bytes, before it parses it.
//  2. It refuses a header with a field other than alg, kid, typ, and typ
//     other than at+jwt.
//  3. The verifier has one algorithm. It refuses any other alg, and any key
//     whose JWK alg is different (such a key never enters the key set).
//  4. It refuses none, HS*, jku, x5u, jwk, x5c, and crit.
//  5. iss must equal the issuer, and aud must be one string equal to the
//     audience.
//  6. It refuses a token when now >= exp + 60 s.
//  7. It uses strict base64url decoding.
//  8. It gets the keys over TLS (an http URL only for 127.0.0.1, ::1, or
//     localhost, in tests): at start (New), and again when the key set is 10
//     minutes old. On an unknown kid it gets them again, at most once in 60
//     seconds. When a fetch fails, it keeps the last good key set.
//
// The refresh is done by the Verify call that finds the key set old, so a
// Verifier has no goroutine and needs no Close.
//
// This module imports no package of the linkchain server.
package verify

import (
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

// The algorithms of section 4.2. Each audience has exactly one.
const (
	MLDSA44 = "ML-DSA-44"
	EdDSA   = "EdDSA"
)

// The times of rule 8.
const (
	// RefreshInterval is the age of the key set after which Verify gets it
	// again.
	RefreshInterval = 10 * time.Minute
	// UnknownKIDInterval is the shortest time between two fetches for an
	// unknown kid.
	UnknownKIDInterval = 60 * time.Second
	// FetchTimeout is the longest time of one fetch with the default HTTP
	// client.
	FetchTimeout = 10 * time.Second
	// maxSetBytes is the largest JWK set that a fetch reads.
	maxSetBytes = 1 << 20
)

// Principal is the caller that a verified token names.
type Principal struct {
	// Subject is sub (section 3). A verifier gives the least privilege to
	// a kind of subject that it does not know.
	Subject string
	// Scopes are the scopes of scope, in their order. Empty, not nil, when
	// the token has none.
	Scopes []string
	// Expires is exp.
	Expires time.Time
	// SID is sid: the session of a person, "" for other subjects.
	SID string
	// Name is name: a display name, never an identifier. It can be "".
	Name string
}

// Option changes a Verifier at New.
type Option func(*Verifier)

// WithHTTPClient makes the Verifier get the keys with c. A redirect still
// must go to a URL that New would accept.
func WithHTTPClient(c *http.Client) Option { return func(v *Verifier) { v.client = c } }

// WithClock makes the Verifier take the time from now: for the rules of exp
// and of the key fetches. A test gives a fake clock.
func WithClock(now func() time.Time) Option { return func(v *Verifier) { v.now = now } }

// Verifier verifies the tokens of one audience. It is safe for concurrent
// use.
type Verifier struct {
	issuer, audience, alg, jwksURL string
	client                         *http.Client
	now                            func() time.Time

	fetchMu sync.Mutex // one fetch at a time

	mu        sync.Mutex
	keys      map[string]*key // the last good key set
	fetchedAt time.Time       // the start of the last fetch
	kidAt     time.Time       // the start of the last fetch for an unknown kid
	fetchErr  error           // the error of the last fetch, or nil
}

// New gives a Verifier of the tokens of audience whose iss is issuer, signed
// with alg (MLDSA44 or EdDSA: the algorithm of the audience), with the keys
// of the JWK set at jwksURL (the /jwks/<audience>.json of linkchain). It
// gets the keys now; a failed first fetch is an error, as there is no key
// set to keep.
func New(issuer, audience, alg, jwksURL string, opts ...Option) (*Verifier, error) {
	if alg != MLDSA44 && alg != EdDSA {
		return nil, fmt.Errorf("verify: algorithm %q is not %s or %s", alg, MLDSA44, EdDSA)
	}
	if issuer == "" || audience == "" {
		return nil, errors.New("verify: an issuer and an audience are required")
	}
	if err := checkURL(jwksURL); err != nil {
		return nil, err
	}
	v := &Verifier{issuer: issuer, audience: audience, alg: alg, jwksURL: jwksURL, now: time.Now}
	for _, o := range opts {
		o(v)
	}
	if v.client == nil {
		v.client = &http.Client{Timeout: FetchTimeout}
	}
	// A redirect must not leave TLS.
	c := *v.client
	next := c.CheckRedirect
	c.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if err := checkURL(req.URL.String()); err != nil {
			return err
		}
		if len(via) >= 10 {
			return errors.New("verify: too many redirects")
		}
		if next != nil {
			return next(req, via)
		}
		return nil
	}
	v.client = &c

	v.mu.Lock()
	v.fetchedAt = v.now()
	v.mu.Unlock()
	if err := v.fetch(); err != nil {
		return nil, err
	}
	return v, nil
}

// checkURL accepts an https URL, and an http URL only for a loopback host
// (127.0.0.1, ::1, or localhost) of a test.
func checkURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.User != nil {
		return fmt.Errorf("verify: JWKS URL %q is not an absolute URL with a host and no user", raw)
	}
	switch u.Scheme {
	case "https":
		return nil
	case "http":
		switch strings.ToLower(u.Hostname()) {
		case "127.0.0.1", "::1", "localhost":
			return nil
		}
	}
	return fmt.Errorf("verify: JWKS URL %q is not https (http only for 127.0.0.1 or localhost)", raw)
}

// Verify checks the token by all rules of section 4.4 and gives its
// principal. The error wraps one of the Err values.
func (v *Verifier) Verify(token string) (Principal, error) {
	p, err := parse(token, v.alg)
	if err != nil {
		return Principal{}, err
	}
	fetched := v.due(&v.fetchedAt, RefreshInterval)
	if fetched {
		v.fetch() // a failed fetch keeps the last good key set
	}
	k := v.key(p.h.Kid)
	if k == nil && !fetched && v.due(&v.kidAt, UnknownKIDInterval) {
		v.fetch()
		k = v.key(p.h.Kid)
	}
	if k == nil {
		return Principal{}, fmt.Errorf("%w: %q", ErrUnknownKID, p.h.Kid)
	}
	c, err := check(p, k, v.alg, v.issuer, v.audience, v.now())
	if err != nil {
		return Principal{}, err
	}
	scopes := strings.Fields(c.Scope)
	if scopes == nil {
		scopes = []string{}
	}
	return Principal{Subject: c.Sub, Scopes: scopes, Expires: time.Unix(c.Exp, 0), SID: c.Sid, Name: c.Name}, nil
}

// LastFetchError gives the error of the last key fetch, or nil when it
// worked. The Verifier uses the last good key set after a failure.
func (v *Verifier) LastFetchError() error {
	v.mu.Lock()
	defer v.mu.Unlock()
	return v.fetchErr
}

// due reports whether the time *at is at least interval ago. When it is,
// it sets *at to now, so that only this caller fetches. A fetch for any
// reason also moves the time of the next periodic fetch.
func (v *Verifier) due(at *time.Time, interval time.Duration) bool {
	v.mu.Lock()
	defer v.mu.Unlock()
	now := v.now()
	if !at.IsZero() && now.Sub(*at) < interval {
		return false
	}
	*at = now
	v.fetchedAt = now
	return true
}

func (v *Verifier) key(kid string) *key {
	v.mu.Lock()
	defer v.mu.Unlock()
	return v.keys[kid]
}

// fetch gets the key set. On success it replaces the key set; on a failure
// it keeps the last good one.
func (v *Verifier) fetch() error {
	v.fetchMu.Lock()
	defer v.fetchMu.Unlock()
	keys, err := v.get()
	v.mu.Lock()
	defer v.mu.Unlock()
	v.fetchErr = err
	if err != nil {
		return err
	}
	v.keys = keys
	return nil
}

func (v *Verifier) get() (map[string]*key, error) {
	req, err := http.NewRequest(http.MethodGet, v.jwksURL, nil)
	if err != nil {
		return nil, fmt.Errorf("verify: get keys: %w", err)
	}
	req.Header.Set("Accept", "application/json")
	resp, err := v.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("verify: get keys: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("verify: get keys: %s gave HTTP %d", v.jwksURL, resp.StatusCode)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, maxSetBytes+1))
	if err != nil {
		return nil, fmt.Errorf("verify: get keys: %w", err)
	}
	if len(b) > maxSetBytes {
		return nil, fmt.Errorf("verify: get keys: the JWK set is larger than %d bytes", maxSetBytes)
	}
	keys, err := parseSet(b, v.alg)
	if err != nil {
		return nil, fmt.Errorf("verify: get keys: %w", err)
	}
	return keys, nil
}
