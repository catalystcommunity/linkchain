// Package fakelk is a fake LinkKeys domain for tests. It plays the RP server
// over real pinned TLS and the IDP browser step (the authorize entry and the
// auto-posted callback form), and signs handle claims
// with a real Ed25519 domain key.
package fakelk

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	lk "github.com/catalystcommunity/linkchain/internal/linkkeys"
)

// Domain is a fake LinkKeys domain that is also the RP server.
type Domain struct {
	Name    string
	APIKey  string
	Addr    string
	Pins    []string
	key     ed25519.PrivateKey
	keyID   string
	mu      sync.Mutex
	pending map[string]lk.RpSignRequest // nonce -> signed request
	tokens  map[string]lk.IdentityAssertion
	handles map[string]string // user id -> handle
	n       int
	// Tamper changes an assertion before verify-assertion returns it.
	Tamper func(*lk.IdentityAssertion)
	// Unverified makes verify-assertion report verified=false.
	Unverified bool
	// NotApplication: sign-request answers with the RpError arm, as a
	// LinkKeys server does for an account that is not an application account.
	NotApplication bool
	// LongRequest is the length of the signed requests of sign-request;
	// zero gives short ones.
	LongRequest int
}

// New starts a fake domain on a loopback TLS listener.
func New(t testing.TB, name string) *Domain {
	t.Helper()
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, priv)
	if err != nil {
		t.Fatal(err)
	}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(func() { cancel(); l.Close() })
	d := &Domain{Name: name, APIKey: "test-api-key", Addr: l.Addr().String(), Pins: []string{lk.Fingerprint(pub)},
		key: priv, keyID: "dk1", pending: map[string]lk.RpSignRequest{}, tokens: map[string]lk.IdentityAssertion{}, handles: map[string]string{}}
	go lk.Serve(ctx, l, tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv}, d.APIKey, d)
	return d
}

// Runtime returns the RP connection settings for this domain.
func (d *Domain) Runtime() lk.Runtime {
	return lk.Runtime{RPDomain: d.Name, TCPAddress: d.Addr, Fingerprints: d.Pins, APIKey: d.APIKey}
}

// LookupTXT serves _linkkeys and _linkkeys_apis records for the domain.
func (d *Domain) LookupTXT(_ context.Context, name string) ([]string, error) {
	switch name {
	case "_linkkeys." + d.Name:
		return []string{"v=lk1 fp=" + d.Pins[0]}, nil
	case "_linkkeys_apis." + d.Name:
		return []string{"v=lk1 tcp=" + d.Addr + " https=idp." + d.Name + "/lk"}, nil
	}
	return nil, errors.New("no such record")
}

// Callback is the auto-submitting form that the IDP sends back: the
// browser POSTs Form (the field encrypted_token) to URL, the signed
// callback URL.
type Callback struct {
	URL  string
	Form url.Values
}

// Authorize plays the IDP for a GET of the authorize URL idpURL: the user
// authenticates and the IDP posts an encrypted token to the signed
// callback URL. It returns that post.
func (d *Domain) Authorize(idpURL, userID, handle string) (Callback, error) {
	return d.AuthorizeFor(idpURL, d.Name, userID, handle)
}

// AuthorizeFor is Authorize for a user of the identity domain domain: the
// assertion names that domain, and its audience is still this RP domain.
func (d *Domain) AuthorizeFor(idpURL, domain, userID, handle string) (Callback, error) {
	u, err := url.Parse(idpURL)
	if err != nil {
		return Callback{}, err
	}
	q := u.Query()
	u.RawQuery = ""
	return d.AuthorizeForm(u.String(), q, domain, userID, handle)
}

// AuthorizeForm is AuthorizeFor for a form POST of form to the authorize
// entry action.
func (d *Domain) AuthorizeForm(action string, form url.Values, domain, userID, handle string) (Callback, error) {
	if u, err := url.Parse(action); err != nil || u.Scheme != "https" || !strings.HasSuffix(u.Path, "/auth/authorize") {
		return Callback{}, fmt.Errorf("not an authorize entry: %s", action)
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	req, ok := d.pending[form.Get("nonce")]
	if !ok || form.Get("signed_request") != d.signed(req.Nonce) || req.CallbackUrl != form.Get("callback_url") {
		return Callback{}, errors.New("unknown signed request")
	}
	delete(d.pending, form.Get("nonce"))
	d.n++
	tok := fmt.Sprintf("enc_%d", d.n)
	now := time.Now().UTC().Truncate(time.Second)
	d.tokens[tok] = lk.IdentityAssertion{UserId: userID, Domain: domain, Audience: d.Name, Nonce: req.Nonce,
		IssuedAt: now, ExpiresAt: now.Add(5 * time.Minute), AuthorizedClaims: []string{lk.HandleClaim},
		Application: lk.ApplicationRef{SubjectUserId: "app-account", SubjectDomain: d.Name, ApplicationId: "linkchain"}}
	d.handles[userID] = handle
	return Callback{URL: req.CallbackUrl, Form: url.Values{"encrypted_token": {tok}}}, nil
}

// signed is the signed request of the nonce: short, or LongRequest bytes
// long, as an ML-DSA signed request is.
func (d *Domain) signed(nonce string) string {
	s := "sr_" + nonce[:8]
	if d.LongRequest > len(s) {
		s += strings.Repeat("x", d.LongRequest-len(s))
	}
	return s
}

func (d *Domain) SignRequest(_ context.Context, r lk.RpSignRequest) (lk.RpSignResponse, error) {
	if d.NotApplication {
		return lk.RpSignResponse{}, &lk.Fault{RpError: lk.RpError{Code: lk.RpErrorCodeNotApplicationAccount, Message: "the account is not an application account"}}
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	d.pending[r.Nonce] = r
	return lk.RpSignResponse{SignedRequest: d.signed(r.Nonce)}, nil
}

func (d *Domain) DecryptToken(_ context.Context, r lk.RpDecryptRequest) (lk.RpDecryptResponse, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if _, ok := d.tokens[r.EncryptedToken]; !ok {
		return lk.RpDecryptResponse{}, errors.New("bad token")
	}
	return lk.RpDecryptResponse{SignedAssertion: "sa_" + r.EncryptedToken}, nil
}

func (d *Domain) assertion(signed string) (lk.IdentityAssertion, bool) {
	d.mu.Lock()
	defer d.mu.Unlock()
	a, ok := d.tokens[signed[3:]]
	return a, ok
}

func (d *Domain) VerifyAssertion(_ context.Context, r lk.RpVerifyRequest) (lk.RpVerifyResponse, error) {
	a, ok := d.assertion(r.SignedAssertion)
	if !ok || a.Domain != r.ExpectedDomain {
		return lk.RpVerifyResponse{Assertion: a}, nil
	}
	if d.Tamper != nil {
		d.Tamper(&a)
	}
	return lk.RpVerifyResponse{Assertion: a, Verified: !d.Unverified}, nil
}

// SignClaim returns a claim signed by the domain key.
func (d *Domain) SignClaim(userID, claimType, value string) lk.Claim {
	// LinkKeys signs whole seconds.
	now := time.Now().UTC().Truncate(time.Second)
	c := lk.Claim{ClaimId: "clm_" + userID, UserId: userID, ClaimType: claimType, ClaimValue: []byte(value), AttestedAt: now, CreatedAt: now}
	payload, err := lk.ClaimPayload(c, d.Name, d.Name)
	if err != nil {
		panic(err)
	}
	c.Signatures = []lk.ClaimSignature{{Domain: d.Name, SignedByKeyId: d.keyID, Signature: ed25519.Sign(d.key, payload)}}
	return c
}

func (d *Domain) UserinfoFetch(_ context.Context, r lk.RpUserInfoRequest) (lk.UserInfo, error) {
	a, ok := d.assertion(r.Token)
	if !ok {
		return lk.UserInfo{}, errors.New("bad token")
	}
	d.mu.Lock()
	h := d.handles[a.UserId]
	d.mu.Unlock()
	info := lk.UserInfo{UserId: a.UserId, Domain: a.Domain, DisplayName: h, Claims: []lk.Claim{}}
	if h != "" {
		info.Claims = append(info.Claims, d.SignClaim(a.UserId, lk.HandleClaim, h))
	}
	return info, nil
}

func (d *Domain) ResolveDomainKeys(_ context.Context, r lk.RpResolveDomainKeysRequest) (lk.RpResolveDomainKeysResponse, error) {
	now := time.Now().UTC()
	pub := d.key.Public().(ed25519.PublicKey)
	return lk.RpResolveDomainKeysResponse{
		Domain: r.Domain,
		Keys: []lk.DomainPublicKey{{KeyId: d.keyID, PublicKey: pub, Fingerprint: lk.Fingerprint(pub), Algorithm: lk.KeyAlgorithmEd25519, KeyUsage: lk.KeyUsageSign,
			CreatedAt: now.Add(-time.Hour), ExpiresAt: now.Add(24 * time.Hour)}},
		Revocations: []lk.RevocationCertificate{}, FetchedAt: now, RevocationsCheckedAt: now, CacheStatus: lk.RpCacheStatusFresh,
	}, nil
}
