// Package fakelk is a fake LinkKeys domain for tests. It plays the RP
// server over the channel-bound TCP transport of the LinkKeys regular-RP
// SDK, and the IDP browser step (the authorize entry and the auto-posted
// callback form).
//
// The RP server is a TLS 1.3 server with a throwaway certificate. The first
// frame of each connection must be Handshake/bind. The server answers it
// with a proof: an ML-DSA-65 signature by its domain key over the TLS
// exporter (regularrp.BindingPayload). The fingerprint of that key is the
// fp= value of the _linkkeys record of the domain (Pins, LookupTXT). Only
// then does it serve Rp calls, each with the API key in the envelope.
package fakelk

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	rpctransport "github.com/catalystcommunity/csilgen/transports/go"
	regularrp "github.com/catalystcommunity/linkkeys/sdks/regular-rp/go"
	api "github.com/catalystcommunity/linkkeys/sdks/regular-rp/go/generated"
	"github.com/cloudflare/circl/sign/mldsa/mldsa65"

	lk "github.com/catalystcommunity/linkchain/internal/linkkeys"
)

// Domain is a fake LinkKeys domain that is also the RP server.
type Domain struct {
	Name   string
	APIKey string
	Addr   string
	// Pins is the fp= set of the _linkkeys DNS record of the domain: the
	// fingerprint of the ML-DSA-65 domain key that proves the binding.
	Pins []string
	key  *mldsa65.PrivateKey
	pub  []byte

	mu      sync.Mutex
	pending map[string]api.RpSignRequest // signed request -> request
	tokens  map[string]api.IdentityAssertion
	handles map[string]string // user id -> handle
	n       int
	binds   int      // connections that began with Handshake/bind
	calls   []string // service/op of each frame after a bind

	// ProofDomain, when not empty, is the domain that the bind proof names
	// instead of Name: a server that proves another domain.
	ProofDomain string
	// Tamper changes an assertion before verify-assertion returns it.
	Tamper func(*api.IdentityAssertion)
	// Unverified makes verify-assertion report verified=false.
	Unverified bool
	// NotApplication: sign-request answers with the RpError arm, as a
	// LinkKeys server does for an account that is not an application account.
	NotApplication bool
	// LongRequest is the length of the signed requests of sign-request;
	// zero gives short ones.
	LongRequest int
}

// New starts a fake domain on a loopback TLS 1.3 listener.
func New(t testing.TB, name string) *Domain {
	t.Helper()
	pub, key, err := mldsa65.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	d := &Domain{Name: name, APIKey: "test-api-key", Addr: l.Addr().String(), key: key, pub: pub.Bytes(),
		pending: map[string]api.RpSignRequest{}, tokens: map[string]api.IdentityAssertion{}, handles: map[string]string{}}
	d.Pins = []string{regularrp.Fingerprint(d.pub)}
	cfg := &tls.Config{Certificates: []tls.Certificate{throwawayCert(t)}, MinVersion: tls.VersionTLS13}
	go d.serve(tls.NewListener(l, cfg))
	return d
}

// throwawayCert is a self-signed certificate, as a LinkKeys TCP endpoint
// has. Nothing pins it: the binding proves the domain.
func throwawayCert(t testing.TB) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "throwaway"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

// Runtime returns the RP connection settings for this domain.
func (d *Domain) Runtime() lk.Runtime {
	return lk.Runtime{RPDomain: d.Name, TCPAddress: d.Addr, Fingerprints: d.Pins, APIKey: d.APIKey}
}

// Client returns a login client for this domain through the real SDK
// transport, with this domain as its DNS.
func (d *Domain) Client(t testing.TB) *lk.Client {
	t.Helper()
	c, err := d.Runtime().Client()
	if err != nil {
		t.Fatal(err)
	}
	c.DNS = d
	return c
}

// Binds is the number of connections that began with a Handshake/bind
// frame, and Calls is the service/op of each frame after a bind.
func (d *Domain) Binds() int {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.binds
}

// Calls gives the service/op of each frame that came after a bind.
func (d *Domain) Calls() []string {
	d.mu.Lock()
	defer d.mu.Unlock()
	return append([]string(nil), d.calls...)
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

func (d *Domain) serve(l net.Listener) {
	for {
		c, err := l.Accept()
		if err != nil {
			return
		}
		go d.conn(c.(*tls.Conn))
	}
}

// conn serves one connection: the bind, then Rp calls until the client
// closes it.
func (d *Domain) conn(c *tls.Conn) {
	defer c.Close()
	c.SetDeadline(time.Now().Add(30 * time.Second))
	if err := c.Handshake(); err != nil {
		return
	}
	carrier, err := rpctransport.NewStreamCarrierWithMaxFrame(c, 1<<20)
	if err != nil {
		return
	}
	send := func(r rpctransport.RpcResponse) error {
		b, err := r.Encode()
		if err != nil {
			return err
		}
		return carrier.SendFrame(b)
	}
	frame, err := carrier.RecvFrame()
	if err != nil || frame == nil {
		return
	}
	req, err := rpctransport.DecodeRpcRequest(frame)
	if err != nil || req.Service != "Handshake" || req.Op != "bind" {
		// No call before the bind.
		send(rpctransport.NewRpcResponseTransportError(rpctransport.StatusForbidden, "the first frame must be Handshake/bind"))
		return
	}
	proof, err := d.proof(c, req.Payload)
	if err != nil {
		send(rpctransport.NewRpcResponseTransportError(rpctransport.StatusMalformedEnvelope, err.Error()))
		return
	}
	if send(rpctransport.NewRpcResponseOk("ChannelBindResponse", proof)) != nil {
		return
	}
	d.mu.Lock()
	d.binds++
	d.mu.Unlock()
	for {
		frame, err := carrier.RecvFrame()
		if err != nil || frame == nil {
			return
		}
		req, err := rpctransport.DecodeRpcRequest(frame)
		if err != nil {
			send(rpctransport.NewRpcResponseTransportError(rpctransport.StatusMalformedEnvelope, err.Error()))
			return
		}
		d.mu.Lock()
		d.calls = append(d.calls, req.Service+"/"+req.Op)
		d.mu.Unlock()
		if send(d.call(req)) != nil {
			return
		}
	}
}

// proof answers a bind request: the server proof over the exporter of the
// TLS session c.
func (d *Domain) proof(c *tls.Conn, payload []byte) ([]byte, error) {
	if _, err := api.DecodeChannelBindRequest(payload); err != nil {
		return nil, err
	}
	state := c.ConnectionState()
	exporter, err := state.ExportKeyingMaterial(regularrp.ChannelBindingExporterLabel, nil, regularrp.ChannelBindingExporterLen)
	if err != nil {
		return nil, err
	}
	domain := d.Name
	if d.ProofDomain != "" {
		domain = d.ProofDomain
	}
	role := api.ChannelBindingRoleServer
	sig := make([]byte, mldsa65.SignatureSize)
	if err := mldsa65.SignTo(d.key, regularrp.BindingPayload(domain, role, exporter), nil, true, sig); err != nil {
		return nil, err
	}
	return api.EncodeChannelBindResponse(api.ChannelBindResponse{ServerProof: api.ChannelBindingProof{
		Domain: domain, Role: role, Algorithm: regularrp.AlgorithmMlDsa65, PublicKey: d.pub, Signature: sig}})
}

// call answers one Rp call. A call without the API key gets the status
// unauthenticated.
func (d *Domain) call(req rpctransport.RpcRequest) rpctransport.RpcResponse {
	if req.Auth == nil || *req.Auth != d.APIKey {
		return rpctransport.NewRpcResponseTransportError(rpctransport.StatusUnauthenticated, "unauthenticated")
	}
	variant, out, err := d.dispatch(req.Service+"/"+req.Op, req.Payload)
	if err != nil {
		return rpctransport.NewRpcResponseTransportError(rpctransport.StatusInternal, err.Error())
	}
	return rpctransport.NewRpcResponseOk(variant, out)
}

func (d *Domain) dispatch(name string, b []byte) (string, []byte, error) {
	switch name {
	case "Rp/sign-request":
		q, err := api.DecodeRpSignRequest(b)
		if err != nil {
			return "", nil, err
		}
		return api.EncodeRpSignRequestReply(d.SignRequest(q))
	case "Rp/decrypt-token":
		q, err := api.DecodeRpDecryptRequest(b)
		if err != nil {
			return "", nil, err
		}
		return api.EncodeRpDecryptTokenReply(d.DecryptToken(q))
	case "Rp/verify-assertion":
		q, err := api.DecodeRpVerifyRequest(b)
		if err != nil {
			return "", nil, err
		}
		return api.EncodeRpVerifyAssertionReply(d.VerifyAssertion(q))
	case "Rp/userinfo-fetch":
		q, err := api.DecodeRpUserInfoRequest(b)
		if err != nil {
			return "", nil, err
		}
		return api.EncodeRpUserinfoFetchReply(d.UserinfoFetch(q))
	}
	return "", nil, errors.New("unknown operation " + name)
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
// entry action (POST /auth/authorize with signed_request and username).
// The signed request names the callback URL and the nonce.
func (d *Domain) AuthorizeForm(action string, form url.Values, domain, userID, handle string) (Callback, error) {
	if u, err := url.Parse(action); err != nil || u.Scheme != "https" || !strings.HasSuffix(u.Path, "/auth/authorize") {
		return Callback{}, fmt.Errorf("not an authorize entry: %s", action)
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	req, ok := d.pending[form.Get("signed_request")]
	if !ok {
		return Callback{}, errors.New("unknown signed request")
	}
	delete(d.pending, form.Get("signed_request"))
	d.n++
	tok := fmt.Sprintf("enc_%d", d.n)
	now := time.Now().UTC().Truncate(time.Second)
	d.tokens[tok] = api.IdentityAssertion{UserId: userID, Domain: domain, Audience: d.Name, Nonce: req.Nonce,
		IssuedAt: now, ExpiresAt: now.Add(5 * time.Minute), AuthorizedClaims: []string{lk.HandleClaim},
		Application: api.ApplicationRef{SubjectUserId: "app-account", SubjectDomain: d.Name, ApplicationId: "linkchain"}}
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

func (d *Domain) SignRequest(r api.RpSignRequest) (api.RpSignResponse, error) {
	if d.NotApplication {
		return api.RpSignResponse{}, &api.RPCApplicationError[api.RpError]{Value: api.RpError{Code: api.RpErrorCodeNotApplicationAccount, Message: "the account is not an application account"}}
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	s := d.signed(r.Nonce)
	d.pending[s] = r
	return api.RpSignResponse{SignedRequest: s}, nil
}

func (d *Domain) DecryptToken(r api.RpDecryptRequest) (api.RpDecryptResponse, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if _, ok := d.tokens[r.EncryptedToken]; !ok {
		return api.RpDecryptResponse{}, errors.New("bad token")
	}
	return api.RpDecryptResponse{SignedAssertion: "sa_" + r.EncryptedToken}, nil
}

func (d *Domain) assertion(signed string) (api.IdentityAssertion, bool) {
	d.mu.Lock()
	defer d.mu.Unlock()
	a, ok := d.tokens[strings.TrimPrefix(signed, "sa_")]
	return a, ok
}

func (d *Domain) VerifyAssertion(r api.RpVerifyRequest) (api.RpVerifyResponse, error) {
	a, ok := d.assertion(r.SignedAssertion)
	if !ok || a.Domain != r.ExpectedDomain {
		return api.RpVerifyResponse{Assertion: a}, nil
	}
	if d.Tamper != nil {
		d.Tamper(&a)
	}
	return api.RpVerifyResponse{Assertion: a, Verified: !d.Unverified}, nil
}

// UserinfoFetch gives the user and the handle claim. The RP server
// verifies the claims for the RP; linkchain uses the handle only as a
// display name, so the fake claim has no signature.
func (d *Domain) UserinfoFetch(r api.RpUserInfoRequest) (api.UserInfo, error) {
	a, ok := d.assertion(r.Token)
	if !ok {
		return api.UserInfo{}, errors.New("bad token")
	}
	d.mu.Lock()
	h := d.handles[a.UserId]
	d.mu.Unlock()
	info := api.UserInfo{UserId: a.UserId, Domain: a.Domain, DisplayName: h, Claims: []api.Claim{}}
	if h != "" {
		now := time.Now().UTC().Truncate(time.Second)
		info.Claims = append(info.Claims, api.Claim{ClaimId: "clm_" + a.UserId, UserId: a.UserId, ClaimType: lk.HandleClaim,
			ClaimValue: []byte(h), Signatures: []api.ClaimSignature{}, AttestedAt: now, CreatedAt: now})
	}
	return info, nil
}
