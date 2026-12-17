// Package server implements the sign-in of linkchain (docs/design.md
// section 8): the TokenService operations begin-login, poll-login,
// who-am-i, and end-session, and the browser routes /login/start and
// /login/callback. It is the port of the sign-in of Magi's identity
// primitive. It also implements the AdminService operations of roles,
// audiences, role maps, and owner slugs (admin.go, section 7.2), and mint,
// exchange, renewal, stop-subject, and start-subject (exchange.go, section
// 5).
//
// The flow and its bindings (section 8.1):
//
//  1. begin-login (anonymous) stores a pending login for an audience (the
//     client). It returns a secret login_id to the client, and a start URL
//     on the linkchain public origin that carries a different one-time
//     start token.
//  2. GET /login/start shows the identity and the client. The person
//     continues with one click. A link alone cannot sign a person in, with
//     one exception: a web or app sign-in (with a return_url) goes
//     straight to LinkKeys when the identity is known (the identity hint,
//     or the identity that the browser remembers), its domain is allowed,
//     and begin-login did not set choose_identity. Then the code goes only
//     to the return_url of the audience (startPage). POST /login/start
//     (same origin only), or that GET, works one time: it sets a random
//     browser-binding cookie, keeps its hash, signs the LinkKeys request,
//     keeps the identity domain and the nonce of that request, and
//     redirects to the IDP (toLinkKeys).
//  3. GET /login/callback takes the login by lk_state one time, requires
//     the binding cookie of the browser that continued at step 2, and
//     verifies the assertion with the domain and the nonce of step 2. Then
//     it makes the session and the credential, and gives a one-time code to
//     the browser only. It sets the cookie linkchain_identity with the
//     identity that signed in: a hint for the next start, not a secret and
//     not a session. It sets the cookie linkchain_account with
//     user_id@domain of the assertion: with it, the callback refuses a
//     request of another identity for which LinkKeys sends back the same
//     account (identityMismatch). POST /login/forget deletes the two.
//  4. poll-login (anonymous) with login_id and the code gives the
//     credential one time. When begin-login had a credential_key (an
//     ML-KEM-768 encapsulation key of the client), it gives the credential
//     only sealed to that key (sealCredential): a TLS end in front of
//     linkchain, such as a proxy or its logs, does not see it.
//
// The poller and the browser never share a secret: login_id never goes to
// the browser, and lk_state and the cookie never go to the poller. A
// callback from another browser fails the binding check (login CSRF), and a
// replayed callback finds no started login. linkchain keeps only hashes of
// login_id, the start token, lk_state, the cookie, and the code.
package server

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ed25519"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"

	api "github.com/catalystcommunity/linkchain/api"
	"github.com/catalystcommunity/linkchain/internal/linkkeys"
	"github.com/catalystcommunity/linkchain/internal/rpc"
	"github.com/catalystcommunity/linkchain/internal/store"
	"github.com/catalystcommunity/linkchain/internal/token"
)

// Audience is the audience of credentials (section 4.5). It is also the
// client_id of a credential.
const Audience = "linkchain"

// Limits and defaults of the sign-in.
const (
	LoginTTL = 10 * time.Minute
	// A poll-login waits at most MaxPollWait (a larger wait_ms waits
	// MaxPollWait, with no error): a proxy in front of linkchain cuts a
	// request after its timeout, often 15 s.
	DefaultPoll    = MaxPollWait
	MaxPollWait    = 10 * time.Second
	MaxBody        = 64 << 10 // section 8.4
	maxReturnURL   = 512
	startsInMinute = 10  // begin-login for each client IP (section 8.4)
	startsInHour   = 100 // begin-login for each client IP (section 8.4)
)

// Config is the configuration of the sign-in.
type Config struct {
	DB       *store.DB
	LinkKeys *linkkeys.Client
	// PublicURL is LINKCHAIN_PUBLIC_URL: the https origin of linkchain, a
	// subdomain of the RP domain. It is also the iss of each token.
	PublicURL string
	// Keys are the keys of LINKCHAIN_KEYS_DIR.
	Keys []*token.Key
	// SigningKIDs is LINKCHAIN_SIGNING_KIDS: the kid of the active key of
	// ML-DSA-44 (the name "ML-DSA-44"), and of each EdDSA audience (its
	// name). The active key of an EdDSA audience must be a key of that
	// audience. Each EdDSA key of Keys has an audience; all EdDSA keys of an
	// audience verify its tokens, and only the active one signs.
	SigningKIDs map[string]string
	// SessionIdle and SessionMax are LINKCHAIN_SESSION_IDLE and
	// LINKCHAIN_SESSION_MAX (section 4.5).
	SessionIdle, SessionMax time.Duration
	// TrustedProxies is LINKCHAIN_TRUSTED_PROXIES: the peers whose
	// X-Forwarded-For gives the client IP.
	TrustedProxies []netip.Prefix
	// Now gives the time. Nil means time.Now.
	Now func() time.Time
	Log *slog.Logger
	// PollInterval is the store check interval of a long poll. Zero means
	// 250 ms.
	PollInterval time.Duration
	// LegacyKeys are the keys of LINKCHAIN_LEGACY_KEYS: with them, a renewal
	// also takes a magi1. token of an imported machine (section 12.3, step
	// 5), until LegacyUntil (LINKCHAIN_LEGACY_UNTIL), which they need. No
	// keys: linkchain renews no magi1. token.
	LegacyKeys  []LegacyKey
	LegacyUntil time.Time
}

// Service implements api.TokenService and the browser sign-in routes.
type Service struct {
	cfg     Config
	signing *token.Key
	limit   rateLimit
}

// New checks cfg and gives the service.
func New(cfg Config) (*Service, error) {
	if cfg.DB == nil || cfg.LinkKeys == nil {
		return nil, errors.New("server: a database and a LinkKeys client are required")
	}
	u, err := url.Parse(cfg.PublicURL)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" ||
		(u.Path != "" && u.Path != "/") {
		return nil, fmt.Errorf("server: public URL %q is not an https origin", cfg.PublicURL)
	}
	host, rp := strings.ToLower(u.Hostname()), strings.ToLower(cfg.LinkKeys.RPDomain)
	if host != rp && !strings.HasSuffix(host, "."+rp) {
		return nil, fmt.Errorf("server: public URL %q is not on the RP domain %s or a subdomain", cfg.PublicURL, rp)
	}
	cfg.PublicURL = u.Scheme + "://" + u.Host
	if cfg.SessionIdle < time.Second || cfg.SessionMax < time.Second {
		return nil, errors.New("server: the session idle and max times must be at least 1 second")
	}
	if len(cfg.LegacyKeys) > 0 && cfg.LegacyUntil.IsZero() {
		return nil, errors.New("server: legacy keys need the end of the legacy renewal (LINKCHAIN_LEGACY_UNTIL)")
	}
	for _, k := range cfg.LegacyKeys {
		if k.Issuer == "" || k.KID == "" || len(k.PublicKey) != ed25519.PublicKeySize {
			return nil, fmt.Errorf("server: legacy key %q needs an issuer, a kid, and an Ed25519 public key", k.KID)
		}
	}
	s := &Service{cfg: cfg}
	// Each EdDSA key signs for exactly one audience (section 4.3): its key
	// file names it in linkchain_aud.
	for _, k := range cfg.Keys {
		if k.Alg() == token.EdDSA && k.Audience() == "" {
			return nil, fmt.Errorf("server: %s key %s has no audience (%s)", token.EdDSA, k.KID(), token.AudienceMember)
		}
	}
	for name, kid := range cfg.SigningKIDs {
		want := token.EdDSA
		if name == token.MLDSA44 {
			want = token.MLDSA44
		}
		k := s.key(kid)
		if k == nil {
			return nil, fmt.Errorf("server: signing kid %q of %s is not in the keys directory", kid, name)
		}
		if k.Alg() != want {
			return nil, fmt.Errorf("server: signing kid %q of %s is a %s key, want %s", kid, name, k.Alg(), want)
		}
		if want == token.EdDSA && k.Audience() != name {
			return nil, fmt.Errorf("server: signing kid %q of %s is a key of the audience %q", kid, name, k.Audience())
		}
	}
	s.signing = s.key(cfg.SigningKIDs[token.MLDSA44])
	if s.signing == nil {
		return nil, fmt.Errorf("server: no active %s key in the signing kids", token.MLDSA44)
	}
	// The active key must have its private part: a test signature shows it.
	if _, err := token.Issue(token.Claims{Iss: cfg.PublicURL, Sub: "service:linkchain", Aud: Audience, ClientID: Audience, Exp: 1}, s.signing); err != nil {
		return nil, fmt.Errorf("server: signing key %s: %w", s.signing.KID(), err)
	}
	return s, nil
}

// key gives the key kid of the keys directory, or nil.
func (s *Service) key(kid string) *token.Key {
	for _, k := range s.cfg.Keys {
		if k.KID() == kid {
			return k
		}
	}
	return nil
}

// KeysLoaded reports whether the signing keys loaded: the service has its
// active ML-DSA-44 key, which New checked with a test signature. GET
// /readyz needs it (section 14).
func (s *Service) KeysLoaded() bool { return s != nil && s.signing != nil }

func (s *Service) now() time.Time {
	if s.cfg.Now != nil {
		return s.cfg.Now()
	}
	return time.Now()
}

func (s *Service) log() *slog.Logger {
	if s.cfg.Log != nil {
		return s.cfg.Log
	}
	return slog.Default()
}

func (s *Service) BeginLogin(ctx context.Context, req api.BeginLoginRequest) (api.BeginLoginResponse, error) {
	ip := clientIPFrom(ctx)
	now := s.now()
	if !s.limit.allow(ip, now) {
		s.log().Warn("begin-login refused", "code", "rate_limited", "ip", ip.String())
		return api.BeginLoginResponse{}, rpc.Errorf(429, "rate_limited: too many sign-ins from this address; try again later")
	}
	aud, err := s.cfg.DB.GetAudience(ctx, req.Client)
	if errors.Is(err, store.ErrNotFound) {
		return api.BeginLoginResponse{}, rpc.NotFound("unknown_audience: client %q is not an audience", req.Client)
	}
	if err != nil {
		return api.BeginLoginResponse{}, err
	}
	identity := ""
	if req.IdentityHint != nil && strings.TrimSpace(*req.IdentityHint) != "" {
		id, err := linkkeys.ParseIdentity(*req.IdentityHint)
		if err != nil {
			return api.BeginLoginResponse{}, rpc.Invalid("identity_hint: %v", err)
		}
		if !slices.Contains(aud.AllowedDomains, id.Domain) {
			return api.BeginLoginResponse{}, rpc.Denied("subject_not_permitted: identity domain %s is not allowed for %s", id.Domain, aud.Name)
		}
		identity = identityText(id)
	}
	choose := req.ChooseIdentity != nil && *req.ChooseIdentity
	if choose && identity != "" {
		return api.BeginLoginResponse{}, rpc.Invalid("choose_identity: not with an identity_hint")
	}
	returnURL := ""
	if req.ReturnUrl != nil && *req.ReturnUrl != "" {
		if returnURL, err = checkReturnURL(*req.ReturnUrl, aud.RedirectURIs); err != nil {
			return api.BeginLoginResponse{}, rpc.Invalid("return_url: %v", err)
		}
	}
	credentialKey := ""
	if req.CredentialKey != nil {
		if err := checkCredentialKey(*req.CredentialKey); err != nil {
			return api.BeginLoginResponse{}, rpc.Invalid("credential_key: %v", err)
		}
		credentialKey = *req.CredentialKey
	}
	loginID, start := "lgn_"+randomToken(), "lst_"+randomToken()
	exp := now.Add(LoginTTL)
	err = s.cfg.DB.CreateLogin(ctx, store.Login{
		LoginHash: store.Hash(loginID), StartHash: store.Hash(start), Client: aud.Name, ReturnURL: returnURL,
		Identity: identity, Status: store.LoginPending, CreatedMs: now.UnixMilli(), ExpiresMs: exp.UnixMilli(),
		CredentialKey: credentialKey, ChooseIdentity: choose,
	})
	if err != nil {
		return api.BeginLoginResponse{}, err
	}
	s.log().Info("sign-in started", "client", aud.Name, "ip", ip.String())
	return api.BeginLoginResponse{LoginId: loginID, Url: s.cfg.PublicURL + "/login/start?t=" + start, ExpiresMs: uint64(exp.UnixMilli())}, nil
}

// SealedCredentialAD is the additional data of the AES-256-GCM seal of a
// sealed_credential.
const SealedCredentialAD = "linkchain sealed credential v1"

// checkCredentialKey checks the credential_key of begin-login: an
// ML-KEM-768 encapsulation key in base64url without padding.
func checkCredentialKey(key string) error {
	b, err := base64.RawURLEncoding.Strict().DecodeString(key)
	if err != nil {
		return errors.New("not base64url without padding")
	}
	if _, err := mlkem.NewEncapsulationKey768(b); err != nil {
		return errors.New("not an ML-KEM-768 encapsulation key")
	}
	return nil
}

// sealCredential seals credential to the credential_key key of begin-login.
// It gives base64url without padding of the ML-KEM-768 ciphertext, the
// AES-256-GCM nonce, and the credential sealed with AES-256-GCM. The AES
// key is the 32-byte ML-KEM shared secret; the additional data is
// SealedCredentialAD.
func sealCredential(key, credential string) (string, error) {
	b, err := base64.RawURLEncoding.Strict().DecodeString(key)
	if err != nil {
		return "", fmt.Errorf("credential key: %w", err)
	}
	ek, err := mlkem.NewEncapsulationKey768(b)
	if err != nil {
		return "", fmt.Errorf("credential key: %w", err)
	}
	secret, ciphertext := ek.Encapsulate()
	block, err := aes.NewCipher(secret)
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	nonce := make([]byte, gcm.NonceSize())
	rand.Read(nonce)
	out := append(ciphertext, nonce...)
	out = gcm.Seal(out, nonce, []byte(credential), []byte(SealedCredentialAD))
	return base64.RawURLEncoding.EncodeToString(out), nil
}

// identityText is the stored form of an identity hint: "user@domain" or
// "domain", in lowercase.
func identityText(id linkkeys.Identity) string {
	if id.Username == "" {
		return id.Domain
	}
	return strings.ToLower(id.Username + "@" + id.Domain)
}

// checkReturnURL checks return_url against the redirect_uris of the
// audience (section 8.2): its origin must be an origin in the list, or its
// scheme a reverse-DNS scheme in the list. The origin is compared after
// parsing, so "https://app.example.local.evil.example" does not match
// "https://app.example.local".
func checkReturnURL(raw string, redirectURIs []string) (string, error) {
	u, err := url.Parse(raw)
	if err != nil || len(raw) > maxReturnURL || u.User != nil || u.Fragment != "" {
		return "", errors.New("not a URL of at most 512 bytes with no user and no fragment")
	}
	for _, r := range redirectURIs {
		if o, ok := originOf(r); ok {
			if u.Opaque == "" && u.Host != "" && strings.EqualFold(u.Scheme+"://"+u.Host, o) {
				return u.String(), nil
			}
		} else if privateScheme(u) && u.Scheme == strings.TrimSuffix(strings.ToLower(r), ":") {
			return u.String(), nil
		}
	}
	return "", errors.New("its origin or scheme is not in the redirect_uris of the client")
}

// originOf gives the origin of an http or https entry of redirect_uris, in
// lowercase. Another entry (a reverse-DNS scheme) has no origin.
func originOf(entry string) (string, bool) {
	u, err := url.Parse(entry)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" || u.User != nil {
		return "", false
	}
	return strings.ToLower(u.Scheme + "://" + u.Host), true
}

var schemeRE = regexp.MustCompile(`^[a-z][a-z0-9-]*(\.[a-z0-9-]+)+$`)

// privateScheme reports whether u uses a reverse-DNS private-use scheme of a
// native app (RFC 8252 section 7.1), for example "org.example.app:/done".
// Another app that claims the scheme gets only the code, which is useless
// without the login_id.
func privateScheme(u *url.URL) bool {
	return schemeRE.MatchString(u.Scheme) && u.Host == "" && u.Opaque == ""
}

func (s *Service) PollLogin(ctx context.Context, req api.PollLoginRequest) (api.PollLoginResponse, error) {
	if !strings.HasPrefix(req.LoginId, "lgn_") {
		return api.PollLoginResponse{}, rpc.NotFound("unknown login")
	}
	wait := DefaultPoll
	if req.WaitMs != nil {
		wait = min(time.Duration(*req.WaitMs)*time.Millisecond, MaxPollWait)
	}
	interval := s.cfg.PollInterval
	if interval == 0 {
		interval = 250 * time.Millisecond
	}
	h := store.Hash(req.LoginId)
	deadline := time.Now().Add(wait)
	for {
		l, err := s.cfg.DB.LoginByID(ctx, h)
		if errors.Is(err, store.ErrNotFound) {
			return api.PollLoginResponse{}, rpc.NotFound("unknown login")
		}
		if err != nil {
			return api.PollLoginResponse{}, err
		}
		if resp, final, err := s.pollResult(ctx, l, req.Code); final || err != nil {
			return resp, err
		}
		if time.Now().After(deadline) {
			return api.PollLoginResponse{Status: "pending", ExpiresMs: ptr(uint64(l.ExpiresMs))}, nil
		}
		select {
		case <-ctx.Done():
			return api.PollLoginResponse{}, ctx.Err()
		case <-time.After(interval):
		}
	}
}

var codeRE = regexp.MustCompile(`^lcd_[A-Za-z0-9_-]{43}$`)

func (s *Service) pollResult(ctx context.Context, l store.Login, code *string) (api.PollLoginResponse, bool, error) {
	switch l.Status {
	case store.LoginFailed:
		return api.PollLoginResponse{Status: "failed"}, true, nil
	case store.LoginDelivered:
		return api.PollLoginResponse{Status: "complete", Subject: ptr(l.Subject)}, true, nil
	case store.LoginComplete:
		// The code works until the login expires: the code page says so.
		expired := s.now().UnixMilli() >= l.ExpiresMs
		if !expired && (code == nil || *code == "") {
			return api.PollLoginResponse{Status: "needs_code", Subject: ptr(l.Subject), ExpiresMs: ptr(uint64(l.ExpiresMs))}, true, nil
		}
		if expired || !codeRE.MatchString(*code) || !equal(store.Hash(*code), l.CodeHash) {
			// A wrong or expired code fails the login, and its session
			// ends: the credential of the login never works.
			if _, err := s.cfg.DB.MarkLogin(ctx, l.LoginHash, store.LoginComplete, store.LoginFailed, store.LoginChange{}); err != nil && !errors.Is(err, store.ErrNotFound) {
				return api.PollLoginResponse{}, true, err
			}
			if err := s.cfg.DB.EndSession(ctx, l.SID, s.now().UnixMilli()); err != nil {
				return api.PollLoginResponse{}, true, err
			}
			why := "wrong_code"
			if expired {
				why = "code_expired"
			}
			s.log().Warn("sign-in refused", "code", why, "sub", l.Subject, "client", l.Client, "sid", l.SID)
			return api.PollLoginResponse{Status: "failed"}, true, nil
		}
		credential, err := s.cfg.DB.TakeCredential(ctx, l.LoginHash, l.CodeHash)
		if errors.Is(err, store.ErrNotFound) { // another poll took it
			return api.PollLoginResponse{Status: "complete", Subject: ptr(l.Subject)}, true, nil
		}
		if err != nil {
			return api.PollLoginResponse{}, true, err
		}
		// The credential was signed by linkchain: its exp is the session end
		// in whole seconds, or the strong cap.
		pc, err := peekClaims(credential)
		if err != nil {
			return api.PollLoginResponse{}, true, err
		}
		resp := api.PollLoginResponse{Status: "complete", Credential: &credential, Subject: ptr(l.Subject),
			ExpiresMs: ptr(uint64(pc.Exp) * 1000)}
		if l.CredentialKey != "" {
			// The key of begin-login never changes, so the login read before
			// the take has it. The plain credential never goes out.
			sealed, err := sealCredential(l.CredentialKey, credential)
			if err != nil {
				// The credential left the database and was not delivered:
				// its session ends, so it never works.
				if eerr := s.cfg.DB.EndSession(ctx, l.SID, s.now().UnixMilli()); eerr != nil {
					s.log().Error("end session", "err", eerr)
				}
				return api.PollLoginResponse{}, true, err
			}
			resp.Credential, resp.SealedCredential = nil, &sealed
		}
		s.log().Info("credential delivered", "sub", l.Subject, "client", l.Client, "sid", l.SID, "sealed", l.CredentialKey != "")
		return resp, true, nil
	}
	if now := s.now().UnixMilli(); now >= l.ExpiresMs {
		// The credential key of an expired login leaves the database.
		if l.CredentialKey != "" {
			if err := s.cfg.DB.ExpireLogin(ctx, l.LoginHash, now); err != nil {
				return api.PollLoginResponse{}, true, err
			}
		}
		return api.PollLoginResponse{Status: "failed"}, true, nil
	}
	return api.PollLoginResponse{}, false, nil
}

// startSession makes the session of a person who signed in now, and the
// credential of that session (sections 4.5 and 8.3): aud and client_id
// linkchain, sid, and exp at the session end: the idle end, never after
// the max end. A person who can get a strong scope gets at most StrongTTL
// (section 6.4).
func (s *Service) startSession(ctx context.Context, subject, name string) (store.Session, string, error) {
	now := s.now()
	start := now.UnixMilli()
	maxEnd := start + s.cfg.SessionMax.Milliseconds()
	sess := store.Session{SID: "ses_" + randomToken(), Subject: subject, Name: name, StartedMs: start,
		IdleEndMs: min(start+s.cfg.SessionIdle.Milliseconds(), maxEnd), MaxEndMs: maxEnd}
	strong, err := s.canGetStrong(ctx, subject)
	if err != nil {
		return store.Session{}, "", err
	}
	if err := s.cfg.DB.CreateSession(ctx, sess); err != nil {
		return store.Session{}, "", err
	}
	expMs := sess.IdleEndMs
	if strong {
		expMs = min(expMs, start+StrongTTL.Milliseconds())
	}
	c := token.Claims{Iss: s.cfg.PublicURL, Sub: subject, Aud: Audience, ClientID: Audience, Name: name, Sid: sess.SID,
		Iat: now.Unix(), Exp: expMs / 1000, Jti: randomJTI()}
	credential, err := s.issue(c, s.signing)
	if err != nil {
		return store.Session{}, "", err
	}
	return sess, credential, nil
}

func (s *Service) WhoAmI(ctx context.Context, _ api.WhoAmIRequest) (api.WhoAmIResponse, error) {
	c, err := callerClaims(ctx)
	if err != nil {
		return api.WhoAmIResponse{}, err
	}
	scope := strings.Fields(c.Scope)
	if scope == nil {
		scope = []string{}
	}
	var name *string
	if c.Name != "" {
		name = &c.Name
	}
	return api.WhoAmIResponse{Subject: c.Sub, Audience: c.Aud, Scope: scope, ExpiresMs: uint64(c.Exp) * 1000, Name: name}, nil
}

func (s *Service) EndSession(ctx context.Context, _ api.EndSessionRequest) (api.EndSessionResponse, error) {
	c, err := callerClaims(ctx)
	if err != nil {
		return api.EndSessionResponse{}, err
	}
	if c.Aud != Audience || !strings.HasPrefix(c.Sub, "user:") || c.Sid == "" {
		return api.EndSessionResponse{}, rpc.Denied("only a person's credential can end its session")
	}
	if err := s.cfg.DB.EndSession(ctx, c.Sid, s.now().UnixMilli()); err != nil {
		return api.EndSessionResponse{}, err
	}
	s.log().Info("session ended", "sub", c.Sub, "sid", c.Sid)
	return api.EndSessionResponse{}, nil
}

func ptr[T any](v T) *T { return &v }

// randomToken gives 32 random bytes in base64url (43 characters).
func randomToken() string {
	b := make([]byte, 32)
	rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

// randomJTI gives a jti: 16 random bytes in base64url (section 4.1).
func randomJTI() string {
	b := make([]byte, 16)
	rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

func equal(a, b string) bool { return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1 }
