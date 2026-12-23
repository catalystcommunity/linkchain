package server

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	api "github.com/catalystcommunity/linkchain/api"
	"github.com/catalystcommunity/linkchain/internal/linkkeys"
	"github.com/catalystcommunity/linkchain/internal/rpc"
	"github.com/catalystcommunity/linkchain/internal/store"
	"github.com/catalystcommunity/linkchain/internal/token"
	regularrp "github.com/catalystcommunity/linkkeys/sdks/regular-rp/go"
)

// Handler gives the routes of linkchain: the TokenService and the
// AdminService at /rpc/, /login/start, /login/forget, and /login/callback,
// and the key routes GET /jwks/<audience>.json and GET
// /.well-known/jwks.json. Each request has a body of at most MaxBody bytes.
func (s *Service) Handler() http.Handler {
	rs := &rpc.Server{
		Verifier: verifier{s},
		// exchange needs no bearer token: its subject_token is the proof.
		Anonymous: map[string]bool{"TokenService/begin-login": true, "TokenService/poll-login": true, "TokenService/exchange": true},
		MaxBody:   MaxBody,
		Log:       s.log(),
	}
	rs.Register("TokenService", api.TokenServiceOps(s))
	rs.Register("AdminService", api.AdminServiceOps(s))
	m := http.NewServeMux()
	m.Handle("/rpc/", s.cors(rs))
	m.HandleFunc("GET /login/start", s.startPage)
	m.HandleFunc("POST /login/start", s.startPost)
	m.HandleFunc("POST /login/forget", s.forget)
	m.HandleFunc("POST /login/callback", s.callback)
	m.HandleFunc("GET /jwks/{file}", s.audienceJWKS)
	m.HandleFunc("GET /.well-known/jwks.json", s.wellKnownJWKS)
	return limitBody(s.withClientIP(m))
}

// JWKSMaxAge is the Cache-Control max-age of the key routes (section 4.3).
const JWKSMaxAge = 300

// audienceJWKS serves GET /jwks/<audience>.json: the public keys of the
// algorithm of the audience only (section 4.3). An ML-DSA audience gets all
// ML-DSA-44 keys; an EdDSA audience gets only the EdDSA keys of that
// audience. An unknown audience is 404.
func (s *Service) audienceJWKS(w http.ResponseWriter, r *http.Request) {
	name, ok := strings.CutSuffix(r.PathValue("file"), ".json")
	if !ok || name == "" {
		writeError(w, rpc.NotFound("not found"))
		return
	}
	a, err := s.cfg.DB.GetAudience(r.Context(), name)
	if errors.Is(err, store.ErrNotFound) {
		writeError(w, rpc.NotFound("unknown_audience: %q is not an audience", name))
		return
	}
	if err != nil {
		s.log().Error("jwks", "aud", name, "err", err)
		writeError(w, rpc.Unavailable("the audiences are not available"))
		return
	}
	s.writeJWKS(w, s.audienceKeys(a.Name, a.Alg))
}

// wellKnownJWKS serves GET /.well-known/jwks.json: the ML-DSA-44 keys only.
func (s *Service) wellKnownJWKS(w http.ResponseWriter, _ *http.Request) {
	s.writeJWKS(w, s.mldsaKeys())
}

// writeJWKS writes a JWK set of the public keys: each key with alg, kid, and
// use "sig", and no private member (token.Key.PublicJWK).
func (s *Service) writeJWKS(w http.ResponseWriter, keys []*token.Key) {
	set := struct {
		Keys []json.RawMessage `json:"keys"`
	}{Keys: []json.RawMessage{}}
	for _, k := range keys {
		b, err := k.PublicJWK()
		if err != nil {
			s.log().Error("jwks", "kid", k.KID(), "err", err)
			writeError(w, rpc.Errorf(http.StatusInternalServerError, "internal error"))
			return
		}
		set.Keys = append(set.Keys, b)
	}
	h := w.Header()
	h.Set("Content-Type", "application/json")
	h.Set("Cache-Control", "max-age="+strconv.Itoa(JWKSMaxAge))
	json.NewEncoder(w).Encode(set)
}

func writeError(w http.ResponseWriter, e *rpc.Error) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(e.Code)
	json.NewEncoder(w).Encode(e)
}

// limitBody refuses a body larger than MaxBody before any handler reads it
// (section 8.4).
func limitBody(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.ContentLength > MaxBody {
			writeError(w, rpc.Errorf(http.StatusRequestEntityTooLarge, "request body larger than %d bytes", MaxBody))
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, MaxBody)
		next.ServeHTTP(w, r)
	})
}

// cors sends CORS headers only for an origin in the redirect_uris of an
// audience (section 8.2). A preflight from another origin gets 403.
func (s *Service) cors(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		origin := r.Header.Get("Origin")
		if origin == "" {
			next.ServeHTTP(w, r)
			return
		}
		w.Header().Add("Vary", "Origin")
		auds, err := s.cfg.DB.ListAudiences(r.Context())
		if err != nil {
			writeError(w, rpc.Unavailable("the audiences are not available"))
			return
		}
		allowed := false
		for _, a := range auds {
			for _, e := range a.RedirectURIs {
				if o, ok := originOf(e); ok && strings.EqualFold(o, origin) {
					allowed = true
				}
			}
		}
		if allowed {
			h := w.Header()
			h.Set("Access-Control-Allow-Origin", origin)
			if r.Method == http.MethodOptions {
				h.Set("Access-Control-Allow-Methods", "POST")
				h.Set("Access-Control-Allow-Headers", "Authorization, Content-Type")
				h.Set("Access-Control-Max-Age", "600")
				w.WriteHeader(http.StatusNoContent)
				return
			}
		} else if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		next.ServeHTTP(w, r)
	})
}

var startRE = regexp.MustCompile(`^lst_[A-Za-z0-9_-]{43}$`)

func (s *Service) startPage(w http.ResponseWriter, r *http.Request) {
	t := r.URL.Query().Get("t")
	if !startRE.MatchString(t) {
		render(w, http.StatusNotFound, unknownLinkPage())
		return
	}
	l, err := s.cfg.DB.LoginByStart(r.Context(), store.Hash(t))
	if errors.Is(err, store.ErrNotFound) {
		render(w, http.StatusNotFound, unknownLinkPage())
		return
	}
	if err != nil {
		render(w, http.StatusServiceUnavailable, unavailablePage(stepConfirm, ""))
		return
	}
	if v, gone := s.goneLink(l); gone {
		render(w, http.StatusGone, v)
		return
	}
	v := startView(t, l)
	if !l.ChooseIdentity {
		aud, err := s.cfg.DB.GetAudience(r.Context(), l.Client)
		if err != nil {
			render(w, http.StatusServiceUnavailable, unavailablePage(stepConfirm, l.Client))
			return
		}
		// "Use another identity" (another=1) shows the empty field.
		if l.Identity == "" && !r.URL.Query().Has("another") {
			v.Remembered = rememberedIdentity(r, aud.AllowedDomains)
		}
		// A web or app sign-in with a known and allowed identity goes
		// straight to LinkKeys, with no click. This does not open a login
		// CSRF: the binding cookie goes to the browser that opened the
		// start link, so only that browser can complete the callback, and
		// the code goes only to the return_url, a redirect of the audience
		// that begin-login checked. Only the client that began the login
		// holds login_id, and poll-login needs login_id and the code. A
		// sign-in with no return_url (CLI or device) shows the code to the
		// person to copy: a link from another person must not get that code
		// without a click here, so it always shows the page.
		id, err := linkkeys.ParseIdentity(cmp.Or(l.Identity, v.Remembered))
		if l.ReturnURL != "" && err == nil && slices.Contains(aud.AllowedDomains, id.Domain) {
			s.toLinkKeys(w, r, l, id)
			return
		}
	}
	render(w, http.StatusOK, v)
}

// identityCookie is the cookie of the identity that last signed in in this
// browser (user@domain). It has no authority: it only fills in the
// identity of the start. The one sign-in session stays at LinkKeys.
const identityCookie = "linkchain_identity"

// accountCookie is the cookie of the account that last signed in in this
// browser: user_id@domain of the verified assertion, in lowercase. It has
// no authority: it only lets the callback refuse a sign-in that LinkKeys
// completed for the same account as before (identityMismatch).
const accountCookie = "linkchain_account"

// identityCookieAge is the life of identityCookie and accountCookie: about
// 400 days, the longest that browsers keep a cookie.
const identityCookieAge = 400 * 24 * 60 * 60

// setRememberCookie sets the cookie name (identityCookie or accountCookie)
// to value; an empty value deletes it. The IDP posts the callback from its
// own site, and a cross-site POST carries only SameSite=None cookies, so
// the callback reads these cookies (identityMismatch) only when they are
// SameSite=None; Secure.
func setRememberCookie(w http.ResponseWriter, name, value string) {
	age := identityCookieAge
	if value == "" {
		age = -1
	}
	http.SetCookie(w, &http.Cookie{Name: name, Value: value, Path: "/login", MaxAge: age,
		HttpOnly: true, Secure: true, SameSite: http.SameSiteNoneMode})
}

// setBindingCookie sets the binding cookie name of a started login to
// value for age seconds; an empty value deletes it. It is the pending-login
// cookie of the SDK (regularrp.PendingLoginCookie: SameSite=None; Secure;
// HttpOnly), because the IDP posts the callback cross-site and the callback
// needs it, with the path of the callback only.
func setBindingCookie(w http.ResponseWriter, name, value string, age int) {
	if value == "" {
		age = -1
	}
	c := regularrp.PendingLoginCookie(name, value, time.Duration(age)*time.Second)
	c.Path = "/login/callback"
	http.SetCookie(w, c)
}

// rememberedIdentity gives the identity of identityCookie when it is valid
// and its domain is in allowed; "" otherwise. A cookie of a domain that is
// not allowed stays: another audience can allow it.
func rememberedIdentity(r *http.Request, allowed []string) string {
	c, err := r.Cookie(identityCookie)
	if err != nil {
		return ""
	}
	id, err := linkkeys.ParseIdentity(c.Value)
	if err != nil || !slices.Contains(allowed, id.Domain) {
		return ""
	}
	return identityText(id)
}

// goneLink gives the page of a start link that was used or expired.
func (s *Service) goneLink(l store.Login) (view, bool) {
	if l.Status != store.LoginPending {
		return linkUsedPage(l.Client), true
	}
	if s.now().UnixMilli() >= l.ExpiresMs {
		return linkExpiredPage(l.Client), true
	}
	return view{}, false
}

// startView is the start page of the login l with the start token t.
func startView(t string, l store.Login) view {
	return view{Kind: pageStart, Step: stepConfirm, App: l.Client, ReturnOrigin: returnOrigin(l.ReturnURL),
		Title: l.Client + " wants you to sign in with LinkKeys", Start: t, Identity: l.Identity}
}

// sameOrigin accepts a form post only from the linkchain origin. Without
// this check, another site could post the start token from the victim's
// browser and set the binding cookie there.
func (s *Service) sameOrigin(r *http.Request) bool {
	if site := r.Header.Get("Sec-Fetch-Site"); site != "" && site != "same-origin" {
		return false
	}
	o := r.Header.Get("Origin")
	return o != "" && strings.EqualFold(strings.TrimRight(o, "/"), s.cfg.PublicURL)
}

func cookieName(stateHash string) string { return "linkchain_login_" + stateHash[:16] }

func (s *Service) startPost(w http.ResponseWriter, r *http.Request) {
	if !s.sameOrigin(r) {
		render(w, http.StatusForbidden, crossSitePage())
		return
	}
	ctx := r.Context()
	t := r.PostFormValue("t")
	if !startRE.MatchString(t) {
		render(w, http.StatusGone, unknownLinkPage())
		return
	}
	l, err := s.cfg.DB.LoginByStart(ctx, store.Hash(t))
	if errors.Is(err, store.ErrNotFound) {
		render(w, http.StatusGone, unknownLinkPage())
		return
	}
	if err != nil {
		render(w, http.StatusServiceUnavailable, unavailablePage(stepConfirm, ""))
		return
	}
	if v, gone := s.goneLink(l); gone {
		render(w, http.StatusGone, v)
		return
	}
	// The identity of begin-login, or the one that the person gives here.
	// A wrong identity keeps the link, so the person can correct it.
	again := startView(t, l)
	raw := l.Identity
	if raw == "" {
		raw = r.PostFormValue("identity")
		again.Entered = raw
	}
	id, err := linkkeys.ParseIdentity(raw)
	if err != nil {
		again.What = "Give your identity as user@domain or domain."
		again.Do = "For example: alice@example.com, or example.com."
		render(w, http.StatusBadRequest, again)
		return
	}
	aud, err := s.cfg.DB.GetAudience(ctx, l.Client)
	if err != nil {
		render(w, http.StatusServiceUnavailable, unavailablePage(stepConfirm, l.Client))
		return
	}
	if !slices.Contains(aud.AllowedDomains, id.Domain) {
		again.What, again.Do = domainProblem(id.Domain, aud.Name)
		render(w, http.StatusForbidden, again)
		return
	}
	s.toLinkKeys(w, r, l, id)
}

// forget serves POST /login/forget (same origin only): it deletes the
// remembered identity and account of this browser. Then it shows the start page again,
// with the empty identity field, when the start link t still works, and
// otherwise a short page.
func (s *Service) forget(w http.ResponseWriter, r *http.Request) {
	if !s.sameOrigin(r) {
		render(w, http.StatusForbidden, crossSitePage())
		return
	}
	setRememberCookie(w, identityCookie, "")
	setRememberCookie(w, accountCookie, "")
	t := r.PostFormValue("t")
	var l store.Login
	if startRE.MatchString(t) {
		var err error
		if l, err = s.cfg.DB.LoginByStart(r.Context(), store.Hash(t)); err == nil {
			if _, gone := s.goneLink(l); !gone {
				v := startView(t, l)
				v.Forgotten = true
				render(w, http.StatusOK, v)
				return
			}
		}
	}
	render(w, http.StatusOK, forgottenPage(l.Client, l.ReturnURL))
}

// toLinkKeys continues the pending login l with the checked identity id:
// it marks the start link used, sets the binding cookie, signs the LinkKeys
// request, and sends the browser to the IDP authorize entry: a 303
// redirect when the request fits in a URL, else a page that posts the
// request with an auto-submitting form. POST /login/start and the GET with
// no click (startPage) both use it.
func (s *Service) toLinkKeys(w http.ResponseWriter, r *http.Request, l store.Login, id linkkeys.Identity) {
	ctx, app := r.Context(), l.Client
	now := s.now()
	// The start link works one time: from here on, it is used.
	binding := randomToken()
	l, err := s.cfg.DB.MarkLogin(ctx, l.LoginHash, store.LoginPending, store.LoginStarted, store.LoginChange{CookieHash: store.Hash(binding)})
	if errors.Is(err, store.ErrNotFound) {
		render(w, http.StatusGone, linkUsedPage(app))
		return
	}
	if err != nil {
		render(w, http.StatusServiceUnavailable, unavailablePage(stepConfirm, app))
		return
	}
	authz, p, err := s.cfg.LinkKeys.Begin(ctx, id, s.cfg.PublicURL+"/login/callback")
	stateHash := store.Hash(p.State)
	if err == nil {
		// Keep the selected identity domain and the nonce: the callback
		// verifies the assertion with them. Keep also the identity of the
		// request: the callback remembers it in the browser.
		_, err = s.cfg.DB.MarkLogin(ctx, l.LoginHash, store.LoginStarted, store.LoginStarted, store.LoginChange{
			StateHash: stateHash, Domain: p.Domain, Nonce: p.Nonce, APIBase: p.APIBase, Identity: identityText(id)})
	}
	if err != nil {
		s.log().Error("sign-in start failed", "client", l.Client, "domain", id.Domain, "err", linkkeys.Why(err))
		if _, ferr := s.cfg.DB.MarkLogin(context.WithoutCancel(ctx), l.LoginHash, store.LoginStarted, store.LoginFailed, store.LoginChange{}); ferr != nil {
			s.log().Error("fail login", "err", ferr)
		}
		render(w, http.StatusServiceUnavailable, problem(stepLinkKeys, l.Client, "LinkKeys is not available",
			"linkchain could not reach LinkKeys for "+id.Domain+".",
			"Wait a minute, then start the sign-in again in "+l.Client+"."))
		return
	}
	setBindingCookie(w, cookieName(stateHash), binding, int(time.UnixMilli(l.ExpiresMs).Sub(now).Seconds())+1)
	if !authz.Redirect() {
		render(w, http.StatusOK, autoPostPage(app, authz))
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	http.Redirect(w, r, authz.URL(), http.StatusSeeOther)
}

// callback serves POST /login/callback: the IDP page posts the field
// encrypted_token (application/x-www-form-urlencoded) to the signed
// callback URL, which has lk_state. The token comes only from the body
// (regularrp.CallbackEncryptedToken of a POST reads only the form body),
// never from the query: the route takes no GET. The post is cross-site,
// so the cookies that the callback reads are SameSite=None
// (setBindingCookie, setRememberCookie).
func (s *Service) callback(w http.ResponseWriter, r *http.Request) {
	state := r.URL.Query().Get("lk_state")
	// A post with no token fails in Complete, after the login is taken.
	enc, _ := regularrp.CallbackEncryptedToken(r)
	if state == "" || len(state) > 256 {
		render(w, http.StatusBadRequest, problem(stepLinkKeys, "", "This sign-in callback is not complete",
			"The address that brought you here has no sign-in state.", startAgain("")))
		return
	}
	ctx := r.Context()
	unknown := problem(stepLinkKeys, "", "This sign-in link was already used",
		"This sign-in callback is unknown or was already used. Each sign-in works one time.", startAgain(""))
	l, err := s.cfg.DB.LoginByState(ctx, store.Hash(state))
	if err == nil {
		// One time: a replayed callback finds no started login.
		l, err = s.cfg.DB.MarkLogin(ctx, l.LoginHash, store.LoginStarted, store.LoginCompleting, store.LoginChange{})
	}
	if errors.Is(err, store.ErrNotFound) {
		render(w, http.StatusConflict, unknown)
		return
	}
	if err != nil {
		render(w, http.StatusServiceUnavailable, unavailablePage(stepLinkKeys, ""))
		return
	}
	app := l.Client
	finish := func(status int, code string, v view) {
		// The login fails also when the browser goes away.
		if _, err := s.cfg.DB.MarkLogin(context.WithoutCancel(ctx), l.LoginHash, store.LoginCompleting, store.LoginFailed, store.LoginChange{}); err != nil {
			s.log().Error("fail login", "err", err)
		}
		s.log().Warn("sign-in refused", "code", code, "client", l.Client, "domain", l.Domain)
		v.Back = backLink(l.ReturnURL)
		render(w, status, v)
	}
	c, err := r.Cookie(cookieName(l.StateHash))
	if err != nil || !equal(store.Hash(c.Value), l.CookieHash) {
		finish(http.StatusForbidden, "browser_mismatch", problem(stepLinkKeys, app, "Finish the sign-in in the browser that started it",
			"This browser did not start this sign in, so linkchain stopped it to keep your account safe.",
			"Start the sign-in again in "+app+", and finish it in this browser."))
		return
	}
	setBindingCookie(w, c.Name, "", 0)
	if s.now().UnixMilli() >= l.ExpiresMs {
		finish(http.StatusGone, "expired", problem(stepLinkKeys, app, "This sign-in expired",
			"The sign-in expired before LinkKeys sent you back. A sign-in works for "+minutesText(LoginTTL)+".", startAgain(app)))
		return
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
	defer cancel()
	// The domain and the nonce are those of the start of this browser,
	// never values of the callback.
	v, err := s.cfg.LinkKeys.Complete(ctx, linkkeys.Pending{Nonce: l.Nonce, Domain: l.Domain, APIBase: l.APIBase}, enc)
	if err != nil {
		var le *linkkeys.LoginError
		if errors.As(err, &le) {
			finish(http.StatusForbidden, le.Code, linkKeysRefusedPage(app, le.Code))
		} else {
			s.log().Error("sign-in callback", "err", linkkeys.Why(err))
			finish(http.StatusBadGateway, "linkkeys_unavailable", linkKeysFailedPage(app))
		}
		return
	}
	// On a shared computer, LinkKeys can still have the session of the
	// account that signed in before, and send it back with no prompt. When
	// the person asked for another identity than the remembered one, and
	// LinkKeys sends back the remembered account, stop the sign-in. The
	// handle claim is free text that the person sets, so it is not compared.
	// This check only refuses: the subject stays user_id@domain of the
	// verified assertion.
	if remembered, same := identityMismatch(r, l.Identity, v); same {
		finish(http.StatusForbidden, "identity_mismatch", identityMismatchPage(app, l.Identity, remembered, l.Domain))
		return
	}
	subject, err := s.subject(ctx, l.Client, v)
	if err != nil {
		finish(http.StatusForbidden, "subject_not_permitted", err.(*pageErr).v)
		return
	}
	sess, credential, err := s.startSession(ctx, subject, displayName(v))
	if err != nil {
		s.log().Error("start session", "err", err)
		finish(http.StatusServiceUnavailable, "session_failed", notSavedPage(app))
		return
	}
	// The code goes only to this browser. The program that polls must show
	// it, so a person who signs in with a link that someone else started
	// does not give that person a credential.
	code := "lcd_" + randomToken()
	if _, err := s.cfg.DB.MarkLogin(ctx, l.LoginHash, store.LoginCompleting, store.LoginComplete, store.LoginChange{
		Subject: subject, Credential: credential, CodeHash: store.Hash(code), SID: sess.SID}); err != nil {
		s.log().Error("complete login", "err", err)
		s.cfg.DB.EndSession(ctx, sess.SID, s.now().UnixMilli())
		render(w, http.StatusServiceUnavailable, notSavedPage(app))
		return
	}
	s.log().Info("sign-in", "sub", subject, "client", l.Client, "sid", sess.SID, "user_id", v.UserID, "domain", v.Domain)
	// Remember the identity for the next start in this browser: the identity
	// of the LinkKeys request, whose domain the assertion verified. The
	// handle claim does not give the value. A sign-in with another identity
	// replaces the cookie. Remember also the account, for identityMismatch.
	if l.Identity != "" {
		setRememberCookie(w, identityCookie, l.Identity)
	}
	setRememberCookie(w, accountCookie, accountText(v))
	if l.ReturnURL != "" {
		// Same tab: the client page polls with its login_id and the code.
		u, _ := url.Parse(l.ReturnURL)
		q := u.Query()
		q.Set("code", code)
		u.RawQuery = q.Encode()
		w.Header().Set("Cache-Control", "no-store")
		http.Redirect(w, r, u.String(), http.StatusSeeOther)
		return
	}
	name := sess.Name
	if name == "" {
		name = subject
	}
	// The code works one time, until the login expires (pollResult).
	render(w, http.StatusOK, view{Kind: pageCode, Step: stepBack, App: app, Title: "Signed in as " + name, Name: name,
		Code: code, Life: minutesText(time.UnixMilli(l.ExpiresMs).Sub(s.now()))})
}

// accountText is the account of a verified sign-in for accountCookie:
// user_id@domain, in lowercase.
func accountText(v linkkeys.Verified) string {
	return strings.ToLower(v.UserID + "@" + v.Domain)
}

// identityMismatch reports whether LinkKeys sent back the same account as
// before for a request of another identity: the request requested has a
// user, the browser remembers a valid identity that is not requested
// (ignoring case), and the remembered account (accountCookie) is the
// account of v. It also gives the remembered identity.
func identityMismatch(r *http.Request, requested string, v linkkeys.Verified) (string, bool) {
	req, err := linkkeys.ParseIdentity(requested)
	if err != nil || req.Username == "" {
		return "", false
	}
	ic, err := r.Cookie(identityCookie)
	if err != nil {
		return "", false
	}
	id, err := linkkeys.ParseIdentity(ic.Value)
	if err != nil {
		return "", false
	}
	remembered := identityText(id)
	if strings.EqualFold(remembered, identityText(req)) {
		return "", false
	}
	ac, err := r.Cookie(accountCookie)
	if err != nil || ac.Value != accountText(v) {
		return "", false
	}
	return remembered, true
}

var userIDRE = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

// subject admits a verified sign-in and names it user:<user_id>@<domain>
// (section 3.1). Its error is a *pageErr. The domain must be in the allowed list of the client
// audience now. The LinkKeys user ID is a UUID and does not change. A
// handle can change or repeat, so it is only a display name.
func (s *Service) subject(ctx context.Context, client string, v linkkeys.Verified) (string, error) {
	d, uid := strings.ToLower(v.Domain), strings.ToLower(v.UserID)
	aud, err := s.cfg.DB.GetAudience(ctx, client)
	if err != nil || !slices.Contains(aud.AllowedDomains, d) {
		return "", &pageErr{domainPage(stepLinkKeys, client, d)}
	}
	if !userIDRE.MatchString(uid) {
		return "", &pageErr{problem(stepLinkKeys, client, "LinkKeys sent a user ID that is not valid",
			"The LinkKeys user ID is not valid.", "Ask the admin of linkchain for help.")}
	}
	return "user:" + uid + "@" + d, nil
}

// displayName is the name to show for a sign-in, or "" when there is none.
func displayName(v linkkeys.Verified) string {
	n := strings.TrimSpace(v.DisplayName)
	if n == "" {
		n = strings.TrimSpace(v.Handle)
	}
	if r := []rune(n); len(r) > 80 {
		n = string(r[:80])
	}
	return n
}
