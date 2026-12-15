package server

import (
	"context"
	"encoding/json"
	"errors"
	"html/template"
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
)

// Handler gives the routes of linkchain: the TokenService and the
// AdminService at /rpc/, /login/start and /login/callback, and the key
// routes GET /jwks/<audience>.json and GET /.well-known/jwks.json. Each
// request has a body of at most MaxBody bytes.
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
	m.HandleFunc("GET /login/callback", s.callback)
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

var page = template.Must(template.New("p").Parse(`<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>linkchain sign in</title><style>body{font-family:system-ui,sans-serif;max-width:32rem;margin:3rem auto;padding:0 1rem;line-height:1.5}
button,input{font-size:1rem;padding:.5rem}</style></head><body>
<h1>{{.Title}}</h1>{{if .Text}}<p>{{.Text}}</p>{{end}}
{{if .Code}}<p><code style="font-size:1.1rem">{{.Masked}}</code></p>
<p><button type="button" id="copy" data-code="{{.Code}}">Copy code</button></p>
<script nonce="{{.Nonce}}">document.getElementById("copy").onclick=function(){var b=this;navigator.clipboard.writeText(b.dataset.code).then(function(){b.textContent="Copied"},function(){b.textContent="Copy failed"})}</script>{{end}}
{{if .Start}}<form method="post" action="start"><input type="hidden" name="t" value="{{.Start}}">
<p>{{if .Identity}}Identity: <b>{{.Identity}}</b>{{else}}<label>Identity (user@domain or domain)<br><input name="identity" required autocomplete="username"></label>{{end}}<br>Program: <b>{{.Client}}</b></p>
<p>Continue only if you started this sign-in.</p>
<button type="submit">Continue</button></form>{{end}}
{{if .Back}}<p><a href="{{.Back}}">Back to the program</a></p>{{end}}
</body></html>`))

type view struct {
	Title, Text, Start, Identity, Client, Back, Code string
	Masked, Nonce                                    string // set by render
}

func render(w http.ResponseWriter, code int, v view) {
	h := w.Header()
	h.Set("Content-Type", "text/html; charset=utf-8")
	h.Set("Cache-Control", "no-store")
	// "no-referrer" makes browsers send "Origin: null" on the form post,
	// which sameOrigin refuses. "same-origin" still hides the start token
	// from other origins.
	h.Set("Referrer-Policy", "same-origin")
	h.Set("X-Frame-Options", "DENY")
	csp := "default-src 'none'; style-src 'unsafe-inline'; form-action 'self' https:; frame-ancestors 'none'"
	if v.Code != "" {
		// The page shows only the end of the code. The Copy button needs
		// the one inline script that has this nonce.
		v.Nonce = randomToken()
		v.Masked = strings.Repeat("•", 8) + v.Code[max(0, len(v.Code)-6):]
		csp += "; script-src 'nonce-" + v.Nonce + "'"
	}
	h.Set("Content-Security-Policy", csp)
	w.WriteHeader(code)
	page.Execute(w, v)
}

var startRE = regexp.MustCompile(`^lst_[A-Za-z0-9_-]{43}$`)

func (s *Service) startPage(w http.ResponseWriter, r *http.Request) {
	t := r.URL.Query().Get("t")
	if !startRE.MatchString(t) {
		render(w, http.StatusNotFound, view{Title: "Unknown sign-in link", Text: "Start the sign in again from your program."})
		return
	}
	l, err := s.cfg.DB.LoginByStart(r.Context(), store.Hash(t))
	if errors.Is(err, store.ErrNotFound) {
		render(w, http.StatusNotFound, view{Title: "Unknown sign-in link", Text: "Start the sign in again from your program."})
		return
	}
	if err != nil {
		render(w, http.StatusServiceUnavailable, view{Title: "Sign in is not available", Text: "Try again later."})
		return
	}
	if l.Status != store.LoginPending || s.now().UnixMilli() >= l.ExpiresMs {
		render(w, http.StatusGone, view{Title: "This sign-in link was used or expired", Text: "Start the sign in again from your program."})
		return
	}
	render(w, http.StatusOK, view{Title: "Sign in with LinkKeys", Start: t, Identity: l.Identity, Client: l.Client})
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
		render(w, http.StatusForbidden, view{Title: "Request refused", Text: "The request did not come from the linkchain sign-in page."})
		return
	}
	ctx := r.Context()
	gone := view{Title: "This sign-in link was used or expired", Text: "Start the sign in again from your program."}
	t := r.PostFormValue("t")
	if !startRE.MatchString(t) {
		render(w, http.StatusGone, gone)
		return
	}
	l, err := s.cfg.DB.LoginByStart(ctx, store.Hash(t))
	if errors.Is(err, store.ErrNotFound) {
		render(w, http.StatusGone, gone)
		return
	}
	if err != nil {
		render(w, http.StatusServiceUnavailable, view{Title: "Sign in is not available", Text: "Try again later."})
		return
	}
	now := s.now()
	if l.Status != store.LoginPending || now.UnixMilli() >= l.ExpiresMs {
		render(w, http.StatusGone, gone)
		return
	}
	// The identity of begin-login, or the one that the person gives here.
	// A wrong identity keeps the link, so the person can correct it.
	again := view{Title: "Sign in with LinkKeys", Start: t, Identity: l.Identity, Client: l.Client}
	raw := l.Identity
	if raw == "" {
		raw = r.PostFormValue("identity")
	}
	id, err := linkkeys.ParseIdentity(raw)
	if err != nil {
		again.Text = "Give your identity as user@domain or domain."
		render(w, http.StatusBadRequest, again)
		return
	}
	aud, err := s.cfg.DB.GetAudience(ctx, l.Client)
	if err != nil {
		render(w, http.StatusServiceUnavailable, view{Title: "Sign in is not available", Text: "Try again later."})
		return
	}
	if !slices.Contains(aud.AllowedDomains, id.Domain) {
		again.Text = "People of " + id.Domain + " cannot sign in to " + aud.Name + "."
		render(w, http.StatusForbidden, again)
		return
	}
	// The start link works one time: from here on, it is used.
	binding := randomToken()
	l, err = s.cfg.DB.MarkLogin(ctx, l.LoginHash, store.LoginPending, store.LoginStarted, store.LoginChange{CookieHash: store.Hash(binding)})
	if errors.Is(err, store.ErrNotFound) {
		render(w, http.StatusGone, gone)
		return
	}
	if err != nil {
		render(w, http.StatusServiceUnavailable, view{Title: "Sign in is not available", Text: "Try again later."})
		return
	}
	idpURL, p, err := s.cfg.LinkKeys.Begin(ctx, id, s.cfg.PublicURL+"/login/callback")
	stateHash := store.Hash(p.State)
	if err == nil {
		// Keep the selected identity domain and the nonce: the callback
		// verifies the assertion with them.
		_, err = s.cfg.DB.MarkLogin(ctx, l.LoginHash, store.LoginStarted, store.LoginStarted, store.LoginChange{
			StateHash: stateHash, Domain: p.Domain, Nonce: p.Nonce, APIBase: p.APIBase})
	}
	if err != nil {
		s.log().Error("sign-in start failed", "client", l.Client, "domain", id.Domain, "err", linkkeys.Why(err))
		if _, ferr := s.cfg.DB.MarkLogin(context.WithoutCancel(ctx), l.LoginHash, store.LoginStarted, store.LoginFailed, store.LoginChange{}); ferr != nil {
			s.log().Error("fail login", "err", ferr)
		}
		render(w, http.StatusServiceUnavailable, view{Title: "Sign in is not available", Text: "LinkKeys is not available. Start the sign in again from your program."})
		return
	}
	http.SetCookie(w, &http.Cookie{
		Name: cookieName(stateHash), Value: binding, Path: "/login/callback",
		MaxAge: int(time.UnixMilli(l.ExpiresMs).Sub(now).Seconds()) + 1, HttpOnly: true,
		Secure: true, SameSite: http.SameSiteLaxMode,
	})
	w.Header().Set("Cache-Control", "no-store")
	http.Redirect(w, r, idpURL, http.StatusSeeOther)
}

func (s *Service) callback(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	state, enc := q.Get("lk_state"), q.Get("encrypted_token")
	if state == "" || len(state) > 256 {
		render(w, http.StatusBadRequest, view{Title: "Sign in failed", Text: "The callback has no login state."})
		return
	}
	ctx := r.Context()
	unknown := view{Title: "Sign in failed", Text: "This sign-in callback is unknown or was already used."}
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
		render(w, http.StatusServiceUnavailable, view{Title: "Sign in failed", Text: "Try again later."})
		return
	}
	finish := func(status int, code, msg string) {
		// The login fails also when the browser goes away.
		if _, err := s.cfg.DB.MarkLogin(context.WithoutCancel(ctx), l.LoginHash, store.LoginCompleting, store.LoginFailed, store.LoginChange{}); err != nil {
			s.log().Error("fail login", "err", err)
		}
		s.log().Warn("sign-in refused", "code", code, "client", l.Client, "domain", l.Domain)
		render(w, status, view{Title: "Sign in failed", Text: msg, Back: l.ReturnURL})
	}
	c, err := r.Cookie(cookieName(l.StateHash))
	if err != nil || !equal(store.Hash(c.Value), l.CookieHash) {
		finish(http.StatusForbidden, "browser_mismatch", "This browser did not start this sign in. Start again from your program, in this browser.")
		return
	}
	http.SetCookie(w, &http.Cookie{Name: c.Name, Value: "", Path: "/login/callback", MaxAge: -1})
	if s.now().UnixMilli() >= l.ExpiresMs {
		finish(http.StatusGone, "expired", "The sign in expired. Start again from your program.")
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
			finish(http.StatusForbidden, le.Code, "LinkKeys did not verify the sign in ("+le.Code+").")
		} else {
			s.log().Error("sign-in callback", "err", linkkeys.Why(err))
			finish(http.StatusBadGateway, "linkkeys_unavailable", "LinkKeys could not complete the sign in. Try again.")
		}
		return
	}
	subject, err := s.subject(ctx, l.Client, v)
	if err != nil {
		finish(http.StatusForbidden, "subject_not_permitted", err.Error())
		return
	}
	sess, credential, err := s.startSession(ctx, subject, displayName(v))
	if err != nil {
		s.log().Error("start session", "err", err)
		finish(http.StatusServiceUnavailable, "session_failed", "linkchain could not save the sign in. Try again.")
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
		render(w, http.StatusServiceUnavailable, view{Title: "Sign in failed", Text: "Try again."})
		return
	}
	s.log().Info("sign-in", "sub", subject, "client", l.Client, "sid", sess.SID, "user_id", v.UserID, "domain", v.Domain)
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
	render(w, http.StatusOK, view{Title: "Signed in as " + name,
		Text: "Copy this code and paste it into the program that started the sign in. Do not give it to anyone else. The program shows the same last 6 characters.", Code: code})
}

var userIDRE = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

// subject admits a verified sign-in and names it user:<user_id>@<domain>
// (section 3.1). The domain must be in the allowed list of the client
// audience now. The LinkKeys user ID is a UUID and does not change. A
// handle can change or repeat, so it is only a display name.
func (s *Service) subject(ctx context.Context, client string, v linkkeys.Verified) (string, error) {
	d, uid := strings.ToLower(v.Domain), strings.ToLower(v.UserID)
	aud, err := s.cfg.DB.GetAudience(ctx, client)
	if err != nil || !slices.Contains(aud.AllowedDomains, d) {
		return "", errors.New("People of " + d + " cannot sign in to " + client + ".")
	}
	if !userIDRE.MatchString(uid) {
		return "", errors.New("The LinkKeys user ID is not valid.")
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
