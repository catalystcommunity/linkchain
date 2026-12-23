package server

import (
	"crypto/sha256"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/catalystcommunity/linkchain/internal/linkkeys"
	"github.com/catalystcommunity/linkchain/internal/store"
)

// testCode has the form of a real code: "lcd_" and 43 characters.
const testCode = "lcd_AbCdEfGhIjKlMnOpQrStUvWxYz0123456789-_vwxyz"

// renderPage renders v as a handler does and gives the response.
func renderPage(t *testing.T, v view) (http.Header, string) {
	t.Helper()
	rec := httptest.NewRecorder()
	render(rec, http.StatusOK, v)
	return rec.Header(), rec.Body.String()
}

var (
	styleRE  = regexp.MustCompile(`(?s)<style>(.*?)</style>`)
	scriptRE = regexp.MustCompile(`(?s)<script([^>]*)>(.*?)</script>`)
	nonceRE  = regexp.MustCompile(`'nonce-([A-Za-z0-9_-]+)'`)
)

// checkHeaders checks the security headers of a page, and that the CSP
// allows exactly the inline style and the inline script of the page.
func checkHeaders(t *testing.T, h http.Header, body string) {
	t.Helper()
	csp := h.Get("Content-Security-Policy")
	for _, want := range []string{"default-src 'none'", "form-action 'self'", "frame-ancestors 'none'", "base-uri 'none'"} {
		if !strings.Contains(csp, want) {
			t.Errorf("CSP %q has no %q", csp, want)
		}
	}
	if strings.Contains(csp, "unsafe-inline") || strings.Contains(csp, "unsafe-eval") {
		t.Errorf("CSP %q allows unsafe sources", csp)
	}
	if h.Get("X-Frame-Options") != "DENY" || h.Get("Cache-Control") != "no-store" {
		t.Errorf("headers = %v", h)
	}
	styles := styleRE.FindAllStringSubmatch(body, -1)
	if len(styles) != 1 {
		t.Fatalf("%d style elements, want 1", len(styles))
	}
	sum := sha256.Sum256([]byte(styles[0][1]))
	if want := "style-src 'sha256-" + base64.StdEncoding.EncodeToString(sum[:]) + "'"; !strings.Contains(csp, want) {
		t.Errorf("CSP %q does not allow the inline style (%s)", csp, want)
	}
	if strings.Contains(body, " style=") {
		t.Error("the page has a style attribute, which the CSP blocks")
	}
	scripts := scriptRE.FindAllStringSubmatch(body, -1)
	m := nonceRE.FindStringSubmatch(csp)
	if len(scripts) == 0 {
		if strings.Contains(csp, "script-src") {
			t.Errorf("CSP %q allows a script on a page with none", csp)
		}
		return
	}
	if m == nil || !strings.Contains(csp, "script-src 'nonce-"+m[1]+"'") {
		t.Fatalf("CSP %q has no script nonce", csp)
	}
	for _, s := range scripts {
		if s[1] != ` nonce="`+m[1]+`"` {
			t.Errorf("script attributes %q, want the nonce %s of the CSP", s[1], m[1])
		}
	}
}

// currentStep gives the label of the step with aria-current="step".
var currentRE = regexp.MustCompile(`<li aria-current="step"><span class="n">Step (\d)</span><span>([^<]*)</span></li>`)

func TestPages(t *testing.T) {
	tok := "lst_" + strings.Repeat("a", 43)
	start := startView(tok, store.Login{Client: "app", ReturnURL: "https://APP.example.local/done?x=1", Identity: "alice@example.local"})
	field := startView(tok, store.Login{Client: "app"})
	field.Entered = "eve@evil.example"
	field.What, field.Do = domainProblem("evil.example", "app")
	code := view{Kind: pageCode, Step: stepBack, App: "app", Title: "Signed in as Alice", Name: "Alice", Code: testCode, Life: minutesText(LoginTTL)}
	remembered := startView(tok, store.Login{Client: "app"})
	remembered.Remembered = "alice@example.local"
	forgotten := startView(tok, store.Login{Client: "app"})
	forgotten.Forgotten = true
	cases := []struct {
		name string
		v    view
		step string // the label of the current step
		want []string
	}{
		{"start", start, "1 Confirm here", []string{
			"<h1><span class=\"app\">app</span> wants you to sign in with LinkKeys</h1>",
			"After you sign in, you go back to <span class=\"origin\">https://app.example.local</span>.",
			"You sign in as <strong>alice@example.local</strong>.",
			`<form method="post" action="start"><input type="hidden" name="t" value="` + tok + `">`,
			`<button type="submit" class="btn primary">Continue to LinkKeys</button>`}},
		{"start with domain not allowed", field, "1 Confirm here", []string{
			`<div class="problem" id="problem" role="alert"><p>People of evil.example cannot sign in to app yet.</p><p>Ask the admin of linkchain to add evil.example.</p></div>`,
			`name="identity" value="eve@evil.example"`, `aria-describedby="identity-hint problem" aria-invalid="true"`,
			"Continue to LinkKeys"}},
		{"start with remembered identity", remembered, "1 Confirm here", []string{
			"You sign in as <strong>alice@example.local</strong>.",
			`<form method="post" action="start"><input type="hidden" name="t" value="` + tok + `">
<input type="hidden" name="identity" value="alice@example.local">`,
			"Continue to LinkKeys",
			`<form method="post" action="forget"><input type="hidden" name="t" value="` + tok + `">`,
			`<a href="start?another=1&amp;t=` + tok + `">Use another identity</a>`,
			`<button type="submit" class="btn">Forget this identity on this device</button>`}},
		{"start after forget", forgotten, "1 Confirm here", []string{
			`<p class="quiet" role="status">This device does not remember your identity now.</p>`,
			`<input id="identity" name="identity" value="" required`, "Continue to LinkKeys"}},
		{"forgotten", forgottenPage("app", "https://app.example.local/done"), "1 Confirm here", []string{
			"<h1>linkchain forgot your identity</h1>", "The next sign-in asks for it.",
			`<a href="https://app.example.local/done">Back to app</a>`}},
		{"cross-site post", crossSitePage(), "1 Confirm here", []string{
			"<h1>This request was refused</h1>", "The request did not come from the linkchain sign-in page."}},
		{"code", code, "3 Back to app", []string{
			"<h1>Signed in as Alice</h1>", "Go back to app and paste this code.",
			`<div class="code" role="group" aria-label="sign-in code"><code><span>lcd_AbCd</span><span>EfGh</span><span>IjKl</span><span>MnOp</span><span>QrSt</span><span>UvWx</span><span>Yz01</span><span>2345</span><span>6789</span><span>-_vw</span><span>xyz</span></code></div>`,
			`data-code="` + testCode + `">Copy code</button>`,
			"The code works one time, for the next 10 minutes.",
			`b.textContent="Copied"`, `2000)`}},
		{"done", donePage("app"), "3 Back to app", []string{"<h1>You are signed in</h1>", "You can close this tab."}},
		{"auto-post to LinkKeys", autoPostPage("app", linkkeys.Authorize{Action: "https://idp.example.local/lk/auth/authorize",
			Form: url.Values{"username": {"alice"}, "signed_request": {`sr_"<x>&`}}}), "2 Sign in at LinkKeys", []string{
			"<h1>Continue to LinkKeys</h1>",
			`<form method="post" action="https://idp.example.local/lk/auth/authorize" id="lk-authorize">` +
				`<input type="hidden" name="signed_request" value="sr_&#34;&lt;x&gt;&amp;"><input type="hidden" name="username" value="alice">`,
			`<button type="submit" class="btn primary">Continue to LinkKeys</button></form>`,
			`document.getElementById("lk-authorize").submit();`}},
		{"domain not allowed", domainPage(stepLinkKeys, "app", "evil.example"), "2 Sign in at LinkKeys", []string{
			"People of evil.example cannot sign in to app yet.", "<p>Ask the admin of linkchain to add evil.example.</p>"}},
		{"link already used", linkUsedPage("app"), "1 Confirm here", []string{
			"<h1>This sign-in link was already used</h1>", "<p>Start the sign-in again in app.</p>"}},
		{"link expired", linkExpiredPage("app"), "1 Confirm here", []string{
			"<h1>This sign-in link expired</h1>", "A sign-in link works for 10 minutes after app makes it.", "<p>Start the sign-in again in app.</p>"}},
		{"unknown link", unknownLinkPage(), "1 Confirm here", []string{"<p>Start the sign-in again in the app.</p>"}},
		{"too many sign-ins", rateLimitedPage("app"), "1 Confirm here", []string{
			"<h1>Too many sign-ins</h1>", "<p>Wait a minute and try again.</p>"}},
		{"LinkKeys refused", linkKeysRefusedPage("app", "nonce-mismatch"), "2 Sign in at LinkKeys", []string{
			"LinkKeys did not verify the sign in", "Reason from LinkKeys: nonce-mismatch",
			"<p>Start the sign-in again in app. If it happens again, ask the admin of linkchain for help.</p>"}},
		{"identity mismatch", identityMismatchPage("app", "bob@example.local", "alice@example.local", "example.local"), "2 Sign in at LinkKeys", []string{
			"<h1>LinkKeys signed you in as the same account as before</h1>",
			"You asked for bob@example.local, but LinkKeys sent back the account that last signed in on this browser (alice@example.local). LinkKeys probably still has that session.",
			"<p>Sign out of LinkKeys at example.local, then start the sign-in again in app. If bob@example.local is really another name for the same account, select Forget this identity on this device on the sign-in page, then start again.</p>"}},
		{"LinkKeys failed", linkKeysFailedPage("app"), "2 Sign in at LinkKeys", []string{
			"<h1>LinkKeys could not complete the sign-in</h1>", "<p>Wait a minute, then start the sign-in again in app.</p>"}},
		{"not available", unavailablePage(stepConfirm, "app"), "1 Confirm here", []string{"<p>Wait a minute and try again.</p>"}},
		{"not saved", notSavedPage("app"), "2 Sign in at LinkKeys", []string{"<p>Start the sign-in again in app.</p>"}},
	}
	if len(cases) == 0 {
		t.Fatal("no pages")
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h, body := renderPage(t, tc.v)
			checkHeaders(t, h, body)
			if h.Get("Content-Type") != "text/html; charset=utf-8" {
				t.Errorf("content type %q", h.Get("Content-Type"))
			}
			if len(tc.want) == 0 {
				t.Fatal("no expected text")
			}
			for _, w := range tc.want {
				if !strings.Contains(body, w) {
					t.Errorf("no %q in the page:\n%s", w, body)
				}
			}
			// The app and the three steps, with one current step.
			for i, label := range []string{"Confirm here", "Sign in at LinkKeys", "Back to " + tc.v.AppName()} {
				n := strconv.Itoa(i + 1)
				w := `<span class="n">Step ` + n + `</span><span>` + label + `</span>`
				if i+1 < tc.v.Step {
					w = `<li class="done"><span class="n">Step ` + n + `<span class="sr">, done</span></span><span>` + label + `</span>`
				}
				if !strings.Contains(body, w) {
					t.Errorf("no step %q", w)
				}
			}
			cur := currentRE.FindAllStringSubmatch(body, -1)
			if len(cur) != 1 || cur[0][1]+" "+cur[0][2] != tc.step {
				t.Errorf("current steps %q, want %q", cur, tc.step)
			}
			if tc.v.App != "" && !strings.Contains(body, tc.v.App) {
				t.Errorf("no app %q", tc.v.App)
			}
			if tc.v.Kind == pageError && (!strings.Contains(body, "<h2>What to do</h2>\n<p>"+tc.v.Do+"</p>") || tc.v.Do == "" || tc.v.What == "") {
				t.Errorf("error page without what happened and what to do:\n%s", body)
			}
			// A page never has a login_id or a token.
			if strings.Contains(body, "lgn_") || strings.Contains(body, "eyJ") {
				t.Errorf("the page has a login_id or a token:\n%s", body)
			}
			if !strings.Contains(body, `<svg class="mark"`) {
				t.Error("no mark")
			}
		})
	}
}

// Only the code page has a script, with a new nonce each time.
func TestPageNonce(t *testing.T) {
	v := view{Kind: pageCode, Step: stepBack, App: "app", Name: "Alice", Code: testCode, Life: "1 minute"}
	h1, _ := renderPage(t, v)
	h2, _ := renderPage(t, v)
	n1, n2 := nonceRE.FindString(h1.Get("Content-Security-Policy")), nonceRE.FindString(h2.Get("Content-Security-Policy"))
	if n1 == "" || n1 == n2 {
		t.Fatalf("nonces %q and %q", n1, n2)
	}
}

// The values of a page are escaped.
func TestPageEscapes(t *testing.T) {
	v := view{Kind: pageCode, Step: stepBack, App: `<i>app</i>`, Name: `<b>Eve</b>`, Code: testCode, Life: "1 minute"}
	_, body := renderPage(t, v)
	if strings.Contains(body, "<b>Eve</b>") || !strings.Contains(body, "&lt;b&gt;Eve&lt;/b&gt;") ||
		strings.Contains(body, "<i>app</i>") {
		t.Fatalf("not escaped:\n%s", body)
	}
	_, body = renderPage(t, identityMismatchPage(`<i>app</i>`, `"bob"@example.local`, `<b>Eve</b>`, `<u>example.local</u>`))
	for _, raw := range []string{"<b>Eve</b>", `"bob"`, "<u>example.local</u>", "<i>app</i>"} {
		if strings.Contains(body, raw) {
			t.Fatalf("%s not escaped:\n%s", raw, body)
		}
	}
	for _, esc := range []string{"&lt;b&gt;Eve&lt;/b&gt;", "&#34;bob&#34;@example.local", "&lt;u&gt;example.local&lt;/u&gt;", "&lt;i&gt;app&lt;/i&gt;"} {
		if !strings.Contains(body, esc) {
			t.Fatalf("no %s:\n%s", esc, body)
		}
	}
}

// The back link of an error page is only an http or https URL, or an app
// scheme URL.
func TestBackLink(t *testing.T) {
	for raw, want := range map[string]string{
		"https://app.example.local/done?x=1": "https://app.example.local/done?x=1",
		"org.example.app:/done":              "org.example.app:/done",
		"javascript:alert(1)":                "",
		"data:text/html,x":                   "",
		"":                                   "",
	} {
		if got := backLink(raw); string(got) != want {
			t.Errorf("backLink(%q) = %q, want %q", raw, got, want)
		}
		e := problem(stepLinkKeys, "app", "t", "w", "d")
		e.Back = backLink(raw)
		_, body := renderPage(t, e)
		if link := `<a href="` + want + `">Back to app</a>`; want != "" && !strings.Contains(body, link) {
			t.Errorf("no link %s:\n%s", link, body)
		}
		if want == "" && strings.Contains(body, "Back to app</a>") {
			t.Errorf("a link for %q:\n%s", raw, body)
		}
	}
}

func TestCodeGroups(t *testing.T) {
	for _, tc := range []struct {
		code string
		want []string
	}{
		{"", nil},
		{"abc", []string{"abc"}},
		{"abcd", []string{"abcd"}},       // at the group size
		{"abcde", []string{"abcd", "e"}}, // past it
		{"abcdefgh", []string{"abcd", "efgh"}},
		{"abcdefghi", []string{"abcd", "efgh", "i"}},
		// The prefix stays with the first group.
		{"lcd_", []string{"lcd_"}},
		{"lcd_abc", []string{"lcd_abc"}},
		{"lcd_abcd", []string{"lcd_abcd"}},       // at the group size
		{"lcd_abcde", []string{"lcd_abcd", "e"}}, // past it
		{"lcd_abcdefgh", []string{"lcd_abcd", "efgh"}},
		{"lcd_abcdefghi", []string{"lcd_abcd", "efgh", "i"}},
		{"lcdabcde", []string{"lcda", "bcde"}}, // not the prefix
		{"xlcd_abcd", []string{"xlcd", "_abc", "d"}},
	} {
		if got := codeGroups(tc.code); !slices.Equal(got, tc.want) {
			t.Errorf("codeGroups(%q) = %q, want %q", tc.code, got, tc.want)
		}
	}
	g := codeGroups(testCode)
	if len(testCode) != 47 || len(g) != 11 || g[0] != "lcd_AbCd" || g[10] != "xyz" || strings.Join(g, "") != testCode {
		t.Fatalf("codeGroups(%q) = %q", testCode, g)
	}
	for _, s := range g[1:10] {
		if len(s) != codeGroup {
			t.Fatalf("group %q is not %d characters", s, codeGroup)
		}
	}
}

func TestMinutesText(t *testing.T) {
	for d, want := range map[time.Duration]string{
		time.Second:                    "1 minute",
		time.Minute:                    "1 minute",
		time.Minute + time.Millisecond: "2 minutes",
		10*time.Minute - time.Second:   "10 minutes",
		10 * time.Minute:               "10 minutes",
		10*time.Minute + time.Second:   "11 minutes",
	} {
		if got := minutesText(d); got != want {
			t.Errorf("minutesText(%v) = %q, want %q", d, got, want)
		}
	}
}

func TestReturnOrigin(t *testing.T) {
	for raw, want := range map[string]string{
		"":                                   "",
		"https://APP.example.local/done?x=1": "https://app.example.local",
		"http://127.0.0.1:8123/done":         "http://127.0.0.1:8123",
		"org.example.app:/done":              "org.example.app",
	} {
		if got := returnOrigin(raw); got != want {
			t.Errorf("returnOrigin(%q) = %q, want %q", raw, got, want)
		}
	}
}
