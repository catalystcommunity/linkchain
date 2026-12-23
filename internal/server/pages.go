package server

import (
	"crypto/sha256"
	"encoding/base64"
	"html/template"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/catalystcommunity/linkchain/internal/linkkeys"
)

// The sign-in pages: one template with a section for each kind of page.
// A person comes from an app (a CLI, a web app, a phone app) and goes
// through three steps: 1 confirm here, 2 sign in at LinkKeys, 3 back to the
// app. Each page shows the app, the steps, and what to do now.
const (
	pageStart     = "start"     // the Continue form
	pageCode      = "code"      // the one-time code for the app
	pageDone      = "done"      // the app gets the credential by itself
	pageForgotten = "forgotten" // the browser does not remember the identity now
	pageAutoPost  = "post"      // posts the LinkKeys authorize request by itself
	pageError     = "error"     // what happened and what to do
)

// The steps of a sign-in.
const (
	stepConfirm  = 1
	stepLinkKeys = 2
	stepBack     = 3
)

// codeGroup is the number of characters of each group of the shown code.
const codeGroup = 4

// codePrefix is the start of each code. The code page shows it with the
// first group, so it does not look like a word of its own.
const codePrefix = "lcd_"

// pageCSS is the one inline style. The custom properties are the Zest
// design tokens (catalystcommunity/zest, packages/design-tokens), so the
// pages fit the components of the org. The CSP allows it by its hash.
const pageCSS = `:root{color-scheme:light dark;` +
	`--zest-window:light-dark(#ffffff,#181b1f);--zest-window-text:light-dark(#1d2329,#e6e9ed);` +
	`--zest-face:light-dark(#eef1f4,#262b31);--zest-field:light-dark(#ffffff,#101316);` +
	`--zest-highlight:light-dark(#0a5ab8,#8cc2ff);--zest-highlight-text:light-dark(#ffffff,#0a1a2c);` +
	`--zest-secondary-text:light-dark(#525a64,#b4bcc6);--zest-border:light-dark(#737b85,#8b949e);` +
	`--zest-focus:light-dark(#0a5ab8,#8cc2ff);--zest-invalid:light-dark(#b42318,#ff9a8f);` +
	`--zest-font:system-ui,sans-serif;--zest-line-height:1.5;--zest-control-height:2.5em;` +
	`--zest-control-radius:0.375em;--zest-border-width:1px;--zest-focus-width:2px;--zest-focus-offset:2px;` +
	`--zest-motion:0ms}` +
	`@media (pointer:coarse){:root{--zest-control-height:2.75em}}` +
	`@media (prefers-reduced-motion:no-preference){:root{--zest-motion:120ms}}` +
	`@media (prefers-contrast:more){:root{--zest-border:var(--zest-window-text);--zest-border-width:2px;--zest-focus-width:3px}}` +
	`*,*::before,*::after{box-sizing:border-box}` +
	`html{background:var(--zest-face);color:var(--zest-window-text);font-family:var(--zest-font);line-height:var(--zest-line-height)}` +
	`body{margin:0;padding:3rem 1rem}` +
	`main{max-width:28rem;margin:0 auto;padding:2rem 1.5rem;background:var(--zest-window);` +
	`border:var(--zest-border-width) solid var(--zest-border);border-radius:0.75rem}` +
	`@media (max-width:30rem){body{padding:1rem 0.75rem}main{padding:1.5rem 1.25rem}}` +
	`.brand{display:flex;align-items:center;gap:0.5rem;margin:0 0 1.75rem;font-weight:600}` +
	`.mark{flex:none;fill:none;stroke:var(--zest-highlight);stroke-width:2.5}` +
	`.steps{list-style:none;margin:0 0 2rem;padding:0;display:grid;grid-template-columns:repeat(3,1fr);gap:0.75rem;` +
	`font-size:0.875rem;line-height:1.3;color:var(--zest-secondary-text)}` +
	`.steps li{display:flex;flex-direction:column;gap:0.25rem;min-width:0}` +
	`.steps li::before{content:"";display:block;height:1px;margin:1px 0 0.5rem;background:var(--zest-border)}` +
	`.steps li.done::before,.steps li[aria-current]::before{height:3px;margin-top:0;background:var(--zest-highlight)}` +
	`.steps li[aria-current]{color:var(--zest-window-text);font-weight:600}` +
	`.steps .n{font-variant-numeric:tabular-nums}` +
	`h1{font-size:1.5rem;line-height:1.25;margin:0 0 1rem;overflow-wrap:anywhere}` +
	`h2{font-size:1rem;margin:1.5rem 0 0.25rem}` +
	`p{margin:0 0 1rem}` +
	`.quiet{color:var(--zest-secondary-text)}` +
	`.origin,.app{overflow-wrap:anywhere}` +
	`.problem{border-inline-start:3px solid var(--zest-invalid);padding-inline-start:0.75rem;margin:0 0 1rem}` +
	`.problem p{margin:0 0 0.5rem}` +
	`.field{display:flex;flex-direction:column;gap:0.25rem;margin:0 0 1.25rem}` +
	`label{font-weight:600}` +
	`.hint{font-size:0.875rem;color:var(--zest-secondary-text)}` +
	`input,button{font:inherit}` +
	`input{width:100%;min-height:var(--zest-control-height);padding:0 0.75em;color:var(--zest-window-text);` +
	`background:var(--zest-field);border:var(--zest-border-width) solid var(--zest-border);border-radius:var(--zest-control-radius)}` +
	`input[aria-invalid=true]{border-color:var(--zest-invalid)}` +
	`.btn{min-height:var(--zest-control-height);padding:0 1.25em;border-radius:var(--zest-control-radius);font-weight:600;cursor:pointer;` +
	`color:var(--zest-window-text);background:var(--zest-field);border:var(--zest-border-width) solid var(--zest-border);` +
	`transition:background-color var(--zest-motion),color var(--zest-motion),border-color var(--zest-motion)}` +
	`.btn:hover{border-color:var(--zest-window-text)}` +
	`.primary{width:100%;color:var(--zest-highlight-text);background:var(--zest-highlight);border-color:var(--zest-highlight)}` +
	`.primary:hover{border-color:var(--zest-window-text)}` +
	`:focus-visible{outline:var(--zest-focus-width) solid var(--zest-focus);outline-offset:var(--zest-focus-offset)}` +
	`a{color:var(--zest-highlight)}` +
	`.code{margin:0 0 1rem;padding:0.75rem 1rem;background:var(--zest-field);border:var(--zest-border-width) solid var(--zest-border);` +
	`border-radius:var(--zest-control-radius)}` +
	`.code code{display:flex;flex-wrap:wrap;gap:0.25rem 0.75rem;font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;` +
	`font-size:1.375rem;line-height:1.4;letter-spacing:0.05em}` +
	`.actions{display:flex;flex-wrap:wrap;align-items:center;gap:0.75rem}` +
	`.other{margin:1.25rem 0 0}` +
	`.sr{position:absolute;width:1px;height:1px;overflow:hidden;clip-path:inset(50%);white-space:nowrap}`

// pageScript is the Copy button of the code page: it copies data-code (the
// code with no spaces) and shows "Copied" for 2 s. The CSP allows it by
// the nonce of the page.
const pageScript = `(function(){var b=document.getElementById("copy"),s=document.getElementById("copy-status"),t;` +
	`function fail(){s.textContent="Copy did not work. Select the code and copy it by hand."}` +
	`b.addEventListener("click",function(){if(!navigator.clipboard){fail();return}` +
	`navigator.clipboard.writeText(b.dataset.code).then(function(){b.textContent="Copied";s.textContent="The code is copied.";` +
	`clearTimeout(t);t=setTimeout(function(){b.textContent="Copy code";s.textContent=""},2000)},fail)})})();`

// postScript submits the form of the auto-post page. The CSP allows it by
// the nonce of the page. Without scripts, the person selects the button.
const postScript = `document.getElementById("lk-authorize").submit();`

// pageMark is the mark of linkchain: two linked rings.
const pageMark = `<svg class="mark" viewBox="3 2 30 20" width="30" height="20" aria-hidden="true" focusable="false">` +
	`<path d="M19.53 7.38A8 8 0 1 1 16.08 4.62"/><path d="M16.47 16.62A8 8 0 1 1 19.92 19.38"/></svg>`

// cspHash is the CSP source of the hash of s.
func cspHash(s string) string {
	h := sha256.Sum256([]byte(s))
	return "'sha256-" + base64.StdEncoding.EncodeToString(h[:]) + "'"
}

var pageStyleHash = cspHash(pageCSS)

var page = template.Must(template.New("p").Parse(`<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="color-scheme" content="light dark"><title>{{.Title}} - linkchain</title><style>` + pageCSS + `</style></head>
<body><main>
<p class="brand">` + pageMark + `<span>linkchain</span></p>
<ol class="steps" role="list" aria-label="Sign-in steps">
{{- range .Steps}}
<li{{if .Current}} aria-current="step"{{else if .Done}} class="done"{{end}}><span class="n">Step {{.N}}{{if .Done}}<span class="sr">, done</span>{{end}}</span><span>{{.Label}}</span></li>
{{- end}}
</ol>
{{- if eq .Kind "start"}}
<h1><span class="app">{{.AppName}}</span> wants you to sign in with LinkKeys</h1>
{{- if .ReturnOrigin}}
<p class="quiet">After you sign in, you go back to <span class="origin">{{.ReturnOrigin}}</span>.</p>
{{- end}}
{{- if .Forgotten}}
<p class="quiet" role="status">This device does not remember your identity now.</p>
{{- end}}
{{- if .What}}
<div class="problem" id="problem" role="alert"><p>{{.What}}</p>{{if .Do}}<p>{{.Do}}</p>{{end}}</div>
{{- end}}
<form method="post" action="start"><input type="hidden" name="t" value="{{.Start}}">
{{- if .Identity}}
<p>You sign in as <strong>{{.Identity}}</strong>.</p>
{{- else if .Remembered}}
<input type="hidden" name="identity" value="{{.Remembered}}">
<p>You sign in as <strong>{{.Remembered}}</strong>.</p>
{{- else}}
<p class="field"><label for="identity">Your LinkKeys identity</label><span class="hint" id="identity-hint">user@domain, or only the domain</span><input id="identity" name="identity" value="{{.Entered}}" required autocomplete="username" autocapitalize="none" spellcheck="false" aria-describedby="identity-hint{{if .What}} problem{{end}}"{{if .What}} aria-invalid="true"{{end}}></p>
{{- end}}
<p class="quiet">Continue only if you started this sign-in in {{.AppName}}. LinkKeys then asks you to confirm who you are.</p>
<button type="submit" class="btn primary">Continue to LinkKeys</button></form>
{{- if .Remembered}}
<form method="post" action="forget"><input type="hidden" name="t" value="{{.Start}}"><p class="actions other"><a href="start?another=1&amp;t={{.Start}}">Use another identity</a><button type="submit" class="btn">Forget this identity on this device</button></p></form>
{{- end}}
{{- else if eq .Kind "code"}}
<h1>Signed in as {{.Name}}</h1>
<p>Go back to {{.AppName}} and paste this code.</p>
<div class="code" role="group" aria-label="sign-in code"><code>{{range .Groups}}<span>{{.}}</span>{{end}}</code></div>
<p class="actions"><button type="button" class="btn" id="copy" data-code="{{.Code}}">Copy code</button><span class="quiet" id="copy-status" role="status"></span></p>
<p class="quiet">The code works one time, for the next {{.Life}}. Do not give it to anyone else: with it, they get your sign-in.</p>
<script nonce="{{.Nonce}}">` + pageScript + `</script>
{{- else if eq .Kind "post"}}
<h1>Continue to LinkKeys</h1>
<form method="post" action="{{.Action}}" id="lk-authorize">
{{- range .Fields}}<input type="hidden" name="{{.Name}}" value="{{.Value}}">{{end}}
<p>linkchain sends you to LinkKeys to sign in to {{.AppName}}.</p>
<button type="submit" class="btn primary">Continue to LinkKeys</button></form>
<script nonce="{{.Nonce}}">` + postScript + `</script>
{{- else if eq .Kind "done"}}
<h1>You are signed in</h1>
<p>You can close this tab. {{.AppName}} has your sign-in.</p>
{{- else if eq .Kind "forgotten"}}
<h1>{{.Title}}</h1>
<p>This device does not remember your LinkKeys identity now. The next sign-in asks for it.</p>
{{- if .Back}}
<p><a href="{{.Back}}">Back to {{.AppName}}</a></p>
{{- end}}
{{- else}}
<h1>{{.Title}}</h1>
<div class="problem"><p>{{.What}}</p>{{if .Detail}}<p class="quiet">{{.Detail}}</p>{{end}}</div>
<h2>What to do</h2>
<p>{{.Do}}</p>
{{- if .Back}}
<p><a href="{{.Back}}">Back to {{.AppName}}</a></p>
{{- end}}
{{- end}}
</main></body></html>
`))

// view is the data of a sign-in page.
type view struct {
	Kind string // pageStart, pageCode, pageDone, pageForgotten, or pageError
	Step int    // the current step: stepConfirm, stepLinkKeys, or stepBack
	// App is the audience name of begin-login.client; "" when the page
	// does not know the sign-in.
	App string
	// ReturnOrigin is the origin (or the app scheme) of return_url.
	ReturnOrigin string
	Title        string
	// What is what happened, Do what to do now, and Detail the reason that
	// LinkKeys gave. A start page shows What and Do above the form.
	What, Do, Detail string
	// Start is the start token, Identity the identity of begin-login, and
	// Entered the identity that the person gave (start page).
	Start, Identity, Entered string
	// Remembered is the identity that the browser remembers (the cookie
	// identityCookie); "" when the page shows the identity field. Forgotten
	// is true after POST /login/forget (start page).
	Remembered string
	Forgotten  bool
	// Name is the person, Code the one-time code, and Life the time that
	// the code works (code page).
	Name, Code, Life string
	// Back is the return_url, which begin-login checked against the
	// redirect_uris of the audience.
	Back template.URL
	// Action is the LinkKeys authorize entry, and Fields the request that
	// the form posts to it (auto-post page).
	Action string
	Fields []formField
	// Set by render.
	Groups []string
	Nonce  string
}

// formField is a hidden field of a form.
type formField struct{ Name, Value string }

// step is an item of the step indicator.
type step struct {
	N             int
	Label         string
	Current, Done bool
}

// AppName is the app for the text of the page.
func (v view) AppName() string {
	if v.App == "" {
		return "the app"
	}
	return v.App
}

// Steps gives the three steps of a sign-in, with the current one marked.
func (v view) Steps() []step {
	labels := []string{"Confirm here", "Sign in at LinkKeys", "Back to " + v.AppName()}
	out := make([]step, len(labels))
	for i, l := range labels {
		n := i + 1
		out[i] = step{N: n, Label: l, Current: n == v.Step, Done: n < v.Step}
	}
	return out
}

// codeGroups splits code into groups of codeGroup characters for reading.
// A codePrefix stays with the first group: "lcd_AbCd", "EfGh", ...
func codeGroups(code string) []string {
	start := 0
	if strings.HasPrefix(code, codePrefix) {
		start = len(codePrefix)
	}
	var out []string
	for len(code) > start+codeGroup {
		out = append(out, code[:start+codeGroup])
		code = code[start+codeGroup:]
		start = 0
	}
	if code != "" {
		out = append(out, code)
	}
	return out
}

// minutesText is d in whole minutes, rounded up: "1 minute", "10 minutes".
func minutesText(d time.Duration) string {
	m := int((d + time.Minute - 1) / time.Minute)
	if m <= 1 {
		return "1 minute"
	}
	return strconv.Itoa(m) + " minutes"
}

// returnOrigin is the origin of a return_url, or its scheme for an app
// scheme; "" when there is none.
func returnOrigin(raw string) string {
	u, err := url.Parse(raw)
	if raw == "" || err != nil {
		return ""
	}
	if u.Host != "" {
		return strings.ToLower(u.Scheme + "://" + u.Host)
	}
	return u.Scheme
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
	// form-action allows https: because the form post answers with a
	// redirect to the LinkKeys domain of the person.
	csp := "default-src 'none'; style-src " + pageStyleHash + "; form-action 'self' https:; frame-ancestors 'none'; base-uri 'none'"
	if v.Kind == pageCode || v.Kind == pageAutoPost {
		// The Copy button, or the submit of the auto-post form, needs the
		// one inline script that has this nonce.
		v.Nonce = randomToken()
		csp += "; script-src 'nonce-" + v.Nonce + "'"
	}
	if v.Kind == pageCode {
		v.Groups = codeGroups(v.Code)
	}
	h.Set("Content-Security-Policy", csp)
	w.WriteHeader(code)
	page.Execute(w, v)
}

// autoPostPage is the page that posts the LinkKeys authorize request a by
// itself: a request too large for a redirect URL (linkkeys.Authorize).
func autoPostPage(app string, a linkkeys.Authorize) view {
	v := view{Kind: pageAutoPost, Step: stepLinkKeys, App: app, Title: "Continue to LinkKeys", Action: a.Action}
	for _, name := range slices.Sorted(maps.Keys(a.Form)) {
		for _, value := range a.Form[name] {
			v.Fields = append(v.Fields, formField{name, value})
		}
	}
	return v
}

// problem is an error page.
func problem(step int, app, title, what, do string) view {
	return view{Kind: pageError, Step: step, App: app, Title: title, What: what, Do: do}
}

// startAgain is the "what to do" of a sign-in that cannot go on.
func startAgain(app string) string {
	return "Start the sign-in again in " + view{App: app}.AppName() + "."
}

func unknownLinkPage() view {
	return problem(stepConfirm, "", "This sign-in link is not known",
		"The link is not complete, or it is not a linkchain sign-in link.", startAgain(""))
}

func linkUsedPage(app string) view {
	return problem(stepConfirm, app, "This sign-in link was already used",
		"Each sign-in link works one time, and this one was already used.", startAgain(app))
}

func linkExpiredPage(app string) view {
	return problem(stepConfirm, app, "This sign-in link expired",
		"A sign-in link works for "+minutesText(LoginTTL)+" after "+view{App: app}.AppName()+" makes it.", startAgain(app))
}

func unavailablePage(step int, app string) view {
	return problem(step, app, "Sign-in is not available right now",
		"linkchain has a problem and cannot go on with the sign-in.", "Wait a minute and try again.")
}

func rateLimitedPage(app string) view {
	return problem(stepConfirm, app, "Too many sign-ins",
		"There were too many sign-ins from your network in a short time.", "Wait a minute and try again.")
}

// domainProblem is the text of an identity domain that the audience does
// not allow.
func domainProblem(domain, app string) (what, do string) {
	return "People of " + domain + " cannot sign in to " + app + " yet.", "Ask the admin of linkchain to add " + domain + "."
}

func domainPage(step int, app, domain string) view {
	what, do := domainProblem(domain, app)
	return problem(step, app, "Your domain cannot sign in yet", what, do)
}

func linkKeysRefusedPage(app, reason string) view {
	v := problem(stepLinkKeys, app, "LinkKeys did not confirm your sign-in",
		"LinkKeys did not verify the sign in, so linkchain stopped it to keep your account safe.",
		startAgain(app)+" If it happens again, ask the admin of linkchain for help.")
	v.Detail = "Reason from LinkKeys: " + reason
	return v
}

// identityMismatchPage is the page of a sign-in where the person asked for
// the identity requested, and LinkKeys sent back the account that last
// signed in in this browser, with the identity remembered. LinkKeys
// probably still has that session; domain is the LinkKeys domain where the
// person signs out.
func identityMismatchPage(app, requested, remembered, domain string) view {
	return problem(stepLinkKeys, app, "LinkKeys signed you in as the same account as before",
		"You asked for "+requested+", but LinkKeys sent back the account that last signed in on this browser ("+remembered+
			"). LinkKeys probably still has that session.",
		"Sign out of LinkKeys at "+domain+", then start the sign-in again in "+view{App: app}.AppName()+
			". If "+requested+" is really another name for the same account, select Forget this identity on this device on the sign-in page, then start again.")
}

func linkKeysFailedPage(app string) view {
	return problem(stepLinkKeys, app, "LinkKeys could not complete the sign-in",
		"LinkKeys did not answer, or its answer was not complete.",
		"Wait a minute, then start the sign-in again in "+view{App: app}.AppName()+".")
}

// crossSitePage is the page of a form post that did not come from the
// linkchain origin (sameOrigin).
func crossSitePage() view {
	return problem(stepConfirm, "", "This request was refused",
		"The request did not come from the linkchain sign-in page.",
		"Open the sign-in link from the app again, and select Continue to LinkKeys on that page.")
}

// forgottenPage is the end of POST /login/forget when the start link does
// not work now. return_url gives the link back to the app.
func forgottenPage(app, returnURL string) view {
	return view{Kind: pageForgotten, Step: stepConfirm, App: app, Title: "linkchain forgot your identity", Back: backLink(returnURL)}
}

// pageErr is an error with the page that tells the person about it.
type pageErr struct{ v view }

func (e *pageErr) Error() string { return e.v.What }

func notSavedPage(app string) view {
	return problem(stepLinkKeys, app, "linkchain could not save the sign-in",
		"Your sign-in at LinkKeys worked, but linkchain could not save it.", startAgain(app))
}

// donePage is the end of a sign-in where the app gets the credential by
// itself, with no code to paste.
func donePage(app string) view {
	return view{Kind: pageDone, Step: stepBack, App: app, Title: "You are signed in"}
}

// backLink is the link back to the app: the return_url, which begin-login
// checked against the redirect_uris of the audience. An app scheme URL
// needs template.URL, so a URL of another scheme gives no link.
func backLink(raw string) template.URL {
	u, err := url.Parse(raw)
	if raw == "" || err != nil || !((u.Scheme == "https" || u.Scheme == "http") && u.Host != "" || privateScheme(u)) {
		return ""
	}
	return template.URL(u.String())
}
