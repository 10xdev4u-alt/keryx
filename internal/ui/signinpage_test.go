package ui

import (
	"path/filepath"
	"reflect"
	"regexp"
	"strings"
	"testing"
)

func waitingView() SignInView {
	return SignInView{
		State:      SignInWaiting,
		PortalURL:  "https://portal.nousresearch.com/device?user_code=ABCD-EFGH",
		PortalHost: "portal.nousresearch.com",
		Code:       "ABCD-EFGH",
		Expiry:     "4:12",
	}
}

var (
	scriptTagRE = regexp.MustCompile(`(?s)<script>(.*?)</script>`)
	eventAttrRE = regexp.MustCompile(`(?i)<[^>]*\son[a-z]+\s*=`)
)

func TestSignInPageGoldens(t *testing.T) {
	cases := []struct {
		name string
		view SignInView
	}{
		{"waiting", waitingView()},
		{"success", SignInView{State: SignInSuccess}},
		{"failure", SignInView{State: SignInFailure, FailureCode: "access_denied"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := RenderSignIn(tc.view)
			if again := RenderSignIn(tc.view); again != got {
				t.Fatalf("RenderSignIn is not deterministic:\n--- first ---\n%s\n--- second ---\n%s", got, again)
			}
			if !strings.HasPrefix(got, "<!doctype html>\n") {
				t.Fatalf("document does not start with the doctype:\n%s", got)
			}
			if !strings.HasSuffix(got, "</body>\n</html>\n") {
				t.Fatalf("document does not end with </body></html>:\n%s", got)
			}
			if lines := strings.Count(got, "\n"); lines > 63 {
				t.Fatalf("document is %d lines, want at most the 63-line ceiling", lines)
			}
			if n := strings.Count(got, "<svg"); n != 1 {
				t.Fatalf("document has %d inline SVGs, want exactly 1", n)
			}
			if n := strings.Count(got, "</svg>"); n != 1 {
				t.Fatalf("document has %d closing SVG tags, want exactly 1", n)
			}
			if strings.Count(got, "<style>") != 1 || strings.Count(got, "</style>") != 1 {
				t.Fatalf("document must have one inline stylesheet")
			}
			for _, want := range []string{
				`<meta name="color-scheme" content="light dark">`,
				`@media (prefers-color-scheme:dark)`,
				`@media (prefers-reduced-motion:reduce){.card{animation:none}}`,
				`overflow-wrap:anywhere`,
				`.nb{white-space:nowrap}`,
			} {
				if !strings.Contains(got, want) {
					t.Errorf("document missing %q", want)
				}
			}
			lower := strings.ToLower(got)
			for _, banned := range []string{"<link", "<img", "@import", "@font-face", "src=", "url(", "fonts.googleapis", "fonts.gstatic"} {
				if strings.Contains(lower, banned) {
					t.Errorf("document contains external resource marker %q", banned)
				}
			}
			if m := eventAttrRE.FindString(got); m != "" {
				t.Errorf("document contains an inline event handler %q", m)
			}
			wantScripts := 0
			wantHTTP := 0
			if tc.name == "waiting" {
				wantScripts = 1
				wantHTTP = 1
			}
			if n := strings.Count(got, "<script"); n != wantScripts {
				t.Errorf("document has %d script tags, want %d", n, wantScripts)
			}
			if n := strings.Count(got, "http"); n != wantHTTP {
				t.Errorf("document has %d http occurrences, want %d (only the portal link)", n, wantHTTP)
			}
			checkGolden(t, filepath.Join("testdata", "signin_"+tc.name+".html"), []byte(got))
		})
	}
}

func TestSignInWaitingPageCopy(t *testing.T) {
	got := RenderSignIn(waitingView())
	for _, want := range []string{
		`<title>keryx · Approve in browser</title>`,
		`<h1>Approve in browser</h1>`,
		`<p class="host"><a href="https://portal.nousresearch.com/device?user_code=ABCD-EFGH" rel="noreferrer">portal.nousresearch.com</a></p>`,
		`<div class="code" id="code" role="textbox" aria-readonly="true" tabindex="0">ABCD-EFGH</div>`,
		`<button type="button" id="copy">Copy code</button>`,
		`<textarea id="fallback" class="fallback" readonly tabindex="-1" aria-hidden="true">ABCD-EFGH</textarea>`,
		`<p class="wait" role="status">Waiting for approval · 4:12</p>`,
		`<p class="note">This grants inference only.<br>You can close this tab.</p>`,
		`<path d="M8 5v14M8 12l7-7M8 12l7 7"/>`,
		`document.getElementById("copy")`,
		`document.getElementById("code")`,
		`document.getElementById("fallback")`,
		`navigator.clipboard.writeText`,
		`document.execCommand("copy")`,
		`b.textContent="Copied"`,
	} {
		if !strings.Contains(got, want) {
			t.Errorf("waiting page missing %q:\n%s", want, got)
		}
	}
}

func TestSignInWaitingOptionalFields(t *testing.T) {
	noExpiry := waitingView()
	noExpiry.Expiry = ""
	got := RenderSignIn(noExpiry)
	if !strings.Contains(got, `<p class="wait" role="status">Waiting for approval</p>`) {
		t.Errorf("empty expiry did not render the no-time label:\n%s", got)
	}
	if strings.Contains(got, "Waiting for approval ·") {
		t.Errorf("empty expiry rendered a dangling separator:\n%s", got)
	}

	noURL := waitingView()
	noURL.PortalURL = ""
	got = RenderSignIn(noURL)
	if !strings.Contains(got, `<p class="host"><span>portal.nousresearch.com</span></p>`) {
		t.Errorf("missing portal URL did not render the host as text:\n%s", got)
	}
	if strings.Contains(got, "<a ") {
		t.Errorf("missing portal URL rendered a link:\n%s", got)
	}

	derived := waitingView()
	derived.PortalHost = ""
	got = RenderSignIn(derived)
	if !strings.Contains(got, `>portal.nousresearch.com</a>`) {
		t.Errorf("empty portal host was not derived from the URL:\n%s", got)
	}

	creds := waitingView()
	creds.PortalHost = ""
	creds.PortalURL = "https://user:portal-secret@portal.example/device"
	got = RenderSignIn(creds)
	if strings.Contains(got, "portal-secret") || strings.Contains(got, "user:") {
		t.Errorf("URL userinfo was echoed into the page:\n%s", got)
	}
	if strings.Contains(got, "<a ") {
		t.Errorf("URL with userinfo rendered a link:\n%s", got)
	}
	if !strings.Contains(got, `<p class="host"><span>portal.example</span></p>`) {
		t.Errorf("derived host with userinfo did not strip credentials:\n%s", got)
	}
}

func TestSignInPortalURLSchemePolicy(t *testing.T) {
	for _, raw := range []string{
		"javascript:alert(1)",
		"javascript://portal.example/device",
		"ftp://portal.example/device",
		"data:text/html,<script>alert(1)</script>",
		"//portal.example/device",
		"https://portal.example/device with space",
		"https://user:pw@portal.example/device",
		"https://",
	} {
		view := waitingView()
		view.PortalURL = raw
		view.PortalHost = "portal.example"
		got := RenderSignIn(view)
		if strings.Contains(got, "<a ") {
			t.Errorf("unsafe URL %q rendered a link:\n%s", raw, got)
		}
		if strings.Contains(got, "javascript:") || strings.Contains(got, "data:text") || strings.Contains(got, "user:pw") {
			t.Errorf("unsafe URL %q leaked into the document:\n%s", raw, got)
		}
		if strings.Count(got, "<script") != 1 {
			t.Errorf("unsafe URL %q changed the script count:\n%s", raw, got)
		}
		if !strings.Contains(got, `<p class="host"><span>portal.example</span></p>`) {
			t.Errorf("unsafe URL %q did not fall back to the host text:\n%s", raw, got)
		}
	}

	loopback := waitingView()
	loopback.PortalURL = "http://127.0.0.1:4321/device?user_code=ABCD-EFGH"
	loopback.PortalHost = "127.0.0.1:4321"
	got := RenderSignIn(loopback)
	if !strings.Contains(got, `<a href="http://127.0.0.1:4321/device?user_code=ABCD-EFGH" rel="noreferrer">127.0.0.1:4321</a>`) {
		t.Errorf("http loopback drill URL did not render as a link:\n%s", got)
	}
}

func TestSignInHostTextEscapesAndUnknownStateRendersWaiting(t *testing.T) {
	// A rejected URL (non-http scheme) with an explicit hostile host takes the
	// host-as-plain-text branch, which must escape markup as strictly as link.
	view := waitingView()
	view.PortalURL = "ftp://portal.example/device"
	view.PortalHost = `x <img src=x onerror=alert(1)>`
	got := RenderSignIn(view)
	if strings.Contains(got, "<img") {
		t.Errorf("host-as-text branch did not escape markup:\n%s", got)
	}
	if !strings.Contains(got, `<p class="host"><span>x &lt;img src=x onerror=alert(1)&gt;</span></p>`) {
		t.Errorf("host-as-text branch missing escaped span:\n%s", got)
	}

	// Any unhandled SignInState is treated as waiting, including the copy
	// script; the switch on state must not fall through to success/failure.
	unknown := waitingView()
	unknown.State = SignInState(99)
	got = RenderSignIn(unknown)
	for _, want := range []string{
		`<title>keryx · Approve in browser</title>`,
		`<h1>Approve in browser</h1>`,
		`>ABCD-EFGH</div>`,
		`id="copy"`,
	} {
		if !strings.Contains(got, want) {
			t.Errorf("unknown state did not render waiting copy %q:\n%s", want, got)
		}
	}
	if strings.Count(got, "<script") != 1 {
		t.Errorf("unknown state script count = %d, want 1 copy handler:\n%s", strings.Count(got, "<script"), got)
	}
	if strings.Contains(got, "Approved. keryx") || strings.Contains(got, "Sign-in failed") {
		t.Errorf("unknown state rendered success/failure copy:\n%s", got)
	}
}

func TestSignInSuccessAndFailurePageCopy(t *testing.T) {
	success := RenderSignIn(SignInView{State: SignInSuccess})
	for _, want := range []string{
		`<title>keryx · Approved</title>`,
		`<h1>Approved. keryx has the credential; this tab can close.</h1>`,
		`<path d="M5 12.5l4.5 4.5L19 7.5"/>`,
	} {
		if !strings.Contains(success, want) {
			t.Errorf("success page missing %q:\n%s", want, success)
		}
	}
	for _, unwanted := range []string{"<button", "<textarea", "<script", "Copy code"} {
		if strings.Contains(success, unwanted) {
			t.Errorf("success page unexpectedly contains %q:\n%s", unwanted, success)
		}
	}

	failure := RenderSignIn(SignInView{State: SignInFailure, FailureCode: "access_denied"})
	for _, want := range []string{
		`<title>keryx · Sign-in failed</title>`,
		`<h1><span class="nb">Sign-in</span> failed</h1>`,
		`<path d="M7 7l10 10M17 7L7 17"/>`,
		`<p class="fail"><code>access_denied</code></p>`,
		"<p class=\"do\">Run `keryx login` to try again.</p>",
	} {
		if !strings.Contains(failure, want) {
			t.Errorf("failure page missing %q:\n%s", want, failure)
		}
	}
	for _, unwanted := range []string{"<button", "<textarea", "<script", "access_token", "refresh_token"} {
		if strings.Contains(failure, unwanted) {
			t.Errorf("failure page unexpectedly contains %q:\n%s", unwanted, failure)
		}
	}

	explicit := RenderSignIn(SignInView{
		State:          SignInFailure,
		FailureMessage: "Approve a new code with `keryx login`.",
	})
	if strings.Contains(explicit, `class="fail"`) {
		t.Errorf("failure without a portal code rendered a code block:\n%s", explicit)
	}
	if !strings.Contains(explicit, "<p class=\"do\">Approve a new code with `keryx login`.</p>") {
		t.Errorf("failure page did not render the supplied one-sentence action:\n%s", explicit)
	}
}

func TestSignInEscapesHostileInputs(t *testing.T) {
	view := SignInView{
		State:      SignInWaiting,
		PortalURL:  `https://portal.example/"><script>alert("url")</script>?a=1&b=2`,
		PortalHost: `portal</p><script>alert("host")</script>.example`,
		Code:       `ABCD"><script>alert('code')</script>&-EFGH`,
		Expiry:     `<img src=x onerror=alert(1)>`,
		// These belong to failure and must not render on waiting.
		FailureCode:    `x<script>alert('fc')</script>`,
		FailureMessage: `x<script>alert('fm')</script>`,
	}
	got := RenderSignIn(view)
	for _, want := range []string{
		`<p class="host"><a href="https://portal.example/&#34;&gt;&lt;script&gt;alert(&#34;url&#34;)&lt;/script&gt;?a=1&amp;b=2" rel="noreferrer">portal&lt;/p&gt;&lt;script&gt;alert(&#34;host&#34;)&lt;/script&gt;.example</a></p>`,
		`<div class="code" id="code" role="textbox" aria-readonly="true" tabindex="0">ABCD&#34;&gt;&lt;script&gt;alert(&#39;code&#39;)&lt;/script&gt;&amp;-EFGH</div>`,
		`<textarea id="fallback" class="fallback" readonly tabindex="-1" aria-hidden="true">ABCD&#34;&gt;&lt;script&gt;alert(&#39;code&#39;)&lt;/script&gt;&amp;-EFGH</textarea>`,
		`<p class="wait" role="status">Waiting for approval · &lt;img src=x onerror=alert(1)&gt;</p>`,
	} {
		if !strings.Contains(got, want) {
			t.Errorf("escaped waiting page missing %q:\n%s", want, got)
		}
	}
	if n := strings.Count(got, "<script"); n != 1 {
		t.Errorf("hostile values created script tags: got %d, want 1:\n%s", n, got)
	}
	if n := strings.Count(got, "</script>"); n != 1 {
		t.Errorf("hostile values created closing script tags: got %d, want 1:\n%s", n, got)
	}
	if strings.Contains(got, "<img") || strings.Contains(got, "<svg onload") {
		t.Errorf("hostile values injected markup:\n%s", got)
	}
	if strings.Contains(got, "alert('fc')") || strings.Contains(got, "alert('fm')") {
		t.Errorf("failure-only fields rendered on waiting:\n%s", got)
	}

	failView := SignInView{
		State:          SignInFailure,
		FailureCode:    `bad<code>&"x"`,
		FailureMessage: `Try <b>re-login</b> & "again"`,
		// Waiting-only fields are ignored on failure.
		Code:       `IGNORED-"<script>alert('c')</script>`,
		Expiry:     `<img src=x onerror=alert(1)>`,
		PortalURL:  "javascript:alert(1)",
		PortalHost: "<svg onload=alert(1)>",
	}
	got = RenderSignIn(failView)
	for _, want := range []string{
		`<p class="fail"><code>bad&lt;code&gt;&amp;&#34;x&#34;</code></p>`,
		`<p class="do">Try &lt;b&gt;<span class="nb">re-login</span>&lt;/b&gt; &amp; &#34;again&#34;</p>`,
	} {
		if !strings.Contains(got, want) {
			t.Errorf("escaped failure page missing %q:\n%s", want, got)
		}
	}
	if strings.Contains(got, "<script") || strings.Contains(got, "<b>") || strings.Contains(got, "<img") || strings.Contains(got, "javascript:") || strings.Contains(got, "alert(") {
		t.Errorf("hostile failure input injected markup or rendered ignored fields:\n%s", got)
	}

	wrapped := RenderSignIn(SignInView{State: SignInFailure, FailureMessage: "line one\n\tline two\x00"})
	if !strings.Contains(wrapped, `<p class="do">line one line two</p>`) {
		t.Errorf("control characters were not collapsed into one line:\n%s", wrapped)
	}
	if strings.Contains(wrapped, "line two\x00") || strings.Contains(wrapped, "line one\n") {
		t.Errorf("control characters survived escaping:\n%s", wrapped)
	}
}

func TestSignInLongCodesWrapAndShortHyphensStayWhole(t *testing.T) {
	longCode := "ABCD-EFGH-IJKL-MNOP-QRST-UVWX-YZ12-3456"
	view := waitingView()
	view.Code = longCode
	got := RenderSignIn(view)
	if !strings.Contains(got, `>`+longCode+`</div>`) {
		t.Errorf("long code was altered instead of left for CSS wrapping:\n%s", got)
	}
	if strings.Contains(got, "<wbr") || strings.Contains(got, "ABCD-<span") {
		t.Errorf("long code was manually split:\n%s", got)
	}

	longHyphen := "a-very-long-hyphenated-identifier"
	got = RenderSignIn(SignInView{
		State:          SignInFailure,
		FailureMessage: "Use the short sign-in path, not " + longHyphen + ".",
	})
	want := `Use the short <span class="nb">sign-in</span> path, not ` + longHyphen + `.`
	if !strings.Contains(got, want) {
		t.Errorf("short hyphenated word not kept whole, or long token wrapped:\nwant %q\ngot:\n%s", want, got)
	}
	if strings.Contains(got, `<span class="nb">`+longHyphen+`</span>`) {
		t.Errorf("long hyphenated token was marked nowrap:\n%s", got)
	}

	// The nowrap cap is 20 runes: 20 stays whole, 21 is left to wrap; leading
	// or trailing hyphens are each on their own not words to keep whole.
	atCap := "abcdefghij-abcd-efgh"
	overCap := "abcdefghijk-abcd-efgh"
	got = RenderSignIn(SignInView{
		State:          SignInFailure,
		FailureMessage: atCap + " " + overCap + " -lead trail-",
	})
	if !strings.Contains(got, `<span class="nb">`+atCap+`</span>`) {
		t.Errorf("20-rune hyphenated word was not kept whole:\n%s", got)
	}
	if strings.Contains(got, `<span class="nb">`+overCap+`</span>`) {
		t.Errorf("21-rune hyphenated word was marked nowrap:\n%s", got)
	}
	for _, edge := range []string{"-lead", "trail-"} {
		if strings.Contains(got, `<span class="nb">`+edge+`</span>`) {
			t.Errorf("edge-hyphen token %q was marked nowrap:\n%s", edge, got)
		}
	}

	// The code is collapsed to one line too, not only prose and expiry.
	view = waitingView()
	view.Code = "AB\n\tCD   -EFGH"
	got = RenderSignIn(view)
	if !strings.Contains(got, `>AB CD -EFGH</div>`) {
		t.Errorf("code was not collapsed to one line:\n%s", got)
	}
	if strings.Contains(got, "AB\n") || strings.Contains(got, "CD   -EFGH") {
		t.Errorf("raw whitespace survived in code:\n%s", got)
	}
}

func TestSignInViewCarriesNoSecretAndSecretFixtureNeverRenders(t *testing.T) {
	typ := reflect.TypeOf(SignInView{})
	stateType := reflect.TypeOf(SignInState(0))
	for i := 0; i < typ.NumField(); i++ {
		f := typ.Field(i)
		if f.Type.Kind() == reflect.Slice || f.Type.Kind() == reflect.Array || f.Type.Kind() == reflect.Map {
			t.Errorf("SignInView.%s is a collection: the view may not carry a body, header or raw answer", f.Name)
		}
		if f.Type.Kind() == reflect.String {
			lower := strings.ToLower(f.Name)
			for _, bad := range []string{"token", "secret", "authorization", "header", "body", "password", "bearer", "cookie", "device"} {
				if strings.Contains(lower, bad) {
					t.Errorf("SignInView.%s could carry a secret; the view takes only safe fields", f.Name)
				}
			}
			continue
		}
		if f.Type != stateType {
			t.Errorf("SignInView.%s has type %s; only safe strings and SignInState are allowed", f.Name, f.Type)
		}
	}

	// A fixture with every secret a device flow or token answer can carry. Only
	// the safe subset is passed to RenderSignIn, as the login command must do.
	type portalFixture struct {
		DeviceCode, UserCode, VerificationURI    string
		AccessToken, RefreshToken, Authorization string
		Body                                     []byte
	}
	fixture := portalFixture{
		DeviceCode:      "device-code-SECRET-1",
		UserCode:        "ABCD-EFGH",
		VerificationURI: "https://portal.nousresearch.com/device",
		AccessToken:     "access-token-SECRET-2",
		RefreshToken:    "refresh-token-SECRET-3",
		Authorization:   "Bearer access-token-SECRET-2",
		Body:            []byte(`{"access_token":"access-token-SECRET-2"}`),
	}
	views := []SignInView{
		{
			State:          SignInWaiting,
			PortalURL:      fixture.VerificationURI + "?user_code=" + fixture.UserCode,
			PortalHost:     "portal.nousresearch.com",
			Code:           fixture.UserCode,
			Expiry:         "4:12",
			FailureCode:    fixture.DeviceCode,
			FailureMessage: fixture.RefreshToken,
		},
		{
			State:          SignInSuccess,
			PortalURL:      fixture.VerificationURI,
			Code:           fixture.AccessToken,
			Expiry:         fixture.RefreshToken,
			FailureCode:    fixture.DeviceCode,
			FailureMessage: fixture.AccessToken,
		},
		{
			State:       SignInFailure,
			FailureCode: "access_denied",
			PortalURL:   fixture.VerificationURI,
			PortalHost:  fixture.DeviceCode,
			Code:        fixture.AccessToken,
			Expiry:      fixture.RefreshToken,
		},
	}
	secrets := []string{
		fixture.DeviceCode,
		fixture.AccessToken,
		fixture.RefreshToken,
		fixture.Authorization,
		string(fixture.Body),
		"Bearer",
		"Authorization",
		"access_token",
		"refresh_token",
	}
	for _, view := range views {
		got := RenderSignIn(view)
		for _, secret := range secrets {
			if strings.Contains(got, secret) {
				t.Errorf("rendered state %d leaked %q:\n%s", view.State, secret, got)
			}
		}
	}
}

func TestSignInPageScriptsAndResources(t *testing.T) {
	views := []SignInView{
		waitingView(),
		{State: SignInSuccess},
		{State: SignInFailure, FailureCode: "access_denied"},
	}
	for i, view := range views {
		got := RenderSignIn(view)
		if m := eventAttrRE.FindString(got); m != "" {
			t.Errorf("state %d has an inline event handler %q", i, m)
		}
		lower := strings.ToLower(got)
		for _, banned := range []string{
			"<link", "<img", "@import", "@font-face", "src=", "url(",
			"fetch(", "xmlhttprequest", "websocket", "eval(", "sendbeacon",
			"document.cookie", "localstorage", "sessionstorage",
		} {
			if strings.Contains(lower, banned) {
				t.Errorf("state %d contains forbidden external resource or script marker %q", i, banned)
			}
		}
		wantScripts := 0
		if view.State == SignInWaiting {
			wantScripts = 1
		}
		if n := strings.Count(got, "<script"); n != wantScripts {
			t.Errorf("state %d has %d script tags, want %d", i, n, wantScripts)
		}
		if wantScripts == 0 {
			continue
		}
		if strings.Count(got, "</script>") != 1 {
			t.Errorf("waiting page has %d closing script tags, want 1", strings.Count(got, "</script>"))
		}
		m := scriptTagRE.FindStringSubmatch(got)
		if len(m) != 2 {
			t.Fatalf("waiting page copy handler is not a single inline script:\n%s", got)
		}
		script := m[1]
		for _, want := range []string{
			`addEventListener("click"`,
			`navigator.clipboard.writeText`,
			`document.execCommand("copy")`,
			`getElementById("fallback")`,
			`t.select()`,
			`b.textContent="Copied"`,
		} {
			if !strings.Contains(script, want) {
				t.Errorf("copy handler missing %q:\n%s", want, script)
			}
		}
		for _, banned := range []string{"http", "fetch", "XMLHttpRequest", "eval", "<"} {
			if strings.Contains(script, banned) {
				t.Errorf("copy handler contains unexpected %q:\n%s", banned, script)
			}
		}
	}
}
