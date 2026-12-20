// The sign-in page: one self-contained HTML document, no framework.
//
// RenderSignIn takes only the safe subset of a device-flow answer: portal
// origin, user code, already-formatted time text and failure copy. It reads no
// clock, file, network or environment; every dynamic value is HTML-escaped; and
// SignInView deliberately has no token, refresh token, device code, header or
// body field, so the page cannot render what it cannot carry. Portal strings are
// untrusted: links are limited to http(s) without userinfo and everything else
// is text.
//
// The rendered waiting document is 54 lines including its 21-line inline CSS and
// one 7-line copy-handler script, under the 63-line ceiling borrowed from
// magpie's internal/signinpage/signinpage.go. The scaffold lives in strings.go so
// this file stays small and the literal scanner sees no inline copy.
package ui

import (
	"html"
	"strings"
	"unicode"
	"unicode/utf8"
)

// SignInState is which sign-in page is showing. Any unhandled value renders as
// waiting, the state a caller reaches before the poll answers.
type SignInState int

const (
	SignInWaiting SignInState = iota
	SignInSuccess
	SignInFailure
)

// SignInView is the safe input to RenderSignIn. There is no token, refresh
// token, device code, header or response body field on purpose; Code is the
// human-facing user code, and Expiry is already-formatted time text (for
// example "4:12" or "expires 12:42:18Z"), never a clock read by the renderer.
type SignInView struct {
	State       SignInState
	PortalURL   string // verification URI, used only as an http(s) link
	PortalHost  string // displayed host; derived from PortalURL when empty
	Code        string // user code, displayed on waiting only
	Expiry      string // preformatted timer text, waiting only
	FailureCode string // portal error code, displayed in mono on failure
	// FailureMessage is one safe action sentence for the failure state. Empty
	// selects the default sentence from the string table.
	FailureMessage string
}

// RenderSignIn renders one complete HTML document for v. It is pure: no clock,
// file, network or environment, so equal inputs render byte-identical pages.
func RenderSignIn(v SignInView) string {
	var b strings.Builder
	b.WriteString(t(keySignInDocHead, html.EscapeString(t(signInTitleKey(v.State)))))
	b.WriteString(t(keySignInCSS))
	b.WriteString(t(keySignInCardOpen, t(signInMarkKey(v.State))))
	switch v.State {
	case SignInSuccess:
		b.WriteString(t(keySignInH1, prose(t(keySignInSuccess))))
	case SignInFailure:
		signInFailure(&b, v)
	default:
		signInWaiting(&b, v)
	}
	b.WriteString(t(keySignInMainClose))
	if v.State != SignInSuccess && v.State != SignInFailure {
		b.WriteString(t(keySignInScriptTag, t(keySignInScript, t(keySignInCopied))))
	}
	b.WriteString(t(keySignInDocTail))
	return b.String()
}

func signInTitleKey(state SignInState) string {
	switch state {
	case SignInSuccess:
		return keySignInTitleSuccess
	case SignInFailure:
		return keySignInTitleFailure
	default:
		return keySignInTitleWaiting
	}
}

func signInMarkKey(state SignInState) string {
	switch state {
	case SignInSuccess:
		return keySignInMarkCheck
	case SignInFailure:
		return keySignInMarkCross
	default:
		return keySignInMarkKeryx
	}
}

func signInWaiting(b *strings.Builder, v SignInView) {
	b.WriteString(t(keySignInH1, prose(t(keySignInHeadingWaiting))))
	host := portalHost(v)
	if href := safePortalHref(v.PortalURL); href != "" && host != "" {
		b.WriteString(t(keySignInHostLink, href, html.EscapeString(host)))
	} else if host != "" {
		b.WriteString(t(keySignInHostText, html.EscapeString(host)))
	}
	escapedCode := html.EscapeString(collapse(v.Code))
	b.WriteString(t(keySignInCode, escapedCode))
	b.WriteString(t(keySignInCopyButton, prose(t(keySignInCopy))))
	b.WriteString(t(keySignInFallback, escapedCode))
	if expiry := collapse(v.Expiry); expiry != "" {
		b.WriteString(t(keySignInWaitLine, prose(t(keySignInWaitingTime, expiry))))
	} else {
		b.WriteString(t(keySignInWaitLine, prose(t(keySignInWaitingNoTime))))
	}
	b.WriteString(t(keySignInNote, prose(t(keySignInInferenceOnly)), prose(t(keySignInCanClose))))
}

func signInFailure(b *strings.Builder, v SignInView) {
	b.WriteString(t(keySignInH1, prose(t(keySignInHeadingFailure))))
	if code := collapse(v.FailureCode); code != "" {
		b.WriteString(t(keySignInFailCode, html.EscapeString(code)))
	}
	msg := v.FailureMessage
	if collapse(msg) == "" {
		msg = t(keySignInFailureDefault)
	}
	b.WriteString(t(keySignInFailAction, prose(msg)))
}

// safePortalHref returns an escaped http(s) URL fit for an href, or "" for any
// other scheme, whitespace/control characters, an empty authority or userinfo.
func safePortalHref(raw string) string {
	u := strings.TrimSpace(raw)
	if u == "" {
		return ""
	}
	lower := strings.ToLower(u)
	if !strings.HasPrefix(lower, signInSchemeHTTPS) && !strings.HasPrefix(lower, signInSchemeHTTP) {
		return ""
	}
	for _, r := range u {
		if r <= 0x20 || r == 0x7f {
			return ""
		}
	}
	i := strings.Index(u, signInSchemeSep)
	if i < 0 {
		return ""
	}
	rest := u[i+len(signInSchemeSep):]
	authority := rest
	if j := strings.IndexAny(rest, signInAuthorityEnd); j >= 0 {
		authority = rest[:j]
	}
	if authority == "" || strings.Contains(authority, signInUserInfo) {
		return ""
	}
	return html.EscapeString(u)
}

// portalHost returns the displayed host, preferring the explicit field and
// otherwise deriving it from PortalURL without its userinfo or path.
func portalHost(v SignInView) string {
	if h := collapse(v.PortalHost); h != "" {
		return h
	}
	u := collapse(v.PortalURL)
	i := strings.Index(u, signInSchemeSep)
	if i < 0 {
		return ""
	}
	rest := u[i+len(signInSchemeSep):]
	if j := strings.IndexAny(rest, signInAuthorityEnd); j >= 0 {
		rest = rest[:j]
	}
	if j := strings.LastIndex(rest, signInUserInfo); j >= 0 {
		rest = rest[j+1:]
	}
	return rest
}

// collapse turns control characters and whitespace runs into single spaces,
// dropping leading and trailing space. It keeps a stack trace from turning into
// lines and makes every rendered value one line.
func collapse(s string) string {
	var b strings.Builder
	space := false
	for _, r := range s {
		if r < 0x20 || r == 0x7f || unicode.IsSpace(r) {
			space = b.Len() > 0
			continue
		}
		if space {
			b.WriteByte(' ')
			space = false
		}
		b.WriteRune(r)
	}
	return b.String()
}

// prose escapes s and keeps each short hyphenated word on one line with a
// nowrap span. A long hyphenated token (>20 runes) is left free to wrap so it
// cannot push out of the card. Escaping happens before wrapping, mirroring the
// pattern borrowed from magpie's signinpage.go.
func prose(s string) string {
	esc := html.EscapeString(collapse(s))
	var b strings.Builder
	for i := 0; i < len(esc); {
		r, size := utf8.DecodeRuneInString(esc[i:])
		if !wordRune(r) {
			b.WriteString(esc[i : i+size])
			i += size
			continue
		}
		j := i
		for j < len(esc) {
			r2, sz := utf8.DecodeRuneInString(esc[j:])
			if !wordRune(r2) {
				break
			}
			j += sz
		}
		word := esc[i:j]
		if wrapWord(word) {
			b.WriteString(t(keySignInNBOpen))
			b.WriteString(word)
			b.WriteString(t(keySignInNBClose))
		} else {
			b.WriteString(word)
		}
		i = j
	}
	return b.String()
}

func wordRune(r rune) bool {
	return unicode.IsLetter(r) || unicode.IsDigit(r) || r == '-'
}

func wrapWord(word string) bool {
	if utf8.RuneCountInString(word) > 20 || !strings.ContainsRune(word, '-') {
		return false
	}
	first, _ := utf8.DecodeRuneInString(word)
	last, _ := utf8.DecodeLastRuneInString(word)
	return first != '-' && last != '-'
}
