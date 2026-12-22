// Package ui renders the read-only status surfaces, the watch frame and the
// one-document sign-in page.
//
// Every visible string lives in strings.go. status.go, watch.go and
// signinpage.go reach them through the constants declared there, and
// TestEveryUIVisibleStringIsAKey scans the UI sources and fails on a literal
// that is not a key in the table, so no message can bypass the table by being
// typed inline.
package ui

import "fmt"

// String table keys. The map in strings.go holds the only visible strings and
// document scaffolding the UI may emit.
const (
	keyHeader      = "status.header"
	keyHeaderPlain = "status.header.plain"

	keyLineState      = "status.line.state"
	keyLineAccess     = "status.line.access"
	keyLineCredential = "status.line.credential"
	keyLineJournal    = "status.line.journal"
	keyLineWitness    = "status.line.witness"
	keyLineAction     = "status.line.action"

	keyStateOK          = "state.OK"
	keyStateExpiring    = "state.EXPIRING"
	keyStateUnknown     = "state.UNKNOWN"
	keyStateQuarantined = "state.QUARANTINED"
	keyStateRegressed   = "state.REGRESSED"
	keyStateChallenge   = "state.CHALLENGE"

	keyAccessValid   = "status.access.valid"
	keyAccessExpired = "status.access.expired"
	keyAccessNone    = "status.access.none"
	keyAccessUnknown = "status.access.unknown"

	keyDurationHMS = "duration.hms"
	keyDurationMS  = "duration.ms"
	keyDurationS   = "duration.s"

	keyCredentialEpoch      = "status.credential.epoch"
	keyCredentialNoEpoch    = "status.credential.no_epoch"
	keyCredentialAbsent     = "status.credential.absent"
	keyCredentialUnreadable = "status.credential.unreadable"
	keyCredentialUnknown    = "status.credential.unknown"
	keyScopeOK              = "status.scope.ok"
	keyScopeMissing         = "status.scope.missing"
	keyScopeNotRecorded     = "status.scope.not_recorded"

	keyJournalNone     = "status.journal.none"
	keyJournalSent     = "status.journal.sent"
	keyJournalAnswered = "status.journal.answered"
	keyJournalCorrupt  = "status.journal.corrupt"
	keyJournalUnknown  = "status.journal.unknown"

	keyWitnessEpoch      = "status.witness.epoch"
	keyWitnessAbsent     = "status.witness.absent"
	keyWitnessUnreadable = "status.witness.unreadable"
	keyWitnessUnknown    = "status.witness.unknown"

	keyActionOK                    = "status.action.ok"
	keyActionExpiring              = "status.action.expiring"
	keyActionUnknownSent           = "status.action.unknown.sent"
	keyActionUnknownPossiblySpent  = "status.action.unknown.possibly_spent"
	keyActionUnknownChainUnvouched = "status.action.unknown.chain_unvouched"
	keyActionUnknownExpired        = "status.action.unknown.expired"
	keyActionUnknownAbsent         = "status.action.unknown.absent"
	keyActionUnknownAuthority      = "status.action.unknown.authority"
	keyActionUnknownWitness        = "status.action.unknown.witness"
	keyActionUnknownQuarantine     = "status.action.unknown.quarantine"
	keyActionUnknownJournal        = "status.action.unknown.journal"
	keyActionUnknownUnreplayable   = "status.action.unknown.unreplayable"
	keyActionUnknownStateChanging  = "status.action.unknown.state_changing"
	keyActionUnknownLock           = "status.action.unknown.lock"
	keyActionUnknownOther          = "status.action.unknown.other"
	keyActionQuarantined           = "status.action.quarantined"
	keyActionRegressed             = "status.action.regressed"
	keyActionChallenge             = "status.action.challenge"

	keyClock = "layout.clock"

	// Sign-in page copy. The page is rendered by RenderSignIn in signinpage.go;
	// every visible word and every piece of its one-document scaffolding is a
	// key here so the literal scanner sees no string literal in signinpage.go.
	keySignInTitleWaiting = "signin.title.waiting"
	keySignInTitleSuccess = "signin.title.success"
	keySignInTitleFailure = "signin.title.failure"

	keySignInHeadingWaiting = "signin.heading.waiting"
	keySignInSuccess        = "signin.success"
	keySignInHeadingFailure = "signin.heading.failure"
	keySignInCopy           = "signin.copy"
	keySignInCopied         = "signin.copied"
	keySignInWaitingTime    = "signin.waiting.time"
	keySignInWaitingNoTime  = "signin.waiting.no_time"
	keySignInInferenceOnly  = "signin.note.inference"
	keySignInCanClose       = "signin.note.close"
	keySignInFailureDefault = "signin.failure.default"

	keySignInDocHead    = "signin.html.head"
	keySignInCSS        = "signin.html.css"
	keySignInCardOpen   = "signin.html.card_open"
	keySignInH1         = "signin.html.h1"
	keySignInHostLink   = "signin.html.host_link"
	keySignInHostText   = "signin.html.host_text"
	keySignInCode       = "signin.html.code"
	keySignInCopyButton = "signin.html.copy_button"
	keySignInFallback   = "signin.html.fallback"
	keySignInWaitLine   = "signin.html.wait_line"
	keySignInNote       = "signin.html.note"
	keySignInFailCode   = "signin.html.fail_code"
	keySignInFailAction = "signin.html.fail_action"
	keySignInMainClose  = "signin.html.main_close"
	keySignInScript     = "signin.html.script"
	keySignInScriptTag  = "signin.html.script_tag"
	keySignInDocTail    = "signin.html.tail"
	keySignInMarkKeryx  = "signin.mark.keryx"
	keySignInMarkCheck  = "signin.mark.check"
	keySignInMarkCross  = "signin.mark.cross"
	keySignInNBOpen     = "signin.html.nb_open"
	keySignInNBClose    = "signin.html.nb_close"

	// Watch screen scaffolding. watch.go renders one 80x24 frame from the
	// status snapshot; every format key here keeps watch.go free of string
	// literals so the literal scanner stays strict.
	keyWatchTop        = "watch.top"
	keyWatchBottom     = "watch.bottom"
	keyWatchRow        = "watch.row"
	keyWatchRowState   = "watch.row.state"
	keyWatchRowAccess  = "watch.row.access"
	keyWatchRowCred    = "watch.row.credential"
	keyWatchRowJournal = "watch.row.journal"
	keyWatchRowWitness = "watch.row.witness"
	keyWatchRowAction  = "watch.row.action"
	keyWatchIndent     = "watch.indent"
	keyWatchFooter     = "watch.footer"
)

// Layout literals; not visible copy, but kept here so status.go, watch.go and
// signinpage.go carry no string literal of their own.
const (
	jsonIndentPrefix = ""
	jsonIndentStep   = "  "
	jsonNewline      = "\n"

	signInSchemeHTTPS  = "https://"
	signInSchemeHTTP   = "http://"
	signInSchemeSep    = "://"
	signInAuthorityEnd = "/?#"
	signInUserInfo     = "@"

	// ANSI styling for the watch screen. Never the only signal: the state word
	// and action copy are always printed, and NO_COLOR rendering (Color false)
	// drops every escape and uses '*' for the dot.
	watchANSIReset  = "\x1b[0m"
	watchANSIBold   = "\x1b[1m"
	watchANSIGreen  = "\x1b[32m"
	watchANSIYellow = "\x1b[33m"
	watchANSICyan   = "\x1b[36m"
	watchANSIRed    = "\x1b[31m"
	watchEmpty      = ""
)

var stringTable = map[string]string{
	keyHeader:      "keryx %s · nous portal · free tier\n",
	keyHeaderPlain: "keryx · nous portal · free tier\n",

	keyLineState:      "state       %s\n",
	keyLineAccess:     "access      %s\n",
	keyLineCredential: "credential  %s\n",
	keyLineJournal:    "journal     %s\n",
	keyLineWitness:    "witness     %s\n",
	keyLineAction:     "action      %s\n",

	keyStateOK:          "OK",
	keyStateExpiring:    "EXPIRING",
	keyStateUnknown:     "UNKNOWN",
	keyStateQuarantined: "QUARANTINED",
	keyStateRegressed:   "REGRESSED",
	keyStateChallenge:   "CHALLENGE",

	keyAccessValid:   "valid %s (until %s)",
	keyAccessExpired: "expired %s ago (at %s)",
	keyAccessNone:    "none",
	keyAccessUnknown: "unknown",

	keyDurationHMS: "%dh %dm %ds",
	keyDurationMS:  "%dm %ds",
	keyDurationS:   "%ds",

	keyCredentialEpoch:      "providers.nous · epoch %d · %s",
	keyCredentialNoEpoch:    "providers.nous · epoch absent · %s",
	keyCredentialAbsent:     "absent",
	keyCredentialUnreadable: "unreadable",
	keyCredentialUnknown:    "unknown",
	keyScopeOK:              "scope inference:invoke",
	keyScopeMissing:         "scope lacks inference:invoke",
	keyScopeNotRecorded:     "scope not recorded",

	keyJournalNone:     "none",
	keyJournalSent:     "sent",
	keyJournalAnswered: "answered %d",
	keyJournalCorrupt:  "corrupt",
	keyJournalUnknown:  "unknown",

	keyWitnessEpoch:      "epoch %d",
	keyWitnessAbsent:     "absent",
	keyWitnessUnreadable: "unreadable",
	keyWitnessUnknown:    "unknown",

	keyActionOK:                    "none",
	keyActionExpiring:              "refresh scheduled; nothing to do",
	keyActionUnknownSent:           "serving the token on disk until %s. Do not re-login before then.",
	keyActionUnknownPossiblySpent:  "the last refresh may have spent the token; do not retry; a valid access token still serves; run `keryx login` after it expires or when ready",
	keyActionUnknownChainUnvouched: "the credential witness does not vouch for the authority chain; run `keryx login`",
	keyActionUnknownExpired:        "the token on disk has expired; run `keryx login`",
	keyActionUnknownAbsent:         "no credential; run `keryx login`",
	keyActionUnknownAuthority:      "the authority cannot be read; inspect it and do not log in or overwrite it",
	keyActionUnknownWitness:        "the credential witness cannot be read; inspect it and do not overwrite it",
	keyActionUnknownQuarantine:     "the credential quarantine cannot be read; inspect it before serving",
	keyActionUnknownJournal:        "the refresh journal cannot be read; inspect it and do not refresh",
	keyActionUnknownUnreplayable:   "the refresh journal cannot be applied; inspect it and do not refresh",
	keyActionUnknownStateChanging:  "the credential is being rewritten; retry in a moment and do not log in",
	keyActionUnknownLock:           "the credential lock cannot be checked; inspect auth.lock and retry",
	keyActionUnknownOther:          "state unknown; inspect the credential state before acting",
	keyActionQuarantined:           "run `keryx login`; the old grant is kept for forensics",
	keyActionRegressed:             "a backup or snapshot restored an older credential; run `keryx login`",
	keyActionChallenge:             "the portal wants a browser challenge; this is a kill criterion — stop",

	keyClock: "15:04:05Z",

	keyWatchTop:        "┌─ keryx %s nous portal · free tier ─┐",
	keyWatchBottom:     "└%s┘",
	keyWatchRow:        "│ %s │",
	keyWatchRowState:   "%s  %s",
	keyWatchRowAccess:  "access       %s",
	keyWatchRowCred:    "credential   %s",
	keyWatchRowJournal: "journal      %s",
	keyWatchRowWitness: "witness      %s",
	keyWatchRowAction:  "action       %s",
	keyWatchIndent:     "             ",
	keyWatchFooter:     "read-only status snapshot · no refresh",

	keySignInTitleWaiting: "keryx · Approve in browser",
	keySignInTitleSuccess: "keryx · Approved",
	keySignInTitleFailure: "keryx · Sign-in failed",

	keySignInHeadingWaiting: "Approve in browser",
	keySignInSuccess:        "Approved. keryx has the credential; this tab can close.",
	keySignInHeadingFailure: "Sign-in failed",
	keySignInCopy:           "Copy code",
	keySignInCopied:         "Copied",
	keySignInWaitingTime:    "Waiting for approval · %s",
	keySignInWaitingNoTime:  "Waiting for approval",
	keySignInInferenceOnly:  "This grants inference only.",
	keySignInCanClose:       "You can close this tab.",
	keySignInFailureDefault: "Run `keryx login` to try again.",

	keySignInDocHead: `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="color-scheme" content="light dark">
<title>%s</title>
<style>
`,
	// The whole stylesheet is 21 lines so the rendered page stays under the
	// 63-line ceiling borrowed from magpie's signinpage.go.
	keySignInCSS: `:root{--bg:#fafafa;--fg:#111;--muted:#6b6b6b;--line:#e4e4e4;--card:#fff}
@media (prefers-color-scheme:dark){:root{--bg:#0e0e0e;--fg:#f2f2f2;--muted:#9a9a9a;--line:#262626;--card:#161616}}
*{box-sizing:border-box}html,body{height:100%;margin:0}
body{background:var(--bg);color:var(--fg);font:15px/1.5 -apple-system,BlinkMacSystemFont,"Segoe UI",system-ui,sans-serif;display:grid;place-items:center;padding:16px}
.card{width:100%;max-width:380px;background:var(--card);border:1px solid var(--line);border-radius:16px;padding:32px 28px;text-align:center;animation:in .4s cubic-bezier(.2,.8,.2,1)}
.mark{width:44px;height:44px;margin:0 auto 18px;border-radius:50%;display:grid;place-items:center;background:var(--fg);color:var(--bg)}
.mark svg{width:22px;height:22px;fill:none;stroke:currentColor;stroke-width:2.2;stroke-linecap:round;stroke-linejoin:round}
h1{font-size:18px;font-weight:620;margin:0 0 6px;letter-spacing:-.01em;line-height:1.35}
p{margin:0;color:var(--muted);font-size:14px;overflow-wrap:anywhere}
.host a,.host span{color:inherit;text-decoration:underline;text-underline-offset:3px;font-weight:560}
.code{font:28px/1.2 ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-weight:600;letter-spacing:.08em;margin:18px 0 10px;padding:12px 10px;border:1px solid var(--line);border-radius:10px;overflow-wrap:anywhere;word-break:break-word;user-select:all}
button{font:inherit;font-weight:600;color:var(--bg);background:var(--fg);border:0;border-radius:10px;padding:9px 18px;cursor:pointer}
button:hover{opacity:.86}button:focus-visible,a:focus-visible,.code:focus-visible{outline:2px solid var(--fg);outline-offset:3px}
.fallback{position:fixed;left:-9999px;top:0;width:1px;height:1px;opacity:0}
.wait{margin-top:18px}
.note{margin-top:14px;font-size:13px}
.fail{color:var(--fg);margin:10px 0 12px;font:15px/1.4 ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;overflow-wrap:anywhere}
.do{color:var(--fg)}
.nb{white-space:nowrap}
@media (prefers-reduced-motion:reduce){.card{animation:none}}
@keyframes in{from{opacity:0;transform:translateY(6px) scale(.98)}}
`,
	keySignInCardOpen: `</style>
</head>
<body>
<main class="card">
<div class="mark" aria-hidden="true"><svg viewBox="0 0 24 24">%s</svg></div>
`,
	keySignInH1:         "<h1>%s</h1>\n",
	keySignInHostLink:   "<p class=\"host\"><a href=\"%s\" rel=\"noreferrer\">%s</a></p>\n",
	keySignInHostText:   "<p class=\"host\"><span>%s</span></p>\n",
	keySignInCode:       "<div class=\"code\" id=\"code\" role=\"textbox\" aria-readonly=\"true\" tabindex=\"0\">%s</div>\n",
	keySignInCopyButton: "<button type=\"button\" id=\"copy\">%s</button>\n",
	keySignInFallback:   "<textarea id=\"fallback\" class=\"fallback\" readonly tabindex=\"-1\" aria-hidden=\"true\">%s</textarea>\n",
	keySignInWaitLine:   "<p class=\"wait\" role=\"status\">%s</p>\n",
	keySignInNote:       "<p class=\"note\">%s<br>%s</p>\n",
	keySignInFailCode:   "<p class=\"fail\"><code>%s</code></p>\n",
	keySignInFailAction: "<p class=\"do\">%s</p>\n",
	keySignInMainClose:  "</main>\n",
	keySignInScript: `(function(){
var b=document.getElementById("copy"),c=document.getElementById("code"),t=document.getElementById("fallback");
if(!b||!c||!t)return;
var done=function(){b.textContent=%q;};
var pick=function(){t.value=c.textContent;t.focus();t.select();try{document.execCommand("copy")}catch(e){}done();};
b.addEventListener("click",function(){
if(navigator.clipboard&&navigator.clipboard.writeText)navigator.clipboard.writeText(c.textContent).then(done,pick);else pick();
});
})();
`,
	keySignInScriptTag: "<script>%s</script>\n",
	keySignInDocTail:   "</body>\n</html>\n",
	keySignInMarkKeryx: `<path d="M8 5v14M8 12l7-7M8 12l7 7"/>`,
	keySignInMarkCheck: `<path d="M5 12.5l4.5 4.5L19 7.5"/>`,
	keySignInMarkCross: `<path d="M7 7l10 10M17 7L7 17"/>`,
	keySignInNBOpen:    `<span class="nb">`,
	keySignInNBClose:   `</span>`,
}

// t formats a string from the table. A missing key is a programming error and
// panics rather than silently inventing visible copy; the literal scanner test
// keeps every key present.
func t(key string, args ...any) string {
	format, ok := stringTable[key]
	if !ok {
		panic("ui: unknown string key " + key)
	}
	if len(args) == 0 {
		return format
	}
	return fmt.Sprintf(format, args...)
}
