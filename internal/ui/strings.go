// Package ui renders the read-only status surfaces from one cred.StatusSnapshot.
//
// Every visible string lives in strings.go. status.go reaches them through the
// constants declared there, and TestEveryUIVisibleStringIsAKey scans the UI
// sources and fails on a literal that is not a key in the table, so no message
// can bypass the table by being typed inline.
package ui

import "fmt"

// String table keys. The map in strings.go holds the only visible strings the
// status surfaces may emit.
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

	keyActionOK                   = "status.action.ok"
	keyActionExpiring             = "status.action.expiring"
	keyActionUnknownSent          = "status.action.unknown.sent"
	keyActionUnknownExpired       = "status.action.unknown.expired"
	keyActionUnknownAbsent        = "status.action.unknown.absent"
	keyActionUnknownAuthority     = "status.action.unknown.authority"
	keyActionUnknownWitness       = "status.action.unknown.witness"
	keyActionUnknownQuarantine    = "status.action.unknown.quarantine"
	keyActionUnknownJournal       = "status.action.unknown.journal"
	keyActionUnknownUnreplayable  = "status.action.unknown.unreplayable"
	keyActionUnknownStateChanging = "status.action.unknown.state_changing"
	keyActionUnknownLock          = "status.action.unknown.lock"
	keyActionUnknownOther         = "status.action.unknown.other"
	keyActionQuarantined          = "status.action.quarantined"
	keyActionRegressed            = "status.action.regressed"
	keyActionChallenge            = "status.action.challenge"

	keyClock = "layout.clock"
)

// Layout literals; not visible copy, but kept here so status.go carries no
// string literal of its own.
const (
	jsonIndentPrefix = ""
	jsonIndentStep   = "  "
	jsonNewline      = "\n"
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

	keyActionOK:                   "none",
	keyActionExpiring:             "refresh scheduled; nothing to do",
	keyActionUnknownSent:          "serving the token on disk until %s. Do not re-login before then.",
	keyActionUnknownExpired:       "the token on disk has expired; run `keryx login`",
	keyActionUnknownAbsent:        "no credential; run `keryx login`",
	keyActionUnknownAuthority:     "the authority cannot be read; inspect it and do not log in or overwrite it",
	keyActionUnknownWitness:       "the credential witness cannot be read; inspect it and do not overwrite it",
	keyActionUnknownQuarantine:    "the credential quarantine cannot be read; inspect it before serving",
	keyActionUnknownJournal:       "the refresh journal cannot be read; inspect it and do not refresh",
	keyActionUnknownUnreplayable:  "the refresh journal cannot be applied; inspect it and do not refresh",
	keyActionUnknownStateChanging: "the credential is being rewritten; retry in a moment and do not log in",
	keyActionUnknownLock:          "the credential lock cannot be checked; inspect auth.lock and retry",
	keyActionUnknownOther:         "state unknown; inspect the credential state before acting",
	keyActionQuarantined:          "run `keryx login`; the old grant is kept for forensics",
	keyActionRegressed:            "a backup or snapshot restored an older credential; run `keryx login`",
	keyActionChallenge:            "the portal wants a browser challenge; this is a kill criterion — stop",

	keyClock: "15:04:05Z",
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
