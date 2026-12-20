package ui

import (
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/10xdev4u-alt/keryx/internal/cred"
)

func watchSnapshots(now time.Time) []struct {
	name string
	snap cred.StatusSnapshot
} {
	base := func() cred.StatusSnapshot {
		return cred.StatusSnapshot{
			State:           cred.StateOK,
			Authority:       cred.PresencePresent,
			Epoch:           7,
			EpochSet:        true,
			HasAccessToken:  true,
			HasRefreshToken: true,
			ScopePresent:    true,
			ScopeOK:         true,
			AccessExpiresAt: now.Add(42*time.Minute + 18*time.Second),
			JournalPhase:    cred.JournalPhaseNone,
			Witness:         cred.PresencePresent,
			WitnessEpoch:    7,
			CheckedAt:       now,
		}
	}
	var out []struct {
		name string
		snap cred.StatusSnapshot
	}
	add := func(name string, mutate func(*cred.StatusSnapshot)) {
		s := base()
		if mutate != nil {
			mutate(&s)
		}
		out = append(out, struct {
			name string
			snap cred.StatusSnapshot
		}{name: name, snap: s})
	}
	add("ok", nil)
	add("expiring", func(s *cred.StatusSnapshot) {
		s.State = cred.StateExpiring
		s.AccessExpiresAt = now.Add(4*time.Minute + 30*time.Second)
	})
	add("unknown", func(s *cred.StatusSnapshot) {
		s.State = cred.StateUnknown
		s.Reason = cred.ReasonJournalSent
		s.JournalPhase = cred.JournalPhaseSent
	})
	add("quarantined", func(s *cred.StatusSnapshot) {
		s.State = cred.StateQuarantined
	})
	add("regressed", func(s *cred.StatusSnapshot) {
		s.State = cred.StateRegressed
		s.WitnessEpoch = 8
	})
	add("challenge", func(s *cred.StatusSnapshot) {
		s.State = cred.StateChallenge
		s.JournalPhase = cred.JournalPhaseAnswered
		s.JournalStatus = 428
	})
	return out
}

func TestWatchGoldens(t *testing.T) {
	t.Setenv("NO_COLOR", "1")
	now := goldenNow()
	for _, tc := range watchSnapshots(now) {
		t.Run(tc.name, func(t *testing.T) {
			got := RenderWatch(tc.snap, WatchOptions{})
			checkGolden(t, "testdata/watch_"+tc.name+".txt", []byte(got))

			if strings.Contains(got, "\x1b") {
				t.Fatalf("NO_COLOR watch frame carries an ANSI escape:\n%q", got)
			}
			lines := strings.Split(strings.TrimSuffix(got, "\n"), "\n")
			if len(lines) != watchHeight {
				t.Fatalf("watch frame has %d lines, want %d:\n%s", len(lines), watchHeight, got)
			}
			for i, line := range lines {
				if n := utf8.RuneCountInString(line); n != watchWidth {
					t.Fatalf("line %d has %d columns, want %d:\n%s", i+1, n, watchWidth, got)
				}
			}
			if !strings.Contains(got, stateText(tc.snap.State)) {
				t.Fatalf("watch frame does not show state %q:\n%s", tc.snap.State, got)
			}
			if !strings.HasPrefix(lines[0], "┌") || !strings.HasSuffix(lines[0], "┐") {
				t.Fatalf("top border is malformed:\n%s", lines[0])
			}
			if !strings.HasPrefix(lines[watchHeight-1], "└") || !strings.HasSuffix(lines[watchHeight-1], "┘") {
				t.Fatalf("bottom border is malformed:\n%s", lines[watchHeight-1])
			}
			for i := 1; i < watchHeight-1; i++ {
				if !strings.HasPrefix(lines[i], "│") || !strings.HasSuffix(lines[i], "│") {
					t.Fatalf("row %d is not boxed:\n%s", i+1, lines[i])
				}
			}
		})
	}
}

func TestWatchColorMatchesPlainAndKeepsStateWord(t *testing.T) {
	now := goldenNow()
	replaceDot := strings.NewReplacer("●", "*")
	for _, tc := range watchSnapshots(now) {
		t.Run(tc.name, func(t *testing.T) {
			plain := RenderWatch(tc.snap, WatchOptions{})
			colored := RenderWatch(tc.snap, WatchOptions{Color: true})
			if !strings.Contains(colored, "\x1b[") {
				t.Fatalf("colored watch frame has no ANSI escapes:\n%q", colored)
			}
			stripped := stripWatchANSI(colored)
			if got := replaceDot.Replace(stripped); got != plain {
				t.Fatalf("stripped color frame differs from NO_COLOR frame:\n--- stripped ---\n%s\n--- plain ---\n%s", got, plain)
			}
			// Color is never the only signal: the words survive without ANSI.
			if !strings.Contains(stripped, stateText(tc.snap.State)) {
				t.Fatalf("stripped frame lost state word %q:\n%s", tc.snap.State, stripped)
			}
			lines := strings.Split(strings.TrimSuffix(stripped, "\n"), "\n")
			if len(lines) != watchHeight {
				t.Fatalf("stripped frame has %d lines, want %d", len(lines), watchHeight)
			}
			for i, line := range lines {
				if n := utf8.RuneCountInString(line); n != watchWidth {
					t.Fatalf("stripped line %d has %d columns, want %d:\n%s", i+1, n, watchWidth, line)
				}
			}
			if !strings.Contains(stripped, "●  "+stateText(tc.snap.State)) {
				t.Fatalf("color frame dot/state row missing:\n%s", stripped)
			}
		})
	}
}

func TestWatchColorUnknownBoldsAction(t *testing.T) {
	now := goldenNow()
	var unknown cred.StatusSnapshot
	for _, tc := range watchSnapshots(now) {
		if tc.name == "unknown" {
			unknown = tc.snap
			break
		}
	}
	colored := RenderWatch(unknown, WatchOptions{Color: true})
	if !strings.Contains(colored, watchANSIBold) {
		t.Fatalf("UNKNOWN color frame does not bold the action/deadline:\n%q", colored)
	}
	plain := RenderWatch(unknown, WatchOptions{})
	if !strings.Contains(plain, "Do not re-login") || !strings.Contains(plain, "before then.") {
		t.Fatalf("UNKNOWN plain frame lost the forbidden action:\n%s", plain)
	}
	if strings.Contains(plain, "\x1b") {
		t.Fatalf("plain UNKNOWN frame carries ANSI escapes:\n%q", plain)
	}
}

func TestWatchLongContentStaysInsideBox(t *testing.T) {
	now := goldenNow()
	snap := cred.StatusSnapshot{
		State:           cred.StateUnknown,
		Reason:          cred.ReasonJournalSent,
		Authority:       cred.PresencePresent,
		Epoch:           9223372036854775807,
		EpochSet:        true,
		HasAccessToken:  true,
		HasRefreshToken: true,
		ScopePresent:    true,
		ScopeOK:         false,
		AccessExpiresAt: time.Time{},
		JournalPhase:    cred.JournalPhaseCorrupt,
		Witness:         cred.PresenceUnreadable,
		CheckedAt:       now,
	}
	for _, opt := range []WatchOptions{{}, {Color: true}} {
		got := stripWatchANSI(RenderWatch(snap, opt))
		lines := strings.Split(strings.TrimSuffix(got, "\n"), "\n")
		if len(lines) != watchHeight {
			t.Fatalf("long-content frame has %d lines, want %d", len(lines), watchHeight)
		}
		for i, line := range lines {
			if n := utf8.RuneCountInString(line); n != watchWidth {
				t.Fatalf("long-content line %d has %d columns, want %d:\n%s", i+1, n, watchWidth, line)
			}
		}
		if !strings.Contains(got, "expired") || !strings.Contains(got, "UNKNOWN") {
			t.Fatalf("long-content frame lost content:\n%s", got)
		}
	}
}

func stripWatchANSI(s string) string {
	var b strings.Builder
	esc := false
	for _, r := range s {
		if esc {
			if r == 'm' {
				esc = false
			}
			continue
		}
		if r == '\x1b' {
			esc = true
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}
