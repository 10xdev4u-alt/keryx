package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/10xdev4u-alt/keryx/internal/cred"
)

func statusSandbox(t *testing.T) (home, state, auth string) {
	t.Helper()
	dir := t.TempDir()
	home = filepath.Join(dir, "home")
	state = filepath.Join(dir, "state")
	t.Setenv("HOME", home)
	t.Setenv("KERYX_STATE_DIR", state)
	auth = filepath.Join(home, ".hermes", "auth.json")
	if err := os.MkdirAll(filepath.Dir(auth), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(state, 0o700); err != nil {
		t.Fatal(err)
	}
	return home, state, auth
}

func writeStatusAuthorityCmd(t *testing.T, auth, access, refresh string, expires time.Time, epoch int64) {
	t.Helper()
	body := fmt.Sprintf(`{
  "version": 3,
  "active_provider": "nous",
  "providers": {
    "nous": {
      "access_token": %q,
      "refresh_token": %q,
      "token_type": "Bearer",
      "scope": "inference:invoke",
      "expires_at": %q,
      "credential_epoch": %d
    }
  }
}`, access, refresh, expires.UTC().Format(time.RFC3339), epoch)
	if err := os.WriteFile(auth, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
}

func writeStatusWitnessCmd(t *testing.T, state string, epoch int64, refresh string) {
	t.Helper()
	body := fmt.Sprintf(`{"epoch":%d,"refresh_fingerprint":%q}`+"\n", epoch, cred.Fingerprint(refresh))
	if err := os.WriteFile(cred.WitnessPath(state), []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
}

func writeStatusJournalCmd(t *testing.T, state string, j cred.Journal) {
	t.Helper()
	if err := cred.WriteJournal(cred.JournalPath(state), j); err != nil {
		t.Fatal(err)
	}
}

func writeStatusQuarantineCmd(t *testing.T, state, refresh string, now time.Time) {
	t.Helper()
	data, err := json.Marshal(cred.Quarantine{
		RefreshFingerprint: cred.Fingerprint(refresh),
		Epoch:              7,
		EpochSet:           true,
		Reason:             "terminal_refusal",
		QuarantinedAt:      now.UTC().Format(time.RFC3339),
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cred.QuarantinePath(state), append(data, '\n'), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestStatusJSONAndTextUseOneSnapshot(t *testing.T) {
	_, _, auth := statusSandbox(t)
	writeStatusAuthorityCmd(t, auth, "access-secret", "refresh-secret", time.Now().Add(time.Hour), 7)

	var jsonOut bytes.Buffer
	if code := run([]string{"status", "--json"}, strings.NewReader(""), &jsonOut, &bytes.Buffer{}); code != 0 {
		t.Fatalf("status --json exit = %d, want 0: %s", code, jsonOut.String())
	}
	var snap cred.StatusSnapshot
	if err := json.Unmarshal(jsonOut.Bytes(), &snap); err != nil {
		t.Fatalf("status --json output is not a snapshot: %v\n%s", err, jsonOut.String())
	}
	if snap.State != cred.StateOK || snap.JournalPhase != cred.JournalPhaseNone {
		t.Fatalf("snapshot = %+v, want OK with journal none", snap)
	}
	if snap.Epoch != 7 || !snap.EpochSet || snap.Authority != cred.PresencePresent {
		t.Fatalf("snapshot authority = %+v, want present epoch 7", snap)
	}
	if snap.AccessExpiresAt.IsZero() || snap.CheckedAt.IsZero() {
		t.Fatalf("snapshot timestamps missing: %+v", snap)
	}
	for _, secret := range []string{"access-secret", "refresh-secret", cred.Fingerprint("refresh-secret")} {
		if strings.Contains(jsonOut.String(), secret) {
			t.Fatalf("status --json leaked %q: %s", secret, jsonOut.String())
		}
	}

	var textOut bytes.Buffer
	if code := run([]string{"status"}, strings.NewReader(""), &textOut, &bytes.Buffer{}); code != 0 {
		t.Fatalf("status exit = %d, want 0", code)
	}
	text := textOut.String()
	lines := strings.Split(strings.TrimSuffix(text, "\n"), "\n")
	if len(lines) > 12 {
		t.Fatalf("status text has %d lines, want at most 12:\n%s", len(lines), text)
	}
	for _, want := range []string{"state       OK", "journal     none", "credential  providers.nous · epoch 7"} {
		if !strings.Contains(text, want) {
			t.Fatalf("status text missing %q:\n%s", want, text)
		}
	}
	if strings.Contains(text, "\x1b[") {
		t.Fatalf("status text carries an ANSI escape: %q", text)
	}
	for _, secret := range []string{"access-secret", "refresh-secret", cred.Fingerprint("refresh-secret")} {
		if strings.Contains(text, secret) {
			t.Fatalf("status text leaked %q:\n%s", secret, text)
		}
	}
}

func TestStatusStatesAndExitCodes(t *testing.T) {
	now := time.Now().UTC()
	refresh := "refresh-secret"
	for _, tc := range []struct {
		name       string
		setup      func(t *testing.T, auth, state string)
		wantExit   int
		wantState  string
		wantReason string
	}{
		{
			name: "ok",
			setup: func(t *testing.T, auth, state string) {
				writeStatusAuthorityCmd(t, auth, "access-secret", refresh, now.Add(time.Hour), 7)
			},
			wantExit:  0,
			wantState: "OK",
		},
		{
			name: "expiring",
			setup: func(t *testing.T, auth, state string) {
				writeStatusAuthorityCmd(t, auth, "access-secret", refresh, now.Add(5*time.Minute), 7)
			},
			wantExit:  0,
			wantState: "EXPIRING",
		},
		{
			name: "unknown",
			setup: func(t *testing.T, auth, state string) {
				writeStatusAuthorityCmd(t, auth, "access-secret", refresh, now.Add(time.Hour), 7)
				writeStatusJournalCmd(t, state, cred.Journal{
					Phase:              cred.PhaseSent,
					Epoch:              7,
					SentAt:             now,
					RefreshFingerprint: cred.Fingerprint(refresh),
				})
			},
			wantExit:   2,
			wantState:  "UNKNOWN",
			wantReason: string(cred.ReasonJournalSent),
		},
		{
			name: "quarantined",
			setup: func(t *testing.T, auth, state string) {
				writeStatusAuthorityCmd(t, auth, "access-secret", refresh, now.Add(time.Hour), 7)
				writeStatusQuarantineCmd(t, state, refresh, now)
			},
			wantExit:  2,
			wantState: "QUARANTINED",
		},
		{
			name: "regressed",
			setup: func(t *testing.T, auth, state string) {
				writeStatusAuthorityCmd(t, auth, "access-secret", refresh, now.Add(time.Hour), 7)
				writeStatusWitnessCmd(t, state, 8, refresh)
			},
			wantExit:  2,
			wantState: "REGRESSED",
		},
		{
			name: "challenge",
			setup: func(t *testing.T, auth, state string) {
				writeStatusAuthorityCmd(t, auth, "access-secret", refresh, now.Add(time.Hour), 7)
				writeStatusJournalCmd(t, state, cred.Journal{
					Phase:              cred.PhaseAnswered,
					Epoch:              7,
					SentAt:             now,
					AnsweredAt:         now,
					RefreshFingerprint: cred.Fingerprint(refresh),
					Status:             428,
				})
			},
			wantExit:  2,
			wantState: "CHALLENGE",
		},
		{
			name:       "absent",
			setup:      func(t *testing.T, auth, state string) {},
			wantExit:   2,
			wantState:  "UNKNOWN",
			wantReason: string(cred.ReasonAuthorityAbsent),
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, state, auth := statusSandbox(t)
			tc.setup(t, auth, state)

			var jsonOut bytes.Buffer
			code := run([]string{"status", "--json"}, strings.NewReader(""), &jsonOut, &bytes.Buffer{})
			if code != tc.wantExit {
				t.Fatalf("status --json exit = %d, want %d\n%s", code, tc.wantExit, jsonOut.String())
			}
			var snap cred.StatusSnapshot
			if err := json.Unmarshal(jsonOut.Bytes(), &snap); err != nil {
				t.Fatalf("status --json output: %v\n%s", err, jsonOut.String())
			}
			if string(snap.State) != tc.wantState {
				t.Fatalf("state = %q, want %q", snap.State, tc.wantState)
			}
			if string(snap.Reason) != tc.wantReason {
				t.Fatalf("reason = %q, want %q", snap.Reason, tc.wantReason)
			}

			var textOut bytes.Buffer
			code = run([]string{"status"}, strings.NewReader(""), &textOut, &bytes.Buffer{})
			if code != tc.wantExit {
				t.Fatalf("status text exit = %d, want %d", code, tc.wantExit)
			}
			if !strings.Contains(textOut.String(), "state       "+tc.wantState) {
				t.Fatalf("status text does not print state %s:\n%s", tc.wantState, textOut.String())
			}
			if tc.name == "unknown" && !strings.Contains(textOut.String(), "journal     sent") {
				t.Fatalf("status text does not print the journal phase:\n%s", textOut.String())
			}
			if tc.name == "challenge" && !strings.Contains(textOut.String(), "journal     answered 428") {
				t.Fatalf("status text does not print the answered 428 journal:\n%s", textOut.String())
			}
			if tc.name == "absent" && !strings.Contains(textOut.String(), "no credential; run `keryx login`") {
				t.Fatalf("absent status does not tell the operator to log in:\n%s", textOut.String())
			}
		})
	}
}

func TestStatusDoesNotCreateOrWriteState(t *testing.T) {
	dir := t.TempDir()
	home := filepath.Join(dir, "home")
	state := filepath.Join(dir, "state")
	t.Setenv("HOME", home)
	t.Setenv("KERYX_STATE_DIR", state)
	if err := os.MkdirAll(home, 0o700); err != nil {
		t.Fatal(err)
	}

	var out bytes.Buffer
	if code := run([]string{"status", "--json"}, strings.NewReader(""), &out, &bytes.Buffer{}); code != 2 {
		t.Fatalf("absent status exit = %d, want 2", code)
	}
	if _, err := os.Stat(filepath.Join(home, ".hermes")); !os.IsNotExist(err) {
		t.Fatalf("status created ~/.hermes: %v", err)
	}
	if _, err := os.Stat(state); !os.IsNotExist(err) {
		t.Fatalf("status created the state directory: %v", err)
	}

	if err := os.MkdirAll(filepath.Join(home, ".hermes"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(state, 0o700); err != nil {
		t.Fatal(err)
	}
	auth := filepath.Join(home, ".hermes", "auth.json")
	writeStatusAuthorityCmd(t, auth, "access-secret", "refresh-secret", time.Now().Add(time.Hour), 7)
	writeStatusWitnessCmd(t, state, 7, "refresh-secret")
	writeStatusJournalCmd(t, state, cred.Journal{
		Phase:              cred.PhaseSent,
		Epoch:              7,
		SentAt:             time.Now().UTC(),
		RefreshFingerprint: cred.Fingerprint("refresh-secret"),
	})

	before := statusTree(t, dir)
	for _, args := range [][]string{{"status"}, {"status", "--json"}} {
		if code := run(args, strings.NewReader(""), &bytes.Buffer{}, &bytes.Buffer{}); code != 2 {
			t.Fatalf("%v exit = %d, want 2", args, code)
		}
	}
	if after := statusTree(t, dir); !reflect.DeepEqual(before, after) {
		t.Fatalf("status changed the files on disk:\nbefore: %v\nafter: %v", before, after)
	}
}

func TestStatusRejectsMisuse(t *testing.T) {
	statusSandbox(t)
	for _, args := range [][]string{
		{"status", "--no-such-flag"},
		{"status", "extra"},
	} {
		var errOut bytes.Buffer
		if code := run(args, strings.NewReader(""), &bytes.Buffer{}, &errOut); code != 4 {
			t.Errorf("%v: exit = %d, want 4 (stderr %q)", args, code, errOut.String())
		}
	}
}

type failingWriter struct{}

func (failingWriter) Write([]byte) (int, error) { return 0, errors.New("write failed") }

func TestStatusExitCoversUnstableReasons(t *testing.T) {
	for _, reason := range []cred.StatusReason{
		cred.ReasonStateChanging,
		cred.ReasonLockUnverifiable,
		cred.ReasonJournalUnreplayable,
	} {
		if got := statusExit(cred.StatusSnapshot{State: cred.StateUnknown, Reason: reason}); got != 2 {
			t.Errorf("statusExit(UNKNOWN, %q) = %d, want 2", reason, got)
		}
	}
}

func TestStatusWhileLockHeldExitsTwo(t *testing.T) {
	_, _, auth := statusSandbox(t)
	writeStatusAuthorityCmd(t, auth, "access-secret", "refresh-secret", time.Now().Add(time.Hour), 7)

	var jsonOut bytes.Buffer
	code := 0
	if err := cred.WithAuthLock(auth, 0, func() error {
		code = run([]string{"status", "--json"}, strings.NewReader(""), &jsonOut, &bytes.Buffer{})
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if code != 2 {
		t.Fatalf("status while writer holds auth.lock exit = %d, want 2", code)
	}
	var snap cred.StatusSnapshot
	if err := json.Unmarshal(jsonOut.Bytes(), &snap); err != nil {
		t.Fatalf("status --json output is not a snapshot: %v\n%s", err, jsonOut.String())
	}
	if snap.State != cred.StateUnknown || snap.Reason != cred.ReasonStateChanging {
		t.Fatalf("snapshot = %+v, want UNKNOWN state_changing", snap)
	}
}

func TestStatusOutputErrorsReturnFour(t *testing.T) {
	_, _, auth := statusSandbox(t)
	writeStatusAuthorityCmd(t, auth, "access-secret", "refresh-secret", time.Now().Add(time.Hour), 7)

	for _, args := range [][]string{{"status"}, {"status", "--json"}} {
		var errOut bytes.Buffer
		code := run(args, strings.NewReader(""), failingWriter{}, &errOut)
		if code != 4 {
			t.Errorf("%v on failing stdout: exit = %d, want 4 (stderr %q)", args, code, errOut.String())
		}
		if !strings.Contains(errOut.String(), "write failed") {
			t.Errorf("%v stderr = %q, want the write error named", args, errOut.String())
		}
	}
}

func statusTree(t *testing.T, root string) map[string]string {
	t.Helper()
	out := map[string]string{}
	err := filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		if d.IsDir() {
			out[rel] = "<dir>"
			return nil
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		out[rel] = string(data)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}
