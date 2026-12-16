package cred

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func journalPhase(t *testing.T, dir string) string {
	t.Helper()
	j, ok, err := ReadJournal(filepath.Join(dir, "refresh-inflight.json"))
	if err != nil {
		t.Fatal(err)
	}
	if !ok {
		return "none"
	}
	if j.Phase == PhaseAnswered {
		return fmt.Sprintf("answered/%d", j.Status)
	}
	return string(j.Phase)
}

func tempsIn(t *testing.T, dir string) int {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), ".keryx-") {
			n++
		}
	}
	return n
}

// TestPausePointsStopWhereTheRunbookSays: each row of the runbook asserts what
// is on disk at the kill. This asserts the same thing from inside the process,
// at the seam itself, so a move of a pause by one line fails a test rather than
// making a drill row quietly meaningless.
func TestPausePointsStopWhereTheRunbookSays(t *testing.T) {
	cases := []struct {
		point string
		phase string
		temps int
		epoch int64
	}{
		{PauseBeforeSentJournal, "none", 0, 0},
		{PauseAfterSentJournal, "sent", 0, 0},
		{PauseAfterAnsweredJournal, "answered/200", 0, 0},
		{PauseMidAuthorityWrite, "answered/200", 1, 0},
	}

	for _, tc := range cases {
		t.Run(tc.point, func(t *testing.T) {
			t.Setenv(DrillPauseEnv, tc.point)
			dir := t.TempDir()
			auth := writeAuth(t, dir, "old-access", "old-refresh", testNow().Add(time.Hour), 0)
			// The pre-Keryx file has no epoch at all, as a Hermes-written copy
			// does not: the rows in the runbook start from `absent`.
			if err := stripEpoch(auth); err != nil {
				t.Fatal(err)
			}
			portal := newPortal(t, func(w http.ResponseWriter, r *http.Request) {
				fmt.Fprint(w, tokenAnswer("new-access", "new-refresh", 3600))
			})
			r := testRefresher(auth, filepath.Join(dir, "state"), portal.srv.URL)

			var stopped int
			var phase string
			var temps int
			var epoch int64
			var posts int32
			drillBlock = func() {
				stopped++
				phase = journalPhase(t, r.StateDir)
				temps = tempsIn(t, dir)
				disk, err := Read(auth)
				if err != nil {
					t.Error(err)
					return
				}
				epoch = disk.Epoch
				posts = portal.posts.Load()
			}
			defer func() { drillBlock = restoreDrillBlock() }()

			if _, _, err := r.Refresh(context.Background(), WhyForce, ""); err != nil {
				t.Fatalf("refresh: %v", err)
			}
			if stopped != 1 {
				t.Fatalf("pause fired %d times, want exactly once", stopped)
			}
			if phase != tc.phase {
				t.Errorf("phase at the pause = %q, want %q", phase, tc.phase)
			}
			if temps != tc.temps {
				t.Errorf("temp files at the pause = %d, want %d", temps, tc.temps)
			}
			if epoch != tc.epoch {
				t.Errorf("epoch on disk at the pause = %d, want %d", epoch, tc.epoch)
			}
			// after-sent-journal is before the request leaves: row 2a's "the stub
			// has seen nothing". The other two are after the answer.
			wantPosts := int32(0)
			if tc.point == PauseAfterAnsweredJournal || tc.point == PauseMidAuthorityWrite {
				wantPosts = 1
			}
			if posts != wantPosts {
				t.Errorf("POSTs at the pause = %d, want %d", posts, wantPosts)
			}
		})
	}
}

// stripEpoch removes credential_epoch, so the authority is shaped like the
// Hermes-written copy a drill starts from rather than like a Keryx-written one.
func stripEpoch(path string) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	var doc map[string]any
	if err := json.Unmarshal(data, &doc); err != nil {
		return err
	}
	providers, _ := doc["providers"].(map[string]any)
	nous, _ := providers["nous"].(map[string]any)
	delete(nous, "credential_epoch")
	out, err := json.Marshal(doc)
	if err != nil {
		return err
	}
	return os.WriteFile(path, out, 0o600)
}

func restoreDrillBlock() func() {
	return func() {
		for {
			time.Sleep(time.Hour)
		}
	}
}

func TestPauseIsInertUnlessTheEnvironmentNamesIt(t *testing.T) {
	t.Setenv(DrillPauseEnv, PauseMidAuthorityWrite)

	for _, point := range []string{
		PauseBeforeSentJournal,
		PauseAfterSentJournal,
		PauseAfterAnsweredJournal,
		"",
		"nonsense",
	} {
		fired := false
		drillBlock = func() { fired = true }
		drillPause(point)
		drillBlock = restoreDrillBlock()
		if fired {
			t.Fatalf("drillPause(%q) fired while the environment names %q", point, PauseMidAuthorityWrite)
		}
	}

	fired := false
	drillBlock = func() { fired = true }
	drillPause(PauseMidAuthorityWrite)
	drillBlock = restoreDrillBlock()
	if !fired {
		t.Fatalf("drillPause(%q) did not fire with %s set to it", PauseMidAuthorityWrite, DrillPauseEnv)
	}
}
