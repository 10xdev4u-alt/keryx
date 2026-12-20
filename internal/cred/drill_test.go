package cred

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

func journalPhase(t *testing.T, dir string) string {
	t.Helper()
	j, ok, err := ReadJournal(JournalPath(dir))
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
			EnableDrillSeam(dir)
			t.Cleanup(func() { EnableDrillSeam("") })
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

			if _, _, err := r.Refresh(context.Background(), WhyForce, TokenHandle{}); err != nil {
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

// restoreDrillBlock puts back a block that fails instead of hanging. If a later
// test names a point and forgets to replace it, the package should say so in a
// second rather than sit still until the ten-minute test timeout.
func restoreDrillBlock() func() {
	return func() {
		panic("drillBlock was left replaced: a pause fired in a test that did not replace it")
	}
}

func TestPauseIsInertUnlessTheEnvironmentNamesIt(t *testing.T) {
	t.Setenv(DrillPauseEnv, PauseMidAuthorityWrite)
	dir := t.TempDir()
	EnableDrillSeam(dir)
	t.Cleanup(func() { EnableDrillSeam("") })
	path := filepath.Join(dir, "auth.json")

	for _, point := range []string{
		PauseBeforeSentJournal,
		PauseAfterSentJournal,
		PauseAfterAnsweredJournal,
		"",
		"nonsense",
	} {
		fired := false
		drillBlock = func() { fired = true }
		drillPause(point, path)
		drillBlock = restoreDrillBlock()
		if fired {
			t.Fatalf("drillPause(%q) fired while the environment names %q", point, PauseMidAuthorityWrite)
		}
	}

	fired := false
	drillBlock = func() { fired = true }
	drillPause(PauseMidAuthorityWrite, path)
	drillBlock = restoreDrillBlock()
	if !fired {
		t.Fatalf("drillPause(%q) did not fire with %s set to it", PauseMidAuthorityWrite, DrillPauseEnv)
	}
}

// TestPauseIsInertUntilADrillEnablesIt is the environment-variable half: a
// daemon that never calls EnableDrillSeam ignores KERYX_DRILL_PAUSE, under any
// TMPDIR, so a stray `export` cannot park it mid-write.
func TestPauseIsInertUntilADrillEnablesIt(t *testing.T) {
	EnableDrillSeam("")
	t.Cleanup(func() { EnableDrillSeam("") })
	t.Setenv(DrillPauseEnv, PauseMidAuthorityWrite)

	fired := false
	drillBlock = func() { fired = true }
	defer func() { drillBlock = restoreDrillBlock() }()

	got := captureStderr(t, func() {
		drillPause(PauseMidAuthorityWrite, filepath.Join(t.TempDir(), "auth.json"))
	})
	if fired {
		t.Fatal("a pause fired before any drill armed the seam")
	}
	if got != "" {
		t.Fatalf("an unarmed seam wrote to stderr: %q", got)
	}
}

// captureStderr runs fn with os.Stderr on a pipe and returns what it wrote. The
// seam's only observable effect besides blocking is its stderr line, so a test
// that says "nothing happened" has to read it.
func captureStderr(t *testing.T, fn func()) string {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	old := os.Stderr
	os.Stderr = w
	defer func() { os.Stderr = old }()
	fn()
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	out, err := io.ReadAll(r)
	if err != nil {
		t.Fatal(err)
	}
	return string(out)
}

// TestPauseIsInertOutsideTheDrillRoot is the path half: armed for one sandbox, a
// write anywhere else is not this drill's, and the pause must not fire.
func TestPauseIsInertOutsideTheDrillRoot(t *testing.T) {
	home, err := os.UserHomeDir()
	if err != nil {
		t.Skipf("no home directory: %v", err)
	}
	root := t.TempDir()
	EnableDrillSeam(root)
	t.Cleanup(func() { EnableDrillSeam("") })
	if Within(root, home) {
		t.Skipf("the real home %q is inside %q", home, root)
	}
	t.Setenv(DrillPauseEnv, PauseMidAuthorityWrite)

	fired := false
	drillBlock = func() { fired = true }
	drillPause(PauseMidAuthorityWrite, filepath.Join(home, ".hermes", "auth.json"))
	drillBlock = restoreDrillBlock()
	if fired {
		t.Fatal("a pause fired for the real authority: the seam must be inert outside the drill root")
	}
}

// TestAnsweredPauseOnlyFiresForA200: the runbook says the instant exists only
// behind a 200, because only a 200 answer is replayed to write an authority. A
// challenge or possibly-spent non-200 keeps its answered journal as durable
// state, but there is no token answer to pause before applying, so the pause
// must not fire.
func TestAnsweredPauseOnlyFiresForA200(t *testing.T) {
	for _, tc := range []struct {
		status int
		phase  string
	}{
		{http.StatusInternalServerError, "answered/500"},
		{http.StatusTooManyRequests, "answered/429"},
		{http.StatusForbidden, "none"},
	} {
		t.Run(strconv.Itoa(tc.status), func(t *testing.T) {
			t.Setenv(DrillPauseEnv, PauseAfterAnsweredJournal)
			dir := t.TempDir()
			EnableDrillSeam(dir)
			t.Cleanup(func() { EnableDrillSeam("") })
			auth := writeAuth(t, dir, "old-access", "old-refresh", testNow().Add(time.Hour), 0)
			portal := newPortal(t, func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(tc.status)
			})
			r := testRefresher(auth, filepath.Join(dir, "state"), portal.srv.URL)

			fired := 0
			drillBlock = func() { fired++ }
			defer func() { drillBlock = restoreDrillBlock() }()

			if _, _, err := r.Refresh(context.Background(), WhyForce, TokenHandle{}); err == nil {
				t.Fatalf("a %d refresh succeeded", tc.status)
			}
			if fired != 0 {
				t.Fatalf("the answered pause fired for a %d, where there is no answer to replay", tc.status)
			}
			if got := journalPhase(t, filepath.Join(dir, "state")); got != tc.phase {
				t.Fatalf("journal after a %d = %q, want %q", tc.status, got, tc.phase)
			}
		})
	}
}
