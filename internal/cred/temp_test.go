package cred

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// TestTempWriterHelper is the child process of the live-writer test. It runs
// the real Write path and parks at the drill seam after creating auth.json's
// temp, so the parent can prove the sweep keeps a live writer's temp and removes
// it only after the writer is killed.
func TestTempWriterHelper(t *testing.T) {
	if os.Getenv("KERYX_TEMP_WRITER_HELPER") != "1" {
		return
	}
	auth := os.Getenv("KERYX_TEMP_WRITER_AUTH")
	EnableDrillSeam(filepath.Dir(auth))
	if err := Write(auth, newCred()); err != nil {
		fmt.Fprintln(os.Stderr, "temp writer helper:", err)
		os.Exit(1)
	}
	os.Exit(0)
}

func tempFiles(t *testing.T, dir string) []string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), tempPrefix) {
			out = append(out, e.Name())
		}
	}
	return out
}

func TestSweepKeepsALiveWritersTempAndRemovesADeadWritersTemp(t *testing.T) {
	dir := t.TempDir()
	auth := filepath.Join(dir, "auth.json")
	if err := os.WriteFile(auth, []byte(valid), 0o600); err != nil {
		t.Fatal(err)
	}

	cmd := exec.Command(os.Args[0], "-test.run=^TestTempWriterHelper$")
	cmd.Env = append(os.Environ(),
		"KERYX_TEMP_WRITER_HELPER=1",
		"KERYX_TEMP_WRITER_AUTH="+auth,
		DrillPauseEnv+"="+PauseMidAuthorityWrite,
	)
	cmd.Stdout = io.Discard
	stderr, err := cmd.StderrPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatalf("start writer helper: %v", err)
	}
	exited := false
	defer func() {
		if !exited {
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
		}
	}()

	paused := make(chan struct{})
	done := make(chan string, 1)
	go func() {
		var lines strings.Builder
		closed := false
		sc := bufio.NewScanner(stderr)
		for sc.Scan() {
			line := sc.Text()
			lines.WriteString(line)
			lines.WriteByte('\n')
			if !closed && strings.Contains(line, "drill pause: "+PauseMidAuthorityWrite) {
				close(paused)
				closed = true
			}
		}
		done <- lines.String()
	}()
	select {
	case <-paused:
	case out := <-done:
		_ = cmd.Wait()
		exited = true
		t.Fatalf("writer helper exited before the mid-write pause:\n%s", out)
	case <-time.After(10 * time.Second):
		t.Fatal("timed out waiting for the writer helper's mid-write pause")
	}

	before := tempFiles(t, dir)
	if len(before) != 1 {
		t.Fatalf("temps at the live writer's pause = %v, want exactly one", before)
	}
	id, ok := parseTempName(before[0])
	if !ok {
		t.Fatalf("temp name %q does not carry a parseable writer identity", before[0])
	}
	if id.pid != cmd.Process.Pid {
		t.Fatalf("temp writer pid = %d, want the live helper pid %d", id.pid, cmd.Process.Pid)
	}

	// The writer is alive and parked inside writeFileAtomic. Sweeping must keep
	// its temp, even though the test itself is not holding auth.lock: the
	// process identity in the name is the proof.
	if err := sweepStaleTemps(auth); err != nil {
		t.Fatalf("sweep beside a live writer: %v", err)
	}
	alive := tempFiles(t, dir)
	if len(alive) != 1 || alive[0] != before[0] {
		t.Fatalf("temps after sweeping beside a live writer = %v, want %v kept", alive, before)
	}

	if err := cmd.Process.Kill(); err != nil {
		t.Fatalf("kill writer helper: %v", err)
	}
	<-done
	_ = cmd.Wait()
	exited = true

	if killed := tempFiles(t, dir); len(killed) != 1 || killed[0] != before[0] {
		t.Fatalf("temps after killing the writer = %v, want the killed writer's temp %v still present", killed, before)
	}
	if err := Write(auth, newCred()); err != nil {
		t.Fatalf("Write after killing the writer: %v", err)
	}
	if left := tempFiles(t, dir); len(left) != 0 {
		t.Fatalf("temps after the next successful Write = %v, want none: the dead writer's temp was not swept", left)
	}
}

func TestSweepRemovesOnlyTempsForTheSameTarget(t *testing.T) {
	dir := t.TempDir()
	auth := filepath.Join(dir, "auth.json")
	if err := os.WriteFile(auth, []byte(valid), 0o600); err != nil {
		t.Fatal(err)
	}
	// These three look like temps in auth.json's directory but are not provably
	// stale temps for a target Write touches: another target, an old
	// identity-less name, and a malformed name. A sweep for auth.json must leave
	// all of them alone.
	other := filepath.Join(dir, "unrelated.json")
	otherTemp := fmt.Sprintf("%s%s-%d-0-0-12345", tempPrefix, targetTag(other), 1<<30)
	legacy := tempPrefix + "legacy-random"
	malformed := tempPrefix + targetTag(auth) + "-not-a-pid-0-0-12345"
	for _, name := range []string{otherTemp, legacy, malformed} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("stale"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := Write(auth, newCred()); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{otherTemp, legacy, malformed} {
		if _, err := os.Stat(filepath.Join(dir, name)); err != nil {
			t.Errorf("%s was swept, want it left alone: %v", name, err)
		}
	}
}

func TestSweepRemovesATempWhoseIdentityNoLongerMatches(t *testing.T) {
	boot, start := selfWriterIdentity()
	if boot == "0" || start == "0" {
		t.Skip("this platform has no boot/start-time identity to compare")
	}
	wrongStart := "1"
	if start == wrongStart {
		wrongStart = "2"
	}
	wrongBoot := "0000000000000000"
	if boot == wrongBoot {
		wrongBoot = "1111111111111111"
	}
	cases := []struct {
		name  string
		boot  string
		start string
	}{
		{"pid reused with a different start time", boot, wrongStart},
		{"temp left from a different boot", wrongBoot, start},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			auth := filepath.Join(dir, "auth.json")
			if err := os.WriteFile(auth, []byte(valid), 0o600); err != nil {
				t.Fatal(err)
			}
			name := fmt.Sprintf("%s%s-%d-%s-%s-12345", tempPrefix, targetTag(auth), os.Getpid(), tc.boot, tc.start)
			if err := os.WriteFile(filepath.Join(dir, name), []byte("stale"), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := sweepStaleTemps(auth); err != nil {
				t.Fatal(err)
			}
			if _, err := os.Stat(filepath.Join(dir, name)); !os.IsNotExist(err) {
				t.Fatalf("a temp with a stale writer identity was not swept: %v", err)
			}
		})
	}
}

func TestWriteJournalSweepsItsOwnDeadTemp(t *testing.T) {
	dir := t.TempDir()
	path := JournalPath(dir)
	stale := fmt.Sprintf("%s%s-%d-0-0-12345", tempPrefix, targetTag(path), 1<<30)
	if err := os.WriteFile(filepath.Join(dir, stale), []byte("stale"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := WriteJournal(path, sentFixture()); err != nil {
		t.Fatal(err)
	}
	if left := tempFiles(t, dir); len(left) != 0 {
		t.Fatalf("temps beside the journal after WriteJournal = %v, want none", left)
	}
}
