package cred

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// sandboxHome keeps every credential test's HOME inside a throwaway directory so
// a helper process cannot see the real one.
func sandboxHome(t *testing.T) {
	t.Helper()
	t.Setenv("HOME", t.TempDir())
}

// TestTempWriterHelper is the child process of the live-writer test. It runs
// the real Write path and parks at the drill seam after creating auth.json's
// temp, so the parent can prove the sweep keeps a live writer's temp and removes
// it only after the writer is killed.
func TestTempWriterHelper(t *testing.T) {
	if os.Getenv("KERYX_TEMP_WRITER_HELPER") != "1" {
		return
	}
	auth := os.Getenv("KERYX_TEMP_WRITER_AUTH")
	root, err := Resolve(filepath.Dir(auth))
	if err != nil {
		fmt.Fprintln(os.Stderr, "temp writer helper: resolve drill root:", err)
		os.Exit(1)
	}
	EnableDrillSeam(root)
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
	sandboxHome(t)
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
	left := tempFiles(t, dir)
	boot, _ := selfWriterIdentity()
	if runtime.GOOS == "linux" && boot == "0" {
		// /proc is too degraded to prove the killed writer dead; the temp is
		// kept, as documented for unknown identities.
		if len(left) != 1 || left[0] != before[0] {
			t.Fatalf("temps with no writer identity = %v, want %v retained", left, before)
		}
		return
	}
	if len(left) != 0 {
		t.Fatalf("temps after the next successful Write = %v, want none: the dead writer's temp was not swept", left)
	}
}

func TestSweepRemovesOnlyTempsForTheSameTarget(t *testing.T) {
	sandboxHome(t)
	boot, start := selfWriterIdentity()
	if runtime.GOOS == "linux" && boot == "0" {
		t.Skip("no linux identity for a provably-dead fixture")
	}
	dir := t.TempDir()
	auth := filepath.Join(dir, "auth.json")
	if err := os.WriteFile(auth, []byte(valid), 0o600); err != nil {
		t.Fatal(err)
	}
	// A dead writer's temp for another target, an identity-less legacy name, a
	// malformed name, and a dead writer's temp for auth.json itself as the
	// positive control. Only the same-target dead temp may be swept.
	other := filepath.Join(dir, "unrelated.json")
	deadTemp := func(target string) string {
		return fmt.Sprintf("%s%s-%d-%s-%s-12345", tempPrefix, targetTag(target), 1<<30, boot, start)
	}
	otherTemp := deadTemp(other)
	sameTargetDead := deadTemp(auth)
	legacy := tempPrefix + "legacy-random"
	malformed := tempPrefix + targetTag(auth) + "-not-a-pid-0-0-12345"
	for _, name := range []string{otherTemp, sameTargetDead, legacy, malformed} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("stale"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := Write(auth, newCred()); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, sameTargetDead)); !os.IsNotExist(err) {
		t.Fatalf("same-target dead temp was not swept: %v", err)
	}
	for _, name := range []string{otherTemp, legacy, malformed} {
		if _, err := os.Stat(filepath.Join(dir, name)); err != nil {
			t.Errorf("%s was swept, want it left alone: %v", name, err)
		}
	}
}

func flipToken(s string) string {
	if s == "" {
		return "1"
	}
	if s[0] == '0' {
		return "1" + s[1:]
	}
	return "0" + s[1:]
}

func TestSweepUsesIdentityOnlyWhenProvable(t *testing.T) {
	sandboxHome(t)
	boot, start := selfWriterIdentity()
	if boot == "0" || start == "0" {
		t.Skip("this platform has no boot/start-time identity to compare")
	}
	wrongStart := flipToken(start)
	wrongBoot := strings.Repeat("0", len(boot))
	if boot == wrongBoot {
		wrongBoot = strings.Repeat("1", len(boot))
	}
	foreignPIDNS := boot[:16] + flipToken(boot[16:32]) + boot[32:]
	foreignTimeNS := boot[:32] + flipToken(boot[32:])
	shortBoot := "0000000000000000"
	cases := []struct {
		name      string
		boot      string
		start     string
		wantSwept bool
	}{
		{"pid reused with a different start time", boot, wrongStart, true},
		{"temp left from a different boot", wrongBoot, start, true},
		{"temp from another pid namespace", foreignPIDNS, start, false},
		{"temp from another time namespace", foreignTimeNS, start, false},
		{"temp without the full boot+namespace token", shortBoot, start, false},
		{"temp with an unknown identity", "0", "0", false},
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
			_, statErr := os.Stat(filepath.Join(dir, name))
			if tc.wantSwept {
				if !os.IsNotExist(statErr) {
					t.Fatalf("a temp with a stale writer identity was not swept: %v", statErr)
				}
			} else if statErr != nil {
				t.Fatalf("an unproven writer's temp was swept: %v", statErr)
			}
		})
	}
}

func TestParseTempNameShapes(t *testing.T) {
	sandboxHome(t)
	tag := targetTag("/x/auth.json")
	good := fmt.Sprintf("%s%s-%d-a1b2c3d4e5f60718-12345-abcDEF09", tempPrefix, tag, 42)
	id, ok := parseTempName(good)
	if !ok || id.target != tag || id.pid != 42 || id.boot != "a1b2c3d4e5f60718" || id.start != "12345" {
		t.Fatalf("parseTempName(%q) = %+v, %v", good, id, ok)
	}
	bad := []string{
		"not-a-temp",
		tempPrefix + "legacy-random",
		tempPrefix + tag + "-42-a1b2c3d4e5f60718-12345",             // too few parts
		tempPrefix + tag + "-42-a1b2c3d4e5f60718-12345-abc-extra",   // too many parts
		tempPrefix + tag + "-0-a1b2c3d4e5f60718-12345-abc",          // pid zero
		tempPrefix + tag + "-042-a1b2c3d4e5f60718-12345-abc",        // non-canonical pid
		tempPrefix + tag + "-4294967296-a1b2c3d4e5f60718-12345-abc", // pid beyond int32
		tempPrefix + tag + "-42-XYZ-a1b2c3d4e5f60718-12345-abc",     // non-hex target
		tempPrefix + tag[:15] + "-42-a1b2c3d4e5f60718-12345-abc",    // short target
		tempPrefix + tag + "-42-a1b2c3d4e5f60718-12-34-abc",         // non-word start
	}
	switch runtime.GOOS {
	case "linux":
		bad = append(bad, tempPrefix+tag+"-42-a1b2c3d4e5f60718-abc-12345") // non-digit start
	case "windows":
		bad = append(bad, tempPrefix+tag+"-42-a1b2c3d4e5f60718-ABC-12345") // uppercase start
	default:
		bad = append(bad, tempPrefix+tag+"-42-a1b2c3d4e5f60718-1-12345") // non-unix start
	}
	for _, name := range bad {
		if _, ok := parseTempName(name); ok {
			t.Errorf("parseTempName(%q) accepted a malformed name", name)
		}
	}
}

func TestWriteJournalSweepsItsOwnDeadTemp(t *testing.T) {
	sandboxHome(t)
	boot, _ := selfWriterIdentity()
	if boot == "0" {
		t.Skip("this platform has no boot identity for a dead-temp name")
	}
	dir := t.TempDir()
	path := JournalPath(dir)
	stale := fmt.Sprintf("%s%s-%d-%s-1-12345", tempPrefix, targetTag(path), 1<<30, boot)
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

func TestSweepFailureDoesNotBlockWrite(t *testing.T) {
	sandboxHome(t)
	dir := t.TempDir()
	auth := filepath.Join(dir, "auth.json")
	if err := os.WriteFile(auth, []byte(valid), 0o600); err != nil {
		t.Fatal(err)
	}
	old := sweepBeforeWrite
	sweepBeforeWrite = func(string) error { return errors.New("directory cannot be listed") }
	defer func() { sweepBeforeWrite = old }()
	if err := Write(auth, newCred()); err != nil {
		t.Fatalf("Write blocked by a sweep failure: %v", err)
	}
	if err := WriteJournal(JournalPath(dir), sentFixture()); err != nil {
		t.Fatalf("WriteJournal blocked by a sweep failure: %v", err)
	}
}
