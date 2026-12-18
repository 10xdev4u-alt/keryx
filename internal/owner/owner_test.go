package owner

import (
	"bufio"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestAcquireRefusesASecondClaim(t *testing.T) {
	dir := t.TempDir()
	path := Path(dir)

	first, err := Acquire(path)
	if err != nil {
		if errors.Is(err, ErrUnsupported) {
			t.Skip("owner locks are not supported here")
		}
		t.Fatalf("first acquire: %v", err)
	}
	defer first.Release()

	if _, err := Acquire(path); !errors.Is(err, ErrHeld) {
		t.Fatalf("second acquire = %v, want ErrHeld", err)
	}
	if got := Holder(path); got != os.Getpid() {
		t.Fatalf("holder = %d, want this process %d", got, os.Getpid())
	}
}

func TestReleaseLetsTheNextOwnerIn(t *testing.T) {
	dir := t.TempDir()
	path := Path(dir)

	first, err := Acquire(path)
	if err != nil {
		if errors.Is(err, ErrUnsupported) {
			t.Skip("owner locks are not supported here")
		}
		t.Fatalf("first acquire: %v", err)
	}
	if err := first.Release(); err != nil {
		t.Fatalf("release: %v", err)
	}
	second, err := Acquire(path)
	if err != nil {
		t.Fatalf("second acquire after release: %v", err)
	}
	defer second.Release()
	if got := Holder(path); got != os.Getpid() {
		t.Fatalf("holder = %d, want %d", got, os.Getpid())
	}
}

// TestAStaleFileIsNotAClaim: the plan's O_EXCL file would refuse forever after a
// SIGKILL. A pid nobody owns and no flock is not a claim, and the next daemon
// must start.
func TestAStaleFileIsNotAClaim(t *testing.T) {
	dir := t.TempDir()
	path := Path(dir)
	if err := os.WriteFile(path, []byte("999999\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	lock, err := Acquire(path)
	if err != nil {
		if errors.Is(err, ErrUnsupported) {
			t.Skip("owner locks are not supported here")
		}
		t.Fatalf("acquire over a stale file: %v", err)
	}
	defer lock.Release()
	if got := Holder(path); got != os.Getpid() {
		t.Fatalf("holder = %d, want the new owner %d", got, os.Getpid())
	}
}

// TestAKilledOwnerReleases: the property the whole design rests on. A helper
// process takes the claim, is killed without cleanup, and the parent acquires
// it immediately. This is the systemd restart that O_EXCL would have turned
// into an endless exit 3.
func TestAKilledOwnerReleases(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("no flock on windows")
	}
	dir := t.TempDir()
	path := Path(dir)

	cmd := exec.Command(os.Args[0], "-test.run=TestOwnerHelperProcess")
	cmd.Env = append(os.Environ(), "KERYX_OWNER_HELPER="+path)
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	cmd.Stderr = os.Stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	held := make(chan string, 1)
	go func() {
		line, _ := bufio.NewReader(stdout).ReadString('\n')
		held <- line
	}()
	select {
	case line := <-held:
		if strings.TrimSpace(line) != "held" {
			cmd.Process.Kill()
			cmd.Wait()
			t.Fatalf("helper said %q, want held", line)
		}
	case <-time.After(10 * time.Second):
		cmd.Process.Kill()
		cmd.Wait()
		t.Fatal("the helper never took the claim")
	}
	if err := cmd.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	_ = cmd.Wait()

	lock, err := Acquire(path)
	if err != nil {
		t.Fatalf("acquire after the owner was killed: %v", err)
	}
	defer lock.Release()
}

func TestOwnerHelperProcess(t *testing.T) {
	path := os.Getenv("KERYX_OWNER_HELPER")
	if path == "" {
		t.Skip("helper process only")
	}
	lock, err := Acquire(path)
	if err != nil {
		t.Fatalf("helper acquire: %v", err)
	}
	defer lock.Release()
	os.Stdout.WriteString("held\n")
	select {} // wait to be killed
}

func TestPathIsInsideTheStateDirectory(t *testing.T) {
	dir := t.TempDir()
	if got, want := Path(dir), filepath.Join(dir, "owner.lock"); got != want {
		t.Fatalf("Path = %q, want %q", got, want)
	}
}

func TestAcquireCreatesTheStateDirectory(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "state", "keryx")
	lock, err := Acquire(Path(dir))
	if err != nil {
		if errors.Is(err, ErrUnsupported) {
			t.Skip("owner locks are not supported here")
		}
		t.Fatalf("acquire: %v", err)
	}
	defer lock.Release()
	info, err := os.Stat(dir)
	if err != nil {
		t.Fatalf("state directory: %v", err)
	}
	if !info.IsDir() {
		t.Fatalf("%s is not a directory", dir)
	}
}

func TestReleaseIsNilSafe(t *testing.T) {
	var l *Lock
	if err := l.Release(); err != nil {
		t.Fatalf("nil release: %v", err)
	}
}

func TestHolderIgnoresAFileThatNamesNoProcess(t *testing.T) {
	path := filepath.Join(t.TempDir(), "owner.lock")
	for _, content := range []string{"", "not a pid\n", "-1\n", "0\n"} {
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		if got := Holder(path); got != 0 {
			t.Fatalf("Holder(%q) = %d, want 0", content, got)
		}
	}
}
