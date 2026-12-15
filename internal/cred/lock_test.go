//go:build unix

package cred

import (
	"bufio"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func lockPath(t *testing.T) string {
	t.Helper()
	return filepath.Join(t.TempDir(), "auth.json.lock")
}

func TestSecondAcquireFailsWhileHeld(t *testing.T) {
	p := lockPath(t)
	l, err := AcquireAuthLock(p, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Release()

	start := time.Now()
	if _, err := AcquireAuthLock(p, 50*time.Millisecond); !errors.Is(err, ErrLocked) {
		t.Fatalf("err = %v, want ErrLocked", err)
	}
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Fatalf("waited %s, want a bounded wait", elapsed)
	}
}

func TestReleaseMakesTheLockAvailable(t *testing.T) {
	p := lockPath(t)
	l, err := AcquireAuthLock(p, 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := l.Release(); err != nil {
		t.Fatal(err)
	}
	again, err := AcquireAuthLock(p, 0)
	if err != nil {
		t.Fatalf("re-acquire after release: %v", err)
	}
	if err := again.Release(); err != nil {
		t.Fatal(err)
	}
}

func TestReleaseIsIdempotent(t *testing.T) {
	p := lockPath(t)
	l, err := AcquireAuthLock(p, 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := l.Release(); err != nil {
		t.Fatal(err)
	}
	if err := l.Release(); err != nil {
		t.Fatalf("second release: %v, want success", err)
	}
	var nilLock *Lock
	if err := nilLock.Release(); err != nil {
		t.Fatalf("release of nil lock: %v, want success", err)
	}
}

func TestAcquireWaitsThenSucceedsWhenReleased(t *testing.T) {
	p := lockPath(t)
	first, err := AcquireAuthLock(p, 0)
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		time.Sleep(80 * time.Millisecond)
		_ = first.Release()
	}()
	second, err := AcquireAuthLock(p, 2*time.Second)
	if err != nil {
		t.Fatalf("err = %v, want the lock after the holder releases", err)
	}
	_ = second.Release()
}

func TestOnlyOneOfManyWins(t *testing.T) {
	p := lockPath(t)
	const racers = 8
	var wg sync.WaitGroup
	var mu sync.Mutex
	wins := 0
	for range racers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			l, err := AcquireAuthLock(p, 0)
			if err != nil {
				return
			}
			mu.Lock()
			wins++
			mu.Unlock()
			time.Sleep(10 * time.Millisecond)
			_ = l.Release()
		}()
	}
	wg.Wait()
	if wins != 1 {
		t.Fatalf("%d goroutines held the lock at once, want 1", wins)
	}
}

func TestLockFileIsPrivate(t *testing.T) {
	p := lockPath(t)
	l, err := AcquireAuthLock(p, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Release()
	fi, err := os.Stat(p)
	if err != nil {
		t.Fatal(err)
	}
	if perm := fi.Mode().Perm(); perm != 0o600 {
		t.Fatalf("mode = %o, want 600", perm)
	}
}

func TestProveExclusionPassesOnALocalDisk(t *testing.T) {
	p := lockPath(t)
	if err := ProveExclusion(p, time.Second); err != nil {
		t.Fatalf("err = %v, want the boot proof to pass on tmpfs", err)
	}
}

func TestProveExclusionRefusesWhenAnotherProcessHoldsTheLock(t *testing.T) {
	p := lockPath(t)
	held, err := AcquireAuthLock(p, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer held.Release()
	if err := ProveExclusion(p, 20*time.Millisecond); !errors.Is(err, ErrLocked) {
		t.Fatalf("err = %v, want ErrLocked: the boot proof must not pass while a peer holds the lock", err)
	}
}

// TestHelperHoldsLock is not a test: re-exec'd as a separate process, it takes
// the lock, announces it, and waits to be killed. It exists because the only
// contention that matters is Hermes, in another process; an in-process pair of
// descriptors would not prove that.
func TestHelperHoldsLock(t *testing.T) {
	path := os.Getenv("KERYX_TEST_LOCK_PATH")
	if path == "" {
		t.Skip("helper process only")
	}
	l, err := AcquireAuthLock(path, time.Second)
	if err != nil {
		t.Fatalf("helper: %v", err)
	}
	defer l.Release()
	fmt.Println("HELD")
	time.Sleep(10 * time.Second)
}

func TestLockExcludesAnotherProcess(t *testing.T) {
	if os.Getenv("KERYX_TEST_LOCK_PATH") != "" {
		t.Skip("this is the parent's job")
	}
	p := lockPath(t)
	cmd := exec.Command(os.Args[0], "-test.run=^TestHelperHoldsLock$")
	cmd.Env = append(os.Environ(), "KERYX_TEST_LOCK_PATH="+p)
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
	}()

	sc := bufio.NewScanner(stdout)
	for sc.Scan() {
		if sc.Text() == "HELD" {
			break
		}
	}
	if _, err := AcquireAuthLock(p, 50*time.Millisecond); !errors.Is(err, ErrLocked) {
		t.Fatalf("err = %v, want ErrLocked: a second process took a lock a peer holds", err)
	}
	if err := ProveExclusion(p, 20*time.Millisecond); !errors.Is(err, ErrLocked) {
		t.Fatalf("prove exclusion err = %v, want ErrLocked while a peer holds the lock", err)
	}
}

func TestAcquireOnMissingDirectoryNamesThePath(t *testing.T) {
	p := filepath.Join(t.TempDir(), "no-such-dir", "auth.json.lock")
	_, err := AcquireAuthLock(p, 0)
	if err == nil {
		t.Fatal("a missing directory was accepted")
	}
	if !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("err = %v, want it to wrap os.ErrNotExist", err)
	}
	if !strings.Contains(err.Error(), p) {
		t.Fatalf("err = %q, want the path in the message", err)
	}
}
