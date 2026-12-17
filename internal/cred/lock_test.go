//go:build unix && !aix && !solaris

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
	"syscall"
	"testing"
	"time"
)

// authPath is the authority's path in a temp dir; every lock test derives the
// lock file from it, the way production does.
func authPath(t *testing.T) string {
	t.Helper()
	return filepath.Join(t.TempDir(), "auth.json")
}

func TestAuthLockPathMatchesHermes(t *testing.T) {
	for in, want := range map[string]string{
		"/home/u/.hermes/auth.json":     "/home/u/.hermes/auth.lock",
		"/home/u/.hermes/auth":          "/home/u/.hermes/auth.lock",
		"/home/u/.hermes/auth.json.bak": "/home/u/.hermes/auth.json.lock",
		"auth.json":                     "auth.lock",
		"/home/u/.hermes/.auth":         "/home/u/.hermes/.auth.lock",
	} {
		if got := AuthLockPath(in); got != want {
			t.Errorf("AuthLockPath(%q) = %q, want %q", in, got, want)
		}
	}
	// Hermes computes auth_path.with_suffix(".lock"), so the file next to a real
	// authority is auth.lock and never auth.json.lock.
	if got := filepath.Base(AuthLockPath("/home/u/.hermes/auth.json")); got != "auth.lock" {
		t.Fatalf("base = %q, want auth.lock: %q is the name Hermes does NOT lock", got, "auth.json.lock")
	}
}

func TestSecondAcquireFailsWhileHeld(t *testing.T) {
	p := AuthLockPath(authPath(t))
	l, err := acquireLock(p, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer l.release()

	// The wait must end on its own: a loop that ignores the deadline hangs the
	// daemon instead of exiting 5.
	done := make(chan error, 1)
	go func() { _, err := acquireLock(p, 50*time.Millisecond); done <- err }()
	select {
	case err := <-done:
		if !errors.Is(err, ErrLocked) {
			t.Fatalf("err = %v, want ErrLocked", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("acquire never returned: the deadline is not enforced")
	}
}

func TestReleaseMakesTheLockAvailable(t *testing.T) {
	p := AuthLockPath(authPath(t))
	l, err := acquireLock(p, 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := l.release(); err != nil {
		t.Fatal(err)
	}
	again, err := acquireLock(p, 0)
	if err != nil {
		t.Fatalf("re-acquire after release: %v", err)
	}
	if err := again.release(); err != nil {
		t.Fatal(err)
	}
}

func TestReleaseTwiceIsAnErrorNotASilentSuccess(t *testing.T) {
	p := AuthLockPath(authPath(t))
	l, err := acquireLock(p, 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := l.release(); err != nil {
		t.Fatal(err)
	}
	if err := l.release(); !errors.Is(err, errLockReleased) {
		t.Fatalf("second release: err = %v, want errLockReleased", err)
	}
	var nilLock *authLock
	if err := nilLock.release(); !errors.Is(err, errLockReleased) {
		t.Fatalf("release of nil lock: err = %v, want errLockReleased", err)
	}
}

func TestAcquireWaitsThenSucceedsWhenReleased(t *testing.T) {
	p := AuthLockPath(authPath(t))
	first, err := acquireLock(p, 0)
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		time.Sleep(80 * time.Millisecond)
		_ = first.release()
	}()
	second, err := acquireLock(p, 2*time.Second)
	if err != nil {
		t.Fatalf("err = %v, want the lock after the holder releases", err)
	}
	_ = second.release()
}

// TestOnlyOneHolderAtATime is a smoke test for the racy path: it asserts that no
// two goroutines are ever inside the held region together, not merely that one
// goroutine at a time wins the race.
func TestOnlyOneHolderAtATime(t *testing.T) {
	p := AuthLockPath(authPath(t))
	const racers = 8
	var wg sync.WaitGroup
	var mu sync.Mutex
	inside, peak := 0, 0
	for range racers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			l, err := acquireLock(p, time.Second)
			if err != nil {
				return
			}
			mu.Lock()
			inside++
			if inside > peak {
				peak = inside
			}
			mu.Unlock()
			time.Sleep(5 * time.Millisecond)
			mu.Lock()
			inside--
			mu.Unlock()
			_ = l.release()
		}()
	}
	wg.Wait()
	if peak > 1 {
		t.Fatalf("%d holders at once, want 1", peak)
	}
}

func TestLockFileIsPrivate(t *testing.T) {
	p := AuthLockPath(authPath(t))
	l, err := acquireLock(p, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer l.release()
	fi, err := os.Stat(p)
	if err != nil {
		t.Fatal(err)
	}
	if perm := fi.Mode().Perm(); perm != 0o600 {
		t.Fatalf("mode = %o, want 600", perm)
	}
}

func TestProveExclusionPassesOnALocalDisk(t *testing.T) {
	a := authPath(t)
	if err := ProveExclusion(a, time.Second); err != nil {
		t.Fatalf("err = %v, want the boot proof to pass on tmpfs", err)
	}
	// A proof that leaks the fd it took would leave the daemon locked out of
	// its own first refresh.
	l, err := acquireLock(AuthLockPath(a), 0)
	if err != nil {
		t.Fatalf("after the proof: %v, want the lock released", err)
	}
	_ = l.release()
}

// TestProveExclusionRefusesANoopFlock is the test the proof exists for. It swaps
// in a flock that succeeds and excludes nobody, exactly what an NFS home without
// lockd provides, and requires the boot check to refuse to start.
func TestProveExclusionRefusesANoopFlock(t *testing.T) {
	real := flock
	flock = func(int, int) error { return nil }
	t.Cleanup(func() { flock = real })

	err := ProveExclusion(authPath(t), time.Second)
	if !errors.Is(err, ErrNoLock) {
		t.Fatalf("err = %v, want ErrNoLock: a filesystem that fakes flock must not boot", err)
	}
	if !strings.Contains(err.Error(), "second lock succeeded") {
		t.Fatalf("err = %q, want it to name the step that failed", err)
	}
}

// TestProveExclusionTreatsAnUnsupportedSecondLockAsNoLock covers the shares
// that refuse locking outright (ENOLCK, EOPNOTSUPP, or an EACCES from an ACL):
// exclusion is unproven there too, so the boot check must not report a plain
// error that a caller keying on ErrNoLock would treat as a warning.
func TestProveExclusionTreatsAnUnsupportedSecondLockAsNoLock(t *testing.T) {
	real := flock
	calls := 0
	flock = func(int, int) error {
		calls++
		if calls == 1 {
			return nil // the first lock "succeeds"
		}
		return syscall.EIO
	}
	t.Cleanup(func() { flock = real })

	err := ProveExclusion(authPath(t), time.Second)
	if !errors.Is(err, ErrNoLock) {
		t.Fatalf("err = %v, want ErrNoLock", err)
	}
	if !strings.Contains(err.Error(), "not contention") {
		t.Fatalf("err = %q, want it to say the failure was not contention", err)
	}
}

func TestProveExclusionRefusesWhenAnotherProcessHoldsTheLock(t *testing.T) {
	a := authPath(t)
	held, err := acquireLock(AuthLockPath(a), 0)
	if err != nil {
		t.Fatal(err)
	}
	defer held.release()
	if err := ProveExclusion(a, 20*time.Millisecond); !errors.Is(err, ErrLocked) {
		t.Fatalf("err = %v, want ErrLocked: the boot proof must not pass while a peer holds the lock", err)
	}
}

func TestProveExclusionDoesNotTouchTheLockFile(t *testing.T) {
	a := authPath(t)
	p := AuthLockPath(a)
	// Hermes stamps its pid here; the boot check must not eat it.
	if err := os.WriteFile(p, []byte("424242\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := ProveExclusion(a, time.Second); err != nil {
		t.Fatal(err)
	}
	after, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	if string(after) != "424242\n" {
		t.Fatalf("lock file = %q, want the previous content restored", after)
	}

	fresh := authPath(t)
	if err := ProveExclusion(fresh, time.Second); err != nil {
		t.Fatal(err)
	}
	if b, err := os.ReadFile(AuthLockPath(fresh)); err != nil || len(b) != 0 {
		t.Fatalf("fresh lock file = %q err=%v, want empty", b, err)
	}
}

func TestProveExclusionRefusesToRunOnAnAuthorityPathThatIsALock(t *testing.T) {
	// A path under t.TempDir(), not a plausible-looking home: with /home/u
	// missing, the guard could be deleted and the proof would still fail, on
	// ENOENT, and this test would pass while proving nothing.
	p := filepath.Join(t.TempDir(), "auth.lock")
	if err := os.WriteFile(p, []byte("424242\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	err := ProveExclusion(p, time.Second)
	if err == nil || !strings.Contains(err.Error(), "already a lock path") {
		t.Fatalf("err = %v, want the guard to refuse a lock path as the authority", err)
	}
	b, readErr := os.ReadFile(p)
	if readErr != nil || string(b) != "424242\n" {
		t.Fatalf("the refused proof touched the file: %q %v", b, readErr)
	}
}

// TestAcquireRefusesAReplacedLockFile swaps the seam because the real race — an
// inode replaced between open and flock — cannot be scheduled from a test.
func TestAcquireRefusesAReplacedLockFile(t *testing.T) {
	real := stillSameFile
	stillSameFile = func(*os.File, string) bool { return false }
	t.Cleanup(func() { stillSameFile = real })

	l, err := acquireLock(AuthLockPath(authPath(t)), 0)
	if l != nil {
		_ = l.release()
		t.Fatal("a replaced lock file was accepted")
	}
	if !errors.Is(err, ErrLockReplaced) {
		t.Fatalf("err = %v, want ErrLockReplaced: the filesystem is fine, the race is not", err)
	}
}

func TestSameInodeSeesAReplacedFile(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "auth.lock")
	if err := os.WriteFile(p, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	f, err := os.OpenFile(p, os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if !sameInode(f, p) {
		t.Fatal("sameInode = false for the file just opened")
	}
	// Replace the inode the way a cleaner or a "repair" would.
	if err := os.Remove(p); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if sameInode(f, p) {
		t.Fatal("sameInode = true after the path was replaced: two processes would lock different files")
	}
}

func TestWithAuthLockRunsUnderTheLock(t *testing.T) {
	a := authPath(t)
	err := WithAuthLock(a, 0, func() error {
		if _, err := acquireLock(AuthLockPath(a), 0); !errors.Is(err, ErrLocked) {
			t.Fatalf("a second lock inside the critical section: err = %v, want ErrLocked", err)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	// The lock is available again afterwards.
	l, err := acquireLock(AuthLockPath(a), 0)
	if err != nil {
		t.Fatalf("after WithAuthLock: %v", err)
	}
	_ = l.release()
}

func TestWithAuthLockDoesNotRunWhenLocked(t *testing.T) {
	a := authPath(t)
	held, err := acquireLock(AuthLockPath(a), 0)
	if err != nil {
		t.Fatal(err)
	}
	defer held.release()

	ran := false
	err = WithAuthLock(a, 10*time.Millisecond, func() error {
		ran = true
		return nil
	})
	if !errors.Is(err, ErrLocked) {
		t.Fatalf("err = %v, want ErrLocked", err)
	}
	if ran {
		t.Fatal("fn ran without the lock")
	}
}

func TestWithAuthLockReleasesAfterAPanic(t *testing.T) {
	a := authPath(t)
	func() {
		defer func() { _ = recover() }()
		_ = WithAuthLock(a, 0, func() error { panic("boom") })
	}()
	l, err := acquireLock(AuthLockPath(a), 0)
	if err != nil {
		t.Fatalf("after a panic the lock is still held: %v", err)
	}
	_ = l.release()
}

func TestWithAuthLockRefusesANilSection(t *testing.T) {
	a := authPath(t)
	if err := WithAuthLock(a, 0, nil); err == nil {
		t.Fatal("a nil critical section was accepted")
	}
	l, err := acquireLock(AuthLockPath(a), 0)
	if err != nil {
		t.Fatalf("the nil section took the lock: %v", err)
	}
	_ = l.release()
}

func TestAcquireReportsAnUnsupportedFilesystemAsNoLock(t *testing.T) {
	for _, errno := range []error{syscall.ENOLCK, syscall.EOPNOTSUPP} {
		real := flock
		flock = func(int, int) error { return errno }
		err := WithAuthLock(authPath(t), 0, func() error {
			t.Fatal("fn ran on a filesystem that cannot lock")
			return nil
		})
		flock = real
		if !errors.Is(err, ErrNoLock) {
			t.Fatalf("flock=%v: err = %v, want ErrNoLock", errno, err)
		}
	}
}

func TestAcquireRetriesAnInterruptedFlock(t *testing.T) {
	real := flock
	calls := 0
	flock = func(fd, how int) error {
		calls++
		if calls == 1 {
			return syscall.EINTR
		}
		return real(fd, how)
	}
	t.Cleanup(func() { flock = real })

	l, err := acquireLock(AuthLockPath(authPath(t)), 0)
	if err != nil {
		t.Fatalf("err = %v, want the interrupted flock retried", err)
	}
	if calls < 2 {
		t.Fatalf("flock calls = %d, want at least 2", calls)
	}
	_ = l.release()
}

func TestReleaseRaceYieldsOneSuccess(t *testing.T) {
	p := AuthLockPath(authPath(t))
	l, err := acquireLock(p, 0)
	if err != nil {
		t.Fatal(err)
	}
	const racers = 4
	var wg sync.WaitGroup
	var mu sync.Mutex
	ok := 0
	for range racers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := l.release(); err == nil {
				mu.Lock()
				ok++
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	if ok != 1 {
		t.Fatalf("%d goroutines released the same lock successfully, want 1", ok)
	}
}

func TestWithAuthLockReleasesAndKeepsTheError(t *testing.T) {
	a := authPath(t)
	boom := errors.New("boom")
	if err := WithAuthLock(a, 0, func() error { return boom }); !errors.Is(err, boom) {
		t.Fatalf("err = %v, want the fn's error", err)
	}
	l, err := acquireLock(AuthLockPath(a), 0)
	if err != nil {
		t.Fatalf("the lock leaked after fn failed: %v", err)
	}
	_ = l.release()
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
	l, err := acquireLock(path, time.Second)
	if err != nil {
		t.Fatalf("helper: %v", err)
	}
	defer l.release()
	fmt.Println("HELD")
	time.Sleep(10 * time.Second)
}

func TestLockExcludesAnotherProcess(t *testing.T) {
	if os.Getenv("KERYX_TEST_LOCK_PATH") != "" {
		t.Skip("this is the parent's job")
	}
	a := authPath(t)
	p := AuthLockPath(a)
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
	held := false
	for sc.Scan() {
		if sc.Text() == "HELD" {
			held = true
			break
		}
	}
	if !held {
		t.Fatalf("the helper never reported holding the lock (scan err: %v)", sc.Err())
	}
	if _, err := acquireLock(p, 50*time.Millisecond); !errors.Is(err, ErrLocked) {
		t.Fatalf("err = %v, want ErrLocked: a second process took a lock a peer holds", err)
	}
	if err := ProveExclusion(a, 20*time.Millisecond); !errors.Is(err, ErrLocked) {
		t.Fatalf("prove exclusion err = %v, want ErrLocked while a peer holds the lock", err)
	}
}

func TestAcquireOnMissingDirectoryNamesThePath(t *testing.T) {
	p := filepath.Join(t.TempDir(), "no-such-dir", "auth.lock")
	_, err := acquireLock(p, 0)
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
