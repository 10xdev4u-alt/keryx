package cred

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// Temp files are named so a sweep can prove whether their writer is still
// alive:
//
//	.keryx-<target-tag>-<pid>-<boot>-<start>-<random>
//
// The target tag is the first eight bytes of the SHA-256 of the target's base
// name, so a sweep for auth.json never touches a temp for auth.json.bak or a
// journal in the same directory. pid, boot and start are the writer's identity;
// writerLiveness decides whether that identity is still the same live process.
// An unrecognised name has an unknown writer and is kept: unknown is never
// stale.
const tempPrefix = ".keryx-"

// targetTag is the directory-local target identity encoded in a temp name.
func targetTag(path string) string {
	sum := sha256.Sum256([]byte(filepath.Base(path)))
	return hex.EncodeToString(sum[:8])
}

// tempPattern is the os.CreateTemp pattern for path. CreateTemp replaces the
// trailing star with a random suffix.
func tempPattern(path string) string {
	boot, start := selfWriterIdentity()
	return fmt.Sprintf("%s%s-%d-%s-%s-*", tempPrefix, targetTag(path), os.Getpid(), boot, start)
}

// tempIdentity is the parsed writer identity from a temp file name.
type tempIdentity struct {
	target string
	pid    int
	boot   string
	start  string
}

// parseTempName parses a name written by tempPattern. A name that does not
// match the shape, including an older ".keryx-<random>" name with no writer
// identity, returns false and is treated as unknown rather than stale.
func parseTempName(name string) (tempIdentity, bool) {
	if !strings.HasPrefix(name, tempPrefix) {
		return tempIdentity{}, false
	}
	parts := strings.Split(strings.TrimPrefix(name, tempPrefix), "-")
	if len(parts) != 5 {
		return tempIdentity{}, false
	}
	if len(parts[0]) != 16 || !isHexToken(parts[0]) {
		return tempIdentity{}, false
	}
	pid, err := strconv.Atoi(parts[1])
	if err != nil || pid <= 0 || pid > math.MaxInt32 || strconv.Itoa(pid) != parts[1] {
		return tempIdentity{}, false
	}
	if !isWordToken(parts[2]) || !validStartToken(parts[3]) || !isWordToken(parts[4]) {
		return tempIdentity{}, false
	}
	return tempIdentity{target: parts[0], pid: pid, boot: parts[2], start: parts[3]}, true
}

func isHexToken(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

func isWordToken(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'z') && (c < 'A' || c > 'Z') {
			return false
		}
	}
	return true
}

// sweepStaleTemps removes .keryx-* temps for path whose writer is provably
// gone, before a new temp is created.
//
// Every writer of path holds path's writer lock across temp creation and
// rename (WithAuthLock for the authority and its backup; the journal and
// witness callers already hold it). The writer identity in the name is a
// second guarantee: even a writer that violated the lock keeps its temp while
// its process is alive or its namespace cannot be observed. Only a dead,
// zombie, rebooted or pid-reused writer is removed; a liveness check that
// cannot tell keeps the file.
//
// Sweeping is hygiene, not a safety decision: writeFileAtomic ignores the
// returned error, and a failure to list or remove one entry leaves the rest of
// the directory alone rather than blocking a credential write.
func sweepStaleTemps(path string) error {
	dir := filepath.Dir(path)
	want := targetTag(path)
	entries, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	var firstErr error
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		id, ok := parseTempName(e.Name())
		if !ok || id.target != want {
			continue
		}
		if writerLiveness(id.pid, id.boot, id.start) != writerDead {
			continue
		}
		if err := os.Remove(filepath.Join(dir, e.Name())); err != nil && !errors.Is(err, os.ErrNotExist) {
			if firstErr == nil {
				firstErr = err
			}
		}
	}
	return firstErr
}

// tempWriterState is the result of checking a writer identity.
type tempWriterState int

const (
	// writerUnknown means the platform or a failed check cannot prove the
	// writer is gone. The sweep keeps the temp.
	writerUnknown tempWriterState = iota
	// writerAlive means the same writer process still exists (or the platform
	// can only prove existence and it exists).
	writerAlive
	// writerDead means the writer process is provably gone, so its temp is
	// stale.
	writerDead
)
