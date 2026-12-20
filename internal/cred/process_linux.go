//go:build linux

package cred

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"strconv"
	"strings"
	"syscall"
)

// selfWriterIdentity returns the boot+pid-namespace token and this process's
// start-time token. Linux /proc/stat's starttime is in clock ticks since boot,
// so a pid reused by a new process has a different token; the boot half catches
// a crash temp surviving a reboot, and the namespace half keeps a writer in a
// different PID namespace from being mistaken for dead when this process cannot
// see its /proc entry.
func selfWriterIdentity() (boot, start string) {
	boot = linuxWriterBootToken()
	_, start, err := linuxProcStat(os.Getpid())
	if err != nil || start == "" {
		return boot, "0"
	}
	return boot, start
}

// writerLiveness proves a writer identity is gone on Linux:
//   - a different boot id means the writer belonged to a previous boot;
//   - a different PID namespace means /proc here cannot speak for that writer,
//     so the identity is unknown and the temp is kept;
//   - a missing /proc/<pid>/stat is corroborated with kill(pid, 0): only ESRCH
//     proves the pid is absent from this namespace, because hidepid or
//     ProtectProc can also hide a live process's /proc entry;
//   - a zombie or dead state means it has finished writing (only its parent
//     has not reaped it);
//   - a different starttime means the pid was reused.
//
// An unreadable stat (for example hidepid permission) is unknown, not dead.
func writerLiveness(pid int, boot, start string) tempWriterState {
	if pid <= 0 {
		return writerUnknown
	}
	// A name without a usable boot+namespace token (an older shape, or boot
	// and namespace unreadable) cannot be proven dead.
	if len(boot) != 32 {
		return writerUnknown
	}
	cur := linuxWriterBootToken()
	if len(cur) != 32 {
		return writerUnknown
	}
	if boot[:16] != cur[:16] {
		return writerDead
	}
	if boot[16:] != cur[16:] {
		// Another PID namespace: its processes are not visible here, so a
		// missing /proc entry would prove nothing.
		return writerUnknown
	}
	state, actual, err := linuxProcStat(pid)
	if err != nil {
		return linuxLivenessOnStatError(pid, err)
	}
	if state == 'Z' || state == 'X' || state == 'x' {
		return writerDead
	}
	if start != "0" && start != actual {
		return writerDead
	}
	return writerAlive
}

// linuxLivenessOnStatError decides what a failed /proc stat means. Only a
// missing entry corroborated by kill(pid, 0) returning ESRCH proves the writer
// is gone; hidepid, ProtectProc or a partial procfs can hide a live process
// while kill still sees it, and then the temp is kept.
func linuxLivenessOnStatError(pid int, statErr error) tempWriterState {
	if !errors.Is(statErr, os.ErrNotExist) {
		return writerUnknown
	}
	switch kerr := syscall.Kill(pid, 0); {
	case errors.Is(kerr, syscall.ESRCH):
		return writerDead
	case kerr == nil, errors.Is(kerr, syscall.EPERM):
		return writerAlive
	default:
		return writerUnknown
	}
}

// linuxWriterBootToken combines the boot id hash and the PID-namespace inode
// hash, 16 hex characters each. "0" means a half could not be read; an
// identity without both halves is never treated as stale.
func linuxWriterBootToken() string {
	boot := linuxBootToken()
	ns := linuxNamespaceToken()
	if boot == "0" || ns == "0" {
		return "0"
	}
	return boot + ns
}

func linuxBootToken() string {
	data, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if err != nil {
		return "0"
	}
	id := strings.TrimSpace(string(data))
	if id == "" {
		return "0"
	}
	sum := sha256.Sum256([]byte(id))
	return hex.EncodeToString(sum[:8])
}

func linuxNamespaceToken() string {
	target, err := os.Readlink("/proc/self/ns/pid")
	if err != nil || target == "" {
		return "0"
	}
	sum := sha256.Sum256([]byte(target))
	return hex.EncodeToString(sum[:8])
}

// linuxProcStat reads /proc/<pid>/stat and returns its state and starttime
// (field 22). The comm field is parenthesised and may contain spaces or
// parentheses, so parsing starts at the last ')'.
func linuxProcStat(pid int) (byte, string, error) {
	data, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/stat")
	if err != nil {
		return 0, "", err
	}
	closeParen := bytes.LastIndexByte(data, ')')
	if closeParen < 0 || closeParen+1 >= len(data) {
		return 0, "", errors.New("malformed /proc stat: no comm terminator")
	}
	fields := strings.Fields(string(data[closeParen+1:]))
	// fields[0] is state (field 3), so field 22 is index 19.
	if len(fields) < 20 || len(fields[0]) != 1 {
		return 0, "", errors.New("malformed /proc stat: too few fields")
	}
	return fields[0][0], fields[19], nil
}
