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
)

// selfWriterIdentity returns the boot token and this process's start-time
// token. Linux /proc/stat's starttime is in clock ticks since boot, so a pid
// reused by a new process has a different token, and boot_id catches a crash
// temp surviving a reboot where ticks started over.
func selfWriterIdentity() (boot, start string) {
	boot = linuxBootToken()
	_, start, err := linuxProcStat(os.Getpid())
	if err != nil || start == "" {
		return boot, "0"
	}
	return boot, start
}

// writerLiveness proves a writer identity is gone on Linux:
//   - a different boot_id means the writer belonged to a previous boot;
//   - a missing /proc/<pid>/stat means the process exited;
//   - a zombie or dead state means it has finished writing (only its parent
//     has not reaped it);
//   - a different starttime means the pid was reused.
//
// An unreadable stat (for example hidepid permission) is unknown, not dead.
func writerLiveness(pid int, boot, start string) tempWriterState {
	if pid <= 0 {
		return writerUnknown
	}
	if boot != "0" {
		cur := linuxBootToken()
		if cur != "0" && cur != boot {
			return writerDead
		}
	}
	state, actual, err := linuxProcStat(pid)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return writerDead
		}
		return writerUnknown
	}
	if state == 'Z' || state == 'X' || state == 'x' {
		return writerDead
	}
	if start != "0" && start != actual {
		return writerDead
	}
	return writerAlive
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
