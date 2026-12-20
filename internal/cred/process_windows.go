//go:build windows

package cred

import (
	"errors"
	"os"
	"strconv"
	"syscall"
)

// selfWriterIdentity uses the process creation time as the start token.
// Windows reports a missing process as ERROR_INVALID_PARAMETER; any other
// failure (for example access denied for another user's process) is unknown.
func selfWriterIdentity() (boot, start string) {
	tok, err := windowsCreationToken(os.Getpid())
	if err != nil {
		return "0", "0"
	}
	return "0", tok
}

// validStartToken matches selfWriterIdentity's lowercase hex creation token.
func validStartToken(s string) bool {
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

func writerLiveness(pid int, boot, start string) tempWriterState {
	if pid <= 0 {
		return writerUnknown
	}
	tok, err := windowsCreationToken(pid)
	if err != nil {
		// ERROR_INVALID_PARAMETER (87) is how OpenProcess reports a pid that
		// does not exist; syscall exports it only as an unexported constant.
		if errors.Is(err, syscall.Errno(87)) || errors.Is(err, syscall.ERROR_FILE_NOT_FOUND) {
			return writerDead
		}
		return writerUnknown
	}
	if start != "0" && start != tok {
		return writerDead
	}
	return writerAlive
}

func windowsCreationToken(pid int) (string, error) {
	h, err := syscall.OpenProcess(syscall.PROCESS_QUERY_INFORMATION, false, uint32(pid))
	if err != nil {
		return "", err
	}
	defer syscall.CloseHandle(h)
	var creation, exit, kernel, user syscall.Filetime
	if err := syscall.GetProcessTimes(h, &creation, &exit, &kernel, &user); err != nil {
		return "", err
	}
	v := uint64(creation.HighDateTime)<<32 | uint64(creation.LowDateTime)
	return strconv.FormatUint(v, 16), nil
}
