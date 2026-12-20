//go:build linux

package cred

import (
	"errors"
	"os"
	"os/exec"
	"testing"
	"time"
)

func TestWriterLivenessStates(t *testing.T) {
	boot, start := selfWriterIdentity()
	if boot == "0" || start == "0" {
		t.Skip("no linux writer identity")
	}
	wrongStart := flipToken(start)
	foreignNS := boot[:16] + flipToken(boot[16:])
	cases := []struct {
		name  string
		pid   int
		boot  string
		start string
		want  tempWriterState
	}{
		{"live self", os.Getpid(), boot, start, writerAlive},
		{"missing pid", 1 << 30, boot, "1", writerDead},
		{"different boot", os.Getpid(), flipToken(boot[:16]) + boot[16:], start, writerDead},
		{"foreign pid namespace", os.Getpid(), foreignNS, start, writerUnknown},
		{"zero identity", os.Getpid(), "0", "0", writerUnknown},
		{"short boot token", os.Getpid(), "0000000000000000", start, writerUnknown},
		{"pid reuse", os.Getpid(), boot, wrongStart, writerDead},
		{"zero pid", 0, boot, start, writerUnknown},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := writerLiveness(tc.pid, tc.boot, tc.start); got != tc.want {
				t.Fatalf("writerLiveness(%d, %q, %q) = %v, want %v", tc.pid, tc.boot, tc.start, got, tc.want)
			}
		})
	}
}

func TestLivenessOnStatErrorCorroboratesWithKill(t *testing.T) {
	if got := linuxLivenessOnStatError(os.Getpid(), os.ErrNotExist); got != writerAlive {
		t.Fatalf("hidden /proc entry for a live pid = %v, want writerAlive", got)
	}
	if got := linuxLivenessOnStatError(1<<30, os.ErrNotExist); got != writerDead {
		t.Fatalf("missing /proc entry and ESRCH = %v, want writerDead", got)
	}
	if got := linuxLivenessOnStatError(os.Getpid(), errors.New("permission denied")); got != writerUnknown {
		t.Fatalf("unreadable /proc stat = %v, want writerUnknown", got)
	}
}

func TestWriterLivenessZombieIsDead(t *testing.T) {
	boot, _ := selfWriterIdentity()
	if boot == "0" {
		t.Skip("no linux writer identity")
	}
	cmd := exec.Command(os.Args[0], "-test.run=^$")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	pid := cmd.Process.Pid
	defer func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
	}()
	var start string
	deadline := time.Now().Add(5 * time.Second)
	for {
		state, tok, err := linuxProcStat(pid)
		if errors.Is(err, os.ErrNotExist) {
			t.Fatal("child vanished before it could be observed as a zombie")
		}
		if err == nil && state == 'Z' {
			start = tok
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("child never became a zombie (last state %q err %v)", state, err)
		}
		time.Sleep(5 * time.Millisecond)
	}
	if got := writerLiveness(pid, boot, start); got != writerDead {
		t.Fatalf("writerLiveness(zombie) = %v, want writerDead", got)
	}
}
