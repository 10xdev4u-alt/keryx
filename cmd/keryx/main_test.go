package main

import (
	"bytes"
	"strings"
	"testing"
)

func TestVersionPrintsNameAndVersion(t *testing.T) {
	var out bytes.Buffer
	if code := run([]string{"version"}, &out); code != 0 {
		t.Fatalf("exit = %d, want 0", code)
	}
	got := out.String()
	if !strings.HasPrefix(got, "keryx ") {
		t.Fatalf("version output = %q, want prefix %q", got, "keryx ")
	}
	if strings.TrimSpace(got) == "keryx" {
		t.Fatalf("version output = %q, want a version", got)
	}
}

func TestNoArgumentsPrintsUsage(t *testing.T) {
	var out bytes.Buffer
	if code := run(nil, &out); code != 0 {
		t.Fatalf("exit = %d, want 0", code)
	}
	if !strings.Contains(out.String(), "usage:") {
		t.Fatalf("output = %q, want usage", out.String())
	}
}

func TestUnknownCommandIsMisuse(t *testing.T) {
	var out bytes.Buffer
	if code := run([]string{"doctor"}, &out); code != 4 {
		t.Fatalf("exit = %d, want 4", code)
	}
	if !strings.Contains(out.String(), "unknown command") {
		t.Fatalf("output = %q, want an unknown-command message", out.String())
	}
}

func TestUnimplementedCommandsSayWhichMilestone(t *testing.T) {
	for _, cmd := range []string{"login", "serve", "status", "watch"} {
		var out bytes.Buffer
		if code := run([]string{cmd}, &out); code != 4 {
			t.Errorf("%s: exit = %d, want 4", cmd, code)
		}
		if !strings.Contains(out.String(), "not implemented") {
			t.Errorf("%s: output = %q, want a milestone pointer", cmd, out.String())
		}
	}
}
