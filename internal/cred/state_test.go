package cred

import (
	"path/filepath"
	"testing"
)

func TestStateDir(t *testing.T) {
	home := filepath.Join(t.TempDir(), "home")
	for _, tc := range []struct {
		name, keryx, xdg, want string
	}{
		{name: "the override wins", keryx: "/tmp/sandbox/state", xdg: "/xdg", want: "/tmp/sandbox/state"},
		{name: "xdg next", xdg: "/xdg", want: filepath.Join("/xdg", "keryx")},
		{name: "the default last", want: filepath.Join(home, ".local", "state", "keryx")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("KERYX_STATE_DIR", tc.keryx)
			t.Setenv("XDG_STATE_HOME", tc.xdg)
			if got := StateDir(home); got != tc.want {
				t.Fatalf("StateDir(%q) = %q, want %q", home, got, tc.want)
			}
		})
	}
}
