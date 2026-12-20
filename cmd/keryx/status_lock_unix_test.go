//go:build unix && !aix && !solaris

package main

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/10xdev4u-alt/keryx/internal/cred"
)

func TestStatusWhileLockHeldExitsTwo(t *testing.T) {
	_, _, auth := statusSandbox(t)
	writeStatusAuthorityCmd(t, auth, "access-secret", "refresh-secret", time.Now().Add(time.Hour), 7)

	var jsonOut bytes.Buffer
	code := 0
	if err := cred.WithAuthLock(auth, 0, func() error {
		code = run([]string{"status", "--json"}, strings.NewReader(""), &jsonOut, &bytes.Buffer{})
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if code != 2 {
		t.Fatalf("status while writer holds auth.lock exit = %d, want 2", code)
	}
	var snap cred.StatusSnapshot
	if err := json.Unmarshal(jsonOut.Bytes(), &snap); err != nil {
		t.Fatalf("status --json output is not a snapshot: %v\n%s", err, jsonOut.String())
	}
	if snap.State != cred.StateUnknown || snap.Reason != cred.ReasonStateChanging {
		t.Fatalf("snapshot = %+v, want UNKNOWN state_changing", snap)
	}
}
