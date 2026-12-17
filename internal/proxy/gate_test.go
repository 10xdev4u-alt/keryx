package proxy

import (
	"net/http"
	"testing"
)

// TestForwardedRequestDropsTheCredential covers the helper directly: through
// the handler the credential is overwritten by Set, so a regression that copied
// a client Authorization would still pass. Here there is no Set, and the only
// correct outcome is that nothing arrives.
func TestForwardedRequestDropsTheCredential(t *testing.T) {
	src := http.Header{}
	src.Set("Authorization", "Bearer client-secret")
	src.Set("Accept-Encoding", "gzip")
	src.Set("Content-Length", "999")
	src.Set("X-Keep", "yes")
	dst := http.Header{}
	forwardedRequest(dst, src)
	if got := dst.Get("Authorization"); got != "" {
		t.Fatalf("Authorization was forwarded: %q", got)
	}
	if got := dst.Get("Accept-Encoding"); got != "identity" {
		t.Fatalf("Accept-Encoding = %q", got)
	}
	if got := dst.Get("Content-Length"); got != "" {
		t.Fatalf("Content-Length was forwarded: %q", got)
	}
	if got := dst.Get("X-Keep"); got != "yes" {
		t.Fatalf("X-Keep = %q", got)
	}
}

func TestSplitAuthority(t *testing.T) {
	cases := []struct {
		authority string
		host      string
		port      string
		bad       bool
	}{
		{"localhost:8686", "localhost", "8686", false},
		{"LOCALHOST.:8686", "localhost", "8686", false},
		{"127.0.0.1:8686", "127.0.0.1", "8686", false},
		{"[::1]:8686", "::1", "8686", false},
		{"[0:0:0:0:0:0:0:1]:8686", "::1", "8686", false},
		{"[::ffff:127.0.0.1]:8686", "127.0.0.1", "8686", false},
		{"127.0.0.1:08686", "127.0.0.1", "8686", false},
		{"localhost", "localhost", "80", false},
		{"[::1]", "::1", "80", false},

		{"", "", "", true},
		{"localhost:", "", "", true},
		{"[::1", "", "", true},
		{"::1", "", "", true},
		{"user@localhost:8686", "", "", true},
		{"localhost:8686/x", "", "", true},
		{"localhost:8686?x", "", "", true},
		{"localhost:8686#x", "", "", true},
		{"local host:8686", "", "", true},
		{"localhost:8686:1", "", "", true},
	}
	for _, c := range cases {
		t.Run(c.authority, func(t *testing.T) {
			host, port, err := splitAuthority(c.authority)
			if c.bad {
				if err == nil {
					t.Fatalf("splitAuthority(%q) = %q, %q, nil", c.authority, host, port)
				}
				return
			}
			if err != nil {
				t.Fatalf("splitAuthority(%q): %v", c.authority, err)
			}
			if host != c.host || port != c.port {
				t.Fatalf("splitAuthority(%q) = %q, %q, want %q, %q", c.authority, host, port, c.host, c.port)
			}
		})
	}
}
