package cred

import (
	"strings"
	"testing"
)

func TestValidatePortalURL(t *testing.T) {
	cases := []struct {
		name  string
		raw   string
		drill bool
		ok    bool
		want  string
	}{
		// Production: https on a public host only.
		{"production default shape", "https://portal.nousresearch.com", false, true, ""},
		{"production https path", "https://portal.example/base", false, true, ""},
		{"production plaintext", "http://portal.example", false, false, "https"},
		{"production loopback http", "http://127.0.0.1:8687", false, false, "https"},
		{"production loopback https", "https://localhost:8687", false, false, "--drill"},
		{"production localhost dot", "https://LOCALHOST.", false, false, "--drill"},
		{"production ipv6 loopback", "https://[::1]:8687", false, false, "--drill"},
		{"production unspecified", "https://0.0.0.0:8687", false, false, "--drill"},
		{"production ftp", "ftp://portal.example", false, false, "https"},
		{"production no host", "https:///path", false, false, "https"},
		{"production userinfo", "https://user:pass@portal.example", false, false, "user info"},
		{"production query", "https://portal.example?x=1", false, false, "query"},
		{"production fragment", "https://portal.example#x", false, false, "fragment"},
		{"production malformed", "https://portal.example/%zz", false, false, "not a URL"},

		// Drill: loopback http or https only.
		{"drill loopback ipv4", "http://127.0.0.1:8687", true, true, ""},
		{"drill loopback https", "https://localhost:8687", true, true, ""},
		{"drill localhost case and dot", "http://LOCALHOST.:8687", true, true, ""},
		{"drill ipv4 any loopback", "http://127.0.0.2:8687", true, true, ""},
		{"drill ipv6 loopback", "http://[::1]:8687", true, true, ""},
		{"drill unspecified", "http://0.0.0.0:8687", true, true, ""},
		{"drill unspecified ipv6", "http://[::]:8687", true, true, ""},
		{"drill real portal", "https://portal.nousresearch.com", true, false, "loopback"},
		{"drill public host", "http://portal.example", true, false, "loopback"},
		{"drill private address", "http://10.0.0.5:8687", true, false, "loopback"},
		{"drill ftp loopback", "ftp://127.0.0.1:1", true, false, "http or https"},
		{"drill userinfo", "http://user:pass@127.0.0.1:8687", true, false, "user info"},
		{"drill query", "http://127.0.0.1:8687?mode=x", true, false, "query"},
		{"drill fragment", "http://127.0.0.1:8687#x", true, false, "fragment"},
		{"drill malformed", "http://127.0.0.1/%zz", true, false, "not a URL"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := ValidatePortalURL(tc.raw, tc.drill)
			if tc.ok {
				if err != nil {
					t.Fatalf("ValidatePortalURL(%q, drill=%v) = %v, want nil", tc.raw, tc.drill, err)
				}
				return
			}
			if err == nil {
				t.Fatalf("ValidatePortalURL(%q, drill=%v) = nil, want a refusal", tc.raw, tc.drill)
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error = %q, want it to name %q", err, tc.want)
			}
		})
	}
}

func TestResolvePortalURL(t *testing.T) {
	got, err := ResolvePortalURL("", "https://portal.example", false)
	if err != nil || got != "https://portal.example" {
		t.Fatalf("ResolvePortalURL(default) = %q, %v; want the default", got, err)
	}

	got, err = ResolvePortalURL("https://override.example", "https://portal.example", false)
	if err != nil || got != "https://override.example" {
		t.Fatalf("ResolvePortalURL(override) = %q, %v; want the override", got, err)
	}

	got, err = ResolvePortalURL("http://127.0.0.1:8687", "", true)
	if err != nil || got != "http://127.0.0.1:8687" {
		t.Fatalf("ResolvePortalURL(drill) = %q, %v; want the loopback stub", got, err)
	}

	if _, err := ResolvePortalURL("", "https://portal.example", true); err == nil ||
		!strings.Contains(err.Error(), "--portal-url") {
		t.Fatalf("ResolvePortalURL(drill without override) error = %v, want a refusal naming --portal-url", err)
	}

	if _, err := ResolvePortalURL("https://portal.example", "https://portal.example", true); err == nil ||
		!strings.Contains(err.Error(), "loopback") {
		t.Fatalf("ResolvePortalURL(drill with public override) error = %v, want a loopback refusal", err)
	}

	if _, err := ResolvePortalURL("http://portal.example", "https://portal.example", false); err == nil ||
		!strings.Contains(err.Error(), "https") {
		t.Fatalf("ResolvePortalURL(non-drill plaintext) error = %v, want an https refusal", err)
	}
}
