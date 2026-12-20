// Portal destination policy.
//
// A portal URL is where the refresh token is POSTed, so the rules are shared by
// every command that accepts one: a production path must reach https on a host
// it was told to trust, and a drill must reach only this machine. Keeping the
// predicate in cred means login, drill and serve cannot drift into different
// spellings of "loopback".
package cred

import (
	"fmt"
	"net"
	"net/url"
	"strings"
)

// ValidatePortalURL parses raw and applies the destination policy. Under drill
// the URL must be a loopback http or https base; otherwise it must be https and
// must not spell a loopback host, because a loopback portal is a drill. A base
// URL carrying userinfo, a query or a fragment is refused in both modes: it is
// not a plain origin, and the refresh token must not travel with credentials or
// caller-chosen parameters.
func ValidatePortalURL(raw string, drill bool) error {
	_, err := parsePortalURL(raw, drill)
	return err
}

func parsePortalURL(raw string, drill bool) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("--portal-url %q is not a URL: %v", raw, err)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		if drill {
			return nil, fmt.Errorf("--portal-url %q is not http or https", raw)
		}
		return nil, fmt.Errorf("--portal-url %q must be an absolute https URL", raw)
	}
	if u.Host == "" {
		if drill {
			return nil, fmt.Errorf("--portal-url %q must be an absolute http or https URL", raw)
		}
		return nil, fmt.Errorf("--portal-url %q must be an absolute https URL", raw)
	}
	if u.User != nil {
		return nil, fmt.Errorf("--portal-url %q must not carry user info", raw)
	}
	if u.RawQuery != "" || u.Fragment != "" {
		return nil, fmt.Errorf("--portal-url %q must not carry a query or fragment", raw)
	}
	if drill {
		if !isLoopbackHost(u) {
			return nil, fmt.Errorf("--portal-url %q is not loopback; a drill must not reach the real portal", raw)
		}
		return u, nil
	}
	if u.Scheme != "https" {
		return nil, fmt.Errorf("--portal-url %q must be an absolute https URL", raw)
	}
	if isLoopbackHost(u) {
		return nil, fmt.Errorf("--portal-url %q is loopback; a loopback portal is a --drill", raw)
	}
	return u, nil
}

// ResolvePortalURL picks the effective portal URL and validates it. Under drill
// the override is required, so a drill cannot reach the real portal by
// omission; otherwise an empty override falls back to def.
func ResolvePortalURL(override, def string, drill bool) (string, error) {
	if override == "" {
		if drill {
			return "", fmt.Errorf("--drill requires --portal-url, so a drill cannot reach the real portal by omission")
		}
		if def == "" {
			return "", fmt.Errorf("--portal-url is required")
		}
		return def, nil
	}
	if err := ValidatePortalURL(override, drill); err != nil {
		return "", err
	}
	return override, nil
}

// isLoopbackHost reports whether the URL names this machine. The spellings are
// the ones a resolver treats as local: "localhost" in any case and with a
// trailing dot, a loopback IP, and the unspecified address (dialling 0.0.0.0 or
// :: reaches this machine).
func isLoopbackHost(u *url.URL) bool {
	host := strings.ToLower(strings.TrimSuffix(u.Hostname(), "."))
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && (ip.IsLoopback() || ip.IsUnspecified())
}
