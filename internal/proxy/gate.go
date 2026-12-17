package proxy

import (
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
)

var (
	errHostNotAllowed      = errors.New("host not allowed")
	errOriginNotAllowed    = errors.New("origin not allowed")
	errFetchSiteNotAllowed = errors.New("fetch site not allowed")
)

// checkHost is the DNS-rebinding defence. A page on the internet can make the
// browser fetch http://its-own-name:8686; the address that arrives here is
// loopback, so the bind alone does not tell us who asked. The name in Host
// does: only the literal loopback spellings the proxy advertises are allowed,
// with the port it is actually bound to.
func (s *Server) checkHost(authority string) error {
	host, port, err := splitAuthority(authority)
	if err != nil {
		return fmt.Errorf("%w: %q: %v", errHostNotAllowed, authority, err)
	}
	if port != s.port {
		return fmt.Errorf("%w: port %q is not %q", errHostNotAllowed, port, s.port)
	}
	if isLoopbackName(host) {
		return nil
	}
	return fmt.Errorf("%w: %q is not one of the documented loopback names", errHostNotAllowed, host)
}

// splitAuthority parses a Host or Origin authority into the tuple the policy
// compares: a lower-cased host, IPv6 compressed, trailing dot removed, and a
// port defaulted to 80 when the header omits it.
//
// The delimiter check is not decoration. `user@host`, `host/path`, `host?q`,
// and `host#f` all parse differently in different readers, and this function is
// the only reader between the browser and the credential.
func splitAuthority(authority string) (host, port string, err error) {
	if authority == "" {
		return "", "", errors.New("empty authority")
	}
	if strings.ContainsAny(authority, "@/\\?# \t") {
		return "", "", errors.New("authority contains a delimiter")
	}
	if h, p, splitErr := net.SplitHostPort(authority); splitErr == nil {
		if h == "" || p == "" {
			return "", "", errors.New("empty host or port")
		}
		return normalizeHost(h), canonicalPort(p), nil
	}
	// No port. A bare hostname is allowed and defaults to 80; a bracketed IPv6
	// literal without a port is the same case. An unbracketed IPv6 address has
	// colons but no way to tell where the port would start, so it is malformed
	// rather than "no port".
	h := authority
	if strings.HasPrefix(h, "[") && strings.HasSuffix(h, "]") {
		h = h[1 : len(h)-1]
	} else if strings.Contains(h, ":") {
		return "", "", errors.New("port is missing or malformed")
	}
	if h == "" {
		return "", "", errors.New("empty host")
	}
	return normalizeHost(h), "80", nil
}

// canonicalPort makes a numeric port comparable as a number. The bind address is
// canonicalised by New, so a Host spelling of 08686 has to be 8686 here too;
// otherwise the same listener answers one spelling and refuses the other. A
// non-numeric port is left alone and fails the comparison, which is the right
// answer: it is not a port.
func canonicalPort(port string) string {
	if n, err := strconv.Atoi(port); err == nil && n >= 0 && n <= 65535 {
		return strconv.Itoa(n)
	}
	return port
}

func normalizeHost(host string) string {
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	if ip := net.ParseIP(host); ip != nil {
		return ip.String()
	}
	return host
}

// checkOrigin requires a browser Origin to name the same http authority as
// Host. Rejecting every Origin would break browser tooling for no gain, and
// accepting any Origin would let a page the user is visiting spend the
// credential. An absent Origin is allowed: curl and the SDKs do not send one.
func checkOrigin(r *http.Request) error {
	origin := r.Header.Get("Origin")
	if origin == "" {
		return nil
	}
	u, err := url.Parse(origin)
	if err != nil {
		return fmt.Errorf("%w: %q: %v", errOriginNotAllowed, origin, err)
	}
	if u.Scheme != "http" || u.User != nil || u.Host == "" {
		return fmt.Errorf("%w: %q is not an http:// authority", errOriginNotAllowed, origin)
	}
	host, port, err := splitAuthority(u.Host)
	if err != nil {
		return fmt.Errorf("%w: %q: %v", errOriginNotAllowed, origin, err)
	}
	hostHost, hostPort, err := splitAuthority(r.Host)
	if err != nil {
		// Host was accepted before this check, so reaching here means the two
		// readers disagree; refuse rather than guess which one is right.
		return fmt.Errorf("%w: request host %q: %v", errOriginNotAllowed, r.Host, err)
	}
	if host != hostHost || port != hostPort {
		return fmt.Errorf("%w: %q does not match %q", errOriginNotAllowed, u.Host, r.Host)
	}
	return nil
}

// checkFetchSite rejects a request a browser marks as coming from another site.
// Absent is allowed: non-browser clients do not send the header, and requiring
// it would refuse every SDK.
func checkFetchSite(r *http.Request) error {
	site := r.Header.Get("Sec-Fetch-Site")
	switch site {
	case "", "none", "same-origin":
		return nil
	}
	return fmt.Errorf("%w: %q", errFetchSiteNotAllowed, site)
}
