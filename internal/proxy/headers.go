package proxy

import (
	"net/http"
	"strings"
)

// hopByHop are the headers RFC 9110 says a proxy must not forward: each one
// describes the connection between two hops, not the message that travels over
// it. They are listed explicitly as well as read from Connection because
// Connection is optional and these are not — an upstream that receives a
// client's `TE: trailers` or `Upgrade: websocket` is being spoken to as a peer,
// and this is not one.
var hopByHop = []string{
	"Connection",
	"Keep-Alive",
	"Proxy-Authenticate",
	"Proxy-Authorization",
	"Proxy-Connection",
	"Te",
	"Trailer",
	"Transfer-Encoding",
	"Upgrade",
}

// connectionTokens returns the header names a Connection header nominates as
// hop-by-hop. A client may name anything, and a proxy that ignores it forwards
// a header the sender told it to consume.
func connectionTokens(h http.Header) []string {
	var out []string
	for _, value := range h.Values("Connection") {
		for _, name := range strings.Split(value, ",") {
			if name = strings.TrimSpace(name); name != "" {
				out = append(out, http.CanonicalHeaderKey(name))
			}
		}
	}
	return out
}

// forwardedRequest copies the client's headers onto the upstream request with
// the fields a proxy must not pass on removed.
//
// Authorization is dropped rather than overwritten here: the caller sets the
// credential, and a helper that both drops and sets it would make the one line
// that matters easy to miss. Accept-Encoding is dropped and replaced with
// identity because the SSE tail scan reads plain text; a client's gzip is not
// evidence about what the upstream sent.
func forwardedRequest(dst, src http.Header) {
	drop := make(map[string]bool, len(hopByHop))
	for _, name := range hopByHop {
		drop[name] = true
	}
	for _, name := range connectionTokens(src) {
		drop[name] = true
	}
	for name, values := range src {
		if name == "Authorization" || name == "Accept-Encoding" || drop[name] {
			continue
		}
		for _, value := range values {
			dst.Add(name, value)
		}
	}
	dst.Set("Accept-Encoding", "identity")
}

// filteredResponse copies the upstream headers onto the client's response.
//
// Nothing here copies a length either: the handler writes what it read, and the
// server computes the length from that. M3's stream path appends a terminator,
// so an upstream length would be a lie that hangs an OpenAI SDK.
func filteredResponse(dst, src http.Header) {
	drop := make(map[string]bool, len(hopByHop))
	for _, name := range hopByHop {
		drop[name] = true
	}
	for _, name := range connectionTokens(src) {
		drop[name] = true
	}
	for name, values := range src {
		if drop[name] {
			continue
		}
		for _, value := range values {
			dst.Add(name, value)
		}
	}
}
