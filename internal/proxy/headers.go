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
//
// Cookie, Forwarded, and X-Forwarded-* are dropped too. The portal authenticates
// with a bearer token, so a browser cookie or a caller-chosen forwarding address
// buys the request nothing; the address is a spoofable claim about who asked,
// and this is the process that knows who asked. A loopback-only server cannot
// have a legitimate forwarding chain behind it.
func forwardedRequest(dst, src http.Header) {
	drop := make(map[string]bool, len(hopByHop))
	for _, name := range hopByHop {
		drop[name] = true
	}
	for _, name := range connectionTokens(src) {
		drop[name] = true
	}
	for name, values := range src {
		if name == "Authorization" || name == "Accept-Encoding" || name == "Content-Length" ||
			name == "Cookie" || name == "Forwarded" || strings.HasPrefix(name, "X-Forwarded-") || drop[name] {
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
// Content-Length is dropped explicitly. Go moves it from Header to
// Response.ContentLength only when the upstream is chunked; a response that
// declared its length keeps the header, and copying it is a lie the moment the
// stream path appends a terminator — the SDK reads the promised length, gets
// fewer bytes, and hangs. The server computes the length from what was written.
func filteredResponse(dst, src http.Header) {
	drop := make(map[string]bool, len(hopByHop))
	for _, name := range hopByHop {
		drop[name] = true
	}
	for _, name := range connectionTokens(src) {
		drop[name] = true
	}
	for name, values := range src {
		if name == "Content-Length" || drop[name] {
			continue
		}
		for _, value := range values {
			dst.Add(name, value)
		}
	}
}
