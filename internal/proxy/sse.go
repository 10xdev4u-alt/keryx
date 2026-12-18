package proxy

import (
	"bytes"
	"io"
	"net/http"
	"strings"
)

// doneFrame is the terminator an OpenAI SSE stream promises to end with. It is
// written, never rewritten: the shim appends one frame after a clean end, and
// changes nothing that the portal sent.
var doneFrame = []byte("data: [DONE]\n\n")

// Byte-level tokens, kept out of the loop so the scan and the comparison do not
// convert strings on every read. A stream can run for minutes; allocations per
// read would be the one thing the shim added.
var (
	dataField = []byte("data:")
	doneToken = []byte("[DONE]")
	carriage  = []byte("\r")
)

// doneWindow is how many bytes of the stream's end are remembered to catch a
// terminator split across two reads. An SSE line is short; 64 bytes holds a
// whole `data: [DONE]` frame plus its line ending, with room to spare.
//
// The window does not grow with the stream: the memory cost of the shim is one
// fixed buffer and one boolean, however long the completion runs.
const doneWindow = 64

// isEventStream reports whether this response is the kind the shim may touch.
// A JSON body that got `data: [DONE]` appended would stop being JSON, so the
// decision is made from the content type, not from the route or the status.
func isEventStream(h http.Header) bool {
	const prefix = "text/event-stream"
	ct := strings.ToLower(strings.TrimSpace(h.Get("Content-Type")))
	return strings.HasPrefix(ct, prefix)
}

// sawDone reports whether the remembered tail ends a complete `data: [DONE]`
// line. Only a whole line counts: a prefix of the token, or `[DONE]` inside a
// JSON value, is not the terminator and must not suppress the append.
func sawDone(tail []byte) bool {
	start := 0
	for i := 0; i <= len(tail); i++ {
		if i < len(tail) && tail[i] != '\n' {
			continue
		}
		line := bytes.TrimSuffix(tail[start:i], carriage)
		start = i + 1
		if !bytes.HasPrefix(line, dataField) {
			continue
		}
		if bytes.Equal(bytes.TrimSpace(line[len(dataField):]), doneToken) {
			return true
		}
	}
	return false
}

// stream copies an event stream to the client as it arrives, flushing after
// every read, and appends the terminator when the portal ended cleanly without
// one.
//
// Flushing is the point of this loop: io.Copy would hold the first frames in a
// buffer until enough bytes arrived, and a completion that pauses between
// tokens would look frozen. A flush per read is the smallest change that keeps
// the client's view equal to the portal's.
//
// The terminator is appended only on io.EOF. A read error means the stream was
// cut, and a client that retries a shortened completion is better than a client
// that believes a cut one is finished; the caller aborts the response for that
// case, so no terminator is ever appended after an error.
func (s *Server) stream(w http.ResponseWriter, resp *http.Response) (int64, error) {
	flusher, _ := w.(http.Flusher)
	buf := make([]byte, 32<<10)
	tail := make([]byte, doneWindow)
	tailLen := 0
	done := false
	var written int64
	for {
		n, rerr := resp.Body.Read(buf)
		if n > 0 {
			wn, werr := w.Write(buf[:n])
			written += int64(wn)
			if werr != nil {
				return written, werr // the client went away; nothing to tell it
			}
			if wn < n {
				return written, io.ErrShortWrite
			}
			if flusher != nil {
				flusher.Flush()
			}
			tailLen = appendTail(tail, tailLen, buf[:n])
			if !done && sawDone(tail[:tailLen]) {
				done = true
			}
		}
		if rerr == io.EOF {
			if !done {
				wn, werr := w.Write(doneFrame)
				written += int64(wn)
				if werr != nil {
					return written, werr
				}
				if wn < len(doneFrame) {
					return written, io.ErrShortWrite
				}
				if flusher != nil {
					flusher.Flush()
				}
			}
			return written, nil
		}
		if rerr != nil {
			return written, rerr
		}
	}
}

// appendTail keeps the last len(dst) bytes of what it has been shown, in a
// fixed buffer. Appending and then reslicing would allocate once per read on a
// long stream; shifting inside the buffer does not. The returned length is at
// most len(dst).
func appendTail(dst []byte, length int, p []byte) int {
	if len(p) >= len(dst) {
		copy(dst, p[len(p)-len(dst):])
		return len(dst)
	}
	if length+len(p) > len(dst) {
		drop := length + len(p) - len(dst)
		copy(dst, dst[drop:length])
		length -= drop
	}
	copy(dst[length:], p)
	return length + len(p)
}
