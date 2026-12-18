package proxy

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

// chunkReader hands out fixed chunks and then one error, if any, before EOF.
// It makes a read boundary an explicit input rather than a timing accident.
type chunkReader struct {
	chunks [][]byte
	i      int
	err    error
}

func (c *chunkReader) Close() error { return nil }

func (c *chunkReader) Read(p []byte) (int, error) {
	if c.i < len(c.chunks) {
		n := copy(p, c.chunks[c.i])
		c.i++
		return n, nil
	}
	if c.err != nil {
		err := c.err
		c.err = nil
		return 0, err
	}
	return 0, io.EOF
}

// answerWriter counts what the handler wrote and how often it flushed. It is a
// Flusher, because that is the capability the streaming path exists to use.
type answerWriter struct {
	header  http.Header
	buf     bytes.Buffer
	flushes int
	failAt  int // write to fail from this byte on; 0 never
	written int
}

func (a *answerWriter) Header() http.Header {
	if a.header == nil {
		a.header = http.Header{}
	}
	return a.header
}

func (a *answerWriter) WriteHeader(int) {}

func (a *answerWriter) Write(p []byte) (int, error) {
	if a.failAt > 0 && a.written+len(p) > a.failAt {
		allowed := a.failAt - a.written
		if allowed < 0 {
			allowed = 0
		}
		a.buf.Write(p[:allowed])
		a.written += allowed
		return allowed, errors.New("client gone")
	}
	a.buf.Write(p)
	a.written += len(p)
	return len(p), nil
}

func (a *answerWriter) Flush() { a.flushes++ }

func eventStream(body ...[]byte) *http.Response {
	return &http.Response{
		StatusCode: http.StatusOK,
		Header:     http.Header{"Content-Type": {"text/event-stream"}},
		Body:       &chunkReader{chunks: body},
	}
}

func TestSawDone(t *testing.T) {
	cases := []struct {
		name string
		tail string
		want bool
	}{
		{"whole frame", "data: [DONE]\n\n", true},
		{"crlf line", "data: [DONE]\r\n\r\n", true},
		{"no space", "data:[DONE]\n\n", true},
		{"trailing spaces", "data:  [DONE]  \n", true},
		{"after another frame", "data: {\"a\":1}\n\ndata: [DONE]\n\n", true},
		{"prefix only", "data: [DO", false},
		{"inside a value", "data: {\"t\":\"[DONE]\"}\n\n", false},
		{"no data field", "[DONE]\n\n", false},
		{"bare token without a newline", "data: [DONE]", false},
		{"terminator then more text", "data: [DONE]x\n\n", false},
		{"empty", "", false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := sawDone([]byte(c.tail)); got != c.want {
				t.Fatalf("sawDone(%q) = %v, want %v", c.tail, got, c.want)
			}
		})
	}
}

func TestEndsDone(t *testing.T) {
	cases := []struct {
		name string
		tail string
		want bool
	}{
		{"complete line", "data: [DONE]\n\n", true},
		{"bare token at EOF", "data: [DONE]", true},
		{"bare crlf token at EOF", "data: [DONE]\r", true},
		{"bare token with trailing spaces", "data: [DONE]  ", true},
		{"bare prefix", "data: [DO", false},
		{"continuation of a value", "x\n\n", false},
		{"empty", "", false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := endsDone([]byte(c.tail)); got != c.want {
				t.Fatalf("endsDone(%q) = %v, want %v", c.tail, got, c.want)
			}
		})
	}
}

func TestStreamDoesNotLatchAPartialLine(t *testing.T) {
	w := &answerWriter{}
	resp := eventStream([]byte("data: {\"a\":1}\n\ndata: [DONE]"), []byte("x\n\n"))
	if _, err := new(Server).stream(w, resp); err != nil {
		t.Fatal(err)
	}
	// `data: [DONE]x` is one line and not the terminator, however it was read.
	want := "data: {\"a\":1}\n\ndata: [DONE]x\n\n" + string(doneFrame)
	if got := w.buf.String(); got != want {
		t.Fatalf("body = %q, want %q", got, want)
	}
}

func TestStreamAcceptsABareTerminatorAtEOF(t *testing.T) {
	const body = "data: {\"a\":1}\n\ndata: [DONE]"
	w := &answerWriter{}
	if _, err := new(Server).stream(w, eventStream([]byte(body))); err != nil {
		t.Fatal(err)
	}
	if got := w.buf.String(); got != body {
		t.Fatalf("body = %q, want the upstream's bytes unchanged", got)
	}
}

func TestStreamSeesTerminatorBeyondTheWindowInOneRead(t *testing.T) {
	// The terminator is more than a window away from the end of this read. A
	// latch that only scans the last 64 bytes would append a second frame.
	body := "data: {\"a\":1}\n\ndata: [DONE]\n\n" + strings.Repeat(": keepalive\n", 10)
	w := &answerWriter{}
	if _, err := new(Server).stream(w, eventStream([]byte(body))); err != nil {
		t.Fatal(err)
	}
	if got := w.buf.String(); got != body {
		t.Fatalf("body = %q, want the upstream's bytes unchanged", got)
	}
}

func TestStreamTerminatorSplitAcrossThreeReads(t *testing.T) {
	// The middle read is one byte, so the window shift is what carries the
	// frame's start into the third read. The frame is complete but never
	// appears whole in any single read.
	chunks := [][]byte{
		// Long enough that the window overflows on the next read, while the
		// frame is still partial: only the shift keeps its start alive.
		[]byte(strings.Repeat("y", 60) + "\ndata: [D"),
		[]byte("O"),
		[]byte("NE]\n\n"),
	}
	w := &answerWriter{}
	if _, err := new(Server).stream(w, eventStream(chunks...)); err != nil {
		t.Fatal(err)
	}
	want := strings.Repeat("y", 60) + "\ndata: [DONE]\n\n"
	if got := w.buf.String(); got != want {
		t.Fatalf("body = %q, want %q", got, want)
	}
}

func TestStreamTerminatorOneBytePerReadThenPings(t *testing.T) {
	// The frame completes one byte per read, then twenty comment lines follow,
	// also one byte per read. The latch can only see the frame if each read is
	// joined with the window in front of it; a read that scans only itself
	// forgets the terminator and appends a second one at EOF.
	stream := "data: [DONE]\n\n" + strings.Repeat(": ping\n", 20)
	chunks := make([][]byte, 0, len(stream))
	for i := 0; i < len(stream); i++ {
		chunks = append(chunks, []byte{stream[i]})
	}
	w := &answerWriter{}
	if _, err := new(Server).stream(w, eventStream(chunks...)); err != nil {
		t.Fatal(err)
	}
	if got := w.buf.String(); got != stream {
		t.Fatalf("body = %q, want the upstream's bytes unchanged", got)
	}
	if got := strings.Count(w.buf.String(), "[DONE]"); got != 1 {
		t.Fatalf("the terminator appears %d times, want 1", got)
	}
}

func TestStreamKeepsACompleteStream(t *testing.T) {
	const body = "data: {\"a\":1}\n\ndata: [DONE]\n\n"
	w := &answerWriter{}
	resp := eventStream([]byte(body))
	n, err := new(Server).stream(w, resp)
	if err != nil {
		t.Fatal(err)
	}
	if got := w.buf.String(); got != body {
		t.Fatalf("body = %q, want the upstream's bytes unchanged", got)
	}
	if n != int64(len(body)) {
		t.Fatalf("wrote %d bytes, want %d", n, len(body))
	}
	if got := strings.Count(w.buf.String(), "[DONE]"); got != 1 {
		t.Fatalf("the terminator appears %d times, want 1", got)
	}
}

func TestStreamAppendsOneTerminator(t *testing.T) {
	const body = "data: {\"a\":1}\n\n"
	w := &answerWriter{}
	resp := eventStream([]byte(body))
	if _, err := new(Server).stream(w, resp); err != nil {
		t.Fatal(err)
	}
	want := body + string(doneFrame)
	if got := w.buf.String(); got != want {
		t.Fatalf("body = %q, want %q", got, want)
	}
	if got := strings.Count(w.buf.String(), "[DONE]"); got != 1 {
		t.Fatalf("the terminator appears %d times, want 1", got)
	}
}

func TestStreamTerminatorSplitAcrossReads(t *testing.T) {
	w := &answerWriter{}
	resp := eventStream([]byte("data: {\"a\":1}\n\ndata: [D"), []byte("ONE]\n\n"))
	if _, err := new(Server).stream(w, resp); err != nil {
		t.Fatal(err)
	}
	if got := strings.Count(w.buf.String(), "[DONE]"); got != 1 {
		t.Fatalf("the terminator appears %d times, want 1: a split frame is still a frame", got)
	}
	if got, want := w.buf.String(), "data: {\"a\":1}\n\ndata: [DONE]\n\n"; got != want {
		t.Fatalf("body = %q, want %q", got, want)
	}
}

func TestStreamAddsNothingAfterAnError(t *testing.T) {
	w := &answerWriter{}
	resp := eventStream([]byte("data: {\"a\":1}\n\n"))
	resp.Body = &chunkReader{chunks: [][]byte{[]byte("data: {\"a\":1}\n\n")}, err: errors.New("connection reset")}
	_, err := new(Server).stream(w, resp)
	if err == nil {
		t.Fatal("a cut stream was reported as clean")
	}
	if got := strings.Count(w.buf.String(), "[DONE]"); got != 0 {
		t.Fatalf("a cut stream got %d terminators; a shortened completion must not look finished", got)
	}
}

func TestStreamFlushesEveryRead(t *testing.T) {
	w := &answerWriter{}
	resp := eventStream([]byte("data: a\n\n"), []byte("data: b\n\n"), []byte("data: [DONE]\n\n"))
	if _, err := new(Server).stream(w, resp); err != nil {
		t.Fatal(err)
	}
	if w.flushes < 3 {
		t.Fatalf("flushed %d times for three reads; a paused token would wait for a buffer", w.flushes)
	}
}

func TestStreamEmptyBodyGetsTheTerminator(t *testing.T) {
	w := &answerWriter{}
	if _, err := new(Server).stream(w, eventStream()); err != nil {
		t.Fatal(err)
	}
	if got := w.buf.String(); got != string(doneFrame) {
		t.Fatalf("body = %q, want %q", got, doneFrame)
	}
}

func TestStreamBoundedTailOnALongStream(t *testing.T) {
	const size = 1 << 20
	chunk := bytes.Repeat([]byte("x"), 4096)
	r := &repeatReader{chunk: chunk, remaining: size}
	w := &answerWriter{}
	resp := &http.Response{Body: r}
	if _, err := new(Server).stream(w, resp); err != nil {
		t.Fatal(err)
	}
	if got, want := w.buf.Len(), size+len(doneFrame); got != want {
		t.Fatalf("body = %d bytes, want %d", got, want)
	}
	if got := strings.Count(w.buf.String(), "[DONE]"); got != 1 {
		t.Fatalf("the terminator appears %d times, want 1", got)
	}
}

// TestStreamAllocationsDoNotGrowWithTheStream pins the O(1) claim in bytes,
// not adjectives: a chunk-by-chunk append that reallocates would show up here.
func TestStreamAllocationsDoNotGrowWithTheStream(t *testing.T) {
	chunk := bytes.Repeat([]byte("x"), 4096)
	r := &repeatReader{chunk: chunk}
	resp := &http.Response{Body: r}
	s := new(Server)
	measure := func(size int) float64 {
		return testing.AllocsPerRun(3, func() {
			r.remaining = size
			out := &sink{}
			if _, err := s.stream(out, resp); err != nil {
				t.Fatal(err)
			}
		})
	}
	small, large := measure(1<<10), measure(1<<20)
	if large > small+2 {
		t.Fatalf("a 1 MiB stream allocated %.0f times vs %.0f for 1 KiB: the tail is not bounded", large, small)
	}
}

type repeatReader struct {
	chunk     []byte
	remaining int
}

func (r *repeatReader) Close() error { return nil }

func (r *repeatReader) Read(p []byte) (int, error) {
	if r.remaining <= 0 {
		return 0, io.EOF
	}
	n := len(r.chunk)
	if n > r.remaining {
		n = r.remaining
	}
	n = copy(p, r.chunk[:n])
	r.remaining -= n
	return n, nil
}

type sink struct{ n int64 }

func (s *sink) Header() http.Header         { return http.Header{} }
func (s *sink) WriteHeader(int)             {}
func (s *sink) Write(p []byte) (int, error) { s.n += int64(len(p)); return len(p), nil }

func TestNonEventStreamIsNeverShimmed(t *testing.T) {
	cases := []struct {
		name   string
		status int
		header map[string]string
		body   string
	}{
		{"json response", 200, map[string]string{"Content-Type": "application/json"}, `{"ok":true}`},
		{"failed event stream", 500, map[string]string{"Content-Type": "text/event-stream"}, "data: {\"error\":1}\n\n"},
		{"event stream without the type", 200, nil, "data: {\"a\":1}\n\n"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			up := newUpstream(t, c.status, c.body, c.header)
			s := newServer(t, up, tokenStub{token: "tok"})
			w := do(s, request{method: "POST", target: "/v1/chat/completions", body: `{"stream":true}`})
			if w.Code != c.status {
				t.Fatalf("status = %d, want %d", w.Code, c.status)
			}
			if got := w.Body.String(); got != c.body {
				t.Fatalf("body = %q, want the upstream's bytes unchanged %q", got, c.body)
			}
		})
	}
}

// TestStreamReachesTheClientBeforeTheUpstreamEnds is the reason this code
// exists: with io.Copy the first frame sits in a buffer until the portal closes
// the stream, and a completion that pauses between tokens looks frozen. The
// upstream here will not finish until the test has read the first frame.
func TestStreamReachesTheClientBeforeTheUpstreamEnds(t *testing.T) {
	const first = "data: {\"a\":1}\n\n"
	release := make(chan struct{})
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
		fmt.Fprint(w, first)
		w.(http.Flusher).Flush()
		// The test must have the first frame by now. If it does not, the client
		// goes away and the proxy cancels this request, so a broken flush fails
		// fast instead of holding the test server open.
		select {
		case <-release:
		case <-r.Context().Done():
			return
		}
		fmt.Fprint(w, string(doneFrame))
	}))
	defer up.Close()

	base, err := url.Parse(up.URL)
	if err != nil {
		t.Fatal(err)
	}
	s, err := New(Config{Upstream: base, Addr: "127.0.0.1:8686", Tokens: tokenStub{token: "tok"}})
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(s)
	defer srv.Close()

	client := srv.Client()
	client.Timeout = 10 * time.Second
	req, err := http.NewRequest("POST", srv.URL+"/v1/chat/completions", strings.NewReader(`{"stream":true}`))
	if err != nil {
		t.Fatal(err)
	}
	req.Host = "127.0.0.1:8686"
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("the stream never started: %v", err)
	}
	defer resp.Body.Close()

	got := make([]byte, len(first))
	read := make(chan error, 1)
	go func() {
		_, err := io.ReadFull(resp.Body, got)
		read <- err
	}()
	select {
	case err := <-read:
		if err != nil {
			t.Fatalf("the first frame: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("the first frame did not arrive while the upstream was still open: the handler is buffering")
	}
	close(release)

	rest, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != first {
		t.Fatalf("first frame = %q, want %q", got, first)
	}
	if want := string(doneFrame); string(rest) != want {
		t.Fatalf("tail = %q, want %q", rest, want)
	}
}
