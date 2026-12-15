# Proxy subsystem

Source: `internal/proxy/`, `internal/portal/`. Plan: [PLAN.md §5–6](../plan/PLAN.md). Hermes origin:
`~/.hermes/hermes-agent/hermes_cli/proxy/` (read-only reference).

## Shape

One process on `127.0.0.1:8686`, OpenAI-compatible, no config file. `--addr` is the only knob and a
non-loopback value is a startup error.

| Route | Behaviour |
|---|---|
| `POST /v1/chat/completions` | forward, stream, 401 → one refresh → retry once |
| `POST /v1/completions`, `/v1/embeddings` | forward, no special casing |
| `GET /v1/models` | forward |
| `GET /health` | **disk only**; no network, no refresh |
| anything else | `404` JSON, no upstream contact |

## Gating (why this is not a generic proxy)

Only the paths above are forwarded. Anything that needs a browser challenge, a different auth method,
or a header we cannot supply is refused locally with a clear code — a proxy that forwards blindly
discovers the kill criteria as production 500s.

## Headers

- Drop hop-by-hop, `authorization`, and the client's `Accept-Encoding`; send
  `Accept-Encoding: identity`.
- Preserve the fields the SSE shim depends on: `content-type`, `cache-control`, `transfer-encoding`.
- Response headers are filtered, not copied wholesale. `Origin` must match the request authority and
  `http`, or the request is refused before it reaches upstream.

## Streaming

A write loop that flushes after every read. Not `httputil.ReverseProxy`: its `FlushInterval: 0` and
`Content-Length` copying are both wrong for SSE.

## The `[DONE]` shim

Some upstreams end a stream without the terminating `data: [DONE]` frame. A bounded rolling tail
detects that and appends the frame **only** on a clean EOF with no `[DONE]` seen. Rules:

- O(1) memory on arbitrarily long streams.
- Never append after an error, a client disconnect, or a non-200.
- Never rewrite a frame; append one.

## Timeouts

- Upstream: 10 s connect, **no read deadline**, bounded idle-conn pool.
- Refresh: 10 s connect, 75 s total. The journal is durable before the POST, so the deadline is safe.
- Client disconnect cancels the *response*, never a refresh already sent (`WithoutCancel` around the
  refresh, as magpie does at `provider/account.go:1611-1630`).

## Tests that define the subsystem

- 50 concurrent 401s produce exactly one POST; the rest adopt and retry.
- A stream cut before `[DONE]` gets exactly one appended frame; a complete stream gets none.
- A response body never appears in a log, a UI event, or an error.
- `-race` clean with a refresh crossing a live stream.
