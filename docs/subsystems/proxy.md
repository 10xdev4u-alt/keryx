# Proxy subsystem

Source: `internal/proxy/`. Plan: [PLAN.md §5–6](../plan/PLAN.md). Hermes origin:
`~/.hermes/hermes-agent/hermes_cli/proxy/` (read-only reference).

## Shape

One process on `127.0.0.1:8686`, OpenAI-compatible, no config file. `--addr` is the only knob and a
non-loopback value is a startup error; so is any spelling other than `localhost`, `127.0.0.1`, or
`::1`, because that is the whole set the Host gate answers to.

| Route | Behaviour |
|---|---|
| `POST /v1/chat/completions` | forward, stream, 401 → one refresh → retry once |
| `POST /v1/completions`, `/v1/embeddings` | forward, no special casing |
| `GET /v1/models` | forward |
| `GET /health` | answered locally from the injected disk-only checker; `200` healthy, `503` otherwise; no network, token read, refresh, write or lock-file creation |
| anything else | `404` JSON, no upstream contact |

## Gating (why this is not a generic proxy)

Only the paths above are forwarded. Anything that needs a browser challenge, a different auth method,
or a header we cannot supply is refused locally with a clear code — a proxy that forwards blindly
discovers the kill criteria as production 500s.

The gate runs in this order, and every refusal is a local answer: no upstream request is built.

| Check | Refusal | Code |
|---|---|---|
| `Host` is one of the three loopback names, on the bound port | `403` | `host_not_allowed` |
| method and path are one of the five routes (four forwarded, `GET /health`) | `404` | `not_found` |
| `Origin`, if present, is `http` and the same authority as `Host` | `403` | `origin_not_allowed` |
| `Sec-Fetch-Site`, if present, is `none` or `same-origin` | `403` | `fetch_site_not_allowed` |
| the body is at most 10 MB | `413` | `request_too_large` |
| the authority yields an access token (forwarded routes only) | `503` | `credential_unavailable` |
| the portal answers (forwarded routes only) | `502` | `upstream_unavailable` |

`GET /health` runs through the same Host, route/method, Origin, Sec-Fetch-Site and body gates, then
is answered locally before the token source is touched. Wrong methods on `/health` (including
`POST` and `HEAD`) are the same `404 not_found` as any unknown path. A refused `/health` makes no
upstream request and calls no credential or health checker.

Refusals use the OpenAI error envelope, because the callers are OpenAI SDKs:
`{"error":{"message":"…","type":"…"}}`.

A wrong method and an unknown path are the same `404`, deliberately: a `405` would list the methods to
a caller that has no business knowing them. `Host` is checked first because a DNS-rebinding page
arrives on the right address; only the name in `Host` says who asked.

## `/health`

`internal/proxy/health.go` defines `Config.Health` as a `HealthFunc` injected into `New`; the
proxy imports no credential package and never calls `AccessToken`, `Rotator`, the upstream client
or any refresh path on this route. `cmd/keryx/serve.go` wires it to `diskCredential.Health`, which
maps `cred.ReadHealth`'s disk-only snapshot into the proxy's independent closed enums. A nil
`Config.Health` answers `503` with fail-closed `UNKNOWN`/`unknown` fields, never healthy.

The response is one JSON object with closed fields only: `ok` (bool), `state` (six-state enum),
`reason` (closed enum, omitted when empty), `journal_phase` (`none|sent|answered|corrupt|unknown`)
and `checked_at` (RFC 3339 UTC). `Content-Type: application/json`, `Cache-Control: no-store`. HTTP
`200` only when `ok` is true; `503` otherwise. The handler normalizes invalid enum values to
`UNKNOWN`/`unknown` and forces `ok:false` for anything outside the healthy allowlist, so a wiring
bug cannot publish a quarantined credential as healthy. The exact schema, healthy/unhealthy table
and the lock-held readiness fallback (`cred.ReadHealth`) are in
[`docs/runbook/unit.md`](../runbook/unit.md#health-contract) and
[ADR 0011](../adr/0011-health-and-unit-watchdog.md).

The check is disk-only: no network, no refresh, no POST, no write, and no creation of `auth.lock`.
When `auth.lock` is held by the ticker or a peer, `ReadStatus` reports `UNKNOWN state_changing`;
`ReadHealth` falls back to the serving path's read-only readiness check (parsable authority,
quarantine check, unexpired access token) and reports `ok:true` with `state:"UNKNOWN",
reason:"state_changing", journal_phase:"unknown"` only while that token can still serve. That is
what keeps `/health` from answering a false 503 during this daemon's own ticker refresh.

## Headers

- Drop hop-by-hop, the client's `authorization`, `cookie`, `forwarded`, and `x-forwarded-*`, and its
  `Accept-Encoding`; send `Accept-Encoding: identity`. The portal authenticates with the bearer token,
  so a cookie or a caller-chosen forwarding address buys the request nothing, and the address is a
  claim about who asked that this process is in a position to answer. The tail scan reads text, not a
  client's compression choice.
- Preserve `content-type` and `cache-control`. Do not copy `transfer-encoding` or `content-length`:
  both describe a hop, and the stream path may append a frame. The server computes the length from
  the bytes actually written.
- Response headers are filtered, not copied wholesale. `Origin` must match the request authority and
  `http`, or the request is refused before it reaches upstream.

## 401

A request is sent at most twice. `AccessToken` returns a `Token`: the bearer value and an opaque chain
identity. On a 401 the proxy passes that failed handle to `TokenRotator.Refresh`, and retries the
same request once only if it gets a different token from the same login chain. The credential decides
whether a peer already rotated the same chain (nothing is redeemed) or a refresh is needed; a login
that replaced the grant in the meantime is not an answer to the old 401, and the credential refuses
with `ErrChainReplaced` (or `ErrChainUnknown` when a legacy marker cannot prove the chain). The proxy
also refuses a returned handle whose chain differs from a known failed chain or is missing when the
failed handle named a chain; when both chains are empty (legacy fixtures) it still retries a rotated
token.

If the credential returns the same token, no token, an error, a different chain, or the retry is
refused again, the portal's answer goes to the client unchanged. The first 401 body is closed without
being read, and only when a retry is actually sent, because the retried answer replaces it. Reading it
first would hand a portal that stalls its body the power to hang the retry; the cost is one
connection not reused. A read-only token source leaves `Config.Rotator` nil and the 401 is forwarded
as-is.

## Streaming

A write loop that flushes after every read. Not `httputil.ReverseProxy`: its `FlushInterval: 0` and
`Content-Length` copying are both wrong for SSE.

The streaming path is taken only for a `200` whose `Content-Type` is `text/event-stream`. Every other
answer is a document and is copied whole: appending a frame to JSON would stop it being JSON.

A cut stream reaches the client as a broken connection (or a body that does not end cleanly), not as a
clean EOF. That failure is deliberate: a clean EOF is a complete-looking half answer, and the retry it
provokes is the SDK's own fresh request. Do not "fix" the abort into a clean EOF to quiet retry noise.

## The `[DONE]` shim

Some upstreams end a stream without the terminating `data: [DONE]` frame. A bounded rolling tail
detects that and appends the frame **only** on a clean EOF with no `[DONE]` seen. Rules:

- O(1) memory on arbitrarily long streams: one fixed 64-byte window (enough for a frame split across
  two reads) and one boolean that latches once a complete `data: [DONE]` line has been seen.
- Only a whole `data:` line counts. `[DONE]` inside a JSON value, or a truncated `data: [DO`, is not
  the terminator and must not suppress the append.
- Never append after an error, a client disconnect, or a non-200.
- Never rewrite a frame; append one.

## Timeouts

- Upstream: 10 s connect, **no read deadline**, no transport replay of a POST, bounded idle-conn pool.
- A drill passes `proxy.NewDrillClient`: the stub portal is on this machine, and an exported proxy in
  the environment would receive the bearer token Go's selector does not exempt.
- Refresh: 10 s connect, 75 s total. The journal is durable before the POST, so the deadline is safe.
- Client disconnect cancels the *response*, never a refresh already sent (`WithoutCancel` around the
  refresh, as magpie does at `provider/account.go:1611-1630`).

## Tests that define the subsystem

- 50 concurrent 401s produce exactly one POST; the rest adopt and retry.
- A stream that ends cleanly before `[DONE]` gets exactly one appended frame; a complete stream, and a
  cut stream (which reaches the client as a broken connection), get none.
- A 401 is retried exactly once; a 401 whose token a peer already replaced on the same chain is
  retried with the peer's token (the credential decides that; cred's tests pin it); a refused retry
  goes to the client unchanged.
- The failed chain identity reaches `TokenRotator.Refresh` with the token; a returned token from a
  different or missing chain is not retried, and a login replacing the grant between token read and
  Refresh ends in the original 401 with zero retries and zero POSTs.
- A response body never appears in a log, a UI event, or an error.
- `/health` passes the Host/Origin/Sec-Fetch-Site/body gates, refuses wrong methods with `404`,
  makes zero upstream requests and zero token/rotator calls, and answers `200` only for `OK`,
  `EXPIRING` (including expired token with open refresh path), `journal_sent`/`journal_possibly_spent` with an unexpired token, or `state_changing`
  with `ok:true`; `QUARANTINED`, `REGRESSED`, `CHALLENGE`, `chain_unvouched`, corrupt/unreplayable journal, absent or
  unreadable authority and a nil checker are `503`. The body carries only the closed fields and
  never echoes request headers, body or tokens (`internal/proxy/health_test.go`).
- `-race` clean with a refresh crossing a live stream.
