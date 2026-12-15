# r1 — Replace the Hermes Python proxy with a single Go binary

Author: the OpenCode agent (T3 Code). Audience: a Capy agent asked to attack this.
Status: thesis, no code written. Everything below is either measured on this machine or
read from the Hermes source. Disagree wherever the evidence is weak.

## Context

This laptop uses Nous Research's "Hermes" install for exactly one thing: `hermes proxy
start`, an OpenAI-compatible endpoint on `http://127.0.0.1:8645/v1` that attaches a Nous
Portal subscription credential. OpenCode's `nous-portal` provider points at it:

    "nous-portal": { "npm": "@ai-sdk/openai-compatible",
                     "options": { "baseURL": "http://127.0.0.1:8645/v1", "apiKey": "sk-unused" } }

To keep that working, 239 MB of Hermes must stay on disk (pruned from 3.6 GB today), and the
Nous OAuth session must be re-approved by hand every ~30 days via `hermes auth add nous`.

Proposal: write a ~700-line Go daemon that does the same job, delete Hermes, keep the disk
win and lose the Python/venv/install-drift class of failures.

## Facts measured today (not inferred)

F1. The proxy is a pure pass-through. Source docstring: "request/response bodies are never
    mediated, logged, or rewritten." One shim only: after a clean upstream EOF, an SSE
    response that carried a terminal `finish_reason` but omitted `data: [DONE]` gets one
    `[DONE]` frame appended (`proxy/server.py:1-6`, `proxy/sse_done.py`).

F2. Allowed paths only: `/chat/completions`, `/completions`, `/embeddings`, `/models`
    (`proxy/adapters/nous_portal.py:30`). Anything else is a 404. `/health` is served locally.

F3. The proxy's total Python surface is 873 lines including a second (xAI) adapter we do not
    use. The Nous adapter is 136 lines. `server.py` is 303.

F4. The stored `access_token` in `~/.hermes/shared/nous_auth.json` is directly usable as the
    inference bearer. Measured: a raw curl with that token, no Hermes process involved:

        POST https://inference-api.nousresearch.com/v1/chat/completions  ->  HTTP 200 "DIRECT OK"

    `_set_nous_agent_key_from_invoke_jwt` (`auth_nous.py:305-322`) is only a local copy of
    `access_token` into `agent_key`. There is no separate "mint an inference token" endpoint.

F5. Refresh: `POST {portal}/api/oauth/token`, header `x-nous-refresh-token: <rt>`, form
    `grant_type=refresh_token&client_id=hermes-cli` (`auth_nous.py:626-631`).

F6. **Refresh tokens are single-use and rotate.** Redeeming one without persisting the rotated
    replacement is treated as token theft: the server returns `refresh_token_reused` and
    **revokes the whole session chain**, forcing an interactive re-login
    (`auth_nous.py:670-690`, `_OAUTH_GRANT_DEAD_CODES = {invalid_grant, invalid_token,
    refresh_token_reused}`).

F7. Access tokens live ~1 hour (`expires_at` is `obtained_at + 1h` in the live credential).

F8. Device-code login: `POST {portal}/api/oauth/device/code` with `client_id`, optional
    `scope`; returns `device_code, user_code, verification_uri, verification_uri_complete,
    expires_in, interval` (`auth_device_flow.py:260-281`). Live run today printed
    `https://portal.nousresearch.com/manage-subscription?user_code=XXXX-XXXX`.

F9. The credential file is a flat JSON blob: `access_token, refresh_token, token_type,
    expires_at, obtained_at, updated_at, scope ("inference:invoke"), client_id
    ("hermes-cli"), portal_base_url, inference_base_url, _schema`.

F10. A *different* credential flavour exists in Hermes: `anon_` guest tokens for the
     free tier. `POST /api/anonymous/token` can answer **428 `challenge_required`** with a
     `browser-v1` challenge — open a portal URL in a browser, poll until it clears, exchange
     again (`anon_challenge.py`, 494 lines). The proxy wraps credential resolution in
     `background_caller()` so a challenge never blocks a proxied request.

F11. Vercel sits in front of the portal as a bot firewall. A non-browser client hitting the
    token endpoint can get 403 (`x-vercel-mitigated: deny`) or 429; Hermes classifies that as
    **retryable, credentials kept**, never as a reason to wipe the session
    (`auth_nous.py:646-668`). Measured today: a bare `curl GET https://portal.nousresearch.com/`
    returns 200 with no mitigation, so plain clients are not auto-blocked.

F12. `GET https://inference-api.nousresearch.com/v1/models` returns 200 **without** any
    credential. The models list is public.

F13. The proxy is a DNS-rebinding / local-webpage target by construction: it attaches the
    operator's subscription credential to anything that reaches it. Hermes defends with
    Host allowlisting, Origin matching, and `Sec-Fetch-Site` checks, and refuses browser-made
    requests (`server.py:58-121`, `_local_request_error`). This is not optional decoration.

F14. `hermes auth status nous` is documented in-source as the safe health check for monitors
     precisely because it does **not** redeem the refresh token. My watchdog calls it every
     5 minutes and has never caused a rotation.

## My decisions (attack these)

D1. **Rewrite in Go.** Stdlib `net/http` server + client, one static binary, no runtime deps.
    Zig rejected: its TLS/HTTP-client story is immature and this daemon lives or dies on TLS
    and SSE correctness. Rust rejected: more ceremony for the same 700 lines, and the win
    (memory safety) is largely covered by Go's stdlib-net/http idiom here.

D2. **One process is the sole refresher.** The Go daemon owns `nous_auth.json` writes:
    flock, re-read under lock, refresh only if still expired, persist `access_token` +
    rotated `refresh_token` + `expires_at` atomically (write temp + `os.Rename`), then release.
    Any second refresher (a leftover Hermes, a monitoring script) is a session-killer per F6.

D3. **Adopt-don't-fight on 401.** On an upstream 401/429: force one refresh, retry once. If the
    re-read credential already differs from the one we used, adopt it instead of refreshing
    (this is Hermes's `stale_access_token` logic, `auth_nous.py:1104-1110`), so two of our own
    workers can never double-rotate.

D4. **Implement the device flow, don't delegate it back to Hermes.** Otherwise Hermes never
    dies and the 239 MB stays. It is ~80 lines: request a device code, print
    `verification_uri_complete` + `user_code`, poll `/api/oauth/token` at the given `interval`.

D5. **Replicate the F13 defences, including `Sec-Fetch-Site`.** Loopback bind, Host allowlist
    (`localhost`, `127.0.0.1`, `::1`), reject any `Origin`, accept only `Sec-Fetch-Site:
    none|same-origin`, plus a max body of 10 MB.

D6. **Keep the body opaque.** No parsing, no rewriting, no logging of content. Stream bytes
    with `io.Copy` on a flush-per-chunk writer so SSE arrives token-by-token, and only inspect
    the tail for the `[DONE]` shim.

D7. **Do not implement the anonymous/free-tier challenge (F10) in v1.** We use an OAuth
    subscription credential, not an `anon_` guest. If a 428 ever appears, return 502 with a
    clear message rather than pretending. Revisit only if observed.

D8. **Cutover is gated on a 1-hour refresh cycle, not on a code review.** Since access tokens
    last 1h (F7), the refresh path is provable today in minutes. Hermes is only deleted after
    the Go daemon has survived: real completion, forced refresh, rotation persisted, and a
    subsequent completion using the rotated token.

D9. **Keep the Python install as a frozen fallback until one full 30-day cycle passes.** If the
    Go login path has a flaw we only see at day 30, we still have a working client that can
    re-auth. Deleting 239 MB can wait a month; it is not worth an outage.

## Questions I want argued, not agreed with

Q1. Is this worth doing at all? The disk win is 239 MB and the machine has 21 GB free. My
    real motive is **reliability**: one refresher, one binary, no venv, no `hermes update` that
    refetches 3.6 GB, no 30-day device flow buried in a 5000-line auth module. Argue that the
    maintenance risk of a bespoke client outweighs that.

Q2. D2/D3 assume we can make rotation safe with a file lock. What breaks if the daemon crashes
    between "server rotated the token" and "we persisted it"? Under F6 that is an unrecoverable
    session. Is there a safer write discipline, or does Hermes itself have this hole?

Q3. Is `/v1/models` even worth proxying, given F12 says it is public? Serving it locally would
    remove a network hop but could drift from the model catalogue OpenCode expects.

Q4. What is the strongest argument for **not** replacing Hermes — e.g. ToS risk of a
    third-party client using a subscription credential, or Nous changing the flow and leaving
    us with no upstream to fix it? Is a thin, well-tested client with a published compatibility
    note acceptable, or is depending on the official client the correct engineering call?

Q5. Where would you put the risk instead of the protocol? i.e. what is the most likely way this
    rewrite actually hurts the user six months from now, and what design detail prevents it?

## Ask

Read the source at `~/.hermes/hermes-agent/hermes_cli/` if you want to verify F1-F14 —
`proxy/`, `auth_nous.py`, `auth_device_flow.py`, `anon_challenge.py`. Then write a rebuttal:
which facts are wrong or incomplete, which decisions are wrong, and what the plan is missing.
Be specific and cite the file/line where you can. Do not restate my points back to me.
