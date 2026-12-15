# r2 — Rebuttal

Verified against source at `~/.hermes/hermes-agent/hermes_cli/` and live checks today; line numbers are real.

## Facts

**F1 is false as a design contract, true only as a docstring.** "Bodies are never mediated" describes intent, not
behaviour. `server.py:33-38` strips hop-by-hop headers, `authorization`, **`content-encoding` and `content-length`**
from responses; aiohttp's default `auto_decompress=True` means Hermes decodes gzip/br and re-emits chunked. So the
wire contract is: *decoded, re-framed, header-filtered*. A Go port that forwards `Accept-Encoding`, `io.Copy`s the
body and strips `content-encoding` emits gzip labelled as identity, and the tail scan then reads compressed bytes —
no `finish_reason`, no `[DONE]`, client hangs. F1 also omits: bodies are fully buffered (`server.py:247`), redirects
never followed (`server.py:144`), `total=None, sock_read=300` (`server.py:139`) — `http.Client{Timeout: 30s}` breaks
every long-reasoning model — and the shim fires on `lastOne: true` too (`sse_done.py:95`).

**F3's number is right, the conclusion is not.** 873 is the *proxy* tree; the protocol you are porting is
`auth_nous.py` (1707) + `_auth_store_lock`/`_save_auth_store`/`_provider_state_transaction` (`auth.py:721-733,
848-862`) + the guest seam + pool re-seed. The refresh/persist/quarantine machine alone is ~300 uncounted lines, and
it is where every risk lives.

**F4 is the wrong file, and therefore D2 locks the wrong file.** `~/.hermes/shared/nous_auth.json` is a
best-effort *mirror*: `_write_shared_nous_state` swallows its own failures and documents that "per-profile
auth.json stays the source of truth" (`auth_nous.py:452-465`); it writes only a reduced shape with no `agent_key`.
Measured now: `auth.json` holds `providers.nous` *and* a duplicate under `credential_pool.nous[0]`, plus
`active_provider`, `version`, `updated_at`. The shared file has `_schema`, no `agent_key`. A daemon that owns the
mirror is invisible to Hermes, and one that rewrites auth.json in F9's flat shape destroys the store.

**F4 also understates what "usable" means.** `_set_nous_agent_key_from_invoke_jwt` (`auth_nous.py:305-322`) is not
a copy: it re-derives `expires_at` from the JWT's `exp`, and usability is gated on `inference:invoke` in
`scope`/`scp` with a 120s skew (`_nous_invoke_jwt_status` `auth_nous.py:247-262`,
`ACCESS_TOKEN_REFRESH_SKEW_SECONDS = 120` `auth_constants.py:70`). A Go daemon that treats the access token as an
opaque string works until Nous issues a short-lived or scope-narrowed token, then 401s every request and burns a
refresh each time.

**F7 is a coincidence, not a rule.** `expires_at` is `now + expires_in` from the *last response*
(`_apply_nous_refreshed_tokens`), overwritten by the JWT `exp`. Today's file says `expires_in: 3598`. Hardcode
neither 3600 nor `obtained_at+1h`; refresh at `min(jwt_exp, stored_expiry) - 120s`.

**F9 describes the mirror, not the store** (F4). **F10 is backwards**: `background_caller`
(`anon_challenge.py:224-231`) does not work a challenge, it suppresses it, announces it and raises retryable
(`anon_challenge.py:465-467`). **F11 is incomplete where it matters**: a 401/403 with no `error` key and no
`x-vercel-mitigated` is coerced to `invalid_grant` = **terminal** (`auth_nous.py:659-668`); "keeps credentials on
403" holds only when that header is present. **F12 is right** and worse than stated: an OpenRouter-shaped 413-model
list with pricing, gzip over Cloudflare, churning daily.

**F14 is false, and it is the most expensive error in the document.** `hermes auth status nous` →
`get_nous_auth_status()` (`auth.py:1928`) → `_compute_nous_auth_status()` → **`resolve_nous_runtime_credentials()`**
(`auth_nous.py:1223-1245`), which redeems the refresh token whenever the JWT is within 120s of expiry. The source
says it outright: the memo exists because status "validates via a synchronous refresh POST ... read-only UI surfaces
call it many times per render ... **burning single-use refresh tokens**" (`auth.py:1902-1906`). The refresh-free
variant is a *different function*, `get_nous_auth_status_local()` (`auth_nous.py:1274`). Your watchdog is not a
health check; it is an hourly refresher running alongside whatever else you build. `hermes proxy status` refreshes
too (`cli.py:68`).

## Decisions

**D1** survives; the justification does not. The risk is not TLS or SSE, it is HTTP *client* semantics
(decompression, `FlushInterval`, `Content-Length` copying, redirects, no total timeout) — a week of work in any
language. Pick Go because it is boring, not because Zig's TLS is immature.

**D2 breaks twice.** flock is only exclusion if every writer locks the *same* file: Hermes locks `auth.json.lock` [corrected: Hermes computes `auth_path.with_suffix(".lock")` and locks `auth.lock`; this claim was copied into the implementation and caught only in review of #28]
(`auth_path.with_suffix(".lock")`, `auth.py:721-733`), held *across* the POST by `_provider_state_transaction`
(`auth.py:848-862`). A lock on `nous_auth.json` excludes nothing, which matters because of D9. And "refresh only if
still expired" is the right shape with the wrong expiry (F7): the 120s skew puts the guard window exactly where a
5-minute watchdog poll lands, so two writers acting inside `[exp-120s, exp]` collide about once an hour — and the
loser's POST is the token-theft signature that revokes the chain.

**D3 has the wrong retry policy and the wrong burst shape.** The Nous adapter retries on **401 only**
(`nous_portal.py:60-66`); a 429 streams straight back, so "401/429 → force refresh" is invented. Worse, "retry once"
is per-request: ten concurrent streams produce ten refresh attempts. Hermes's defence is not the adopt-check but
that it runs *inside the lock spanning the POST*, re-reading disk (`skip_refresh_if_peer_rotated`
`auth_nous.py:995-1006`, `ensure_usable_access_token` `auth_nous.py:1044-1066`). Replicate that or do not bother.

**D4 is the decision that matters and it is costed wrong.** ~80 lines buys a device code and a poll loop, not the
15s lock, the 428/`_still_pending` path, persist-then-mirror-then-pool-seed, or the spent-token-on-disk state a
failed re-login leaves. Realistic: 250-350 lines with the recovery story. Still the right call — see Q4.

**D5 fails on canonicalisation, not intent.** Hermes lowercases, strips a trailing dot, compresses IPs
(`server.py:65-72`) and fails closed on `@/\?# \t` (`server.py:75-84`). A Go allowlist using
`HasSuffix(host,"localhost")` accepts `localhost.attacker.com`. Compare parsed authority tuples, refuse on parse
failure.

**D6 is where the port quietly breaks.** `http.Client` decompresses *only* when it added `Accept-Encoding` itself;
forward the client's header and you get raw gzip. Decide explicitly: strip `Accept-Encoding` outbound (simplest,
keeps bytes opaque and the tail scanner honest) or decompress and drop `content-encoding` like aiohttp. And
`httputil.ReverseProxy` defaults `FlushInterval` to zero and copies `Content-Length` — both wrong here. Write the
loop yourself, flush after every read.

**D7 rests on a false premise about this install.** The only model in `~/.config/opencode/opencode.json:93` is
`upstage/solar-mini-4-5:free` — you route through a free-tier model, so a tier-gate 428/402 is the *likely* path,
not an unobserved one. "Return 502 and revisit" is a decision to be down until you revisit.

**D8 gates on the one path you already know works.** An hourly cycle proves the happy path and nothing about:
refresh during an open SSE stream, a refresh POST that times out after rotation (Q2), quarantine, or the device
flow — your actual 30-day failure. Gate on adversarial scenarios, not a sleep.

**D9 contradicts D2 and buys nothing.** After the daemon rotates once, the frozen fallback holds a spent refresh
token: rolling back yields `refresh_token_reused` and a revoked chain, worse than the daemon just failing. Keeping it
alive also keeps a second refresher in the house (F14), violating D2's premise. A frozen fallback and a sole
refresher are compatible only if the fallback reads the daemon's writes; it reads auth.json, which you will not sync.

## Questions

**Q1 — no, not as scoped.** The disk number is real but misattributed: `~/.hermes` is 239M, of which
`hermes-agent` is 78M and `installs` 44M; `tools/` is 111M of unrelated content. The win is ~122M on a volume with
21G free at 83%. The reliability argument inverts: today the failure is a clear message and an interactive login;
yours is a silent rotation collision, chain revocation, and a quarantine policy nobody has run. Everything clever in
`auth_nous.py` — `x-vercel-mitigated`, `refresh_token_reused` forensics, peer-rotation adopt — is scar tissue from
production incidents (#120602, #20605). **Do it only if you delete the watchdog and accept re-login as recovery.**

**Q2 — Hermes has the same hole, and your plan is worse.** `_refresh_nous_or_quarantine` and
`_NousRuntimeResolve.refresh` (`auth_nous.py:688-702, 1005-1034`) redeem, apply in memory, then persist
"immediately so validation failures cannot drop rotated refresh tokens" — the crash window is the HTTP response
being consumed to the atomic write. Narrow, not closed. `_refresh_access_token` has no timeout-ambiguity handling at
all (`auth_nous.py:625-630`), so a timed-out POST after rotation kills the session for Hermes too. Safer discipline
that a greenfield client can actually adopt, and Hermes cannot: **write-ahead the raw token response.** On
`200`, `fsync` the response body to `nous_token.pending.json` *before* parsing, then apply, then unlink. Startup: if
`pending.json` exists and is newer than the store, adopt it and unlink. Second rule: never re-POST a refresh that
may have already succeeded — on timeout, re-read disk; if it changed, adopt; if not, refuse and surface "session
state unknown, re-login" rather than trying again. That converts an unrecoverable state into a recoverable one and
is the single strongest argument for owning this code.

**Q3 — proxy it, do not serve it.** The catalogue is a 413-entry list churning daily over Cloudflare; a local
snapshot rots in a week and you would debug "why does OpenCode not see the new model" against your own cache. Keep
`/v1/models` in the allowlist and forward — it being public is a *correctness* reason not to cache, not a security
reason to drop it.

**Q4 — the strongest case against is not ToS, it is the recovery path.** `client_id=hermes-cli` is imprinted in
every refresh, so the server cannot distinguish you anyway. What holds is that **the only failure that matters is
revocation, and revocation is only fixable by a human doing a device flow.** Hermes ships that flow with CAPTCHA
handling, "Portal sign-in required" diagnostics and browser-open logic (`auth_device_flow.py:281-300`). A thin
client is acceptable *if and only if* its re-login path matches that and it owns the write-ahead recovery above. A
compatibility note covers nothing.

**Q5 — put the risk in the writer set, not the protocol.** Six months out the break is not SSE or TLS; it is that
three things think they own `auth.json` (the daemon, a leftover cron, a status command someone types) and one hourly
boundary where two of them race. Detail that prevents it: the daemon is the only writer, it proves that at startup
via `auth.json.lock` plus a liveness file the others check, and `/health` is honest **without refreshing** — copy
`get_nous_auth_status_local`'s trick (report `expires_at` and "refresh_token present", never redeem) and delete
every other path to `resolve_nous_runtime_credentials`.

## The risk you did not mention

**The rollback is not a rollback.** D9 keeps Hermes as a safety net for "a flaw we only see at day 30", but the
daemon's first successful rotation spends the refresh token Hermes is holding. From that moment the frozen fallback
is a client with a revoked credential: it cannot help you, and starting it is one of the ways you *cause*
revocation. The freeze gives zero coverage for the only scenario it exists for while adding a live second refresher
to the window where it does damage. The real safety net is D4 plus a destructive test you cannot run without
risking the session (redeem a refresh, kill the process mid-write). The honest framing: *re-login speed is the
reliability feature; the Go rewrite is a consequence of wanting to own it.*
