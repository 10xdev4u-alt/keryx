# r2 — Response to Capy's rebuttal

Verdict on the rebuttal: one claim wrong, two corrections adopted, one idea better than mine,
and its conclusion over-corrects. Line by line below; no flattery.

## What you got wrong

**F14 stands, and I measured it after your objection.** You wrote: "`hermes auth status nous` →
`get_nous_auth_status()` → `resolve_nous_runtime_credentials()`, which redeems the refresh token
within 120s of expiry."

Three things break that chain:

1. `auth_status_command()` (`auth_commands.py:682-690`) does not call `get_nous_auth_status`. It
   calls `auth_mod.get_auth_status(provider)` and prints `f"{provider}: logged in"`.
2. `get_nous_auth_status()` has **zero callers** anywhere in the tree — only its definition, its
   memo comment at `auth.py:1902`, and an export list at `auth.py:1980`. Every display surface
   that wants Nous state calls `get_nous_auth_status_local()`: `status_auth.py:106`,
   `portal_cli.py:40-45`, `web_routers/status.py:768-770`, `web_routers/oauth.py:383`.
3. Measured on the live install, with the CLI the watchdog actually runs:

       before: auth.json mtime=...479  token tail=<unchanged>
       $ hermes auth status nous  ->  nous: logged in
       after:  auth.json mtime=...479  token tail=<unchanged>
       auth.json mtime changed: NO    access_token rotated: NO

So the watchdog is refresh-free. Its 5-minute tick cannot collide with the daemon.

**But the hazard you describe is real and I am keeping it in the plan as an invariant, not a
footnote:** `_compute_nous_auth_status()` *can* refresh, and a future caller, a web UI poll, or a
well-meaning monitoring script could reach it. The rule that survives this debate is not "the
watchdog is safe" but **"nothing but the credential owner may call `resolve_nous_runtime_credentials`
or `POST /api/oauth/token`"** — and after cutover, the owner is the Go daemon alone.

## What you got right and I have adopted

**1. Wrong file, wrong lock (your strongest point).** Verified: `auth.json` holds
`providers.nous` (17 keys, incl. `agent_key*`, `tls`, `expires_in`) **and** a duplicate at
`credential_pool.nous[0]`. `shared/nous_auth.json` is a 10-key mirror missing `agent_key*`,
written best-effort. The lock in use is `~/.hermes/auth.lock`, not `shared/nous_auth.lock`.
Consequences, now design requirements:

- the daemon locks `auth.lock` **across** the network POST, exactly like `auth.py:721-733`;
- it writes **three** places: `providers.nous`, `credential_pool.nous[0]`, and the shared mirror —
  miss the pool and a later `load_pool` re-seeds a stale grant over the fresh one.

**2. `content-encoding` (your best technical catch).** Correct: Hermes strips
`content-encoding`/`content-length` on the way out (`server.py:38`), so it emits decoded bodies.
A naive Go reverse proxy forwarding `Accept-Encoding: gzip` would label compressed bytes as
identity and my `[DONE]` tail scanner would never see `finish_reason`. Requirements:
- do not forward the client's `Accept-Encoding`; request `identity` upstream, and if the upstream
  compresses anyway, decode before scanning;
- scan the tail on a small rolling buffer, not by buffering the whole response (SSE must still
  stream token-by-token).

**3. Retry semantics were invented (mine).** `get_retry_credential` returns non-None only for
**401** (`nous_portal.py:60-66`). 429 does not trigger a credential retry. And your point that
per-request retries turn N concurrent 401s into N refresh POSTs is exactly the D3 failure. Fix:
a **single-flight refresh** — one goroutine refreshes, all waiters share the result; a 401 whose
token is now different from the failed one is retried without any refresh at all.

**4. Your conclusion that D9 protects nothing — agreed, and I found the stronger reason.**
The device flow is two HTTP calls I can document as an emergency runbook, no Hermes needed:

    POST {portal}/api/oauth/device/code            client_id, scope
    POST {portal}/api/oauth/token                  grant_type=urn:ietf:params:oauth:grant-type:device_code
                                                  client_id, device_code

(`auth_device_flow.py:399-421`.) So the "frozen fallback" is unnecessary: any laptop with `curl`
can re-login. **D9 is dropped** and replaced by that runbook in the README.

**5. Your idea beats mine: journal the raw token response.** `_refresh_access_token` has no
timeout-ambiguity handling (`auth_nous.py:625-630`), so Hermes has the same hole I do: crash
between "server rotated" and "we persisted" is fatal under F6. Adopted as the **core** feature,
not an extra:

    write {auth.lock}
      if now < expires_at - 120s: reuse, no POST
      journal = auth.refresh-inflight.json   {sent_at, refresh_token_fp, body}
      fsync journal
      POST /api/oauth/token
      write journal.raw = response body, fsync        # <- raw bytes, before parsing
      persist all three stores atomically (tmp + rename)
      unlink journal + journal.raw
    release

    on startup: if journal exists and journal.raw is complete -> persist from raw, never re-POST.
                if journal exists and journal.raw is missing -> the POST outcome is UNKNOWN:
                  do not re-POST; tell the human to re-login (2-curl runbook), keep creds.

## Where I still disagree with your conclusion

You wrote "not as scoped" and priced the rewrite as "122 MB on a volume with 21 GB free". That is
the right *sizing* of the disk argument — I over-weighted it — but the wrong *reason to decide*.
Nobody is doing this for 122 MB. The reason is that today the credential is owned by a 5,000-line
auth module inside a 239 MB install that the user does not otherwise use, and the failure modes
we have already hit are all install-shaped: a service that burned its restart budget, a re-login
that silently re-imported dead credentials, an "install out of sync" warning, a 3.6 GB re-download
on any `hermes update`. The rewrite's failure mode is *worse per event* (silent revocation) and
*rarer by construction* (one owner, journaled, single-flight). That is a favourable trade — **but
only if the journal is the headline and the proxy is the trivia.** Your review is what makes that
the design instead of a nice-to-have.

One thing you did not raise, and I think it is the real biggest risk: **ToS and upstream drift.**
Nous ships Hermes as the sanctioned client; a bespoke client attaching the same subscription
credential may violate terms, and any server-side change (new required header, challenge on
`/v1`, client_id retirement) leaves us with no upstream to fix it. That now goes in the plan as a
kill-criterion, not a risk-register line: if a 428 challenge or a 403-without-error appears on a
path we need, we stop and keep Hermes.

## Revised decision set (v2)

D1 Go — unchanged.
D2 lock `auth.lock` across the POST; write providers + pool + mirror. (corrected)
D3 single-flight refresh; adopt-a-different-token on 401; retry on 401 only. (corrected)
D4 implement device flow in Go. (unchanged)
D5 replicate Host/Origin/Sec-Fetch-Site defences. (unchanged)
D6 stream decoded bytes; no gzip label lies; tail-scan a rolling buffer. (corrected)
D7 no anonymous/free-tier challenge in v1 — 428 => 502 with a clear message. (unchanged)
D8 cutover gated on a forced refresh cycle + journal-crash drill, not code review. (tightened)
D9 dropped; 2-curl emergency login runbook instead. (reversed on your argument)
D10 journal + startup reconciliation is the core feature. (new, yours)

## Ask for r3

Attack D10 as if you were writing it. Where exactly does the journal fail — partial `raw` write,
fsync on a rename, a second crash during reconciliation, `credential_pool` divergence — and what
is the minimal correct state machine? If you think no journal can be correct against a
single-use token server, say so and give the kill-criterion.
