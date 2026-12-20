# PLAN — `keryx`: one binary that owns the Nous Portal credential

Status: plan, no code. Four adversarial rounds with a second agent (Capy); every surviving
objection is incorporated below. Facts are measured on this machine or read from the Hermes
source; citations are real.

Working name **`keryx`**, repo `keryx`.
Honest scope: **credential ownership with at-most-once redemption, with an OpenAI-compatible proxy
attached.**

> Terminology correction that runs through the whole document: this account is a **free Hermes
> tier** — `paid_access=false`, `rate_limit_source=free_hermes_agent`, **50 rpm / 2 100 rph /
> 500 k tpm**. It is not a subscription. Every expectation, drill and kill criterion is sized to
> 50 rpm, not to a paid ceiling.

---

## 0. Decision in one screen

| Question | Answer |
|---|---|
| Rewrite or keep Hermes? | Rewrite, for **ownership**, not disk. 239 MB on 21 GB free is 1% — that argument is dead. |
| Language | Go 1.27.3 (installed). Zig 0.17.0 exists; the risk here is HTTP-client/SSE semantics, not TLS. Rust adds ceremony for ~1 600 lines. |
| Runtime shape | One static binary, loopback only, systemd user unit, port **8686**. Hermes keeps 8645 until the swap, so OpenCode's `baseURL` changes exactly once, at cutover. |
| Who may refresh? | Only this process. `status`/`/health` read disk and never redeem. Enforced mechanically. |
| Replaces `hermes auth add nous` | `keryx login` — RFC 8628 device flow, including a no-browser `--paste` path. |
| Hardest requirement | The refresh journal. Refresh tokens are single-use and rotate; a wrong redemption revokes the chain. |
| Cutover gate | Two consecutive forced refreshes with cross-store fingerprint match, on 8686, while Hermes still serves 8645. |
| Rollback | No live rollback after the first rotation. The safety net is `login`, not the old install. |

---

## 1. Scope and compatibility contract

Replaced (the only Hermes commands this machine uses):

1. `hermes proxy start` — OpenAI-compatible endpoint on `127.0.0.1:8645/v1`
2. `hermes auth add nous` — monthly device-code re-login
3. `hermes auth status nous` — the watchdog's liveness check (replaced by refresh-free `status`)

Not replaced: agent, gateway, TUI gateway, cron, skills, tool gateway, xAI adapter, anonymous/guest
tokens, a credential pool beyond the existing row, web dashboard.

Each row below is a test, not a claim:

| Behaviour | Hermes source | Requirement |
|---|---|---|
| Allowed paths | `nous_portal.py:30` | `{/chat/completions, /completions, /embeddings, /models}`; else 404, no upstream contact |
| Response headers | `server.py:33-38` | strip hop-by-hop, `authorization`, **`content-encoding`, `content-length`** (aiohttp decodes, so Hermes emits decoded, re-framed bodies) |
| Redirects | `server.py:144` | never followed; a 3xx reaches the client |
| Timeouts | `server.py:139` | connect 15 s, read 300 s, **no total**; a 30 s client timeout kills long-reasoning models |
| SSE `[DONE]` shim | `sse_done.py:44-58` | after clean EOF only: append one frame iff terminal `finish_reason` or `lastOne in (true,1,"true")`, **and** no `[DONE]`, no error event, no malformed event, no interruption |
| Retry | `nous_portal.py:60-66` | **401 only**, with one forced refresh; 429 and others pass through untouched |
| Terminal classification | `auth_nous.py:653-686` | terminal ⟺ `invalid_grant` / `invalid_token` / `refresh_token_reused`; a 401/403 **without** `x-vercel-mitigated` is coerced to terminal `invalid_grant` |
| Request gating | `server.py:56-121` | see §6 — authority tuples, Origin equality, `Sec-Fetch-Site` |

---

## 2. Evidence base

- Stored `access_token` **is** the inference bearer. Raw curl, no Hermes process:
  `POST https://inference-api.nousresearch.com/v1/chat/completions` → 200 `DIRECT OK`.
  `agent_key` is a local mirror of the same JWT (`auth_nous.py:305-322`). No mint endpoint.
- JWT: `iss=https://portal.nousresearch.com`, `aud=hermes-cli:hermes-cli`, `sub=nas_user:…`,
  `scope=inference:invoke`, `oauth_contract_version=1`, `nous_client=hermes-agent`,
  `product_id=nous-hermes-agent`, `paid_access=false`,
  `rate_limit_source=free_hermes_agent`, 50 rpm / 2 100 rph / 500 k tpm / 6 M tph.
  Stored `expires_at` equals JWT `exp` exactly (delta 0 s). Access tokens live 1 h.
- Refresh: `POST {portal}/api/oauth/token`, header **`x-nous-refresh-token: <rt>`**, form
  `grant_type=refresh_token&client_id=hermes-cli` (`auth_nous.py:626-631`). Single-use, rotating.
- Device flow: `POST {portal}/api/oauth/device/code` (form `client_id`, optional `scope`) →
  `device_code, user_code, verification_uri, verification_uri_complete, expires_in, interval`.
  Poll `POST {portal}/api/oauth/token` with
  `grant_type=urn:ietf:params:oauth:grant-type:device_code, client_id, device_code`
  (`auth_device_flow.py:414-421`, `auth_constants.py:73`). `authorization_pending` sleeps,
  `slow_down` adds 1 s, other errors honour `Retry-After` with a cap.
- Store: `~/.hermes/auth.json` authoritative — `providers.nous` (17 keys) plus a duplicate row at
  `credential_pool.nous[0]`. Lock is `fcntl.flock(LOCK_EX|LOCK_NB)` on `auth.lock` (`auth_path.with_suffix(".lock")`)
  (`auth.py:593-596, 721-733`), held **across** the POST (`auth.py:848-862`).
  `shared/nous_auth.json` is a best-effort, failure-swallowing mirror (`auth_nous.py:452-470`).
- `hermes auth status nous` **can redeem a refresh token**: `auth.py:1979-1981` maps `"nous"` to
  the *string* `get_nous_auth_status`, `auth.py:2184-2186` calls it via `globals()`, and
  `auth_nous.py:1060-1068` refreshes inside the 120 s window. Measured: nothing happens 44 min
  before expiry, which is why an early test looked clean. **This path is deleted.**
- The current watchdog probes only the TCP port (`hermes-proxy-watchdog:85-90`) and calls
  `auth status` exclusively after a failed restart (line 107).
- 428 `challenge_required` / `browser-v1` belongs to **anonymous guest** credentials
  (`anon_auth.py:169-170`, `:411-419`, `anon_challenge.py:3`). This is a named `nas_user:` free-tier
  account with no `anon_` prefix, and `auth_nous.py` never calls `/api/anonymous/token`. That path
  is not reachable from the flows we run; `is_anonymous_request` (`anon_auth.py:180`) keys off an
  `account_tier` claim, so anonymous *error copy* can still appear — cosmetic only.
- `GET /v1/models` is public and churns daily. Forward it; never cache it.
- 401 is the only status that triggers a credential retry; concurrent 401s must yield one refresh.

---

## 3. Architecture

```
cmd/keryx/main.go          flags, subcommands, exit codes
internal/cred/
    store.go                   parse auth.json, providers.nous, pool; epoch; atomic writes
    refresh.go                 single-flight refresh + journal state machine
    login.go                   device flow + --paste
    status.go                  refresh-free snapshot
internal/proxy/
    server.go                  routes, gating, forward loop, flush-per-chunk
    headers.go                 request/response policy, allowed paths
    sse.go                     bounded rolling-tail [DONE] shim
internal/portal/client.go      portal + inference clients, classification table, deadlines
internal/drill/stub.go         stub portal (test-only; the guard fails a non-test import)
internal/drill/stubd/main.go   the stub as a process, for the shell drills
```

Rules that keep it small: no interfaces with one implementation, no config file, no cache layer, no
metrics, no web UI, no `doctor` subcommand (checks fold into `status --json`).

Budget honestly: `login` alone is 250-350 lines with recovery, `refresh`+journal ~300,
proxy+gating ~350, tests ~800. **~1 600 lines of code, ~800 of tests.** A week of hands-on work is
optimistic; call it 7-10 focused days.

Process model: `serve` is the default subcommand. Owner lock held for process lifetime; a second
`serve` exits 3 with a clear message.

---

## 4. Credential model — the product

### 4.1 Files

- **Authority**: `~/.hermes/auth.json` → `providers.nous`. Write order: temp file beside target,
  `fsync`, `rename`, `fsync` the directory.
- **Derived (only)**: `credential_pool.nous[0]`, re-seeded **from** `providers.nous`, repaired on
  every start. Never create `credential_pool` when absent; never add a section Hermes did not write.
- **Dropped: the shared mirror.** Its only consumer is `hermes auth add`'s import, and that import
  **redeems** what it reads (`auth_nous.py:591-620`). Writing it would mean maintaining a second
  credential copy whose one reader is a competing refresher — the exact thing this design exists to
  prevent. The mirror is left stale; the README says never read it.
- **Journal**: `<state-dir>/refresh-inflight.json`, default `~/.local/state/keryx/`,
  deliberately outside `~/.hermes` (repair paths there may rewrite the tree).
- **Epoch**: `credential_epoch` integer **inside `providers.nous`**, so it is written and restored
  together with the credential it describes; the journal only records the last epoch it saw.
  `auth.json.bak` is the previous **valid** authority, renamed into place before each write — never a
  copy of a file that failed to parse. Restoring `.bak` therefore restores an older epoch, and the
  guard refuses the POST. Test: restore `.bak` → `epoch_regressed`.

### 4.2 Locks

1. `owner.lock` — `O_EXCL`, process lifetime, non-blocking. Exit 3 if held.
2. `auth.lock` — `syscall.Flock(LOCK_EX|LOCK_NB)` on `~/.hermes/auth.lock`, the same file
   Hermes uses, held **across** the refresh POST. `flock` and `fcntl(F_SETLK)` do not interoperate
   on Linux, so the wrong call excludes nothing. Bounded retry (~10 s), then **fail closed**: exit 5
   on the mutate path; the serve path keeps serving the cached token and never degrades on a lock.
3. **Distinct types.** `auth.lock` gets its own type with no `held=false` return — magpie keeps two
   packages for exactly this reason (`filelock` proceeds after 10 s, `claudelock` returns `ErrHeld`).
   The handle is unexported and only reachable inside `internal/cred`, so no caller outside the
   package can hold one: the type system enforces the rule that a text scan would only check.
4. **Exclusion proof at boot.** `flock` on NFS without `lockd` can succeed while excluding nothing.
   At startup: take `auth.lock`, then require a second exclusive lock from a second descriptor to
   be refused, and exit 4 ("this filesystem does not provide working `flock`") if it is not. The
   filesystem is checked to be the one that matters by deriving both paths from the authority, and
   the descriptor is checked to still be the inode on disk. Once per boot, ~1 ms.

### 4.3 Refresh state machine

```
journal: ONE file, phase field, tmp+fsync+rename per transition, dir fsync after each

refresh(why):                     # why = "ticker" | "401"; --force exists for the drill only
  rt_fp_seen = fp(refresh token read when this refresh was requested)
  lock auth.lock, fail closed     # contention -> exit 5 on mutate path, never POST
  re-read providers.nous          # the file is the coordination point; never cache rt
  if disk_rt_fp != rt_fp_seen  -> adopt peer's rotation; retry request; return
  if why=="ticker" && exp-now > 10m -> return               # schedule moved, nothing stale
                                                            # (jitter dropped: one owner, no herd)
  if why=="401" && exp-now > 120s && disk_access_fp != failed_access_fp
                               -> retry with disk token; return
  if epoch < high-water        -> refuse, runbook, NEVER POST # snapshot/backup restore
  if epoch < journal.epoch     -> refuse, runbook, NEVER POST # same, journal witness
  journal{phase:"sent", epoch, sent_at, rt_fp}
  POST  connect 10s, overall 75s, no redirects
  200             -> journal{phase:"answered", status:200, body}   # durable BEFORE parsing
                     apply: agent_key=access_token, expires_at=jwt.exp, scope check
                     epoch+=1, write authority (tmp/fsync/rename/dirfsync)
                     reseed existing pool row (best effort), unlink journal, dir fsync
  timeout/75s     -> leave "sent": UNKNOWN. Serve on-disk token if unexpired, else 503. NEVER re-POST.
  non-2xx         -> journal{phase:"answered", status, body}; classify:
                     terminal  -> quarantine, surface re-login (keep state for forensics)
                     retryable -> backoff in-process, keep credentials, unlink journal

boot:
  take owner.lock, auth.lock
  phase=="answered" -> replay; 200 persists, non-200 classifies; unlink
  stale journal (other credential, or disk epoch past it) -> discard, never POST
  phase=="sent"     -> UNKNOWN: unexpired token serves, else 503 + runbook; never POST
  epoch absent, new refresh fingerprint -> a re-login: the first apply replaces the witness
  always            -> repair existing pool row from providers; verify epoch monotonic
```

Why the total deadline is safe: the journal is durable **before** the POST. A timeout is therefore a
clean `unknown`, never a lost rotation. Without one, a portal that accepts and stalls holds the
exclusive auth lock forever, every subsequent 401 queues, the watchdog fires, and the human
performs the one action that turns a transient into a revocation.

Invariants, one test each:

- no POST while a journal exists;
- authority durable before any derived copy;
- one `answered` reaches `providers.nous` at most once;
- a non-200 body can never become a credential;
- exactly one POST per refresh, under 50 concurrent 401s.

### 4.4 Single flight

One guard for the process. Ten concurrent 401s produce one refresh; the rest adopt and retry. A 401
whose current token fingerprint differs from the failed one retries with **no** refresh.

### 4.5 What cannot be made correct

After `recv()` the only copy of the rotated token is in memory; a crash before the durable journal
write is unreachable. The journal shrinks "always fatal" to
`P(crash in [recv, journal durable])`. The README says that in one sentence. No document claims
correctness.

---

## 5. HTTP contract

```
POST/GET /v1/{chat/completions,completions,embeddings,models}
GET      /health            disk state only — no network, no refresh
*                           -> 404 JSON, no upstream contact
```

- Bind `127.0.0.1:8686`. `--addr` defaults to loopback; any non-loopback value is a startup error
  (wildcard binds are refused in v1).
- Request body in memory, hard cap 10 MB, `413` beyond.
- Forward: client headers minus hop-by-hop, `authorization`, and the client's `Accept-Encoding`;
  send `Accept-Encoding: identity`. If the upstream compresses anyway, decode before scanning.
- Response: filtered status/headers, then a **write loop that flushes after every read**. No
  `httputil.ReverseProxy` — its `FlushInterval: 0` and `Content-Length` copying are both wrong.
- Tail scan: bounded rolling buffer while forwarding; on clean EOF, apply the §1 shim condition.
  O(1) memory on arbitrarily long streams.
- Upstream client: connect 10 s, **no read deadline**, no redirects, bounded idle-conn pool.
- 401 → single refresh → retry once. Everything else passes through.
- `/health` = `{ok, portal_base_url, drill, has_access_token, access_expires_at,
  has_refresh_token, scope_ok, epoch, journal_phase}` read from disk. No probe: it would be slowest
  exactly when things are bad and could not distinguish "portal down" from "DNS broken".

---

## 6. Security model

1. Host allowlist on the parsed `(host, port)` tuple: `localhost`, `127.0.0.1`, `::1`, with the
   bound port; default absent port to 80; lower-case, strip trailing dot, compress IPv6; refuse on
   parse failure or on `@ / \ ? # space tab`. Never `HasSuffix`.
2. `Origin`, when present, must parse to the **same authority as `Host`** and use `http`; else
   `origin_not_allowed` (`server.py:100-121`). Rejecting every Origin breaks browser tooling for
   no gain.
3. `Sec-Fetch-Site`, when present, must be `none` or `same-origin`; absent is allowed (curl, SDKs).
4. No bodies in logs, ever. Errors log method, path, status, byte counts. Client `authorization` is
   discarded unlogged.
5. `--portal` is allowlisted to `https` or loopback and refused without `--drill`. **`--drill`
   itself is refused unless `--state-dir` resolves outside `~/.hermes`** — otherwise a stub run
   replaces the live credential with a stub-issued one.
6. systemd: `NoNewPrivileges`, `PrivateTmp`, `ProtectSystem=strict`,
   **`ReadWritePaths=%h/.hermes %h/.local/state/keryx`** (directory, not file — a temp file
   beside `auth.json` then `rename` needs write on the directory, or every refresh is `EROFS`),
   `RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX`.

---

## 7. CLI, exit codes, unit

```
keryx [serve] [--addr 127.0.0.1:8686]
keryx login [--no-browser] [--paste] [--timeout 15m]
keryx status [--json]               # disk-only; never redeems
keryx version
```

- Exit `0` ok; `2` credentials absent or terminally quarantined; `3` already running; `4` misuse
  (non-loopback bind, drill without a safe state dir, no working `flock`); `5` lock contended or
  refresh in flight in another process — **restartable**, not a human page. `keryx status` is
  read-only and takes no lock: it exits `0` for `ok`/`expiring`, `2` for every state a human must
  look at (absent, `unknown`, `quarantined`, `regressed`, `challenge`), and `4` for misuse. Transient
  upstream trouble never exits — it serves 503 and retries in-process.
- Unit: `Restart=on-failure`, `RestartSec=5`, `RestartPreventExitStatus=2`. Exit 2 must not burn the
  restart budget and leave OpenCode on a closed port forever; the watchdog handles notification.
  Exit 5 must restart: another owner is refreshing, and it will be finished in seconds.
- `login` opens a browser when a graphical session exists, otherwise prints
  `verification_uri_complete`; `--paste` accepts a pasted callback/code and is **mandatory in v1** —
  it is the only recovery with no browser.

---

## 8. Failure taxonomy, and the 2am runbook

| State | Meaning | Action |
|---|---|---|
| `ok` | token valid, epoch monotonic | none |
| `expiring` | `exp - now < 10m` | none; refresh is scheduled |
| `unknown` | journal `sent`, no answer | **serve on the unexpired token and wait**; re-login now is the wrong move and can revoke a chain that would heal. Re-login only after `access_expires_at` passes |
| `quarantined` | terminal code from the portal | re-login; keep the old state for forensics |
| `epoch_regressed` | store older than journal epoch (snapshot restore) | refuse to POST; re-login |
| `challenge` (428) | portal wants a browser challenge on a path we need | stop — kill criterion |

`status` reports the **journal phase**, not just the expiry: after `phase=="sent"` the state is
`unknown` even while the on-disk token is unexpired, and `unknown` always outranks `expiring`. A
status surface that only prints `expires_at` tells the operator the opposite of the truth at exactly
the moment the runbook's first question is "what is my state".

Runbook, no Hermes required:

```bash
# 0. what is my state, and is this a drill?
keryx status --json          # read state, reason, journal_phase, access_expires_at
# 1. who else could redeem a token? (the invariant this design rests on)
grep -rn 'oauth/token' ~/.local/bin ~/.config/systemd/user
ss -ltnp 'sport = :8645 or sport = :8686'
# 2. device code
curl -sS -X POST https://portal.nousresearch.com/api/oauth/device/code \
     -d client_id=hermes-cli -d scope=inference:invoke
# 3. approve in a browser, then poll every `interval` seconds
curl -sS -X POST https://portal.nousresearch.com/api/oauth/token \
     -d grant_type=urn:ietf:params:oauth:grant-type:device_code \
     -d client_id=hermes-cli -d device_code=<device_code>
# 4. store it without a browser
keryx login --paste
```

The watchdog's "run `nous-relogin`" text must change in the same commit that removes the script, or
the first instruction a human reads is dead.

---

## 9. Drills and tests — falsifiable or it does not count

Unit/table: header filtering, host canonicalisation, Origin equality, allowed paths, classification
table (`x-vercel-mitigated` present/absent, error key absent), SSE tail scanner (terminal,
`lastOne` variants, error event, malformed event, split mid-frame, already terminated), single
flight, bounded memory.

**Stub portal** (`--drill`): rotates on success; `refresh_token_reused` + revoked flag on reuse; can
hang **after** rotating; answers 500/403/428 on demand; counts POSTs.

**Positive control (without it every drill passes vacuously):** one happy path through the stub ⇒
exactly one POST, epoch incremented, journal unlinked, stores updated, and a **second** refresh that
redeems the token the first one wrote. Assert "the frame was appended to a stream that lacked it",
not "the stream completed".

**Four SIGKILL points**, each asserting a fresh process either serves or reports `unknown` and never
re-POSTs: before `connect()`; after journal `sent`; after journal `answered`, before the store
write; mid-write (temp present, rename not done).

**Race**: `go test -race`, 50 concurrent requests with a forced refresh.

**Value assertions, not key assertions** (P2): `agent_key == access_token`, `expires_at == jwt.exp`,
`scope` contains `inference:invoke`, `tls` present, `active_provider == "nous"`, pool row
fingerprint equal. All 17 keys can be present and the store still unusable.

**Budget**: 8 760 refreshes/year, one manual login baseline. `unknown` must stay ≤0.14 % per
refresh, i.e. **≤2 forced logins/year**, in the logs. Above that, the design is wrong, not the
network.

**Real-portal gate, on 8686, while Hermes still serves 8645**: two consecutive forced refreshes
(the second redeems what the first wrote) with hashed fingerprint match across `providers.nous`,
`credential_pool.nous[0]`; one completion on the rotated token; one SSE stream crossing a refresh,
sized to 50 rpm.

---

## 10. Cutover

1. Build; run on **8686** with a throwaway OpenCode profile. **The trial is the commit point**: the
   first refresh spends the token Hermes holds, so "rollback before the first rotation" is true for
   <60 min only — either bound the trial to <50 min on a fresh token, or accept step 1 as the
   decision.
2. Run the real-portal gate here, not after the swap. Step 2 is then only a port change.
3. Stop `hermes-proxy.service`; start `keryx` on 8686; point OpenCode at 8686 and confirm a
   real completion. The config edit and the daemon start are one step, with Hermes already down.
4. Replace the watchdog with a 5-minute timer on `keryx status --json` + `/health`. Keep the
   existing `ss`-based watchdog for **24 h past the swap** — a wrong `/health` must not disable the
   thing that restarts you.
5. Keep Hermes on disk for one 30-day cycle with its unit **disabled**: a re-login reference, not a
   fallback client. After the first rotation its refresh token is spent; starting it is one way to
   cause revocation.
6. Decommission at day 30: unit, launcher PATH line, `~/.hermes` (239 MB), stale watchdog paths.

Rollback: before the first rotation, safe. After it, none — the real rollback is `keryx login`.

---

## 11. Kill criteria

Stop and keep Hermes if:

1. Any path re-POSTs a refresh whose outcome is unknown. The journal is not working.
2. Any divergence from the `auth_nous.py:653-686` classification. Both directions are dangerous.
3. A 428, a `403` with no `error` and no `x-vercel-mitigated`, or an unsuppliable required header
   appears on a path we need.
4. `oauth_contract_version` moves past `1`, or `client_id=hermes-cli` stops being accepted.
5. A raw curl to `/v1/models` with the direct token fails where the proxy succeeds (upstream change
   first, proxy second).
6. Two forced logins in the first month that the taxonomy cannot explain.

---

## 12. Phases

| Phase | Deliverable | Verifiable end state | Est. |
|---|---|---|---|
| P0 | Repo created at a decided path; stub portal, tables, SSE/header/classification tests | `go test ./...` green; stub rotates and rejects reuse | 1 d |
| P1 | `cred/` store, journal, single-flight, **and a serve skeleton with a test entry point** | positive control + four SIGKILL drills pass; no POST on boot with `sent` | 2-3 d |
| P2 | `login` including `--paste` | **stub-only**; value assertions from §9; no real grant minted (a real device grant may retire the live one) | 1-2 d |
| P3 | `proxy/` streaming, gating, 401 retry | real completion on 8686 while Hermes serves 8645; shim-appended frame asserted; gating tests; race test | 2 d |
| P4 | Unit, `/health`, watchdog replacement, **real-portal gate on 8686** | two forced rotations with fingerprint match, live SSE across refresh, then 200 on 8686 | 1-2 d |
| P5 | 30-day coexistence, decommission | `login` survives one real expiry; `~/.hermes` removed | calendar only |

---

## 13. Open decisions

1. **Repo path** (blocks P0). `/tmp` is tmpfs here — wiped on reboot. Recommended and now taken:
   `~/src/keryx`, backed by a private GitHub repo.
2. **Keep Hermes 30 days or delete at cutover?** 239 MB vs the ability to read its source when the
   portal changes.
3. **`--paste` format**: accept a pasted `user_code` callback URL, a token JSON blob, or both?
   (Both is ~20 lines.)

---

## 14. Why this beats keeping Hermes

Not speed, not size. One process owns one file and is the only thing permitted to redeem a
single-use token; every transition that can destroy the session is journaled or refused loudly.
Hermes cannot offer that: its refresh has no ambiguity handling (`auth_nous.py:625-630`), and its
status surface can redeem a token by accident (`auth.py:1979-1981, 2184-2186`). The proxy is the
easy part. The ownership is the product.
