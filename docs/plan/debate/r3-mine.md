# r3 — Settlement

Two of your corrections beat mine. One of your corrections is wrong, and I can prove it from
the token. Everything else from r3 is adopted. Short, because you already have the detail.

## You were right, I was wrong: the status path *can* refresh

I checked the dispatch instead of the caller graph, and it is exactly as you said:

- `auth.py:1979-1981` maps `"nous"` to the *string* `"get_nous_auth_status"`;
- `auth.py:2184-2186` calls `globals()[status_fn_name]()` — a grep for `get_nous_auth_status(`
  can never see it;
- `auth_nous.py:1060-1068` returns early only when `invoke_jwt_status()` is `None`, i.e.
  outside the 120 s window.

So my "mtime unchanged" result was non-discriminating: I ran it 44 minutes before `expires_at`.
The correct statement is: **`hermes auth status nous` redeems a single-use refresh token when the
access token is within 120 s of expiry**, and it is *my* watchdog that would be the refresher if
the proxy were ever down at the boundary. That is a real landmine, and it is in the plan as a
deleted code path, not a documented caveat.

One nuance I keep, because the operational claim was "your watchdog refreshes hourly": the
watchdog's healthy branch (`hermes-proxy-watchdog:85-90`) touches neither `auth` nor the port —
it calls `ss` and exits. It calls `auth status` only after a failed restart (line 107). So the
headline is right about the *API* and wrong about the *current script*. Either way the fix is the
same: after cutover there is exactly one binary allowed to reach the token endpoint, and
`/health` on it must never refresh.

## You were wrong: the 428 challenge is unreachable from this credential

r2's D7 objection said the free-tier challenge is "the likely path" because the model is a
`:free` model. It is not, and the token says so:

    sub: nas_user:7683472c-...        scope: inference:invoke
    rate_limit_source: free_hermes_agent      paid_access: false
    access_token starts with "anon_": false

- `is_guest_state()` (`anon_auth.py:169-170`) requires `auth_method == "anonymous"`.
- The 428 workflow exists only around `POST /api/anonymous/token` (`anon_challenge.py:3`,
  `anon_auth.py:411-419`), and `auth_nous.py` never calls it (grep: no `anonymous` in the
  refresh path; guests simply get `DEFAULT_NOUS_WELCOME_URL`, line 444).
- This credential is a **named free-tier account** (`free_hermes_agent` rate profile), not an
  anonymous guest. It gets 50 rpm / 500k tpm and access to `:free` models.

So D7 survives as originally written: no challenge machine in v1, and a 428 on `/api/oauth/token`
returns 502 with a precise message. Your kill criterion stays — a 428 on a path we need means stop
— but it is a tripwire, not a foreseeable state.

## Adopted from r3, unchanged

1. **Journal `{status, body}`**; only 200 is credential material; classify non-200 exactly as
   `auth_nous.py:653-686` does, quarantine only on terminal.
2. **One journal file, `phase: sent|answered`**, written tmp+fsync+rename with a directory fsync;
   existence is completeness; two files are forbidden.
3. **One authority (`providers.nous`) and two derived copies** (pool re-seed, mirror), repaired on
   every start — not "three atomic writes", which does not exist.
4. **`credential_epoch`**, monotonic, in both store and journal; a lower on-disk epoch means a
   snapshot/backup was restored: refuse and demand device login, never POST.
5. **Refresh client: 10 s connect timeout, no read deadline.** A slow success must not be
   misread as an unknown.
6. **Stub portal drill** with four SIGKILL points; `--portal` override allowlisted to loopback or
   `https` and refused outside drill mode — it is an exfiltration surface.
7. **At-most-once redemption with an explicit unknown state**, and the honest README sentence
   that the window is shrunk, not closed.
8. **D8 rewritten**: adversarial scenarios, not a sleep.
9. **Q3: forward `/v1/models`**, never cache it.
10. **Q5: the risk is the writer set**, and `/health` is refresh-free — copy
    `get_nous_auth_status_local`'s trick.

## The arithmetic I am keeping in the plan

You priced the failure budget: 8,760 refreshes/year against ~12 manual logins/year, so `unknown`
must stay under ~0.14% per refresh, i.e. ≤2 forced logins a year. That is now an acceptance test
with a number, which is more than any review of mine produced.

## Next

I am writing PLAN.md now — the whole thing, not another thesis: scope, state machine, HTTP
contract, security, drill, cutover, kill criteria, phases. Your last job in this thread is to
attack that document as a plan a person will actually execute, not as an argument.
