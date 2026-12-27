# Credential subsystem

Source: `internal/cred/`. Plan: [PLAN.md §4](../plan/PLAN.md). This page is the truth model; the plan
is the derivation.

## The three facts that shape everything

1. The stored `access_token` **is** the inference bearer. A direct request with it succeeds with no
   Hermes process running.
2. Refresh tokens are **single-use and rotate**. A wrong redemption returns `refresh_token_reused`
   and revokes the chain. There is no second chance and no server-side undo.
3. The only copy of a rotated token after `recv()` is in memory. A crash before the durable journal
   write is unrecoverable; every other interval is recoverable.

## Files

| Path | Role | Written by |
|---|---|---|
| `~/.hermes/auth.json` → `providers.nous` | **the authority**: access token, refresh token, expiry, scope, `obtained_at`, `expires_in`, `credential_epoch`, `credential_chain` | keryx only, atomically |
| `~/.hermes/auth.json.bak` | previous **valid** authority, renamed into place before each write | keryx, same write |
| `~/.hermes/auth.lock` | the file Hermes also locks (`auth_path.with_suffix(".lock")`, `auth.py:729`); `flock(LOCK_EX)` held across the POST | keryx, Hermes |
| `~/.hermes/auth.json` → `credential_pool.nous[0]` | **derived** duplicate Hermes keeps; keryx currently preserves it untouched and does not re-seed it (only `providers.nous` is written) | Hermes writes it; keryx leaves it |
| `~/.local/state/keryx/refresh-inflight.json` | the journal: `phase: sent \| answered`, epoch, fingerprints, status, body, edge header, `credential_chain` | keryx, atomically |
| `~/.local/state/keryx/credential-epoch` | the last epoch this process applied for one refresh-token chain (fingerprint) and its `credential_chain` marker, out of reach of an `auth.json` restore | keryx, atomically |
| `~/.local/state/keryx/credential-quarantine.json` | a terminal refusal for one refresh-token chain (fingerprint, epoch, closed-set reason, time); refuses POSTs until a new login | keryx, atomically; removed by login |
| `~/.hermes/shared/nous_auth.json` | stale mirror. **Never read, never write.** Its one reader redeems what it reads | nobody |

The journal sits outside `~/.hermes` because Hermes repair paths may rewrite that tree.

## Login chain identity

`providers.nous.credential_chain` is the opaque identity of one login chain. `StoreLogin` mints a
fresh random value on every login and writes it atomically with the tokens; `Refresh` preserves it
through a redeem and through a peer rotation it adopts, so every generation of one login shares a
chain and a new login never does. Hermes's in-place refresh mutates `providers.nous` and keeps the
unknown field; a Hermes re-login rebuilds the entry from its whitelist and drops it. A missing marker
is a legacy or Hermes-relogin file: it still serves, and a 401 for the exact same access token can
still refresh (that rotation mints a chain id), but a changed token with no comparable marker is
`ErrChainUnknown` and is neither adopted nor POSTed. A present but malformed marker is `ErrUnknown`
and the credential is not served. Hermes and keryx never parse token internals to infer a chain.

The 401 path carries a `cred.TokenHandle` (access token plus chain id) from `AccessToken` to
`cred.Refresher.Refresh`. Under `auth.lock`, `Refresh` checks the failed handle's chain against the
authority before resolving a journal, adopting a peer rotation, returning the disk token or
redeeming. A different chain is `ErrChainReplaced` with no token and no POST; a missing marker on
either side with a changed token is `ErrChainUnknown` with the same refusal. That is what stops a
request admitted under login 1 from replaying, or spending a refresh token, under login 2 stored
while it was in flight; a peer rotation of the same chain still matches and still adopts or redeems.

The witness also carries `credential_chain` and must name the authority's chain. An older keryx
login preserves `providers.nous.credential_chain` (it does not know the field) while advancing the
epoch and rewriting the witness for its new refresh token without a chain id, so the authority still
looks same-chain; a later peer rotation of that replacement grant does not touch the witness either.
Fingerprint inequality therefore proves nothing: `verifyChainWitness` refuses with `ErrChainUnknown`
when the authority has a chain id and a witness exists whose chain id is empty or different, with
one validated exception. A current redeem writes `credential_chain` into both the sent and answered
journal before the POST; when the authority write succeeds (epoch+1, with that chain id) but the
witness write fails, the chainless witness sits at the journal's epoch with the same refresh-token
fingerprint and an answered 200 journal carrying the matching chain id. `journalVouchesLegacyRepair`
recognizes exactly that partial-apply shape and lets `resolveJournalLocked` repair the witness to the
authority's chain and retire the journal without another POST (in both `Refresh` and `Replay`).
because the vouch requires the witness and journal fingerprints to equal the authority's, a partial
apply whose 200 answer rotated the refresh token (the authority fingerprint differs from the
witness/journal) is not auto-repaired: `Refresh` and `Replay` return `ErrChainUnknown` with zero
POSTs until a human runs `keryx login`. Older writers do not write `credential_chain` into the
journal, so their chainless witnesses stay refused; ticker, force and 401 refreshes refuse without
POSTing or healing until a login from this build writes both markers. A current login also writes
the chain id into the witness, so the normal upgrade path stamps both files together. `Replay`
demands the same vouch after `refuseRestore` and before resolving any journal, so boot refuses
(serve exits 2) instead of applying a legacy binary's journal onto a chainless witness.

## Atomic writes and the stale-temp sweep

Every write of the authority, its `.bak`, the journal and the witness goes through
`writeFileAtomic`: a temp in the target's directory, fsync, rename, directory fsync. The temp is
named `.keryx-<target-tag>-<pid>-<boot>-<start>-<random>`. The target tag is the first eight bytes of
the SHA-256 of the target's base name, so a sweep for `auth.json` never touches a temp for
`auth.json.bak`, the journal or the witness in the same directory.

Before creating its temp, `writeFileAtomic` sweeps `.keryx-*` temps for the same target whose writer
is provably dead. All writers hold the target's writer lock across create→rename (`auth.json` and its
`.bak` under `WithAuthLock`, and the journal and witness callers already hold it). The name carries a
second guarantee that does not depend on the lock: on Linux the writer identity is the boot id
(`/proc/sys/kernel/random/boot_id`), the PID-namespace inode (`/proc/self/ns/pid`), the time-namespace
inode (`/proc/self/ns/time`, whose offset shifts field 22) and the process start time
(`/proc/<pid>/stat` field 22). A temp is removed only when its writer belongs to a different boot, is
a zombie, names a pid whose current process has a different start time (pid reuse), or has no `/proc`
entry **and** `kill(pid, 0)` answers `ESRCH` (a missing `/proc` entry alone can be `hidepid` or a
missing procfs). The time- and PID-namespace tokens require Linux 5.6+ (`/proc/self/ns/time`); on
older kernels the identity is unusable and every temp is kept. A foreign PID or time namespace, an
unreadable stat, or a name without the full boot+namespace token is unknown and keeps the file. Other Unix platforms fall back to process
existence (`kill(pid, 0)`): a gone pid is dead, while zombies and pid reuse can only delay cleanup,
never delete a live writer's temp. Windows uses the process creation time and keeps a temp it cannot
inspect; platforms with no liveness primitive keep every temp. An unrecognised `.keryx-*` name —
including an older identity-less `.keryx-<random>` temp — has an unknown writer and is kept.

Sweeping is best-effort hygiene: a directory that cannot be listed or a stale temp that cannot be
removed is left alone and never blocks the credential write the sweep preceded.

A kill at `mid-authority-write` still leaves the complete temp at the pause; the sweep is not
recovery and never reads it. The next successful write for that target attempts to remove a temp
whose writer the sweep can prove dead (case 4's boot replay writes `auth.json`, so it sweeps the
killed writer's temp when its own sweep succeeds). A temp whose writer is alive or unproven —
another process mid-write, a foreign PID or time namespace, or an older identity-less name — is never
removed, and a sweep that cannot list the directory or remove an entry is best-effort and leaves the
temp behind. There is therefore no unconditional "no temp left" guarantee. If `boot_id`,
`/proc/self/ns/pid` or `/proc/self/ns/time` cannot be read at write time, the name carries an
unusable identity and its temp is likewise never swept. Pre-existing identity-less debris is removed
by hand once no keryx process is running; `ls ~/.hermes/.keryx-*` lists it (see
[the drill runbook](../runbook/drill.md)).

## State machine (the short form)

```
refresh(why):                          # why = ticker | 401 | force
  lock auth.lock, fail closed          # contention -> exit 5, never POST
  re-read providers.nous
  why=="401" and failed chain != disk chain -> ErrChainReplaced, no token, no POST
  why=="401" and chain marker missing with changed token -> ErrChainUnknown, no POST
  high-water epoch > disk epoch     -> refuse (backup restore), runbook
  witness cannot vouch for authority chain marker (legacy writer) -> ErrChainUnknown, no POST
  quarantine names this grant       -> ErrTerminal, never POST (login clears)
  journal for another chain           -> discard, it describes a session that is gone
  journal sent, same chain, later epoch -> superseded: repair witness, unlink, continue (old POST not retried)
  journal sent, same credential      -> unresolved: never POST (re-login changes the token)
  journal answered 200, same chain, epoch = disk-1 -> already applied: repair witness, unlink, no POST
  journal answered 200, same chain older than disk-1, or unnamed with lower epoch -> history: repair witness, unlink, continue
  journal answered 200, unnamed at current epoch -> apply the answer (epoch+1; authority chain kept)
  journal answered non-200, later epoch -> superseded: repair witness, unlink, continue
  journal answered non-200, same epoch -> classify:
      challenge (428 / challenge_required) -> keep answered journal as CHALLENGE, ErrChallenge
      endpoint 5xx / unrecognised non-2xx -> keep answered journal as durable possibly-spent,
                                              ErrRetryable + ErrPossiblySpent, no POST
      terminal                            -> record quarantine (fingerprint+epoch), unlink, sign-in
      edge retryable (403/428/429 + x-vercel-mitigated) -> unlink, plain ErrRetryable
  disk_rt_fp != rt_fp_seen           -> adopt peer's rotation
  why=="ticker" and >10m left        -> return, nothing stale
  why=="401" and a fresh different access token on the same chain -> retry, no refresh
  journal{sent} durable     -> POST, 10 s connect / 75 s total
  200                       -> journal{answered,200,body,mitigated} durable -> apply -> epoch+=1
  timeout                   -> stay "sent": unknown; serve if unexpired; never re-POST
  non-2xx                   -> classify:
                               endpoint 5xx / unrecognised non-2xx -> keep answered journal as durable
                                 possibly-spent; ErrRetryable + ErrPossiblySpent; no auto-repost
                               edge challenge (403/428/429 + x-vercel-mitigated) -> plain ErrRetryable, no spend,
                                 unlink journal;
                               terminal -> record quarantine (fingerprint+epoch), unlink, sign-in;
                               428 / challenge_required (non-5xx, no edge header) -> keep answered journal,
                               ErrChallenge (kill criterion)
```

Boot replays `answered` and discards it if the authority already carries its epoch — replay is
idempotent, so a crash between the write and the unlink cannot apply a 200 twice. The journal records
the **pre-refresh** refresh-token fingerprint, so after a rotating answer the authority's fingerprint
no longer matches the journal even though the answer was already applied: on the same chain the epoch
supersession is decided before the fingerprint-mismatch discard. Before retiring an already-applied
200 journal (the authority is exactly one epoch ahead) it repairs the witness to the authority's
epoch; a journal the authority has moved further past, or a superseded non-200 rejection (5xx
possibly-spent or a challenge), is history and is retired the same way after the witness repair,
while Refresh continues. A failed repair keeps the journal for a later replay. A `sent` journal is
never re-POSTed; it stops blocking once a re-login or peer rotation replaces its refresh token, or
once the authority's later epoch on the same chain moves past the epoch the POST was made at, which
is why one failed attempt cannot latch refresh forever; that supersession also repairs the witness
before unlinking so a `.bak` from the journal's epoch stays refused. A journal that does not name a
chain-carrying authority's chain never creates a missing witness (that would leave a chainless
witness the next reader rejects); it may only advance an existing witness. An answered
possibly-spent journal follows the same stale/superseded rules and is also never re-POSTed while it
remains (see below). The
derived row is repaired from the authority. `~/.local/state/keryx/credential-epoch` records the last
epoch this process applied: it moves forward within a chain and is replaced when the chain changes,
so a restored `auth.json.bak` is refused even when no journal survives. The witness names the
refresh-token chain it belongs to: a Hermes re-login mints a new token and drops `credential_epoch`,
so its first apply replaces the witness instead of being refused forever, while a pre-keryx `.bak`
that carries the chain's previous token is still refused. The ticker gate is a flat 10 minutes: the
plan's jitter exists to break a herd, and one-owner means there is no herd. One state directory
belongs to one authority; a second authority sharing it has a lower epoch and is refused with the
same restore-shaped `ErrEpochRegressed` by design — the state dir is per daemon, not per user.

A terminal refusal is recorded in `credential-quarantine.json` with the refused refresh-token
fingerprint, epoch, a closed-set reason and a timestamp. `Refresher.Refresh`, `Replay` and
`CheckQuarantine` (used by `serve`'s `AccessToken`) refuse a matching grant with `ErrTerminal`
without POSTing, across restarts; a record for another fingerprint is stale and ignored, and a
restored older authority of the same chain still carries the matching fingerprint. The quarantine
check is unconditional, not gated on access-token expiry: a quarantined grant stops being served
immediately even while its bearer is still valid, because an unexpired token would otherwise let
requests drive the 401 path back to the quarantined grant. `Refresh` and `Replay` check the
quarantine before resolving a journal, so a quarantine for the chain wins over a 200-answered
journal (the two cannot both be true for one grant).

The quarantine does not age out and has no automatic time bound: only a successful login replacing
the chain (or a peer rotation that changes the refresh-token fingerprint) clears it. A terminal
refusal misclassified from an ambiguous answer therefore costs an operator sign-in, the deliberate
trade for never re-POSTing a rejected single-use token; the old grant stays in `auth.json.bak` for
forensics. A failed quarantine write does not unlink the answered journal: the journal remains the
durable record and replay reclassifies and records it later. A successful `StoreLogin` removes the
file; if removal itself fails, `StoreLogin` returns `ErrStoredQuarantined` together with the stored
credential rather than reporting a clean login. An unreadable quarantine is
`ErrQuarantineUnreadable` and refuses refresh, replay and serving rather than guessing. A 5xx or
unrecognised non-2xx answer is not a terminal refusal and is not quarantined; it keeps its answered
journal as durable possibly-spent uncertainty, described next.

## Durable possibly-spent uncertainty (ADR 0010)

A refresh POST can spend the single-use refresh token and then receive an endpoint 5xx or an
unrecognised non-2xx answer (a proxy or HTML error after the portal rotated is the motivating case,
`500after` in the stub). The status alone cannot distinguish "refused before the spend" from "spent,
then the answer failed", and re-POSTing a spent token returns `refresh_token_reused` and revokes the
chain. The choice for issue #36 is durable safety over availability: a possibly-spent non-2xx
answer is answered uncertainty, never auto-reposted for the same grant.

- `terminalOrRetryable` classifies endpoint 5xx and unrecognised non-2xx as `ErrRetryable` wrapping
  `ErrPossiblySpent`. Edge-mitigated 403/428/429 stays plain `ErrRetryable` (the edge spent
  nothing); 428/`challenge_required` stays `ErrChallenge`; terminal stays `ErrTerminal`.
- `redeem` keeps the answered journal when the classification wraps `ErrPossiblySpent`, exactly as
  it does for `ErrChallenge`. Terminal still records quarantine then removes; plain retryable
  (edge and other non-possibly-spent 4xx) still removes.
- `resolveJournalLocked` on an answered non-200 journal keeps the journal and returns the
  classification for `ErrPossiblySpent` with no POST, no removal and no quarantine. `Refresh` and
  `Replay` therefore refuse the same grant while the journal remains. Stale or superseded journals
  keep the existing discard rules: a different refresh-token fingerprint (new login or peer
  rotation) or an authority epoch later than the journal's removes the file, so a new login or a
  peer rotation clears the state naturally. `Refresh` binds the refusal to the judged grant's
  fingerprint (`RejectedFingerprint`).
- The serve ticker's existing `RejectedFingerprint` suppression is now durable across restarts
  because the journal stays on disk: on boot or on its next tick `Refresh` refuses through the
  journal without a POST, the skip is bound to the refresh-token fingerprint, and a changed
  refresh token clears it. The demand-driven 401 path refuses through the same journal with zero
  POSTs; it no longer auto-retries an answered possibly-spent grant. The edge-retryable path remains
  plain retryable.
- Serve boot treats `Replay`'s `ErrPossiblySpent` as nonfatal like `ErrUnknownOutcome`: it logs that
  the on-disk token will be served and nothing re-posts, returns 0, and keeps serving the unexpired
  access token. The answered journal remains on disk. Once the access token is expired,
  `diskCredential.AccessToken` calls `journalForbidsRefresh`, which refuses a matching answered
  possibly-spent journal (same fingerprint, same epoch or no epoch; not stale, superseded or ahead)
  with an error wrapping `ErrUnknownOutcome` and never echoing the answer body. The request gets
  `503 credential_unavailable` instead of inviting a 401 refresh. A journal ahead of the authority
  is still the resolver's `ErrEpochRegressed`; a later authority epoch or a different fingerprint
  lets the expired token through.
- Status reports a matching answered non-200 journal classified `ErrPossiblySpent` as `UNKNOWN`
  with reason `journal_possibly_spent` (exit 2), with action copy that says the last refresh may
  have spent the token, not to retry, that a valid access token still serves, and to run
  `keryx login` after it expires or when ready. The six-state vocabulary and its goldens are
  unchanged; plain edge-retryable answers and stale/superseded journals do not set state.
- The availability cost is deliberate: a possibly-spent answer that arrived before the spend (5xx
  or unrecognised non-2xx) also parks proactive and demand-driven refresh for that grant until the
  access token expires and a human runs
  `keryx login`, or a peer rotates the grant. A new login changes the refresh token and clears the
  stale journal; `keryx login` itself does not touch the journal. [ADR 0010](../adr/0010-possibly-spent-answered-journal.md)
  records the tradeoff and the rejected alternatives.

## The drill seam, and the two commands that drive it

A crash drill has to kill at a named instant, not one a human times. `internal/cred/drill.go` adds one
hook for that:

| `KERYX_DRILL_PAUSE` | Blocks in | Durable when it fires |
|---|---|---|
| `before-sent-journal` | `redeem()`, before the `sent` journal write | nothing |
| `after-sent-journal` | `redeem()`, after `sent`, before the POST | journal `sent` |
| `after-answered-journal` | `redeem()`, after a 200's `answered` journal, before the authority write | journal `answered` |
| `mid-authority-write` | `writeFileAtomic()`, after the temp file's fsync, before the rename; `auth.json` only | `.bak`, the complete temp (swept by the next write for `auth.json` once the killed writer is dead) |

The hook prints one stderr line and blocks until it is killed. It cannot skip a write, reorder one, or
return early, and it is inert unless two things hold: a drill armed it with `EnableDrillSeam(root)`
after its own path checks, and the file about to be written is inside that root. `KERYX_DRILL_PAUSE`
alone does nothing — not in production `serve`, under any `TMPDIR` — so an inherited variable cannot
park a live daemon in `writeFileAtomic` on the real authority. `serve --drill` arms the seam only
after the same sandbox checks pass, with the sandbox root, so a drilled daemon can be paused inside
its throwaway sandbox while production serve never arms it. `drillBlock` is the function it waits in,
and that
name is in the guard's `seamNames`: only a `_test.go` may replace it. `drillRoot` is there too, with
one exception the rule reads from the syntax tree: the free function `EnableDrillSeam`, in
`internal/cred/drill.go`, is the single production place that may assign it, because arming after the
path checks is the whole feature. The rule keys on the file and the receiver as well as the name, so a
method that happens to be called `EnableDrillSeam` is not the setter, and taking the seam's address is
reported too.

Two commands exist for [the runbook](../runbook/drill.md) and refuse to be useful anywhere else. Both
write, so both exit 4 unless `KERYX_STATE_DIR` is a directory of its own under the temp dir and the
authority is inside that directory's parent. That parent is the root, and it comes from the state
directory rather than from `TMPDIR`: `TMPDIR=/` contains every home and every authority, so a root read
from the environment cannot tell a sandbox from the real thing. The authority check is what keeps the
easy mistake — the right state directory and the real `HOME` — from replacing the live credential while
every other check stays green.

- `keryx drill refresh --drill --portal-url <loopback> [--json]` forces one refresh. Without `--drill`
  or a loopback portal it exits 4, and those are the checks between a drill and the real token
  endpoint.
- `keryx drill boot [--json]` runs `Replay()`. It takes no portal because `Replay` never POSTs, which is
  why `validateStore` exists apart from `validate`: boot needs a journal to read and nothing to post
  to. It is still held to the path rule, because replay writes the authority.

Both refuse a journal that is neither the authority's chain nor a legitimate one-rotation-behind
state: a wrong pair of variables, where the resolver would otherwise delete the journal as stale.
The discriminator is the epoch: a journal one rotation behind the authority (`journal epoch + 1 ==
authority epoch`) is the state replay exists for, and is resolved normally. When a usable witness
exists it must name either the authority's chain or the journal's pre-rotation chain; a journal
further behind, ahead, or witnessed to a third chain is refused as a wrong pair. Without a usable
witness the older epoch-behind rule remains, and an unreadable witness is reported by the replay path
as `ErrWitnessUnreadable` rather than guessed here. A journal more than one rotation behind is refused
fail-closed; the single-journal flow cannot normally produce one, because a second rotation replaces
the file and Replay unlinks it first.

Both print fingerprints and an epoch, never a token, because the output goes into a run log. Exit codes
follow [PLAN.md §7](../plan/PLAN.md): 0 done, 2 a human decides (`ErrUnknownOutcome`, `ErrAbsent`, a
terminal refusal), 5 another owner holds the lock or the portal answered without a grant
(`ErrRetryable`, including `ErrPossiblySpent`). Exit 5 does **not** by itself mean the token was
unspent: a `500` before rotation and a `500after` that arrived after the portal rotated both answer
with `ErrRetryable` wrapping `ErrPossiblySpent`. The answered journal is kept as durable uncertainty,
so a second `drill refresh`, `drill boot` or `Replay` refuses the same grant with no POST (exit 5
from the drill, boot 0 for serve); a new login or peer rotation changes the refresh token and makes
the old journal stale, so the new grant refreshes normally. The refused grant's fingerprint travels
as `RejectedFingerprint` for the serve ticker, and status reports `UNKNOWN journal_possibly_spent`
while the journal matches. Terminal refusals are quarantined durably as described above. Rows R and
R2 of the drill script assert this for `500` and `500after`; the code cannot know from a status alone
whether the token was spent, so both pay the same refusal. A journal from a crashed `sent` run is 2,
not 5: the drill cannot see a peer, and a live refresh and a dead one leave the same file.

## Login

`keryx login` is the second writer of the authority, and the only one that can put a credential where
there was none. It never posts a refresh token and never touches the journal. It replaces the witness,
for the repair described below and for no other reason.

**Device flow.** An overridden portal must be reachable on the public internet: the URL check refuses
a loopback spelling it can see, and every dial refuses an address that resolves to loopback, the
unspecified address, a private range, or a link-local one. `127.1`, `0x7f.1` and a hosts entry are the
spellings only the resolver knows; a local portal is what `--drill` is for. Behind an HTTPS proxy the
check sees the proxy's address, which is the connection this process makes — so a login through a
local, private, unspecified or link-local proxy is refused too. Such a proxy has to be unset for an
overridden portal, or replaced by one on a public address; a public proxy is accepted. No hop of a
login is followed: a 307 or 308 keeps the form body, so following one would resend the device code to
a host nobody chose. A `--drill` login reads no proxy at all, because its stub is on this machine and
`http.ProxyFromEnvironment` exempts only the literal `localhost` and loopback addresses — not the
other local spellings the drill accepts.

`POST {portal}/api/oauth/device/code`, form `client_id=hermes-cli&scope=inference:invoke`,
answers `device_code`, `user_code`, `verification_uri`, `verification_uri_complete`, `expires_in`,
`interval`. The poll is `POST /api/oauth/token` with
`grant_type=urn:ietf:params:oauth:grant-type:device_code&client_id&device_code`. `authorization_pending`
waits one interval; `slow_down` adds five seconds, as RFC 8628 requires; a 5xx or a transport failure is
retried with a growing delay, because a device code is consumed only by a successful grant and the retry
spends nothing. `expired_token` and `invalid_grant` exit 2, and `access_denied` exits 2. The interval
has a one-second floor: a portal that asks to be polled in a tight loop is a portal that rate-limits.

**`--paste` sends nothing.** It reads JSON from stdin and accepts two shapes: a whole `auth.json` (the
`providers` key decides which shape it is) or the token object the endpoint answers. Only
`providers.nous` is imported from either: a pasted document's other providers are not carried over,
and the existing file's other providers are preserved. Expiry is `expires_at`, else the access token's own `exp` claim, else
`now+expires_in`; a grant with none of the three is refused, because inventing an expiry is the one
thing a credential store must never do. `expires_in` is accepted as a number or a numeric string
(the portal has sent both) and is always **derived** from the expiry rather than copied beside it: a
paste can carry both fields and disagree, and a file whose two lifetimes disagree is one Hermes's
readers resolve differently. A grant whose `scope` is present and does not include
`inference:invoke` is refused: it would be stored and could not serve. An expiry in the past is
stored, not refused: a valid refresh token renews it on the next tick, and refusing would turn a
clock skew into a second login.

**Store.** Under `auth.lock`, so a login and a refresh cannot interleave. Every successful store
mints a new random `credential_chain` and writes it in the same authority write as the tokens, even
the same-refresh-token witness repair below: a 401 admitted under the old login must not replay
under this one. An existing authority is the next epoch. An absent one is `Create`, and a file that
exists but carries no `providers.nous` — only another provider, say — is `Insert`, which preserves
the other providers and sets `active_provider: nous`, which is what the boot contract reads. Both write epoch 1, or the witness's
next epoch when the witness already names this chain's refresh token: for a matching, continuable
witness the repair continues the counter instead of lowering it and re-admitting this chain's older
snapshots. `Create` makes the directory `0700`. An unreadable one is `ErrUnknown` and is **not**
overwritten, because it is the evidence of what happened. A grant carrying
the refresh token the authority already holds is `ErrLoginRefused` and written nowhere: pasting the
file's own token back would raise the epoch while the chain stayed spent. A pasted **document** whose
`credential_epoch` is older than the authority's is refused too (`ErrEpochRegressed`): that is the
shape of the `.bak` this store keeps, a snapshot whose token the refresh that produced the current one
has already spent, and storing it would make the witness name that spent chain. With no authority to
compare against, the witness is: a stamped document below the witness's epoch for a different chain
is refused the same way, because the daemon already applied a higher one. A document for the chain the
witness names is the repair, not a snapshot. A document with no epoch is a Hermes-era file and is
allowed, because there is nothing to compare. The bare-token shape carries no epoch and is a fresh
grant. A portal that re-issued an unchanged refresh token would hit
this refusal too, and a fresh approval would mint the same token and be refused again: the rule
cannot tell such a portal from a spent file. It cannot be logged into over an existing authority, so
the only path is to move that authority aside and let the login `Create` — at the witness's next
epoch, safe precisely because the token never rotated. `.bak` is the previous authority byte for byte. `agent_key` and `agent_key_expires_at` mirror the access token and
its expiry, because Hermes and OpenCode read the mirror.

**The witness.** A login reads the witness before it writes and replaces it after, both inside the
authority lock.

Read first, because a witness the login cannot parse has to stop it *before* the authority is
durable: the repair it promises is the replacement, and a credential stored without one is refused by
the daemon on the same bytes. That is `ErrUnknownOutcome`, exit 2, nothing written.

Replaced after, because that is the repair path. The witness is keyed on the epoch, so a login over a
restored file — authority at 1, witness at 5 — would otherwise store epoch 2 and be refused forever:
the next refresh compares 2 against 5 and never reaches a check that would let a new chain through.
A login is a deliberate replacement of the credential, so it is the one writer allowed to reset the
witness. When the witness names the chain being stored — its fingerprint is the grant's — and there
is no authority to compare with, the repair continues that witness's epoch instead of restarting at
1: a reset would lower the witness and the same chain's older files would boot again. A different
chain has nothing to continue and starts at 1.

The counter is finite, so its end is refused rather than wrapped. A login that would have to store an
epoch with no room left to advance (a witness, or an existing authority, at `MaxInt64-1` or above) is
`ErrEpochExhausted`,
exit 2, nothing written; a refresh at the last epoch refuses before the POST, because the answer
would carry an epoch that could not be written and posting would spend a single-use token. The same
bound covers a replay journal at that epoch: it is kept as evidence and reported, not applied.

What that replacement does and does not keep: a restore of the file the login replaced is still
refused, because it carries a lower epoch than the new witness. A restore of an *older* snapshot that
carries an epoch above the new chain's is another chain at a higher epoch, and costs one POST — the
same open window this page describes above, and why the runbook says a restored file is spent.

A refresh cannot tell a new chain from a restore, because both arrive at a lower epoch than the
witness; that is exactly why the repair is a login, which knows it is a deliberate replacement, and
not a refresh. The witness is written after the authority, never before: a witness naming a chain the
authority does not carry would refuse the file beside it. If the witness cannot be written, the login
reports `ErrStoredUnwitnessed` and says exactly that. The credential is real and serves; what is
missing is the restore refusal, because a witness that is absent or older than the authority cannot
refuse anything. Running the login again once the directory is writable writes it.

The login and the daemon must resolve the same state directory, or the daemon never sees the witness
the login wrote. One resolver does it (`cred.StateDir`): `KERYX_STATE_DIR`, else
`$XDG_STATE_HOME/keryx`, else `~/.local/state/keryx`. The override is unvalidated by design — that is
how the drill points at a sandbox — so a `KERYX_STATE_DIR` left exported after a drill session sends a
real login's witness into the sandbox.

Nothing in a login prints a token. The URI, the user code, the epoch and the expiry are the whole
transcript, so the output can go into an issue. `--drill` is the only way `--portal-url` may name a
loopback portal, and it is held to the same sandbox rule as the drill commands; without it a
`--portal-url` must be https and not a loopback spelling, enforced by the shared
`cred.ResolvePortalURL`/`cred.ValidatePortalURL` rule that `serve --drill` also uses. The procedure is
[docs/runbook/login.md](../runbook/login.md), and `make login-e2e` is its mechanical form against the
stub.

## Invariants, one test each

- No POST while a journal for the current credential is unresolved.
- The authority is durable before any derived copy.
- One `answered` reaches `providers.nous` at most once.
- A non-200 body can never become a credential.
- Exactly one POST per refresh under 50 concurrent 401s.
- An unparseable store is `unknown` and is **never overwritten**.
- Restoring `.bak` reports `epoch_regressed` and refuses to POST (high-water epoch, not the file).
- A reset after the POST is `unknown`, never "not sent"; only a dial failure clears the record.
- A login over an existing authority is the next epoch, never a reset.
- A login over an unreadable authority is refused and the file is unchanged.
- A grant with no usable expiry, or a scope without `inference:invoke`, is refused.
- A terminal refusal is quarantined across restarts; a restored older authority of the same chain
  and an unreadable quarantine both refuse to POST; a new login clears it.
- A possibly-spent answered 5xx or unrecognised non-2xx journal is durable across restarts: Refresh,
  Replay, the 401 path and the ticker refuse the same grant with zero POSTs; a grant change (new login
  or peer rotation) or a later authority epoch discards the stale journal, and a pre-spend 5xx pays
  the same availability cost as a post-spend one.
- Status reports a matching answered possibly-spent journal as `UNKNOWN journal_possibly_spent` (exit
  2); serve boots on it, serves only the unexpired access token, and returns 503 for an expired token
  with zero POSTs.
- A dead writer's authority temp is swept before the next temp; a live, foreign-namespace, or
  otherwise unprovable writer's temp is never swept; a sweep failure never blocks a write.
- A login replacing the grant between a token read and its 401 causes no retry and zero POSTs,
  fresh or near expiry; a peer rotation of the same chain still adopts and retries; a missing chain
  marker blocks a changed token and heals on a same-token refresh; a legacy login that preserved
  the authority's chain marker but rewrote the witness without a chain id is refused without POST,
  even after a later peer rotation of the replacement grant; a validated partial-apply journal from
  this build repairs the chainless witness and retires the journal without a POST, while a journal
  without the chain field is refused; every rotation preserves the chain id and every `StoreLogin`
  mints a new one and writes it to both authority and witness.

## Failure vocabulary

`terminal` = `invalid_grant`, `invalid_token`, `refresh_token_reused`, or 401/403 without
`x-vercel-mitigated`. Everything else is transient, except a **challenge**: a 428 status or a
`challenge_required` error code on a non-5xx answer is `ErrChallenge`, the plan's kill criterion.
While 5xx is classified retryable before its body is read, and an edge-mitigated 403/428/429 is
classified retryable before its status or body is read (the edge refused before the grant was
touched). Endpoint 5xx and unrecognised non-2xx wrap `ErrPossiblySpent` as well as `ErrRetryable`; the
answered journal is kept as durable possibly-spent uncertainty (status reports it and no later
refresh or replay POSTs again for the same grant) until a new login or peer rotation changes the
refresh token or the authority's later epoch supersedes it. `ErrChallenge` is neither retryable nor a
dead grant: the answered journal is kept as the durable `CHALLENGE` state (status reports it and no
later refresh or replay POSTs again) until a human acts, and boot exits 2 naming the browser
challenge. Terminal refusals are quarantined; plain edge-retryable answers keep no journal.

## What this subsystem must never do

Read the stale mirror. Mint a token from `/api/anonymous/token` (the account is not anonymous and
never will be). Retry a terminal code. Refresh on a status read. Treat a missing file as an empty
credential. Write when the authority does not parse. Treat a reset or timeout as "not sent". Send a
drill refresh to a portal that is not loopback, or from a state directory that is not throwaway.
Replay a 401 under a different login chain, or adopt a changed token whose chain is unknown.
Re-POST a possibly-spent refresh token for the same grant after a 5xx or unrecognised non-2xx answer;
the journal is durable uncertainty until a new login or peer rotation replaces the grant.

## Open window, stated honestly

`recv() → journal{answered} durable` is unclosable without a server-side primitive Nous does not
offer. The journal shrinks "always fatal" to that interval. No document claims otherwise.

A `.bak` written after the first Keryx write carries the epoch of the current chain, so restoring it
is caught with zero POSTs; a `.bak` from before a re-login is another chain and costs one. The
pre-Keryx `.bak` written by that first write holds the chain's previous token and no epoch: the
witness sees a different chain, lets one attempt through, the portal answers `invalid_grant`, and the
witness survives. The runbook therefore says: never restore a `.bak` that predates the first Keryx
write; re-sign-in instead. Closing that last window needs a fact the file does not carry, so it is a
drill item, not a unit test.

Two chain-marker assumptions are worth naming. An older-binary rotation is indistinguishable from
an older-binary login: either can write the witness without a chain id, so after a mixed
downgrade/upgrade any refresh refuses with `ErrChainUnknown` until a login from this build writes
both markers. The refusal is fail-closed; the cost is availability until that login. Second, the
defense assumes a Hermes re-login rebuilds `providers.nous` from its whitelist and drops the unknown
`credential_chain` field (consistent with the credential table above). If a Hermes version preserves
the field on a fresh login, an old 401 could again look same-chain; verify that source before
claiming coexistence across a Hermes login.
