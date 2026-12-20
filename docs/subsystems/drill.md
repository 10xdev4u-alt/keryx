# The stub portal

`internal/drill` is a fake Nous Portal. It exists so the crash drills (#10), the login tests
(#11) and the served-daemon drill (#54) can ask "did Keryx post twice?" and get an answer from a
counter instead of from a log.

Nothing in production imports it. The guard parses every non-test file outside `internal/drill` and
fails the build if one imports it, because a binary that linked it would carry a second token
endpoint.

The stub imports `internal/cred` for `Fingerprint`, so a test inside `package cred` cannot import it:
Go refuses the test binary for an import cycle. Tests in `package cred` therefore drive the real
refresher and the real device flow against their own small `httptest` portal
(`refresh_test.go`, `device_test.go`); this stub is for tests outside it, such as `cmd/keryx`.

## What it accepts

`POST /api/oauth/token`, form-encoded, exactly like the real endpoint:

| Part | Value |
|---|---|
| `grant_type` | `refresh_token` |
| `client_id` | `hermes-cli` |
| `x-nous-refresh-token` header | the refresh token |

A body field named `refresh_token` is ignored. The real portal reads the header only, and a stub that
is more forgiving than the portal hides a client bug until the day of the cutover.

A 200 answers the five fields the real portal answers: `access_token`, `refresh_token`, `token_type`,
`expires_in`, `scope`. Every success rotates the refresh token; the previous one is spent.

## The device flow

`POST /api/oauth/device/code` answers the RFC 8628 fields with `interval: 1`, so a test does not wait a
minute for its first poll. `POST /api/oauth/token` then accepts
`grant_type=urn:ietf:params:oauth:grant-type:device_code&client_id&device_code`:

| Switch | Effect |
|---|---|
| `SetDevicePending(n)` | the next `n` polls answer `authorization_pending`; the default is 1, so every login test spends time in the state a real approval sits in |
| `SetDeviceDenied(true)` | every poll answers `access_denied` |
| an unknown `device_code` | `invalid_grant`, the code an expired device code gets |

The grant advances the chain and answers the same five fields a refresh does. It does not go through
`SetMode`: the modes are about a token that is being redeemed, and a login redeems nothing. It skips
the authority's current token as well as the spent ones, because a login replaces the chain instead of
spending it, and it clears a `revoked` flag: a device grant is a new chain, while a replayed token
from the old one still reports reuse. Device polls count in `posts` because they reach the token
endpoint, so a login test asserts on two.

## The five lies

`SetMode` (or `GET /drill/mode?mode=…` against `stubd`) chooses what the next POST does:

| Mode | Answer | Rotates? |
|---|---|---|
| `rotate` | 200 with a new pair | yes |
| `500` | 500, HTML body | no |
| `500after` | 500, HTML body, *after* spending the token | **yes** |
| `428` | 428, `challenge_required` | no (`ErrChallenge`, kill criterion; answered journal kept as CHALLENGE) |
| `edge403` | 403 with `x-vercel-mitigated` | no |
| `deny403` | 403 with `invalid_grant`, no edge header | no |
| `hang` | nothing, until `Release` or the client gives up | **yes** |

The distinction that matters is the last column. "The portal refused" must leave the token usable, or
the retry is a reuse. "The portal consumed it and then went quiet" must never be retried, which is
the whole reason the journal exists. `500after` is the case a proxy in front of the portal produces
and the one `refresh.go` names when it says "retryable" is a bet: a 5xx that arrives after the grant
was spent.

**Both `500` and `500after` keep their answered journal as durable uncertainty.** Keryx cannot tell
from a status alone whether the token was spent, so it classifies endpoint 5xx (and unrecognised
non-2xx) as `ErrRetryable` wrapping `ErrPossiblySpent`, keeps the answered journal, and refuses the
same grant on the next refresh, boot or 401 without another POST (ADR 0010, issue #36). The chain
stays unrevoked (`revoked=false`). `500` arrives before rotation and therefore pays a deliberate
availability cost until the access token expires and a new login replaces the grant (or a peer
rotation changes the token); `500after` is the case where that refusal prevents the retry from
re-POSTing a spent token and revoking the chain. `scripts/drill-e2e.sh` rows R and R2 assert both, and
`cmd/keryx/drill_test.go` drives them in-process. Plain edge-retryable answers and terminal refusals
keep their previous journal rules: edge unlinks, terminal quarantines and unlinks, challenge keeps.

A generated pair skips any name this chain already spent. A drill seeds from the authority under test,
and a seed named like the next pair (`drill-refresh-2` while the stub is at generation 1) would
otherwise come back as its own replacement, so the next refresh would be a reuse.

A second POST with a spent token answers `refresh_token_reused` and revokes the chain: every later
token fails too. That is the stub's model of the real penalty, and it is what makes the drill's
"exactly one POST" assertion meaningful rather than tidy.

`hang` never answers, not even when released: a released handler aborts the connection. An empty
`200 OK` would be a portal answer that a drill records as success. A request in `hang` after a
release, with no re-arm, therefore aborts at once rather than parking; re-arm (`SetMode` or
`/drill/mode?mode=hang`) before a second cycle.

## Inference upstream

For `keryx serve --drill --portal-url <stub>`, the same loopback stub also stands in for the inference
upstream. `GET /v1/models` and `POST /v1/chat/completions`, `/v1/completions` and `/v1/embeddings`
answer only when `Authorization` carries the access token the stub currently holds. Any other bearer
gets `401` with an OpenAI-shaped error, which is what drives the proxy's 401 path into a refresh at the
same stub. Inference requests are counted separately in `upstream` and never increment `posts`; the
stub does not forward them anywhere.

## What it reports

`GET /drill/state` is the assertion surface, and it carries fingerprints rather than tokens: a drill
runs beside a live credential and its output ends up in issues.

```json
{"posts":1,"upstream":0,"mode":"rotate","access_fp":"sha256:…","refresh_fp":"sha256:…","revoked":false}
```

`posts` counts every POST that reached the token endpoint, including rejected ones. `upstream` counts
inference-route requests the stub handled for a known route and method, including the `401`s;
requests rejected as `404` or `405` return before the counter. A drill asserts on these numbers,
not on a log line, but `posts` is not the signal that the rotation happened: the counter moves when the
request is received, before the mode is consulted. A row that must kill after the rotation waits for
`refresh_fp` to change. The fingerprints are `cred.Fingerprint` of the pair the stub holds, so a drill
can compare them with the authority's own fingerprint without decoding anything.

`GET /drill/mode?mode=…` switches mid-run and answers the same JSON; an unknown name is a 400 that
lists the valid ones. `GET /drill/release` unblocks a parked `hang`.

## Running it out of process

The drill kills a real `keryx` process, so the stub has to outlive it:

```
go run ./internal/drill/stubd -addr 127.0.0.1:8687 -seed-from "$DRILL_HOME/.hermes/auth.json"
{"access_fp":"sha256:…","mode":"rotate","port":"8687","refresh_fp":"sha256:…","url":"http://127.0.0.1:8687"}
```

Seed it from the authority under test, or the first POST answers `invalid_grant` and the drill proves
nothing. `-seed-from` reads the file, so the token never appears in `ps`; the startup line carries
fingerprints only. `-addr` must be loopback unless `-allow-remote` says otherwise, because the stub
has no authentication and answers `/drill/mode` to anyone who asks.
