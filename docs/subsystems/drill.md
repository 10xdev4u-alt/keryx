# The stub portal

`internal/drill` is a fake Nous Portal. It exists so the crash drills (#10) and the login tests
(#11) can ask "did Keryx post twice?" and get an answer from a counter instead of from a log.

Nothing in production imports it. `internal/guard` fails the build if a non-test file outside
`internal/drill` imports it, because a binary that linked it would carry a second token endpoint.

## What it accepts

`POST /api/oauth/token`, form-encoded, exactly like the real endpoint:

| Part | Value |
|---|---|
| `grant_type` | `refresh_token` |
| `client_id` | `hermes-cli` |
| `x-nous-refresh-token` header | the refresh token |

A body field named `refresh_token` is ignored. The real portal reads the header only, and a stub that
is more forgiving than the portal hides a client bug until the day of the cutover.

A 200 answers the four fields the real portal answers: `access_token`, `refresh_token`, `token_type`,
`expires_in`, `scope`. Every success rotates the refresh token; the previous one is spent.

## The four lies

`SetMode` (or `GET /drill/mode?mode=…` against `stubd`) chooses what the next POST does:

| Mode | Answer | Rotates? |
|---|---|---|
| `rotate` | 200 with a new pair | yes |
| `500` | 500, HTML body | no |
| `428` | 428, `challenge_required` | no |
| `edge403` | 403 with `x-vercel-mitigated` | no |
| `deny403` | 403 with `invalid_grant`, no edge header | no |
| `hang` | nothing, until `Release` or the client gives up | **yes** |

The distinction that matters is the last column. "The portal refused" must leave the token usable, or
the retry is a reuse. "The portal consumed it and then went quiet" must never be retried, which is
the whole reason the journal exists.

A second POST with a spent token answers `refresh_token_reused` and revokes the chain: every later
token fails too. That is the stub's model of the real penalty, and it is what makes the drill's
"exactly one POST" assertion meaningful rather than tidy.

## Reading the state

`GET /drill/state` returns the assertion surface:

```json
{"posts":1,"mode":"rotate","access":"drill-access-2","refresh":"drill-refresh-2","revoked":false}
```

`posts` counts every POST that reached the endpoint, including rejected ones. A drill asserts on this
number, not on a log line.

## Running it out of process

The drill kills a real `keryx` process, so the stub has to outlive it:

```
go run ./internal/drill/stubd -addr 127.0.0.1:8687 -seed-refresh drill-refresh-1
{"access":"drill-access-seed","mode":"rotate","port":"8687","refresh":"drill-refresh-1","url":"http://127.0.0.1:8687"}
```

Seed it with the refresh token that is in the authority under test, or the first POST answers
`invalid_grant` and the drill proves nothing.
