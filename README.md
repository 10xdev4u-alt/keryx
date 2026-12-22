# keryx

One binary that owns a Nous Portal credential and serves it to OpenCode as an
OpenAI-compatible endpoint on loopback.

**Status: M3, proxy complete.** `login` (device flow and `--paste`), the crash drills, and `serve`
are implemented and tested against a stub portal: the daemon binds 8686, owns its state directory,
replays a crashed refresh before the port opens, and serves one credential. The proactive refresh
ticker (#52) is next. Nothing here has touched the live credential yet: the first rotation is a
planned cutover with a rollback story, not an accident.

## Why this exists

Nous Portal refresh tokens are single-use and rotate. A wrong redemption returns
`refresh_token_reused` and revokes the chain. Hermes can redeem from four places — the proxy, the
watchdog, `auth status`, `auth add` — so the credential is not owned, only shared. keryx is one
process, one lock, one journal, and a `status` that cannot redeem by accident.

The proxy is the easy part. Ownership is the product.

## What it is not

- Not a Hermes fork, and not a general provider gateway. Nous Portal only.
- Not a public service. Loopback only; non-loopback binds are a startup error.
- Not a UI project. One status screen, one sign-in page, one text mode.

## Quick start (after M5)

```sh
keryx login          # device flow: prints a URL + code, or --paste an answer
keryx serve          # 127.0.0.1:8686 — point OpenCode's baseURL here
keryx status         # what is my state; never redeems
keryx watch          # one screen, 1 Hz
```

## Documents

| File | What it answers |
|---|---|
| [docs/plan/REPORT.md](docs/plan/REPORT.md) | read this first: decisions, audit, phases |
| [docs/plan/PLAN.md](docs/plan/PLAN.md) | the credential state machine and HTTP contract |
| [docs/plan/UI.md](docs/plan/UI.md) | the three surfaces and their rules |
| [docs/plan/GIT-PLAN.md](docs/plan/GIT-PLAN.md) | branches, commits, labels, milestones, PR flow |
| [docs/runbook/drill.md](docs/runbook/drill.md) | the crash drill: four kills, one control, and what each must leave behind |
| [docs/runbook/login.md](docs/runbook/login.md) | re-login: when, the device flow, and `--paste` with no browser |
| [docs/runbook/unit.md](docs/runbook/unit.md) | systemd user units, `/health` schema, the 5-minute timer and the 24 h watchdog overlap |
| [docs/subsystems/credential.md](docs/subsystems/credential.md) | the truth model, linkable by line |
| [docs/subsystems/serve.md](docs/subsystems/serve.md) | boot order, the owner claim, exit codes |
| [AGENTS.md](AGENTS.md) | entry point for coding agents |
| [LESSONS.md](LESSONS.md) | what escaped, and the rule that catches it |

## Safety

The stored `access_token` is the inference bearer. Refresh tokens rotate. `keryx status`, `/health`,
`watch` and the web card never refresh. The single-writer rule is enforced by a test, not a comment.

## License

MIT.
