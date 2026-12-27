# keryx

One binary that owns a Nous Portal credential and serves it to OpenCode as an
OpenAI-compatible endpoint on loopback.

**Status: pre-cutover — M1–M3 merged, most of M4 merged, cutover is human-only.** `login` (device
flow and `--paste`), the crash drills, `serve` (owner lock, journal replay, 1-minute proactive
refresh ticker with a 10-minute window), `status` (text and `--json`), and the sandboxed systemd
user units with disk-only `/health` and the five-minute healthcheck are implemented and tested
against a stub portal. The `watch` screen and the sign-in page are merged as renderers only: the
`keryx watch` subcommand is still a usage stub and `login` does not serve the page yet. Nothing in
this repository touches the live credential: the first real rotation is a human cutover (#18–#20)
with a rollback story, not an accident.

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

## Quick start

```sh
keryx login          # device flow: prints a URL + code, or --paste an answer
keryx serve          # 127.0.0.1:8686 — point OpenCode's baseURL here
keryx status         # what is my state; never redeems
keryx status --json  # the same snapshot for the watchdog and scripts
keryx watch          # not wired yet: the 80x24 renderer exists in internal/ui (exit 4)
```

For a live host, follow [docs/runbook/cutover.md](docs/runbook/cutover.md) rather than starting
`serve` by hand.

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
| [docs/runbook/cutover.md](docs/runbook/cutover.md) | #18–#20: install and verify the units, the cutover gate, the OpenCode swap, rollback, the 24 h overlap |
| [docs/runbook/decommission.md](docs/runbook/decommission.md) | #21: removing Hermes after 30 clean days and proving `keryx login` restores the credential without it |
| [docs/subsystems/credential.md](docs/subsystems/credential.md) | the truth model, linkable by line |
| [docs/subsystems/serve.md](docs/subsystems/serve.md) | boot order, the owner claim, exit codes |
| [docs/subsystems/proxy.md](docs/subsystems/proxy.md) | routes, gating, streaming, the 401 retry and `/health` |
| [docs/subsystems/ui.md](docs/subsystems/ui.md) | `status`, the `watch` and sign-in renderers, `/health` |
| [docs/subsystems/drill.md](docs/subsystems/drill.md) | the stub portal and its lies |
| [CHANGELOG.md](CHANGELOG.md) | notable behaviour changes |
| [AGENTS.md](AGENTS.md) | entry point for coding agents |
| [LESSONS.md](LESSONS.md) | what escaped, and the rule that catches it |

## Safety

The stored `access_token` is the inference bearer. Refresh tokens rotate. `keryx status`, `/health`
and the `watch` renderer never refreshes; there is no web card (`keryx ui`) in the CLI. The
single-writer rule is enforced by a test, not a comment.

## License

MIT.
