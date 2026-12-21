# Subsystem references

Each page explains one subsystem's truth model, its source files, and the rules a change must hold.
They are short on purpose: a reference that duplicates the plan rots faster than the code.

| Subsystem | Page | Source (M1+) |
|---|---|---|
| Credential store, refresh, journal, login | [credential.md](credential.md) | `internal/cred/` |
| Daemon: boot order, owner claim, exit codes | [serve.md](serve.md) | `cmd/keryx/serve.go`, `internal/owner/` |
| HTTP proxy: gating, streaming, retry, shim | [proxy.md](proxy.md) | `internal/proxy/` |
| `status`, `watch`, sign-in page, `/health` | [ui.md](ui.md) | `internal/ui/`, `internal/cred/status.go`, `internal/cred/health.go`, `internal/proxy/health.go` |
| Stub portal for the drills and login tests | [drill.md](drill.md) | `internal/drill/` |

Reviewing a change: read this page, then the linked source. If they disagree, the source wins and
this page is wrong — fix it in the same PR. The full state machine is
[PLAN.md §4](../plan/PLAN.md); the surfaces are [UI.md](../plan/UI.md).
