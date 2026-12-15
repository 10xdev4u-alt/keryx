# Changelog

Notable behaviour changes, generated from squash subjects at tag time. The repository is pre-release;
there is no `v0.1.0` until M1 holds.

## Unreleased — M0

### Added

- The plan, the report, and five rounds of debate, including the four rulings that overturned the
  first position on locking, quota metres, `LESSONS.md`, and the port.
- Three subsystem references (credential, proxy, UI) and six ADRs.
- Issue, task, and ADR templates; a PR template that asks for the verification record.
- A one-owner guard: the token endpoint outside `internal/cred`, a refresh inside a read-only
  surface, and any exec of Hermes all fail the build.
- CI: gofmt, vet, tidy, `-race` tests, four build targets, and the guard job.
- `keryx version` and a CLI that refuses unimplemented subcommands with the milestone that owns them.

### Changed

- Nothing yet; there is no earlier release.

## Releases

None. A tag is not a release: the tag must be an ancestor of `main`, CI green on that commit, assets
attached, and marked Latest.
