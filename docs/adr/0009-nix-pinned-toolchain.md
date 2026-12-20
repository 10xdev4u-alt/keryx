# 0009 — Nix pins the toolchain and the release artifact

Status: accepted (2026-12-20). Supersedes nothing. Related: #3.

## Context

Nix 2.36 with flakes is installed on the build machine, and `nixpkgs-unstable` carries Go 1.27.4
(`go.mod` requires 1.27.3). A flake can pin both the compiler and the build inputs for a release
artifact, but it does not replace the fast native CI that runs `gofmt`, `go vet`, `go test ./...`,
`go test -race ./...`, the one-owner guards, and cross-builds on every commit.

The question in #3 was whether the flake earns its keep once measured: build time, artifact and CI
cost, not asserted.

## Measurements (2026-12-20, this machine and the PR's GitHub Actions run)

Native Go 1.27.3, `CGO_ENABLED=0 go build -trimpath -ldflags '-s -w -X main.version=0.1.0-dev' -o … ./cmd/keryx`:

| Run | Wall | User | Sys | Artifact |
|---|---:|---:|---:|---:|
| cold, fresh `GOCACHE` | 22.34 s | 49.19 s | 4.75 s | 7,577,760 bytes |
| warm, same `GOCACHE` | 0.37 s | 0.42 s | 0.14 s | 7,577,760 bytes |

Nix 2.36, flake pinned to `nixpkgs` `23bf3288d87fd6d46b0f2ef6e7050b770839f5d6` (Go 1.27.4):

| Run | Wall | Notes |
|---|---:|---|
| first build with checks enabled, empty Go cache in the Nix store | 80.36 s | fetched Go 1.27.4 + `iana-etc` (47.7 MiB download, 228.8 MiB unpacked) from `cache.nixos.org`; `checkPhase` alone was 32 s (it tests only `./cmd/keryx` because `subPackages` limits it) |
| build-only rebuild (`doCheck = false`), Go already in the store, fresh source | 24.76 s | compile phase only; same order as native cold build |
| fully cached `nix build .#keryx` | 0.28 s | evaluation + store hit |
| `nix flake check` with the artifact already built | 1.18 s | evaluates the pinned inputs and app/package outputs |
| artifact | — | 7,575,184 bytes, static, stripped; `keryx version` prints `0.1.0-dev` on a dirty tree, the short revision from `self.shortRev` on a clean commit |

`nix flake show --all-systems` evaluates `x86_64-linux`, `aarch64-linux`, and `aarch64-darwin`.
`x86_64-darwin` is not listed because nixpkgs 26.11 dropped that platform; the native CI matrix
still covers `linux/amd64`, `linux/arm64`, `darwin/arm64`, and `windows/amd64`.

GitHub Actions `nix` job on PR #66 (run 50609933036, `nix flake check --print-build-logs`):
**24 s** job wall time (09:52:30–09:52:54 UTC; 30 s for the whole workflow including queueing),
including checkout and `cachix/install-nix-action@v32.1.1`. Hosted-runner minutes on a public
repository are free, so the cost is wall time (about the same as one native build job) and the
maintenance of the pin, not billing.

## Decision

Accept Nix for a pinned toolchain and the release artifact only:

- `flake.nix` + `flake.lock` pin nixpkgs and build `packages.<system>.keryx` with
  `pkgs.buildGoModule`, `CGO_ENABLED=0`, ldflags `-s -w -X main.version=<revision>`, and
  `main.version` from the flake revision.
- `doCheck = false`: the native CI already runs the full test and race matrix on every commit; the
  Nix derivation is the release build, not a second test harness.
- `.github/workflows/nix.yml` runs `nix flake check --print-build-logs` only when `flake.nix`,
  `flake.lock`, `go.mod`, or the workflow itself changes. Code-only commits keep the native CI
  path and do not pay for a Nix install and cache download. `make nix-check` runs the same check
  locally.
- `nix flake check` builds `checks.<system>.keryx` (the package) and evaluates the app output, so
  breakage in the pinned derivation is caught before merge.

## Consequences

- Release builds can be reproduced from `flake.lock` without relying on whatever Go happens to be
  on the builder; updating the pin is an explicit `nix flake update nixpkgs` commit that triggers
  the Nix job by construction.
- The repository now carries one more lockfile and a three-platform Nix output (`x86_64-linux`,
  `aarch64-linux`, `aarch64-darwin`); Windows remains native-CI-only.
- The Nix job is path-filtered, so a source-only change that breaks the flake build (for example a
  future cgo import) is caught by native CI's `CGO_ENABLED=0` matrix, not by the Nix job; the next
  flake-input change revalidates the pinned artifact.
- `nixpkgs-unstable` currently carries Go 1.27.4 against `go.mod`'s 1.27.3 minimum; a Go version
  bump in `go.mod` automatically triggers the Nix job.

## Kill criterion

If the pinned nixpkgs drops the Go 1.27 line, the Nix job exceeds the 10-minute timeout or fails
flakily twice without a code change, or the lockfile stops being maintained across two consecutive
Go upgrades, delete `flake.nix`, `flake.lock`, `.github/workflows/nix.yml`, and the `nix-check`
target and keep the native toolchain. Nix is a release pin, not a second build system to debug.
