GO      ?= go
VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo 0.1.0-dev)
LDFLAGS := -s -w -X main.version=$(VERSION)

.PHONY: check fmt vet tidy test race build drill login-e2e unit-check nix-check clean

# The one command a reviewer needs before approving.
check: fmt vet tidy test race

fmt:
	@out="$$(gofmt -l .)"; test -z "$$out" || { echo "gofmt needed:"; echo "$$out"; exit 1; }

vet:
	$(GO) vet ./...

tidy:
	$(GO) mod tidy
	git diff --exit-code -- go.mod go.sum

test:
	$(GO) test ./...

race:
	$(GO) test -race ./...

build:
	CGO_ENABLED=0 $(GO) build -trimpath -ldflags '$(LDFLAGS)' -o dist/keryx ./cmd/keryx

# The crash drill from docs/runbook/drill.md, run against the stub portal. It
# builds its own binaries and never touches a real credential, and it is not part
# of `check`: a drill that runs on every commit teaches nobody anything about a
# kill, and the runbook is the version a human follows.
drill:
	@GO='$(GO)' bash scripts/drill-e2e.sh

# The mechanical form of docs/runbook/login.md: the device flow against the stub,
# the --paste path with no request, and the refusals. Like `drill`, it is not part
# of `check`: it mints a credential (a fake one, in a sandbox) and proves the
# binary, not the package.
login-e2e:
	@GO='$(GO)' bash scripts/login-e2e.sh

# Verifies the shipped systemd user units with systemd-analyze. It is separate
# from `check` because a CI runner may not have systemd-analyze installed; the
# Go tests pin the unit directives and the healthcheck script's behaviour
# without it.
unit-check:
	@bash scripts/unit-check.sh

# Proves the flake still builds the binary this repository ships.
nix-check:
	nix flake check --print-build-logs

clean:
	rm -rf dist result
