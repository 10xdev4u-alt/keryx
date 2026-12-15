# 0001 — Go, not Rust or Zig

Status: accepted (2026-12-15). Supersedes nothing.

## Context

~1,600 lines, one static binary, loopback, Linux. Zig 0.17 and Rust are both available on this
machine. The failure modes that matter are HTTP client semantics, SSE framing, file atomicity and
lock behaviour — not memory safety or TLS.

## Decision

Go 1.27.3. Standard library only: `net/http`, `os`, `syscall`, `encoding/json`. No framework, no
router, no config library.

## Consequences

- The credential state machine and the proxy share one toolchain and one test runner.
- `httptest` makes the stub portal a normal test, not a harness.
- `-race` covers the single-flight guard for free.
- Binary is ~8 MB rather than ~2 MB. Irrelevant at 21 GB free.
- Zig would give a smaller binary and no GC; the cost is re-deriving HTTP/SSE behaviour that Go
  already has, which is precisely where the bugs would be.

## Kill criterion

If the binary needs cgo for any reason, this decision is wrong and is reopened.
