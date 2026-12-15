# 0003 — The refresh journal

Status: accepted (2026-12-15).

## Context

A refresh POST can rotate the token and then fail to answer. Without a durable record, the next boot
cannot tell "no refresh happened" from "a refresh may have happened", and the safe action is the
opposite in each case.

## Decision

One journal file, `<state-dir>/refresh-inflight.json`, with `phase: sent | answered`. It is written
temp → `fsync` → `rename` → directory `fsync`, **before** the POST (`sent`) and **before** parsing
the response (`answered`, with status and body). Only a 200 body is credential material; every other
body is forensic evidence.

Boot: `answered` replays, `sent` means `unknown` — serve the on-disk token if unexpired, never POST.

The POST has a 10 s connect and 75 s total deadline. The deadline is safe **because** the journal is
durable first: a timeout is a clean `unknown`, not a lost rotation.

## Consequences

- The unrecoverable window shrinks from "any crash during refresh" to `recv() → journal durable`.
- A stalled portal cannot hold `auth.lock` forever.
- The journal lives outside `~/.hermes` so Hermes repair paths cannot rewrite it.
- A journal left behind is not litter; it is the record that forbids the next POST.
