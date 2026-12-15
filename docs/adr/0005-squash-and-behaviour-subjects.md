# 0005 — Squash only; the subject is behaviour

Status: accepted (2026-12-15). Process decision.

## Context

Magpie's 12,507 commits contain 4 merges and 311 conventional-prefix subjects; the house style —
`<area>: <what the user now sees>` with a body recording verification — is what survived. A
taxonomy nobody reads is ceremony.

## Decision

Trunk-based, one commit per change, squash merge. Subject: `<area>: <behaviour>`. Body:
`Why / Verified / Not tried / Test / Issue`. No type prefixes except `revert:`. Tags at milestones,
not per merge.

## Consequences

- `git log --oneline main` reads as a changelog.
- History is rewritten on merge, so a branch's intermediate commits are private to the reviewer.
- The reviewer must pull the head and run it: the squash destroys the evidence trail otherwise.
- A tag is not a release; the release gate is separate and explicit.
