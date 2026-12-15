# Debate record — `nousproxy` plan

Four rounds, two agents, no code. The point was to attack each other's claims until only facts
survived. Verdicts below are what actually changed.

| Round | File | Who | Verdict |
|---|---|---|---|
| r1 | `r1-thesis.md` | me | Proposal: rewrite the proxy in Go; F1-F14 measured facts; D1-D9 decisions |
| r2 | `r2-capy.md` | Capy | Attack. Wins: wrong file/lock (`auth.json`, not the mirror), `content-encoding` trap, journal idea, D9 is not a rollback, 429 retry invented |
| r2 | `r2-mine.md` | me | Concedes those, keeps D7, adds the journal as the core feature |
| r3 | `r3-capy.md` | Capy | Attacks the journal spec: status/body must be journaled, one file not two, one authority + derived copies, `credential_epoch` for snapshot restores, stub portal + SIGKILL drills, at-most-once framing |
| r3 | `r3-mine.md` | me | **Concedes F14**: `auth status` *can* redeem (string dispatch at `auth.py:2184`), my test was non-discriminating. **Refutes D7**: 428 needs `auth_method: anonymous`; this is a `nas_user:` free-tier account |
| r4 | `r4-capy.md` | Capy | Attacks the plan as executable: unfalsifiable P4 gate, vacuous drills, value-vs-key assertions, refresh POST needs a total deadline, `ReadWritePaths` must be a directory, `--drill` must force a state dir, gate on 8646 before the swap, 50 rpm ceiling |
| final | `PLAN.md` | both | All of the above incorporated; plan is executable as written |

## Facts that survived every round

1. The stored `access_token` is the inference bearer — proven with a raw curl, no Hermes process.
2. Refresh tokens are single-use and rotate; a wrong redemption revokes the chain.
3. `hermes auth status nous` can redeem a refresh token when the JWT is inside the 120 s window.
4. The 428 challenge path belongs to anonymous guests, not to this credential.
5. A frozen Hermes is not a rollback: after the first rotation it holds a spent token.
6. The real product is credential ownership with at-most-once redemption. The proxy is the easy part.

## Why this debate was worth it

Three things in the final plan exist only because the other agent disagreed: the journal (Capy),
the refresh deadline that makes the journal meaningful (Capy), and the proof that the free tier is
not the anonymous challenge tier (needed to answer Capy). One thing in my first draft would have
destroyed the credential in production: writing all three stores "atomically" (they are three
separate renames). That is now one authority plus derived repairs.
