# v1.1 validation — V-1 + V-2 (2026-12-03)

Run before any v1.1 build code, per ASSESSMENT-watch-v1.1.md §10.
Both harnesses were throwaway programs, deleted after the run; this
file records the evidence.

## V-1 — re-score reuse is real (GO, with one nuance)

Harness: loaded the committed `baseline.json` (23 findings,
registry 2.0.1, agility 40) and a hand-edited registry copy with
ML-KEM-768 downgraded (`approved`/`high` → `watch`/`medium`,
CIRG source dated 2026-12-03, version 2.0.2), then called the
existing pure functions `score.Mosca` / `score.Agility` /
`plan.Build` on both registries. No code change.

Result:

- Plan **re-ranks**: signature-migration actions flip from pure
  ML-DSA-65/87 to composite/dual (ML-DSA + classical), with the note
  "composite preferred: a member of the replacement family is
  weakened in the registry". Wave titles and entry counts are
  unchanged; the re-rank is inside the wave entries. This is exactly
  the W-1 probe behaviour.
- Mosca entries changed: 0/23 (no finding's risk or residual risk
  moved on this inventory).
- Agility: 40 → 40, all five components unchanged
  (family 0, hybrid 0, fallback 20, swap 20, vendor 10).

Nuance recorded for the `watch` builder: on this inventory the
agility score is **insensitive to a single replacement's confidence
drop** (no ML-KEM findings in the baseline; the components measure
family concentration, hybrid coverage, fallback, swap path and
vendor lock, not replacement confidence). The watch must therefore
alert on **replacement weakening and plan re-ranks**, not only on
agility drops — as §5 already specifies. A "no agility move" is not
a "no change" on this class of downgrade.

**V-1: GO.** The pure functions are reusable without modification.

## V-2 — feed shape verifiable with stdlib only (GO)

Harness: `crypto/ed25519` generate → sign → verify on test registry
bytes; one-byte payload tamper and one-byte signature corruption
both fail verification.

- Valid feed verifies: true (sig 64 bytes, pub 32 bytes).
- One-byte tamper fails verification: true.
- Corrupted signature fails verification: true.

**V-2: GO.** Detached Ed25519 round-trip works with stdlib only.
