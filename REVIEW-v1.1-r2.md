# Review gate re-run (round 2) — pqc-scan v1.1 (continuous watch)

**Verdict: READY — 0 blockers, 0 majors, 0 minors.**

Build reviewed: `~/workspace/pqc-scan/`, branch `main`, commit `2b3a017`
("v1.1 watch: fix review findings (B1, B2, m1, m2, m3)", on top of
`0ce1eec`). Tree clean before and after the review — every repro ran
in `/tmp` against a binary I built myself (`/tmp/pqc-r2`); I edited no
code, pushed nothing, committed nothing.

Spec: `~/workspace/pqc-wedge/ASSESSMENT-watch-v1.1.md` (294 lines).
Review being answered: `REVIEW-v1.1.md` (NOT-READY, 2 blockers, 1
major, 3 minors), now committed in `2b3a017`.

## Counts (all verified by my own runs)

- Full suite: **260 tests passing, 0 fail, 0 skip** (`go test -race
  -count=1 ./...`, counted from the saved verbose log:
  229 top-level `--- PASS` + 31 subtest `--- PASS`). The fixer's claim
  (260) checks out; the r1 count was 257, and the fix round adds
  exactly the three new regression tests
  (`TestRescoreTamperedStoreRegistryRefused`,
  `TestWatchPartialStateDeletionReAlerts`,
  `TestDecideAgilityDropFallbackProvenance`).
- `go vet ./...`: clean. `gofmt -l cmd internal scripts`: clean.
- Fresh-clone build works (`git clone file://…`, build, run);
  `pqc version` reports `1.1.0`.

## B1 — verified fixed, live, three ways

Repro setup (my own keypair, `--verify-key`, not the maintainer
key): generated an Ed25519 keypair, built a 2.0.2 feed from the
embedded registry with ML-KEM-768 downgraded (`approved`/`high` →
`watch`/`medium`, source "CIRG updated assessment 2026-12-03",
`feed:` manifest with `previous_hash` = sha256 of the embedded
2.0.1 YAML, `9a4d4678…`), signed it with `scripts/sign-feed.go`,
installed it into a scratch store, re-scored the repo's committed
`baseline.json` (agility 40→40, 0 Mosca, 1 wave, 1 registry change —
matches DEMO-v1.1.md exactly), then `watch` raised the Advisory
status-change alert (exit 1, 1 alert in `alerts.json`, source the
real CIRG string). Second run exited 0 (W-8 de-dup holds).

1. **Partial deletion (the r1 repro, verbatim):** `rm
   state/watch-state.json`, `last-registry.yaml` surviving →
   re-run `watch` exits **1**, re-raises the status-change alert,
   `alerts.json` still holds 1 alert, history 1 entry, stderr
   WARNING about missing/corrupt state. No "no alerts", no emptying.
2. **Corrupt state:** `watch-state.json` overwritten with
   `"{corrupt"`, recorded registry intact → same fail-safe
   direction: exit 1, re-alert, 1 alert, exactly 1 stderr WARNING.
3. **Preservation branch:** with state damaged and no new alerts
   derived (first-run baseline path against the embedded 2.0.1
   registry, exit 0), the run preserves the existing `alerts.json`
   (1 prior alert) instead of clearing it, with the explicit
   WARNING "preserving 1 prior alert(s) in alerts.json instead of
   clearing them".

Mechanism (read in the diff, confirmed by the runs): with damaged
state, `resolveWatchOldRegistry` no longer trusts the surviving
`last-registry.yaml` and re-derives the old side from the stored
scan's registry version, and `writeAlertsPreserving` never
overwrites a non-empty `alerts.json` with an empty set on a
damaged-state run.

## B2 — verified fixed, live, both commands

Same scratch store (good 2.0.2 installed). Edited the installed
`registry.yaml` in place, restoring ML-KEM-768 to `approved`/`high`,
`feed-state.json` untouched — the r1 repro exactly.

- `rescore` exits **1**: "load active registry from store
  /tmp/r2/store2: store inconsistent: registry.yaml … has hash
  c8a9d49e… but feed-state.json records 7ad1651b… — the store may
  have been tampered with or partially updated; re-run `pqc
  registry update`". No outputs written — the `--out` directory
  was not even created.
- `watch` on the same tampered store refuses **identically** with
  the same hash-mismatch error, exit 1.

Mechanism: `resolveRescoreRegistry` now loads the store through
`registry.LoadStore` (hash verified against `feed-state.json`),
and only a store holding no files at all falls through to the
embedded registry.

## Minors — verified

- **m1:** `grep -rn "NOT wired" cmd/` is empty; `run_registry.go`
  and `run_watch.go` now say "Wired into main.go's switch";
  `main.go` wires all three (dispatch cases at lines 152–157).
- **m2:** feed-verification alert cites the failing check
  verbatim, live: flipped one byte in a copy of the signed feed,
  `registry update` refused with "check 1 (signature): Ed25519
  signature does not verify…", then `watch` raised the Action
  `feed-verification-failed` alert whose `source` is "feed
  verification failure: check 1 (signature): Ed25519 signature
  does not verify against the trusted key (fingerprint
  ca5eb518c8e84f2a) — …". The agility-drop fallback was verified
  by code read + the passing
  `TestDecideAgilityDropFallbackProvenance` (three cases: single
  real source, two real sources joined with the aggregate framing,
  sourceless fallback stated explicitly) — no live CLI run of
  that path, which the r1 review itself called "likely
  unreachable in practice" (any agility move implies a down move
  somewhere).
- **m3:** `.github/workflows/pqc-watch.yml` comment now reads
  "If the cache is ever lost or partially lost, the watch treats
  the missing state as untrusted: it re-derives alerts from the
  stored scan's registry version and re-alerts from scratch, or
  fails loudly if the old registry cannot be reconstructed — it
  never reports 'nothing moved' from an empty or partial state"
  — matches the fixed behavior verified above.

## Scope and regressions (checked live)

- **W-0 scope: PASS.** No daemon, email, webhook, Slack, issue
  creation, auto-fetch, phone-home, or news parsing in non-test
  Go code (grep clean). The only `net/http` uses are the probe
  and the user-initiated URL fetch in `registry update`.
- **v0.1 regression spot-check (M1):** `ssh-keygen` Ed25519 keys
  `id_ed25519`, `mykey`, `work_ed25519` in one directory → `scan`
  finds exactly 3 Ed25519 findings, one per file. Holds.
- **W-8 de-dup** re-verified live as part of the B1 setup (second
  run exit 0, no alerts). **W-2** re-verified live as part of the
  m2 check (tampered feed refused, check 1, old registry kept).

## Observation (checked, not a finding)

`rescore` loads the store through `LoadStore` (hash-verified) but
does not enforce the store key-fingerprint binding that `watch`
does — `watch` refuses a store whose recorded fingerprint does
not match the verifying key ("possible silent key swap"), while
`rescore` accepts the same store with no `--verify-key` flag at
all. This is a defense-in-depth asymmetry, not an assurance hole:
the store lives in the user's own directory with the same trust
as the scan outputs, the registry content is hash-verified in
both paths, and `rescore` makes no key-trust claim (it reports
the installed registry version, it does not verify a key). The
spec does not require a fingerprint check in `rescore`. Flagging
for the judge to consider, not blocking.

## Still open — ship-time item, not a review blocker

**M1 (r1 major) — Pages demo not updated for v1.1.** The live
demo at https://tamtunnel.github.io/pqc-scan/ still contains no
watch / v1.1 / rescore content: `~/workspace/pqc-scan-demo-site/`
is unchanged since the v0.1 ship (Dec 3 15:25), and grepping its
`index.html` for watch/v1.1/rescore finds nothing. The fix commit
does not touch the demo (it lives outside the repo). Per the r1
review this is closable at ship time by the coordinator, as
v0.1's demo was — but it is a spec §10 done-criterion (a recorded
downgrade-triggered alert *and* a tampered-feed refusal, linked
from the demo page) and must not be dropped silently. It does not
block this verdict: the code under review is ready; the demo is
a ship-step, not a code gate.

## Verdict

**READY.** Both blockers verified fixed by live re-runs of the
r1 repros (B1 three ways, B2 on both commands), all three minors
verified, suite 260/260 green with vet/gofmt clean, fresh-clone
build works, version 1.1.0, W-0 scope holds, v0.1 M1 regression
holds. Next step is the adversarial judge gate; the demo update
(M1) rides with the ship.
