# Review gate — pqc-scan v1.1 (continuous watch)

**Verdict: NOT-READY — 2 blockers, 1 major, 3 minors.**

Build reviewed: `~/workspace/pqc-scan/`, branch `main`, commit `0ce1eec`
("v1.1 watch: signed registry feed, rescore, one-shot watch", 27 files,
+6927/−6). Tree clean before and after the review — every repro ran in
`/tmp` against a binary I built myself (`/tmp/pqc-review`); I edited no
code, pushed nothing.

Spec: `~/workspace/pqc-wedge/ASSESSMENT-watch-v1.1.md` (294 lines).
Evidence files in the repo: `VALIDATION-v1.1.md` (V-1/V-2),
`DEMO-v1.1.md` (live downgrade demo, verbatim).

## Counts (all verified by my own runs)

- Full suite: **257 tests, 257 pass, 0 fail, 0 skip** (`go test -race
  -count=1 ./...`, single run, counted from the output file). Builder's
  claim (138 v0.1 + 119 new = 257) checks out.
- `go vet ./...`: clean. `gofmt -l cmd internal scripts`: clean.
- Fresh-clone build works; `pqc version` reports `1.1.0`.
- Feed trust anchor verified: embedded key fingerprint
  `ec5c297783e1f514` matches DEMO-v1.1.md and `registry.pub` agrees
  byte-for-byte with the embedded key.

## What I verified live (my own keypair, `--verify-key`, not the maintainer key)

The DEMO-v1.1.md flow reproduces exactly on the repo's own
`baseline.json` (23 findings, registry 2.0.1, agility 40): signed
2.0.1 feed installed; hand-downgraded 2.0.2 feed (ML-KEM-768
approved/high → watch/medium, CIRG source, hash chain intact)
installed; `rescore` gives agility 40→40, 0 Mosca changes, 1 wave
change (wave 2 flips to composite/dual), 1 registry change; `watch`
raises one Advisory status-change alert with full provenance
(registry 2.0.2, feed date 2026-12-03, CIRG source + date, agility
40→40, 4 plan moves); second run exits 0, no alerts (W-8).
`rescore` twice is byte-identical (W-18).

Negative cases, all live: tampered feed (one byte flipped) refused
check 1, store kept at 2.0.2 (W-2); rolled-back feed refused check 2
(W-4); unsigned feed refused, missing `.sig` (W-3); sourceless
confidence refused check 4 (W-11); whole-state-dir deletion re-alerts
from scratch (W-13, versions differ); family downgrade of all six
structured-lattice entries produces exactly one family-weakening
Action alert, per-entry alerts subsumed (W-9); HQC-256 removed from
ML-KEM-768's candidates produces a replacement-removed Advisory alert
(W-10); note-text-only feed produces no alert, exit 0 (W-5);
inventory algorithm removed (Ed25519) makes both `rescore` and
`watch` hard-error naming Ed25519 (W-12). "No alerts" output always
prints registry version + feed date (W-15). No PEM markers in any
watch output (W-20). v0.1 regressions spot-checked live: M1
extensionless keys (id_ed25519 + mykey + work_ed25519 → 3 Ed25519
findings); M5 baseline tamper → `check` exits 1.

W-0 scope: PASS — no daemon, no email/webhook/issue creation, no
auto-fetch, no news parsing, no re-probing, no hosted component in
the tree. The only `net/http` use outside the probe is the
user-initiated URL fetch in `registry update` (W-6 by code
inspection: `rescore`/`watch` make no network calls; not run with
networking disabled — no `unshare` in this VM). W-19 workflow shape
inspected (scan then watch, artifacts uploaded); GitHub Actions
itself not runnable here.

## Blockers

**B1 — Partial state deletion silences a prior alert (spec §7 hard
invariant 7 violated).** Deleting (or corrupting) only
`watch-state.json` while `last-registry.yaml` survives makes the next
run exit 0 reporting "no alerts" — and it overwrites `alerts.json`
with an empty set and resets history to `[]`. Repro, live: alert
raised under 2.0.2 (1 alert in `alerts.json`); `rm
state/watch-state.json`; re-run `watch` → stdout "checked registry
2.0.2 (feed date 2026-12-03): no alerts", exit 0, `alerts.json`
now 0 alerts, history `[]`. The stderr WARNING about missing state
is the only trace, and CI does not fail on it. The spec's threat 4
is exactly this attack ("deletes or edits the state file so the
watch forgets it already alerted") and invariant 7 requires
"deleted, corrupt, or inconsistent state causes re-alerting from
scratch, not silence". The whole-dir deletion case (W-13 as written,
versions differ) does re-alert — the hole is specifically the
partial-deletion path, where `last-registry.yaml` makes the diff
empty and the run then clears the alert record. Fix direction: when
state is missing/corrupt, never overwrite `alerts.json` with an empty
set — carry forward (or re-raise) the alerts recorded there, or
refuse to clear them. A test for partial deletion (watch-state.json
only, and corrupt watch-state.json) must be added; the existing
W-13 test covers only whole-dir deletion with differing versions.

**B2 — `rescore` loads the store registry without hash verification
(feed trust model bypassed).** `resolveRescoreRegistry` in
`cmd/pqc/run_rescore.go` reads the store's `registry.yaml` with
`registry.LoadFile` (strict parser only), bypassing
`registry.LoadStore`'s hash check against `feed-state.json` — the
check `watch` correctly enforces. Repro, live: edit the installed
store registry in place (ML-KEM-768 restored to approved/high,
`feed-state.json` untouched); `rescore` exits 0 reporting "0 mosca
change(s), 0 wave change(s), 0 registry change(s)" — as if the
downgrade never happened — while `watch` on the same store refuses
with the hash mismatch. The re-scored outputs (scan.json, CBOM,
board.html) then present a weakened algorithm as sound. The README
states "loading verifies the registry file's hash against the
recorded state, and a mismatch is a loud error, never silent use" —
`rescore` violates it. Fix direction: use `LoadStore` for the store
path in `rescore`, preserving the fall-through to the embedded
registry when no store is installed (distinguish "no registry
installed" from "hash mismatch"). Add a regression test: tampered
store registry → `rescore` hard error.

## Major

**M1 — Pages demo not updated for v1.1 (spec §10 done-criterion 5,
build-order step 4).** The live demo at
https://tamtunnel.github.io/pqc-scan/ contains no watch / v1.1 /
rescore content (fetched and grepped live; `~/workspace/pqc-scan-demo-site/index.html`
is unchanged since the v0.1 ship, Dec 3 15:25; `video/` holds only
the v0.1 `record.mjs`). The spec requires "a recorded
downgrade-triggered alert (terminal recording of the rescore +
alert, plus the alert file), linked from the demo page", showing the
alert *and* a tampered-feed refusal. The in-repo `DEMO-v1.1.md` is
the evidence file, not the demo. Closable at ship time by the
coordinator, as v0.1's demo was — but it is a spec done-criterion
and must not be dropped silently.

## Minors

**m1 — Stale "NOT wired into main.go" comments.** `run_registry.go`
and `run_watch.go` both say the command "is NOT wired into main.go's
switch/usage — the coordinator wires it in". `main.go` does wire all
three (dispatch cases at lines 152–157, verified). Misleading to the
next reader; delete the comments.

**m2 — Synthetic provenance strings on two alert types.** When an
agility-drop alert has no single entry to blame, its "source" is the
synthetic string `"registry <version> (agility re-score)"` with the
feed date as its "confidence date"; the feed-verification-failed
alert cites source `"feed verification failure"`. W-14 requires a
confidence source on every alert — these fields are present but the
"source" is invented, not a confidence source. The agility case is
likely unreachable in practice (any agility move implies a down move
somewhere); the feed-failure case fires in practice (observed in the
W-13 re-alert run). Either cite the real failing check as the source
(the feed-failure alert already prints the LastError text on stdout)
or document the fallback explicitly.

**m3 — `pqc-watch.yml` comment overclaims cache-loss behavior.**
"the watch re-establishes its baseline from the embedded registry
and re-alerts from scratch" — true only when the embedded registry
version differs from the scan's version. Same-version cache loss
establishes a baseline silently (same root as B1). Fix the comment
to match the code; it resolves with the B1 fix.

## Notes (checked, not findings)

- **Exit-127 flag chased.** My own first exec call failed with exit
  127 because `go` is not on the default PATH in this VM (it lives
  at `~/go/bin/go`). The build run's failing exec was almost
  certainly the same class: a bare `go` invocation without the PATH
  export. No code or test artifact is missing from the tree as a
  result — the three commands, workflow, README watch section,
  VALIDATION/DEMO evidence files, `registry.pub`, and `sign-feed`
  tooling are all present and verified above. The one missing
  deliverable is the demo update (M1); whether the exit-127 call
  was the demo step cannot be proven from the tree.
- **W-17 (key rotation).** New-key acceptance via `--verify-key` is
  tested and verified live; old-key-after-rotation refusal follows
  from check 1 + the pinned key (tampered/wrong-key feeds refused
  live). No dedicated test for the rotation-notice path, which is a
  process artifact, not code — acceptable, not a finding.
- **W-6/W-21.** Verified by code inspection only (single `http.Get`
  in `fetchFeedURL`, user-initiated URL only); no network-disabled
  run was possible in this VM.
- **Rescore-diff annotation check.** The DEMO's "4 plan_moves" vs
  the rescore-diff's "8 moved wave entries" is not a discrepancy:
  the diff counts config-change-only moves, the watch's plan moves
  count action/note moves only — both definitions are documented in
  their comments, and fresh-2.0.1-vs-fresh-2.0.2 re-scoring confirms
  4 action moves.
- **First-run baseline path.** With no state at all and the scan
  scored under the same version as the active registry, `watch`
  establishes a baseline and exits 0. That is the documented
  genuine-first-run case (it says "no prior state to compare", not
  "nothing moved") — not a finding on its own; B1 is the partial-
  deletion case, where a prior alert record existed and was erased.

## Probe checklist (W-0–W-21)

PASS live: W-0, W-1, W-2, W-3, W-4, W-5, W-8, W-9, W-10, W-11, W-12,
W-14 (with m2 caveat), W-15, W-16, W-18, W-20. PASS by code/test
inspection: W-6, W-7 (writes only to state/output dirs; repo tree
clean after all repro runs), W-19, W-21. PARTIAL: W-13 (whole-dir
deletion re-alerts; partial deletion silences — B1), W-17 (new-key
path covered; rotation-notice path untested by design). FAIL: none
of the probes failed outright except via B1/B2. NOT MET: spec §10
done-criterion 5, the Pages demo update (M1).

## Verdict

**NOT-READY.** B1 and B2 are both assurance-manufacturing holes in
the trust core — the watch's reason to exist is that a tampered feed
or a suppressed alert is caught loudly, and both repros show it
being caught silently in one path while the adjacent path catches it.
Fix B1 (never clear the alert record from damaged state) and B2
(hash-verify the store in `rescore`), add the two regression tests,
close M1 at ship time, and re-run review + judge.
