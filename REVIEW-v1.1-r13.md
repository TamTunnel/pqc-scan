# Review report — pqc-scan v1.1 watch, round 13

- **Verdict: READY**
- **Counts: 0 blockers, 0 majors, 2 minors** (both ship-step)
- **Commit reviewed:** `24b5b58` ("v1.1 watch: preserve prefix-step alerts across version advance (judge r10 m2)"), branch `main`, `~/workspace/pqc-scan/`
- **Date:** 2026-12-04
- **Judge report answered:** `JUDGE-v1.1-r10.md` (SHIP-WITH-FIXES, 0/0/4)
- **Prior reports read:** `JUDGE-v1.1-r10.md`, `REVIEW-v1.1-r12.md`, `JUDGE-v1.1-r9.md`, `JUDGE-v1.1-r8.md`
- **Spec:** `~/workspace/pqc-wedge/ASSESSMENT-watch-v1.1.md`
- **Lab:** `/tmp/review-r13/` — built from scratch with my own throwaway keypair (fingerprint `9a0a86d8d3d9f29d`), feeds built from the embedded `algorithms.yaml` per the in-tree test helpers and signed with `scripts/sign-feed.go`, genuine rescored scans via the CLI `pqc rescore`. The maintainer key was not read, copied, or output. Binary built from `24b5b58` (Go 1.26.0).

## m2 — prefix-step alerts survive the version advance: FIXED, verified live

Re-ran the judge's HQC flow end to end (2.0.0 baseline with HQC-256 approved/high → 2.0.1 downgrade to watch/medium → 2.0.2 with the weakening still live):

- Baseline at 2.0.0: exit 0. Downgrade at 2.0.1: exit 1, `alerts.json` exactly `[status-change @2.0.1]`, history 1.
- Runs 1–3 at 2.0.2: **each exit 1, each names "1 alert(s) on record in the alert history for that step: status-change HQC-256 — the weakening in that step was already raised"**, `alerts.json` holds `[status-change @2.0.1, verification-gap @2.0.2]` on every run, history stays at 2. Before the fix, runs 2–3 said 0 on record.
- Re-scan under 2.0.2: exit 0, stderr carries "verification-gap alert for registry 2.0.2 cleared", `alerts.json` empty (gap and preserved prefix-step alert cleared together). Settled run: exit 0, no clearing note, no mismatch warning.

Restore guard verified live (ML-KEM flow: 2.0.1m baseline → 2.0.2e → 2.0.3g gap install): run 1 at 2.0.2 says "0 alert(s) currently on record for that step" (correct at read time — the alert is decided by that run), run 2 names the ML-KEM-768 alert, run 3 at 2.0.3 still names it (still in the file at read time), run 4 truthfully says "0 alert(s) currently on record for that step — a weakening in that step, if any, is not currently recorded in the alert artifact" while history still holds the entry (history 3). The alert recorded outside the span still supersedes; the fix does not resurrect restored alerts. Gap fires (exit 1) on every run; the weakening is restored at 2.0.3, so no live risk is hidden. The 0-case wording now states only what currently stands — never a claim about the past.

## m1 — two-file forger: documented as residual (d), wording verified

README carries residual (d) in the residuals list, next to the single-signer limitation. It states: forging both `watch-state.json` (a history entry claiming a weakening was raised) and `alerts.json` (a matching phantom alert) defeats the gap text's discrimination; it needs state write access outside the §7.4 boundary; it manufactures no all-clear (gap still fires exit 1, phantom is a false positive, not a hidden weakening); it is detectable by re-derivation (`rescore --old-registry` shows the weakening was never in any signed registry); and no bounded in-design fix exists because the only unforgeable corroboration (this run's own decisions) cannot cover prefix-step alerts. Honest and precise; matches the judge's requirement.

## m4 (usage line): FIXED, verified live

`pqc rescore` usage lines (package comment + usageText) now show `[--verify-key file]` — confirmed in `pqc help` output. Live: rescore against the store with the right key succeeds (exit 0); with a wrong keypair's public key it refuses exit 1 with a fingerprint mismatch ("the verifying key … does not match the key_fingerprint recorded in the store … refusing to use the store").

## Regressions hold (all live)

- **r9 m1 (forged history entry):** rebuilt the judge's probe A from scratch (honest 2.0.1 baseline state, store at restored 2.0.2, true 2.0.0 scan, one forged history entry `status-change HQC-256 @2.0.2`). Both runs: exit 1, gap says "0 alert(s) currently on record for that step", phantom never named, `alerts.json` exactly `[verification-gap]`.
- **r8 P4 (alerts.json oscillation):** fresh ML-KEM lab, four consecutive runs: each exit 1, each holds `[status-change @2.0.2, verification-gap @2.0.2]`, history stays at 2, re-raise warning only on run 1 (the designed first-raise re-raise; runs 2–4 clean).
- **v0.1 M1 (extensionless keys):** two extensionless real Ed25519 private-key files (`mykey`, `work_ed25519`) → scan finds 2 findings, both quantum-vulnerable.
- **Suite / toolchain:** `go test -race -count=1 ./...` — **280 top-level PASS, 0 FAIL**; both new regression tests pass (`TestWatchPrefixStepAlertSurvivesVersionAdvance`, `TestWatchRestoredAlertNotResurrected`); `go vet` clean; `gofmt` clean. Fresh-clone build works; `pqc version` reports 1.1.0. `pqc check` passes on the pristine tree (exit 0, "1 added finding(s), none denied" — the known stale-baseline m3).
- **W-0 scope — HOLDS:** no daemon / email / SMTP / webhook / auto-fetch / RSS / server matches in `cmd` + `internal` (excluding tests); `net/http` only in `run_registry.go` (user-passed URL fetch) and `internal/probe` (explicit host probing), both by design. Three commands, no daemon, exit code + alert file + stdout only.

## Open minors (ship-step)

- **m3 (carried):** stale `baseline.json` (1 finding missing + 3 line shifts; `pqc check` passes). Refresh at ship-time demo re-scan.
- **m4 (carried, demo part):** demo page still has no v1.1 watch content (spec §10 done-criterion 5). The `--verify-key` usage-line part is fixed this round.

## Observation (not a blocker)

The gap alert's positive case still says "1 alert(s) on record **in the alert history** for that step" (carried from review r12). The alert genuinely stands in the artifact in every case I verified, so the statement is true in substance — but the phrase names the history while the r9 fix corroborates against the artifact. The 0-case wording was fixed to speak only about what currently stands; the positive case could say "currently on record in the alert artifact" for the same precision. One-line wording polish, not a gate item.

## Files / evidence

- Report: `~/workspace/pqc-scan/REVIEW-v1.1-r13.md` (this file, **not committed**).
- Lab (ephemeral, `/tmp/review-r13/`): binary `pqc` (from `24b5b58`), keypair `priv.b64`/`pub.b64` + `privB.b64`/`pubB.b64`, feeds `feeds/reg-*.yaml` + `.sig`, scans `scans/`, flows `lab/hqc/`, `lab/mlkem/`, `lab/r9m1/`, `lab/p4/`, `lab/m1/`.
- The repo working tree was clean before and after this review (no code edited, nothing pushed); this report is the only untracked file.
