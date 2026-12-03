# Review report — pqc-scan v1.1 watch, round 14

- **Verdict: READY**
- **Counts: 0 blockers, 0 majors, 2 minors** (both ship-step)
- **Commit reviewed:** `8a46b88` ("v1.1 watch: corroborate span-preserved alerts against history; gap wording (judge r11 SHIP-WITH-FIXES fix)"), branch `main`, `~/workspace/pqc-scan/`
- **Date:** 2026-12-04
- **Judge report answered:** `JUDGE-v1.1-r11.md` (SHIP-WITH-FIXES, 0/0/4)
- **Prior reports read:** `JUDGE-v1.1-r11.md`, `REVIEW-v1.1-r13.md`, `JUDGE-v1.1-r10.md`, `JUDGE-v1.1-r9.md`, `JUDGE-v1.1-r8.md`
- **Spec:** `~/workspace/pqc-wedge/ASSESSMENT-watch-v1.1.md`
- **Lab:** `/tmp/review-r14/` — built from scratch with my own throwaway keypair (fingerprint `4a841997b3a9d531`), feeds built from the embedded `algorithms.yaml` per the in-tree test helpers and signed with `scripts/sign-feed.go`, genuine scans via the CLI (`pqc scan --registry`, `pqc rescore`). The maintainer key was not read, copied, or output. Binary built from `8a46b88` (Go 1.26.0).

## m1 — file-only phantom in the span: FIXED by the bound, verified live

The fix takes the bound, not just documentation: `WriteAlerts` now takes the state's alert history, and the span merge carries forward only alerts corroborated by it (same type + affected set, history entry recorded inside the span; version matched by range, not exactly).

- **History intact:** in a fresh HQC lab through the 2.0.1 downgrade, I planted a phantom status-change (ML-KEM-768 @2.0.1) in `alerts.json` alone, then installed 2.0.2 and ran twice. Both runs exit 1, stdout never names ML-KEM-768, `alerts.json` holds exactly `[status-change HQC-256 @2.0.1, verification-gap @2.0.2]`, the gap names the genuine HQC alert on both runs, history stays at 2. The phantom is dropped on the version-advancing write; the genuinely raised alert stands.
- **History emptied (judge r11 attack D as judged):** same setup with `watch-state.json` history emptied. Both runs exit 1, stdout names neither ML-KEM-768 nor HQC-256, `alerts.json` holds exactly `[verification-gap @2.0.2]`, the gap truthfully says "0 alert(s) currently on record". The genuine HQC alert drops with the phantom — the span merge has nothing to corroborate against — but no silence is manufactured: the gap still fires (exit 1) on every run, and a re-scan re-establishes the baseline (verified live: re-scan under 2.0.2 clears the gap, exit 0, settled run clean). This is the documented trade-off of the bound, and the gap text is truthful about what currently stands. Acceptable.
- **Two-file forgery stays residual (d):** I re-ran the two-file forgery live in the same lab (forged history entry status-change ML-KEM-768 @2.0.2 + matching phantom in `alerts.json` @2.0.2). The gap run exits 1 and names both the genuine HQC-256 and the phantom ML-KEM-768 as "currently on record" — discrimination defeated, as documented. After re-scan the run exits 0 ("no alerts") while the phantom @2.0.2 stands in `alerts.json` as a standing alert — exactly the documented survival (recorded at the current version, so the re-scan's stale-drop does not touch it). The README's residual (d) covers both phases accurately, including the file-only variant now refused by the bound and the current-version-file caveat. No bounded in-design fix exists; needs state write access outside §7.4. Accepted as documented.

## m2 — gap wording: FIXED, verified live

The gap's positive case now says "1 alert(s) currently on record for that step: status-change HQC-256 — the weakening in that step was already raised", consistent with the 0-case ("0 alert(s) currently on record for that step"). Seen live in the HQC runs 1–3 and the ML-KEM runs 2–4. The honest and forged flows read correctly: the forged flow truthfully says 0, the honest flow names the alert. The judge's "not a lie" ruling on the old wording is moot — the polish is done and reads precisely.

## Honest flows do not break under the bound

- **HQC prefix-step flow:** baseline at 2.0.0 exit 0; downgrade at 2.0.1 exit 1, `alerts.json` exactly `[status-change HQC-256 @2.0.1]`, history 1; runs 1–3 at 2.0.2 each exit 1, each names the HQC alert, `alerts.json` holds `[status-change @2.0.1, gap @2.0.2]` on every run, history stays at 2. Re-scan under 2.0.2 clears both with the stderr note, `alerts.json` empty; settled run exit 0, no clearing note.
- **ML-KEM restore guard:** baseline at 2.0.1 (explicit `--registry` 2.0.1m) exit 0; four runs at 2.0.2 each exit 1, each holds `[status-change ML-KEM-768 @2.0.2, gap @2.0.2]`, history stays at 2 — run 1's gap truthfully says "0 alert(s) currently on record" (correct at read time, the alert is decided by that run), runs 2–4 name the alert. Restore at 2.0.3 (gap install): run 5 exits 1, `alerts.json` exactly `[gap @2.0.3]`, gap still names ML-KEM-768 (in the file at read time); run 6 exits 1, `alerts.json` `[gap @2.0.3]`, gap truthfully says "0 alert(s) currently on record" while history still holds the genuine 2.0.2 entry — an alert recorded outside the span still supersedes, the bound does not resurrect it. Re-scan under 2.0.3 clears the gap, exit 0, no alerts — the weakening is restored, nothing live hidden.

## Regressions hold (all live)

- **r8 P4 (alerts.json oscillation):** the ML-KEM four-run sequence above — both alerts every run, history 2, no re-raise warning after run 1.
- **r9 m1 (forged history entry):** covered by the emptied-history variant above (gap says 0, phantom never named) and by the history-intact phantom runs.
- **v0.1 M1 (extensionless keys):** two extensionless real Ed25519 private-key files (`mykey`, `work_ed25519`, generated with `ssh-keygen -t ed25519`) → scan finds 2 findings, both Ed25519 quantum-vulnerable.
- **Suite / toolchain:** `go test -race -count=1 ./...` — **282 top-level PASS, 0 FAIL**; both new regression tests pass (`TestWatchFileOnlyPhantomInSpanNotPreserved`, `TestWatchPhantomInSpanWithEmptiedHistory`); `go vet` clean; `gofmt` clean. Fresh-clone build works; `pqc version` reports 1.1.0. `pqc check --baseline baseline.json .` passes on the pristine tree (exit 0, "1 added finding(s), none denied" — the known stale-baseline m3).
- **W-0 scope — HOLDS:** no daemon / email / SMTP / webhook / server matches in `cmd` + `internal` (excluding tests); `net/http` only in `run_registry.go` (user-passed URL fetch) and `internal/probe` (explicit host probing), both by design. Three commands, no daemon, exit code + alert file + stdout only.

## Open minors (ship-step)

- **m3 (carried):** stale `baseline.json` (1 finding missing + 3 line shifts; `pqc check` passes). Refresh at ship-time demo re-scan.
- **m4 (carried):** demo page still has no v1.1 watch content (spec §10 done-criterion 5).

## Files / evidence

- Report: `~/workspace/pqc-scan/REVIEW-v1.1-r14.md` (this file, **not committed**).
- Lab (ephemeral, `/tmp/review-r14/`): binary `pqc` (from `8a46b88`), keypair `priv.b64`/`pub.b64` (fingerprint `4a841997b3a9d531`), feeds `feeds/reg-*.yaml` + `.sig`, scans `lab/scan200dir/`, `lab/scan201dir/`, `lab/scan200v.json`, flows `lab/hqc-*/`, `lab/phantom*/`, `lab/mlkem-*/`, `lab/m1/`.
- The repo working tree was clean before and after this review (no code edited, nothing pushed); this report is the only untracked file.
