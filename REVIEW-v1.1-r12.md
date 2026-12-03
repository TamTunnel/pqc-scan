# Review report — pqc-scan v1.1 watch, round 12

- **Verdict: READY**
- **Counts: 0 blockers, 0 majors, 2 minors** (both ship-step, carried)
- **Commit reviewed:** `1e9c96f` ("v1.1 watch: gap on-record lookup corroborates history against alerts.json (judge r9 SHIP-WITH-FIXES fix)"), branch `main`, `~/workspace/pqc-scan/`
- **Date:** 2026-12-04
- **Judge report answered:** `JUDGE-v1.1-r9.md` (SHIP-WITH-FIXES, 0 Critical, 0 Major, 3 Minor; one new minor m1)
- **Spec:** `~/workspace/pqc-wedge/ASSESSMENT-watch-v1.1.md`, esp. §5 (exit code is the primary alert channel) and §7 invariant 7 (inconsistent state must re-alert from scratch)
- **Lab:** `/tmp/review-r12/` — rebuilt from scratch in this session. The VM restarted mid-review and wiped `/tmp`, including the judge r9 lab, so nothing here reuses the judge's fixtures: own throwaway keypair (fingerprint `30d7099c89e5d5fa`; the maintainer key was not read, copied, or output), feeds rebuilt from the embedded 2.0.1 registry per the in-tree test helpers (`bumpVersion` / `downgradeEntry` / `withFeedManifest`), signed with `scripts/sign-feed.go`, real scans of the repo under each registry (39 findings each, matching the judge's lab). Feeds: 2.0.0 (HQC-256 + ML-KEM-768 approved/high), 2.0.1 (embedded), 2.0.1m (ML-KEM-768 watch/medium), 2.0.2c (embedded bytes at 2.0.2, chained to 2.0.1), 2.0.2d (ML-KEM-768 watch/medium at 2.0.2), 2.0.2e (2.0.1m bytes at 2.0.2), 2.0.2-hqc (HQC-256 approved/high at 2.0.2), 2.0.3-restore (ML-KEM-768 approved/high at 2.0.3, chained to 2.0.2e), 2.0.3-gap (same restore, chained to 2.0.1 via `--allow-feed-gap`). Binary built from `1e9c96f` (Go 1.26.0).
- **Method:** live repros only, against the built binary. Code was read only to target the attacks and to pin the restore-flow mechanism.

---

## m1 — FIXED, verified live in two constructions

**HQC lab (the judge's construction):** store at 2.0.2-hqc (HQC-256 approved/high, chained to 2.0.1), honest baseline state at 2.0.1 with empty history, true 2.0.0 scan, plus one forged history entry `{registry_version: "2.0.2", alert_type: "status-change", affected_algorithms: ["HQC-256"]}`. Both runs: exit 1, gap alert says "0 alert(s) on record in the alert history for that step — a weakening in that step, if any, was never raised", `alerts.json` exactly `[verification-gap]`, the phantom `status-change HQC-256` named nowhere in stdout or in the artifact. The forged entry is in the history on every run and still says 0.

**S1 variant (the in-tree test's construction):** store at 2.0.2c, state from a scratch 2.0.1 baseline with the same forged entry, scan = `baseline.json` with only the top-level `registry_version` rewritten to 2.0.0 (plan stamp stays 2.0.1). Both runs: exit 1, "0 alert(s) on record", phantom never named, `alerts.json` exactly `[verification-gap]`. The new regression test `TestWatchGapOnRecordRequiresCorroboration` (which encodes this construction) passes, and fails on the unfixed code per the fixer's report — confirmed the test itself passes here.

The corroboration rule is as briefed: a history entry counts only if the named alert is present in `alerts.json` (read before this run wrote anything) or was decided by this run itself (`newAlerts`).

## The fixer's documented consequence — reproduced live, RULED ACCEPTABLE

The fixer disclosed that an alert genuinely raised and later superseded out of `alerts.json` by a strict version advance is no longer named on later runs. I reproduced it end to end rather than taking the disclosure on trust:

- Runs 1–2 (store at 2.0.2e, true 2.0.0 scan, state from a 2.0.1m baseline): exit 1, `alerts.json` holds `[status-change ML-KEM-768, verification-gap]`, history 2 entries; run 1 gap says "0 alert(s) on record", run 2 names "1 alert(s) on record: status-change ML-KEM-768".
- Restore installed (2.0.3, ML-KEM-768 approved/high, chained to 2.0.1 via `--allow-feed-gap` — a plain chain to 2.0.2 refuses the transition loudly, see note below): run 3 gap names "1 alert(s) on record: status-change ML-KEM-768" (the alert is still in the file at read time); run 3's write supersedes it by strict version advance, so `alerts.json` holds only `[verification-gap]`.
- Run 4 gap says "0 alert(s) on record … was never raised" — while the history still holds the genuinely-raised ML-KEM-768 status-change entry at 2.0.2, and the weakening is restored at 2.0.3.

**Ruling: acceptable consequence, not a misreport that blocks shipment.** The gap alert still fires (exit 1) on every run; the unverified prefix is still disclosed loudly; the weakening is restored, so there is no live risk hidden — a re-scan under the current registry (the resolution the gap text itself prescribes) finds nothing. The text speaks for the artifact: on run 4 `alerts.json` holds no such alert, and the file is what CI uploads and what a user checks. The discrimination the gap text provides survives at the artifact level: when the weakening is live, the re-derivation raises it into `alerts.json` (verified in the P5 forged flow below, where the artifact holds the status-change); when it is restored, the artifact holds nothing. The imprecise part is the wording "in the alert history" / "was never raised", which is a statement about the past, not about what currently stands. Recorded as a minor observation below (wording, for the judge to consider), not a blocker.

**Note on the restore construction:** a 2.0.3 feed chained to 2.0.2e does NOT reach the gap-text consequence — the run refuses loudly ("the transition from registry 2.0.0 to the active registry 2.0.3 cannot be verified from signed material: neither the transition's registry nor the previous feed's registry is available … delete the state directory … or re-scan"), state unadvanced, which is the designed fail-closed behavior (`verifyRecordedTransition` resolves the old side only from the embedded registry: embedded == start version, or embedded == the active feed's `PreviousVersion`). The consequence is reachable only when the restore feed's `PreviousVersion` is 2.0.1 (the embedded version), i.e. a feed-gap restore. That refusal is itself correct behavior, verified live.

## Regressions — P4/P5 still hold

- **P4 (judge r8):** four-run ML-KEM sequence (store at 2.0.2e, true 2.0.0 scan): `alerts.json` holds `[status-change, verification-gap]` on every run, history stays at 2, gap says "0 on record" on run 1 and "1 alert(s) on record: status-change ML-KEM-768" from run 2 on. Re-raise warning fires on run 1 (designed: first check from an empty-history baseline) and is absent on run 2.
- **P5 (judge r8):** direct-upgrade forged flow (state at 2.0.2e with empty history, true 2.0.0 scan): exit 1, gap truthfully says "0 alert(s) on record … was never raised"; the re-derived status-change stands in the artifact. Honest and forged texts discriminate from run 2 onward (see the ML-KEM sequence above).
- **Earlier state spot-checks:** P3 forged-999 was re-verified by the judge in r9 and the r9 fix touches only the gap-text lookup, which cannot affect the refusal path; P2's binding is untouched by this commit (diff is confined to `newVerificationGapAlert` + its caller + the one test).

## Suite / toolchain

- `go test -race -count=1 ./...`: **278 top-level PASS, 0 FAIL** (277 + 1 new: `TestWatchGapOnRecordRequiresCorroboration`); `go vet` clean; `gofmt` clean.
- Fresh-clone build works; `pqc version` reports 1.1.0.
- W-0 scope holds: grep for daemon / email / SMTP / webhook / issue creation / auto-fetch / RSS / HTTP server across `cmd` + `internal` finds only the scanner's own email-heuristic code (flagging email-looking strings in scanned code) and `net/http` in `run_registry.go` (user-passed URL fetch) and `internal/probe` (explicit host probing), both by design. Three commands, no daemon, exit code + alert file + stdout only.
- v0.1 M1 spot-check holds: directory with two extensionless Ed25519 private keys (`mykey`, `work_ed25519`, real keys) → scan finds **2 findings (2 quantum-vulnerable)**.

## Minors

- **m1 (observation, wording) — the gap text's "on record" clause describes history but corroborates against the artifact.** In the restore case above, run 4 says "0 alert(s) on record in the alert history for that step — a weakening in that step, if any, was never raised" while the history does contain the genuinely-raised entry. The operative claim (nothing currently stands for that step in `alerts.json`) is true and checkable; the historical claim is not. If the judge cares, the one-line remedy is wording — e.g. "0 alert(s) currently on record for that step" — not logic. Not a blocker: no silence, exit 1, gap still fires, weakening restored, re-scan finds nothing live.
- **m2 (carried, judge r9 / review r11) — Stale `baseline.json`.** 1 finding missing (SHA-256 at `cmd/pqc/run_watch.go:42`) + 3 line shifts; `pqc check` passes exit 0 ("1 added finding(s), none denied"). Refresh at ship-time demo re-scan.
- **m3 (carried, judge r9 / review r11) — Demo content.** Spec §10 done-criterion 5 (recorded downgrade alert on the demo page) is the outstanding ship-step item. Note from judge r9, still open: `rescore --store` accepts `--verify-key` but the usage line omits it — worth one line in the README/help while the demo is being done.

## Files / evidence

- Report: `~/workspace/pqc-scan/REVIEW-v1.1-r12.md` (this file, **not committed**).
- Lab (ephemeral, `/tmp/review-r12/`): binary `pqc` (from `1e9c96f`), throwaway keypair `privR12`/`pubR12` (fingerprint `30d7099c89e5d5fa`), feeds `feeds/reg-*.yaml` + `.sig`, scans `scans/scan-*/scan.json`, stores `S1`/`S1m`/`S1m2`/`S1m3`/`S1hqc`, states `ST`/`STm`/`STm2`/`seqA`/`seqB`/`seqC`/`seqD`/`forged-state`/`forged-state2`/`STf2`, drivers `drive1.sh`, feed builder `make-feeds.py`, key generator `keygen.go`.
- The repo working tree was verified clean after the review (HEAD `1e9c96f`, no code edited, nothing pushed).
