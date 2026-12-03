# Review report — pqc-scan v1.1 watch, round 11

- **Verdict: READY**
- **Counts: 0 blockers, 0 majors, 2 minors** (both ship-step, carried)
- **Commit reviewed:** `76433cd` ("v1.1 watch: alerts.json never drops a standing alert; gap on-record lookup sees re-derived alerts (judge r8 NOT-SHIP fix)"), branch `main`, `~/workspace/pqc-scan/`
- **Date:** 2026-12-04
- **Prior reports read:** `JUDGE-v1.1-r8.md` (NOT-SHIP, P4/P5 + 4 minors), `REVIEW-v1.1-r10.md` (READY 0/0/2), `JUDGE-v1.1-r7.md`, `JUDGE-v1.1-r6.md`
- **Spec:** `~/workspace/pqc-wedge/ASSESSMENT-watch-v1.1.md`, esp. §5 (exit code is the primary alert channel) and §7 invariant 7 (inconsistent state must re-alert from scratch)
- **Lab:** `/tmp/review-r11/` — rebuilt from the judge-r8 setup script with my own throwaway keypair (fingerprint `d7a518021c3767c4`, distinct from the maintainer key, which was not read, copied, or output) and a binary built from `76433cd` (Go 1.26.0). Same feed/scan/store/state construction as judge r8: 2.0.0 (HQC-256 approved/high), 2.0.1 (= embedded bytes), 2.0.1m (ML-KEM-768 watch/medium at 2.0.1), 2.0.2c (embedded bytes at 2.0.2), 2.0.2e (2.0.1m bytes at 2.0.2), stores S1 (2.0.1 → 2.0.2c) and S1m (2.0.1m → 2.0.2e), honest baseline states ST/STm at 2.0.1 with empty history. Real scans of the repo (39 findings, agility 40). Driver: `/tmp/review-r11/run.sh` (log `/tmp/review-r11/run.log`).
- **Method:** live repros only. Every finding below was run against the built binary; code was read only to target the checks and to pin my own two lab-construction errors (see Notes).

---

## P4 — FIXED, verified live (alerts.json no longer oscillates)

**Four-run ML-KEM sequence** (store S1m at 2.0.2e, honest state STm at 2.0.1, true 2.0.0 scan, same state dir):

| run | exit | `alerts.json` contents | history entries | re-raise warning |
|---|---|---|---|---|
| 1 | 1 | status-change ML-KEM-768 + verification-gap | 2 | yes (designed: first check from an empty-history baseline re-raises the warranted alert) |
| 2 | 1 | status-change ML-KEM-768 + verification-gap | 2 | no |
| 3 | 1 | status-change ML-KEM-768 + verification-gap | 2 | no |
| 4 | 1 | status-change ML-KEM-768 + verification-gap | 2 | no |

The named ML-KEM-768 alert stands in the artifact on every run; history stays at 2 entries (no duplication); `alerts.md` on run 4 holds both alerts too. The period-2 oscillation from judge r8 is gone.

**Second witness (r4m2 flow), verified live.** Good store S1, tampered feed install refused at check 1 with `last_error` recorded; watch raises the feed-verification-failed alert (`alerts.json` = [feed-verification-failed, verification-gap], history 2). Clearing `last_error` in the store and re-running prints the designed warning — "the alert stands in alerts.json" — and this time it is true: `alerts.json` after the run still holds feed-verification-failed (n=2, both alerts present).

## P5 — FIXED, verified live (gap "on record" lookup finds re-derived alerts)

Same four-run sequence: run 1's gap detail truthfully says "0 alert(s) on record in the alert history for that step — a weakening in that step, if any, was never raised" (nothing had been raised yet). Runs 2, 3, 4 name it: "1 alert(s) on record in the alert history for that step: status-change ML-KEM-768 — the weakening in that step was already raised". The honest flow discriminates from the forged flow from run 2 onward.

**Forged flow, verified live.** State established at 2.0.2 with empty history (baseline via the genuine 2.0.2e registry + scan202e), true 2.0.0 scan against store S1m: exit 1, gap alert says "0 alert(s) on record … was never raised" — truthful, since nothing is on record in that state. The honest run-2+ text and the forged text are no longer byte-identical.

## m1 — FIXED, verified live (.sig-only store refused in both commands)

Store reduced to only `registry.yaml.sig` (registry.yaml and feed-state.json deleted): `watch` exits 1 ("no registry installed in store … run `pqc registry update` to install one"); `rescore` exits 1 with the same refusal. No silent fallback to embedded in either command.

## m2 — FIXED, verified live (manifest-less refusal stands; re-scan recovers; prefix hole closed)

- Old scan (2.0.0) vs a manifest-less active registry (2.0.2 installed via `--allow-feed-gap`): exit 1, loud refusal (P3 branch, previous version `""`).
- Genuine re-scan under that registry: exit 0, "checked registry 2.0.2: no alerts", state advances to 2.0.2, `alerts.json` empty.
- **Cross-check prefix hole (found while fixing m2), verified live.** Baseline state at 2.0.0 via explicit `--registry` (source "registry", unbound), forged `last-registry.yaml` (2.0.0 bytes carrying a 2.0.0 manifest, matching semantic `feed_hash`), genuine scan at 2.0.1 (ahead of the state), clean store at 2.0.2c-HQC (HQC-256 approved/high at 2.0.2, chained to 2.0.1): exit 1 with a verification-gap alert naming the `2.0.0 -> 2.0.1` span, "0 alert(s) on record", `alerts.json` exactly [verification-gap]. Before the fix this exited 0 "no alerts" with the HQC-256 weakening never raised; the transition now starts at `min(scan, state)`.

## Earlier state — still holds (regression checks, live)

| repro | result |
|---|---|
| r7 P3 — forged scan version `9.9.9` | exit 1, loud refusal, state unadvanced |
| r6 P2 — forged top-level-only scan (2.0.0 → 2.0.2, plan stamp 2.0.0) | exit 1, loud refusal ("its plan was built under registry 2.0.0") |
| v0.1 M1 — extensionless keys | directory with two extensionless Ed25519 private-key files (`mykey`, `work_ed25519`) → scan finds **2 findings, both Ed25519 quantum-vulnerable** |

## Suite / toolchain

- `go test -race -count=1 ./...`: **277 top-level PASS, 0 FAIL** (6 new tests: four-run ML-KEM oscillation, sig-only store ×2, manifest-less re-scan recovery, cross-check scan-ahead gap, mergeAlerts unit). `go vet` clean; `gofmt` clean.
- Fresh-clone build works; `pqc version` reports 1.1.0.
- W-0 scope holds: grep for daemon/email/SMTP/webhook/auto-fetch/RSS/HTTP-server across `cmd` + `internal` finds only the scanner's own heuristics for email-looking strings in scanned code — no alerting/email/webhook/daemon component.

## Open minors (ship-step, not blockers)

- **m3 (carried) — Stale `baseline.json`.** 1 finding missing (SHA-256 at `cmd/pqc/run_watch.go:42`) + 3 line shifts; `pqc check` passes on the pristine tree (exit 0, "1 added finding(s), none denied"). Refresh at the ship-time demo re-scan.
- **m4 (carried) — Demo content.** `~/workspace/pqc-scan-demo-site/index.html` has zero mentions of the watch; spec §10 done-criterion 5 (recorded downgrade alert on the demo page) is the outstanding ship-step item.

## Notes

- Two of my own lab constructions initially failed on the r3 semantic-hash binding (`SemanticHash` of the parsed registry model, not the raw file SHA-256) with loud fail-closed refusals ("last-registry.yaml … does not match the feed hash recorded in watch-state.json"). Both were my errors, not tool defects; the corrected constructions (baseline established via the tool itself with the forged file / the 2.0.2e registry) verified as above. The binding firing live on a mismatched hash is itself evidence the r3 fix holds.
- The maintainer private key was not read, copied, or output (per the brief); all lab feeds were signed with my own throwaway keypair.
- Report: `~/workspace/pqc-scan/REVIEW-v1.1-r11.md` (this file, **not committed**).
