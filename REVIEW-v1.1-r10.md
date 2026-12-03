# Review gate re-run round 10 — pqc-scan v1.1 (the watch)

- **Commit reviewed:** `0ce2832` ("v1.1 watch: refuse scans claiming a version no trusted registry holds (judge r7 NOT-SHIP fix)"), on branch `main`, tree clean.
- **Judge report answered:** `JUDGE-v1.1-r7.md` (NOT-SHIP, 1 major P3 + 5 minors).
- **Spec:** `~/workspace/pqc-wedge/ASSESSMENT-watch-v1.1.md`.
- **Reviewer:** read-only. No code edited, nothing pushed, nothing fixed.
- **Lab:** `/tmp/review-v11-r10/lab/` (own throwaway keypair, fingerprint `4be16a536c76018e`, private key file `keyR.priv` 0600 in the lab dir — never to be shared; distinct from the maintainer key, which was not read, copied, or output). All feeds built from the repo's own `internal/registry/algorithms.yaml` and signed with the lab key via `scripts/sign-feed.go`; all scans are the repo's committed `baseline.json` relabelled, or real `rescore` output under the lab stores. Two labs: ML-KEM (2.0.1m downgrades ML-KEM-768 approved/high → watch/medium; 2.0.2e carries the 2.0.1m bytes at version 2.0.2, manifest previous 2.0.1 + previous_hash of 2.0.1m) and HQC (2.0.1g = embedded bytes, HQC-256 already watch/medium; 2.0.2c = embedded bytes at 2.0.2, manifest previous 2.0.1 + previous_hash of 2.0.1g). Stores installed via the built binary; states are scratch baselines at 2.0.1, copied fresh per case.
- **Verdict: READY** — 0 blockers, 0 majors, 2 minors (both ship-step, neither gate-blocking).

## Suite / toolchain

- `go test -race -count=1 ./...`: green, **271 PASS** (top-level count, +3 new tests). `go vet`: clean. `gofmt`: clean.
- The 3 new tests pass individually: `TestWatchNoCandidateRegistryRefused`, `TestWatchUnversionedScanGapSpan`, `TestRunRegistryUpdateScanInventory` (all in `cmd/pqc/`).
- Fresh-clone build works: `git clone ~/workspace/pqc-scan` → `go build ./cmd/pqc` → `pqc version` reports `1.1.0` (read-only scanner; stdlib only).
- W-0 scope holds: no daemon / email / webhook / SMTP / issue-creation code anywhere in `cmd`/`internal` — the grep hits are false positives (`newState` matching "news", the scanner's email-address detection comments, `net/http` only in `run_registry.go` for a user-passed URL and in `probe.go` for explicit host probing, both by design).

## P3 — scan claiming a version no trusted registry holds is refused (FIXED, verified live)

ML-KEM lab, store at 2.0.2e, honest state at 2.0.1:

| Case | Result |
|---|---|
| Forged top-level-only `9.9.9` / `2.0.3` / `2.0.1.5` | **exit 1, loud refusal**: "scan claims registry \"X\" but no trusted registry at that version is available (active registry \"2.0.2\", previous version \"2.0.1\"): the recorded transition cannot be verified from signed material — re-scan under the active registry". State stays 2.0.1, no `alerts.json` written. |
| Forged both-strings `9.9.9` / `2.0.3` / `2.0.1.5` | **exit 1, same loud refusal**, state stays 2.0.1, no `alerts.json` written. |
| Forged both-strings `1.5.0` (old version) | **exit 1, gap-alert path preserved**: Advisory status-change ML-KEM-768 + Action verification-gap naming the `1.5.0 -> 2.0.1` step. |
| Honest control (true 2.0.0 scan), 3× fresh | **exit 1, identical every time**: Advisory status-change ML-KEM-768 + Action verification-gap (`2.0.0 -> 2.0.1` step), **no HQC-256 alert in any run**. m5 deterministic. |
| Scan claiming exactly `PreviousVersion` (`2.0.1`) | **exit 0, "no alerts"** — the embedded registry matches the claim, the binding check passes, the transition is fully verified. The P3 condition does not over-refuse at its boundary. |
| Genuine 2.0.2 (real `rescore` under the lab store) | **exit 0, "no alerts"**. |
| Manifest-less active registry (genesis-only store), forged `9.9.9` | **exit 1, same loud refusal** (previous version shown as `""`), state stays 2.0.1. The empty-`PreviousVersion` branch behaves as the code comment claims. |

The fix is the judge's one-condition fix, implemented exactly as specified: `claimRegistriesForScan` empty AND claimed version ≥ `previousVersionOf(activeReg)` → loud refusal; claimed below `PreviousVersion` → gap-alert path; unversioned scans exempt. Both places where fix round 8 claimed the gap mechanism covers the no-candidates case fail-closed are corrected (the `claimRegistriesForScan` comment now says "ONLY when the claimed version is below the active feed's PreviousVersion (P3, judge r7); at or past PreviousVersion the caller refuses loudly instead", and the runWatch comment says the same). The remaining `fail-closed` mentions in `run_watch.go` are unrelated mechanisms (de-dup re-raise, feed-error re-raise, FeedHash verification) and are genuine fail-closed paths.

## m1 — check 5 wired via `--scan` (FIXED, verified live)

- `pqc registry update reg-2.0.2-noed.yaml --store S5 --scan baseline.json` → **exit 1, check 5 refusal**: "feed removes algorithm(s) present in the inventory: Ed25519 — a registry without them cannot score them".
- Same feed without `--scan` → **exit 0, installs**. A subsequent `watch` against that store → **exit 1, W-12 refusal**: "registry 2.0.2 does not cover algorithm(s) present in the stored scan: Ed25519 — re-scan with a registry that covers them … (a finding is never silently scored as gone)".
- README lines 147–148 state the rule ("when `registry update --scan <scan.json>` names the inventory; without `--scan` check 5 is skipped at install time and W-12 is the backstop"), and the usage text lists `[--scan file]`. Wording matches behavior.

## m2 — unversioned scan names the gap span plainly (FIXED, verified live)

Unversioned scan (both `registry_version` values stripped) in both labs: **exit 1, verification-gap alert**. The warning reads "the recorded transition from **an unversioned scan** to registry 2.0.2 … **the step before 2.0.1** was not checked against signed material"; the scoped line reads "no alerts in the verified step 2.0.1 -> 2.0.2; **the step before 2.0.1** was NOT checked"; the gap alert's `source` (title) reads "verification gap: transition **from an unversioned scan** to 2.0.1 not checked against signed material" and its `detail` reads "**the step before 2.0.1** was not checked…". The garbled "the  -> 2.0.1 step" appears nowhere. Versioned spans are byte-identical to the pre-fix rendering ("the 2.0.0 -> 2.0.1 step", verified in the P1 control).

## m5 — true-scan control determinism (CONFIRMED)

Honest ML-KEM control run 3× from fresh states: identical output every time (ML-KEM-768 status-change + verification-gap, no HQC-256 alert). No nondeterminism found. The judge's one-off HQC alert does not reproduce.

## Earlier state still holds (regression checks, live)

- **P2 (judge r6):** forged top-level-only scan (2.0.0 → 2.0.2, plan stamp 2.0.0) in the HQC lab → **exit 1, loud refusal** ("its plan was built under registry 2.0.0"), state stays 2.0.1, no `alerts.json`.
- **P1 (judge r5):** true-scan control in the HQC lab → **exit 1, verification-gap alert only**; run twice on the same state dir, the alert repeats and the history holds **exactly 1 entry** (no duplication).
- **Residual (a) boundary:** both-strings forgery to 2.0.2 in the ML-KEM lab → **exit 1, plan mismatch** ("its plan does not match a re-score under that registry"). The both-strings forgery still suppresses only the epistemic gap alert, never a material alert — the review-r9/judge-r7 acceptance stands at this commit.

## v0.1 regression spot-check — M1 extensionless keys (HOLDS)

Fresh `ssh-keygen -t ed25519` keys named `mykey`, `work_ed25519` in a fresh directory: scan finds **2/2**, both `Ed25519`, `quantum-vulnerable`.

## Minors carried / open (ship-step, not gate-blocking)

- **m3 (judge r7, carried):** `baseline.json` stale by 1 finding (SHA-256 at `cmd/pqc/run_watch.go:42`, missing since `e188ce8`) + 3 line shifts; `pqc diff` shows `+1 added, -0 removed, ~3 changed`; `pqc check` passes exit 0 ("passed (1 added finding(s), none denied)"). Refresh at the ship-time demo re-scan.
- **m4 (judge r7, carried):** the Pages demo still has no v1.1 content — spec §10 done-criterion 5 (recorded downgrade alert on the demo page) is the outstanding ship-step item.

## Counts

- Suite: 271 PASS, 0 fail; `go vet` clean; `gofmt` clean.
- Live repros run: 22 (P3 matrix 6, 1.5.0 1, honest control 3, boundary 2.0.1 1, genuine 2.0.2 2, manifest-less 1, P2 1, P1 2, m1 3, m2 2) + audit spot-checks (comments, README, usage) + M1 repro 1 + fresh-clone build 1 + W-0 grep 1 + baseline diff/check 1.
- Blockers: 0. Majors: 0. Minors: 2 (both ship-step).
