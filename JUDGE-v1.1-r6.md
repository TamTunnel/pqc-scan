# Judge report — pqc-scan v1.1 watch, round 6

- **Verdict: NOT-SHIP**
- **Counts: 0 Critical, 1 Major, 2 Minor**
- **Commit judged:** `7706792` ("v1.1 watch: raise the unchecked-prefix gap as a persistent alert (judge r5 NOT-SHIP fix)"), branch `main`, `~/workspace/pqc-scan/`
- **Date:** 2026-12-04
- **Prior reports read:** `REVIEW-v1.1-r8.md` (READY 0/0/0), `JUDGE-v1.1-r5.md`, `JUDGE-v1.1-r4.md`, `JUDGE-v1.1-r3.md`, `JUDGE-v1.1-r2.md`, `JUDGE-v1.1.md`
- **Spec:** `~/workspace/pqc-wedge/ASSESSMENT-watch-v1.1.md` (probes W-0–W-21), esp. §5 (exit code is the primary alert channel) and §7 invariant 7 (inconsistent state must re-alert from scratch)
- **Lab:** `/tmp/judge-v11-r6/` — own keypair keyZ (fingerprint `c6f3894c924ae8b8`), feeds 2.0.0 / 2.0.1 / 2.0.1d / 2.0.2c / 2.0.2c2 / 2.0.2d / 2.0.3 built from the embedded 2.0.1 bytes and signed with keyZ via `scripts/sign-feed.go`. Binary built from `7706792` (`pqc version 1.1.0`). Real 2.0.0-scored scan (39 findings, agility 40, HQC-256 in plan) produced by `pqc scan --registry reg-2.0.0.yaml`. The maintainer private key at `~/.pqc/signing.key` was never read, copied, or output.
- **Method:** live repros only. Every finding below was run against the built binary; code was read only to target the attacks and to pin the root cause.

## The one blocker

### P2 (Major, NEW) — A forged scan version clears the gap alert: one string edit in `scan.json` silences a real weakening, no state forgery needed

**What the fix round 7 claims.** The README states the `verification-gap` alert "repeats on every run until the user re-scans under the current registry or deletes the state". Review r8 verified the honest clearing path (re-scan) live. Neither the fix nor the review tested whether the alert's *clearing condition* can be forged.

**The repro.** Honest state at 2.0.1 (real 2.0.1 bytes as `last-registry.yaml`, tool-computed `feed_hash`, empty history — no state forgery at all) + store at signed 2.0.2c + scan whose *only* change from the real 2.0.0-scored scan is `registry_version: "2.0.0"` → `"2.0.2"` (findings untouched, 39 findings):

```
$ pqc watch --scan scen/scan202fake/scan.json --state scen/A3b --store scen/P1-store --verify-key keys/keyZ.pub
pqc watch: checked registry 2.0.2 (feed date 2026-12-03): no alerts; agility 40 -> 40
exit=0
```

`alerts.json` is `[]`; the state advances to 2.0.2 as fully verified. No warning, no trace. The same run with the *true* scan (control, only the version string differs) exits 1 with the `verification-gap` Action alert ("0 alert(s) on record … was never raised"). The forged-state variant (P1's forged state + fake scan) behaves identically: exit 0, "no alerts".

**The weakening is real, current, persistent, and plan-recommended** — the same HQC-256 approved/high → watch/medium weakening P1 proved. And the tool already holds the witness to the lie: the fake scan's stored plan still says HQC-256 approved/high (2.0.0 semantics) while the current registry says watch/medium. Judge r5 noted this witness ("the stored scan's own plan … is also a surviving witness, but `rescoreResult` never compares the stored plan against the re-scored plan") — it is still never compared.

**Root cause (read in `cmd/pqc/run_watch.go` after the live repro).** The gap decision takes the scan's `registry_version` as its sole "from" side: `PartialTransition.From` is documented as "stored scan's registry version". When the scan claims 2.0.2, the transition 2.0.2 → 2.0.2 is empty, so no partial transition is computed and no gap alert fires — regardless of the state's recorded 2.0.1. The state version *is* used for the rollback check (active < state → refuse), but there is no check that the scan's version is consistent with the state's version, nor with the scan's own content. The scan's version claim is unauthenticated input to a trust decision, exactly the defect class rounds r1–r5 closed everywhere else.

**Threat-model answer, stated plainly.** The scan is a user-supplied input the tool never promised to authenticate, and an attacker with scan-file write access can already delete findings — a strictly worse falsification. That does not save this finding, for three reasons. (1) Deleting findings is *visible* in the re-scored outputs; the version rewrite is *invisible* — the inventory is intact, only one metadata string lies, and the tool's own verdict is "no alerts". (2) The capability (write one string in a JSON file in the user's own scan output directory) is the same class as state-dir write access, which the entire judge series treats as in-threat-model — the gap alert was built to survive exactly that class of tampering. (3) The fix round's persistence claim ("clears only on re-scan/state deletion") is a promise about the *alert*, and it is false: the alert also clears on a scan-version edit. A gap alert that can be cleared by editing the input it is supposed to guard manufactures assurance for the exact weakening it exists to surface.

**The general fix (bounded, one round).** Bind the scan's claimed version to its content before letting it clear a gap. Two acceptable shapes; either satisfies the invariant:
- **(a, preferred) Verify by re-scoring.** When the scan's recorded version is ahead of the state's recorded version, compare the stored plan/agility against the re-scored plan under the current registry. A stored plan that still encodes the old registry's semantics (e.g. HQC-256 approved/high where the current registry says watch/medium) proves the scan was not genuinely scored under its claimed version → raise the gap alert (or refuse). The witness already survives in the scan file; use it.
- **(b) Treat scan-ahead-of-state as an unverified transition.** If the scan claims a version newer than the last verified state, raise the gap alert for the span state → scan (the honest re-scan flow then carries a gap alert until a *second* confirming run, or until the scan is re-established as a baseline — state the cost plainly). Simpler; taxes the honest flow.

Do not "fix" this by documenting that scans must not be edited — the defect is that an unauthenticated metadata string is the sole input to a trust decision, not the prose around it.

## What held (all re-run live against 7706792)

- **Judge r5 P1 (gap alert): FIXED, verified exactly.** Forged state at 2.0.1 + signed 2.0.2c + real 2.0.0 scan → exit 1, `verification-gap` Action alert ("0 alert(s) on record … was never raised") in `alerts.json` (detail serialized), `alerts.md`, and stdout; verified suffix still reported; repeats on run 2 and run 3 with exactly 1 gap history entry (no duplication). Honest counterpart discriminates: gap alert names "2 alert(s) on record: status-change HQC-256; status-change ML-KEM-768 — the weakening in that step was already raised".
- **Re-scan clears, verified.** Real re-scan under 2.0.2 → exit 0, stderr note "verification-gap alert for registry 2.0.2 cleared — the recorded transition is now fully verified (re-scan)", `alerts.json` empty, settled run exit 0 with empty stderr.
- **Gap-alert suppression attacks: all fail.**
  - Forged gap history entry (claiming the gap was already raised) in a forged P1 state → gap alert still raised, exit 1, and the text still says "0 alert(s) on record" — the forged entry is not counted as an on-record alert.
  - `alerts.json` truncated to a valid empty set after a gap run → next run re-raises the gap alert, exit 1, artifact restored.
  - Fake gap history entry on a settled state → no false alarm, exit 0. The gap alert is computed from the transition verification, not from history content.
- **State deletion is fail-closed, verified.** Fresh state + 2.0.0 scan + 2.0.2 store → loud refusal (exit 1, "no prior registry state to compare against … re-run pqc watch with --registry … to establish a baseline"), not a silent baseline. Same after deleting an alerted state and re-running. Deleting state does not launder the gap.
- **Judge r1 M1–M4: hold.** Tampered store (bytes + recomputed SHA + stale `.sig`) → both commands exit 1, check 1. Plain rollback (state anchored 2.0.2 + 2.0.1 store) → exit 1, rollback refusal naming versions. KeyB store under keyZ → exit 1, fingerprint mismatch; under keyW → exit 0 baseline. Tampered store → exit 1, `alerts.json` still holds the prior status-change alert.
- **Judge r2: holds.** Forged version `9.9.9` and forged date `1999-01-01` in `feed-state.json` → exit 1 with the specific mismatch wording. Unversioned scan → `rescore` exit 1, fail-closed.
- **Judge r3 M1–M2: hold.** Forged `last-registry.yaml` (2.0.2 bytes, honest hash) → exit 1, hash-mismatch wording. Emptied store (registry + feed-state deleted) → exit 1, embedded fallback refused as rollback.
- **Judge r4 M1–M2: hold.** Consistent forgery, no-op path (state forged to 2.0.2, real 2.0.2d bytes, matching hash, empty history) → exit 1, exactly 1 status-change alert re-raised, history exactly 1 entry. Forged alert history claiming ML-KEM-768 already fired → alert re-raised, exit 1.
- **Review r6 B1–B2: hold.** `--registry` forgery → re-alerts ML-KEM-768, exit 1, "was never raised" warning. Unchecked-prefix case → gap alert (see P1 above).
- **Judge r5 m2: FIXED.** Honest `--registry`-baseline + store-advance now alerts (HQC-256 + ML-KEM-768, exit 1, stderr empty) instead of refusing.
- **Install checks 1–6: hold.** Tampered → check 1; unsigned (no `.sig`) → check 1; rollback install → check 2; gap → check 3, accepted with `--allow-feed-gap` plus loud warning and recorded gap; sourceless → check 4; future-dated (2099) → check 6.
- **Alert semantics:** de-dup (W-8) holds; first run on an already-weakened registry baselines honestly, exit 0; garbage `watch-state.json` → warning + re-alert (per earlier rounds); W-18 determinism holds (two rescore runs byte-identical); W-0 scope holds (`net/http` only in `run_registry.go` user-passed URL fetch and `internal/probe`; no daemon, email, webhook, SMTP, or issue creation anywhere).
- **v0.1 regressions:** M1 extensionless keys hold live (fresh `ssh-keygen -t ed25519` keys named `id_ed25519`, `mykey`, `work_ed25519` → 3/3 Ed25519 findings); M5 baseline tamper holds (working-tree-edited `baseline.json` → exit 1, uncommitted-changes wording; repo restored clean).
- **Suite:** `go test -race -count=1 ./...` — **265 top-level PASS, 0 FAIL**; `go vet` clean; `gofmt` clean; fresh-clone build works; `pqc version` 1.1.0.
- **README single-signer assessment: honest.** Key rotation is pinned-key + rotation-via-release with a signed rotation notice; the compromised-key window is stated plainly, and load-time version monotonicity is the stated mitigation. Not buried.

## Minors

- **m1 (ship-step, still open from every round): Pages demo has no v1.1 content.** The demo site mentions neither the watch, rescore, nor 1.1. Fix at ship time per the v0.1 pattern.
- **m2 (docs, fail-closed direction): the README overpromises the delete-state path for clearing a gap alert.** It says the gap alert repeats "until the user re-scans under the current registry or deletes the state" — but deleting the state does not clear it: the next run refuses loudly ("no prior registry state to compare against") until a baseline is re-established with `--registry`. The re-scan path clears as documented; the delete path is a loud refusal, not a clear. Correct the sentence; not a silence path.

## Notes (verified, not findings)

- The gap alert's persistence held against every state-forgery attack in this round (forged history, truncated artifact, false-alarm injection, state deletion). The one input it still trusts blindly is the scan's own version string — that is P2.
- `rescore` was not found to re-probe or re-scan anywhere; it reuses stored probe results and makes no network call (W-21, per earlier rounds; spot-checked via the determinism run, not re-proven with networking disabled this round).
- Two of my own repro scripts failed on lab setup errors (a stale `.sig` after a feed rebuild, a missing `--verify-key` flag, a deleted state dir reused as a fixture); all were my errors, re-run correctly, and none indicate a tool defect. The refusal wording in each case was loud and specific, which is itself evidence the checks work.

## Bottom line

Six judge rounds closed every state-forgery silence path, and fix round 7's gap alert survives every attack on the state files themselves. The remaining hole is one layer out: the scan file's version string — the single unauthenticated input the gap decision still trusts. One string edit silences a real, current, persistent weakening with no state forgery at all, and the state advances to "fully verified". Ship is blocked until the scan's claimed version is bound to its content (fix (a)) or a scan-ahead-of-state transition is treated as unverified (fix (b)). The fix is small and general; this should be one more round, not a new cycle.
