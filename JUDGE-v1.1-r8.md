# Judge report — pqc-scan v1.1 watch, round 8

- **Verdict: NOT-SHIP**
- **Counts: 0 Critical, 2 Major, 4 Minor** (m3–m4 are the carried ship-step minors)
- **Commit judged:** `0ce2832` ("v1.1 watch: refuse scans claiming a version no trusted registry holds (judge r7 NOT-SHIP fix)"), branch `main`, `~/workspace/pqc-scan/`
- **Date:** 2026-12-04
- **Prior reports read:** `JUDGE-v1.1-r7.md` (NOT-SHIP, P3 + 5 minors), `REVIEW-v1.1-r10.md` (READY 0/0/2), `JUDGE-v1.1-r6.md`, `JUDGE-v1.1-r5.md`, `JUDGE-v1.1-r4.md`
- **Spec:** `~/workspace/pqc-wedge/ASSESSMENT-watch-v1.1.md`, esp. §5 (exit code is the primary alert channel) and §7 invariant 7 (inconsistent state must re-alert from scratch)
- **Lab:** `/tmp/judge-r8/` — own keypair keyJ8 (fingerprint `6b3591b5dc86b71d`, distinct from the maintainer key, which was not read, copied, or output) plus keyB (`20ad8b3e967a207a`). Feeds built from the embedded 2.0.1 bytes and signed with keyJ8 via `scripts/sign-feed.go`: 2.0.0 (HQC-256 approved/high), 2.0.1 (genesis, = embedded bytes), 2.0.1m (ML-KEM-768 watch/medium at 2.0.1), 2.0.2c (embedded bytes at 2.0.2, manifest previous 2.0.1 + previous_hash of 2.0.1), 2.0.2d (ML-KEM-768 downgraded at 2.0.2, chained to 2.0.1), 2.0.2e (2.0.1m bytes at 2.0.2, chained to 2.0.1m), 2.0.2-noed (Ed25519 removed), 2.0.2-gap (wrong previous_hash), 2.0.2-future (date 2099-01-01), 2.0.2-nosrc (one confidence_source removed), 2.0.2-nomanifest (no feed block). Real scans of the repo under each registry (39 findings, agility 40). Stores S1 (2.0.1 → 2.0.2c), S1m (2.0.1m → 2.0.2e), S1d (2.0.1 → 2.0.2d); honest baseline states ST / STm at 2.0.1 (established via `watch --registry`, empty history, no state forgery). Binary built from `0ce2832` (Go 1.26.0).
- **Method:** live repros only. Every finding below was run against the built binary; code was read only to target the attacks and to pin the root cause.

---

## Major findings

### P4 — NEW: `alerts.json` oscillates — the write path drops already-raised alerts on every second run

**Severity: Major. Blocks shipment.** The alert artifact — the file CI uploads and the user reads, which the spec defines as "the current alert set" — deterministically omits a named, current, material alert on every second run, with no user action in between. The exit code never lies (exit 1 on every run, via the gap alert), so this is not a silence path and not Critical. But the artifact alternates between full disclosure and a gap-only record, and the tool's own next run flags its own previous output as tampered. That breaks the contract the last three rounds built: an alert counts as raised only when it is in BOTH the history and `alerts.json`, and the README promises "otherwise the prior alerts are preserved".

**Repro (ML-KEM lab, store S1m at 2.0.2e, honest state STm at 2.0.1, true 2.0.0 scan, same state dir, four consecutive runs):**

| run | exit | `alerts.json` contents | history entries |
|---|---|---|---|
| 1 | 1 | status-change ML-KEM-768 + verification-gap | 2 |
| 2 | 1 | **verification-gap only** — the ML-KEM-768 alert is gone | 2 |
| 3 | 1 | status-change ML-KEM-768 + verification-gap (re-raised, with a loud stderr warning that the alert is "recorded in the alert history but alerts.json does not hold it") | 2 |
| 4 | 1 | **verification-gap only** again | 2 |

Period 2, deterministic, verified across two independent sequences (the first sequence's run-2 stdout says "1 alert(s) — see alerts.json"; the md5 of stdout is identical across fresh repeats, so this is not nondeterminism — the earlier three-md5 spread in this session was the state-dir path embedded in the output, re-run with a fixed path it is byte-identical).

**Second witness, independent mechanism (r4 m2 flow).** Good store, failed install records `last_error`, watch raises the feed-verification-failed alert (`alerts.json` = [feed-verification-failed, verification-gap]). Clear `last_error` in the store, re-run: the tool prints the designed warning — "a feed-verification failure was recorded for registry 2.0.2, but the feed store no longer reports one — the store's last_error was cleared without a version advance; **the alert stands in alerts.json**" — and in the same run its write drops the feed-verification-failed alert from `alerts.json` (file afterwards = [verification-gap] only). The warning's central claim is falsified by the tool's own write in the same run. The next run re-raises the alert from history. Same oscillation.

**Root cause (read, then proven live).** `runWatch` calls `watch.WriteAlerts(stateDir, activeReg.Version, feedDate, newAlerts, stderr)` — passing ONLY the alerts decided by *this* run. `WriteAlerts`' M4 preservation rule fires only when `len(alerts) == 0` (existing file non-empty, version not strictly advanced → preserve and return). When `newAlerts` is non-empty — here, just the repeating gap alert — the file is overwritten with only `newAlerts`, and any already-raised alert de-dup suppressed out of `newAlerts` is deleted from the artifact. The no-gap demo flow never triggers this (run 2 decides nothing → preservation fires), which is why no earlier round saw it: the trigger is a *repeating* alert (the gap, by design) coexisting with an already-raised alert — i.e. exactly the standing-gap production scenario the gap alert was built for. The tool then violates its own r4-M2 invariant by its own write, and self-heals on the next run via the re-raise path — hence period 2.

**What it refutes.** README (trust model): "A run that fails verification, or that checks an older registry than the one that raised alerts, never clears the alert record: `alerts.json` is only overwritten with an empty set when the registry version strictly advanced past the version it records — otherwise the prior alerts are preserved and the run warns loudly." The run-2 write clears a prior alert without any version advance and without warning. And: "clearing that flag warns loudly while the alert stands" — the alert does not stand; the same run's write removes it. Spec §5: "`alerts.json` / `alerts.md`: the current alert set". The run-2 file is not the current alert set. README (de-dup): "A history entry with no matching alert in `alerts.json` is re-raised with a loud warning" — the tool manufactures that exact condition against itself on every second run.

**Bounded general fix (for fix round 10).** The M4 preservation rule must apply whenever the checked registry did not strictly advance past the recorded version, not only when `newAlerts` is empty: `alerts.json` must always hold the union of (alerts already in the file for the current version) + `newAlerts`, minus only gap alerts cleared by a re-scan and alerts superseded by a strict version advance. The merge belongs in `WriteAlerts` (or at the `runWatch` call site) so every writer — including the feed-error path — gets it. Regression test: the four-run sequence above must hold both alerts in the file on every run, with no re-raise warning on run 3.

### P5 — NEW: the gap alert's "on record" lookup never matches re-derived alerts, so the r5 discrimination never engages in the direct-upgrade flow

**Severity: Major. Blocks shipment.** The r5 fix's core promise was that the gap alert's text discriminates the honest flow ("1 alert(s) on record: status-change ML-KEM-768 — was already raised") from the forged flow ("0 alert(s) on record … was never raised"). In the direct-upgrade flow — old scan, first check at the new feed version, which is the normal case that produces a gap alert at all — the gap alert says "0 alert(s) on record … was never raised" on every run, even though the ML-KEM-768 alert WAS raised and sits in the history. Honest and forged gap texts are byte-identical in this flow. The r5 P1 discrimination failure is re-opened in the most common case.

**Repro (same ML-KEM lab as P4).** Run 1 raises both alerts; the gap alert's detail already says "0 alert(s) on record in the alert history for that step — a weakening in that step, if any, was never raised" (understandable on run 1: the ML-KEM alert is being raised in the same run, the history does not yet hold it). Runs 2, 3, 4 — history now holds the ML-KEM-768 entry — the gap alert's detail *still* says "0 alert(s) on record … was never raised", verbatim, on every run. For comparison, the forged-state gap alert (empty history) says the identical sentence. The text cannot discriminate forgery from staleness here, which is exactly what judge r5's P1 blocked on.

**Root cause (read, then proven live).** `newVerificationGapAlert` collects on-record alerts by `h.RegistryVersion != partial.To` — it only counts history entries recorded at exactly `partial.To` (2.0.1). But alerts decided by the re-derivation path (`verifyRecordedTransition`) are recorded at the *active* version (`runWatch` appends history entries with `RegistryVersion: activeReg.Version` = 2.0.2). The lookup's own comment asserts "history entries are recorded at the version the run checked when it raised them, so an alert about the From -> To transition is recorded at To" — that premise holds only when the alert was raised by a check *at* To. When it was raised by re-derivation at a later version, the premise is false and the lookup misses. Judge r6's honest counterpart discriminated only because that lab had run a check at 2.0.1 first (entries recorded at To); no check at To ever runs in the direct-upgrade flow, so the discrimination can never engage there.

**Bounded general fix (for fix round 10).** The on-record lookup must find alerts decided for the unchecked span even when recorded at the active version — e.g. match history entries by (alert type + affected algorithms) for entries recorded at versions ≥ `partial.To`, or record re-derived alerts at `partial.To`, or carry the step in the history entry. Whichever shape: the ML-KEM lab's honest gap alert must name the ML-KEM-768 alert as on record on run 2+, while the forged-state gap alert still says "0 alert(s) on record". Regression test: the four-run sequence from P4, asserting the gap detail names the ML-KEM alert from run 2 onward.

**P4 and P5 together.** On even runs in the ML-KEM lab, the artifact contains ONLY the gap alert, and that gap alert asserts the weakening "was never raised" — the named material alert is entirely absent from the artifact, and the one alert present actively denies it was raised. The exit code (1) is the only surviving signal. Neither finding alone manufactures an all-clear; together they leave the artifact oscillating between full disclosure and a record that denies the weakening was raised.

---

## P3 — FIXED, re-verified with boundary probes (judge r7's one-condition fix holds)

HQC lab (store S1 at 2.0.2c, honest state ST at 2.0.1) and ML-KEM lab (store S1m at 2.0.2e, state STm at 2.0.1), all against `0ce2832`:

| scan | result |
|---|---|
| genuine `scan200` (claims 2.0.0) | exit 1, verification-gap Action alert |
| forged `registry_version` → `9.9.9` / `2.0.3` / `2.0.1.5` (top-level only) | **exit 1, loud refusal** ("scan claims registry \"X\" but no trusted registry at that version is available (active registry \"2.0.2\", previous version \"2.0.1\")"), state stays 2.0.1, `alerts.json` untouched (0 alerts) |
| forged → `9.9.9` / `2.0.3` / `2.0.1.5` (both strings) | **exit 1, same loud refusal**, state stays 2.0.1 |
| forged → `1.5.0` (old, nonexistent, top-level and both) | exit 1, gap alert naming the `1.5.0 -> 2.0.1` step (old-version flow preserved) |
| forged both strings → `2.0.1` | exit 0 (residual (a), as reviewed) |
| forged top-level-only → `2.0.1` | exit 1, refusal ("its plan was built under registry 2.0.0") |
| forged top-level-only → `2.0.2` (P2) | exit 1, refusal (plan stamp mismatch) |
| genuine 2.0.2 scan (scored under the lab store's own 2.0.2 bytes) | exit 0, "no alerts" |
| genuine 2.0.1 scan (claims exactly `PreviousVersion`) | exit 0, "no alerts" (no over-refusal at the boundary) |

**Boundary probes on the P3 condition** (claimed version vs `PreviousVersion` 2.0.1; all exit 1, none silent): `2.0.0.999`, `2.0.0.1`, `1.9`, `0.9.9` → gap-alert path; `2.0.1.0`, `2.1`, `2.0.2.0`, `02.0.2`, `v2.0.2`, `abc`, `2.0.1 ` (trailing space) → loud P3 refusal. `CompareVersions` is strict in the fail-closed direction for every malformed string tried (non-numeric segments fall back to lexicographic comparison, which sorts above the numeric `PreviousVersion`; equal-numeric-but-different-string segments like `02` vs `2` return 1, not 0).

**P3 via `--registry` file** (forged 9.9.9, `--registry reg-2.0.2c.yaml`): exit 1, same loud refusal — the branch applies in the explicit-registry path too. **Manifest-less active registry** (2.0.2 installed via `--allow-feed-gap`, no feed block): forged 9.9.9 → exit 1 refusal (previous version shown as `""`); see m2 for the honest-scan consequence.

**Materiality re-proven (ML-KEM lab).** True `scan200`: exit 1, two alerts — Advisory status-change ML-KEM-768 (named) + verification-gap Action. Forged-999 (top-level and both-strings): exit 1 refusal, state unadvanced, no alerts written. Rescore witness (`rescore --scan scan200 --store S1m --old-registry reg-2.0.0.yaml`): 2 registry changes (HQC-256, ML-KEM-768), 1 wave change — the weakening is real and the fix refuses instead of suppressing it.

**First-run poisoning:** fresh state + forged-999 scan → exit 1 loud refusal ("no prior registry state to compare against"). Not exploitable.

**Both-strings forgery — ACCEPTED RESIDUAL, stands.** Both-strings forgery to 2.0.2 in the ML-KEM lab → exit 1 plan mismatch ("its plan does not match a re-score under that registry"). Both-strings to 2.0.1 → exit 0, because the file is content-identical to a genuine 2.0.1 scan for this inventory (the binding check compares Plan/Findings/Mosca/Agility by DeepEqual, and the HQC downgrade does not change any derived output for this inventory). It can suppress only the epistemic gap alert, never a material alert. The review-r9/judge-r7 acceptance stands at this commit.

**Narrow configuration (b) — VERIFIED REAL (again).** Honest `--registry` baseline + store advance → exit 1 with both alerts (Advisory status-change HQC-256 named + verification-gap Action). Doubly-forged recorded registry (2.0.2c bytes relabeled to version 2.0.0 inside the file, `feed_hash` consistent with those bytes) → exit 1, verification-gap Action alert only, naming the unchecked 2.0.0 → 2.0.1 span; the HQC weakening is not named, but the disclosure survives. Matches the r7 acceptance.

## Sixth judge's P2 repro — RE-VERIFIED, all four controls hold

Forged top-level-only scan (2.0.0 → 2.0.2, plan stamp 2.0.0) → exit 1 loud refusal. True-scan control → exit 1 gap alert. Genuine 2.0.2 scan → exit 0. Different `--lifetime`/`--migration` flags on the genuine scan → exit 0 (verified in the fixer's test suite; the binding check uses the scan's own Mosca flags).

## Earlier judges' repros — ALL STILL REFUSE OR RE-ALERT (except P4/P5, above)

| repro | result |
|---|---|
| r1 M1 — store registry tampered, hash recomputed, stale `.sig` (parse-preserving tamper: one confidence_source string edited) | exit 1, **check 1 signature refusal** at load, in both `watch` and `rescore`. (A byte-flip inside an algorithm ID instead breaks the strict parser first — same exit 1, different check; the signature path was verified with the parse-preserving tamper.) |
| r1 M2 — rollback store (state at 2.0.2, store at 2.0.1) | exit 1, loud rollback refusal naming versions |
| r1 M3 — keyB-signed store under keyJ trust | exit 1, fingerprint mismatch ("possible silent key swap"); under keyB → exit 0 |
| r1 M4 — tampered store preserves prior alert | exit 1 refusal; `alerts.json` still holds both prior alerts (verified with the parse-preserving tamper) |
| r2 M1 — forged feed-state version `9.9.9` / date `1999-01-01` | exit 1, store-inconsistent, naming the exact mismatch |
| r3 M1 — forged `last-registry.yaml` (2.0.2 bytes, honest `FeedHash`) | exit 1, hash mismatch vs recorded `feed_hash` |
| r3 M2 — emptied store | `watch` exit 1 (P3 refusal on the embedded fallback: active 2.0.1, previous `""`); `rescore` delete-only-`registry.yaml` and delete-only-`feed-state.json` → exit 1 ("no registry installed in store"); see m1 for the only-.sig variant |
| r4 M1 — consistent registry+hash forgery, A1 (recorded registry + hash forged to 2.0.2d) | exit 1 (version-agreement check fires first: recorded version 2.0.2 vs state 2.0.1); A2 (wholesale: version forged to 2.0.2 + empty history) → exit 1, **exactly the r6 reproduction: 1 status-change alert (ML-KEM-768) + gap alert re-raised, history 2 entries** |
| r4 M2 — forged history claiming ML-KEM-768 already fired | exit 1, both alerts re-raised (status-change + gap) |
| r4 m1 — truncated `alerts.json` after a genuine alert run | exit 1, both alerts restored |
| r4 m2 — cleared `last_error` | exit 1 with the loud warning ("the alert stands in alerts.json") — **but see P4: the same run's write drops the feed-error alert from the file, falsifying the warning** |
| r5 P1 — unchecked-prefix gap | true-scan control raises the gap alert; honest `--registry` flow raises it too; repeats with exactly 1 gap history entry |
| r6 gap-suppression — forged gap history entry | gap alert still raised, exit 1, text still "0 alert(s) on record" (see P5 for why that text is now suspect) |
| r6 gap-suppression — fake gap history on a settled state | exit 0, no false alarm (verified on a clean store; an earlier exit-1 run in this session was my own store polluted by a refused rollback install recording `last_error` — not a tool defect) |
| r6 gap-suppression — state deletion | exit 1, loud refusal ("no prior registry state to compare against") |
| r6 B1/B2 — `--registry` forgery, unchecked prefix | re-alerts / gap alert, exit 1 (see config (b)) |
| r7 m5 — true-scan control determinism | identical stdout across 3 fresh runs with a fixed state path (earlier md5 spread was the state-dir path in the output). No nondeterminism found. |

## Feed trust at install — checks 1–6 all refuse (live)

- **Check 1 (signature):** edit-after-sign → refused at check 1; keyB-signed feed under keyJ trust → refused at check 1; unsigned (no `.sig`) → refused.
- **Check 2 (rollback):** installing 2.0.1 over a 2.0.2 store → refused.
- **Check 3 (hash chain):** wrong `previous_hash` → refused; `--allow-feed-gap` accepts **loudly** (stdout note + recorded in `feed-state.json`).
- **Check 4 (strict parser):** confidence without source/date → refused.
- **Check 5 (inventory removal) — WIRED, verified live:** `pqc registry update reg-2.0.2-noed.yaml --scan <real scan>` → exit 1, check 5 refusal ("feed removes algorithm(s) present in the inventory: Ed25519"). Without `--scan` → installs, and the W-12 backstop holds (`watch` and `rescore` both exit 1: "registry 2.0.2 does not cover algorithm(s) present in the stored scan: Ed25519"). `--scan` with a missing file / corrupt JSON / CBOM → exit 1 with a specific error. `--scan` with a scan whose inventory lacks Ed25519 (different repo, or empty findings) → installs — that is the operator's explicit inventory choice, and W-12 still refuses at watch/rescore time with the real scan. README + usage text state the backstop.
- **Check 6 (future date):** feed dated 2099-01-01 → refused ("a feed is not a time machine").
- **Key rotation story:** `--verify-key` paths verified (keyJ-signed store under keyJ works; under the embedded maintainer key it fails check 1 with a fingerprint mismatch; keyB store accepted under keyB).

## Watch alert semantics — no false silence / no false alert found beyond P4/P5

- **De-dup:** honest de-dup works (a genuinely raised alert is not repeated as a *new* alert on the next run) — but see P4 for what the file does with it.
- **First run on an already-weakened registry:** baseline establishes at the current registry with no alerts (correct — nothing moved relative to anything known); the next feed update alerts normally.
- **Corrupt state:** missing/corrupt state re-checks from the stored scan's version and may re-alert (W-13); verified via the damaged-state warning path in the r4M2 re-raise run.
- **Unversioned scan:** gap alert, exit 1, fail-closed; the span now reads "the step before 2.0.1" / "from an unversioned scan" in the warning, scoped line, and gap alert title/detail — the garbled "the  -> 2.0.1 step" appears nowhere (m2 fixed, verified live in both labs; versioned spans byte-identical).

## Rescore integrity

- **Outputs from an unverified registry:** refused — rescore against a store whose key fingerprint mismatches the verifying key → exit 1; rescore against a registry that drops an inventory algorithm → exit 1 loud refusal (W-12).
- **No re-probe or re-scan anywhere:** `rescore` and `watch` re-score stored findings only.
- **W-18 determinism:** two identical rescore runs produce byte-identical output trees (`diff -r` clean).
- **Witness path:** `rescore` without `--old-registry` reports `diff_available: false` and empty `registry_changes` by design ("nothing is invented"); with `--old-registry reg-2.0.0.yaml` the witness shows 2 registry changes (HQC-256, ML-KEM-768) + 1 wave change.

## W-0 scope — HOLDS

Grep for daemon / email / SMTP / webhook / issue creation / auto-fetch / news / RSS / re-probe / hosted / HTTP server across `cmd` + `internal`: no hits except state-file writes and one plan-rollback guidance string ("re-probe to confirm the classical fallback"). `net/http` only in `run_registry.go` (user-passed URL fetch) and `internal/probe` (explicit host probing), both by design. Three commands, no daemon, exit code + alert file + stdout only.

## v0.1 regressions — spot-checks hold

- **M1 extensionless keys:** directory with two extensionless private-key files (`mykey`, `work_ed25519`, real Ed25519 keys) → scan finds **2 findings (2 quantum-vulnerable)**. Holds.
- **M5 baseline tamper:** editing `baseline.json` (one finding's algorithm changed) → `pqc check` exits 1 (uncommitted-changes refusal). Restored baseline → passes ("1 added finding(s), none denied"). Holds.

## Signing key — design honestly stated

The maintainer private key was **not** read, copied, or output (per the brief). README states the single-signer limitation plainly: pinned key in the binary, rotation via release with a signed rotation notice, no in-feed rotation, and the compromised-key window stated as a known gap — *"if the signing key is compromised, users must upgrade the binary to get the new key, and a feed signed with the compromised key before the rotation lands is indistinguishable from a legitimate one"* — plus the load-time monotonicity backstop. Honest; nothing buried.

## Suite / toolchain

- `go test -race -count=1 ./...`: **271 top-level PASS, 0 FAIL**; `go vet` clean; `gofmt` clean. Fresh-clone build works; `pqc version` reports 1.1.0.

---

## Minors

- **m1 — Rescore treats a store reduced to only its `.sig` as "no store" and falls back to embedded with exit 0.** `storeHasFiles` checks only `registry.yaml` / `feed-state.json`, so a store with only the `.sig` left is indistinguishable from never-had-a-store. The output labels the source ("registry 2.0.1 (embedded)"), so it is disclosed, not silent — but it contradicts the r3 claim that every emptied-store variant refuses in both commands. `watch` on the same store still refuses (P3 branch on the embedded fallback). Low severity; the fix is either to treat a lone `.sig` as a damaged store (refuse) or to record the exception in the README.
- **m2 — Honest old scan vs a manifest-less active registry is refused rather than gap-alerted.** After a `--allow-feed-gap` install of a feed with no manifest, a genuine 2.0.0 scan is refused by the P3 branch (previous version `""` sorts below every claim) instead of taking the gap-alert path — the gap mechanism cannot name a span without a `PreviousVersion`. Fail-closed, loud, with a re-scan instruction; the honest flow recovers by re-scanning. Observation only, not a silence path.
- **m3 (carried, review r10) — Stale `baseline.json`.** 1 finding missing (SHA-256 at `cmd/pqc/run_watch.go:42`) + 3 line shifts; `pqc check` passes exit 0 ("1 added finding(s), none denied"). Refresh at ship-time demo re-scan.
- **m4 (carried, review r10) — Demo content.** Spec §10 done-criterion 5 (recorded downgrade alert on the demo page) is the outstanding ship-step item.

---

## What fix round 10 must do (re-judge criteria)

1. **P4 fix:** `alerts.json` (and `alerts.md`) must hold the current alert set on every run — merge prior alerts for the current version with `newAlerts` instead of overwriting with `newAlerts` only. Re-judge must re-run: the four-run ML-KEM sequence (both alerts in the file on every run, no re-raise warning on run 3) and the r4m2 clear-`last_error` flow (the warning "the alert stands in alerts.json" must be true after the run).
2. **P5 fix:** the gap alert's on-record lookup must find alerts decided for the unchecked span even when recorded at the active version. Re-judge must re-run: the ML-KEM lab's honest gap alert must name the ML-KEM-768 alert as on record from run 2 onward, while the forged-state gap alert still says "0 alert(s) on record".
3. Ship-step (coordinator, not the fixer): refresh `baseline.json` at ship-time re-scan; finish the demo-page downgrade alert (m4).

## Files / evidence

- Report: `~/workspace/pqc-scan/JUDGE-v1.1-r8.md` (this file, **not committed**).
- Lab (ephemeral, `/tmp/judge-r8/`): binary `pqc` (from `0ce2832`), keypairs `keyJ8`/`keyB`, feeds `reg-*.yaml` + `.sig`, scans `scans/`, stores `S1`/`S1m`/`S1d`/`S1c`/`S1mc`, states `ST`/`STm`, case dirs `cases/state-*`. Setup: `setup.sh`; case matrix: `cases.sh`; install checks + earlier repros: `runner2.sh`; redos: `runner3.sh`.
- Note for the coordinator: the shared store `S1` in this lab acquired a `last_error` from my own refused rollback-install probe (check 2); any run against it after that point raises a feed-verification-failed alert by design. The clean-store redos (`S1c`/`S1mc`) confirm the affected results; the polluted-store runs are not tool defects. The repo working tree was verified clean after the M5 tamper check (only `REVIEW-v1.1-r10.md` untracked, as before).
