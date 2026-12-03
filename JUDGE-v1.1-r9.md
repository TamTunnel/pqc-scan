# Judge report — pqc-scan v1.1 watch, round 9

- **Verdict: SHIP-WITH-FIXES**
- **Counts: 0 Critical, 0 Major, 3 Minor** (m2–m3 are the carried ship-step minors)
- **Commit judged:** `76433cd` ("v1.1 watch: alerts.json never drops a standing alert; gap on-record lookup sees re-derived alerts (judge r8 NOT-SHIP fix)"), branch `main`, `~/workspace/pqc-scan/`
- **Date:** 2026-12-04
- **Prior reports read:** `JUDGE-v1.1-r8.md` (NOT-SHIP, P4/P5 + 4 minors), `REVIEW-v1.1-r11.md` (READY 0/0/2), `JUDGE-v1.1-r7.md`, `JUDGE-v1.1-r6.md`, `JUDGE-v1.1-r5.md`
- **Spec:** `~/workspace/pqc-wedge/ASSESSMENT-watch-v1.1.md`, esp. §5 (exit code is the primary alert channel) and §7 invariant 7 (inconsistent state must re-alert from scratch)
- **Lab:** `/tmp/judge-r9/` — own keypair keyJ9 (throwaway; the maintainer key was not read, copied, or output) plus keyB. Feeds built from the embedded 2.0.1 bytes and signed with keyJ9 via `scripts/sign-feed.go`: 2.0.0 (HQC-256 approved/high), 2.0.1 (genesis, = embedded bytes), 2.0.1m (ML-KEM-768 watch/medium at 2.0.1), 2.0.2c (embedded bytes at 2.0.2, chained to 2.0.1), 2.0.2d (ML-KEM-768 downgraded at 2.0.2, chained to 2.0.1), 2.0.2e (2.0.1m bytes at 2.0.2, chained to 2.0.1m), 2.0.2-noed (Ed25519 removed), 2.0.2-gap (wrong previous_hash), 2.0.2-future (date 2099-01-01), 2.0.2-nosrc (one confidence_source removed), 2.0.2-nomanifest (no feed block), 2.0.2-hqc (HQC-256 approved/high at 2.0.2), 2.0.0.5 (HQC approved/high at a between-version). Real scans of the repo under each registry (39 findings, agility 40). Stores S1 (2.0.1 → 2.0.2c), S1m (2.0.1m → 2.0.2e), S1d (2.0.1 → 2.0.2d), S1hqc (2.0.1 → 2.0.2-hqc); honest baseline states ST / STm at 2.0.1 (established via `watch --registry`, empty history, no state forgery). Binary built from `76433cd` (Go 1.26.0). Lab note: the throwaway keypair was regenerated once mid-session (my own setup script re-ran keygen); the P4/P5 and cross-check runs used the first key consistently, the runner runs the second consistently — both are throwaway keys, no result depends on which.
- **Method:** live repros only. Every finding below was run against the built binary; code was read only to target the attacks and to pin the root cause.

---

## P4 — FIXED, re-verified (alerts.json no longer oscillates)

**Six-run ML-KEM sequence** (store S1m at 2.0.2e, honest state STm at 2.0.1, true 2.0.0 scan, same state dir):

| run | exit | `alerts.json` contents | history entries | re-raise warning |
|---|---|---|---|---|
| 1 | 1 | status-change ML-KEM-768 + verification-gap | 2 | yes (designed: first check from an empty-history baseline) |
| 2–6 | 1 | status-change ML-KEM-768 + verification-gap | 2 | no |

The named ML-KEM-768 alert stands in the artifact on every run; history stays at 2 entries (no duplication); `alerts.md` on run 6 holds both alerts with full provenance. The period-2 oscillation from judge r8 is gone. **State deletion + re-baseline:** deleting the state dir refuses loudly ("no prior registry state to compare against", exit 1); re-establishing the baseline at 2.0.0 via `--registry` re-alerts from scratch — both material alerts (HQC-256 + ML-KEM-768) + gap, history 3, stable on the next run. Re-scanning under the current registry clears the gap alert (exit 0, "verification-gap alert … cleared — the recorded transition is now fully verified") while the still-current status-change alert correctly stands in the file. No alert vanishes, duplicates, or resurrects across any of these transitions.

**Attacks on the P4 merge itself — none land:**
- *Same-dedup-key replacement:* new alerts are decided by the tool from signed material only; a forged "new" entry cannot be injected except by forging the inputs, which the other rounds already cover. The merge's "new wins" is reachable only through the tool's own deterministic decisions.
- *Stale alert after a genuine re-scan:* tested above — the gap clears, the still-current status-change stands, nothing resurrects on the next run.
- *Alerts from a non-current version:* preserved only until a strict version advance supersedes them (the documented M4 rule); a same-version `--registry` file restoring an algorithm still exits 1 via the gap alert, never 0 with a stale file.

## P5 — FIXED, re-verified (gap "on record" lookup finds re-derived alerts)

Same six-run sequence: run 1's gap detail truthfully says "0 alert(s) on record … was never raised" (nothing had been raised yet). Runs 2–6 name it: "1 alert(s) on record in the alert history for that step: status-change ML-KEM-768 — the weakening in that step was already raised". **Forged flow** (state at 2.0.2 with empty history, true 2.0.0 scan): exit 1, gap alert says "0 alert(s) on record … was never raised" — truthful. Honest and forged texts discriminate from run 2 onward.

**Attacks on the P5 lookup — one lands (see m1 below); the rest do not:**
- *Weakening recorded before the step end:* no genuine recording path exists — history entries are recorded at the version the run checked, and a material alert about the `From -> To` step can only be recorded at `To` (check at To) or at the active version (re-derived). The range `[To, active]` covers every genuine recording. A forged pre-`To` entry is correctly missed.
- *Weakening recorded after the active version:* impossible — the active version is the latest.
- *Material alert existing only as a gap entry:* verified in the HQC lab — a state whose history holds only a gap entry still reports "0 alert(s) on record" on the next run; gap entries are excluded from the lookup, as designed.
- *Forged history entry inside the range:* **lands — see m1.**

## Eighth judge's P3 — FIXED, re-verified with boundary probes

Forged `9.9.9` / `2.0.3` / `2.0.1.5` (top-level and both-strings) → exit 1 loud refusal, state unadvanced; forged `1.5.0` → exit 1 gap alert (old-version flow preserved); genuine 2.0.2 / 2.0.1 scans → exit 0. First-run poisoning refused.

## Sixth judge's P2 — re-verified

Forged top-level-only scan (2.0.0 → 2.0.2, plan stamp 2.0.0) → exit 1 loud refusal naming the plan stamp. **Interaction probe (new):** a scan scored under 2.0.2c (ML-KEM-768 approved/high) checked against a store at 2.0.2e (ML-KEM-768 watch/medium) — same version, different bytes — is refused loudly by the P2 binding ("its plan does not match a re-score under that registry"), exactly as spec §6 requires ("same version, different content is a tampered feed, full stop"). Fail-closed, no silent proceed.

## Cross-check prefix-hole fix (r8 m2 follow-on) — re-verified

- Scan ahead of state + unbound recorded registry (review-r11 case): exit 1, gap alert naming `2.0.0 -> 2.0.1`, `alerts.json` exactly [verification-gap].
- Scan equal to state: exit 1, gap alert.
- Recorded registry forged to 2.0.0.5 (between scan 2.0.0 and state 2.0.1), version + semantic hash forged consistently: exit 1, [status-change HQC-256, verification-gap] — the main diff decides the HQC alert from the forged recorded registry, the gap discloses the unchecked prefix. No silence.
- Doubly-forged recorded registry (2.0.2c bytes relabeled to 2.0.0, feed_hash consistent with the relabeled bytes — the hash covers the full model including version, so an inconsistent hash is itself caught by the r3 binding and refused loudly): exit 1, `alerts.json` exactly [verification-gap] naming `2.0.0 -> 2.0.1`, "0 alert(s) on record". Reproduces judge r8 exactly; the HQC weakening is not named, but the disclosure survives. Config (b) acceptance stands.

## Earlier judges' repros — ALL STILL REFUSE OR RE-ALERT

43 live checks in `runner-early.sh` (plus redos below), all pass:

| repro | result |
|---|---|
| r1 M1 — store registry tampered, hash recomputed, stale `.sig` | exit 1, check 1 signature refusal, both `watch` and `rescore` |
| r1 M2 — rollback store | exit 1, loud rollback refusal |
| r1 M3 — keyB-signed store under keyJ trust / under keyB | exit 1 fingerprint mismatch / exit 0 |
| r1 M4 — tampered store preserves prior alert | exit 1 refusal; `alerts.json` still holds both prior alerts |
| r2 M1 — forged feed-state version `9.9.9` | exit 1, store-inconsistent |
| r3 M1 — forged `last-registry.yaml` | exit 1, hash mismatch vs recorded `feed_hash` |
| r3 M2 — emptied store (registry.yaml / feed-state.json / both) | exit 1 in all three variants |
| r8 m1 — `.sig`-only store | exit 1 "no registry installed" in both `watch` and `rescore` |
| r4 M1 A1 — consistent registry+hash forgery | exit 1 (version-agreement check fires first) |
| r4 M1 A2 — wholesale forgery (version 2.0.2 + empty history) | exit 1, material alert + gap re-raised, history 2 |
| r4 M2 — forged history claiming ML-KEM-768 already fired | exit 1, both alerts re-raised |
| r4 m1 — truncated `alerts.json` | exit 1, both alerts restored |
| r4 m2 — cleared `last_error` | warning "the alert stands in alerts.json" fires **and is true** — the file still holds feed-verification-failed after the run (P4 second witness, re-verified with the store correctly at 2.0.2) |
| r5 P1 — unchecked-prefix gap | true-scan control raises the gap alert; honest `--registry` flow raises it too; repeats with exactly 1 gap history entry |
| r6 gap-suppression — forged gap history entry | gap alert still raised, exit 1 |
| r6 gap-suppression — fake gap history on a settled state | exit 0, no false alarm |
| r6 gap-suppression — state deletion | exit 1, loud refusal ("no prior registry state to compare against") |
| r6 B1/B2 — `--registry` forgery, unchecked prefix | re-alerts / gap alert, exit 1 (see config (b)) |
| r7 m5 — true-scan control determinism | identical output across repeated runs |

Runner note: the first runner pass showed 4 failures, all traced to my own lab error (the setup script regenerated the throwaway keypair mid-session, invalidating every feed signature and store fingerprint). After re-signing all feeds with the current key and rebuilding the stores, all four were re-run clean: r4 m2 (store correctly at 2.0.2), unsigned feed (a genuinely unsigned file — the first attempt had been signed by the re-sign loop), and W-18 (rescore needs `--verify-key` for a self-signed store; the flag exists, the usage line just omits it).

## Feed trust at install — checks 1–6 all refuse (live)

- **Check 1 (signature):** edit-after-sign → refused; keyB-signed feed under keyJ trust → refused; unsigned (no `.sig`) → refused.
- **Check 2 (rollback):** installing 2.0.1 over a 2.0.2 store → refused.
- **Check 3 (hash chain):** wrong `previous_hash` → refused; `--allow-feed-gap` accepts loudly.
- **Check 4 (strict parser):** confidence without source/date → refused.
- **Check 5 (inventory removal) — WIRED, verified live:** `pqc registry update reg-2.0.2-noed.yaml --scan <real scan>` → exit 1, check 5 refusal; without `--scan` → installs, and the W-12 backstop holds (`watch` exits 1 naming Ed25519).
- **Check 6 (future date):** feed dated 2099-01-01 → refused.
- **Key rotation story:** `--verify-key` paths verified (keyJ-signed store under keyJ works; under the embedded maintainer key it fails check 1 with a fingerprint mismatch; keyB store accepted under keyB). `rescore --store` also accepts `--verify-key` (undocumented in the usage line — see m3 note below).

## Watch alert semantics — no false silence / no false alert found beyond m1

- **De-dup:** honest de-dup works; history stays at 2 entries across 6 runs.
- **First run on an already-weakened registry:** baseline establishes at the current registry with no alerts (correct — nothing moved relative to anything known).
- **Corrupt state:** missing/corrupt state re-checks from the stored scan's version and may re-alert (W-13); verified via the deletion + re-baseline flow above.
- **Unversioned scan:** gap alert, exit 1, fail-closed; the span reads "the step before 2.0.1" / "from an unversioned scan".
- **Manifest-less active registry (r8 m2):** honest old scan refused rather than gap-alerted (fail-closed); genuine re-scan recovers (exit 0, state advances).

## Rescore integrity

- **Outputs from an unverified registry:** refused — rescore against a store whose key fingerprint mismatches the verifying key → exit 1; rescore against a registry that drops an inventory algorithm → exit 1 loud refusal (W-12).
- **No re-probe or re-scan anywhere:** `rescore` and `watch` re-score stored findings only.
- **W-18 determinism:** two identical rescore runs produce byte-identical output trees (`diff -r` clean).
- **Witness path:** `rescore` without `--old-registry` reports `diff_available: false` by design; with `--old-registry reg-2.0.0.yaml` the witness shows 2 registry changes (HQC-256, ML-KEM-768) + 1 wave change.

## W-0 scope — HOLDS

Grep for daemon / email / SMTP / webhook / issue creation / auto-fetch / news / RSS / re-probe / hosted / HTTP server across `cmd` + `internal`: no hits except the scanner's own heuristics for email-looking strings in scanned code. `net/http` only in `run_registry.go` (user-passed URL fetch) and `internal/probe` (explicit host probing), both by design. Three commands, no daemon, exit code + alert file + stdout only.

## v0.1 regressions — spot-checks hold

- **M1 extensionless keys:** directory with two extensionless private-key files (`mykey`, `work_ed25519`, real Ed25519 keys) → scan finds **2 findings (2 quantum-vulnerable)**. Holds.
- **M5 baseline tamper:** editing `baseline.json` (one finding's algorithm changed) → `pqc check` exits 1. Restored baseline → passes. Holds. (The repo working tree was verified clean afterwards — only `REVIEW-v1.1-r11.md` untracked, as before.)

## Signing key — design honestly stated

The maintainer private key was **not** read, copied, or output (per the brief); all lab feeds were signed with my own throwaway keypair. README states the single-signer limitation plainly (verified in the text): pinned key in the binary, rotation via release with a signed rotation notice, no in-feed rotation, and the compromised-key window stated as a known gap — *"if the signing key is compromised, users must upgrade the binary to get the new key, and a feed signed with the compromised key before the rotation lands is indistinguishable from a legitimate one"* — plus the load-time monotonicity backstop. Honest; nothing buried.

## Suite / toolchain

- `go test -race -count=1 ./...`: **277 top-level PASS, 0 FAIL**; `go vet` clean; `gofmt` clean. Fresh-clone build works; `pqc version` reports 1.1.0.

---

## Minors

- **m1 — NEW: a forged history entry inside the on-record range makes the gap alert's text lie.** The P5 on-record lookup trusts a history entry's (type, affected algorithms, version) at face value — it is the one history consumer that does not corroborate against signed material or the artifact. In the HQC lab (weakening in the unchecked prefix, not re-derivable): a single forged history entry `{registry_version: "2.0.2", alert_type: "status-change", affected_algorithms: ["HQC-256"]}` in an otherwise honest state makes the gap alert say "1 alert(s) on record in the alert history for that step: status-change HQC-256 — the weakening in that step was already raised", when the weakening was never raised anywhere and no such alert exists in `alerts.json` (the file holds only the gap alert). The honest counterpart text is byte-identical to this forged text. The r4-M2 re-raise path is unaffected — a forged history entry does not create an alert in the file and does not suppress the re-derivation — but the gap text, the very channel the r5/P5 fixes built to discriminate honest from forged flows, can be made to claim a weakening was already raised when it was not.
  - **Why Minor, not Major:** it manufactures no all-clear — the exit code is still 1, the gap alert still fires, and the artifact does not contain the phantom alert, so the false claim is checkable against the file the same run produces. It requires write access to `watch-state.json`, which spec §7.4 explicitly places outside the tool's tamper-proof boundary ("the watch does not pretend the state file is tamper-proof against the machine's owner — it only guarantees that tampering is *visible*"). And the discrimination survives at the artifact level: in the honest flow the named alert is in `alerts.json`; in the forged flow it is not. What fails is only the text clause, and only for a state writer.
  - **Bounded fix:** corroborate the on-record lookup against the artifact — count a history entry only if the named alert is also present in `alerts.json` or in the run's own `newAlerts`. The honest cases survive: run 2+ finds the alert in the file (P4 merge preserves it); the truncated-file run finds it in `newAlerts` (re-raised by `verifyRecordedTransition` in the same run); the forged run finds it in neither and truthfully says 0.
- **m2 (carried, review r11) — Stale `baseline.json`.** 1 finding missing (SHA-256 at `cmd/pqc/run_watch.go:42`) + 3 line shifts; `pqc check` passes exit 0 ("1 added finding(s), none denied"). Refresh at ship-time demo re-scan.
- **m3 (carried, review r11) — Demo content.** Spec §10 done-criterion 5 (recorded downgrade alert on the demo page) is the outstanding ship-step item. Note for the coordinator: `rescore --store` accepts `--verify-key` (verified live) but the usage line omits it — worth one line in the README/help while the demo is being done.

---

## What fix round 11 must do (re-judge criteria)

1. **m1 fix:** the gap alert's on-record lookup must corroborate a history entry against the artifact (present in `alerts.json` or in the run's `newAlerts`) before naming it as on record. Re-judge must re-run: the HQC-lab forged-entry repro (gap text must say "0 alert(s) on record" with the forged entry present) and the ML-KEM honest sequence (runs 2+ must still name "1 alert(s) on record: status-change ML-KEM-768").
2. Ship-step (coordinator, not the fixer): refresh `baseline.json` at ship-time re-scan; finish the demo-page downgrade alert (m3).

## Files / evidence

- Report: `~/workspace/pqc-scan/JUDGE-v1.1-r9.md` (this file, **not committed**).
- Lab (ephemeral, `/tmp/judge-r9/`): binary `pqc` (from `76433cd`), keypairs `keyJ9`/`keyB`, feeds `reg-*.yaml` + `.sig`, scans `scans/`, stores `S1`/`S1m`/`S1d`/`S1hqc`, states `ST`/`STm`, drivers `drive-p4p5.sh` / `drive-attacks.sh` / `drive-crosscheck.sh` / `runner-early.sh`, setup `make-feeds.py` + `keygen.go`.
- The repo working tree was verified clean after the M5 tamper check (only `REVIEW-v1.1-r11.md` untracked, as before); no code was edited, nothing was pushed.
