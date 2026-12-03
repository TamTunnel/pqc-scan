# Review gate re-run (round 6) — pqc-scan v1.1 (the watch)

- **Verdict: NOT-READY**
- **Counts: 0 blockers, 2 majors, 3 minors**
- **Build reviewed:** local repo `~/workspace/pqc-scan/`, branch `main`, commit `40cd253` ("v1.1 watch: every trust decision terminates in the signed feed chain", fix round 5 on top of `e188ce8`). Read-only throughout — no code edited, nothing pushed, tree clean.
- **Spec:** `~/workspace/pqc-wedge/ASSESSMENT-watch-v1.1.md` (probes W-0–W-21).
- **Judge report answered:** `JUDGE-v1.1-r4.md` (NOT-SHIP, 0 Critical, 2 Major, 3 Minor).
- **Method:** live repros only, with my own lab in `/tmp/review-v11-r6/` — binary built from `40cd253` (`pqc version 1.1.0`), self-generated keypair keyA (never the maintainer key), feeds 2.0.1 / 2.0.2 (ML-KEM-768 `approved`/`high` → `watch`/`medium`) signed via `scripts/sign-feed.go`, repo's committed `baseline.json` (38 findings, registry 2.0.1) as the stored scan, plus feeds 2.0.0 / 2.0.1d / 2.0.2c built for the residual-(b) probe. The maintainer private key was never read, copied, or output.

## Why NOT-READY

Fix round 5 closes judge r4's two majors in the store case — verified live below — but both of the fixer's documented residuals reopen a silence path, and I proved both live. Residual (a) silences a **current** weakening for one run in the documented `--registry` flow, and the README's stated backstop (recorded-transition verification) does not fire in that shape. Residual (b) silences a **historical** weakening permanently when the scan lags two feeds and the feed history contains a downgrade-then-revert. Neither defeats the signature — the store's verification is genuinely fixed — which is why neither is Critical. But a run that exits 0 "no alerts" while a real weakening exists is the exact false all-clear this gate exists to catch, and spec §7 hard invariant 7 ("State failure is fail-safe, never fail-silent") does not carve out `--registry`-recorded states or lagging scans.

---

## Major findings

### B1 — Residual (a): a `--registry`-recorded state lets the r4 M1 forgery silence the alert for one run

**Root cause.** The `previous_hash` binding on the recorded registry is skipped when the recorded source is `"registry"` (`resolveWatchOldRegistry`, `cmd/pqc/run_watch.go`): an explicit `--registry` file is not a feed, so its bytes cannot be expected to hash to a feed's `previous_hash`. That leaves the r3 binding — `SemanticHash(lastReg) == state.FeedHash` plus version agreement — which judge r4 already proved is a consistency check between two attacker-controlled values. The README claims "the recorded-transition verification is the backstop", but `verifyRecordedTransition` only fires when `state.RegistryVersion > stored.RegistryVersion`. In the A1 shape the forged state keeps version 2.0.1, equal to the scan's, so the backstop never runs. The `--registry` path is a documented legitimate flow — the tool's own error messages direct users to it ("re-run `pqc watch` with `--registry` pointing at the registry the scan was scored under to establish a baseline") — so any state established that way carries this hole.

**Repro (live, `/tmp/review-v11-r6`, scenario B6).** Baseline established via `pqc watch --scan baseline.json --state scen/B6 --registry feeds/reg-2.0.1.yaml` (state source `"registry"`, version 2.0.1). Signed 2.0.2 feed installed in the store. Forged `last-registry.yaml` with the 2.0.2 algorithms but the version field edited back to `"2.0.1"` and the `feed:` section stripped (the loader rejects a version-field edit that leaves the manifest at 2.0.2 — `feed version "2.0.2" does not match registry version "2.0.1"` — but a stripped file parses cleanly), and `feed_hash` in `watch-state.json` forged to the semantic hash of the edited bytes (obtained by a scratch `--registry` baseline run, no privileged access).

**Result:**

```
$ pqc watch --scan baseline.json --state scen/B6 --store scen/B6-store --verify-key keys/keyA.pub
pqc watch: checked registry 2.0.2 (feed date 2026-12-03): no alerts; agility 40 -> 40; agility 40 (family 0, hybrid 0, fallback 20, swap 20, vendor 10)
exit=0
```

`alerts.json` holds 0 alerts; the state advances to 2.0.2 with empty `alert_history`. The ML-KEM-768 downgrade is never raised on the run that should have raised it.

**Mitigating factor (why Major, not Critical): the silence lasts exactly one run.** The second run re-raises the alert (exit 1) with the loud warning "the recorded transition to registry 2.0.2 was never raised" — because the advanced state (2.0.2) is now newer than the scan (2.0.1), so the transition verification fires and re-derives from the embedded registry. The re-raised alert carries full provenance (source, date, version). The alert is delayed by one run, not lost — but the run that matters (the CI run that checks the feed) reports a false all-clear, and a forged state should never buy even one green run.

**Fix.** When the recorded source is `"registry"` (unauthenticated, no signed anchor) and the active registry comes from the signed store, do not let the recorded diff be the sole basis for "no alerts": run the transition verification against the embedded registry as a cross-check even when the state version equals the scan's, or refuse loudly on a source change — judge r4's own suggested option was to accept that narrow false positive with the documented delete-state escape, rather than skip the binding. The README's backstop claim must be corrected either way: as written it is false for the A1 shape.

### B2 — Residual (b): a downgrade in the unverified prefix is silenced permanently

**Root cause.** `verifyRecordedTransition` resolves the old side from signed material only: the embedded registry when it is the scan's version, else when it is the active feed's previous version — a suffix check. When the scan predates the previous feed, a downgrade in the prefix (between the scan's version and the previous feed) is never computed, and the run reports "no alerts" with no mention in its output that the transition was only partially verified. The README documents this residual honestly, but the run output does not.

**Repro (live, scenario B8).** Real feed history built and signed with keyA: 2.0.0 (ML-KEM-768 approved/high) → 2.0.1d (ML-KEM-768 downgraded to `watch`/`medium`, `previous_hash` = sha256 of the 2.0.0 feed) → 2.0.2c (ML-KEM-768 restored to approved/high, `previous_hash` = sha256 of the 2.0.1d feed), installed in sequence. Real scan of the repo under 2.0.0 (`scan200/scan.json`, 39 findings, registry 2.0.0). Forged state claiming 2.0.2 with `last-registry.yaml` = real 2.0.2c bytes, `feed_hash` = its semantic hash (scratch baseline run), empty history. Control first: the honest 2.0.0 → 2.0.1d step **does** alert (exit 1, `status-change ML-KEM-768`), so the downgrade is real and detectable.

**Result:**

```
$ pqc watch --scan scan200/scan.json --state scen/B8 --store scen/B8-store --verify-key keys/keyA.pub
pqc watch: checked registry 2.0.2 (feed date 2026-10-27): no alerts; agility 40 (family 0, hybrid 0, fallback 20, swap 20, vendor 10) (unchanged)
exit=0
```

No `alerts.json` is written; the forged state persists (version 2.0.2, empty history), so every future run with this scan repeats the silent exit 0 — the transition verification keeps checking only the suffix (embedded 2.0.1 clean → 2.0.2c clean). The 2.0.0 → 2.0.1d downgrade is never raised, permanently, for this scan.

**Why Major, and why narrower than B1.** The weakening is historical and reverted — the current registry (2.0.2c) is sound, so no false claim about the *current* registry's soundness is manufactured — and the scenario needs three preconditions (scan lagging 2+ feeds, a downgrade-then-revert in feed history, a forged state). But the alert's job is to surface that a weakening happened; a forged state plus a lagging scan makes it vanish forever, with the run output claiming "no alerts" and never mentioning the unchecked prefix. The brief for this review said a residual that reopens a silence path is a finding, not a residual — this one does.

**Fix direction.** Warn loudly in the run output whenever the recorded transition was only suffix-verified, naming the unchecked prefix step (e.g. "transition 2.0.0 → 2.0.2 only partially verified from signed material; the 2.0.0 → 2.0.1 step was not checked") — that makes the run honest without breaking the legitimate lagging-scan flow, where refusing outright would force a re-scan on every feed update. Note: my first B8 construction (with a wrong `previous_version` in the 2.0.2c manifest) was refused loudly by the transition verification's default case — the fail-closed direction works; it is the silent suffix-only pass that needs the warning.

---

## Minor findings

### m1 — The history/alerts mismatch warning prints twice

The `warnHistoryAlertsMismatch` call is duplicated verbatim in `cmd/pqc/run_watch.go` (two identical `if len(newAlerts) == 0` blocks, ~lines 432–444 and ~446–458). Proven live in scenario B7 (scan re-scored past the transition + truncated `alerts.json`): stderr carries the identical WARNING twice. Cosmetic — delete one block.

### m2 — Re-raised alerts print with an empty description on stdout

In the re-derived path (`verifyRecordedTransition` re-raises), the stdout line reads `ALERT [Advisory] status-change ML-KEM-768 (registry 2.0.2, feed date 2026-12-03): ; agility 40 -> 40` — the description is empty (verified live in B2, B4, and the B6 second run), while the normal diff path prints `confidence high -> medium; status approved -> watch`. The cause: `alertLine` renders the description from the main diff, which is empty in the re-derived path. `alerts.json` carries full provenance (source, date, version) in both paths, so this is stdout-only. Fix: render the description from the alert's own decided change.

### m3 — Pages demo still has no v1.1 content (ship-time)

`~/workspace/pqc-scan-demo-site/index.html` contains zero mentions of `watch`, `rescore`, or `v1.1`. Coordinator close-out item, not a binary defect. Same as judges r1–r4.

---

## What held (live-verified)

- **Judge r4 M1, store case — fixed.** A1 (consistent forgery, version left at 2.0.1): both runs refuse, exit 1, "last-registry.yaml records version 2.0.2 but watch-state.json records 2.0.1". A2 (no-op path, version forged to 2.0.2, empty history): alert re-raised, exit 1, with the loud "recorded transition … was never raised" warning; the re-raised alert carries full provenance (source, date, version, W-14).
- **Judge r4 M2 — fixed.** Forged `alert_history` entry for the 2.0.2 status-change: alert re-raised (exit 1) with the loud "recorded in the alert history but alerts.json does not hold it" warning; `alerts.json` holds 1 alert; history stays at 1 entry (no duplicate).
- **Judge r4 m1 — fixed.** Genuine alert run, then `alerts.json` replaced with a valid empty set: re-run re-raises (exit 1) and restores the alert.
- **Judge r4 m2 — fixed, including the combined case.** Tampered-feed install refused (check 1, `last_error` recorded); `watch` raises the `feed-verification-failed` alert (exit 1). Clearing `last_error` alone: alert stands in `alerts.json` with two loud warnings, exit 0 "no alerts" for *new* alerts (consistent with the post-alert second-run convention). Clearing `last_error` **and** truncating `alerts.json`: alert re-raised (exit 1), citing the history record.
- **Residual (c) — behaves as documented, accepted.** Scan re-scored past the transition + truncated `alerts.json`: exit 0 "no alerts" with a loud warning (printed twice — see m1) that history records an alert the artifact does not hold. The alert genuinely fired once before (exit 1 at the time), so this is evidence-after-the-fact, not suppression of the verdict.
- **Fresh state re-derives and alerts.** Fresh state, store at 2.0.2, scan at 2.0.1: the run re-derives the transition from the embedded registry and raises the alert (exit 1) — the fail-safe direction.
- **W-8 de-dup holds.** Genuine alert run, then the same run again: exit 0, "no alerts … (unchanged)".
- **Counts:** 258 top-level tests passing (`go test -race -count=1 ./...`, 0 fail), `go vet` clean, `gofmt` clean; the 5 new regression tests are present (one per r4 finding: consistent forgery, forged-state-version re-alert, forged history, truncated alerts, cleared feed error). Fresh-clone build works, `pqc version` reports 1.1.0. W-0 scope holds (`net/http` only in the user-initiated feed fetch and the probe). v0.1 M1 extensionless keys still 3/3 (real `ssh-keygen` ed25519 keys `id_ed25519`, `mykey`, `work_ed25519`).
- **Earlier rounds' repros** (r1 M1–M4, r2 M1/m1/m2, r3 M1/M2) were not individually re-run this round; they are covered by the 258-test suite (which includes their regression tests, all green) and by judge r4's live re-verification at `e188ce8`, and fix round 5 did not touch `LoadStore` or the store checks.

## Observations (not findings)

1. **Install check 3 verifies `previous_hash` but not `previous_version`.** A feed whose manifest claims `previous_version: ""` while carrying a valid `previous_hash` installs fine (found via my own construction error in the B8 setup). The hash is the real binding; the consequence of a lying version label is fail-closed (the suffix check cannot fire, so the transition verification refuses loudly rather than passing silently). Observation only.
2. **The loader rejects a version-field edit that leaves the manifest behind** (`feed version "2.0.2" does not match registry version "2.0.1"`) — a useful tripwire that forced the B6 forgery to strip the `feed:` section. Not a finding.

## Fix directions (summary)

1. B1: do not let a `"registry"`-recorded diff input be the sole basis for "no alerts" when the active registry is a signed feed — cross-check via the transition verification even when state version equals scan version, or refuse loudly on source change; correct the README's backstop claim.
2. B2: warn loudly in the run output whenever the recorded transition was only suffix-verified, naming the unchecked prefix step.
3. m1: delete the duplicated `warnHistoryAlertsMismatch` block. m2: render re-raised alert descriptions from the alert's own decided change. m3: Pages demo v1.1 content (ship-time).
