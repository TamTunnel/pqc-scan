# Adversarial judge (re-run, round 3) — pqc-scan v1.1 (the watch)

- **Verdict: NOT-SHIP**
- **Counts: 0 Critical, 2 Major, 2 Minor**
- **Build judged:** local repo `~/workspace/pqc-scan/`, branch `main`, commit `15e1aeb` (fix round 3 on top of caef047). Binary built from that commit at `/tmp/judge-v11-r3/pqc` (version 1.1.0).
- **Spec:** `~/workspace/pqc-wedge/ASSESSMENT-watch-v1.1.md` (probes W-0–W-21).
- **Prior gates:** `JUDGE-v1.1.md` (NOT-SHIP, 0 Critical, 4 Major, 3 Minor), `JUDGE-v1.1-r2.md` (NOT-SHIP, 0 Critical, 1 Major, 3 Minor), `REVIEW-v1.1-r4.md` (READY, 0/0/0).
- **Method:** live repros only. Judge lab in `/tmp/judge-v11-r3/` with self-generated keypairs keyA/keyB (never the maintainer key), feeds 2.0.1 (embedded registry + `feed:` manifest) and 2.0.2 (ML-KEM-768 `approved`/`high` → `watch`/`medium`, CIRG source, `previous_hash` = 2.0.1 hash) signed via `scripts/sign-feed.go`, and the repo's committed `baseline.json` (23 findings, registry 2.0.1) as the stored scan, plus a 2.0.2-scored scan produced by `rescore`. The maintainer private key at `~/.pqc/signing.key` was never read, copied, or output.

## Why NOT-SHIP

Review r4's READY is refuted on two points, and both are the same class of failure the last two rounds chased: **the fix rounds hardened the feed store, but the watch's own verdict still rests on unauthenticated inputs the fixes never bound.** The store is now verified end to end — every r1 and r2 repro still refuses, and every attack I ran against the new state-binding itself failed (see "What held"). But:

- **M1:** the alert decision diffs the new registry against `last-registry.yaml`, a file in the state directory that is loaded with no integrity check of any kind. Overwriting it with the new (weakened) registry bytes before the watch run makes the diff empty, so the ML-KEM-768 downgrade never alerts — exit 0, "no alerts", state advances cleanly, no warning anywhere, and no trace survives in any watch artifact. This directly violates spec §7 hard invariant 7 ("State failure is fail-safe, never fail-silent") and the threat-4 mitigation ("a state file whose recorded version does not match the feed chain is treated as untrusted… tampering is *visible*"). The check data the spec promises already exists — `watch-state.json` records `FeedHash`, the semantic hash of the registry the state was recorded against — but nothing ever compares it to `last-registry.yaml`.
- **M2:** the load-time rollback protection that two fix rounds built applies only when a store is present (`feedState != nil`). Delete the store's two files (or the whole directory) and both commands silently fall back to the embedded registry — which is older than the version last seen — with exit 0: `watch` reports "no alerts" and regresses its anchor 2.0.2 → 2.0.1, and `rescore` writes full outputs under the rolled-back registry. That is judge r1's M2 (plain rollback accepted), achieved by deletion instead of restore. The README's load-time monotonicity claim ("neither `rescore` nor `watch` will use a store older than the version it last saw") does not hold in this form.

Both findings are in the threat model every prior round used: write access to the state/store directories (B1's state-tampering variants, judge r1's "CI cache restore, backup restore, any process with user-level write access"). The CI workflow itself caches `pqc-watch-state` via `actions/cache`, so the state directory is a cached, restorable artifact by design. Neither finding defeats the signature — the store's verification is genuinely fixed — which is why neither is Critical. But both manufacture the exact false all-clear this gate exists to catch, and M1 leaves no trace at all.

---

## Major findings

### M1 — `last-registry.yaml` is unauthenticated diff input: forging it silences the alert the watch exists to raise

**Root cause.** `resolveWatchOldRegistry` (`cmd/pqc/run_watch.go`) trusts `last-registry.yaml` as the old side of the semantic diff whenever usable state exists. `watch.LoadLastRegistry` (`internal/watch/state.go`) only parses the file under the strict parser — it never checks its version against `state.RegistryVersion` and never checks its content against `state.FeedHash`, the semantic hash of the registry the state was recorded against. The diff input is therefore fully attacker-controlled while the anchor (`watch-state.json`) stays intact and honest. The B1 fix made *deleting* state fail-safe (re-alert from scratch); *forging* the recorded registry fails silent, which is the direction the spec's invariant 7 exists to forbid.

**Repro.** Store at 2.0.1, fresh state: `watch` establishes the baseline (exit 0, `last-registry.yaml` = 2.0.1 bytes, `FeedHash` = hash of 2.0.1). Install the signed 2.0.2 feed. Before running `watch`, overwrite `last-registry.yaml` with the 2.0.2 registry bytes (one `cp`, same capability as the B1 delete/truncate variants).

**Result:**

```
$ pqc watch --scan baseline.json --state state-C1 --store store-C1 --verify-key keys/keyA.pub
pqc watch: checked registry 2.0.2 (feed date 2026-12-03): no alerts; agility 40 -> 40; ...
exit=0
```

State advances to 2.0.2 with **empty** `alert_history`; `alerts.json` holds 0 alerts; the second run is a clean no-op ("no alerts … (unchanged)", exit 0). No warning on either run. The ML-KEM-768 downgrade (`approved`/`high` → `watch`/`medium`, the demo's own alert case) is never raised, and the laundering is permanent: every later run diffs 2.0.2 against 2.0.2. The only surviving trace anywhere is the CI workflow's `rescore-diff.json` artifact (which shows the registry change) — in a watch-only flow, nothing records that a weakening happened and no alert was raised.

**What this refutes.** Spec §7, threat 4: "state records the last-applied feed hash and version; a state file whose recorded version does not match the feed chain is treated as untrusted and the watch re-alerts from scratch… it only guarantees that tampering is *visible* (a version/hash mismatch is reported, not silently absorbed)." The hash is recorded (`FeedHash`) but never compared to the file it is supposed to authenticate — so the mismatch is not reported at all. And hard invariant 7: "Deleted, corrupt, or inconsistent state causes re-alerting from scratch, not silence." The state here is inconsistent (recorded registry hash ≠ recorded `FeedHash`) and the result is silence.

**Why the no-op path does not save it.** The no-op path (`state.FeedHash == SemanticHash(activeReg)`) is guarded — it never consults `last-registry.yaml`, so forging the file backward (2.0.1 bytes while state and store are at 2.0.2) is inert: exit 0 "(unchanged)", correctly, since nothing moved. The forgery only matters exactly when an alert decision is being made — when the active registry differs from the recorded one — which is the only moment the diff input is consulted, and it is consulted unchecked.

**Fix.** When usable state exists and `last-registry.yaml` is present, verify `SemanticHash(lastReg.Model()) == state.FeedHash` and refuse loudly (or treat the state as damaged and re-derive from the stored scan's version, i.e. re-alert from scratch — the B1 direction) on mismatch. In every legitimate flow the two agree: `writeWatchStateAndRegistry` writes both from the same run's registry, and when the registry is embedded the file is removed rather than left stale. There is no legitimate flow in which they disagree.

### M2 — An emptied store falls back to the embedded registry silently, bypassing the rollback check in both commands

**Root cause.** The rollback checks are gated on a store being present: `run_watch.go` requires `feedState != nil`, and `run_rescore.go` requires `resolved.feedState != nil` (and the m2 unversioned-scan check likewise). `storeHasFiles` reports a store "in use" only if `registry.yaml` or `feed-state.json` exists. Delete both files — or the whole store directory, or start from an empty directory — and both commands silently use the embedded registry (2.0.1), which is older than the version last seen (2.0.2), with no refusal and no warning about the regression. The tool cannot distinguish "user never installed a feed" from "the store was deleted", but it does not need to: it holds the anchor (watch-state version / scan version) in both commands, and only refuses when the anchor is compared — which never happens on the embedded path.

**Repro.** Alerted state at 2.0.2 (`state-A-202`) and a 2.0.2-scored scan (`rescore-202/scan.json`). In a copy of the 2.0.2 store, delete `registry.yaml` and `feed-state.json`, leaving only `registry.yaml.sig`.

**Result — watch:**

```
$ pqc watch --scan baseline.json --state state-C2 --store store-C2 --verify-key keys/keyA.pub
pqc watch: WARNING: preserving 1 prior alert(s) in alerts.json (registry 2.0.2) instead of clearing them — the checked registry 2.0.1 did not strictly advance past them
pqc watch: checked registry 2.0.1 (feed date 2026-12-03): no alerts; agility 40 -> 40; agility 40 (family 0, hybrid 0, fallback 20, swap 20, vendor 10)
exit=0
```

State regresses 2.0.2 → 2.0.1; the second run is a clean no-op with no warning at all. The one WARNING is about the alert *file*, not about the registry regressing — and the printed feed date (2026-12-03, the embedded registry's latest confidence date) looks current, so the regression is not even visible in the output. Note the alert artifact survives (M4 holds), which is why this is Major and not Critical.

**Result — rescore** (same emptied store, 2.0.2-scored scan):

```
$ pqc rescore --scan rescore-202/scan.json --store store-C2 --verify-key keys/keyA.pub --out rescore-C2
pqc rescore: registry 2.0.1 (embedded); agility 40 -> 40; 0 mosca change(s), 1 wave change(s), 0 registry change(s); wrote scan.json, cbom.json, report.md, report.html, board.html, rescore-diff.json to rescore-C2
pqc rescore: registry diff unavailable — stored registry version "2.0.2" does not match the embedded registry "2.0.1" and no --old-registry was given
exit=0
```

Full outputs written under the rolled-back registry, presenting ML-KEM-768 as sound again. `rescore-diff.json` honestly records old 2.0.2 → new 2.0.1, but the command exits 0 — the exact behavior the M2 fix was built to refuse, reached by deleting two files instead of restoring a store.

**Variants confirmed live.** Store directory deleted entirely (`--store store-GONE`): identical results in both commands. Store directory existing but empty: identical for `watch`. Deleting exactly one of the two files is refused loudly (missing registry → "no registry installed in store"; missing state → "read feed state … no such file") — the hole is precisely the "no files at all" branch. Deleting the watch state as well fails loudly ("no prior registry state to compare against"), so the damaged-state path is still fail-safe; only the intact-state + absent-store combination regresses silently.

**What this refutes.** README (trust model): "neither `rescore` nor `watch` will use a store older than the version it last saw". In this form the tool uses an *embedded registry* older than the version it last saw — the letter is about stores, the guarantee the sentence sells is about versions, and the rotation paragraph leans on it ("a compromised-key feed cannot be smuggled in by rolling the store back after the rotation lands"). The store-rollback half still holds; the version-monotonicity half does not hold for the fallback path.

**Fix.** Apply the rollback check to the *resolved* registry regardless of source (store or embedded) whenever an anchor exists — `watch` against `watch-state.json`'s version, `rescore` against the stored scan's version — and refuse a strict regression. The explicit `--registry` path stays a user override (documented, and M4's alert preservation still applies there). Legitimate flows are unaffected: a fresh user with no store and a scan scored under the embedded registry has anchor == resolved version, and a first run with no state has no anchor at all (baseline). Only a strict regression refuses.

---

## Minor findings

### m1 — Pages demo still has no v1.1 content (r1 major M1, ship-time)

`~/workspace/pqc-scan-demo-site/index.html` contains zero mentions of `watch`, `rescore`, or `v1.1`. Coordinator close-out item, not a binary defect.

### m2 — Committed `baseline.json` is stale for the v1.1 tree: `pqc check` fails on a pristine tree (ship-step)

The v1.1 code itself legitimately uses Ed25519 (feed verification), and those imports are new findings versus the committed baseline (23 findings, registry 2.0.1, from v0.1). `pqc check --baseline baseline.json .` on a pristine tree exits 1: "FAILED — 8 new finding(s) violate the policy" (all `crypto/ed25519` imports in the new watch/feed files). The M5 mechanism itself works — a tampered baseline is refused with the uncommitted-changes error (verified live, exit 1) — but the repo cannot currently pass its own gate on a clean tree. Fix at ship time: re-scan and commit a fresh baseline as part of the push (same step as the demo update).

---

## What held (live-verified)

- **Judge r2 M1 — fixed, holds.** Forged version `"9.9.9"` and stealth `"2.0.2"` in a restored 2.0.1 store: both commands exit 1 naming the inconsistency ("records version … but the signed registry is version \"2.0.1\" — the state file was edited"). Second run still refuses (no laundering).
- **Judge r2 m1 — fixed, holds.** Forged date `"1999-01-01"`: both commands exit 1 at load.
- **Judge r2 m2 — fixed, holds.** Unversioned scan: `rescore` exits 1, no outputs.
- **Forged gap — fixed, holds (spot-check).** `gap: true` with no `gap_from`: refused at load ("records a hash-chain gap from \"\" into version \"2.0.2\"").
- **Judge r1 M1 — fixed, holds.** Tampered store (ML-KEM-768 restored, SHA-256 recomputed, stale `.sig`): both commands exit 1, check 1 named; `alerts.json` still holds the 1 alert after the run.
- **Judge r1 M2 — fixed, holds (store present).** Unmodified 2.0.1 store restored: both commands exit 1, rollback wording. (M2 above is the absent-store form, not a re-failure of this one.)
- **Judge r1 M3 — fixed, holds.** keyB-signed store: both commands refuse without `--verify-key` (fingerprint mismatch, "possible silent key swap"); `rescore --verify-key keyB.pub` accepts.
- **Judge r1 M4 — fixed, holds.** Tampered store + alerted state: `alerts.json` preserved. Explicit `--registry` rollback to the embedded 2.0.1: exit 0, "no alerts", but `alerts.json` still holds the 1 alert with a loud WARNING (documented user override).
- **Attacks on the fix itself — all failed (new this round).**
  - *Consistent-set forgery under a different key:* 2.0.1 bytes re-signed with keyB, state recording keyB's fingerprint and public key with matching hash/version/date: both commands refuse under the default key (fingerprint mismatch). With explicit `--verify-key keyB.pub` the store verifies — but the rollback check then refuses it anyway (2.0.1 < 2.0.2 anchor). Layered correctly.
  - *Public-key-only swap:* `key_public_key` swapped to keyB while the fingerprint stays keyA: refused (recorded key must byte-equal the verifying key).
  - *`feed-state.json` deleted entirely:* both commands refuse (no silent use of a stateless store).
  - *`registry.yaml` deleted alone / `feed-state.json` deleted alone:* both refuse loudly. Only deleting both (or the whole directory) reaches the fallback — that is M2.
  - *`last-registry.yaml` deleted:* loud error ("no prior registry state to compare against"), exit 1 — deletion is fail-safe, as B1 requires. Only *forging* it is silent — that is M1.
  - *`last-registry.yaml` forged backward* (2.0.1 bytes while state and store are at 2.0.2): inert — the no-op path never consults it, exit 0 "(unchanged)", correctly.
- **Install-time checks 1–6 all refuse correctly (re-verified).** Tampered feed (one byte flipped, original `.sig` alongside) → check 1; unsigned feed (no `.sig` sibling) → refused; rollback install 2.0.1 over 2.0.2 → check 2; hash-chain gap → check 3 without the flag, installs with `--allow-feed-gap` and records `gap: true, gap_from: 2.0.1`; sourceless confidence → check 4; future-dated feed (2027-12-03) → check 6. A refused install keeps the good store and records the failure in `last_error`.
- **Watch semantics.** De-dup holds on the second run (exit 0). First run on an already-weakened registry establishes a baseline with honest wording ("baseline established … no prior state to compare") — it does not claim "all clear" (observation, see below).
- **Determinism (W-18).** Two `rescore` runs byte-identical across all outputs (`diff -r` clean). No re-probe: probe results in the rescore output are the stored scan's.
- **W-0 scope.** No daemon, email, webhook, issue creation, auto-fetch, news parsing, or hosted component in the tree. The only `net/http` use outside the probe is the user-initiated URL fetch in `registry update`.
- **v0.1 regressions.** M1 extensionless keys — real `ssh-keygen` ed25519 keys named `id_ed25519`, `mykey`, `work_ed25519` → 3/3 Ed25519 findings. M5 baseline tamper — tampered committed `baseline.json` in a scratch clone → `pqc check` exits 1 with the uncommitted-changes refusal.
- **Suite.** `go test -race -count=1 ./...` green (250 top-level passing, 0 fail), `go vet` clean, `gofmt` clean; fresh-clone build works, `pqc version` reports 1.1.0.

## Observations (not findings)

1. **First run on an already-weakened registry** (fresh state, 2.0.2-scored scan, 2.0.2 store): "baseline established for registry 2.0.2 … no prior state to compare", exit 0. The wording is honest — it does not claim "all clear" — but a team that starts watching after a downgrade is never told the registry is already weaker than the embedded 2.0.1. Same observation as judges r1/r2; the spec does not require a baseline-vs-embedded comparison, so it stays an observation.
2. **The explicit `--registry` path is an unanchored override by design.** `watch --registry <embedded 2.0.1>` after alerting on 2.0.2 exits 0, "no alerts", and advances the state anchor back to 2.0.1 — but `alerts.json` preserves the alert with a loud WARNING. Same as judge r2; accepted behavior, not a finding.
3. **The no-op path trusts `state.FeedHash` without consulting `last-registry.yaml`.** That is what makes the backward forgery inert (correct), and it means the M1 fix only needs to bind the recorded registry when the diff is actually computed — the no-op path is already safe.

## README / single-signer assessment

The single-signer limitation is stated honestly in substance: pinned key, rotation via release plus a signed rotation notice, no in-feed rotation, and the compromised-key gap stated plainly ("a feed signed with the compromised key before the rotation lands is indistinguishable from a legitimate one"). No explicit phrase "single signer" appears, but the design is not misrepresented.

Two README claims need correcting with the fix, not re-wording to match the bug:
- "neither `rescore` nor `watch` will use a store older than the version it last saw" — false in the embedded-fallback form (M2). The claim should hold for the resolved registry, whatever its source.
- The trust-model section treats `feed-state.json` as untrusted input and binds it to the signed bytes — but says nothing about the watch state's recorded registry (`last-registry.yaml`), which is the other unauthenticated input a verdict rests on (M1). The section should state that binding too, once it exists.

## Fix directions (summary)

1. Bind the recorded registry to the recorded hash at load: when usable state exists and `last-registry.yaml` is present, refuse loudly (or treat the state as damaged and re-alert from scratch) when `SemanticHash(lastReg.Model()) != state.FeedHash`. The check data already exists; it is only never compared. (M1)
2. Apply the rollback check to the resolved registry regardless of source — store or embedded — whenever an anchor exists (`watch-state.json` version for `watch`, stored scan version for `rescore`); refuse a strict regression. Explicit `--registry` stays a user override. (M2)
3. Correct the README's monotonicity claim to cover the resolved registry, and add the watch-state integrity story, with the fix — do not re-word the claim to match the bug. (M1, M2)
4. Ship-step: Pages demo v1.1 content; re-scan and commit a fresh `baseline.json` for the v1.1 tree. (m1, m2)

## Scope limits

- The URL-fetch path of `registry update` was not exercised live (no feed host to fetch from); install-time checks were exercised via local feed files.
- W-6/W-21 (no network use at rescore/watch time) were verified by code inspection (single `http.Get`, user-initiated, in `fetchFeedURL`) plus the absence of any other `net/http` use; no network-disabled sandbox run was performed.
- The judge's keypairs were self-generated; the maintainer key was never touched.
