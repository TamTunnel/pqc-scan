# Adversarial judge (re-run, round 4) — pqc-scan v1.1 (the watch)

- **Verdict: NOT-SHIP**
- **Counts: 0 Critical, 2 Major, 3 Minor**
- **Build judged:** local repo `~/workspace/pqc-scan/`, branch `main`, commit `e188ce8` (fix round 4 on top of 15e1aeb). Binary built from that commit at `/tmp/judge-v11-r4/pqc` (version 1.1.0).
- **Spec:** `~/workspace/pqc-wedge/ASSESSMENT-watch-v1.1.md` (probes W-0–W-21).
- **Prior gates:** `JUDGE-v1.1.md` (NOT-SHIP, 0 Critical, 4 Major, 3 Minor), `JUDGE-v1.1-r2.md` (NOT-SHIP, 0 Critical, 1 Major, 3 Minor), `JUDGE-v1.1-r3.md` (NOT-SHIP, 0 Critical, 2 Major, 2 Minor), `REVIEW-v1.1-r5.md` (READY, 0/0/0).
- **Method:** live repros only. Judge lab in `/tmp/judge-v11-r4/` with self-generated keypairs keyA/keyB (never the maintainer key), feeds 2.0.1 (embedded registry + `feed:` manifest) and 2.0.2 (ML-KEM-768 `approved`/`high` → `watch`/`medium`, CIRG source, `previous_hash` = 2.0.1 hash) signed via `scripts/sign-feed.go`, and the repo's committed `baseline.json` (38 findings, registry 2.0.1) as the stored scan, plus a 2.0.2-scored scan produced by `rescore`. The maintainer private key at `~/.pqc/signing.key` was never read, copied, or output.

## Why NOT-SHIP

Review r5's READY is refuted on two points, and both are the same class of failure the last three rounds chased: **the fix rounds hardened the feed store, but the watch's own verdict still rests on unauthenticated inputs — and the r3 M1 fix binds two unauthenticated values to each other, not to anything signed.** The store is now verified end to end — every r1, r2, and r3 repro still refuses (see "What held"), and the single-file forgeries all fail. But `watch-state.json` and `last-registry.yaml` are both plain files in the state directory, and the r4 fix's binding (`SemanticHash(lastReg) == state.FeedHash`) is a consistency check between two files the same writer controls. An attacker who forges both consistently — and the correct `FeedHash` for any registry is obtainable by running the binary once against that registry in a scratch state directory — defeats the binding in both commands' paths, and forging one history entry defeats de-duplication the same way. In both majors the ML-KEM-768 downgrade is never raised, exit 0, no warning anywhere, and no trace survives in any watch artifact. That is the exact false all-clear this gate exists to catch, and it directly violates spec §7 hard invariant 7 ("State failure is fail-safe, never fail-silent") and the threat-4 guarantee ("tampering is *visible* — a version/hash mismatch is reported, not silently absorbed"). Neither finding defeats the signature — the store's verification is genuinely fixed — which is why neither is Critical.

---

## Major findings

### M1 — Consistent forgery of the recorded registry + recorded hash defeats the r3 M1 fix: the alert never fires

**Root cause.** `resolveWatchOldRegistry` (`cmd/pqc/run_watch.go`) verifies `SemanticHash(lastReg.Model()) == state.FeedHash` before diffing — but `state.FeedHash` is read from `watch-state.json`, an unauthenticated file in the same directory, written by the same runs that write `last-registry.yaml`. Nothing binds `FeedHash` to the signed feed chain: it is a self-asserted hash, and the correct value for any registry is public knowledge to anyone who can run the binary (a scratch `watch` baseline run against the 2.0.2 store writes `feed_hash` `64cc4d40…` into its state file). The fix checks that two attacker-controlled values agree with each other. The signed anchor that *could* bind them exists and is unused: the active feed's manifest `previous_hash` is the SHA-256 of the previous feed's exact bytes, and `last-registry.yaml` holds the exact bytes the last run used — so a recorded registry for version 2.0.1 could be checked against the signed 2.0.2 manifest, but nothing ever compares them.

**Repro (variant A1 — diff path, version left at 2.0.1).** Store at 2.0.1, fresh state: `watch` establishes the baseline (exit 0, `last-registry.yaml` = 2.0.1 bytes, `FeedHash` = `62ddf03e…`). Install the signed 2.0.2 feed. Before running `watch`, overwrite `last-registry.yaml` with the 2.0.2 registry bytes **and** set `feed_hash` in `watch-state.json` to `64cc4d40e32ad58b5414f6047781b792fab4e77f9c63d0a70aab0fda159cf23b` (the semantic hash of 2.0.2, obtained by a scratch baseline run — no privileged access).

**Result:**

```
$ pqc watch --scan baseline.json --state scen/A1 --store scen/A1-store --verify-key keys/keyA.pub
pqc watch: checked registry 2.0.2 (feed date 2026-12-03): no alerts; agility 40 -> 40; agility 40 (family 0, hybrid 0, fallback 20, swap 20, vendor 10)
exit=0
```

State advances to 2.0.2 with **empty** `alert_history`; `alerts.json` holds 0 alerts; the second run is a clean no-op ("no alerts … (unchanged)", exit 0). No warning on either run. The ML-KEM-768 downgrade is never raised, and the laundering is permanent: every later run diffs 2.0.2 against 2.0.2.

**Variant A2 — no-op path, version forged too.** Same forgery plus `registry_version` in `watch-state.json` set to `"2.0.2"` and an empty history:

```
$ pqc watch --scan baseline.json --state scen/A2 --store scen/A2-store --verify-key keys/keyA.pub
pqc watch: checked registry 2.0.2 (feed date 2026-12-03): no alerts; agility 40 (family 0, hybrid 0, fallback 20, swap 20, vendor 10) (unchanged)
exit=0
```

The no-op path trusts the `(version, FeedHash)` pair without consulting anything signed, so a wholesale consistent forgery passes it too. A2 is the harder half of this finding: a fully self-consistent forged state is indistinguishable from a legitimate 2.0.2 baseline by any input the tool currently consults — the only surviving anchor is the stored scan's registry version (2.0.1), which the tool never compares against the state's version in a way that re-derives the transition.

**What this refutes.** The README's trust-model claim: "`last-registry.yaml` must hash (semantically) to the `feed_hash` recorded in `watch-state.json`, or the run refuses loudly — a forged recorded registry cannot manufacture an empty diff and silence an alert." As implemented, a forged recorded registry *can* manufacture an empty diff, provided the recorded hash is forged to match — which the tool's own baseline flow teaches an attacker to compute. The claim describes the check, not the guarantee, and the guarantee is what the sentence sells.

**Fix.** Bind the recorded registry to the **signed** feed chain, not to another state file. When the active feed's `previous_version` equals the recorded version, require `sha256(last-registry.yaml bytes) == activeReg.Feed.PreviousHash` (the manifest's `previous_hash` is the byte-hash of the previous feed, and `last-registry.yaml` holds the exact bytes the last run used — both facts already hold in this tree). And the no-op path must not trust a `(version, FeedHash)` pair that no signed input corroborates: when the state version is newer than the stored scan's version, re-derive the recorded transition from an available signed/embedded registry (the scan's version, when it matches the embedded registry) and re-alert if that transition warranted an alert the history does not record. Caveat for the fixer: a `--registry` run's bytes are not a feed, so the `previous_hash` check must be scoped so it does not false-positive when the recorded registry came from an explicit `--registry` file — or accept that narrow false positive with the documented delete-state escape, stated in the README rather than discovered by a user.

### M2 — Forged alert history suppresses the alert via de-duplication: the alert never fires

**Root cause.** De-duplication (`watch.AlreadyAlerted`, `internal/watch/watch.go`) trusts `AlertHistory` in `watch-state.json` — an unauthenticated, append-only-by-convention list — as the record of what already fired. `DedupKey` is `(type, registry version, affected algorithms)`, all of which are public: the alert taxonomy is in the README and the spec, and the feed diff tells the attacker exactly what will be decided. A single forged history entry makes the honestly-decided alert drop out of `newAlerts` before anything is written or printed. Nothing cross-checks the history against `alerts.json`, the current alert set — which in this scenario is empty, an inconsistency nothing points at.

**Repro.** Store at 2.0.1, fresh state: `watch` establishes the baseline. Install the signed 2.0.2 feed. Before running `watch`, add one entry to `watch-state.json`'s `alert_history`:

```json
{"date": "2026-12-03", "registry_version": "2.0.2", "alert_type": "status-change",
 "affected_algorithms": ["ML-KEM-768"], "score_delta": 0}
```

**Result:**

```
$ pqc watch --scan baseline.json --state scen/A3 --store scen/A3-store --verify-key keys/keyA.pub
pqc watch: checked registry 2.0.2 (feed date 2026-12-03): no alerts; agility 40 -> 40; agility 40 (family 0, hybrid 0, fallback 20, swap 20, vendor 10)
exit=0
```

State advances to 2.0.2; `alerts.json` holds 0 alerts; the forged history entry is retained, so the state now claims the alert fired while no alert was ever surfaced. The diff was computed honestly (2.0.1 vs 2.0.2), the alert was decided, and de-dup — keyed on a self-asserted record — discarded it.

**What this refutes.** Spec §5 de-duplication ("alert once per (registry version, affected set)") assumes the history records alerts that were actually raised. Nothing in the implementation establishes that: the history is writeable by the same party the de-dup is supposed to protect against (threat 4: "state tampering suppressing alerts"). It also refutes the README's "the alert history in `watch-state.json` remains the durable record" — the history is durable, but it is not a *record* of anything that happened; it is a claim the tool never verifies.

**Fix.** An alert counts as already-raised only if it is present in **both** the history **and** the current alert set (`alerts.json`) for that version. A history entry with no matching alert in `alerts.json` is an inconsistency — treat the state as damaged and re-alert from scratch (the B1 direction), never as a suppression. This is sound against the legitimate flows: in the damaged-state re-derivation case (the reason de-dup exists) both artifacts hold the alert, and after a strict version advance the old entry's `DedupKey` version no longer matches any newly decided alert, so no false suppression arises there either.

---

## Minor findings

### m1 — `alerts.json` truncated to a valid empty set silently erases the alert artifact (A6)

After the genuine alert run at 2.0.2 (exit 1, 1 alert in `alerts.json`, history recorded), replacing `alerts.json` with a valid empty alert set and re-running `watch` exits 0 ("no alerts … (unchanged)") with **no warning**. The history still records the alert, but the alert file — the artifact CI uploads and the user reads — is empty, and the tool's output does not point at the inconsistency. The alert *was* raised once (exit 1 at the time, and in CI the artifact survives), so this is evidence deletion after the fact rather than suppression of the verdict itself — hence Minor, not Major. Fix with the same cross-check as M2: on any path that reports "no alerts", a history entry for the current version with an empty alert set is an inconsistency — warn loudly and restore the alert file from history (or re-alert).

### m2 — Clearing `feed-state.json`'s `last_error` suppresses the feed-verification-failed alert (A7)

A refused install records its failure in the store's `last_error`; the next `watch` raises it as an `Action` feed-verification-failed alert (verified live: tampered-feed install refused by check 1, then `watch` exits 1 with the alert). Editing `last_error` back to `""` in `feed-state.json` makes the next `watch` exit 0, "no alerts" — the record that a tampered feed was just refused is erased (only the M4 preservation WARNING about the prior weakening alert prints, which says nothing about the suppressed failure). Minor: the suppressed alert is informational — the refused install changed nothing (old registry kept), so no false claim about the registry's soundness is manufactured. Fix: when `watch` first observes a verification failure, record it in the watch state's history as well, so the alert does not depend solely on the store's mutable `last_error` field (raising the bar from one field edit to a consistent forgery across two files, which the M2 cross-check then catches).

### m3 — Pages demo still has no v1.1 content (ship-time)

`~/workspace/pqc-scan-demo-site/index.html` contains zero mentions of `watch`, `rescore`, or `v1.1`. Coordinator close-out item, not a binary defect. Same as judges r1–r3.

---

## What held (live-verified)

- **Judge r3 M1 — fixed against the single-file forgery, holds.** Forged `last-registry.yaml` (2.0.2 bytes) with the honest `FeedHash` (`62ddf03e…`): both runs refuse, exit 1, state stays 2.0.1. Empty recorded `FeedHash`: refused, exit 1. Deleting `watch-state.json` entirely: re-alerts from scratch, exit 1 (A4).
- **Judge r3 M2 — fixed, holds in all variants.** Emptied store (only `.sig` left), whole store directory deleted, `HOME` pointed elsewhere (no store at all), delete-only-`feed-state.json`, delete-only-`registry.yaml`: every variant refuses loudly in **both** commands (watch with the rollback wording, rescore with no outputs written). The legitimate embedded path (anchor == resolved version) still exits 0.
- **Judge r1 M1–M4 — fixed, hold.** Tampered store (ML-KEM-768 restored, SHA-256 recomputed, stale `.sig`): both commands exit 1 naming check 1; `alerts.json` still holds the 1 alert after the run. Plain rollback (unmodified 2.0.1 store): both commands exit 1 with the rollback wording. keyB-signed store: refused under keyA and under the default key (fingerprint mismatch, "possible silent key swap"); accepted with `--verify-key keyB.pub`, where the run correctly reports no-op (state already at 2.0.2).
- **Judge r2 M1/m1/m2 — fixed, hold.** Forged version `"9.9.9"`: both commands exit 1 naming the inconsistency. Forged date `"1999-01-01"`: refused at load (spot-check, r3). Unversioned scan: `rescore` exits 1, no outputs.
- **Install-time checks 1–6 all refuse correctly (re-verified, including a proper check-6 test this round).** Tampered feed (one byte flipped) → check 1; unsigned feed (no `.sig` sibling) → refused; rollback install 2.0.1 over 2.0.2 → check 2; hash-chain gap → check 3 (and installs with `--allow-feed-gap`); sourceless confidence → check 4; future-dated feed (version 2.0.3, date 2027-12-03, correct `previous_hash`) → **check 6** ("more than 24h in the future"). Note: an earlier confounded attempt (date changed but version left at 2.0.2) was refused by check 2 instead — the same confound likely behind judge r1's check-6 claim; the check itself is real and now verified unconfounded.
- **Watch semantics.** De-dup holds on the second run (exit 0). First run on an already-weakened registry establishes a baseline with honest wording. Genuine `--allow-feed-gap` store installs and watches fine.
- **Determinism (W-18).** Two `rescore` runs byte-identical across all outputs (`diff -r` clean). No re-probe: probe results in the rescore output are the stored scan's.
- **W-0 scope.** No daemon, email, webhook, issue creation, auto-fetch, news parsing, or hosted component in the tree. The only `net/http` use outside the probe is the user-initiated URL fetch in `registry update`.
- **v0.1 regressions.** M1 extensionless keys — real `ssh-keygen` ed25519 keys named `id_ed25519`, `mykey`, `work_ed25519` → 3/3 Ed25519 findings. M5 baseline tamper — tampered committed `baseline.json` in a scratch clone → `pqc check` exits 1 with the uncommitted-changes refusal. `pqc check` passes on a pristine fresh clone (0 added findings).
- **Suite.** `go test -race -count=1 ./...` green (253 top-level passing, 0 fail), `go vet` clean, `gofmt` clean; fresh-clone build works, `pqc version` reports 1.1.0.

## Observations (not findings)

1. **First run on an already-weakened registry** (fresh state, 2.0.2-scored scan, 2.0.2 store): "baseline established for registry 2.0.2 … no prior state to compare", exit 0. The wording is honest — it does not claim "all clear" — but a team that starts watching after a downgrade is never told the registry is already weaker than the embedded 2.0.1. Same observation as judges r1–r3; the spec does not require a baseline-vs-embedded comparison, so it stays an observation.
2. **The explicit `--registry` path is an unanchored override by design.** `watch --registry <embedded 2.0.1>` after alerting on 2.0.2 exits 0, "no alerts", and advances the state anchor back to 2.0.1 — but `alerts.json` preserves the alert with a loud WARNING. Same as judges r2–r3; accepted behavior, not a finding.
3. **Wholesale state forgery (M1 variant A2) has no surviving anchor inside the state directory.** Once `watch-state.json` and `last-registry.yaml` are rewritten consistently, the only external anchor is the stored scan's registry version (2.0.1) — which the tool never uses to re-derive the recorded transition. Any fix for A2 must reach outside the state directory; a fix that only cross-checks files inside it cannot close it.

## README / single-signer assessment

The single-signer limitation is stated honestly in substance: pinned key, rotation via release plus a signed rotation notice, no in-feed rotation, and the compromised-key gap stated plainly ("a feed signed with the compromised key before the rotation lands is indistinguishable from a legitimate one"). No explicit phrase "single signer" appears, but the design is not misrepresented.

Two README claims need correcting with the fix, not re-wording to match the bug:
- "`last-registry.yaml` must hash (semantically) to the `feed_hash` recorded in `watch-state.json`, or the run refuses loudly — a forged recorded registry cannot manufacture an empty diff and silence an alert" — false against a consistent forgery (M1). The binding must be to the signed feed chain, and the claim must say so once it is.
- "the alert history in `watch-state.json` remains the durable record" (of prior alerts) — the history is durable, but it is not a record of anything that happened unless something verifies it; as implemented it is a self-asserted claim de-dup trusts (M2). The section should state the cross-check once it exists.

## Fix directions (summary)

1. Bind the recorded registry to the **signed** feed chain: when the active feed's `previous_version` equals the recorded version, require `sha256(last-registry.yaml bytes) == activeReg.Feed.PreviousHash`; and do not let the no-op path trust a `(version, FeedHash)` pair no signed input corroborates — when the state version is newer than the stored scan's version, re-derive the recorded transition from an available signed/embedded registry and re-alert if it warranted an alert the history does not record. (M1; note observation 3 — A2 needs an anchor outside the state directory.)
2. De-dup must cross-check history against `alerts.json`: an alert counts as already-raised only if present in both for that version; a history entry with no matching alert is damaged state → re-alert from scratch. (M2)
3. Same cross-check on any "no alerts" path: a history entry for the current version with an empty alert set is an inconsistency — warn loudly, restore from history or re-alert. (m1)
4. Record observed verification failures in the watch state's history when first seen, so the feed-verification-failed alert does not depend solely on the store's mutable `last_error` field. (m2)
5. Correct the README's binding and durable-record claims with the fix; do not re-word the claims to match the bug. (M1, M2)
6. Ship-step: Pages demo v1.1 content. (m3)

## Scope limits

- The URL-fetch path of `registry update` was not exercised live (no feed host to fetch from); install-time checks were exercised via local feed files.
- W-6/W-21 (no network use at rescore/watch time) were verified by code inspection (single `http.Get`, user-initiated, in `fetchFeedURL`) plus the absence of any other `net/http` use; no network-disabled sandbox run was performed.
- The judge's keypairs were self-generated; the maintainer key was never touched.
