# Judge report — pqc-scan v1.1 watch, round 5

- **Verdict: NOT-SHIP**
- **Counts: 0 Critical, 1 Major, 2 Minor**
- **Commit judged:** `6dd9e6a` ("v1.1 watch: close the two live silence paths (review r6 NOT-READY fix)"), branch `main`, `~/workspace/pqc-scan/`
- **Date:** 2026-12-04
- **Prior reports read:** `REVIEW-v1.1-r7.md` (READY 0/0/0), `JUDGE-v1.1.md`, `JUDGE-v1.1-r2.md`, `JUDGE-v1.1-r3.md`, `JUDGE-v1.1-r4.md`
- **Spec:** `~/workspace/pqc-wedge/ASSESSMENT-watch-v1.1.md` (probes W-0–W-21)
- **Lab:** `/tmp/judge-v11-r5/` — own keypair keyJ (fingerprint `fd231312a37e72ba`), feeds 2.0.0 / 2.0.1 / 2.0.1d / 2.0.2 / 2.0.2c / 2.0.3 built from the embedded 2.0.1 bytes and signed with keyJ via `scripts/sign-feed.go`. Binary built from `6dd9e6a` (`pqc version 1.1.0`). The maintainer private key at `~/.pqc/signing.key` was never read, copied, or output.
- **Method:** live repros only. Every finding below was run against the built binary; code was read only to target the attacks.

## The one blocker

### P1 (Major, NEW) — A real, current, persistent weakening in the unchecked prefix is never raised: exit 0, `alerts.json` empty

**What the spec requires.** §5: exit code is the primary alert channel — "In CI, the failure *is* the alert". A confidence drop on "an algorithm the inventory uses **or the plan recommends**" is material. §7 invariant 7: "State failure is fail-safe, never fail-silent. Deleted, corrupt, or inconsistent state causes re-alerting from scratch, not silence." §7 threat 4: a state file "whose recorded version does not match the feed chain is treated as untrusted and the watch re-alerts from scratch." The README states the general rule itself: "A residual that can produce a silent 'no alerts' is a bug, not a residual."

**The repro (normal path, not the no-op path).** The scan is scored under registry 2.0.0 (HQC-256 approved/high — a replacement candidate for the RSA-2048 findings, so the plan recommends it). The current feed is 2.0.2c, a legitimately signed feed whose content is identical to the embedded 2.0.1 (HQC-256 watch/medium). The state is forged at 2.0.1 with the *real* 2.0.1 feed bytes as `last-registry.yaml`, the *correct* tool-computed `feed_hash` (`1712969d8795df0d03915d860746fea9667b2267282080e3f5348a669f02b110`, obtained by one scratch baseline run against the real 2.0.1 feed using the repo's own 2.0.1-scored `baseline.json` — public inputs only), source `store`, empty history:

```
$ pqc watch --scan scen/scan200/scan.json --state scen/P1n --store scen/P1-store --verify-key keys/keyJ.pub
pqc watch: WARNING: the recorded transition from registry 2.0.0 to registry 2.0.2 was only partially verified
from signed material: the 2.0.0 -> 2.0.1 step was not checked against signed material (only the previous feed's
hash survives, not its bytes), so this run cannot confirm no weakening occurred in that step; re-scan under the
current registry to fully verify, or delete the state directory scen/P1n to re-establish a baseline
pqc watch: checked registry 2.0.2 (feed date 2026-12-03): no alerts in the verified step 2.0.1 -> 2.0.2;
the 2.0.0 -> 2.0.1 step was NOT checked against signed material (see warning above); agility 40 -> 40
exit=0
```

`alerts.json` is written with `[]` alerts; state advances to 2.0.2 with empty history; a second run repeats the warning + exit 0. The HQC-256 weakening (approved/high → watch/medium) is **real, current, and persistent** — the live 2.0.2c registry is weaker than the scan's 2.0.0 registry — and it is never raised as an alert on any channel the spec designates (exit code, `alerts.json`).

**The weakening is detectable from surviving inputs — the tool discards the witness.** `pqc rescore --scan scen/scan200/scan.json --registry feeds/reg-2.0.2c.yaml --old-registry feeds/reg-2.0.0.yaml` shows `registry_changes: [(HQC-256, changed)]`. The stored scan's own plan (built under 2.0.0, encoding the approved-HQC-256 semantics) is also a surviving witness, but `rescoreResult` never compares the stored plan against the re-scored plan — it diffs registries only and overwrites the stored plan. The information survives; the watch's state design cannot use it.

**This refutes the reviewer's acceptance rationale.** Review r7 accepted the prefix limitation on the grounds that only *transient* weakenings can hide there. P1 is not transient: the weakening is present in the current registry and persists indefinitely. The suffix check only proves the current registry is no weaker than the *embedded* registry (2.0.1), not than the scan's registry (2.0.0).

**The warning cannot discriminate forgery from staleness — proven live.** I reproduced r7's honest flow exactly (store baseline at 2.0.0 → watch at 2.0.1 alerts HQC-256, exit 1, alert in history → store advances to 2.0.2c → warning + scoped "no alerts" + exit 0, `alerts.json` rewritten to `[]`, history retains the 2.0.1 alert). The warning text in the honest run and in the forged P1n run is **byte-identical** (modulo the state-dir path). In the honest run the weakening *was* already raised; in the forged run it *never* was — and nothing in the output says which. The warning therefore trains operators to treat it as routine, which is spec §7 threat 3 (alert fatigue) applied to the warning itself. The only machine-readable difference is the history content, which an exit-code-only pipeline never reads.

**Attack prerequisites and realism.** The attack needs (a) a scan 2+ versions behind the feed, and (b) state-dir write access plus the ability to compute a valid `feed_hash` from public feed bytes (one scratch baseline run). State-dir write access is explicitly in the spec's threat model (§7 threat 4), and every fix round r1–r6 was built against exactly that capability. The attacker does **not** need to control the feed: the weakening is an ordinary maintainer downgrade (HQC-256 in 2.0.1, carried forward into 2.0.2c) that the user should have been alerted about — suppressing it is the watch's entire failure mode. A stale scan is ordinary use, not an edge case: the assessment blesses the "re-check on a schedule" shape (CI schedule, cron, human), and the watch exists to catch feed changes *between* scans. The canonical scan-first-then-watch CI shape is safe; the scheduled re-check shape is not.

**Ruling on the accepted limitation (independent — not deferring to the reviewer).** The limitation is NOT an acceptable residual. It violates spec §5 (exit code is the primary alert channel; a material confidence drop on a plan-recommended algorithm must alert) and spec §7 invariant 7 (inconsistent state must re-alert from scratch, not warn-and-pass) in letter, and it contradicts the README's own rule that a residual producing a silent "no alerts" is a bug. A README note and a stderr warning do not convert an exit-0, alerts.json-empty verdict into a fail-safe one: the machine-readable channels are the verdict, and they say "all clear". A watch that reports "all clear" on a tampered state file while a real weakening stands manufactures assurance.

**The general fix (bounded, one round — not a variant patch).** When `verifyRecordedTransition` returns a non-nil `PartialTransition`, the run must not report exit 0 with an empty alert set. Two acceptable shapes; either satisfies the invariant:

- **(a, preferred) Raise a first-class verification-gap alert.** Write a gap alert into `alerts.json` + stdout and exit 1, de-duped only by resolution, not by repetition: it is a *persistent condition*, not a one-time event, so it must repeat every run until the user re-scans under the current registry or deletes the state (the corrective actions the warning already names). The verified-suffix verdict is still reported alongside it, so the legitimate lagging-scan flow keeps its information. The gap alert should state whether the unchecked span has any alert on record in history, so the honest case (already alerted) and the forged case (never alerted) are distinguishable in the output.
- **(b) Refuse loudly.** Exit 1 with refusal wording (like the existing cross-check refusal) until the user re-scans or deletes state. Simpler; gates the legitimate lagging-scan flow on one re-scan.

Do not "fix" this by changing the warning text, by scoping the stdout line further, or by documenting it more plainly — the defect is in the exit code and `alerts.json`, not the prose.

## What held (all re-run live against 6dd9e6a)

- **Review r6 B1 (—registry forgery): FIXED.** Forged `last-registry.yaml` (2.0.2 bytes, version edited back to 2.0.1, feed stripped) + forged `feed_hash` → re-alerts ML-KEM-768, exit 1, with the warning and the real description; second run exit 0 (de-dup holds).
- **Review r6 B2 (transient downgrade-then-revert + forged 2.0.2 state): reproduces r7.** Warning naming unchecked `2.0.0 -> 2.0.1` + scoped "no alerts" + exit 0. Honest control (store baseline 2.0.0 → 2.0.1d) alerts on both HQC-256 and ML-KEM-768, exit 1 — the downgrade is real and detectable when the bytes are available.
- **Store lagging the active feed's predecessor by 2+:** baseline via store at 2.0.0, active 2.0.3 (previous 2.0.1) → warning + HQC-256 alert re-derived from embedded 2.0.1 → 2.0.3, exit 1. The cross-check fires on the general `!bound` condition as designed.
- **Judge r1 M1 (tampered store, SHA recomputed, stale .sig): holds.** Both commands exit 1, check 1.
- **Judge r1 M2 (plain rollback): holds.** Watch exit 1; rescore exit 1 when the scan carries an anchor above the rolled-back version (2.0.2-scored scan vs 2.0.1 store). Note: with a 2.0.1-scored scan and a 2.0.1 store, rescore correctly exits 0 — its anchor is the stored scan's version, not watch state; my first repro used the wrong scan, not a tool bug.
- **Judge r1 M3 (key binding): holds.** keyK-signed store refused under keyJ and under the default key (fingerprint mismatch, exit 1, both commands); accepted with `--verify-key keyK.pub` (watch alerts on the 2.0.1→2.0.2 diff, exit 1; rescore exit 0).
- **Judge r1 M4 (alerts preserved on tamper): holds.** Tampered store → exit 1, `alerts.json` still holds the 1 alert.
- **Judge r2 (forged version 9.9.9, forged date 1999-01-01, forged gap, unversioned scan): holds.** All exit 1 in both commands, with the specific mismatch wording.
- **Judge r3 M1 (forged last-registry.yaml, honest feed hash): holds.** Exit 1, hash-mismatch wording.
- **Judge r3 M2 (emptied store): holds.** Watch exit 1 in all variants (files removed, whole dir deleted — embedded fallback refused as rollback). Rescore exit 1 when the scan anchors above the embedded version.
- **Judge r4 M1 (consistent registry+hash forgery): holds.** Diff path refuses on the version-agreement check; no-op path re-raises with the warning, exit 1.
- **Judge r4 M2 (forged alert history): holds.** Re-raises the recorded alert, exit 1.
- **Install checks 1–6: hold.** Tampered → check 1; unsigned (no `.sig`) → check 1; rollback install → check 2; gap → check 3, accepted with `--allow-feed-gap` and recorded; sourceless → check 4; future-dated → check 6. (Check 5 has no install-time trigger from the CLI — inventory removal is refused by rescore/watch via W-12.)
- **Alert semantics:** de-dup (W-8) holds (alert exit 1, second run exit 0); first run on an already-weakened registry baselines honestly, exit 0; garbage `watch-state.json` → warning + re-alert exit 1; deleted `last-registry.yaml` → loud refusal exit 1, never silent 0.
- **Rescore integrity:** no re-scan, no re-probe anywhere in the rescore path (pure functions only); W-18 determinism holds (two rescore runs byte-identical); unversioned scan refused; missing-algorithm registry refused (W-12).
- **W-0 scope: holds.** No daemon, email, webhook, SMTP, issue creation, auto-fetch, news parsing, re-probing, or hosted component. The only `net/http` imports are `run_registry.go` (user-passed URL fetch for `registry update`, in-spec) and `internal/probe` (the v0.1 TLS probe).
- **v0.1 regressions:** M1 extensionless keys hold live (fresh `ssh-keygen -t ed25519` keys named `id_ed25519`, `mykey`, `work_ed25519` → 3/3 Ed25519 findings); M5 baseline tamper holds (working-tree-edited `baseline.json` → exit 1, uncommitted-changes wording; repo restored clean).
- **Suite:** `go test -race ./...` — **262 top-level PASS, 0 FAIL**; `go vet` clean; `gofmt` clean; fresh-clone build works; `pqc version` 1.1.0.
- **README single-signer assessment: honest.** Key rotation is pinned-key + rotation-via-release with a signed rotation notice; the compromised-key window is stated plainly ("if the signing key is compromised, users must upgrade the binary to get the new key, and a feed signed with the compromised key before the rotation lands is indistinguishable from a legitimate one"), and load-time version monotonicity is the stated mitigation. Not buried.

## Minors

- **m1 (ship-step, still open from every round): Pages demo has no v1.1 content.** The demo site mentions neither the watch, rescore, nor 1.1. Fix at ship time per the v0.1 pattern.
- **m2 (usability, fail-closed direction): the honest `--registry`-baseline + store-advance flow refuses loudly instead of alerting.** Baseline via `--registry reg-2.0.0.yaml`, then advance the store to 2.0.1 → exit 1 refusal ("the transition … cannot be verified from signed material") rather than the HQC-256 alert the store-baseline path produces. Fail-closed, so not a silence path — but the two baseline paths behave inconsistently, and the `--registry` path forces the user to delete state (losing history) or re-scan. Worth aligning; not a blocker.

## Notes (verified, not findings)

- The honest lagging-scan flow works as r7 described *via the store baseline*; the `--registry` baseline path refuses where the store path alerts (see m2).
- The README's residual (a) (`--registry`-recorded registries skip the `previous_hash` binding) is now covered by the cross-check when the active registry comes from the signed store — verified via B1.
- Review r7's claims verified: 262 tests, version 1.1.0, W-0 scope, both B1/B2 fixes, m1/m2 fixes. Its acceptance of the prefix limitation is the one claim I do not endorse — see P1.

## Bottom line

Five judge rounds closed every state-forgery silence path except the one the fixes cannot see: a weakening that lives entirely in the step before the oldest surviving signed bytes. The tool *knows* it cannot verify that step — it computes the `PartialTransition` and names the span — but reports the verdict as exit 0 with an empty `alerts.json`. That is a false "all clear" on the spec's primary alert channel, for a real, current, persistent weakening, reachable with in-threat-model capabilities. Ship is blocked until the unverified prefix is routed through the alert channels (fix (a) or (b) above). The fix is small and general; this should be one more round, not a new cycle.
