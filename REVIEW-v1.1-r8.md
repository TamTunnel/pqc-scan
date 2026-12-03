# Review report — pqc-scan v1.1 watch, round 8 (re-run)

- **Verdict: READY — 0 blockers, 0 majors, 0 minors.**
- **Commit reviewed:** `7706792` ("v1.1 watch: raise the unchecked-prefix gap as a persistent alert (judge r5 NOT-SHIP fix)"), branch `main`, `~/workspace/pqc-scan/`
- **Date:** 2026-12-04
- **Judge report answered:** `JUDGE-v1.1-r5.md` (NOT-SHIP, 1 major P1 + 2 minors)
- **Spec:** `~/workspace/pqc-wedge/ASSESSMENT-watch-v1.1.md`, esp. §5 (exit code is the primary alert channel) and §7 invariant 7 (inconsistent state must re-alert from scratch)
- **Lab:** `/tmp/review-r8/` — own keypair keyR (fingerprint `e91d81ef9c8cd2cb`), own signed feeds 2.0.0 / 2.0.1 / 2.0.1d / 2.0.2c / 2.0.2c2 / 2.0.2d built from the embedded 2.0.1 bytes via `scripts/sign-feed.go`, and a **real scan under registry 2.0.0** (39 findings, agility 40) so the judge's materiality claim was tested against a genuinely 2.0.0-scored plan. The maintainer private key at `~/.pqc/signing.key` was never read, copied, or output. Read-only throughout — no code edited, nothing pushed, tree clean apart from this report (untracked, not committed).

## P1 (judge r5 major) — FIXED, verified live

Judge's exact repro, rebuilt independently: forged state at 2.0.1 (real 2.0.1 bytes as `last-registry.yaml`, correct tool-computed `feed_hash`, empty history, obtained from a scratch baseline run using public inputs) + legitimately signed 2.0.2c feed (content = embedded 2.0.1, HQC-256 watch/medium) + real 2.0.0-scored scan (HQC-256 approved/high, plan-recommended):

- Run 1: **exit 1**, `ALERT [Action] verification-gap`, "0 alert(s) on record in the alert history for that step — a weakening in that step, if any, was never raised". `alerts.json` holds exactly 1 `verification-gap` alert (severity Action) with the `detail` field serialized; `alerts.md` renders the Detail line; stdout shows the ALERT line. The verified suffix is still reported alongside it ("no alerts in the verified step 2.0.1 -> 2.0.2").
- Run 2: repeats, **exit 1** — the gap alert is persistent, not a one-time event.
- The weakening is real and detectable from surviving inputs, as the judge claimed: `pqc rescore --scan scan200 --registry reg-2.0.2c --old-registry reg-2.0.0` shows exactly 1 registry change, HQC-256 confidence high→medium, status approved→watch; the real 2.0.0 plan mentions HQC-256 3 times (watched second-family backup / diversification).

## Honest counterpart — discriminates, verified live

Baseline under 2.0.0 → watch at 2.0.1d (ML-KEM-768 downgraded) → watch at 2.0.2c2 (restored):

- Downgrade run alerts on **both** HQC-256 and ML-KEM-768 (exit 1) — my faithful 2.0.0 registry has HQC-256 approved/high, so both downgrade at 2.0.1d. This matches the judge's own honest flow (which alerted HQC-256); the in-test counterpart alerts only ML-KEM-768 because its 2.0.0 is the embedded bytes with only the version bumped. Not a discrepancy.
- Restore run: **exit 1**, verification-gap alert stating "2 alert(s) on record in the alert history for that step: status-change HQC-256; status-change ML-KEM-768 — the weakening in that step was already raised", plus "no alerts in the verified step 2.0.1 -> 2.0.2". `alerts.json` holds exactly 1 verification-gap alert whose `detail` names the on-record alerts — the honest and forged cases are distinguishable in the artifact alone, not only on stdout.

## Re-scan clears — verified live

After the gap alert, re-scanning (scan `registry_version` rewritten to 2.0.2): **exit 0**, stderr notes "verification-gap alert for registry 2.0.2 cleared — the recorded transition is now fully verified (re-scan)", `alerts.json` holds no gap alert. A further settled run: **exit 0, stderr empty** — no clearing note repeated, no history/alerts mismatch warning. Follow-on 1 (mismatch warning must not cry tampering after a legitimate gap-clear) holds.

## m2 (judge r5 minor) — FIXED, verified live

Honest `--registry`-baseline + store-advance: baseline via `--registry reg-2.0.0.yaml` (exit 0), then advance the store to 2.0.1d → **exit 1** with status-change alerts (HQC-256, ML-KEM-768), stderr **empty** — no "does not match the signed feed chain" refusal. The flow now alerts like the store-baseline path.

## B1 forgery (review r6) still re-raises — verified live

State recorded via explicit `--registry` (2.0.1), then `last-registry.yaml` forged (2.0.2 algorithms, version edited back to 2.0.1, `feed:` stripped) + forged `feed_hash` (learned from a scratch baseline run against the forged bytes), watched against a signed 2.0.2d store (ML-KEM-768 downgraded): **exit 1**, status-change ML-KEM-768 re-raised with its real description on stdout ("confidence high -> medium; status approved -> watch"), stderr warning "was never raised". The cross-check still works after the `previous_hash`-binding change.

## Follow-on 2 — `Alert.Detail` in the artifacts, verified live

`detail` is serialized in `alerts.json` and rendered as a Detail line in `alerts.md` for gap alerts (forged and honest) and status-change alerts alike. Honest and forged gap alerts are distinguishable in the artifacts, not just on stdout.

## No-op-path forgery (judge r4 M1) — still holds, verified live

State forged to 2.0.2 (real 2.0.2d bytes, matching `feed_hash`, empty history) against a 2.0.1 scan: **exit 1**, exactly 1 status-change alert in `alerts.json`, history exactly 1 entry, "was never raised" warning. The gap machinery did not weaken the no-op path.

## De-dup / history hygiene — verified live

The forged state holds exactly **1** verification-gap history entry after two gap runs + a re-scan + a settled run — the persistent alert does not duplicate history entries.

## Counts

- **265 top-level tests PASS, 0 FAIL** (`go test -race -count=1 ./...`); `go vet` clean; `gofmt` clean (no files listed).
- Fresh-clone build works; `pqc version` reports 1.1.0.
- W-0 scope holds: `net/http` appears only in `cmd/pqc/run_registry.go` (user-passed URL fetch for `registry update`, in-spec) and `internal/probe/probe.go` (the v0.1 TLS probe). No daemon, email, webhook, SMTP, or issue creation anywhere.
- v0.1 M1 extensionless-key repro holds live (fresh `ssh-keygen -t ed25519` keys named `id_ed25519`, `mykey`, `work_ed25519` → 3/3 Ed25519 findings).
- `pqc check --baseline baseline.json .` passes on the pristine tree (exit 0; 1 added finding, none denied).

## Still open, ship-time

- **m1 — Pages demo has no v1.1 content.** The demo site mentions neither the watch, rescore, nor 1.1 (1 incidental match for the grep). Fix at ship time per the v0.1 pattern, not a review blocker.

## Notes (verified, not findings)

- The honest counterpart in this lab names 2 alerts on record (HQC-256 + ML-KEM-768) rather than the test's 1 (ML-KEM-768 only), because this lab's 2.0.0 is a faithful downgrade of the judge's 2.0.0 (HQC-256 approved/high). The discriminability the fix promises — 0 on record / never raised vs N on record / already raised, naming the alerts — is what was verified, and it holds in both shapes.
- README's stated general rule ("no alerts" only when the full history from the scan's version to the current version was checked against signed material) and residuals (a)–(c) now describe the fixed behavior accurately, including that the gap alert repeats until re-scan or state deletion and that a clean suffix never launders an unchecked prefix.
