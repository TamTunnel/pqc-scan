# JUDGE — pqc-scan v1.1 watch, round 12 (fix commit `8a46b88`)

**Verdict: SHIP-WITH-FIXES — 0 Critical, 0 Major, 3 Minor.**
**Branch:** `main` @ `8a46b88` (fix round 13 on top of `24b5b58`). Suite green: `go test -race -count=1 ./...` all packages ok, `go vet` clean, `gofmt` clean. `pqc version 1.1.0`.

This round attacked the r13 fix (the corroboration bound on the span merge) and re-ran every earlier judge's repro live. One new minor: the README's residual (d) misstates how a file-only current-version phantom clears. No silence, no all-clear, no suppression found anywhere. The two carried ship-step minors (stale `baseline.json`, demo lacking v1.1 content) are still open and verified.

## Method

Lab at `/tmp/judge-r12/` (ephemeral): binary built from `8a46b88`; throwaway keypair fingerprint `96e11a2c02ffd722`; 10+ feeds built from the embedded registry with the in-tree test helpers' transformations and signed with `scripts/sign-feed.go`; genuine scans via `pqc rescore`. The maintainer signing key was never read, copied, or used — all feeds are signed with the throwaway key and installed with `--verify-key`.

## New findings

### m1 (Minor, NEW): README residual (d) misstates the clearing behavior of a file-only current-version phantom

Residual (d) says, of a phantom planted in `alerts.json` alone at the current version: *"stands until re-scan — repeat runs preserve the file as-is — but is never named by the gap text and manufactures no silence."*

Live, it does **not** clear on re-scan:

- HQC lab, gap run at 2.0.2 (`alerts.json` = [HQC-256 @2.0.1, gap @2.0.2]). Plant a file-only phantom `status-change ML-KEM-768 @2.0.2` in `alerts.json`. Repeat run: exit 1, phantom stands, gap never names it. **Re-scan under 2.0.2h: exit 0, `alerts.json` = [ML-KEM-768 @2.0.2] — the phantom survives re-scan clearing as a standing alert in an exit-0 run.**
- It clears only on the next version advance: install 2.0.3r, watch → exit 0, `alerts.json` = [] (superseded).

This is the README's own rule applied one sentence too late: the main (d) paragraph correctly states that a phantom recorded at the current version survives re-scan clearing because the stale-drop only drops alerts older than the recorded version — but the parenthetical claims the file-only variant clears at re-scan. It does not. The correct wording is "stands until the next version advance (superseded, or dropped by the span bound on a gap run)".

Why Minor, not Major: the phantom is a false positive, never a hidden weakening; the gap still fires while it stands; the gap text never names it; it needs state-write access (outside §7.4); and its persistence is bounded by the next version advance. It is the same class as the already-accepted two-file phantom's survival — the documentation just describes it wrong. Bounded fix: one README sentence.

### m2 (Minor, carried, ship-step): stale `baseline.json`

`pqc check --baseline baseline.json .` passes with "1 added finding(s), none denied" — the baseline is one finding behind. Refresh at ship-time demo re-scan, as review r14 recorded. Verified live.

### m3 (Minor, carried, ship-step): Pages demo lacks v1.1 content

`~/workspace/pqc-scan-demo-site/index.html` contains no mention of the watch or 1.1.0 — still v0.1-only. The demo update belongs to the ship step. Verified live.

## The r13 bound, attacked live

- **Test A — r11 m1 file-only phantom inside the span: PASS.** Phantom `ML-KEM-768 @2.0.1` planted in `alerts.json` alone (history intact) in the HQC lab. Runs 1–2 at 2.0.2h each exit 1, stdout never names ML-KEM-768, `alerts.json` exactly `[HQC-256 @2.0.1, gap @2.0.2]`, history stays at 2. The bound refuses it.
- **Test B — r11 m1 emptied-history variant: PASS.** Phantom planted + history emptied. Runs 1–2 each exit 1, stdout names neither ML-KEM-768 nor HQC-256, `alerts.json` exactly `[gap @2.0.2]`, gap truthfully says "0 alert(s) currently on record for that step". Re-scan under 2.0.2h: exit 0, empty alerts, settled run exit 0.
- **Test C — re-raise version skew (range-match drop): NOT CONSTRUCTIBLE; bound sound.** ML-KEM lab: raise @2.0.2, truncate `alerts.json`, install 2.0.3 with the weakening still live → re-raised @2.0.3, and the history is now `[@2.0.2, @2.0.3]` — the re-raise **appends** a history entry at the re-raise version. So a re-raised alert always has a history entry at its file version, and the range match can always corroborate it whenever the file version is in the span. The drop attack cannot be built.
- **Test D1 — two-file forgery inside the span: works, as residual (d) documents.** Forged history entry `ML-KEM-768 @2.0.1` + matching phantom in `alerts.json`, both inside span [2.0.0, 2.0.1]. Gap runs 1–2 exit 1, gap names the phantom, phantom stands in the artifact. This is the documented residual: it defeats discrimination, manufactures no all-clear (gap still fires exit 1), needs state-write access. Acceptable as documented — except for the m1 wording issue above.
- **Test D2/D3 — file-only phantom at the current version: stands through re-scan, clears on version advance** (see m1). Gap never names it; no silence.

## m2 wording (r11): verified live

- Honest flow (Test A): gap says "1 alert(s) currently on record for that step: status-change HQC-256".
- Forged flow (Test B): gap says "0 alert(s) currently on record for that step".
- KeyB control: gap says "0 alert(s) currently on record for that step — a weakening in that step, if any, is not currently recorded in the alert artifact". All read correctly.

## Regression sweep (all live, all PASS)

| Repro | Result |
|---|---|
| r1 M1 tampered store + recomputed hash + stale .sig | Refused, check 1 (watch and rescore) |
| r1 M2 rollback at install | Refused, check 2 |
| r1 M3 wrong-key store | Refused under keyA (fingerprint mismatch); works under keyB (baseline 0, watch exit 1 with HQC alert + gap) |
| r2 forged feed-state version / date | Refused, "store inconsistent" |
| r2 unversioned scan | Gap alert, exit 1, "the step before 2.0.1" |
| r3 M1 forged `last-registry.yaml` | Refused, hash mismatch |
| r3 M2 `.sig`-only store | Refused in watch and rescore ("no registry installed") |
| r4 M1 consistent registry+hash forgery | Refused (semantic hash binds the recorded registry) |
| r4 M2 forged history + empty file | Re-raised (verified-step construction; the HQC-prefix variant of the same test is not the r4 M2 attack — the weakening there is in the unchecked prefix, and the gap fires correctly) |
| r5 P1 unchecked-prefix gap | Gap fires exit 1, persistent |
| r6 P2 forged scan version (top-level only) | Refused: "plan was built under registry 2.0.0 — the scan file was edited" |
| r7 P3 no-candidate version 9.9.9 | Refused; genuine 2.0.2 scan exits 0 |
| r8 P4 alerts.json oscillation | 4 ML-KEM runs hold [status-change + gap] every run, history stays at 2 |
| r8 P5 on-record lookup | Run 1 says 0 (correct at read time), runs 2–4 name ML-KEM-768; restore run 6 truthfully says 0 |
| r9 m1 forged history entry | Gap does not name the history-only entry |
| r10 m2 prefix-step supersession | Prefix-step HQC alert named on every gap run |
| r11 m1 file-only phantom | Refused by the bound (Tests A/B) |
| Install check 1 tampered / unsigned | Refused, check 1 |
| Install check 2 rollback | Refused, check 2 |
| Install check 3 gap | Refused on a non-empty store; installs with `--allow-feed-gap` |
| Install check 4 strict parser | Refused, check 4 |
| Install check 5 inventory removal (SHA-1) | Refused, check 5 |
| Install check 6 future-dated | Refused, check 6 |
| Corrupt `watch-state.json` (non-JSON) | Loud refusal, exit 1, names the corrective action |
| Corrupt `alerts.json` (non-JSON) | Gap re-raised, truthfully says 0 on record |
| Empty-store install with dangling PreviousVersion | Installs (no chain to check against), but the watch still surfaces the gap via the scan-version comparison |
| W-18 rescore determinism | Two rescore runs byte-identical `rescore-diff.json` |
| W-0 scope | No daemon, email, webhook, issue creation, auto-fetch, news parsing, re-probing, or hosted component; `net/http` is only `fetchOne` for a user-passed URL; no listener, no ticker/sleep loop (only hit is the v0.1 cert PEM-read loop) |
| v0.1 M1 extensionless keys | `pqc scan` finds 2/2 Ed25519 keys, 2 quantum-vulnerable |
| v0.1 M5 baseline tamper | `pqc check` refuses (exit 1, uncommitted-changes guard); `baseline.json` restored clean |

## Residual (d) ruling

Acceptable for ship **with the m1 correction**. The two-file forgery still defeats the gap's discrimination (verified live, D1), and the file-only variant is refused by the bound on version-advancing writes and never named by the gap text (verified live, A/B/D2). The residual's substance — no all-clear, needs state-write access outside §7.4, detectable by `rescore --old-registry` — is accurate. Only the parenthetical's clearing claim is wrong, and the fix is one sentence. No bounded in-design fix exists for the two-file case, as the README states.

## Single-signer honesty

The README's key-rotation section states the limitation plainly: rotation ships via a new binary plus a signed rotation notice; there is no in-feed key rotation; and the known gap is stated outright — a feed signed with a compromised key before the rotation lands is indistinguishable from a legitimate one, which is why date/version monotonicity is enforced at load as well as install. The private key lives outside the repo and outside CI; signing is a manual maintainer step. Honest and complete; no burial. The maintainer key itself was not read, copied, or put in any output during this review.

## Observations (not findings)

- **Stale comment in `corroboratedByHistory` (`internal/watch/alerts.go`):** it claims a re-raise "records the alert at the later version while the history still holds the original one". Live, the re-raise appends a history entry at the later version too (history `[@2.0.2, @2.0.3]` after the Test C re-raise). The comment is wrong in the safe direction — it understates the corroboration available — and the range match is sound regardless. One-line comment fix, optional.
- **Empty-store dangling PreviousVersion:** installing a feed whose `previous_version` names a version the empty store never saw succeeds (there is no chain to check against). The watch still surfaces the gap via the scan-version comparison (verified live), so this manufactures no silence.

## Ship conditions

Apply the m1 README sentence, refresh `baseline.json`, and update the Pages demo with v1.1 watch content (m2/m3) at ship time. Nothing in this round blocks the push beyond those three minor items.
