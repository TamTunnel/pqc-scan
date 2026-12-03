# Adversarial judge — pqc-scan v1.1 (the watch)

- **Verdict: NOT-SHIP**
- **Counts: 0 Critical, 4 Major, 3 Minor**
- **Build judged:** local repo `~/workspace/pqc-scan/`, branch `main`, commit `2b3a017` (fix round 1 on top of 0ce1eec). Binary built from that commit at `/tmp/pqc-judge` (version 1.1.0).
- **Spec:** `~/workspace/pqc-wedge/ASSESSMENT-watch-v1.1.md` (probes W-0–W-21).
- **Prior gates:** `REVIEW-v1.1.md` (NOT-READY, 2 blockers) and `REVIEW-v1.1-r2.md` (READY, 0/0/0).
- **Method:** live repros only. Judge lab in `/tmp/judge-v11/` with self-generated keypairs keyA/keyB (never the maintainer key), a feed builder, and 12 signed feed variants. The maintainer private key at `~/.pqc/signing.key` was never read, copied, or output.

## Why NOT-SHIP

Review r2's READY is refuted. The r1 fixes (B1, B2) hold in their narrow forms, but the load path has a defect r2 did not test: **the feed signature is checked exactly once, at install, and never again.** `rescore` and `watch` trust whatever bytes sit in the store as long as the store's own hash is self-consistent. A tampered registry and a rolled-back registry are both accepted silently, and both commands then report "all clear" — exactly the manufactured-assurance failure this gate exists to catch. The reviewer's flagged `rescore`/`watch` asymmetry is real and proven, and the B1 alert-preservation fix covers only the damaged-state path: an intact-state run can still empty `alerts.json`.

---

## Major findings

### M1 — Load-time trust is hash self-consistency only; the signature is never re-verified

**Repro.** Installed feed 2.0.1 then 2.0.2 (keyA) into `/tmp/judge-v11/store`; `watch` on the committed `baseline.json` raised the Advisory status-change for ML-KEM-768 (exit 1). Then, in a copy of the store:

1. Edited `registry.yaml` in place: ML-KEM-768 restored to `confidence: high`, `status: approved` (the downgrade undone).
2. Recomputed the SHA-256 and wrote it into `feed-state.json`.
3. Left the original `.sig` untouched (stale — it signs the pre-edit bytes).

Proof the tampered bytes were never signed: installing the same bytes into a fresh store fails check 1 (`refused: check 1 (signature): feed signature does not verify against the embedded maintainer key`).

**Result.**

- `rescore --scan baseline.json --store store-tampered --out rescore-tampered` → **exit 0**: `registry 2.0.2 … agility 40 -> 40; 0 mosca change(s), 1 wave change(s), 0 registry change(s)` — full outputs written presenting ML-KEM-768 as sound.
- `watch` with a fresh state against the tampered store → **exit 0, "no alerts"**.
- `watch` with the existing state (alert already raised) against the tampered store → **exit 0, "no alerts"**, and `alerts.json` overwritten with 0 alerts (see M4).

`LoadStore` never reads `registry.yaml.sig`. The signature is verified exactly once, at `registry update`, then never again. Realistic vectors: CI cache restore, backup restore, any process with user-level write access to `~/.pqc`. The README's stated defence against a compromised signer — "the feed's date and the state's version monotonicity matter" — does not hold at load: neither is checked there.

**Fix.** Re-verify `.sig` at `LoadStore` time against the trusted key. For `--verify-key` feeds, persist the public key itself in the store: only the 16-hex fingerprint is recorded now, which is not enough to verify against.

### M2 — Rollback at load silently accepted (version monotonicity is install-time only)

**Repro.** Installed 2.0.1, saved its store files, installed 2.0.2, `watch` alerted (exit 1), then restored the legitimately-signed 2.0.1 store files into the store.

**Result.** `rescore` exits 0 under 2.0.1; `watch` exits 0, "no alerts". No refusal, no warning. The only traces are the history entry surviving in `watch-state.json` and the version number (`2.0.1`) printed in stdout — nothing refuses or warns, and CI would pass. Install-time rollback is correctly refused (check 2, re-verified: installing 2.0.1 after 2.0.2 in the same store exits 1), but nothing anchors the version at load, so a whole-store restore defeats check 2 trivially.

**Fix.** Anchor the last-seen version (and hash) outside the store and refuse a regression at load. `watch-state.json` already records `registry_version` and `feed_hash` and survives a store restore — `watch` should compare the store version against it and refuse a backward move. `rescore` has no state file, but the stored scan records the registry version it was scored under: refuse (or at minimum loudly warn and exit non-zero) when the store version is older than the scan's recorded registry version.

### M3 — `rescore` ignores the store key-fingerprint binding that `watch` enforces

**Repro.** Built a feed signed with a second self-generated key (keyB), installed it with `--verify-key keyB.pub.b64` (recorded fingerprint `4dca799088321c38`).

**Result.**

- `rescore` against the keyB store → **exit 0, full outputs**. `rescore` has no `--verify-key` flag at all and never checks the fingerprint.
- `watch` against the same store without `--verify-key` → **exit 1, loud refusal**: `feed store key fingerprint mismatch (possible silent key swap)`.
- Post-rotation simulation (store installed under keyA, "new binary" key is keyB): `watch --verify-key keyB.pub.b64` refuses loudly, while `rescore` silently re-scores against the registry signed by the superseded (possibly compromised) key, exit 0.

The README states "a feed signed by a superseded key after a rotation notice [fails check 1]" — true at install, false at load for `rescore`, which never runs check 1.

**Fix.** Give `rescore` the same binding: accept `--verify-key` (defaulting to the embedded key) and refuse a store whose recorded fingerprint does not match, mirroring `watch`. Failing that, at minimum refuse when the store fingerprint differs from the embedded key unless an explicit `--allow-key-change` flag is passed.

### M4 — An intact-state run can still empty `alerts.json` (B1 fix covers only damaged state)

**Repro 1 (same version, tampered content).** M1's tampered-store run with the existing state: `watch` exited 0 and overwrote `alerts.json` with 0 alerts, erasing the alert raised for the very registry version it claims to be checking (2.0.2 → 2.0.2, only the semantic hash changed).

**Repro 2 (explicit flag, no tampering).** Fresh state, `watch` raised the 2.0.2 alert (1 alert in `alerts.json`). Then `watch --registry <embedded 2.0.1 algorithms.yaml>` → **exit 0, "no alerts"**, and `alerts.json` now holds 0 alerts.

B1's fix (`writeAlertsPreserving`) protects only the damaged-state path. In the intact-state path, any run that derives no new alerts overwrites `alerts.json` — including when the registry moved backward or its content was swapped under the same version. The audit trail survives in `watch-state.json` (`alert_history` still holds the entry, `last_alerted_version` still 2.0.2), but the artifact CI uploads now says "no alerts". Repro 2 follows the documented "overwritten whenever a run advances the recorded version" semantics (the version did change); repro 1 does not — same version, different bytes, alert erased — and is the unambiguous defect.

**Fix.** Never overwrite a non-empty `alerts.json` with an empty set unless the registry version strictly advanced. Preserve prior alerts for the version being left when the move is backward or same-version-with-different-content.

---

## Minor findings

### m1 — Truncated/corrupt `alerts.json` is silently rewritten to an empty set

With state intact, truncating `alerts.json` to 0 bytes (or writing invalid JSON into it) and re-running `watch` exits 0, "no alerts", and rewrites the file as an empty set with no warning. No silence is created — the alert already fired once and history preserves it — but the artifact can be emptied by any local writer with no trace. Fix: warn when the on-disk `alerts.json` is unreadable, or preserve history's alerts for the current version.

### m2 — `watch`'s no-alert path prints no agility numbers

A sub-threshold score drop would be invisible in `watch` stdout (numbers exist only in `rescore-diff.json` / `watch-state.json`). I could **not** produce a live sub-threshold drop on two real inventories: swap_cost changes on ML-KEM-768 and on Ed25519 both moved agility 40 → 40 with no alert, and the v0.1 M8 40-point cap masks component moves while any quantum-vulnerable finding exists. Treat this as a code-level observation, not a proven deviation.

### m3 — Pages demo still has no v1.1 content (r1 major M1, ship-time)

`~/workspace/pqc-scan-demo-site/index.html` contains zero mentions of `watch`, `rescore`, or `v1.1`. Coordinator close-out item, not a binary defect.

---

## What held (live-verified, W-probes)

- **Install-time checks 1–6 all refuse correctly:** tampered feed (check 1, stale/mismatched signature), unsigned feed (check 1), install-time rollback 2.0.2 → 2.0.1 (check 2), hash-chain gap (check 3; `--allow-feed-gap` installs and records `gap: true, gap_from: 2.0.1`), sourceless confidence (check 4), future-dated feed 2027-12-03 (check 6).
- **Inventory-removal (W-12):** a feed removing Ed25519 installs (check 5 is skipped at install by design), but both `rescore` and `watch` then hard-error, naming Ed25519 — nothing is silently scored as gone.
- **B1 variants:** delete `last-registry.yaml` only → loud error, exit 1. Delete `feed-state.json` only → loud error in both commands. Truncate `registry.yaml` to 0 bytes → loud hash-mismatch error. Truncate `feed-state.json` to 0 bytes → loud "feed state is corrupt". Empty `watch-state.json` (0 bytes) → warning + re-alert, exit 1. Truncate `last-registry.yaml` to 0 bytes → loud "last registry … is corrupt".
- **B2 variants:** older signed feed swapped in (M2), different-key feed (M3), re-signed tampered content (M1) — all three shapes were tested; M1/M2/M3 are the results.
- **Watch semantics:** note-only feeds raise no alert; two routine edits then a real weakening still alerts (flood test); downgrade → alert, restore → no alert, downgrade again → re-alerts (version games); de-dup holds on a second run (exit 0); first run on an already-weakened registry establishes a baseline with exit 0 and honest wording ("baseline established … no prior state to compare" — it does not claim "all clear", but a team that starts watching after a downgrade is never told the registry is already weakened relative to the scanner's original registry).
- **Determinism (W-18):** two `rescore` runs are byte-identical across all six output files (`diff -r` clean). **No re-probe:** probe results in the rescore output are identical to the stored scan's.
- **W-0 scope:** no daemon, email, webhook, issue creation, auto-fetch, news parsing, or hosted component in the tree. The only `net/http` use outside the probe is the user-initiated URL fetch in `registry update`. The CI workflow caches only watch state and uses the embedded registry.
- **v0.1 regressions:** M1 extensionless keys — `id_ed25519` + `mykey` + `work_ed25519` → 3/3 Ed25519 findings. M5 baseline tamper — tampered committed `baseline.json` in a scratch clone → `check` exits 1. W-20: no PEM markers in any watch/rescore output. W-7: repo tree clean after all judge runs (only the pre-existing untracked `REVIEW-v1.1-r2.md`).

## README / single-signer assessment

The single-signer limitation is stated honestly in substance: "the embedded key is the only trusted key", rotation ships a new binary plus a signed rotation notice, and the compromised-key gap is stated plainly ("a feed signed with the compromised key before the rotation lands is indistinguishable from a legitimate one"). No explicit phrase "single signer" appears, but the design is not misrepresented. **However, the mitigation the README leans on is weaker than claimed:** "the feed's date and the state's version monotonicity matter" — at load time, neither the feed date nor version monotonicity is enforced (M1/M2), and the superseded-key refusal "after a rotation notice" holds only at install, not in `rescore` (M3).

## Fix directions (summary)

1. Re-verify `.sig` at `LoadStore` against the trusted key; persist the public key in the store for `--verify-key` feeds (M1).
2. Anchor last-seen version/hash outside the store; refuse load-time regressions in both commands (M2).
3. Give `rescore` the same key-fingerprint binding `watch` has (M3).
4. Never overwrite a non-empty `alerts.json` with an empty set except on a strict version advance (M4).

## Scope limits

- The URL-fetch path of `registry update` was not exercised live (no feed host to fetch from); install-time checks were exercised via local feed files.
- W-6/W-21 (no network use at rescore/watch time) were verified by code inspection (single `http.Get`, user-initiated, in `fetchFeedURL`) plus the absence of any other `net/http` use; no network-disabled sandbox run was performed.
- The judge's keypairs were self-generated; the maintainer key was never touched.
