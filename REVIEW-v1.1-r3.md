# Review gate re-run (round 3) — pqc-scan v1.1 (the watch)

- **Verdict: READY — 0 blockers, 0 majors, 0 minors.**
- **Build reviewed:** local repo `~/workspace/pqc-scan/`, branch `main`, commit `caef047` ("v1.1 watch: load-time re-verification of the feed store (judge NOT-SHIP fix)", on top of 2b3a017).
- **Judge report being answered:** `JUDGE-v1.1.md` (NOT-SHIP, 0 Critical, 4 Major, 3 Minor).
- **Spec:** `~/workspace/pqc-wedge/ASSESSMENT-watch-v1.1.md` (probes W-0–W-21).
- **Method:** live repros only, with my own self-generated keypairs keyA/keyB (never the maintainer key) and my own feed builder. Lab in `/tmp/review-r3/`: feeds 2.0.1 (byte-identical to the embedded registry — sha256 `9a4d4678…1889505`, matching the demo) and 2.0.2 (ML-KEM-768 `approved`/`high` → `watch`/`medium`, manifest `previous_hash` = 2.0.1 hash), signed via `scripts/sign-feed.go`. Binary built from `caef047` (`pqc version 1.1.0`). Read-only throughout — no code edited, nothing pushed, tree clean.

## General fix — verified, not assumed

`LoadStore` is now the single load path both commands use. Confirmed by grep: the only `LoadStore` callers are `run_rescore.go:315` and `run_watch.go:126`. `LoadFile` is used only for explicit user-supplied `--registry` / `--old-registry` files (not store loads) — by design, and those paths cannot clear alerts (M4b, below). `LoadStore` re-verifies, in order: file hash vs `feed-state.json`, key fingerprint vs the verifying key, recorded public key byte-equal to the verifying key (a store without one is refused — re-run `registry update`), the detached `.sig` against the trusted key over the exact registry bytes, and the hash chain (`previous_hash` vs the recorded value, skipped only for a gap explicitly accepted and recorded at install). Version monotonicity is checked by each caller against its own anchor (watch: `watch-state.json`; rescore: the stored scan's registry version), as `LoadStore` has no anchor outside the store.

## Judge findings — all fixed, all verified live

- **M1 (load-time trust) — fixed.** Tampered store (ML-KEM-768 restored to `approved`/`high`, SHA-256 recomputed in `feed-state.json`, stale `.sig`): `rescore` exits 1 (`check 1 (signature): feed signature does not verify…`), `watch` with a fresh state exits 1, `watch` with the existing (alerted) state exits 1 and `alerts.json` still holds 1 alert. Missing `.sig` also refused (exit 1, loud). Same bytes fail check 1 on a fresh install, proving they were never signed.
- **M2 (rollback at load) — fixed, fail-closed.** Restored legitimately-signed 2.0.1 store after 2.0.2 alerted: `watch` exits 1 ("refusing to use feed store registry 2.0.1: it is older than the registry version watch last applied (2.0.2)"), `rescore` of the 2.0.2-scored scan exits 1 (same wording, anchored on the scan). Equal-version case correctly allowed: `rescore` of the original 2.0.1 baseline against the 2.0.1 store exits 0, 0 changes.
- **M3 (rescore key binding) — fixed.** keyB-signed store installed with `--verify-key keyB.pub.b64`: `rescore` without `--verify-key` exits 1 (fingerprint mismatch, "possible silent key swap"), `rescore --verify-key keyB.pub.b64` exits 0 (legitimate use), `watch` without `--verify-key` exits 1. `rescore` now has `--verify-key`, defaulting to the embedded key.
- **M4 (alerts.json emptying) — fixed.** (a) The M1 tampered-store run with existing state leaves `alerts.json` at 1 alert. (b) Explicit `--registry` rollback to 2.0.1 after the 2.0.2 alert: exit 0, "no alerts", but `alerts.json` still holds 1 alert with a loud WARNING ("preserving 1 prior alert(s) … the checked registry 2.0.1 did not strictly advance past them"). (c) Combined B1+M2 — delete only `watch-state.json`, keep a valid `alerts.json`, roll the store back to 2.0.1: run establishes a baseline at 2.0.1 with honest wording ("no prior state to compare") and `alerts.json` still holds 1 alert with the same loud warning.
- **m1 (corrupt alerts.json) — fixed on both paths.** Truncated (0-byte) `alerts.json` on the no-op path: loud WARNING ("alerts.json … is unreadable … the alert history in watch-state.json is the record of prior alerts"), file left untouched. On the write path: loud WARNING ("writing the freshly derived alert set") — the rewrite is never silent, and the history in `watch-state.json` remains the durable record.
- **m2 (no-alert agility numbers) — fixed.** No-alert output prints agility numbers on all paths: de-dup run prints "agility 40 (family 0, hybrid 0, fallback 20, swap 20, vendor 10) (unchanged)"; baseline run prints them; the sub-threshold case is covered by `TestWatchNoAlertPrintsAgility`, a genuine end-to-end test (real scan of a sound-only fixture, agility 30, SHA-512 swap_cost change → "agility 30 -> 28" asserted in stdout, exit 0, no alert).
- **README — fixed.** Every trust claim now holds at load time: the watch section states load-time re-verification (signature, key binding, hash chain) for both commands, version monotonicity at load for both anchors, and the alert-preservation rule. The rotation note now says explicitly that "monotonicity is enforced at load as well as at install: neither `rescore` nor `watch` will use a store older than the version it last saw, so a compromised-key feed cannot be smuggled in by rolling the store back after the rotation lands" — the judge's exact complaint, answered.

## Test-count check (the apparent drop) — resolved, no coverage lost

The fixer's "244 tests" and review r2's "260 tests" used different counting bases. Measured here, same method both sides (`go test -v -count=1 ./...`, `--- PASS` lines):

- 2b3a017: **260 total** (229 top-level + 31 subtests).
- caef047: **275 total** (244 top-level + 31 subtests).
- Delta: **+15 top-level tests, subtests unchanged (31 → 31)** — exactly the 15 new regression tests named in the diff (`TestRescoreTamperedStoreWithRecomputedHashRefused`, `TestRescoreRollbackStoreRefused`, `TestRescoreStoreKeyFingerprint`, `TestWatchTamperedStoreWithRecomputedHashRefused`, `TestWatchRollbackStoreRefused`, `TestWatchRegistryRollbackPreservesAlerts`, `TestWatchCorruptAlertsPreservedOnNoOp`, `TestWatchCorruptAlertsWarnedOnWrite`, `TestWatchNoAlertPrintsAgility`, `TestLoadStoreTamperedBytesWithRecomputedHashRefused`, `TestLoadStoreMissingSigRefused`, `TestLoadStoreWrongKeyRefused`, `TestLoadStoreOldStoreWithoutKeyRefused`, `TestLoadStoreHashChainMismatchRefused`, `TestLoadStoreGapStoreLoads`). No coverage was lost; the count went up.

## Counts

- **275 tests passing** (244 top-level + 31 subtests), 0 fail, 0 skip — `go test -race -count=1 ./...` green in the repo and in a fresh clone.
- `go vet` clean, `gofmt` clean. Fresh-clone build works, `pqc version` reports 1.1.0.
- **W-0 scope holds:** `net/http` appears only in `run_registry.go` (user-initiated URL fetch) and the probe. No daemon, email, webhook, issue creation, auto-fetch, or hosted component in the tree (grep for smtp/webhook/daemon/ListenAndServe/http.Post finds only pre-existing v0.1 `exec.Command` uses for cbom validation and git policy checks).
- **v0.1 regression spot-check holds:** M1 extensionless keys — real `ssh-keygen` ed25519 keys named `id_ed25519`, `mykey`, `work_ed25519` → 3/3 Ed25519 findings.

## Still open (ship-time, not a review blocker)

- **m3 — Pages demo still has no v1.1 content** (`~/workspace/pqc-scan-demo-site/index.html` contains zero mentions of `watch`, `rescore`, or `v1.1`). Must be closed by the ship coordinator, not dropped.

## Observations (not findings)

1. **Both records destroyed + store rolled back:** deleting `watch-state.json` AND truncating `alerts.json` to 0 bytes, then restoring the 2.0.1 store, establishes a fresh baseline at 2.0.1 ("no prior state to compare", exit 0) with `alerts.json` holding 0 alerts. This is unavoidable, not a defect: both anchors were destroyed by the operator, so the tool genuinely has nothing to compare against — and it says so honestly, with loud warnings about the unreadable `alerts.json` at each step. The judge's M2 fix direction (anchor outside the store) is satisfied by `watch-state.json` whenever it exists.
2. **Unparseable key-shaped files are skipped silently** (a file with a valid `-----BEGIN OPENSSH PRIVATE KEY-----` header but garbage body yields 0 findings, no warning, empty `skipped_files`). This is documented, deliberate v0.1 behavior (`internal/scanner/cert.go:22`: "Unparseable files are skipped silently", "Any other block type is skipped, not guessed"), unchanged by this round, and the v0.1 M1 gate (real extensionless keys) still holds 3/3. Flagged only as a note for any future re-open of the scanner's key parsing.
