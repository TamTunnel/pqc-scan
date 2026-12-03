# Review gate re-run (round 4) — pqc-scan v1.1 (the watch)

- **Verdict: READY — 0 blockers, 0 majors, 0 minors.**
- **Build reviewed:** local repo `~/workspace/pqc-scan/`, branch `main`, commit `15e1aeb` ("v1.1 watch: bind feed state to signed bytes at load (judge r2 NOT-SHIP fix)"). Tree clean; read-only throughout — no code edited, nothing pushed.
- **Judge report being answered:** `JUDGE-v1.1-r2.md` (NOT-SHIP, 0 Critical, 1 Major, 3 Minor). Spec: `~/workspace/pqc-wedge/ASSESSMENT-watch-v1.1.md`.
- **Method:** live repros only, with my own keypair (fingerprint `9438e6d7d19ca62f`, never the maintainer key), self-signed 2.0.1/2.0.2 feeds built from the embedded registry (2.0.2 = ML-KEM-768 `approved`/`high` → `watch`/`medium`, chained to 2.0.1), and the repo's committed `baseline.json` as the stored scan. Lab in `/tmp/review-v11-r4/`. Binary built from HEAD (`pqc version 1.1.0`).

## Judge r2 M1 — fixed, verified live in both commands

Restored the legitimately-signed 2.0.1 store after alerting on 2.0.2, then edited one string in `feed-state.json`:

- **Loud variant (`"version": "9.9.9"`):** `watch` exits 1 — "feed store inconsistent … records version "9.9.9" but the signed registry is version "2.0.1" — the state file was edited". `rescore` of the 2.0.2-scored scan exits 1 with the same message and writes no outputs (out dir never created).
- **Stealth variant (`"version": "2.0.2"`, exactly the anchor):** both commands exit 1 with the same refusal.
- **No laundering:** a second `watch` run on the forged store still exits 1 with the same refusal; `alerts.json` still holds the 1 alert at registry 2.0.2.
- Code check: `LoadStore` now refuses when `state.Version != reg.Version`, `state.Date != reg.Feed.Date`, or `state.PreviousHash != reg.Feed.PreviousHash`, and both callers compare the SIGNED `reg.Version`/`activeReg.Version` against their anchors (`run_watch.go`, `run_rescore.go`). `LoadStore` is the single store load path — the only other `LoadFile` caller is the explicit `--registry` user-supplied file path for scan/gate (pre-existing v0.1 design, M6 whitewash warning intact), not a store path.

## Forged gap — fixed, verified live (all three shapes)

- **(a) `gap: true` with no `gap_from`:** refused — "records a hash-chain gap from "" into version "2.0.1"".
- **(b) `gap: true`, `gap_from: "2.0.1"` (equal to the installed version):** refused — a genuine gap must name a strictly older version.
- **(c) Chain-broken 2.0.2 store + forged gap flag** (previous_hash zeroed, `gap: true`, `gap_from: "2.0.1"`): refused on **check 3** — the gap flag no longer skips the hash-chain re-check at load.

## m1 — fixed, verified live

Forging `"date": "1999-01-01"` in the 2.0.1 store's `feed-state.json`: `watch` and `rescore` both exit 1 at load ("records feed date "1999-01-01" but the signed registry carries "2026-10-27""), no outputs. `runWatch` now takes the feed date from the registry manifest first.

## m2 — fixed, verified live

A 2.0.2-scored scan with `registry_version` blanked, re-scored against the good 2.0.2 store: `rescore` exits 1 — "the stored scan records no registry version, so a rolled-back store cannot be detected" — and writes no outputs. Fail-closed as specified.

## No regression in the legitimate paths

- **Equal-version rescore:** 2.0.1-scored `baseline.json` against the 2.0.1 store exits 0, full outputs, 0 changes.
- **Genuine `--allow-feed-gap`:** feed 2.0.3 with a broken chain installed with `--allow-feed-gap` (loud warning, `gap_from: 2.0.2` recorded); `watch` then runs fine against the gap store — exit 0, "no alerts" (correct: 2.0.3 carries the same ML-KEM-768 downgrade as the 2.0.2 anchor, so there is no new change to alert on).

## Counts

- **Tests:** 250 top-level passing, 0 fail (`go test -race -count=1 ./...`, all packages ok); `go vet` clean; `gofmt` clean. The 6 new regression tests pass by name (`TestLoadStoreForgedStateVersionRefused`, `TestLoadStoreForgedStateDateRefused`, `TestLoadStoreForgedGapRefused`, `TestWatchForgedStateVersionRefused`, `TestRescoreForgedStateVersionRefused`, `TestRescoreMissingScanRegistryVersionRefused`).
- **Fresh clone:** clones, builds, `pqc version` reports 1.1.0.
- **W-0 scope:** holds — `net/http` appears only in `internal/probe` and the user-initiated URL fetch in `registry update`; no daemon, email, webhook, issue creation, auto-fetch, or hosted component.
- **v0.1 regression spot-check:** M1 extensionless keys — real `ssh-keygen` ed25519 keys named `id_ed25519`, `mykey`, `work_ed25519` → 3/3 Ed25519 findings.
- **README:** trust claims now hold at load time — the state file is described as untrusted input, monotonicity is stated as enforced on the signed version at load as well as install, and both claims were verified live rather than taken on faith.

## Still open (ship-time, not a review blocker)

- **m3 — Pages demo has no v1.1 content.** Outstanding ship-step work for the coordinator, as in every prior round; must not be dropped.

## Carried observations (not findings, same as judge r2)

1. First run on an already-weakened registry establishes a baseline honestly without alerting (spec does not require a baseline-vs-embedded comparison).
2. Destroying both anchors (`watch-state.json` + `alerts.json`) while rolling the store back re-establishes a fresh baseline honestly — unavoidable, not a defect.
