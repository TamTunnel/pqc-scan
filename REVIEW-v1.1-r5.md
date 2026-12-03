# Review gate re-run (round 5) — pqc-scan v1.1 (the watch)

- **Verdict: READY — 0 blockers, 0 majors, 0 minors.**
- **Build reviewed:** local repo `~/workspace/pqc-scan/`, branch `main`, commit `e188ce8` ("v1.1 watch: bind recorded registry to feed hash; rollback check on resolved registry (judge r3 NOT-SHIP fix)"). Tree clean. Read-only throughout — no code edited, nothing pushed.
- **Judge report answered:** `JUDGE-v1.1-r3.md` (NOT-SHIP, 0 Critical, 2 Major, 2 Minor).
- **Spec:** `~/workspace/pqc-wedge/ASSESSMENT-watch-v1.1.md` (probes W-0–W-21).
- **Method:** live repros with my own keypair (keyA, never the maintainer key), self-built signed feeds 2.0.1 (embedded registry + manifest) and 2.0.2 (ML-KEM-768 `approved`/`high` → `watch`/`medium`, `previous_hash` = 2.0.1 hash), signed via `scripts/sign-feed.go`, and the repo's committed `baseline.json` (38 findings, registry 2.0.1) as the stored scan. Lab in `/tmp/review-v11-r5/lab/`, binary built from a fresh clone at `/tmp/review-v11-r5/pqc` (version 1.1.0).

## M1 — fixed, verified live

Forged `last-registry.yaml` (2.0.2 bytes in place of the recorded 2.0.1 copy, store at 2.0.2, state at 2.0.1):
- Run 1: exit 1 — "last-registry.yaml in state-M1 does not match the feed hash recorded in watch-state.json (recorded hash \"62ddf03e…\") — the recorded registry was edited or replaced".
- Run 2: same refusal, exit 1 — no laundering.
- State stayed at 2.0.1 after both refusals.
- Restoring the true 2.0.1 copy recovered the run: `ALERT [Advisory] status-change ML-KEM-768 (registry 2.0.2 …)`, exit 1, 1 alert in `alerts.json`.

Code matches the claim: `resolveWatchOldRegistry` (`cmd/pqc/run_watch.go`) now verifies `SemanticHash(lastReg.Model()) == state.FeedHash` before trusting the recorded registry, and refuses on an empty recorded hash.

## M2 — fixed, verified live in both commands and both deletion shapes

Alerted state at 2.0.2 + 2.0.2-scored scan:
- Emptied store (registry.yaml + feed-state.json deleted, `.sig` left): `watch` exit 1 — "refusing to use embedded registry (the feed store is empty or missing) 2.0.1: it is older than the registry version watch last applied (2.0.2)"; alerts preserved (1), state stayed 2.0.2. `rescore` exit 1, no outputs written.
- Whole store directory deleted (`--store store-GONE`): both commands exit 1 with the same refusal; `rescore` wrote no outputs.
- Legitimate embedded path (fresh state, no store, 2.0.1-scored scan): `watch` baseline established, exit 0; `rescore` exit 0 with full outputs — no regression.

Code matches the claim: the rollback check in `run_watch.go` and `run_rescore.go` is now gated on `!explicit` / `*registryFile == ""` instead of on a store being present, and compares the signed resolved version against the anchor.

## m2 — fixed, verified live

Committed `baseline.json` refreshed (38 findings, registry 2.0.1). `pqc check --baseline baseline.json .` on a pristine fresh clone: "passed (0 added finding(s), none denied)", exit 0.

## m1 — open, ship-time (not a review blocker)

Pages demo still has no v1.1 content. Must be closed by the ship coordinator, not dropped.

## Other checks

- **Counts:** 253 top-level tests passing (`go test -race -count=1 ./...`, 0 fail), `go vet` clean, `gofmt` clean (0 files), fresh-clone build works, `pqc version` reports 1.1.0. New regression tests present: `TestWatchForgedLastRegistryRefused`, `TestWatchEmptiedStoreFallbackRefused`, `TestRescoreEmptiedStoreFallbackRefused`.
- **Sanity flow re-verified:** install 2.0.1 → watch baseline exit 0 → install 2.0.2 → watch raises the ML-KEM-768 Advisory alert, exit 1 → rescore produces a 2.0.2-scored scan (1 wave change, 1 registry change).
- **README trust claims:** monotonicity now reads "neither `rescore` nor `watch` will use a registry older than the version it last saw — store or embedded fallback"; the `last-registry.yaml` ↔ `feed_hash` binding is stated alongside the `feed-state.json` binding.
- **W-0 scope:** no daemon, email, webhook, issue creation, auto-fetch, news parsing, or hosted component in the tree. The only `net/http` use outside the probe is the user-initiated URL fetch in `registry update`.
- **v0.1 regression spot-check:** real `ssh-keygen` ed25519 keys named `id_ed25519`, `mykey`, `work_ed25519` → 3/3 Ed25519 findings.

## Next step

Adversarial judge re-run.
