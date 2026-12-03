# Adversarial judge (re-run) — pqc-scan v1.1 (the watch)

- **Verdict: NOT-SHIP**
- **Counts: 0 Critical, 1 Major, 3 Minor**
- **Build judged:** local repo `~/workspace/pqc-scan/`, branch `main`, commit `caef047` (fix round 2 on top of 2b3a017). Binary built from that commit at `/tmp/judge-v11-r2/pqc` (version 1.1.0).
- **Spec:** `~/workspace/pqc-wedge/ASSESSMENT-watch-v1.1.md` (probes W-0–W-21).
- **Prior gates:** `JUDGE-v1.1.md` (NOT-SHIP, 0 Critical, 4 Major, 3 Minor), `REVIEW-v1.1-r3.md` (READY, 0/0/0).
- **Method:** live repros only. Judge lab in `/tmp/judge-v11-r2/` with self-generated keypairs keyA/keyB (never the maintainer key), feeds 2.0.1 (embedded registry + `feed:` manifest) and 2.0.2 (ML-KEM-768 `approved`/`high` → `watch`/`medium`, CIRG source, `previous_hash` = 2.0.1 hash) signed via `scripts/sign-feed.go`, and the repo's committed `baseline.json` (23 findings, registry 2.0.1) as the stored scan. The maintainer private key at `~/.pqc/signing.key` was never read, copied, or output.

## Why NOT-SHIP

Review r3's READY is refuted on one point, and it is the load-bearing one. The fix round genuinely closed the signature hole (M1), the plain-rollback hole (M2), the key-binding asymmetry (M3), and the alert-clearing hole (M4) — all re-verified live below. But the M2 fix is anchored on an **unauthenticated copy of the version**: both commands compare `feedState.Version` — a string read from `feed-state.json` — against their anchor, while `LoadStore` never checks that string against the version in the signed registry bytes. An attacker with write access to the store (the modeled capability from judge r1: CI cache restore, backup restore, any process with user-level write access to `~/.pqc`) restores the legitimately-signed 2.0.1 store and edits one JSON string, and both commands then use the rolled-back registry with exit 0 and "no alerts". The M2 refusal — the exact fix this round was built to deliver — is bypassed in both commands by the same one-string edit. The alert artifact survives (M4 holds), which is why this is Major and not Critical, but the tool's own verdict is the manufactured assurance the gate exists to catch: CI goes green on a rolled-back registry, the state anchor is laundered, and the second run shows no warning at all.

---

## Major findings

### M1 — Load-time rollback protection reads an unauthenticated version string (M2 fix defeated)

**Root cause.** `LoadStore` re-verifies the hash, the signature, the key fingerprint, the recorded public key, and the hash chain — but never binds `feed-state.json`'s `version` field to the version in the signed registry bytes. The registry YAML carries its own version in the signed manifest (`Feed.Version` must equal `Registry.Version`, enforced by the strict parser), so the authenticated version is available as `reg.Version` — but neither caller uses it for the rollback decision:

- `cmd/pqc/run_watch.go`: `registry.CompareVersions(feedState.Version, state.RegistryVersion) < 0`
- `cmd/pqc/run_rescore.go`: `registry.CompareVersions(resolved.feedState.Version, stored.RegistryVersion) < 0`

`feed-state.json` is treated as trusted input for exactly one security decision (the version) while being untrusted for every other field. Editing the version string breaks no check: the registry bytes are unchanged (hash still matches, signature still verifies), the key is unchanged, the chain is unchanged.

**Repro.** Installed 2.0.1 then 2.0.2 (keyA); `watch` alerted (exit 1, 1 alert, state anchored at 2.0.2). Restored the legitimately-signed 2.0.1 store files, then edited only `feed-state.json`: `"version": "2.0.1"` → `"version": "9.9.9"`. Hash, `.sig`, fingerprint, recorded key untouched.

**Result — watch:**

```
$ pqc watch --scan baseline.json --state state-A --store store-forged --verify-key keys/keyA.pub
pqc watch: checked registry 2.0.1 (feed date 2026-10-27): no alerts; agility 40 -> 40; ...
exit=0
```

The state anchor is laundered: `watch-state.json` now records `registry_version 2.0.1`. The alert artifact survives — `alerts.json` still holds the 2.0.2 alert, and stderr carries one WARNING about preserving it — but the run's verdict is exit 0, "no alerts".

**Result — rescore** (scan scored under 2.0.2):

```
$ pqc rescore --scan rescore-202/scan.json --store store-forged --verify-key keys/keyA.pub --out rescore-A
pqc rescore: registry 2.0.1 (store:store-forged/registry.yaml); agility 40 -> 40; 0 mosca change(s), 1 wave change(s), 0 registry change(s); wrote scan.json, cbom.json, report.md, report.html, board.html, rescore-diff.json to rescore-A
exit=0
```

Full outputs written under the rolled-back registry, presenting ML-KEM-768 as sound (the wave flips back to pure ML-DSA-65). The `rescore-diff.json` honestly records old 2.0.2 → new 2.0.1, but the command exits 0 and writes outputs — the exact behavior the M2 fix was supposed to refuse.

**Stealth variant.** Forging the version to exactly the anchor (`"2.0.2"`) works identically — exit 0, "no alerts" — and is less conspicuous than `9.9.9`: the state file then claims the version watch last applied while the bytes are 2.0.1.

**Laundering (second run).** Running `watch` again on the same forged store and laundered state hits the no-op path:

```
pqc watch: checked registry 2.0.1 (feed date 2026-10-27): no alerts; agility 40 (family 0, hybrid 0, fallback 20, swap 20, vendor 10) (unchanged)
exit=0
```

No warning at all. The rollback is now fully legitimized: the only surviving traces are the alert-history entry in `watch-state.json` and the stale `alerts.json` (still recording 2.0.2 / 1 alert) — an inconsistency nothing in the tool's output points at after the first run.

**Same unauthenticated file, second field.** The `gap` flag in `feed-state.json` is likewise forgeable, and `LoadStore` skips the hash-chain re-check when it is set. Proven live: a store holding 2.0.2 bytes + 2.0.2 `.sig` with a 2.0.1 state (hash recomputed, `gap: true`) passed `LoadStore` — it was refused only by the M2 version check further down. On its own the gap forgery produces no false all-clear, but it is the same design error (a trust decision read from an unauthenticated file), and combined with the version forgery it lets an attacker assemble a fully consistent-looking Franken-store. Fixing the version binding closes the rollback path; the gap flag alone cannot produce a false all-clear, so it is folded into this finding rather than filed separately.

**What this refutes.** The README (lines ~154–190) claims: "A store whose files were edited, re-signed by another key, or rolled back after install is refused loudly, never silently used — and version monotonicity holds at load too", and "neither `rescore` nor `watch` will use a store older than the version it last saw". Both are false as implemented: both commands used a 2.0.1 store after last seeing 2.0.2, with only a version-string edit. (The rotation sentence's key-binding half still holds — a store signed by a superseded key is refused by the fingerprint/key check — but the monotonicity half does not.)

**Fix.** Bind the state to the signed bytes at load, and use the signed version for the decision — two layers, either alone closes it:
1. `LoadStore` refuses when `state.Version != reg.Version` (and when `state.Date != reg.Feed.Date` — see m1). Any inconsistency between the state file and the signed bytes is a refusal, never a silent use. The state file is untrusted input; every field the tool acts on must be cross-checked against the signed bytes.
2. Both callers compare `reg.Version` / `activeReg.Version` (parsed from the signed bytes) against their anchors, not `feedState.Version`.

---

## Minor findings

### m1 — `feed-state.json`'s date is unauthenticated; forged dates are cited in alert provenance

`runWatch` takes the feed date from `feedState.Date` first, falling back to the registry manifest date only when the state date is empty. Proven live: forging `"date": "1999-01-01"` in a 2.0.2 store's `feed-state.json` made the alert cite `feed date 1999-01-01`. Same root cause as M1 (unauthenticated state field), lower impact: provenance corruption, no false silence — the alert still fires. Fix with the same load-time consistency check as M1 (prefer `reg.Feed.Date`, or refuse on mismatch).

### m2 — `rescore` silently accepts a stored scan with no recorded registry version (M2 anchor absent)

The rollback check is guarded by `stored.RegistryVersion != ""`. Proven live: deleting `registry_version` from a 2.0.2-scored scan and re-scoring against the rolled-back 2.0.1 store exits 0 and writes full outputs, with no warning that the anchor was absent. Reachable only by hand-editing the scan (every `pqc scan` output records the version, including the repo's `baseline.json`), so this is defense-in-depth, not an in-model exploit. Fix: warn loudly (or refuse) when the stored scan carries no registry version and a store is in use — silent acceptance is the fail-open direction.

### m3 — Pages demo still has no v1.1 content (r1 major M1, ship-time)

`~/workspace/pqc-scan-demo-site/index.html` contains zero mentions of `watch`, `rescore`, or `v1.1`. Coordinator close-out item, not a binary defect.

---

## What held (live-verified)

- **M1 (judge r1) — fixed, holds.** Tampered store (ML-KEM-768 restored to `approved`/`high`, SHA-256 recomputed in `feed-state.json`, stale `.sig`): `rescore` exits 1 and `watch` exits 1, both naming check 1. Missing `.sig` refused the same way (covered by r3; not re-run).
- **M2 (judge r1) — fixed against the plain rollback, holds.** Restoring the 2.0.1 store unmodified: `watch` exits 1 ("refusing to use feed store registry 2.0.1: it is older than the registry version watch last applied (2.0.2)"), and `rescore` of a 2.0.2-scored scan exits 1 with the same wording. (Note: `rescore` of the 2.0.1-scored `baseline.json` against the 2.0.1 store correctly exits 0 — the scan's own version is the anchor, and 2.0.1 is not older than 2.0.1. The M2 test needs a 2.0.2-scored scan; r3 did this correctly.)
- **M3 (judge r1) — fixed, holds.** A keyB-signed feed installed with `--verify-key keyB.pub` works; installing it without `--verify-key` fails check 1 against the embedded maintainer key; `rescore` and `watch` against the keyB store without `--verify-key` refuse loudly (fingerprint mismatch, "possible silent key swap"); `rescore --verify-key keyB.pub` accepts.
- **M4 (judge r1) — fixed, holds.** Tampered store + alerted state: `watch` exits 1 (check 1) and `alerts.json` still holds the 1 alert. Explicit `--registry` rollback to the 2.0.1 file: exit 0, "no alerts", but `alerts.json` still holds the 1 alert with a loud WARNING. (The `--registry` path also moves the state anchor back to 2.0.1 — that path is an explicit user override of an unverified file, accepted behavior, not a finding.)
- **Install-time checks 1–6 (spot-check).** Tampered feed → check 1 refusal; rolled-back install (2.0.1 over 2.0.2) → check 2 refusal; unsigned feed (no `.sig` sibling) → refused. `VerifyFeed` is semantically unchanged in `caef047` (the only diff hunk is the `compareVersions` → exported `CompareVersions` rename), so the r1 install-time verification stands.
- **W-1 (downgrade alerts).** The 2.0.2 feed alerts on `baseline.json` (Advisory status-change, ML-KEM-768, full provenance), de-dup holds on the second run (not re-run in full — r3 verified it; the alert path was exercised repeatedly here).
- **W-18 (determinism).** Two `rescore` runs byte-identical across all outputs (`diff -r` clean).
- **W-0 scope.** No daemon, email, webhook, issue creation, auto-fetch, news parsing, or hosted component in the tree. The only `net/http` use outside the probe is the user-initiated URL fetch in `registry update` (`fetchFeedURL`).
- **v0.1 regressions.** M1 extensionless keys — real `ssh-keygen` ed25519 keys named `id_ed25519`, `mykey`, `work_ed25519` → 3/3 Ed25519 findings. M5 baseline tamper — tampered committed `baseline.json` in a scratch clone → `pqc check` exits 1.
- **Suite.** `go test -race -count=1 ./...` green in the repo (all packages ok), `pqc version` reports 1.1.0, tree clean apart from the untracked review/judge reports.

## Observations (not findings)

1. **First run on an already-weakened registry** (fresh state, 2.0.2-scored scan, 2.0.2 store): "baseline established for registry 2.0.2 … no prior state to compare", exit 0. The wording is honest — it does not claim "all clear" — but a team that starts watching after a downgrade is never told the registry is already weaker than the embedded 2.0.1. Same observation as judge r1; the spec does not require a baseline-vs-embedded comparison, so it stays an observation.
2. **Review r3's observation 1 (both records destroyed + store rolled back)** still stands: deleting `watch-state.json` AND truncating `alerts.json` while restoring the 2.0.1 store establishes a fresh baseline honestly. Unavoidable, not a defect — both anchors were destroyed by the operator.
3. **The M2 anchor for `rescore` is the scan, not the watch state.** A 2.0.2-scored scan re-scored against a 2.0.1 store is refused, but the same scan file re-scored after its own version is edited (or a scan produced under 2.0.1) is not — the tool cannot anchor what the input does not record. See m2.

## README / single-signer assessment

The single-signer limitation is stated honestly in substance (pinned key, rotation via release, compromised-key gap stated plainly), and the key-binding half of the rotation story holds. But the load-time monotonicity claims are refuted by M1 (see above): "version monotonicity holds at load too" and "neither `rescore` nor `watch` will use a store older than the version it last saw" are false as implemented. The README must be corrected with the fix — the claim should hold in substance, not just in the check's existence.

## Fix directions (summary)

1. Bind `feed-state.json` to the signed bytes at load: `LoadStore` refuses when `state.Version != reg.Version` (and `state.Date != reg.Feed.Date`); use `reg.Version` in both callers' monotonicity comparisons. (M1, m1)
2. Warn loudly (or refuse) when a stored scan carries no `registry_version` and a store is in use. (m2)
3. Correct the README's load-time monotonicity claims with the fix; do not re-word the claim to match the bug. (M1)
4. Ship-step: Pages demo v1.1 content. (m3)

## Scope limits

- The URL-fetch path of `registry update` was not exercised live (no feed host to fetch from); install-time checks were exercised via local feed files.
- W-6/W-21 (no network use at rescore/watch time) were verified by code inspection (single `http.Get`, user-initiated, in `fetchFeedURL`) plus the absence of any other `net/http` use; no network-disabled sandbox run was performed.
- The judge's keypairs were self-generated; the maintainer key was never touched.
