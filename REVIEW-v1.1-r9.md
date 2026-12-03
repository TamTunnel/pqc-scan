# Review gate re-run round 9 — pqc-scan v1.1 (the watch)

- **Commit reviewed:** `486512a` ("v1.1 watch: bind the scan's claimed registry version to its content (judge r6 NOT-SHIP fix)"), on branch `main`, tree clean.
- **Judge report answered:** `JUDGE-v1.1-r6.md` (NOT-SHIP, 1 major P2 + 2 minors).
- **Spec:** `~/workspace/pqc-wedge/ASSESSMENT-watch-v1.1.md`.
- **Reviewer:** read-only. No code edited, nothing pushed, nothing fixed.
- **Lab:** `/tmp/review-v11-r9/` (own throwaway keypair, fingerprint `5d3777a27f9660b3`; private key file `keyZ.priv` 0600 in the lab dir — never to be shared). All feeds built from the repo's own `internal/registry/algorithms.yaml`; all scans are real scans of `~/workspace/pqc-scan` with the binary built from `486512a`.
- **Verdict: READY** — 0 blockers, 0 majors, 2 minors (both ship-step, neither gate-blocking).

## Suite / toolchain

- `go test -race -count=1 ./...`: green, **268 PASS** (top-level count). `go vet`: clean. `gofmt`: clean.
- The 3 new tests pass individually: `TestWatchForgedScanVersionRefused`, `TestWatchForgedScanVersionAtStateRefused`, `TestWatchFirstRunForgedScanRefused` (all in `cmd/pqc/run_watch_test.go`).
- Fresh-clone build works: `git clone ~/workspace/pqc-scan` → `go build ./cmd/pqc` → `pqc version` reports `1.1.0` (read-only scanner; stdlib only).
- W-0 scope holds: no daemon / email / webhook / SMTP / issue-creation code anywhere in `cmd`/`internal` (grep exit 1); the only `net/http` use is `http.Get` in `run_registry.go` for a user-passed URL (by design); `go.mod` has zero third-party dependencies.

## P2 — the scan's claimed version is now bound to its content (FIXED, verified live)

Lab setup: honest state at registry 2.0.1 (baseline from a genuine 2.0.1 scan, source `store`, empty history); active feed 2.0.2c = 2.0.1 bytes + manifest (previous 2.0.1, `previous_hash` = sha256 of the 2.0.1 bytes), HQC-256 confidence high→medium, status approved→watch. Real scans of the repo under 2.0.0 and 2.0.1 have **identical plans except the version stamp, identical findings, identical Mosca, identical agility (40)** — HQC-256 appears 3× in the plan as a replacement candidate, 0× in findings. `rescore --old-registry 2.0.0` shows exactly 1 registry change (HQC-256), 0 Mosca changes, 0 wave changes, agility 40→40, `affected_findings: []`.

| Case | Command (all `pqc watch --store main-store --verify-key keyZ.pub`) | Result |
|---|---|---|
| True scan (2.0.0) — control | `--scan scans/scan200.json --state state-true` | **exit 1, verification-gap Action alert** ("0 alert(s) on record … was never raised", naming the unchecked 2.0.0→2.0.1 step); state advances to 2.0.2. The gap alert is the only alert — no status-change alert for HQC-256 (zero affected findings). |
| Forged scan, top-level version only (2.0.0→2.0.2, plan stamp 2.0.0) — the judge's repro | `--scan scans/forged-top.json --state state-forged-top` | **exit 1, loud refusal**: "the stored scan claims registry version 2.0.2 but its plan was built under registry 2.0.0 — the scan file was edited or was scored under a different registry; re-scan under the current registry". State stays 2.0.1, `alerts.json` empty (no alerts written). |
| Genuine 2.0.2 scan — control | `--scan scan202/scan.json --state state-genuine` | **exit 0**, "no alerts". |
| Genuine scan, different flags — control | same, plus `--lifetime 20 --migration 5` | **exit 0**. The check uses the scan's own Mosca flags, as specified. |
| Both-strings forgery, plan-touching delta (ML-KEM-768 downgraded in the active feed) | `--scan scans/forged-both.json --store main-store-d --state state-both-d` | **exit 1, loud refusal**: "its plan does not match a re-score under that registry". State stays 2.0.1. Genuine 2.0.2d scan in the same setup exits 1 with a real Advisory status-change alert for ML-KEM-768. |

P2 is fixed for the single-string forgery the judge demonstrated, and the re-score check is the mechanism the fixer claimed: it re-scores stored findings under the trusted registries at the claimed version (active, embedded, or a bound recorded registry — never an unbound recorded registry) and requires stored plan (incl. its version stamp), Mosca, agility, and findings to match at least one, using the scan's own Mosca flags. A mismatch is a loud refusal.

## m2 — README delete-state wording (FIXED, verified live)

README now states (lines 225–227, 254–256) that deleting the state does **not** clear the gap alert: the next run refuses loudly until a baseline is re-established with `--registry`. Verified live: state dir emptied → `pqc watch` exits 1 with "no prior registry state to compare against: the stored scan was scored under registry 2.0.0 but no last-registry.yaml exists in state-del and the embedded registry is 2.0.1 — re-run pqc watch with --registry pointing at the registry the scan was scored under to establish a baseline". Wording matches behavior exactly.

## Residual (a) — both-strings forgery produces a file identical to a genuine scan: ACCEPTED

The fixer's claim was that a forger who edits BOTH version strings (top-level + plan stamp) produces a file content-identical to a genuine scan, indistinguishable in principle, documented in code (`run_watch.go:845–858`) and README (lines ~202–205: "A scan whose derived content is identical to a genuine scan under its claimed version cannot be distinguished from one (the scan file carries no signature or timestamp); the check binds the claim to the strongest evidence the file itself holds").

Verified live, and it is true in the strongest sense: the both-strings forgery of the P2 lab scan and a genuine scan under 2.0.2 are **whole-file equal as parsed JSON** — `registry_version`, `findings`, `mosca`, `agility`, `plan` all equal. No file-content check can distinguish them; closing it would require signing scans at scan time, which is out of v1.1 scope and was never in the design.

The decisive question is whether the forgery can conceal a *material* weakening, and the answer is no, proven live on both sides of the boundary:

- **Delta touches no derived output (the P2 lab, HQC-256):** the forgery passes (exit 0, "no alerts"). But the honest flow raises only the epistemic gap alert for this delta — no status-change alert, because the change has zero affected findings (verified: the true-scan control raised only the gap alert). The forgery suppresses the epistemic disclosure, not a material alert, and the run's substantive conclusion ("no weakening affects this inventory") is verified by the re-score check against signed material and is true.
- **Delta touches a derived output (ML-KEM-768 downgrade):** the same both-strings forgery is **refused** (exit 1, plan mismatch). The check catches every forgery that leaves any derived output stale.

There is no inventory for which the both-strings forgery conceals an alert the watch would raise: a status-change alert requires a diff in re-scored derived outputs, and any such diff makes the stored plan mismatch the re-score. The residual is bounded, principled, and honestly documented. It is not a silence path for any weakening the tool would alert on. Accepted.

## Residual (b) — narrow uncovered configuration, B1 cross-check as backstop: ACCEPTED, backstop proven real

Configuration: state at 2.0.0 established via explicit `--registry` (unbound recorded registry), scan claims 2.0.0, active feed 2.0.2c (predecessor = embedded 2.0.1), weakening (HQC-256 approved→watch) in the sub-embedded span 2.0.0→2.0.1.

- **Honest recorded registry:** the run raises **both** an Advisory status-change alert for HQC-256 (confidence high→medium, status approved→watch) **and** the Action verification-gap alert for the unchecked 2.0.0→2.0.1 step. Exit 1, 2 alerts. The weakening is disclosed by name; the cross-check backstop is real.
- **Doubly-forged recorded registry** (recorded `last-registry.yaml` forged to 2.0.2c content relabeled 2.0.0, with matching `feed_hash`, built by establishing the baseline with `--registry` pointing at the forged file — the only way to obtain a consistent forged state): the run raises the **verification-gap Action alert only** (exit 1, naming the unchecked 2.0.0→2.0.1 step, "0 alert(s) on record … was never raised"). No named HQC-256 alert — exactly the "miss" the fixer described.

That miss is not a silence path: the run exits 1 with a persistent first-class alert naming the exact unchecked span. And the "miss" is the tool's alerting semantics, not a hole in this configuration — in the honest flow the HQC-256 change produces no named alert either (zero affected findings; the watch never raises named alerts for those), so the gap alert *is* the disclosure mechanism for it. The fixer's wording ("can only miss a forged claim") is about the absence of a named alert, and no exit-0 "no alerts" is ever issued in this configuration. Accepted.

## Residual (c) — stale `baseline.json`: MINOR (ship-step, not a blocker)

Confirmed live: `pqc diff --baseline baseline.json` on the pristine tree shows **+1 added** (SHA-256 at `cmd/pqc/run_watch.go:42`, missing since `e188ce8`) and **~3 changed** (line shifts: Ed25519 `run_watch.go:41`, Ed25519 `run_watch_test.go:4`, SHA-256 `run_watch_test.go:6`), −0 removed. `pqc check` passes: exit 0, "passed (1 added finding(s), none denied)" — additions are allowed by design; the gate does not fail. The staleness is real but benign, and the demo re-scan at ship time regenerates the numbers anyway. **Minor:** refresh `baseline.json` (and the README/demo finding count, 38→39) when the demo is re-scanned at ship. Not a blocker for this round.

## Audit spot-check — state bound to signed bytes (r2/r3 fix holds at 486512a)

Forged the store's `feed-state.json` version to `9.9.9` while the signed registry stayed 2.0.2 → `pqc watch` exits 1 with "feed store inconsistent, re-run pqc registry update: store inconsistent: feed-state.json records version \"9.9.9\" but the signed registry is version \"2.0.2\" — the state file was edited". The state-to-signed-bytes binding holds at this commit.

## v0.1 regression spot-check — M1 extensionless keys (HOLDS)

Fresh `ssh-keygen -t ed25519` keys named `id_ed25519`, `mykey`, `work_ed25519` in a fresh directory: scan finds **3/3**, all `algorithm: Ed25519`, `library: openssh`, `status: quantum-vulnerable`, Mosca high risk. (Note for the record: the `family` field on these findings is `classical` — the registry family grouping — while `algorithm` is `Ed25519`; the v0.1 "3 Ed25519 findings" claim is about the algorithm, and it holds.)

## Minors carried / open (ship-step, not gate-blocking)

- **m1 (judge r6, still open):** the Pages demo still has no v1.1 content — spec §10 done-criterion 5 (recorded downgrade alert on the demo page) is outstanding ship-step work, not a code gate.
- **m2 (this round):** `baseline.json` stale by 1 finding + 3 line shifts — refresh at the ship-time demo re-scan (`pqc check` passes as-is).

## Counts

- Suite: 268 PASS, 0 fail; `go vet` clean; `gofmt` clean.
- Live repros run: 9 (P2 matrix 5, residual (a) boundary 1, residual (b) 2, m2 1) + audit spot-check 1 + M1 repro 1 + fresh-clone build 1 + W-0 grep 1.
- Blockers: 0. Majors: 0. Minors: 2 (both ship-step).
