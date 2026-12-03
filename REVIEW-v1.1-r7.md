# Review gate re-run (round 7) — pqc-scan v1.1 (the watch)

- **Verdict: READY**
- **Counts: 0 blockers, 0 majors, 0 minors**
- **Build reviewed:** local repo `~/workspace/pqc-scan/`, branch `main`, commit `6dd9e6a` ("v1.1 watch: close the two live silence paths", fix round 6 on top of `40cd253`). Read-only throughout — no code edited, nothing pushed, tree clean (this report untracked, not committed).
- **Spec:** `~/workspace/pqc-wedge/ASSESSMENT-watch-v1.1.md` (probes W-0–W-21).
- **Review report answered:** `REVIEW-v1.1-r6.md` (NOT-READY, 0 blockers, 2 majors, 3 minors).
- **Method:** live repros only, with my own lab in `/tmp/review-v11-r7/` — binary built from `6dd9e6a` (`pqc version 1.1.0`), my own keypair keyC (fingerprint `1c32549eaa935b6b`, never the maintainer key), feeds 2.0.0 / 2.0.1 / 2.0.1d / 2.0.2 / 2.0.2c / 2.0.3 built from the embedded registry and signed with keyC via `scripts/sign-feed.go`, repo's committed `baseline.json` (38 findings, registry 2.0.1) and my own scans under 2.0.0 and 2.0.2 as stored scans. The maintainer private key was never read, copied, or output.

## What was verified live

### B1 — Fixed. The `--registry` forgery now re-alerts on the first run

Repro (scenario B1, my own construction of the r6 B6 shape): baseline via `pqc watch --scan baseline.json --state scen/B1 --registry feeds/reg-2.0.1.yaml` (state source `"registry"`, version 2.0.1); signed 2.0.2 feed installed in the store; `last-registry.yaml` forged with the 2.0.2 algorithms, version edited back to `"2.0.1"`, `feed:` stripped; `feed_hash` forged to the semantic hash of the edited bytes (obtained by a scratch `--registry` baseline run).

Result:

```
$ pqc watch --scan baseline.json --state scen/B1 --store scen/B1-store --verify-key keys/keyC.pub
pqc watch: ALERT [Advisory] status-change ML-KEM-768 (registry 2.0.2, feed date 2026-12-03): confidence high -> medium; status approved -> watch; agility 40 -> 40 (Δ+0)
pqc watch: checked registry 2.0.2 (feed date 2026-12-03): 1 alert(s) — see alerts.json in scen/B1
exit=1
```

stderr carries the loud warning "the recorded transition to registry 2.0.2 was never raised: 1 alert(s) it warranted are not recorded in both the alert history and alerts.json — re-raising them; the watch state may have been edited". `alerts.json` holds the alert with full provenance (source, date, version, 12 `plan_moves`). The r6 one-run delay is gone: the run that should raise the alert raises it. Second run: exit 0 "no alerts (unchanged)", 1 history entry, 1 alert in `alerts.json` — de-dup holds, no duplicates.

### B2 — Fixed, in both the no-op and the normal path

Repro (scenario B2, my own construction of the r6 B8 shape): real feed history 2.0.0 (ML-KEM-768 approved/high) → 2.0.1d (downgraded to `watch`/`medium`) → 2.0.2c (restored to approved/high), installed in sequence. Real scan of the repo under 2.0.0 (`scen/scan200/scan.json`, 39 findings, registry 2.0.0). Control first, with a store-established baseline: the honest 2.0.0 → 2.0.1d step **does** alert (exit 1, `status-change ML-KEM-768`), so the downgrade is real and detectable. Forged state claiming 2.0.2 with `last-registry.yaml` = real 2.0.2c bytes, `feed_hash` = its semantic hash (scratch baseline run against a 2.0.2 scan), empty history.

No-op path result (state already at 2.0.2):

```
$ pqc watch --scan scen/scan200/scan.json --state scen/B2 --store scen/B2-store --verify-key keys/keyC.pub
pqc watch: checked registry 2.0.2 (feed date 2026-10-27): no alerts in the verified step 2.0.1 -> 2.0.2; the 2.0.0 -> 2.0.1 step was NOT checked against signed material (see warning above); agility 40 (family 0, hybrid 0, fallback 20, swap 20, vendor 10) (unchanged)
exit=0
```

stderr carries the loud WARNING naming the unchecked step: "the recorded transition from registry 2.0.0 to registry 2.0.2 was only partially verified from signed material: the 2.0.0 -> 2.0.1 step was not checked against signed material (only the previous feed's hash survives, not its bytes), so this run cannot confirm no weakening occurred in that step; re-scan under the current registry to fully verify, or delete the state directory scen/B2 to re-establish a baseline".

Normal path result (installed a clean 2.0.3 feed, `previous_version` 2.0.1, gap-accepted, so the state at 2.0.2 is behind the active 2.0.3):

```
pqc watch: checked registry 2.0.3 (feed date 2026-12-04): no alerts in the verified step 2.0.1 -> 2.0.3; the 2.0.0 -> 2.0.1 step was NOT checked against signed material (see warning above); agility 40 -> 40; agility 40 (family 0, hybrid 0, fallback 20, swap 20, vendor 10)
exit=0
```

Same loud WARNING on stderr. Second runs in both paths repeat the warning and the scoped output — the disclosure is not one-shot.

### m1 — Fixed. The history/alerts mismatch warning prints exactly once

Repro (r6 B7 shape): genuine alert run at 2.0.2, re-scored the scan under 2.0.2 (`pqc rescore`), truncated `alerts.json` to a valid empty set, re-ran `watch`. stderr carries exactly one WARNING ("the alert history in scen/Bm1 records 1 alert(s) for registry 2.0.2 that alerts.json does not hold (status-change ML-KEM-768)"), exit 0. Counted: 1 `WARNING`, 1 `alert history` occurrence.

### m2 — Fixed. Re-raised alerts print their real description on stdout

The B1 re-raise above prints `confidence high -> medium; status approved -> watch` on stdout (previously empty). `alerts.json` provenance intact.

### The fixer's noted limitation — probed, accepted

The fixer noted that when the downgrade sits in the unchecked prefix itself, only the loud warning + scoped output can disclose it (the prefix bytes don't survive). I probed exactly that: in my B2 repro the downgrade (2.0.0 → 2.0.1d) **is** in the unchecked prefix — the honest control proves it is real and detectable — and the forged-state run does not raise it as an alert. I also probed the general `!bound` cross-check with an honest store-recorded state lagging the active feed's predecessor by 2+ (baseline via store at 2.0.0, active 2.0.3 with `previous_version` 2.0.1): identical behavior — loud WARNING + scoped output, exit 0.

Decision: **accepted, not a finding.** (1) The bytes needed to compute the alert genuinely do not survive anywhere the tool can reach: the store holds only the current feed, the manifest holds only the previous feed's hash. No implementation of this design can recompute that diff — it is an information-theoretic limit, not a logic hole. (2) The r6 reviewer's own prescribed fix direction for B2 was exactly this: warn loudly naming the unchecked prefix step. The fix implements it verbatim. (3) The disclosure is genuinely loud and persistent: stderr WARNING plus a scoped stdout line that explicitly says the step "was NOT checked against signed material", repeated on every run in both paths — a human reading the output cannot mistake it for a clean bill. (4) The alternative (refuse) would break the legitimate lagging-scan flow the spec wants preserved. (5) The README states the limitation plainly (see below).

One honest caveat, recorded here rather than hidden: the exit code stays 0 and no alert is recorded in `alerts.json`, so a pipeline that checks only the exit code will pass a run with an unchecked prefix. The disclosure lives in stdout/stderr text. That is the documented, accepted trade-off for the legitimate lagging-scan flow — not a silence path, since the run never claims the prefix was checked.

## What else held (live-verified)

- **README honesty.** The general rule is stated ("no alerts" only when the full history from the scan's version to the current version was checked against signed material; a residual that can produce a silent "no alerts" is a bug, not a residual). Residual (a) now documents the cross-check and its boundary (when the active registry is itself an explicit file or the embedded registry there is no signed anchor to cross-check against — the recorded diff stands on its own, "a documented limitation, not a silence path"). Residual (b) states plainly that a downgrade in the unverified prefix cannot be checked and that the run warns loudly and scopes its output. Residual (c) behaves as documented.
- **Counts:** 262 top-level tests passing (`go test -race -count=1 ./...`, 0 fail), `go vet` clean, `gofmt` clean (no files listed). Fresh-clone build works, `pqc version` reports 1.1.0. W-0 scope holds (`net/http` only in the user-initiated feed fetch and the probe; no daemon, email, webhook, or SMTP anywhere). v0.1 M1 extensionless keys still 3/3 (real `ssh-keygen` ed25519 keys `id_ed25519`, `mykey`, `work_ed25519`).
- **Earlier rounds' repros** were not individually re-run this round; they are covered by the 262-test suite (which includes their regression tests, all green) and by judge r4's live re-verification at `e188ce8` plus review r5/r6 live checks at `15e1aeb`/`40cd253`. Fix round 6 touched only `run_watch.go`, `diff.go`, `watch.go`, and the README.

## Observations (not findings)

1. **Honest `--registry`-baseline + store-advance flow refuses loudly when the old side can't be resolved from signed material.** My first B2 control attempt (baseline via `--registry` at 2.0.0, store advanced to 2.0.1d) exited 1 with "the transition from the stored scan's registry 2.0.0 to the active registry 2.0.1 cannot be verified from signed material: neither the scan's registry nor the previous feed's registry is available (the embedded registry is 2.0.1)". The same refusal hits the second run after an alert fires on a scan scored under a registry that is neither the embedded nor the active feed's previous version. This is fail-closed (loud refusal, exit 1, remediation named: delete the state directory or re-scan) and matches the README's stated behavior — but it means a `--registry`-established baseline is a dead end for subsequent store advances, and the de-dup second run after such an alert errors instead of reporting "no alerts (unchanged)". Usability cost in a corner case, not a silence path. Pre-existing round-5 behavior, not introduced by round 6.
2. **Residual (a)'s documented limitation is a genuine trust boundary, not a silence path.** When the active registry is itself an explicit `--registry` file, the file is the user's explicit choice (a user override by design); the tool never claims to have authenticated it. The cross-check correctly does not apply there.

## Still open (ship-time, not a review blocker)

- **m3 — Pages demo still has no v1.1 content.** `~/workspace/pqc-scan-demo-site/index.html` contains zero mentions of `watch`, `rescore`, or `v1.1`. Coordinator close-out item, same as judges r1–r4 and reviews r2–r6. Must be closed by the ship coordinator, not dropped.
