# Judge re-run round 7 — pqc-scan v1.1 (the watch), commit `486512a`

**Verdict: NOT-SHIP**
**Counts: 0 Critical, 1 Major, 5 Minor** (m3–m4 are the review r9 ship-step minors, carried)

**Build judged:** `~/workspace/pqc-scan/`, branch `main`, commit `486512a` (fix round 8 on top of `7706792`). Binary built from that commit (`go build`, Go 1.26.0). Full suite re-run here: **268/268 tests pass** (`go test ./...`, 268 `--- PASS`, 301 `=== RUN` incl. subtests), `go vet` clean, `gofmt` clean. Judge keypair `keyJ` (fingerprint `9c821b5c3cbe6e29`), distinct from the maintainer key — all feeds below were signed by the judge, never the maintainer key (which was not read, copied, or output).

**Lab (rebuilt and re-verified live in this round):** feeds `2.0.0` (HQC-256 reverted to approved/high), `2.0.1` (genesis, = embedded bytes), `2.0.2c` (embedded bytes, HQC already watch/medium; manifest previous 2.0.1 + previous_hash of 2.0.1), `2.0.2d` (ML-KEM-768 downgraded approved/high → watch/medium), `2.0.2e` (= 2.0.1m bytes, ML-KEM watch/medium, version 2.0.2). Scans of the repo under each registry (39 findings, agility 40). Store `S1` at 2.0.1 → 2.0.2c; baseline state `ST` at 2.0.1. A second lab (`S1m`/`STm`) puts the ML-KEM-768 downgrade in the 2.0.0 → 2.0.1 span so a *named material alert* is provably current in the honest flow.

---

## Major

### P3 — NEW: a scan claiming a version matching NO trusted registry exits 0 silently (one string edit, no state forgery)

**Severity: Major. Blocks shipment.** This is the same defect class as judge r6's P2 (unauthenticated scan version used as a trust-decision input), in the case fix round 8 left unhandled — and fix round 8's own comment claims the gap mechanism handles it fail-closed. That claim is false for claimed versions ≥ the active feed's `PreviousVersion`.

**Repro (HQC lab, store S1 at 2.0.2c, honest state ST at 2.0.1):**

| scan | result |
|---|---|
| genuine `scan200` (claims 2.0.0) | exit 1, verification-gap Action alert ("0 alert(s) on record … was never raised") |
| forged `registry_version` → `9.9.9` (top-level only) | **exit 0, "no alerts", no stderr output, `alerts.json` `[]`** |
| forged → `2.0.3` | **exit 0, "no alerts"** |
| forged → `2.0.1.5` | **exit 0, "no alerts"** |
| forged → `1.5.0` (old, nonexistent) | exit 1, gap alert naming 1.5.0 → 2.0.1 (old versions ARE handled) |
| forged both strings → `2.0.2` | exit 0 (residual (a), as reviewed) |
| forged both strings → `9.9.9` | **exit 0** |
| forged both strings → `2.0.1` | exit 0 |
| forged top-level-only → `2.0.1` | exit 1, refusal ("claims 2.0.1 but plan built under 2.0.0") |

The forged runs **advance the state to 2.0.2 as fully verified** — the laundering is persistent: subsequent runs are clean no-ops.

**Root cause (read, then proven live):** in `cmd/pqc/run_watch.go`, `claimRegistriesForScan` adds a candidate only when the claimed version equals the active / embedded / (bound) recorded version. For a claimed version matching none of those, `claimRegs` is empty and `verifyScanVersionClaim` is **skipped entirely**. `verifyRecordedTransition` computes a partial transition only when the claimed version is **below** the active feed's `PreviousVersion` (`stored < PreviousVersion`), so no gap alert fires for claimed versions ≥ `PreviousVersion`. The P2 fix's comment ("When no trusted registry at the claimed version is available … the partial-transition / verification-gap mechanism and the B1 cross-check handle those cases fail-closed") is true only for claimed versions **below** `PreviousVersion`; for claimed versions at or above it, nothing handles the case at all.

**Materiality — proven live, not by reading code (ML-KEM lab, store `S1m` at 2.0.2e, state `STm` at 2.0.1):**

- Rescore witness: stored 2.0.0 scan vs 2.0.2e shows **2 registry changes** (HQC-256 and **ML-KEM-768**, confidence high → medium, status approved → watch), 1 wave change. The ML-KEM downgrade is real, current, persistent, and plan-recommended.
- True `scan200`: exit 1, **two alerts — Advisory status-change ML-KEM-768 (named) + verification-gap Action**.
- **Forged-999: exit 0, "no alerts"** — the ML-KEM-768 status-change alert AND the gap alert are both suppressed. `alerts.json` empty, state advances.
- Forged-both vs 2.0.2e: exit 1, refusal ("plan does not match a re-score under that registry") — the both-strings forgery IS refused when the delta touches derived outputs.

So P3 is **not** epistemic-only: it suppresses a named material alert the honest flow raises, for a weakening that sits in the prefix the gap alert exists to disclose. This is strictly worse than residual (a) (below).

**Why it is not an accepted residual:** residual (a) is accepted because the forged file is content-identical (as parsed JSON) to a genuine scan under the claimed version — the tool verified everything verifiable about the file, and closing it needs signed scans (out of v1.1 scope, never promised). P3 is the opposite: **no genuine scan under 9.9.9 / 2.0.3 / 2.0.1.5 can exist**, the tool verified nothing about the claim, and the fix is one condition in code it already owns. It also violates the README's own stated rule (README ~§"What alerts": *"A residual that can produce a silent 'no alerts' is a bug, not a residual"* and *"a scan whose version was edited is refused loudly instead of letting the run conclude there is no unchecked span"*). The run reports a bare "no alerts" for a transition it never verified, and the gap alert's documented promise ("repeats on every run until the user re-scans or deletes the state") is broken — it also clears on a scan-version edit to a nonexistent version.

**Bounded general fix (for fix round 9):** when `claimRegistriesForScan` returns no candidates AND the claimed version is not covered by the gap mechanism — i.e. `CompareVersions(claimed, activeFeed.PreviousVersion) >= 0` — refuse loudly (the P2 refusal pattern: "the stored scan claims registry version X but no trusted registry at that version exists; re-scan under the current registry"). Preserve the honest old-version flow (claimed < `PreviousVersion` → partial → gap alert, which works). This also covers the both-strings-to-future-version shape and the `2.0.1.5` between-versions shape. No legitimate flow is harmed: a scan made under a newer feed than the store's active registry should also be refused until that feed is installed or the scan is re-run — silently proceeding is never the right answer there either. First-run is already safe (fresh state + forged-999 scan → exit 1 loud refusal, "no prior registry state to compare against … re-run with --registry"), so the fix only needs to cover the existing-state path.

---

## Ruling on the both-strings forgery — ACCEPTED RESIDUAL (ruled independently, not deferred to the reviewer)

**Accepted.** Proven live in both labs: a forger editing BOTH version strings (top-level + plan stamp) to the active version produces a file content-identical to a genuine scan under that version, and the run exits 0 — but only when the delta touches **no** derived output. When the delta touches any derived output it is refused: both-strings forgery vs the 2.0.2e store (ML-KEM downgrade) → exit 1, "plan does not match a re-score under that registry". The same holds for the genuine-but-different-registry control (2.0.2c scan vs 2.0.2e store → exit 1 plan mismatch). So the both-strings forgery can suppress only the epistemic gap alert, never a material alert — and closing it requires signing scans, which is out of v1.1 scope and was never promised by the spec. P3 does **not** inherit this acceptance: it suppresses a material alert (see above) and is distinguishable and fixable.

## Narrow configuration (b) — VERIFIED REAL

Claimed version equals the state version while the recorded registry is unbound and the version is neither active nor embedded; the B1 cross-check is claimed as the backstop.

- **Honest:** baseline via `--registry reg-2.0.0.yaml`, then watch vs store → exit 1 with **both** alerts: Advisory status-change HQC-256 (named) + verification-gap Action. The cross-check re-derives from signed material and names the weakening.
- **Doubly-forged recorded registry** (2.0.2c content relabeled 2.0.0, feed_hash consistent with the file itself, baseline via `--registry`): exit 1, verification-gap Action alert only; the HQC weakening is not named, but the run exits 1 with a persistent Action alert naming the unchecked 2.0.0 → 2.0.1 span. Matches the reviewer's acceptance; the disclosure survives, only the naming is lost. **Accepted.**

## Sixth judge's P2 repro — RE-VERIFIED, all four controls hold

- Forged scan (top-level version edited to 2.0.2, plan stamp 2.0.0) → exit 1 loud refusal ("its plan was built under registry 2.0.0").
- True-scan control → exit 1 with the verification-gap alert.
- Genuine 2.0.2 scan → exit 0 "no alerts".
- Different `--lifetime`/`--migration` flags on the genuine scan → exit 0 (flags do not trip the binding check).

## Earlier judges' repros — ALL STILL REFUSE OR RE-ALERT

| repro | result |
|---|---|
| r1 M1 — store registry tampered (bytes edited, hash recomputed, stale `.sig`) | exit 1, "feed store inconsistent … check 1 (signature) does not verify" |
| r1 M2 — rollback store (2.0.1 store, 2.0.2 state), clean re-run | exit 1, loud refusal ("refusing to use feed store registry 2.0.1: it is older than the registry version watch last applied") |
| r1 M3 — keyB-signed store under keyJ trust | exit 1, check 1 signature refusal |
| r1 M4 — tampered store preserves prior alert | exit 1 refusal; `alerts.json` still holds the gap alert |
| r2 M1 — forged feed-state version / unversioned scan | forged version → exit 1 store-inconsistent; unversioned scan (no `registry_version`) → exit 1 gap alert (fail-closed; the span renders as "the  -> 2.0.1 step" — see m2) |
| r3 M1 — forged `last-registry.yaml` | exit 1, hash mismatch vs recorded `feed_hash` |
| r3 M2 — emptied store (registry + sig deleted) | exit 1, "no registry installed in store" (no embedded fallback) |
| r4 M1 — consistent registry+hash forgery | exit 1, check 1 signature refusal at load |
| r4 M2 — forged/suppressed alert history | suppressed ML-KEM-768 alert (removed from history + `alerts.json`) → **re-raised** with the "never raised … re-raising them" warning, exit 1, 2 alerts |
| r5 P1 — unchecked-prefix gap | true-scan control raises the gap alert; honest `--registry` flow raises it too |
| r6 B1 — `--registry` forgery | re-alerts, exit 1 (see config (b)) |
| r6 B2 — unchecked prefix | gap alert, exit 1 |

## Feed trust at install — checks 1–6 all refuse (live)

- **Check 1 (signature):** edit-after-sign → refused at check 1; keyB-signed feed under keyJ trust → refused at check 1; unsigned (no `.sig`) → refused.
- **Check 2 (rollback):** installing 2.0.1 over a 2.0.2 store → refused.
- **Check 3 (hash chain):** wrong `previous_hash` → refused; `--allow-feed-gap` accepts **loudly** (stderr WARNING + recorded in `feed-state.json`).
- **Check 4 (strict parser):** confidence without source/date → refused; tampered algorithm ID breaking a replacement reference → refused at check 4.
- **Check 5 (inventory removal):** see minor m1 — unit-tested but not wired in the CLI; the rescore coverage check (W-12) is the live backstop and holds (below).
- **Check 6 (future date):** feed dated 2099-01-01 → refused ("a feed is not a time machine").
- **Key rotation story:** `--verify-key` paths verified (keyJ-signed store under keyJ works; under the embedded maintainer key it fails check 1 with a fingerprint mismatch). README states the rotation story honestly (see below).

## Watch alert semantics — no false silence / no false alert found beyond P3

- **First-run poisoning:** fresh state + forged-999 scan → exit 1 loud refusal (no baseline established). Not exploitable.
- **Corrupt state:** missing/corrupt state re-checks from the stored scan's version and may re-alert (W-13); verified via the damaged-state warning path in the r4M2 re-raise run.
- **De-dup defeat:** forged history entry claiming an alert was raised does not suppress it (r4M2 re-raise, above). Honest de-dup works: a genuinely raised ML-KEM alert is not repeated on the next run.
- **First run on an already-weakened registry:** baseline establishes at the current registry with no alerts (correct — nothing moved relative to anything known); the next feed update alerts normally.
- **Corrupt `alerts.json`:** the run warns loudly and re-derives the alert set from signed material rather than silently accepting the corrupt file (code-verified at `run_watch.go` no-op path; the r4M2 re-raise run exercised the re-derivation live).

## Rescore integrity

- **Outputs from an unverified registry:** refused — rescore against a store whose key fingerprint mismatches the verifying key → exit 1; rescore against a registry that drops an inventory algorithm → exit 1 loud refusal ("registry 2.0.2 does not cover algorithm(s) present in the stored scan: Ed25519 — re-scan … a finding is never silently scored as gone"). The Ed25519-removing feed installs (see m1) but **no** watch/rescore run can proceed with it.
- **No re-probe or re-scan anywhere:** `rescore` and `watch` re-score stored findings only; grep confirms no probe invocation in the watch/rescore paths (the only "re-probe" string in the tree is operator guidance text in a plan rollback message).
- **W-18 determinism:** two identical rescore runs produce byte-identical output trees (`diff -r` clean).

## W-0 scope — HOLDS

Grep for daemon / email / SMTP / webhook / issue creation / auto-fetch / news / RSS / re-probe / hosted / HTTP server across `cmd` + `internal`: no hits except state-file writes and one plan-rollback guidance string ("re-probe to confirm the classical fallback"). Three commands, no daemon, exit code + alert file + stdout only. No auto-fetch: `registry update` takes an explicit path-or-URL only.

## v0.1 regressions — spot-checks hold

- **M1 extensionless keys:** directory with two extensionless private-key files (`mykey`, `work_ed25519`, real Ed25519 keys) → scan finds **2 findings (2 quantum-vulnerable)**. Holds.
- **M5 baseline tamper:** editing `baseline.json` (one finding's algorithm changed) → `pqc check` exits 1. Restored baseline → passes ("1 added finding(s), none denied"). Holds.

## Signing key — design honestly stated

The maintainer private key was **not** read, copied, or output (per the brief). README (lines ~289–305) states the single-signer limitation plainly: pinned key in the binary, rotation via release with a signed rotation notice, no in-feed rotation, and the compromised-key window stated as a known gap — *"if the signing key is compromised, users must upgrade the binary to get the new key, and a feed signed with the compromised key before the rotation lands is indistinguishable from a legitimate one"* — plus the load-time monotonicity backstop (neither `rescore` nor `watch` will use a registry older than the version it last saw, so a compromised-key feed cannot be smuggled in by rolling the store back). Honest; nothing buried.

## Stale `baseline.json` — benign, ship-step only

`pqc diff --baseline baseline.json` shows +1 added finding (SHA-256 at `cmd/pqc/run_watch.go:42`) and 3 line shifts; `pqc check` passes exit 0 ("1 added finding(s), none denied"). Additions are allowed by design; nothing is hidden. Refresh at ship-time re-scan (review r9 minor, carried as m3).

---

## Minors

- **m1 — Check 5 (inventory removal) is unit-tested but never wired in the CLI.** `cmd/pqc/run_registry.go:100` calls `InstallFeed(..., nil)` — inventory IDs are always nil, so a feed removing an inventory algorithm installs cleanly (verified live: Ed25519-removing feed installed, exit 0). **No live effect:** the rescore coverage check (W-12) refuses loudly at every watch/rescore run, so no finding is ever silently scored as gone. Fix: pass the scan's inventory IDs at install time, or document W-12 as the backstop and drop check 5 from the "six checks" claim.
- **m2 — Unversioned scan renders a garbled gap span.** A scan with no `registry_version` gap-alerts (exit 1, fail-closed) but the message reads "the  -> 2.0.1 step was NOT checked". Cosmetic: name the missing version.
- **m3 (carried, review r9) — Stale `baseline.json`.** 1 finding missing + 3 line shifts; refresh at ship-time demo re-scan.
- **m4 (carried, review r9) — Demo content.** Spec §10 done-criterion 5 (recorded downgrade alert on the demo page) is the outstanding ship-step item.
- **m5 (observation, not a defect) — One unreproducible control run.** The first true-scan control in this session printed an HQC-256 status-change alert alongside the gap alert; six subsequent identical runs (three on the clean rebuilt lab, three repeats) print gap-only. The current behavior is correct for the lab construction: the embedded registry already carries HQC-256 at watch/medium, so the HQC weakening sits in the unverifiable 2.0.0 → 2.0.1 prefix and only the gap alert can disclose it. I could not find a code path that produces the one-off HQC alert from the current lab inputs, and the ML-KEM lab (the basis for the P3 materiality proof) is deterministic. Not a verdict driver; the fixer should re-run the true-scan control once at fix time, and if the HQC alert reappears, treat that as a separate non-determinism bug.

---

## What fix round 9 must do (re-judge criteria)

1. **P3 fix:** a claimed scan version matching no trusted registry, with the claimed version ≥ the active feed's `PreviousVersion`, must be refused loudly (or gap-alerted) — never exit 0 "no alerts". Re-judge must re-run: forged 9.9.9 / 2.0.3 / 2.0.1.5 (top-level and both-strings) → exit 1; forged 1.5.0 → still exit 1 gap alert; genuine 2.0.2 → still exit 0; ML-KEM-lab forged-999 → exit 1 with the ML-KEM alert raised.
2. **m1:** wire check 5 or document W-12 as the backstop.
3. **m2:** name the missing version in the unversioned-scan gap span.
4. Ship-step (coordinator, not the fixer): refresh `baseline.json` at ship-time re-scan; finish the demo-page downgrade alert (m4).

## Files / evidence

- Report: `~/workspace/pqc-scan/JUDGE-v1.1-r7.md` (this file, **not committed**).
- Lab (ephemeral, `/tmp/judge-r7/`): binary `pqc` (from `486512a`), keypairs `keyJ`/`keyB`, feeds `reg-*.yaml` + `.sig`, scans `scans/`, stores `S1`/`S1c`/`S1m`/`S1d`, states `ST*`/`STm*`. The `reg-2.0.2c.yaml.sig` in the lab was re-signed by the judge after a lab accident (keyB sig briefly overwrote it); the re-sign used keyJ over the unchanged bytes.
- Note for the coordinator: store `S1`'s `feed-state.json` acquired a `last_error` from the judge's own rollback-install probe; the clean re-runs used rebuilt store `S1c`. The polluted store was the cause of the `feed-verification-failed` alert seen in two mid-round runs, not a tool defect.
