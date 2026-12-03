# Judge re-run round 11 — pqc-scan v1.1 watch (commit `24b5b58`)

Verdict: **SHIP-WITH-FIXES — 0 Critical, 0 Major, 4 Minor**

Judge: adversarial re-run after fix round 12 (judge r10's SHIP-WITH-FIXES). All
repros were run live against a binary built from `24b5b58` on branch `main`
(fresh-clone build verified, `pqc version 1.1.0`), in a throwaway lab under
`/tmp/judge-r11` with the judge's own throwaway signing keypair (fingerprint
`571b9e49ad76d8d1`); the maintainer key at `~/.pqc/signing.key` was never read,
copied, or output. Suite: **280 top-level PASS, 0 FAIL** (`go test -count=1`),
vet clean, gofmt clean.

## What was re-verified (live, all hold)

**r10 m2 (the fix under judgment) — FIXED.** HQC prefix-step flow, runs 1–3
at 2.0.2: each exits 1, each names "1 alert(s) on record: status-change
HQC-256", `alerts.json` holds `[status-change @2.0.1, gap @2.0.2]` on every
run, history stays at 2 entries. A re-scan clears both with the stderr note
and the settled run is clean (exit 0, empty alerts). Restore guard holds:
in the ML-KEM flow, run 3 supersedes the alert to `[gap@2.0.3]` and run 4
truthfully says "0 alert(s) currently on record" while history still holds
the entry. Attack B (gap-clear recovery) also holds: after the HQC
re-scan, a scan at 2.0.3 exits 0 with empty alerts.

**r1–r9 repros — ALL STILL HOLD.** r1 M1 tampered store + recomputed hash +
stale `.sig` → exit 1, exact check-1 signature refusal; M2 rollback at
install → refused; M3 keyB-signed store under keyJ trust → exit 1, exact
fingerprint-mismatch refusal, and under keyB it works (exit 1 with both
alerts); M4 intact-state runs cannot empty `alerts.json` (P4 sequence).
r2 M1 forged version/date/gap refused; unversioned scan gap-alerts with
the span reading "the step before 2.0.1". r3 M1 forged `last-registry.yaml`
(parseable edit) → exit 1, exact hash-mismatch refusal; M2 `.sig`-only
store refused at load in both `watch` and `rescore` ("no registry
installed"). r4 M1 consistent registry+hash forgery and M2 forged history
still re-alert. r5 P1 unchecked-prefix gap alert still fires (exit 1,
repeats, 1 history entry). r6 P2 forged scan version still refused. r7 P3
no-candidate version (9.9.9 / 2.0.3 / 2.0.1.5) still refused; genuine
2.0.2 scan exits 0. r8 P4 four-run ML-KEM sequence holds both alerts every
run, history 2; P5 honest gap names the ML-KEM-768 alert from run 2 on,
forged flow truthfully says 0. r9 m1 forged history entry (HQC-256 @2.0.2,
no matching artifact) → gap says "0 alert(s) on record" on every run,
phantom never named, `alerts.json` exactly `[verification-gap]`.

**Install checks 1–6 — ALL REFUSE.** Tampered feed (edited after signing),
unsigned feed (no `.sig`), rollback, gap without `--allow-feed-gap`
(exact check-3 text; with the flag it installs with a loud warning),
sourceless entry (exact check-4 strict-parser refusal), future-dated feed
(exact check-6 refusal), check 5 inventory removal with `--scan` (refuses
naming Ed25519; without `--scan` installs and the W-12 backstop refuses
at watch time naming Ed25519). `--verify-key` paths verified in both
directions (right key works, wrong key refuses with fingerprint mismatch).

**Rescore / W-18 / W-0 / v0.1.** Two rescore runs byte-identical
(`diff -r` clean). No daemon, email, webhook, server, auto-fetch, or
news parsing in the tree; `net/http` appears only for the user-passed
registry URL and explicit `pqc probe` hosts. v0.1 M1: 2/2 extensionless
Ed25519 keys (`mykey`, `work_ed25519`) found quantum-vulnerable. M5:
tampered `baseline.json` → `pqc check` exit 1 (uncommitted-baseline
refusal); restored → exit 0. First run on an already-weakened registry
establishes the baseline, exit 0, no alerts. Corrupt-state shapes
(r1–r4, r8 m1, r9 m1) all refuse or re-alert.

**Single-signer honesty.** README states the limitation plainly: pinned
key in the binary, rotation via release plus a signed rotation notice,
no in-feed rotation, and the compromise window is named ("a feed signed
with the compromised key before the rotation lands is indistinguishable
from a legitimate one"), with load-time monotonicity as the mitigation.
Rotation story is complete and honest. Residual (d) (two-file forger)
wording verified accurate — with one gap, see m1.

## New findings

### m1 (Minor) — PreserveSpan also preserves a FILE-ONLY phantom inside the span
The fix under judgment merges prior alerts inside the unchecked span into
`alerts.json` while the gap stands. Attack D (new, live): in the HQC flow,
plant a phantom status-change (ML-KEM-768 @2.0.1) in `alerts.json` ONLY,
with the history emptied. On both runs at 2.0.2 the phantom **stands in
`alerts.json`** alongside the gap (`[status-change@2.0.1, gap@2.0.2]`).
The gap text stays truthful — it says "0 alert(s) currently on record"
(the lookup correctly refuses to name a phantom with no history entry) —
so the discrimination channel is intact, and no all-clear is
manufactured: exit 1, gap fires, and the phantom clears on re-scan (it
is recorded at an older version than the re-scan, unlike the two-file
phantom in residual (d), which is recorded at the current version).
Minor, not Major: needs state write access (outside the §7.4 boundary),
manufactures no silence, is a false positive not a hidden weakening.
But the README's residual (d) documents only the two-file forgery
("a state writer who forges BOTH …"), so the file-only variant is
undocumented. Bounded fix: either document the file-only variant in
(d), or bound the span merge to alerts corroborated by history or this
run's own decisions.

### m2 (Minor) — wording observation, ruled NOT a lie
The reviewer's observation: the gap's positive case still says "in the
alert history" while the corroboration is against the artifact. Ruled
fine as written, not a lie: the alert the text names IS in the history
(the lookup iterates history entries) and IS in the artifact
(corroboration) — "1 alert(s) on record in the alert history for that
step: status-change ML-KEM-768 — the weakening in that step was already
raised" is true in the honest flow, and the forged flow truthfully says
0. It is inconsistent with the 0-case's "currently on record" wording,
so a one-line consistency polish is optional, not a gate item.

### m3 (Minor, carried ship-step) — stale `baseline.json`
Still 1 finding missing (SHA-256 at `run_watch.go:42`, +3 line shifts);
`pqc check` passes on the pristine tree ("1 added finding(s), none
denied"). Refresh at ship-time demo re-scan.

### m4 (Minor, carried ship-step) — demo lacks v1.1 watch content
The Pages demo still has no v1.1 content (the recorded downgrade alert
flow). Ship-time item per the v0.1 pattern.

## Residuals accepted for ship (unchanged)
Both-strings scan forgery (indistinguishable in principle; can suppress
only the epistemic gap alert, never a material alert); the narrow
uncovered config (claimed version equals state version while the recorded
registry is unbound and the version is neither active nor embedded — the
B1 cross-check is the backstop); the superseded-alert consequence (gap
text speaks only for what the artifact still stands behind); residual
(d) two-file forger, with the m1 file-only variant now to be documented.

## What did NOT break
No new silence path was found in 37 live checks across the r1–r10 repro
set plus the PreserveSpan attacks (forged prior alert inside the span,
stale-alert resurrection after genuine re-scan clearing, merge of
out-of-span alerts — all behave as designed: out-of-span alerts still
supersede, a re-scan clears the gap and its span alerts, and the gap
text never names an uncorroborated alert). The judge's r10 m2 fix is
verified; the only new issue is the m1 documentation gap.

## Ship conditions
Fix or document m1 (one README paragraph, or the corroborated-merge
bound), refresh `baseline.json` at ship time, and add the v1.1 watch
content to the Pages demo. No code change is required for ship beyond
m1's optional bound.
