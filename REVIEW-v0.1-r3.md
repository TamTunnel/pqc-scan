# Review Gate Re-run — pqc-scan v0.1 thin slice (fix round 2)

**Reviewer:** review gate re-run, round 3 (read-only; no code edited, no push)
**Build reviewed:** `~/workspace/pqc-scan/`, branch `main`, commit `e9111e4` — "Fix judge v0.1 findings: M1-M10 + 8 minors", on top of `ced62a3` / `28f032b`. Tree clean. No push yet.
**Judge report:** `JUDGE-v0.1.md` — verdict NOT-SHIP, 0 Critical, 10 Major (M1–M10), 8 Minor (m1–m8).
**Prior reviews:** `REVIEW-v0.1.md` (NOT-READY), `REVIEW-v0.1-r2.md` (READY, 1 minor).
**Spec:** `~/workspace/pqc-wedge/ASSESSMENT-v2.md` (CBOM-First + Hybrid Canary Planner, Go stdlib only, hybrid-first always, criterion 10 amended — downgrade-candidate is the ceiling).
**Date:** 2026-12-03.

## Verdict: READY

**0 blockers, 0 majors, 2 minors.** All 10 judge majors and all 8 judge minors are fixed and verified by my own live runs — every judge repro from `JUDGE-v0.1.md` was re-run against a binary built from `e9111e4`, and each is now caught. The next step is the adversarial judge re-run.

## What I verified independently (all by my own runs)

### Full suite — PASS

- `~/go/bin/go test -count=1 -race ./...` → all 9 packages ok, 0 failures.
- `go vet` clean, `gofmt -l` empty.
- Test count: **125** top-level tests by `go test -list` (fixer's 103 → 125 confirmed; 22 new).
- Static binary: `CGO_ENABLED=0 go build -trimpath` → 12.4 MB ELF, statically linked, `pqc version 0.1.0` prints and exits 0.

### M1 — vendor/ scanned, node_modules/dist recorded — PASS

- Vendored RSA-2048 (`vendor/example/crypto.go`, `rsa.GenerateKey(rand.Reader, 2048)`) is now found: scan reports `1 findings (1 quantum-vulnerable)`, algorithm `RSA-2048`. Judge repro (0 findings, check passed) no longer reproduces.
- `node_modules/` stays skipped by default, but is no longer silent: scan of a repo with `node_modules/pkg/index.js` (MD5) reports 0 findings **with** a loud stderr warning (`WARNING: skipped 0 file(s) not read and 1 director(ies) not walked (node_modules (1 files))`) and `skipped_dirs: [{dir: node_modules, files: 1}]` in `scan.json`. With `--include-all` the MD5 is found.
- Regression tests: vendor scanning covered in scanner tests; `skipped_dirs` model is additive (`SkippedDir{Dir, Files}`).

### M2 — Python idiomatic forms — PASS (with a granularity note, see minor n2)

- Judge's exact fixture (`/tmp/r3/py/a.py`: `from hashlib import md5`, `import hashlib as h`, `algo = "md5"`, `h.md5()`, `md5()`, `hashlib.new(algo)`, `getattr(hashlib, "md5")()`, aliased `AES`) now yields 2 findings: `MD5` (evidence cites lines 4, 5, 6, 7 — all four MD5 spellings resolved and merged into one finding) and `UNKNOWN-aes-cbc` (aliased `A.new(..., A.MODE_CBC)`, mode detected). Judge repro was 0 Python findings; nothing in the fixture is invisible now.
- Regression tests: `TestPythonIdiomaticForms` (`internal/scanner/code_test.go:927`), `TestPythonHashlibNewUnresolvable` (`:970`).

### M3 — OpenSSH private keys — PASS

- Real `ssh-keygen -t rsa -b 2048` key (`-----BEGIN OPENSSH PRIVATE KEY-----`) is now found as `RSA-2048` on scan. Judge repro (key absent from findings) no longer reproduces.
- No key material in outputs: `grep PRIVATE KEY|MII` over the whole output dir for that scan returns zero hits.
- Regression tests: `TestOpenSSHKeyRSA`, `TestOpenSSHKeyEncrypted`, `TestOpenSSHKeyExtensionless` (`internal/scanner/cert_test.go:298,317,333`) — keys are built in-test.

### M4 — RSA-8192 bypasses the gate — PASS

- `rsa.GenerateKey(rand.Reader, 8192)` now reports canonical `RSA-8192`, status `quantum-vulnerable`, and `pqc check` fails: `FAILED — 1 new finding(s) violate the policy: RSA-8192 …`, exit 1. Judge repro (exit 0, "none denied") no longer reproduces.
- `UNKNOWN-rsa/dsa/ecdsa/ssh-key/encrypted-key` are in the default deny list and in the registry as fail-closed entries; registry version is now `2.0.1`, recorded in every CBOM (`pqc-scan.registry-version: 2.0.1`).
- Regression tests: `TestCheckDeniesRSA8192` (`cmd/pqc/main_test.go:339`), `TestCheckDeniesUnknownAlgorithms` (`internal/policy/policy_test.go:228`).

### M5 — Baseline tampering — PASS

- Repro done properly in a real git repo (clean baseline committed, then RSA added): `check` vs the committed baseline fails on the new RSA (exit 1).
- Tampering the working-tree baseline to include the RSA, then checking, fails with the tamper error: `baseline … has uncommitted changes (M baseline.json); baselines must be reviewed and committed separately …`, exit 1.
- `--baseline-ref HEAD` (with `--baseline baseline.json`, root = repo) reads the committed baseline and fails on the new RSA, exit 1 — the tampered working-tree file is ignored.
- `--allow-baseline-change` is the loud opt-in (prints the acceptance warning). My first M5 attempt reproduced the fixer's own flawed repro (baseline generated from the already-RSA tree, so nothing was "added") — redone cleanly, as above.
- Workflow (`.github/workflows/pqc.yml`) gates on `--baseline-ref origin/main` and has a separate step failing any PR that touches `baseline.json`.
- Regression test: `TestCheckTamperedBaselineFails` (`cmd/pqc/main_test.go:378`).
- Known residual (documented): outside a git repo the baseline cannot be verified — `check` warns (`not under git control … gate with --baseline-ref origin/main`) and proceeds.

### M6 — Registry demotion neuters the gate — PASS

- Registry with RSA-2048 status changed to `approved`, checked against an RSA-2048 fixture: `check` **fails** exit 1 with a clear message: `FAILED — 1 new finding(s) match the deny list but are excused by registry status (approved); a registry edit must not silently neuter the gate — re-run with --allow-status-override to accept`. Judge repro (exit 0, "none denied") no longer reproduces.
- With `--allow-status-override` it passes, with a warning — the documented loud opt-in, matching the judge's minimum fix. (Wording quibble on the accompanying load-time warning: see minor n1.)
- Regression test: `TestStatusOverrides` (`internal/registry/registry_test.go:196`).

### M7 — Bogus replacement candidates — PASS

- Registry with `BOGUS-999` added to RSA-2048's `replacement_candidates`: scan fails at load, exit 1: `load registry: registry: algorithm "RSA-2048" replacement candidate "BOGUS-999" does not exist in the registry`.
- Family mismatch (candidate declares `hash-based`, entry is `hybrid`): also a hard load error naming the candidate.
- Regression tests: `TestLoadFromBytesBogusCandidate`, `TestLoadFromBytesCandidateFamilyMismatch` (`internal/registry/registry_test.go:160,176`), plus planner-side `TestBuildBogusCandidateNeverPlanned` (`internal/plan/plan_test.go:311`).

### M8 — Agility gaming — PASS

- Pure ML-KEM repo: agility **30/100**. Same repo + RSA-2048 + SHA-256: agility **30/100** (was 63) — adding vulnerable crypto no longer raises the score. Cap and no-fallback-credit rules hold.
- Live repo scores under the new rules: successor 11 findings / 4 vuln / agility **40**, schedwell 5 / 0 / **36**, headgate 8 / 1 vuln / **29** (was 62) — all match the fixer's claims exactly.
- Board report for the game repo leads with `Mosca risk first: 1 finding(s) are high-risk.`
- Regression test: `TestAgilityGameRepoScoresBelowPure` (`internal/score/score_test.go:247`).

### M9 — `report --cbom` wipes the inventory — PASS

- `pqc report --cbom <cbom.json>` now fails, exit 1, with a clear error: `<file> looks like a CycloneDX CBOM, not a scan.json — pass the scan.json produced by 'pqc scan'`, plus a deprecation warning for `--cbom`. `scan.json` in the output dir is **byte-identical** afterwards (verified with `cmp`).
- `pqc report --scan <scan.json>` still works (exit 0, regenerates reports).
- Regression test: `TestReportRejectsCBOM` (`cmd/pqc/main_test.go:512`).

### M10 — Workflow passes from a fresh clone — PASS

- Fresh clone of HEAD `e9111e4` to `/tmp/r3clone`: `cmd/pqc/` present, `CGO_ENABLED=0 go build` produces a statically linked ELF, `pqc version 0.1.0` works.
- Self-scan reproduces the committed dogfood baseline exactly: **23 findings** in both `scan.json` and `baseline.json`.
- `pqc check --baseline baseline.json .` → `passed (0 added finding(s), none denied)`, exit 0.
- `pqc check --baseline baseline.json --baseline-ref origin/main .` → passed, exit 0 (origin here is the local source repo; in real CI it is the base branch).
- Default `--out` is now `<root>/pqc-out` (verified from a different CWD: output landed in `/tmp/r3/cwdtest/pqc-out`, no `/tmp/pqc-out` created, repo root not polluted; `pqc-out/` is gitignored).

### Minors m1–m8 — all PASS

- **m1** README OpenSSL wording: now precise — "the minimal Go stdlib probe ran all ten hosts (…), and OpenSSL 3.5.4 `s_client` ran google.com and cloudflare.com only — the earlier wording implied OpenSSL ran all ten; it did not." (README ≈line 292.)
- **m2** `check` FAILED message: a run with 1 denied + 1 allowed added finding prints `FAILED — 1 new finding(s) violate the policy: RSA-2048 …` and separately `1 added finding(s) are allowed (not denied).` — denied findings only in the violation list.
- **m3** Probe: `MinVersion: tls.VersionTLS12` (`internal/probe/probe.go:213`); TLS 1.0/1.1 map to `tls-legacy` (`:128`), TLS 1.2 to `tls12`.
- **m4** Empty scans write `"findings": []` (verified on an empty dir); a 6.1 MB Go file with RSA is skipped and recorded: `skipped_files: [{file: big.go, reason: file too large (6120100 bytes > 5242880 bytes)}]`, with a loud stderr warning.
- **m5** Default `--out` is `<root>/pqc-out` (verified above, including from a foreign CWD — this also covers the fixer's extra bug, `--out` previously resolving against the caller's CWD).
- **m6** JS: `crypto['createHash']('md5')` is now found as `MD5` 0.85; `jwt.sign` with a variable resolved via assignment (`alg = "RS256"`) reports `RSA-2048` 0.7; with a truly unresolvable variable (`process.env.JWT_ALG`) it reports `UNKNOWN-jwt` 0.5 — no default to HS256. Regression test: `TestJSDynamicAccessAndVariableJWT` (`internal/scanner/code_test.go:1020`).
- **m7** Solution bullet reworded to the candidate ceiling ("the probe's ceiling on real hosts is **downgrade-candidate**…"), and the stray sentence "The scanner finds signature uses; it does not migrate them." now sits under the FAQ "Is my code changed?" (README line 196), where it belongs.
- **m8** Gate files committed: `git ls-tree -r HEAD` contains `REVIEW-v0.1.md`, `REVIEW-v0.1-r2.md`, `JUDGE-v0.1.md`, and `baseline.json`.

### Extra bugs the fixer claimed — both verified fixed

- `normalizeJSBrackets` `$2` bug: bracket-access JS (`crypto['createHash']('md5')`) now scans correctly with the property name intact (MD5 found, line 2) — the bug would have deleted the property name and missed it.
- Default `--out` CWD resolution: verified above (output lands under the scanned root, not the caller's CWD).

### Regression checks — PASS

- Re-scans: successor 11 (4 vuln, agility 40), schedwell 5 (0 vuln, 36) — match round 1/2 counts, agility updated per M8.
- Probe live (google.com, cloudflare.com, github.com): all three `hybrid-first=X25519 tls=1.3 cert-sig=ECDSA-SHA256 classification=downgrade-candidate`, hybrid-only failing with `remote error: tls: handshake failure` — unchanged, honest.
- CBOM: successor, schedwell, and headgate `cbom.json` validate **0 errors** against the official CycloneDX 1.7 schema with the full `$ref` store (bom-1.7 + cryptography-defs + spdx + jsf), via python `jsonschema`.
- No key material in outputs: `grep PRIVATE KEY|MII` over the OpenSSH-key scan output dir returns zero hits.
- No hardcoded algorithm comparisons in scorer/planner/policy non-test code (grep clean). No `Controller`/gateway/PKI/server scope creep in non-test code. No secrets in code.

## Minors (do not block; judge may weigh them)

### n1 — Registry-override load warning contradicts the opt-in outcome

`cmd/pqc/main.go` (registry load path): when a registry demotes a denied algorithm, the load-time warning reads "registry overrides deny-list status for RSA-2048: quantum-vulnerable -> approved — the deny list still applies; to allow an algorithm, edit the policy deny list, not the registry". That warning is printed even on the `--allow-status-override` run, where the check then **passes** — i.e. the deny list did not, in fact, still apply. The check's own message on that run ("accepted via --allow-status-override") is correct; the load-time warning is stale/confusing. One-line fix: make the load warning conditional on the override not being allowed, or reword it to say the override is being honoured only because the flag was passed.

### n2 — Python multi-spelling findings are merged into one finding per algorithm+file

The M2 fix resolves all four MD5 spellings in the judge's fixture, but merges them into a single finding (`code|MD5|a.py|4`, evidence citing lines 4, 5, 6, 7). Nothing is invisible — the file is flagged and the gate fails — but per-line granularity is lost: removing one spelling does not change the finding count, and the finding id is anchored to the first line, so a line shift above it renumbers the finding (the known diff-noise limitation, already documented in README residual risks). Acceptable for v0.1; if the judge wants per-use findings, that is a scanner-design change, not a gate failure.

## Counts (my runs)

- Tests: 125 top-level, `go test -count=1 -race ./...` exit 0 (9 packages); `go vet` clean; `gofmt -l` empty.
- Fresh clone: builds static ELF from HEAD `e9111e4`; self-scan 23 findings = committed baseline 23; `check` passes with committed baseline and with `--baseline-ref origin/main`.
- Judge repros re-run live: M1 vendor RSA found; M2 fixture 2 findings (MD5 merged + UNKNOWN-aes-cbc); M3 OpenSSH RSA-2048 found, no key material in outputs; M4 RSA-8192 fails check exit 1; M5 tampered baseline fails, `--baseline-ref` fails on new RSA; M6 approved-registry fails without flag, passes only with explicit `--allow-status-override`; M7 BOGUS-999 and family-mismatch both hard load errors; M8 pure 30 vs game 30; M9 CBOM rejected, scan.json byte-identical; M10 fresh-clone check passes.
- Live scans: successor 11/4/40, schedwell 5/0/36, headgate 8/1/29.
- Probe: 3/3 hosts downgrade-candidate (google, cloudflare, github).
- CBOM: 0 schema errors (official CycloneDX 1.7, full `$ref` store) on successor, schedwell, headgate.
