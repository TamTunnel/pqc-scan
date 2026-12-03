# Adversarial Judge Gate, Round 2 — pqc-scan v0.1 thin slice

**Judge:** adversarial judge gate, re-run (read-only; no code edited, no push)
**Build judged:** `~/workspace/pqc-scan/`, branch `main`, commit `e9111e4` — "Fix judge v0.1 findings: M1-M10 + 8 minors". Tree clean except `REVIEW-v0.1-r3.md` untracked (see m10).
**Judge round 1:** `JUDGE-v0.1.md` — verdict NOT-SHIP, 0 Critical, 10 Major (M1–M10), 8 Minor (m1–m8).
**Review round 3:** `REVIEW-v0.1-r3.md` — verdict READY, 0 blockers, 0 majors, 2 minors (n1, n2 — carried below as m3, m4).
**Spec:** `~/workspace/pqc-wedge/ASSESSMENT-v2.md` (criterion 10 as amended 2026-12-03 — downgrade-candidate is the ceiling).
**Date:** 2026-12-03. All findings below are from my own live runs against a binary built from `e9111e4` (`CGO_ENABLED=0 go build`, static ELF, `pqc version 0.1.0`), not from reading the builder's or fixer's claims.

## Verdict: SHIP-WITH-FIXES

**0 Critical, 1 Major, 11 Minor.** No Critical: the tool is not unsafe, the probe is honest, no key material leaks, the registry parser fails closed, and the fresh-clone build works.

All 10 round-1 Majors are closed — every round-1 repro was re-run live and each is now caught (see the re-verification table). The one new Major (M1) is a narrowed re-opening of round-1 M3 in a plausible real-world shape, with a cheap fix: content-sniff extensionless files instead of routing them by filename. Fix M1, the minors are small, then re-verify M1 live — no further full judge round is needed for the minors, but M1 must be proven closed by a live repro, not by a test alone.

## Round-1 re-verification (all re-run live against e9111e4)

| Round-1 finding | Re-run result |
|---|---|
| M1 vendor/ skipped | **CLOSED.** Vendored RSA-2048 found: `1 findings (1 quantum-vulnerable)`, `RSA-2048 example/crypto.go`. `node_modules/` still skipped by default but recorded in `skipped_dirs` with file counts + stderr warning, scannable with `--include-all`. |
| M2 Python idiomatic forms | **CLOSED.** Judge fixture now yields MD5 (all four spellings, merged — see m4) + `UNKNOWN-aes-cbc`. |
| M3 OpenSSH keys skipped | **CLOSED, with a narrowed gap (new M1).** Real `ssh-keygen` RSA-2048 `id_rsa` found; Ed25519 `id_ed25519`, ECDSA `id_ecdsa`, DSA `id_dsa` (as `UNKNOWN-dsa`), and `deploy_key` all found via `--personal` and plain scan. No key material in outputs (`grep PRIVATE KEY\|MII` over output dirs: zero hits). |
| M4 RSA-8192 bypass | **CLOSED.** `RSA-8192` canonical, quantum-vulnerable, `check` fails exit 1. `UNKNOWN-*` fail-closed in deny list + registry 2.0.1. |
| M5 baseline tampering | **CLOSED in git (with a documented non-git residual, m5).** In a real git repo: tampered working-tree baseline fails exit 1 (`has uncommitted changes (M baseline.json)`); `--baseline-ref HEAD` ignores the tampered file and fails on the new RSA; same result when run from a foreign CWD. Workflow gates on `--baseline-ref origin/main` with `fetch-depth: 0` and a step failing any PR touching `baseline.json`. |
| M6 registry demotion | **CLOSED, all status variants.** RSA-2048 with status `approved` or `sound` fails loudly without the flag and passes only with explicit `--allow-status-override`. Statuses `deprecated`/`watch`/`degraded`/`disallowed` still fail as violations. Junk statuses (`fine`, `bogus-status`) and empty status are hard load errors, exit 1. No config file or env var can smuggle the override flags (no `os.Getenv`/config loading in `cmd/pqc/main.go`); the shipped workflow does not pass either override flag. |
| M7 bogus candidates | **CLOSED.** Inline `BOGUS-999` candidate is a hard load error naming the candidate; family mismatch (`hash-based` vs `hybrid`) is also a hard load error. (My first probe used a multi-line candidate form the hand-rolled YAML parser rejects as an unknown field — invalid probe, redone in the inline form round 1 used.) |
| M8 agility gaming | **CLOSED.** Pure ML-KEM 30 vs game repo (+RSA-2048 +SHA-256) 30 (was 63). Split-roles variant (ML-KEM KEX + ECDSA-P256 signature) also scores 30, not higher. Board leads with Mosca risk when any finding is high-risk. |
| M9 `report --cbom` wipe | **CLOSED.** `report --cbom <cbom.json>` fails exit 1 with a clear error; `scan.json` byte-identical afterwards (`cmp`). |
| M10 workflow fresh clone | **CLOSED.** Fresh clone of HEAD builds a static binary, self-scan reproduces the committed baseline exactly (23 = 23), `check` passes with the committed baseline and with `--baseline-ref origin/main`. |
| m1–m8 (round-1 minors) | **CLOSED.** README OpenSSL wording precise (OpenSSL ran google+cloudflare only); `check` FAILED lists denied findings only (`1 added finding(s) are allowed (not denied)` separately); probe `MinVersion: tls.VersionTLS12` with `tls-legacy` classification; empty scans write `"findings": []`; oversized files recorded in `skipped_files` (6.0 MB Go file with RSA: 0 findings, file recorded with reason + stderr warning); default `--out` is `<root>/pqc-out`; JS bracket access + variable JWT fixed (`crypto['createHash']('md5')` found, `jwt.sign` with `process.env.JWT_ALG` → `UNKNOWN-jwt`); solution bullet reworded to the candidate ceiling; gate files committed in HEAD (REVIEW-v0.1.md, REVIEW-v0.1-r2.md, JUDGE-v0.1.md, baseline.json). |

Also verified sound (adversarially): probe live on google.com / cloudflare.com / github.com — all `hybrid-first=X25519 tls=1.3 cert-sig=ECDSA-SHA256 classification=downgrade-candidate`, hybrid-only failing with `remote error: tls: handshake failure`; EC P-384 key, ECDSA cert, and encrypted PKCS#8 key all found with zero key-material hits in outputs; `go test -count=1 ./...` all 9 packages ok (125 top-level tests), `go vet` clean, `gofmt -l` empty; CBOMs validate 0 errors against the official CycloneDX 1.7 schema (successor, game repo, keys dir); no hardcoded algorithm comparisons in scorer/planner/policy; Mosca uses only the 2030/2035 deadlines; no gateway/Controller/PKI/server scope creep; `--baseline-ref` with a nonexistent ref fails closed, exit 1; Ed25519 code use fails `check`.

---

## Major

### M1 — Extensionless key files with unrecognised names are silently invisible (M3, narrowed re-opening)

**File:** `internal/scanner/scanner.go` — `looksLikeKeyFile()` (lines ~239–256) routes extensionless files to the cert scanner only by filename pattern (`id_` prefix, `_key` suffix, `id_rsa`/`id_ecdsa`/`id_ed25519`/`id_dsa` substrings, `private`). Anything else gets `kindOf() == 0`, the walker returns early, and the file is never read — and never recorded in `skipped_files` or `skipped_dirs`.

**Reproduction:**
```sh
ssh-keygen -t ed25519 -f ~/.ssh/id_ed25519 -N ""   # default name: FOUND
cp ~/.ssh/id_ed25519 ~/.ssh/mykey                  # arbitrary name: INVISIBLE
cp ~/.ssh/id_ed25519 ~/.ssh/work_ed25519           # purpose-named: INVISIBLE
./pqc scan ~/.ssh --out /tmp/out
# id_ed25519, id_ecdsa, id_rsa, id_dsa, deploy_key all found (5 findings);
# mykey and work_ed25519 absent from findings AND from skipped_files/skipped_dirs —
# 'mykey' appears nowhere in scan.json.
```

Default names all work, so this is narrower than round-1 M3 — but the failure mode is identical (a private key on disk, silently unreported, in the feature — `--personal` — that exists to find it), and purpose-named keys (`github_ed25519`, `work_ed25519`, `aws_key` is covered by `_key`, `mykey` is not) are common among exactly the users who keep several keys. The README's Coverage section claims keys that cannot be read are "reported as unknown / manual review, never hidden as clean" — for this case that claim is false: the file is hidden as clean.

**Fix:** content-sniff extensionless files for a PEM header (`-----BEGIN`) before routing — the cert scanner already sniffs content for DER vs PEM, so the machinery exists — or record every extensionless file the walker declines to read in `skipped_files` with reason "not recognised as code/cert/manifest". Add a regression test with a purpose-named extensionless OpenSSH key (`work_ed25519`) asserting it is found, and one asserting an unrecognised extensionless file is at least recorded as skipped.

---

## Minors

### m1 — JWK key files are invisible

**Reproduction:** a `jwk.json` containing `{"kty":"RSA","n":"<base64url>","e":"AQAB"}` scans to 0 findings. `.json` files are routed only to the manifest scanner (`package.json`); no JWK/JWKS parsing exists. JWK is a real key format on disk (OIDC/JWT configs). The README does not claim JWK coverage, so this is a documented-limitation fix, not a false claim: add JWK to the coverage section's limits, or parse `kty`/`n`/`e` (fingerprint the modulus, never emit it) and emit an RSA finding.

### m2 — New evasion forms the line scanner misses (inherent limits, document them)

All confirmed live in one fixture directory (`/tmp/judge2/evade2`, 7 findings where at least 11 crypto uses were present):

| Attempt | Result |
|---|---|
| Python `importlib.import_module("hashlib").md5(b"x")` | **missed** |
| Python `__import__("hashlib").sha1(b"x")` | **missed** |
| Python `eval("hashlib.md5(b'x')")` | caught (literal inside the string matches) |
| JS `crypto2.createHash(`+"`md5`"+`)` (template-literal algorithm) | **missed** |
| JS `crypto2["create"+"Hash"]("md5")` (computed property) | **missed** |
| JS `c["createHash"]("md5")`, destructured `createHash("sha1")` | caught |
| Go `var Gen = r.GenerateKey; Gen(...)` (function-value alias) | **missed** |
| Go dot-import, `//go:build ignore` file, generated file, aliased import | caught |

None of these are the most common spellings (unlike round-1 M2), so this is not a second M2 — but they are ordinary enough code that the README's "Python limits" paragraph should name them alongside the multi-line-token limit, rather than leaving the impression that `getattr` was the last dynamic hole.

### m3 — Review r3 minor n1, carried: registry-override warning contradicts the opt-in outcome

`cmd/pqc/main.go` (registry load path) prints "registry overrides deny-list status for RSA-2048: quantum-vulnerable -> approved — the deny list still applies; to allow an algorithm, edit the policy deny list, not the registry" even on the `--allow-status-override` run, where the check then **passes**. Reconfirmed live in the M6 re-run. One-line fix: make the load warning conditional on the override not being allowed.

### m4 — Review r3 minor n2, carried: Python multi-spelling findings merge into one finding per algorithm+file

Reconfirmed: the M2 fixture's four MD5 spellings merge into a single finding (`code|MD5|a.py|4`, evidence citing lines 4, 5, 6, 7). Nothing is invisible, but per-line granularity is lost and the finding id is anchored to the first line, so a line shift above it renumbers the finding (the known diff-noise limitation). Acceptable for v0.1; record it as a scanner-design limitation in the README if per-use findings are not added.

### m5 — Outside a git repo, a tampered baseline passes with only a stderr warning (documented residual)

**Reproduction:** in a non-git directory, generate a baseline from a tree that already contains RSA-2048, then `pqc check --baseline <that file>` → `WARNING: baseline … is not under git control; it cannot be verified …` on stderr, `check: passed (0 added finding(s), none denied)`, exit 0. The README documents this honestly ("do not rely on it in CI") and the primary path (git CI) is covered, so this is a minor — but the warning is the only defence in tarball/Docker-COPY deployments, and CI logs swallow warnings. Consider failing closed outside git unless `--allow-baseline-change` is passed.

### m6 — An algorithm missing from the registry has no family/status, so the scan undercounts while check still denies

**Reproduction:** delete the RSA-2048 entry from a `--registry` file. Scan reports `1 findings (0 quantum-vulnerable)` and the finding JSON has no `family`/`status` fields at all — yet `pqc check` fails on it via the policy deny patterns. The gate is fail-closed (good), but the inventory, agility score and board report understate exposure for any algorithm the code scanner emits that the registry does not contain. Fix: default an unregistered algorithm id to family `classical`, status `quantum-vulnerable` (or `UNKNOWN-*` handling) in the scan summary, so scan and check cannot disagree about whether a finding is vulnerable.

### m7 — `skipped_files` / `skipped_dirs` are `null`, not `[]`, when empty

Round-1 m4 fixed `"findings": null` → `"findings": []`, but the skipped lists were not initialised the same way: a scan with nothing skipped emits `"skipped_files": null`. A strict downstream consumer expecting arrays breaks on the same shape m4 was fixed for. Initialise both to `[]`.

### m8 — Symlinked directories are not walked, silently

**Reproduction:** `linkroot/real -> /tmp/judge2/realdir` containing `rsa.GenerateKey` → scan of `linkroot` reports 0 findings, and the symlinked directory appears in neither `skipped_files` nor `skipped_dirs`. (A symlinked *file* is followed and found.) `filepath.WalkDir` does not follow directory symlinks; monorepos commonly symlink shared code. Fix: follow directory symlinks (with a visited-inode guard against loops) or record them in `skipped_dirs`.

### m9 — The workflow's push-to-main check is self-referential

`.github/workflows/pqc.yml` runs `pqc check --baseline baseline.json --baseline-ref origin/main .` on both `pull_request` and `push: branches: [main]`. On a push to main, `origin/main` in the checkout resolves to the pushed HEAD itself (verified in the fresh-clone test: `origin` == HEAD), so a baseline updated in the same push makes the check vacuous — the PR path is the only real gate. Fix: scope the check step to `pull_request`, or compare against the pre-push ref (`github.event.before`) on push events.

### m10 — Gate file untracked again (round-1 m8, recurring)

`git status` at the start of this run shows `?? REVIEW-v0.1-r3.md` — the round-3 review report is not in the commit it reviews, the same sloppiness m8 flagged for `REVIEW-v0.1-r2.md`. Either commit gate reports with the build or gitignore them deliberately; the pattern keeps recurring because neither rule is enforced. (This report, `JUDGE-v0.1-r2.md`, will be untracked too until a fix round commits it.)

### m11 — An empty inventory scores agility 50/100

A repo with 0 findings scores agility 50/100 (verified on an empty Go file and on a directory whose only crypto was in a symlinked dir). There is no crypto to be agile about; 50 reads as a middling score for a vacuously clean repo, and it sits above a pure-ML-KEM repo's 30. Cosmetic, but the number is what gets quoted: either score an empty inventory as 100 (nothing to swap) or as null/"n/a" with no number printed.

## Observations (not findings)

- **MD5 is found but not denied by the default policy.** A repo whose only new crypto is MD5 passes `check` (`passed (2 added finding(s), none denied)`). This is consistent with the policy's stated scope — the deny list is quantum-vulnerable *public-key* algorithms (RSA-*, ECDSA-*, DH-*, Ed25519, X25519) — and MD5 is classically broken, not quantum-vulnerable. No change required, but the README's "CI gating" bullet should say the gate is scoped to public-key algorithms so a reader does not assume new MD5 fails CI.
- **Review r3's "126 subtests" count does not reconcile** (fixer noted the same); test count by `go test -list` is 125 top-level, all passing. Counting artefact, not a defect.

## Method note (evasion matrix, round 2)

| Attempt | Result |
|---|---|
| RSA in `vendor/` | caught (M1 closed) |
| Python `from hashlib import md5`, aliased `h.md5()`, `hashlib.new(var)`, `getattr` | caught (M2 closed) |
| OpenSSH RSA/Ed25519/ECDSA/DSA default names, `deploy_key` | caught (M3 closed) |
| OpenSSH key, arbitrary extensionless name (`mykey`, `work_ed25519`) | **missed, silent (new M1)** |
| RSA-8192 | caught, check fails (M4 closed) |
| Baseline tamper in git / `--baseline-ref` / foreign CWD | caught (M5 closed) |
| Baseline tamper outside git | **passes with warning only (m5)** |
| Registry RSA→`approved`/`sound`, no flag | fails (M6 closed) |
| Registry RSA→`deprecated`/`watch`/`degraded`/`disallowed` | fails (M6 closed) |
| Registry junk/empty status | hard load error (M6 closed) |
| Registry RSA-2048 entry deleted | scan undercounts, check still fails (m6) |
| Bogus `BOGUS-999` / family-mismatch candidate | hard load error (M7 closed) |
| Agility: pure ML-KEM vs +RSA vs split-roles | 30 / 30 / 30 (M8 closed) |
| `report --cbom cbom.json` | rejected, scan.json byte-identical (M9 closed) |
| Fresh clone + workflow commands | passes, 23 = 23 baseline (M10 closed) |
| Python `importlib` / `__import__` | **missed (m2)** |
| JS template-literal / computed-property hash | **missed (m2)** |
| Go function-value alias `var Gen = r.GenerateKey` | **missed (m2)** |
| Go dot-import, build-tagged, generated, aliased import | caught |
| JWK RSA key file | **missed (m1)** |
| EC P-384 key, ECDSA cert, encrypted PKCS#8 | caught, no key material in outputs |
| Symlinked directory | **missed, silent (m8)** |
| Symlinked file | caught |
| File > 5 MiB with RSA | skipped + recorded (m4 closed) |
| `--baseline-ref` nonexistent ref | fails closed, exit 1 |
| Probe google/cloudflare/github live | downgrade-candidate ×3, reproduced |

## Counts

- Tests re-run by the judge: `go test -count=1 ./...` — all 9 packages ok, 125 top-level, 0 failures; `go vet` clean; `gofmt -l` empty.
- Live probes: 3/3 hosts downgrade-candidate (google, cloudflare, github).
- Live scans: vendor 1/1, Python fixture 2 findings, OpenSSH default names 5/5, `mykey`/`work_ed25519` 0/2, JWK 0, evasion fixture 7 findings where ≥11 crypto uses present, symlinked dir 0, oversized file recorded.
- Live gate checks: RSA-8192 exit 1, tampered baseline (git) exit 1, approved registry exit 1 without flag / exit 0 with flag, bogus registry exit 1, non-git tampered baseline exit 0 (warning only), MD5-only exit 0, Ed25519 code exit 1.
- CBOM: 0 schema errors (official CycloneDX 1.7, schema-only mode) on successor, game repo, keys dir.
