# Review Gate Re-run — pqc-scan v0.1 thin slice (fix commit)

**Reviewer:** review gate re-run (read-only; no code edited, no push)
**Build reviewed:** `~/workspace/pqc-scan/`, commit `ced62a3` — "Fix review v0.1 findings: B1, M1-M4, minors", on top of `28f032b`. Tree clean. No push yet.
**Prior review:** `REVIEW-v0.1.md` — NOT-READY, 1 blocker (B1), 4 majors (M1–M4), 2 minors (m1–m2).
**Spec:** `~/workspace/pqc-wedge/ASSESSMENT-v2.md` (criterion 10 as amended 2026-12-03), §3–§5, §8.
**Date:** 2026-12-03.

## Verdict: READY

**0 blockers, 0 majors, 1 minor.** All five round-1 findings are fixed and verified
by my own runs, and the fixer's extra find — the `.gitignore` bug that kept
`cmd/pqc/` out of `28f032b` entirely — is real and fixed. The next step is the
adversarial judge gate.

## What I verified independently (all by my own runs)

### 1. Fresh-clone test — PASS (the most important check; round 1 missed this)

- `git clone ~/workspace/pqc-scan /tmp/pqc-freshclone` from HEAD `ced62a3`:
  `cmd/pqc/main.go` and `main_test.go` present; `CGO_ENABLED=0 go build`
  produces a 12 MB statically linked ELF; `pqc version` prints
  `pqc version 0.1.0 (read-only scanner; stdlib only)`, exit 0.
- Confirmed the original defect: `git ls-tree -r 28f032b` contains **0** files
  under `cmd/pqc/` — the v0.1 commit really did ship without the CLI
  entrypoint, and a fresh clone of it would not build. The fix (`.gitignore`
  anchored to `/pqc`, with a comment explaining the bare-name trap) is in
  `ced62a3`, and the entrypoint is now tracked in HEAD.
- Scratch clone removed afterwards; `/tmp` back to 14% used.

### 2. B1 — PASS (route (b), with the deciding test independently re-run)

- OpenSSL tooling is real: `~/openssl35-build/install/bin/openssl version`
  → `OpenSSL 3.5.4 30 Sep 2025`; build logs and tarball present in
  `~/openssl35-build/`.
- I re-ran the deciding test myself against google.com via the same egress
  proxy (plain `hatch-egress-proxy:3128` host:port; the `user:pass@` form is
  rejected by `s_client -proxy` as malformed, which is how the fixer must
  have invoked it):
  - hybrid-only `X25519MLKEM768` → `ssl/tls alert handshake failure`,
    alert number 40 — matches the fixer's table.
  - hybrid-first `X25519MLKEM768:X25519` → handshake succeeds, TLS 1.3.
  - hybrid+P-256+P-384 → handshake succeeds, TLS 1.3.
  This confirms the cause is **server policy**, not Go's ClientHello and not
  the proxy, and confirms route (a) is not provable from the client side.
- `internal/probe/DECIDING-TEST-2026-12-03.md` is accurate for the rows I
  re-ran and precise about its own scope (OpenSSL on google.com +
  cloudflare.com; Go probe on all 10 hosts). `TestProbeDowngradeCeiling`
  passes and pins the ceiling against a local server mimicking single-group
  rejection.
- Criterion 10 amendment in `ASSESSMENT-v2.md` is honest: the original
  criterion text is preserved verbatim above the amendment, the amendment is
  blockquoted and dated 2026-12-03, it states the amended criterion
  (`downgrade` requires a successful hybrid-only handshake;
  `downgrade-candidate` is the ceiling on real hosts), and it records that
  the §8 step-5 "Go if ≥2 hosts show the downgrade pattern" is likewise
  amended. The README's earlier false claim (Dec 1 found 8/8 "negotiating
  hybrid-only but picking classical") is corrected to "picking classical
  when both are offered — but on every one the hybrid-only handshake
  failed, so they are reported as downgrade-candidates". The Sulat Dec 3
  contradiction is addressed in both the DECIDING-TEST file and the README
  residual risks (their hosts/client unknown; neither result disproven; the
  probe records both offerings so the tests are never conflated).

### 3. M1 — PASS (live CLI end-to-end, not just in-process)

- Built the binary from HEAD and ran `pqc scan --registry <file>` on a
  scratch Go file with a registry copied from `algorithms.yaml`, version
  changed to `test-downgraded-1` and RSA-2048 status changed to `degraded`:
  scan reports `1 findings (0 quantum-vulnerable)`, `scan.json` shows
  `registry_version: test-downgraded-1` and the RSA-2048 finding with
  `status: degraded` — the plan re-ranks with no code change.
- Missing registry file: `pqc scan: load registry: ... no such file or
  directory`, **exit 1** — a hard error, no silent fallback to embedded.
- `TestScanWithRegistryFile` (`cmd/pqc/main_test.go:278`) passes.

### 4. M2 — PASS (live on the redteam fixtures)

- `pqc scan` on `~/workspace/redteam/testdata/sec-insecure-random`:
  `vulnerable.js:3` and `vulnerable.ts:3` (`const token = Math.random()…`)
  are now flagged **PRNG-WEAK, confidence 0.6**; `vulnerable.py:6` stays
  PRNG-WEAK 0.85; `fixed.js/ts/py` are CSPRNG 0.9.
- The trap is preserved: a live scan of schedwell finds **0 PRNG-WEAK**
  (the fake-email helper using `Math.random()` is not flagged).
- `TestJSMathRandomToken` and `TestTrapMathRandom` both pass. The
  limitation (line-level rule misses multi-line tokens) is documented in
  the README residual risks and in code.

### 5. M3 — PASS

- `TestScanSuccessorFamilyStatus` passes. Live scan of successor:
  **11 findings, 4 quantum-vulnerable, agility 28/100**, and every finding
  carries non-empty `family` and `status`. Live scan of schedwell:
  5 findings, 0 quantum-vulnerable, agility 24/100 — both match round 1.

### 6. M4 — PASS

- `TestProbeProxyFirst` passes, including the refusing-proxy subtest
  ("refusing proxy is still tried first, then direct fails"). The stdlib
  per-process cache workaround is documented in the test comments.

### 7. Full suite — PASS

- `~/go/bin/go test -count=1 -race ./...` → all 9 packages ok, 0 failures
  (fresh run, not cached). `go vet` clean. `gofmt -l` empty.
- Test count: **103** top-level tests by `go test -list` (fixer's count
  confirmed; my earlier `grep '^func Test'` count of 104 was a counting
  artifact — one match is not a top-level test function).
- `pqc probe google.com cloudflare.com github.com` (live): all three
  `hybrid-first=X25519 tls=1.3 cert-sig=ECDSA-SHA256
  classification=downgrade-candidate`, hybrid-only failing with
  `remote error: tls: handshake failure`.
- CBOM: successor and schedwell `cbom.json` validate **0 errors** against
  the official CycloneDX 1.7 schema with the full `$ref` store
  (`bom-1.7.schema.json` + `cryptography-defs`/`spdx`/`jsf` from the Dec 1
  validation step 4), via python `jsonschema`.
- `pqc check --baseline <successor scan.json>` on successor:
  `passed (0 added finding(s), none denied)`, exit 0.
- Agility discrimination: `TestAgilityPureSingleFamilyBelow60` and
  `TestAgilityHybridScoresHigherThanPure` pass; `TestRegistryDowngradeRescore`
  and `TestNoLiteralAlgorithmComparisons` pass.

### 8. Scope discipline — PASS

- No gateway/Controller, PKI/issuance, auto-patching, server/SaaS, ML-DSA
  signing, or AI/RAG in v0.1. The only "certificate" hits in non-test code
  are `internal/report/report.go:34,39`, which list reissuing certificates
  under "What it does not do".
- No hardcoded algorithm comparisons in scorer/planner/policy: the
  `algo ==` / `"RSA"` hits in `internal/scanner/code.go` are the scanner's
  detection logic (mapping import/call names to algorithm IDs), not
  scorer/planner/policy matching — `TestNoLiteralAlgorithmComparisons`
  (`internal/plan/plan_test.go:241`) passes, and Family/Status are filled
  by registry lookup in the CLI.
- No secrets: the only `PRIVATE KEY` hit in non-test code is the sanitizer
  in `internal/cbom/cbom.go:156`, which strips key material from evidence.
- Minors m1/m2 fixed: Go 1.26.0 vs spec 1.27 is documented in the README
  (no functional gap — X25519MLKEM768 offered live); the empty
  `testdata/certs/` and `testdata/seeded/` directories are gone from HEAD.
- README residual risks still accurate: Hyperion untested, first-5 CI users
  unconfirmed, RSA-2048 not broken, ML-KEM not a final endpoint, Prince
  gloss labelled as his, diff noisy on line shifts.

## Minor (does not block; judge may weigh it)

### m1 — README residual-risk paragraph slightly overstates OpenSSL coverage

`README.md` (≈line 221): "Verified 2026-12-03 with two independent clients
(a minimal Go stdlib probe and OpenSSL 3.5.4 `s_client`, both through the
same egress proxy): offering only X25519MLKEM768 to google.com,
cloudflare.com, github.com, amazon.com, apple.com, microsoft.com,
wikipedia.org, nginx.org, openai.com and anthropic.com all return a TLS
handshake_failure alert, while the same clients negotiate hybrid-first…"
The natural reading is that both clients ran all 10 hosts. In fact the
OpenSSL client ran only google.com + cloudflare.com (per
DECIDING-TEST-2026-12-03.md, which is precise); the Go probe ran all 10.
Suggested one-line fix: "OpenSSL 3.5.4 on google.com and cloudflare.com;
the Go stdlib probe on all ten hosts." The underlying evidence is sound —
I re-ran the OpenSSL rows on google.com myself — so this is wording
precision, not an evidence gap.

## Counts (my runs)

- Tests: 103 top-level, `go test -count=1 -race ./...` exit 0; `go vet`
  clean; `gofmt -l` empty.
- Fresh clone: builds and runs from HEAD `ced62a3`; `28f032b` confirmed to
  contain 0 files under `cmd/pqc/`.
- Live scans: successor 11 (4 vuln, agility 28), schedwell 5 (0 vuln, 24);
  redteam sec-insecure-random: 6 findings incl. vulnerable.js/ts PRNG-WEAK.
- Probe: 3/3 hosts hybrid-first X25519 / TLS 1.3 / ECDSA-SHA256,
  downgrade-candidate; OpenSSL re-run on google.com: hybrid-only fails
  (alert 40), hybrid-first and hybrid+P-256 succeed.
- CBOM: 0 schema errors (official CycloneDX 1.7, full $ref store) on
  successor + schedwell.
- M1 live: downgraded registry → RSA-2048 `degraded`, version
  `test-downgraded-1`; missing file → exit 1.
- `check`: exit 0 on an unchanged successor baseline.
