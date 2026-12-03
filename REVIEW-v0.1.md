# Review Gate — pqc-scan v0.1 thin slice

**Reviewer:** review gate (read-only; no code edited, no push)
**Build reviewed:** `~/workspace/pqc-scan/`, commit `28f032b` — "pqc-scan v0.1 thin slice", author Gina <gina@local>. No push yet.
**Spec:** `~/workspace/pqc-wedge/ASSESSMENT-v2.md`, especially §2 (CBOM-First + Hybrid Canary Planner, NOT Controller), §3 (scope delta + done-criteria 9–12), §4 (Registry v2, agility, swap runbook), §5 (Go 1.27, go line ≥1.24, Go stdlib only), §8 (v0.1 thin slice scope).
**Ground truth:** `~/workspace/goals/post-quantum-cryptography-migration-scanner/hidden_files/validation-2026-12-01.md`

## Verdict: NOT-READY

**1 blocker, 4 majors, 2 minors.** The blocker is the one item the builder already flagged PARTIAL — done-criterion 10 (probe downgrade on real hosts). It is not met as specified, and my independent probing narrows the cause in a way the builder's investigation did not. Everything else the builder claimed I was able to verify independently, except the three gaps listed as majors.

## What I verified independently (all by my own runs)

| Builder claim | My result |
|---|---|
| 98 top-level tests pass, race clean, vet/gofmt clean | **Confirmed.** `~/go/bin/go test -race ./...` → all 9 packages ok, 0 failures. `go vet` clean, `gofmt -l` empty. 98 `func Test` functions, 126 `=== RUN` lines (subtests). |
| Single static binary, CGO_ENABLED=0 | **Confirmed.** `CGO_ENABLED=0 go build -trimpath` → 12 MB ELF, statically linked, `not a dynamic executable`. |
| Go toolchain 1.26.0, go line 1.24 | **Confirmed, with a doc deviation (see M5).** `go version go1.26.0`; `go.mod` says `go 1.24`. Spec §5 says Go 1.27 toolchain. Functional threshold is the go line (≥1.24), and the probe proves X25519MLKEM768 is offered live, so no functional impact. |
| Seeded recall exact: successor 11, schedwell 5, Python fixtures 12+4, vouchard 12, wishship 2, spendcap 8, headgate 8 (incl. 1 real RSA-2048) | **Confirmed on counts, with a caveat (see M2).** My live scans: successor 11 (agility 28), schedwell 5 (24), vouchard 12 (26), wishship 2 (25), spendcap 8 (37), headgate 8 (62, incl. RSA-2048 at `src/server/github.ts:174`, a real `createSign("RSA-SHA256")` JWT signer — verified in source). Python fixtures: 16 total across `sec-weak-crypto` + `sec-insecure-random` (12+4). No false positives found in these runs. |
| CBOM validates 0 errors on all 6 repos, registry v2.0.0 recorded | **Confirmed, independently.** Validated all 6 `cbom.json` files with python `jsonschema` against the official CycloneDX 1.7 schema, both mode 1 (schema only) and mode 2 (full store with cryptography-defs/SPDX/JSF subschemas from the Dec 1 validation): **0 errors in both modes, all 6 files.** `pqc-scan.registry-version: 2.0.0` present in every CBOM. Builder's own `cbom.Validate` is structural-only with an optional CLI; the independent schema check is what settles it. |
| Probe 10 hosts: all negotiate X25519, TLS 1.3, ECDSA-SHA256 when both offered | **Confirmed.** Ran `pqc probe` on all 10 hosts (google, cloudflare, github, amazon, apple, microsoft, wikipedia, nginx, openai, anthropic): every host `hybrid-first=X25519 tls=1.3 cert-sig=ECDSA-SHA256`, hybrid-only failed with `remote error: tls: handshake failure`, classification `downgrade-candidate`. |
| Agility discriminates: pure ML-KEM single-family 30 (<60) vs hybrid+fallback 81; successor 28, schedwell 24 | **Confirmed.** Unit tests pass. Live synthetic repos: pure ML-KEM repo → **30/100**; hybrid repo (ML-KEM + `tls.X25519MLKEM768` reference) → **43/100**. Successor 28, schedwell 24 reproduced exactly. (The 81 figure is a unit-test value with probe data; no live repo reached it in my runs.) |
| check/diff: new RSA → exit 1, removal-only → exit 0, ML-KEM hybrid intro → exit 0 | **Confirmed live.** Added a realistic `rsa.GenerateKey(rand.Reader, 2048)` file to a successor copy → `check: FAILED — 1 new finding(s)`, exit 1; `diff: +1 added`. Baseline-with-RSA vs clean successor → exit 0. Added `mlkem.GenerateKey768` → `check: passed (1 added finding(s), none denied)`, exit 0. (Note: my first mutation used a malformed file — wrong package name, bare `rsa.GenerateKey` with no call — and correctly produced no finding. The realistic mutation is the valid test.) |
| Registry-downgrade simulation passes with no code change | **Confirmed at code level only (see M1).** `TestRegistryDowngradeRescore` (`internal/plan/plan_test.go:181`) passes: a test registry lowering ML-KEM-768 to `watch`/`medium` moves wave-2 entries to `composite/dual` and keeps wave 1 hybrid, with only registry bytes differing. There is no user-facing way to do this (no `--registry` flag, no `rescore` command — see M1). |
| Board report readable <5 min | **Confirmed in substance.** `board.html` for successor (7,494 bytes) contains "Exposure in one sentence" (4 of 11 quantum-vulnerable, agility 28/100), all five agility components with meanings, top findings, and next wave. A reviewer can state exposure, score, and next wave from it. |
| Zero-secret grep: 1 hit is intentional fake PEM fixture in `cbom_test.go:40` | **Confirmed.** The only `-----BEGIN` / `PRIVATE KEY` hits in Go source are: the fake fixture in `internal/cbom/cbom_test.go:40`, the stripping logic in `internal/cbom/cbom.go:156,379`, and the PEM-type switches in `internal/scanner/cert.go` (which record fingerprints/metadata only). `cbom.Build` refuses to emit output containing key markers (`internal/cbom/cbom.go:379`), and `TestBuildStripsPrivateKeyMaterial` passes. No real key material in any output I generated. |
| README structure + residual risks | **Confirmed, largely.** Problem+solution in layman's terms first, quick start, architecture, FAQs, residual risks. It correctly states: Hyperion untested, first-5 CI users unconfirmed, diff noisy on line shifts, Prince gloss is not USG fact, RSA-2048 NOT broken, ML-KEM is not a final endpoint, hybrid-only handshakes fail, probe etiquette. It never claims "quantum-safe" except in disclaimers (enforced by `internal/report/report_test.go:70`). |

### Coordinator integration fixes — verified, not trusted

1. **CLI Family/Status fill (`cmd/pqc/main.go:203`, doScan).** Verified live: every finding in all 8 of my scans has non-empty `family` and `status`. But there is **no test asserting this** — `TestScanProducesOutputs` only checks the five output files exist, CBOM validates, and board.html has its exposure section (see M3).
2. **WebCrypto misattribution (spendcap `providerKeys.ts:35`).** Verified live: my spendcap scan reports SHA-256 at `providerKeys.ts:35` and AES-256-GCM at `:45` — the digest line is not reported as AES. `TestJSWebCryptoDigestBeforeAESImport` (`internal/scanner/code_test.go:715`) pins this. **Verified.**
3. **Probe proxy-first (`internal/probe/probe.go`, `dial`).** Verified live in this sandbox: a direct dial returns `tls: first record does not look like a TLS handshake` (sandbox middlebox), while proxy-first reaches the real hosts (remote TLS alerts prove end-to-end TLS). But there is **no test pinning proxy-first ordering** — `internal/probe/probe_test.go` contains no proxy test (see M4).

### Scope discipline

- No gateway/Controller, PKI/issuance, auto-patching, server/SaaS, ML-DSA signing, or AI/RAG in v0.1. Grep for `Controller` in README/code: no hits outside the word "Planner". The `.github/workflows/pqc.yml` workflow exists and is included in commit `28f032b` (54 lines; build → scan → check, no probe hosts named).
- No hardcoded `if algo == "ML-KEM"` / `== "RSA"` in scorer/planner/policy non-test code (grep clean; `TestNoLiteralAlgorithmComparisons`, `internal/plan/plan_test.go:241`, enforces this and passes). Scorer/planner/policy compare only registry `Status` / `Family` / `Confidence` / `SwapCost` / `Role` fields. The default deny list in `internal/policy/policy.go:43` (`RSA-*`, `ECDSA-*`, `DH-*`, `Ed25519`, `X25519`) is policy data parsed by the same parser as user files, not matching logic — as the package comment states.
- No hardcoded environment values in non-test code. Only test defaults: `internal/scanner/integration_test.go:18,22` (`/home/hatch/workspace/successor`, `/home/hatch/workspace/schedwell`), overridable by `PQC_SUCCESSOR_DIR` / `PQC_SCHEDWELL_DIR`, skipped when absent.
- Java is absent from the scanner, consistent with the v0.1 staging in ASSESSMENT-v2 §8 (Java deferred to full v1). No Java depth is claimed.
- `pqc scan .` on the repo itself yields 22 findings (test fixtures, registry string literals) — expected self-scan noise, not a defect.

---

## Blocker

### B1 — Done-criterion 10 is not met as specified: no "downgrade" has ever been produced against a real host

**Spec:** ASSESSMENT-v2 §3, done-criterion 10: "`probe` correctly reports both handshakes (hybrid-first and hybrid-only) on 10 known hosts, and classifies a host that picks classical when both are offered as a downgrade finding."

**Evidence from my runs:**
- All 10 real hosts: hybrid-first negotiates X25519; hybrid-only fails with `remote error: tls: handshake failure`; classification is `downgrade-candidate` on all 10. **Zero hosts are classified `downgrade`.**
- The only place the `downgrade` label is exercised is the pure-function table `TestClassify` (`internal/probe/probe_test.go:21`) with synthetic CurveIDs. `TestProbeLocalServers` (`internal/probe/probe_test.go:150`) deliberately has **no live downgrade subtest** — its comment states Go's stdlib server cannot be configured to prefer classical when both are offered (it sorts post-quantum groups first). Its "classical-only server" subtest returns `downgrade-candidate`, not `classical`, because the hybrid-only handshake fails there too.
- The reclassification to `downgrade-candidate` is **honest and correct** as a label — the code comment in `internal/probe/probe.go` (`Classify`) and the README residual-risk section both state it plainly, and the `downgrade-candidate` label correctly refuses to claim what was not proven. The problem is not dishonesty; it is that the headline probe feature, as specified, is unproven on real hosts.

**Cause investigation — incomplete, and my run narrows it further:**
- The builder verified the failure with an independent minimal Go stdlib probe (same failure, not a product bug). That rules out a product bug, but it does not distinguish the two causes the README names: "server policy vs. Go ClientHello composition."
- My independent probe (`/tmp/minprobe3.go`, stdlib only, via the same egress proxy) adds a variant the builder did not run:
  - hybrid-only → `remote error: tls: handshake failure` (google.com, cloudflare.com).
  - **hybrid + P-256 + P-384 (no X25519) → handshake succeeds; server negotiates CurveP256**, not the hybrid group.
  - hybrid + X25519 → X25519. Default Go preferences → X25519.
  - Direct dial (no proxy) hybrid-only → `tls: first record does not look like a TLS handshake` (sandbox middlebox; inconclusive, as expected here).
- What this proves: the server **accepts a ClientHello containing the hybrid group** and actively prefers a classical group over it. The failure is triggered by the **single-group offer**, not by the hybrid group itself and not by the proxy. What it does **not** prove: whether a hybrid-only offer from a non-Go client (OpenSSL 3.5 `s_client -groups X25519MLKEM768`, BoringSSL, a browser) would succeed — i.e. whether the trigger is Go's ClientHello composition or a server policy requiring at least one classical group. That is the experiment that decides it, and it has not been run.
- It also leaves the Sulat Dec 3 claim unresolved: all 8 signatories "negotiated the hybrid X25519MLKEM768 key exchange" when offered only hybrid. Either Sulat's client differed in a material way (unknown from the report) or the product's Go-only offer is the variable. The README does not mention this contradiction.

**What the fixer must do (all of it, before judge):**
1. Run the discriminating test: a hybrid-only handshake from a **non-Go client** (OpenSSL 3.5 with ML-KEM support, or equivalent) through the same egress proxy against at least google.com and cloudflare.com. Record the outcome. If it succeeds, the cause is Go's ClientHello and the probe needs a different ClientHello composition; if it fails identically, the cause is server policy.
2. Either (a) make the probe prove a downgrade live — e.g. add the hybrid+P-256 offering variant my run shows works, and classify "server picks a classical group when the hybrid group was offered" as `downgrade`, recording both offerings in the result — or (b) amend done-criterion 10, the README, and the board report to state explicitly that `downgrade-candidate` is the ceiling on real hosts and why, and that `downgrade` is proven only in unit tests. Do not ship a criterion that the shipped binary cannot satisfy.
3. Add a regression test pinning the chosen classification: a local server that mimics the single-group rejection (hybrid-only → handshake failure, hybrid+P-256 → P-256) and asserts the resulting classification, plus a golden-file probe result for at least one real host re-run in CI where network allows.

---

## Majors

### M1 — Registry is embedded, not user-swappable: criterion 11 passes only in-process

**Evidence:** `internal/registry/registry.go:33` — `//go:embed algorithms.yaml`; `Load()` reads the embedded file. There is no `--registry` flag in `cmd/pqc/main.go`, no `rescore` command, and no `registry update` command (those are v1.1 per spec, correctly absent). `TestRegistryDowngradeRescore` passes a test registry via `LoadFromBytes` directly into `plan.Build` — it proves the scorer/planner read the registry, not that a user can swap one.
**Conflict:** ASSESSMENT-v2 §4 step 2 says "a manual registry file swap (v1) loads the new registry", and the README FAQ says "a new algorithm… is a registry edit plus a test — no scorer/planner/policy code change." As shipped, a registry edit requires editing source and rebuilding; there is no documented operator path.
**Fix:** add `--registry <file>` to `scan`/`report` (embedded registry remains the default), document the rebuild path as the fallback, and add a CLI-level regression test: run `scan` with a downgraded registry file and assert the plan re-ranks (composite/dual up, pure ML-DSA down) with no code change.

### M2 — `Math.random` is deliberately unflagged in JS/TS: a real weak-PRNG use is invisible

**Evidence:** `internal/scanner/code.go:1455` — "Deliberately NOT flagged: Math.random (too noisy in JS…)"; `TestTrapMathRandom` (`internal/scanner/code_test.go:755`) pins the non-flagging. The redteam fixtures `testdata/sec-insecure-random/vulnerable.js` and `vulnerable.ts` both use `Math.random()` for a session token and produce **zero** findings. Only `vulnerable.py` (`random`) is flagged as PRNG-WEAK.
**Why it matters:** JS/TS detection depth is the wedge's differentiator (Dec 1 validation step 3). The builder's "exact recall" claim is measured against a ground truth that excludes this case, so the claim is circular for JS/TS weak randomness. The tradeoff is real — schedwell's test helper uses `Math.random()` for a fake email — but the current choice silently drops the security-relevant case too.
**Fix:** either flag `Math.random()` at low confidence when used in a token/session context, or disclose the limitation explicitly in the README residual risks ("`Math.random()` in JS/TS is not flagged; check token generation manually"). Add a regression test covering both the token case and the fake-email trap.

### M3 — No regression test for coordinator fix (1): Family/Status fill

**Evidence:** `TestScanProducesOutputs` (`cmd/pqc/main_test.go:62`) checks the five output files exist, CBOM validates, and board.html contains its exposure section — it never asserts `Family`/`Status` are filled on `scan.json` findings. The fix works live (all findings in my 8 scans are filled), so this is a pinning gap, not a behaviour failure.
**Fix:** extend `TestScanProducesOutputs` (or add `TestScanFillsRegistryFields`) to assert every finding in `scan.json` has non-empty `Family` and `Status`, and that the quantum-vulnerable count in stdout matches the findings.

### M4 — No regression test for coordinator fix (3): proxy-first dial

**Evidence:** `internal/probe/probe_test.go` contains no proxy test. Live evidence in this sandbox proves the ordering matters (direct dial → non-TLS first record from the middlebox; proxy-first → real host TLS alert), but nothing pins it.
**Fix:** add a test with a local HTTP CONNECT proxy (`httptest`) asserting the probe uses the proxy first when `HTTPS_PROXY` is set, and falls back to direct dial when the proxy dial fails.

---

## Minors

### m1 — Toolchain is Go 1.26.0, spec §5 says Go 1.27
`go.mod` go line 1.24 meets the functional threshold; X25519MLKEM768 is offered live. Align the doc (or the toolchain) — no functional impact, do not block on it.

### m2 — Empty `testdata/certs/` and `testdata/seeded/` directories are committed
Both are empty; seeded fixtures live in code via `writeSeed`. Remove the empty directories or populate them so a reader does not expect fixture files that do not exist.

---

## Counts (my runs)

- Tests: 98 top-level, 126 subtests, all passing; `go test -race ./...` exit 0; `go vet` clean; `gofmt -l` empty.
- Live scans: successor 11, schedwell 5, vouchard 12, wishship 2, spendcap 8, headgate 8, Python fixtures 16, pqc-scan self-scan 22.
- CBOM: 0 schema errors (official CycloneDX 1.7, both validation modes) on all 6 repos.
- Probe: 10/10 hosts hybrid-first X25519 / TLS 1.3 / ECDSA-SHA256; 10/10 hybrid-only handshake failure; 10/10 `downgrade-candidate`, 0/10 `downgrade`.
- check/diff: verified live (RSA add → exit 1; removal → exit 0; ML-KEM intro → exit 0).
- Agility (live): pure ML-KEM 30/100, hybrid 43/100, successor 28/100, schedwell 24/100.
