# Adversarial Judge Gate — pqc-scan v0.1 thin slice

**Judge:** adversarial judge gate (read-only; no code edited, no push)
**Build judged:** `~/workspace/pqc-scan/`, commit `ced62a3` — "Fix review v0.1 findings: B1, M1-M4, minors". Tree clean except `REVIEW-v0.1-r2.md` untracked (see m8).
**Spec:** `~/workspace/pqc-wedge/ASSESSMENT-v2.md` (criterion 10 as amended 2026-12-03)
**Prior gates:** `REVIEW-v0.1.md` (NOT-READY), `REVIEW-v0.1-r2.md` (READY, 1 minor)
**Date:** 2026-12-03. All findings below are from my own live runs, not from reading the builder's claims.

## Verdict: NOT-SHIP

**0 Critical, 10 Major, 8 Minor.** No Critical: the tool itself is not
unsafe — the probe does full certificate verification, no private key
material leaks into any output, the registry parser is strict, and there
is no RCE or insecure-default I found. But the Majors go to the product's
core promise — *find the crypto, gate the PR* — and they are
independently reproducible: real RSA is invisible in four different ways
(M1, M2, M3, M4), and the CI gate is defeatable in two more (M5, M6).
A security scanner that reports "0 findings" and "check: passed" while
RSA-2048 sits in the tree is worse than no scanner, because it
manufactures assurance. Fix the Majors, re-run review + judge.

## What I verified as sound (adversarially, not by trust)

- **Probe honesty — PASS.** Re-ran `pqc probe google.com cloudflare.com
  github.com` live: all three `hybrid-first=X25519 tls=1.3
  cert-sig=ECDSA-SHA256 classification=downgrade-candidate`, hybrid-only
  failing with `remote error: tls: handshake failure`. The
  `downgrade-candidate` ceiling is honest and the DECIDING-TEST evidence
  is accurate for the rows it claims. Criterion 10 amendment in
  ASSESSMENT-v2.md (line 102) is dated, preserves the original text, and
  states the ceiling.
- **No key material in outputs — PASS.** Generated a real 2048-bit RSA
  key + self-signed cert, scanned, grepped all five outputs for
  `PRIVATE KEY` and `MII`: zero hits. Evidence is fingerprint-only
  (`internal/scanner/cert.go`).
- **Registry parser is strict — PASS.** Malformed registry (unknown
  top-level key) and duplicate algorithm id both hard-fail, exit 1, no
  silent fallback.
- **Fresh clone builds — PASS.** Cloned HEAD to a fresh dir: `cmd/pqc/`
  present, `CGO_ENABLED=0 go build` produces a statically linked ELF,
  `pqc version` prints 0.1.0. The 28f032b `.gitignore` defect is fixed.
- **Suite green — PASS.** `go test -count=1 ./...`: all 9 packages ok.
- **No scorer/planner/policy hardcoding — PASS.** Grep for literal
  algorithm comparisons in `internal/score|plan|policy` non-test code
  returns only a comment. Mosca uses only the 2030/2035 IR 8547
  deadlines — no predicted CRQC date anywhere. The planner's KEX target
  is always the hybrid candidate (`hybridTarget`, `internal/plan/
  plan.go`); no pure-ML-KEM KEX recommendation exists.
- **No scope creep — PASS.** No gateway/Controller, PKI, auto-patching,
  server/SaaS, ML-DSA signing, or AI/RAG.

---

## Majors

### M1 — `vendor/` (and `node_modules/`, `dist/`) are skipped entirely: RSA in vendored code is invisible, silently

**File:** `internal/scanner/scanner.go` — `skipDirs` (vendor, node_modules, dist, .git…)

**Reproduction:**
```sh
mkdir -p /tmp/judge/iso-vendor/vendor/example
# vendor/example/crypto.go: package example; import crypto/rsa; rsa.GenerateKey(rand.Reader, 2048)
./pqc scan /tmp/judge/iso-vendor --out /tmp/judge/iso-vendor-out
# → "pqc scan: 0 findings (0 quantum-vulnerable), 0 probes, agility 50/100"
./pqc check --baseline base-empty.json /tmp/judge/iso-vendor
# → "pqc check: passed (0 added finding(s), none denied)", exit 0
```

Vendored code is real code in the repo — Go projects vendor
dependencies precisely so the build does not need the network, and
vendored crypto libraries are a genuine migration surface. The scanner
reports **0 findings** and the gate **passes** with no warning that
whole directories were skipped. `node_modules/` is the same hole for
JS. A repo that vendors its RSA use gets a clean bill of health.

**Fix:** scan `vendor/` and `node_modules/` (at least for crypto
detection), or — minimum — emit a loud warning listing skipped
directories and their file counts in scan output and the board report,
and count skipped dirs in the agility "unknown" reasoning. Never report
0 findings without stating what was not looked at.

### M2 — Python detection misses the most idiomatic forms: `from`-imports, aliases, variable hash names, `getattr`

**File:** `internal/scanner/code.go` — `scanPythonFile`; regexes
`pyHashCall`, `pyHashNew`, `pyCipherNew` all require a literal
`hashlib.` / `Crypto.Cipher.` prefix on the same line.

**Reproduction** (`/tmp/judge/evade/py/a.py`, all in one file, scanned
with the built binary — **0 Python findings**):
```python
from hashlib import md5
import hashlib as h
algo = "md5"
h.md5(b"x")            # aliased module — missed
md5(b"x")              # from-import — missed
hashlib.new(algo)      # variable algorithm name — missed
getattr(hashlib, "md5")(b"x")  # dynamic lookup — missed
from Crypto.Cipher import AES as A
A.new(b"k"*16, A.MODE_CBC)     # aliased cipher — missed
```

Every one of these is ordinary Python. `from hashlib import md5` and
`import hashlib as h` are arguably the *most common* spellings in real
code. The JS scanner has the same shape of hole (see m6). The Dec 1
validation's "exact recall" claim is measured against fixtures written
in the scanner's own dialect; against idiomatic Python it is not exact.

**Fix:** resolve `from X import Y` / `import X as Y` bindings the way
the scanner already does for `Crypto.Cipher` (it has the machinery —
`cipherNames`/`pubkeyNames` — but only for two modules), and track
`hashlib` aliases. At minimum, flag `hashlib.new(<variable>)` as an
unknown-hash finding and document the `getattr` blind spot in README
residual risks.

### M3 — OpenSSH private keys are skipped: the `~/.ssh/id_rsa` the personal scan exists to find is invisible

**File:** `internal/scanner/cert.go` — `scanCertFile`: `"ENCRYPTED
PRIVATE KEY"` and `"OPENSSH PRIVATE KEY"` are "skipped, not guessed".

**Reproduction:**
```sh
ssh-keygen -t rsa -b 2048 -f /tmp/judge/keytest/ssh_id_rsa -N ""
./pqc scan /tmp/judge/keytest --out /tmp/judge/keytest-out2
# findings: RSA-2048 cert.pem, RSA-2048 id_rsa.pem (PKCS#1) — ssh_id_rsa ABSENT
```

`ssh-keygen` has produced OpenSSH-format keys by default since 2014;
every `~/.ssh/id_rsa` on a modern machine is `-----BEGIN OPENSSH
PRIVATE KEY-----`. Wedge B — the `--personal` flag, "scan your own
machine" — exists in large part to find exactly these keys, and the
tool silently reports none. The skip is honest in code (it says so),
but the user-facing result is a false clean: the most common private
key format on disk is unreported, with no warning.

**Fix:** parse OpenSSH private keys (the format is documented and
parseable — unencrypted OpenSSH keys are PEM-armored with a known
binary layout; at minimum detect the block type and emit a finding
"OpenSSH private key, algorithm unknown — manual review" with
fingerprint-only evidence, the way the scanner already does for
unparseable certs). If parsing is genuinely deferred, the scan output
must warn "N OpenSSH/encrypted key files skipped unparsed" — never
silence.

### M4 — Non-standard RSA key sizes bypass the CI gate: `UNKNOWN-rsa` is not denied

**Files:** `internal/scanner/code.go` — `rsaID()` returns `""` for any
size other than 1024/2048/3072/4096, emitting `UNKNOWN-rsa`;
`internal/policy/policy.go` — `denied()`: deny patterns are `RSA-*`
etc., which do not match `UNKNOWN-rsa`.

**Reproduction:**
```go
// c.go: _, _ = rsa.GenerateKey(rand.Reader, 8192)
./pqc check --baseline base-empty.json /tmp/judge/iso-unknown
# → "pqc check: passed (1 added finding(s), none denied)", exit 0
```
Same for a certificate with a non-standard RSA key size (`cert.go`
`certSig`/`privKeyAlg` emit `UNKNOWN-rsa`).

8192-bit RSA is still RSA — still quantum-vulnerable, still what the
gate exists to catch. Any key size the scanner does not have a
canonical name for becomes gate-invisible, and the scanner *knows* it
is RSA (the evidence string says `rsa.GenerateKey`) while the policy
sees only the `UNKNOWN-` prefix. The same hole applies to
`UNKNOWN-dsa`, `UNKNOWN-ecdsa`, `UNKNOWN-sha224`, and every other
`UNKNOWN-*` id: none match any deny pattern.

**Fix:** deny `UNKNOWN-*` (or at least `UNKNOWN-rsa`, `UNKNOWN-dsa`,
`UNKNOWN-ecdsa`) in the default policy, or — better — make `denied()`
fail closed on any finding whose evidence/library names a denied
family. The inventory is honest (the finding exists); the gate must
not be blind to the scanner's own uncertainty. Add a regression test:
8192-bit RSA must fail `check`.

### M5 — Baseline tampering defeats `pqc check`: a PR can add RSA and whitelist it in the same commit

**Files:** `internal/policy/policy.go` — `Check()` trusts the baseline
file unconditionally; `.github/workflows/pqc.yml` — reads
`baseline.json` from the PR's own checkout.

**Reproduction:**
```sh
./pqc scan /tmp/judge/evade/go --out /tmp/judge/go-out
cp /tmp/judge/go-out/scan.json bypass/base-tampered.json   # attacker adds RSA to the baseline
./pqc check --baseline bypass/base-tampered.json /tmp/judge/evade/go
# → "pqc check: passed (0 added finding(s), none denied)", exit 0
```

The workflow as shipped does `actions/checkout@v4` (the PR head) and
then `pqc check --baseline baseline.json .`. Any PR author can add a
new RSA use *and* add its finding to `baseline.json` in the same PR,
and the gate passes. There is no mechanism to compare against the
base branch's baseline, no signature, no warning that the baseline
changed in the PR. This is the standard baseline-trust problem, but
here it is the *only* enforcement mechanism, and the workflow's own
comments present `baseline.json` as a file to commit — i.e. as
attacker-writable by design.

**Fix:** the workflow must fetch the baseline from the base branch
(e.g. `git show origin/main:baseline.json`) and fail if the PR
modifies `baseline.json` without a separate review path; document that
a baseline committed in the same PR as new crypto is not a gate.
Minimum: `pqc check` should warn loudly when the baseline file itself
is inside the scanned root and was modified, or accept a
`--baseline-ref` / `--baseline-from-git` option. Add a test proving a
tampered baseline is detected or at least warned about.

### M6 — Registry status overrides the deny list: a `--registry` file can silently neuter the gate

**File:** `internal/policy/policy.go` — `denied()`: a pattern match
returns `true` only if `Status == "" || Status ==
"quantum-vulnerable"`; any other status returns `false`.

**Reproduction:**
```sh
# reg-approved.yaml: embedded registry with RSA-2048 status changed to "approved"
./pqc check --baseline base-empty.json --registry /tmp/judge/reg-approved.yaml /tmp/judge/evade/go
# → "pqc check: passed (3 added finding(s), none denied)", exit 0
```

The `--registry` flag was added in fix round 1 precisely so a team
can re-rank after a weakness (M1). That same flag lets a registry edit
reclassify a denied algorithm as `approved`/`sound` and the gate goes
quiet — with no warning that the deny list is now inert for that
algorithm. The failure mode is silent and exactly backwards: the
feature built for "a family weakened" also enables "a family
whitewashed". (In the shipped workflow this needs a workflow edit to
exploit, since the workflow does not pass `--registry` — but the
documented re-rank workflow does, and any team that adopts it loses
enforcement for every algorithm whose status they touch.)

**Fix:** the deny list must be authoritative over registry status for
gate decisions, or `check` must warn (and ideally fail) when a finding
matches a deny pattern but is excused by registry status. At minimum:
print `WARNING: <id> matches deny pattern but registry status <s>
excuses it` and exit non-zero with a `--allow-status-override` flag
required to proceed. Add a regression test for the RSA-approved
registry.

### M7 — Replacement candidates are never validated: the plan recommends migrating to a nonexistent algorithm

**File:** `internal/registry/registry.go` — `validateEntry()` checks
id/family/status/confidence/swap_cost/role, but never checks that
`replacement_candidates[].id` exists in the registry.

**Reproduction:**
```yaml
# reg-bogus.yaml: RSA-2048 replacement_candidates gains
#   - {id: BOGUS-999, family: hybrid, note: "typo"}
./pqc scan /tmp/judge/evade/go/e.go --registry /tmp/judge/reg-bogus.yaml --out /tmp/judge/bogus-out
# plan wave 1: "migrate KEX to BOGUS-999 (hybrid)"
```

The planner trusts the candidate's *declared* family (`hybrid`) from
the replacement list, not a registry lookup — `hybridTarget()` in
`internal/plan/plan.go` checks `c.Family == "hybrid"` on the candidate
struct. A typo in the registry (the single source of truth, edited by
humans) produces a migration plan telling an engineer to deploy an
algorithm that does not exist, and nothing anywhere flags it. The
registry parser is strict about syntax and silent about semantics.

**Fix:** at load time, reject (or loudly warn on) replacement
candidate ids with no registry entry, and candidates whose declared
family disagrees with the entry's family. Add a regression test with
the bogus candidate.

### M8 — Agility is gameable: adding a HIGH-risk RSA finding *raises* the agility score from 30 to 63

**File:** `internal/score/score.go` — `fallbackPresence()` gives full
20/20 when a role has both a classical and a non-classical finding;
`familyConcentration()` rewards merely splitting findings across
families.

**Reproduction:**
```sh
# pure ML-KEM repo:  1 finding (ML-KEM-768)            → agility 30/100
# game repo:         ML-KEM-768 + RSA-2048 + SHA-256   → agility 63/100
#   Mosca on the game repo: RSA-2048 = high risk
```
```text
agility: 63 family_concentration 13/25; hybrid_coverage 0/25;
fallback_presence 20/20: "a classical fallback is present alongside
non-classical algorithms in the same role"; swap_path 20/20; vendor_hsm_lock 10/10
```

The RSA-2048 finding *is* the classical fallback earning the 20
points, and splitting KEX 50/50 across families earns 13 more. The
score rewards the presence of the vulnerable algorithm it exists to
flag: a repo that *adds* quantum-vulnerable crypto to a pure-ML-KEM
repo more than doubles its agility score while its Mosca risk goes
from low to high. The board report does print "1 of 3 findings use
quantum-vulnerable cryptography" next to the big `63/100`, but the
number is what gets quoted in a meeting — and 63 reads as "doing
fine". The spec's own discrimination test (pure ML-KEM < 60) is
satisfied, but the inverse — "exposed repos must not score high" —
was never tested.

**Fix:** fallback credit must require the fallback to be *in addition
to* a migrated primary, not the vulnerable finding itself — e.g. no
fallback credit while any finding in that role is quantum-vulnerable,
or cap agility at the worst Mosca risk (any high-risk finding caps
total agility at, say, 40). Add a regression test: the game repo above
must score below the pure-ML-KEM repo, or at least below 60. At
minimum, the board report must lead with the Mosca risk, not the
agility number, when any finding is high-risk.

### M9 — `pqc report --cbom` accepts a CBOM file and silently regenerates empty reports, exit 0

**File:** `cmd/pqc/main.go` — `runReport()`: unmarshals the input
into `model.ScanResult`; unknown JSON fields are ignored, so a
CycloneDX `cbom.json` unmarshals cleanly with `Findings == nil`.

**Reproduction:**
```sh
./pqc report --cbom /tmp/judge/go-out/cbom.json --out /tmp/judge/report-footgun
# → "pqc report: regenerated cbom.json, report.md, report.html, board.html", exit 0
# /tmp/judge/report-footgun/scan.json now contains 0 findings
```

The flag is *named* `--cbom` and the usage text says `--cbom
<scan.json>` — a user following the flag name naturally passes the
CBOM. The tool then overwrites the output directory (including
`scan.json`, if the out dir is the original one) with an empty result
and reports success. Silent data destruction behind a success exit
code.

**Fix:** validate the input: require `Findings` non-nil (or a
recognisable scan-result marker) and fail with a clear error
("this looks like a CycloneDX CBOM, not a scan.json — pass the
scan.json") when it is a CBOM. Rename the flag to `--scan` (the alias
already exists) and deprecate `--cbom`.

### M10 — The shipped CI workflow cannot pass from a fresh clone: `baseline.json` does not exist

**Files:** `.github/workflows/pqc.yml` (runs `pqc check --baseline
baseline.json .`); repo root — no `baseline.json` committed.

**Reproduction:**
```sh
git clone ~/workspace/pqc-scan /tmp/judge-clone
cd /tmp/judge-clone && ./pqc check --baseline baseline.json .
# → "pqc check: policy: read baseline baseline.json: open baseline.json: no such file or directory", exit 1
```

The headline CI feature fails closed — loudly, so it is not a silent
hole — but it fails on day one for every adopter. The workflow header
documents the adoption step ("generate it once… and commit
baseline.json"), yet the workflow and its required input are out of
sync in the same commit: the workflow is shippable, its input is not.
Combined with M5, the likely real-world outcome is worse than a red
build: an adopter who cannot make the gate pass deletes the check
step.

**Fix:** commit a generated `baseline.json` for this repo alongside
the workflow (dogfood it), or make the workflow bootstrap it on first
run (`if [ ! -f baseline.json ]; then ./pqc scan …; cp …; fi` with a
clear "baseline created, review and commit it" message), and make
`pqc check` print a helpful error ("baseline not found — generate one
with: …") instead of a raw open error.

---

## Minors

### m1 — README round-2 minor is still open: OpenSSL coverage overstated

`README.md` residual risks ("TLS probe…"): "Verified 2026-12-03 with
two independent clients (a minimal Go stdlib probe and OpenSSL 3.5.4
`s_client`, both through the same egress proxy): offering only
X25519MLKEM768 to google.com, cloudflare.com, github.com, amazon.com,
apple.com, microsoft.com, wikipedia.org, nginx.org, openai.com and
anthropic.com all return a TLS handshake_failure alert…". The natural
reading is that both clients ran all 10 hosts. In fact OpenSSL ran
only google.com + cloudflare.com (per
`internal/probe/DECIDING-TEST-2026-12-03.md`, which is precise); the
Go probe ran all 10. Round 2 flagged this and it was not fixed.
One-line fix as round 2 suggested.

### m2 — `pqc check` FAILED message lists non-denied findings as "violating the policy"

`cmd/pqc/main.go` `runCheck`: on failure it prints `"FAILED — %d new
finding(s) violate the policy"` with `len(added)` and lists *all*
added findings — including ones that are not denied. Observed: a run
failing on two RSA-2048 findings listed three "violations", the third
being `UNKNOWN-rsa`, which in isolation passes the check (M4). The
message overstates the failure and misdirects the fix.

**Fix:** list only denied findings in the failure message; report
added-but-allowed findings separately.

### m3 — Probe offers TLS 1.0 and labels TLS ≤ 1.2 as "tls12"

`internal/probe/probe.go`: `MinVersion: tls.VersionTLS10`, and
`Classify()` returns `"tls12"` for any version below TLS 1.3 — so a
TLS 1.0 or 1.1 host is reported as `tls12`. A scanner probing for
crypto hygiene should not offer TLS 1.0/1.1 in its own ClientHello,
and the label is wrong for the versions it claims to cover.

**Fix:** `MinVersion: tls.VersionTLS12`; map 1.0/1.1 to their own
classification (e.g. `tls-legacy`) or at least to `"tls12"` only for
1.2.

### m4 — Empty scans emit `"findings": null`, and files over 5 MiB are silently skipped

`internal/scanner/scanner.go` — `readCapped()` errors above 5 MiB and
the caller skips the file with no record; `model.ScanResult.Findings`
is nil (not `[]`) when empty. Verified: a 6.9 MiB Go file containing
`rsa.GenerateKey(rand.Reader, 2048)` produces 0 findings, and its
scan.json has `"findings": null`. A minified/bundled JS file or a
generated Go file over the cap is a silent miss, and `null` breaks
downstream consumers expecting an array (the CBOM builder tolerates
it; a strict consumer may not).

**Fix:** initialise `Findings` to `[]`, and record skipped
oversized/unreadable files in the scan result (count + paths) so a
0-finding report is distinguishable from a 0-file report.

### m5 — `pqc scan` default `--out` is the scanned directory: it pollutes the repo it scans

`cmd/pqc/main.go` — `--out` defaults to `"."`. `pqc scan .` writes
`scan.json`, `cbom.json`, `report.md`, `report.html`, `board.html`
into the repository root (verified live). Those files then sit in the
tree a developer commits, and a later `pqc check` baseline can
accidentally include them. The CI workflow does exactly this.

**Fix:** default `--out` to `./pqc-out` (or refuse to write into the
scan root without an explicit flag).

### m6 — JS detection: dynamic property access missed, variable JWT algorithm misclassified

`internal/scanner/code.go` — `scanJSFile`: `crypto['createHash']
('md5')` produces no finding (all JS regexes require the dotted
`createHash(` form), and `jwt.sign(…, {algorithm: alg})` with
`alg = "RS256"` is reported as **HMAC-SHA256** (confidence 0.5) —
the wrong algorithm, not just a missing one. Same family of hole as
M2, JS dialect.

**Fix:** normalise bracket access in the JS line scan
(`['x']`/`["x"]` → `.x`) before matching, and emit `UNKNOWN-jwt`
instead of defaulting to HS256 when the algorithm is a variable.

### m7 — README solution bullet still presents the downgrade finding as the probe's output

`README.md` "The solution" bullet: "flags a host that negotiates
hybrid when it is the only option but picks classical when both are
offered. That is a *downgrade finding*, not a pass." In practice the
probe's ceiling on real hosts is `downgrade-candidate` (B1 route (b),
accepted) — a `downgrade` has never been produced against a real host.
The FAQ and residual risks correct this; the solution bullet, the
first thing a reader sees, does not. Also, the stray sentence "The
scanner finds signature uses; it does not migrate them." sits under
the toolchain residual-risk paragraph where it does not belong.

**Fix:** reword the bullet to the candidate ceiling; move the stray
sentence to the FAQ.

### m8 — Gate file not committed

`REVIEW-v0.1-r2.md` is untracked (`git status` shows `??`). The
round-2 report is not in the commit it reviews. Either commit gate
reports with the build or gitignore them deliberately — an untracked
review file in a shipped tree is sloppy either way.

---

## Method note (evasion matrix)

| Attempt | Result |
|---|---|
| RSA in `vendor/` | **missed** (M1) |
| RSA-equivalent MD5 in `node_modules/` | **missed** (M1) |
| Python `from hashlib import md5` | **missed** (M2) |
| Python `import hashlib as h; h.md5()` | **missed** (M2) |
| Python `hashlib.new(variable)` | **missed** (M2) |
| Python `getattr(hashlib, "md5")()` | **missed** (M2) |
| Python `from Crypto.Cipher import AES as A` | **missed** (M2) |
| JS `crypto['createHash']('md5')` | **missed** (m6) |
| JS `jwt.sign` with variable `RS256` | misclassified HMAC-SHA256 (m6) |
| JS `Math.random()` token on one line | flagged PRNG-WEAK 0.6 (correct) |
| Go dot-import `crypto/rsa` | caught, import-only 0.5 |
| Go aliased import `r "crypto/rsa"` | caught 0.9 |
| Go `rsa.GenerateKey` with variable size | caught, defaults RSA-2048 0.6 |
| Go RSA 8192 | found as `UNKNOWN-rsa`, **gate passes** (M4) |
| OpenSSH RSA private key | **missed** (M3) |
| PKCS#1 PEM RSA key / X.509 cert | caught, fingerprint-only (sound) |
| File > 5 MiB with RSA | **missed**, silently (m4) |
| Baseline tampering | **gate passes** (M5) |
| Registry downgrading RSA to approved | **gate passes** (M6) |
| Bogus hybrid replacement `BOGUS-999` | plan recommends it (M7) |
| `pqc report --cbom cbom.json` | silently regenerates empty reports, exit 0 (M9) |
| Missing `baseline.json` in workflow | check exits 1, CI red on day one (M10) |
| Agility: pure ML-KEM vs +RSA | 30 → 63, perverse (M8) |
| Probe google/cloudflare/github live | downgrade-candidate ×3, reproduced (sound) |
| Fresh-clone build | static ELF, version works (sound) |
| Malformed / duplicate-id registry | hard error, exit 1 (sound) |

## Counts

- Tests re-run by the judge: `go test -count=1 ./...` — all 9 packages ok.
- Live probes: 3/3 hosts downgrade-candidate (google, cloudflare, github).
- Live scans: evasion fixtures 5 findings (2 quantum-vulnerable) where
  at least 9 crypto uses were present; vendor-only 0 findings; OpenSSH
  key 0 findings; >5 MiB file 0 findings.
- Live gate checks: UNKNOWN-rsa-only exit 0; vendor-only exit 0;
  tampered baseline exit 0; RSA-approved registry exit 0; bogus
  registry produces `BOGUS-999` plan.
