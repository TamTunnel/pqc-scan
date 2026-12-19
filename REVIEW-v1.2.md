# Review gate — pqc-scan v1.2 (Chrome P-256 CA chain check)

**Verdict: NOT-READY**

The happy path is correct and well tested: presented/verified P-256 CAs flag
by name, the leaf never offends, the registry date is data with enforced
provenance, the signed 2.0.2 feed verifies and hash-chains to 2.0.1, and the
watch alert logic is sound. But three defects sit in the feature's headline
claims — a `clean` verdict can be issued for a chain that was never seen, the
README's expired/incomplete-chain behaviour does not happen in the production
probe path, and the watch alert cannot fire for the very event it announces
for embedded-registry users. For a tool whose brand is honest claims, those
block. All are small fixes (below).

## Test results (run by reviewer)

- `go vet ./...` — clean. `gofmt -l cmd internal` — clean.
- `go test ./... -count=1` — all 10 test packages pass; 303 top-level tests
  PASS, 0 FAIL (go1.26.0, module go line 1.24).
- Built the binary: `pqc version` → 1.2.0. `pqc registry update
  registry-2.0.2.yaml --store <tmp>` installs cleanly (key fingerprint
  ec5c297783e1f514); feed `algorithms:` section is byte-identical to the
  embedded registry; `previous_hash` equals sha256 of the HEAD (2.0.1)
  embedded `algorithms.yaml`.
- Baseline: re-ran `./pqc scan .` — output is identical to the refreshed
  `baseline.json` (47 findings, registry 2.0.2). The +8 findings are
  import-line detections in the new `chain.go`/`chain_test.go`
  (crypto/ecdsa, crypto/ed25519, crypto/rsa, crypto/elliptic→ECDH); two
  findings merely moved lines in probe.go. Legitimate, not scanner drift.

## Findings, by severity

### 1. [High] `clean` can be issued for a chain that was never seen
`internal/probe/chain.go:113,188-195` — `presentedTerminatesAtRoot` checks
only that the last presented cert has subject == issuer (byte-equal). It does
not check that the presented certs link leaf→…→root (issuer/subject chaining
or signatures), that the last cert is self-*signed* (signature verifies with
its own key), or that it is a CA. A server presenting leaf + any unrelated
self-signed RSA cert (real issuer chain unseen, possibly P-256) gets
`clean`. That breaks the feature's own fail-closed rule ("incomplete chain
never clean", README:455-457) and the README's definition of clean ("a
complete path to a root was seen"). In today's probe this branch is nearly
dead (a successful verified handshake always yields VerifiedChains), which is
exactly why it is dangerous: it is untested against adversarial input and
will be believed by the next caller. Fix: verify linkage + self-signature
(or drop the branch and return `unverified` — simpler and fail-closed).
Same linkage blindness in the other direction: a presented P-256 CA cert
that is not an issuer of anything in the chain (stray/extra cert, expired or
not) flags `p256-ca` with "breaks in Chrome" wording (chain.go:99-102,
cmd/pqc/main.go:650). Fail-closed is defensible for cross-signs; it is not
true that Chrome "may still use" a cert that cannot be on any path. At
minimum the note/wording should distinguish issuer-linked from stray.

### 2. [High] Expired / incomplete chains never reach the chain check in production
`internal/probe/probe.go:72-79,229` — full verification always; on handshake
failure Probe returns `classification: "error"` before `AnalyzeChain` runs.
So the common real cases — expired P-256 intermediate actually in the path,
missing intermediates — produce a probe error and *no chain verdict at all*,
contradicting README:449-450 ("An expired-but-presented intermediate flags
the same way") and the FAQ (README:~675: `unverified` means fix the presented
chain and probe again — in reality that host errors, it does not return
`unverified`). The expired-intermediate unit test
(chain_test.go TestAnalyzeChainExpiredPresentedIntermediate) passes
`verified=nil` directly to AnalyzeChain, a state the probe cannot produce
for that input. Either capture peer certs on verification failure and run
the chain check (bigger change, needs care not to weaken verification
claims), or correct README/FAQ to state plainly: chain verdicts exist only
for hosts whose handshake verifies; broken chains error without a verdict.
Private-PKI hosts are in the same bucket — README says they "cannot be
decided from here"; in fact they are not even recorded.

### 3. [High] Watch ca-distrust alert is unreachable for the headline event (embedded users)
`internal/watch/watch.go:760-785`. The alert needs stored chain evidence
*and* a registry diff that adds/moves the date. Both arrive in the same
release: pre-v1.2 scans have no evidence (correctly cannot alert), and
v1.2 scans under the embedded registry already carry registry 2.0.2 with
the date, so watch sees no diff. The alert only fires for feed-store users
who scan with the v1.2 binary against a pre-2.0.2 registry and then update
the feed, or for *future* distrust entries/date moves. That future-proofing
is genuinely valuable (evidence records every CA key algorithm, so a future
P-384 distrust would alert), but README:472-486 presents watch as treating
*this* date as alertable without stating that, for the default path, the
2027-03-15 exposure is surfaced at scan/probe/report time and watch will
stay silent. Say so in one sentence, or add a first-watch-after-upgrade
path. Also note rescore/watch give the operator no "re-probe needed" hint
for pre-v1.2 scans — the limit lives only in comments and README.

### 4. [Medium] Clean verdict ignores a dirty alternate verified path, silently
`internal/probe/chain.go:85-108` — if any verified path is clean, verdict is
`clean` with empty note, even when another verified path goes through a
P-256 CA (the cross-signed-root shape: clean presented intermediate, root
cross-signed by a P-256 root). This is asymmetric with the presented-offender
rule, which flags and notes the clean alternate. Chrome's path builder may
choose the P-256 path; Go found it, so it is seen evidence, not speculation.
Fix: keep `clean` if desired, but attach a note naming the alternate P-256
path — or flag. Silent clean overclaims. (Related: when a presented offender
exists, offenders are merged from *all* verified paths, including alternates
Chrome may never build — over-naming, chain.go:101.)

### 5. [Medium] Evidence truncation breaks downstream date-stamping and watch exposure
`internal/probe/chain.go:38,200-227` caps recorded evidence at 16 certs
(offenders/status are computed pre-truncation — good), but
`stampCADistrust` (cmd/pqc/main.go:563) and `distrustExposure`
(internal/watch/watch.go:906) read only the truncated `CAChain`. An offender
past position 16 (long or junk-padded presented chain; verified root is
appended last, so it truncates first) yields `p256-ca` with no distrust
date stamped and no watch alert — silently inconsistent surfaces. No test
covers truncation at all. Fix options: always retain offender certs in
evidence, or stamp/expose from status+offenders as a fallback.

### 6. [Medium] `IsCA` requirement can miss a real CA root
`internal/probe/chain.go:147-157` (and stamp/watch mirrors). Offenders must
have BasicConstraints CA:TRUE. A trust-anchor root without the BC extension
(legacy v1/v3 roots exist in OS stores) on a verified path is a CA by
construction, P-256 key or not, and would verdict `clean`. The three Chrome
P-256 roots presumably carry BC, so today's risk is low, but the rule as
coded is "P-256 + BC flag", not "P-256 CA key". Consider: verified-path
members above the leaf count regardless of IsCA; presented-only certs keep
the IsCA requirement. No test for BC-less root.

### 7. [Low] Honest-claims wording in output vs README limits
- Output asserts "breaks in Chrome <date>" unqualified (cmd/pqc/main.go:650,
  report.go:208, cbom.go:323), while the verdict is built on the *system*
  root store, not the Chrome Root Store, and README's private-PKI /
  cross-sign limits never reach the output (ChainNote is empty in the plain
  flagged and clean cases). A locally-trusted private P-256 root installed
  in the OS store flags as a Chrome break. README discloses; output doesn't.
- CBOM omits ChainNote for `p256-ca` (alternate-path caveat) though report
  and probe text include it (cbom.go:318-333).
- README:435 "Roughly 330 subordinate CAs and 3 roots are affected" — no
  source cited in-repo; the 3-roots figure is repeated in chain.go:27.
  Cite the announcement or drop the counts.
- Report exposure denominator counts errored probes ("1 of 2 probed hosts"
  when one never handshook) — pre-existing pattern, now extended.

### 8. [Low] Registry validation gaps (minor, doctrine-consistent otherwise)
`internal/registry/registry.go:783-804` — provenance enforcement is right
and matches the confidence rule; duplicate fields rejected by the parser;
dates must be real YYYY-MM-DD. Not checked: `ca_distrust_announced` after
`ca_distrust_after` (nonsense ordering accepted), whitespace-only source.
Diff materiality is consistent: date material, source/announced rewording
cosmetic (diff.go:162, diff_test.go TestDiffCADistrust). SemanticHash covers
the new fields automatically (JSON of parsed registry). One doctrine note:
the date is registry data (no date literal in code — verified by grep;
2027-03-15 appears only in comments), but the *algorithm identity* is
hardcoded in probe/report/CBOM rendering ("ECDSA P-256", "p256-ca"). That is
inherent to a Chrome-specific check and watch/stamp are generic; a future
non-P256 distrust would alert via watch but not flag at scan time. Worth one
README sentence so nobody assumes full genericity.

### 9. [Low] No Finding emitted for distrust — acceptable, with a named cost
Deliberate and documented (README:479-481): findings are code inventory,
the fix is re-issue not migration. Agreed. Cost to name: `pqc check`/`diff`
CI gates and the agility score ignore a `p256-ca` host entirely, so a gated
pipeline can stay green while a probed host is dated to break. If that is
intended, README's CI section should say the gate does not cover chain
distrust.

## What checked out clean

- Leaf never flagged, incl. P-256 leaf under clean chain; P-224/P-384/
  Ed25519/RSA CAs clean; duplicate-subject CAs disambiguated by issuer;
  non-CA P-256 cert recorded as evidence, not offender (chain_test.go,
  real generated certs throughout — good test hygiene).
- Watch semantics: used/recommended bypass is justified (exposure is in
  probe evidence, not findings — test pins no-finding case); Action severity
  right; provenance is the distrust announcement; dedup key includes alert
  type (watch.go:181-186) so it cannot collide with a same-version
  confidence alert; date moved later/removed never alerts; pre-v1.2 scans
  cannot alert and no chain data is invented; rescore copies probes before
  re-stamping (no stored-result mutation, no shared backing array).
- Mechanical test version shifts (embedded 2.0.1→2.0.2, synthetic feeds +1
  patch): audited run_watch_test.go / rescore_test.go / run_registry_test.go
  diffs filtering out version strings — the only non-version changes are the
  39→47 baseline pins and comments. No test's meaning changed; "newer than
  embedded" relationships preserved.
- Additive model fields with omitempty: pre-v1.2 scan.json round-trips;
  report HTML goes through html/template escaping; markdown cell escaped;
  CBOM evidence sanitized.
- Feed: signed, hash-chained, algorithms identical to embedded; pre-v1.2
  binary refusal at check 4 is documented in README as fail-safe.

## Test gaps worth closing with the fixes

Truncation (>16 certs) end-to-end incl. stamp/watch; presented chain with
unrelated self-signed tail; multiple verified paths one-clean-one-dirty;
BC-less P-256 root on verified path; watch added-algorithm and
removed-algorithm distrust kinds (only "changed" is tested); probe-level
test that an expired-intermediate host errors with no chain verdict (pins
finding 2 whichever way it is resolved).

## Suggested fix order

1. chain.go: drop or properly verify the presented-root clean branch;
   note dirty alternate verified paths. (Findings 1, 4)
2. README/FAQ: correct expired/incomplete-chain and watch-reachability
   claims to match production behaviour — or capture chain on verify
   failure if the claim is to be kept. (Findings 2, 3)
3. Truncation-safe evidence/stamp/exposure. (Finding 5)
4. Remainder as polish.
