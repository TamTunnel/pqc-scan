# Judge gate — pqc-scan v1.2 (Chrome P-256 CA chain check)

**Verdict: SHIP-WITH-FIXES** (must-fix items 1–4 below; the rest are
should-fix/low)

The review fixes mostly hold in `AnalyzeChain` itself, but several do not
survive the trip to the surfaces users read, and the issuer-linkage walk is
greedy in a way cross-signed chains defeat. The JSON verdict is usually
honest; the text/report/CBOM rendering of it is not always. All findings
below were reproduced with throwaway programs in `/tmp/judge12{,b,c}`
(real generated certs, local TLS servers) unless marked code-read.

## Review-fix verification

1. **Presented-root clean / linkage** — partially holds. Unrelated
   self-signed tail no longer cleans; stray P-256 CAs are noted, not
   flagged. But see Judge-2 (greedy cross-sign walk) and Judge-1/3
   (stray note dropped in rendering; stray still counted by stamp/watch).
2. **Expired/incomplete chains** — capture handshake exists and flags an
   expired P-256 intermediate with classification `error` (their test +
   my repro). But see Judge-4 (second-handshake divergence, silent
   capture failure, CBOM omission).
3. **Watch reachability** — README now states the embedded-path limit
   plainly; re-probe hint exists. Hint is partial (Judge-8).
4. **Dirty alternate path** — note is produced by `AnalyzeChain`, then
   dropped by every renderer (Judge-1). Not fixed where it matters.
5. **Truncation** — offenders-first works for P-256 (stamp/watch safe).
   Future-algorithm evidence still truncates away (Judge-5).
6. **BC-less root** — fixed for the verified-path root. BC-less P-256
   *intermediate* on a verified path still verdicts clean (Judge-7;
   unreachable via Go verification, API-contract only).
7. **Wording** — CBOM now carries ChainNote for `p256-ca`; exposure
   denominator fixed to chain verdicts; "330/3 roots" now attributed
   ("By Chrome's own count") but still no citation. Output still asserts
   "Chrome rejects such chains from …" unqualified, including for
   presented-only/private-PKI capture verdicts (Judge-6).
8. **Registry validation** — whitespace source and announced>after now
   refused; genericity limit documented. Holds.
9. **CI-gate cost** — documented in README. Holds.

## Findings, by severity

### Judge-1 [High] `clean` note is dropped by all renderers — silent clean over seen P-256 evidence
`cmd/pqc/main.go:659`, `internal/report/report.go:220`,
`internal/cbom/cbom.go:330` — the `clean` case returns plain `"clean"`,
ignoring `ChainNote`. That discards both the dirty-alternate-path note
(review #4) and the stray-presented-P-256 note (review #1) on every
human surface; only scan.json keeps it. Repro: clean path + alternate
verified path through `CN=P256 Root` → `AnalyzeChain` note names it;
`report.Markdown` and `cbom.Build` contain neither "alternate" nor
"P256 Root". README's "clean is never silent about seen P-256 evidence"
is false for probe text, report, and CBOM. Fix: render the note in the
clean case everywhere (one line each).

### Judge-2 [High] Greedy linked walk: cross-signed intermediate verdict depends on presentation order; false stray claim
`internal/probe/chain.go:196` `linkedChain` takes the *first* presented
cert that verifies each step and never backtracks. Repro: intermediate
`CN=Inter` (RSA key) cross-signed — copy A issued by RSA root, copy B
(same key/subject) issued by `CN=P256 CA`; presented
`[leaf, A, B, P256 CA, root]`:
- capture mode (`trusted=false`): `unverified`, no flag, note claims
  P256 CA is "not on this host's chain" — false, copy B links it.
- `trusted=true`: `clean` with the same false stray note (then dropped
  per Judge-1 → fully silent clean).
- Same certs, B first: `p256-ca`. Order-dependent verdict on identical
  evidence; Chrome's path builder is not bound by presentation order,
  and the feature's own philosophy (presented offender flags despite a
  clean alternate) is violated. In production the verified handshake
  usually rescues this via VerifiedChains + note (dropped, Judge-1);
  capture mode and stores where the dirty issuer isn't trusted do not.
  Fix: walk all issuer-linked paths (bounded DFS over presented certs),
  flag if any linked path contains a P-256 CA; stray = on no linked path.

### Judge-3 [High] Stamp and watch count stray/alternate evidence as exposure — fabricated alert, inconsistent date
`cmd/pqc/main.go:563` `stampCADistrust` and
`internal/watch/watch.go:906` `distrustExposure` scan the whole recorded
`CAChain`, which includes stray presented certs and alternate-path
certs, ignoring `ChainStatus`. Repro via `watch.DecideAlerts`: probe
with `ChainStatus:"clean"` whose only P-256 evidence is a stray cert →
Action `ca-distrust` alert, Detail asserts the host "chain[s] through a
ECDSA-P256 CA" — the exact claim chain.go/README say is false for a
stray. Symmetrically a clean host gets `ca_distrust_after` stamped in
JSON (hidden by Judge-1 rendering). Either evidence must record
on-chain vs stray/alternate, or stamp/exposure must key off the verdict
+ named offenders. As-is the three surfaces (verdict, stamp, watch)
disagree about the same host.

### Judge-4 [Medium] Capture handshake: verdict can come from a different chain than the one that failed; failure is silent; CBOM drops the host
`internal/probe/probe.go:90-102`. Repro with a server alternating
certificates per connection: first handshake fails on an expired RSA
intermediate; capture handshake receives a P-256-intermediate chain →
result flags `p256-ca CN=P256 Inter`, note says only "handshake
verification failed; chain verdict from presented certificates only" —
it does not disclose this is a *second* handshake whose chain may
differ (heterogeneous LB pools make this realistic, not just adversarial).
If the capture handshake itself fails, ChainStatus/ChainNote stay empty
— indistinguishable from pre-v1.2, no "capture failed" marker.
And `internal/cbom/cbom.go:301` skips probes with no negotiated group,
so capture-error hosts — the expired/private-PKI population the feature
was extended for — vanish from the CBOM entirely, contra README
"recorded on the CBOM probe component" (repro: error+p256-ca probe →
CBOM contains neither host nor verdict; report exposure does count it).
Fix: take presented certs from
`tls.CertificateVerificationError.UnverifiedCertificates` on the first
handshake (same chain, no extra handshake, no InsecureSkipVerify at
all); record an explicit unverified/capture-failed note when no certs
are available; emit CBOM component for chain-verdict probes.

### Judge-5 [Medium] Evidence truncation silently defeats future-algorithm watch
`internal/probe/chain.go:315` caps evidence at 16, offenders-first —
but "offender" means P-256 only. Repro: linked chain leaf←I1…I18
(I18 = P-384)←root, all presented → evidence truncated at 16,
P-384 cert not recorded, status unverified with truncation note in
JSON. A future ECDSA-P384 distrust entry then raises no watch alert for
this host, and the re-probe hint doesn't fire (ChainStatus present).
README: "evidence records every CA key algorithm, so a future P-384
distrust would alert the same way" — not for long/junk-padded chains,
which a server controls. Fix: retain at least one cert per distinct
key algorithm in evidence, or record algorithm set separately.

### Judge-6 [Low] Unqualified Chrome-break wording on presented-only/private verdicts; subject injection
Output asserts "Chrome rejects such chains from 2027-03-15" even when
the verdict is presented-only from a failed-verification capture
(private PKI, locally trusted root — out of Chrome's scope per README;
the caveat lives in ChainNote, the headline doesn't carry it).
Separately, CA subject strings are server-controlled and printed raw:
repro CN containing `\n| injected row |\x1b[31mRED` survives into
offender names — newline breaks the report.md table row (mdEscape
escapes only `|`), ANSI escapes reach the terminal via probe text and
watch Detail. CBOM sanitizes; report/probe/watch don't. Also an
empty-subject P-256 CA yields offender name `""` ("p256-ca —  (ECDSA…)")
and two distinct same-subject+same-issuer P-256 CAs merge into one
named offender, contra the offenderNames comment.

### Judge-7 [Low] Key-identity edges (mostly unreachable in production, inconsistent in API)
- Custom-curve copy of P-256 params as verified root: `isP256Key`
  (pointer identity) misses → `clean`, but evidence records
  `ECDSA-P256`, so stamp/watch treat it as exposed. Parsed certs always
  carry the singleton curve, so production-safe; the two definitions of
  "P-256" should still agree (compare params, not pointer).
- BC-less P-256 intermediate on a verified path → clean (root-only
  exemption). Go verification won't produce such a path; contract gap.
- Self-signed P-256 CA cert as leaf, leaf-only verified path → clean,
  no note. Subscriber-key rule as documented; a trust-anchor leaf is
  arguably a CA key — at minimum note it.
- P-256 intermediate without CertSign key usage: walk stops,
  note falsely says presented certs "do not link to the leaf's issuer"
  and the CA is "not on this host's chain" (signature verifies; KU
  blocks). Chrome would reject the path too — verdict defensible,
  wording false.
- Ed448 / ML-DSA / RSA-PSS-SPKI CA keys: Go x509 cannot parse them →
  handshake parse error, not a cert-verify error → no capture, no
  verdict, silent empty ChainStatus. P-224/P-521/Ed25519 evidence
  naming verified correct (ECDSA-P224/P521, Ed25519).

### Judge-8 [Low] Watch hint and provenance polish
`cmd/pqc/run_watch.go:712`: hint suppressed if *any* probe has a
ChainStatus — mixed scans (some hosts captured, some errored without
verdict) get no hint for the unchecked hosts. Registry validation
accepts distrust dates in the past / announced dates in the future
(signed-feed trust makes this low). Local state/scan.json forgery can
suppress or fabricate alerts exactly as for pre-existing alert types —
unchanged threat model (operator's own files), not a regression.

## Attacked and held

- **Chain parsing**: cycles (A↔B cross-issued, P-256 B flags,
  terminates), duplicate subjects disambiguated, expired presented
  intermediate flags, leaf-only → unverified, self-signed leaf not
  flagged, unrelated self-signed tail does not clean, stray same-name
  cert noted not flagged, nil certs in presented/verified tolerated,
  signature-linkage confusion (same subject, wrong key) does not link.
  Huge presented chains: evidence capped at 16 with truncation note;
  TLS handshake size bounds presented count in production.
- **Capture**: cannot produce `clean` (trusted=false caps at
  unverified); classification stays `error`, original verification
  error preserved; non-cert errors (refused/timeout/alert) get no
  retry; no client cert, no app data, no classification input. The
  weakness is divergence/silence (Judge-4), not leakage or upgrading.
- **Watch/feed**: date removed/moved later never alerts; added-algorithm
  distrust alerts; dedup key includes type+version+algorithm (no
  collision with confidence alerts; same-version feed replacement
  refused by feed check 2); provenance enforced at registry load
  (source+announced required, ordering checked); pre-v1.2 scans cannot
  alert and no chain data is invented; 2.0.2 feed installs, signature
  verifies, hash-chains to 2.0.1 (ran `registry update` into a temp
  store). Tampering with signed feed bytes fails signature/hash-chain
  checks (pre-existing machinery, unchanged).
- **Regressions**: `go vet ./...` clean, `gofmt -l cmd internal` clean,
  `go test ./... -count=1` all packages pass,
  `go test -race ./internal/probe/` pass, binary reports 1.2.0.

## Must-fix before ship

1. Judge-1: render ChainNote on clean verdicts (probe text, report,
   CBOM).
2. Judge-2: all-linked-paths walk (or flag any presented P-256 CA that
   is issuer-linked via any presented copy); stray definition to match.
3. Judge-3: stamp/watch exposure keyed to on-chain evidence only —
   no alert/date for stray-only clean hosts.
4. Judge-4: capture from `UnverifiedCertificates` (kills divergence +
   InsecureSkipVerify), explicit note when no chain could be captured,
   CBOM component for capture-error probes.

Judge-5/6 should fix in the same round (small); 7/8 can be documented
residuals.
