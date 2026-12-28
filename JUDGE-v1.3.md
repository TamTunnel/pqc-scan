# JUDGE v1.3 — Windows Feb 23, 2027 P-256 root distrust date

**Verdict: SHIP-WITH-FIXES** (no Critical; 3 Major, 4 Minor — Majors 1–2
violate the approved root-only semantics and must fix before ship)

Scope judged: uncommitted working tree on main (HEAD 71ddb9e v1.2),
23 modified files + `DEMO-v1.3.md`, `REVIEW-v1.3.md`,
`registry-2.0.3.yaml(.sig)`. No source edited, nothing
committed/pushed. Maintainer key never read/copied/printed.
Repros ran against a binary built from the tree (`/tmp/pqc13`),
crafted `scan.json` fixtures through the real `rescore`/`watch`/
`report` CLI paths, and synthetic-certificate tests in a scratch
copy of the repo (`/tmp/judge13`, production `AnalyzeChain`).

## Evidence (independently run)

- `~/go/bin/go test -count=1 ./...` — all packages pass.
  `go vet ./...` clean, `gofmt -l cmd internal` empty.
- Feed: `registry-2.0.3.yaml` sha256
  `8954dd628222df771802ea57cf11fc6ed2b899e91b786db70f4e41f8f4b6246e`,
  `previous_hash` = sha256 of `registry-2.0.2.yaml`
  (`f7e34883…83c3f5`) exactly, body byte-identical to embedded
  `algorithms.yaml` (2.0.3) apart from the feed manifest.
  Install 2.0.2 → 2.0.3 into a scratch store: exit 0 both,
  fingerprint `ec5c297783e1f514`. Tampered root date
  (2027-02-23 → 2028-02-23, original `.sig`): refused check 1
  signature, exit 1. Rollback 2.0.3 → 2.0.2: refused check 2,
  exit 1. Pre-v1.3 binary (built from HEAD archive) installing
  the 2.0.3 feed: refused check 4 strict parser
  (`unknown algorithm field "ca_root_distrust_after"`), exit 1 —
  README's fail-safe claim verified.
- DEMO-v1.3.md plausibility: hashes/fingerprint/feed date match
  the files; reproduced §3 flow verbatim in shape (baseline under
  signed 2.0.2 file, watch under signed 2.0.3 store) — one
  `ca-root-distrust` Action alert naming only root-shape hosts,
  exit 1, intermediate-only host silent (separate intermediate-only
  run: no alerts, exit 0). Probe line formats match `chainLine`.
- Scope discipline: no workflow/cache files in the diff (pqc-watch
  cache fix NOT included); no Apple/Firefox/Edge dates in code or
  registry (only README/DEMO disclaimers); embedded 2.0.3 carries
  the root date on ECDSA-P256 only, announced 2026-12-04.
  Version-pin churn in `run_watch_test.go`/`rescore_test.go`:
  every changed line contains a version string — systematic bump,
  no fixture corruption. `baseline.json`: registry 2.0.3 +
  line-number evidence drift only.
- REVIEW-v1.3.md minors: mixed-host exposure now renders
  "earliest: …; per-host dates in the probe table" (test-pinned);
  README quick-start/architecture name both dates; Windows-wording
  tests exist for report and CBOM. Literal-programme minor
  partially addressed (README now states the two encoded
  programmes) — see Minor 1 for the remaining present-tense case.
- Semantics verified good: intermediate-only stamps only
  2027-03-15/Chrome (rescore + watch silent); verified root and
  both-shapes stamp 2027-02-23/Microsoft, earliest wins; leaf-only
  and stray-root-only stamp nothing; same-name rekey intermediate
  (subject == issuer, signature by different key) is not
  `self_signed`, stamps Chrome only; BC-less verified root stamps
  Feb 23 via trust anchor; old v1.2 scan presented-only root (no
  `self_signed`) stamps Chrome only (documented re-probe limit),
  old verified root stamps Feb 23; registry `ca_root_distrust_*`
  provenance fail-closed (date without source/announced,
  provenance without date, malformed, announced-after-date all
  refused; duplicate fields/ids refused); both-dates-one-feed
  raises two distinct alerts (unit test + distinct dedup type);
  `pqc check`/`diff`/agility not covering chain distrust is
  explicitly documented in README, not a silent bypass; JSON
  fields additive/`omitempty`, earliest-date semantics documented
  in model.go and README.

## Findings

### Major

1. **A locally-trusted P-256 intermediate stamps and alerts as a
   Windows root.** `model.ChainCert.IsRoot()` is
   `TrustAnchor || SelfSigned` (`internal/model/model.go:163`), and
   stamp (`cmd/pqc/main.go:598`) and watch `distrustExposure`
   (`internal/watch/watch.go:949`) key the root-only date off it.
   A trust anchor is not necessarily a root: when a P-256
   intermediate is installed in the local store (`SSL_CERT_FILE`,
   enterprise store), Go's verified path terminates at the
   intermediate, `chainEvidence` records `TrustAnchor=true,
   SelfSigned=false`, and the chain — intermediate-only, actual
   root unseen and possibly P-384 — stamps 2027-02-23 /
   "Microsoft Trusted Root Program (Windows)". This directly
   violates the approved semantics (Feb 23 never for
   intermediate-only; never claim Windows breaks intermediates).
   Repro (production path, scratch copy): `AnalyzeChain` with
   verified path `[leaf, P-256 intermediate]` (intermediate issued
   by an unseen P-384 root) → evidence `anchor=true
   selfSigned=false isRoot=true`. CLI repro: crafted scan with
   that evidence → `rescore` stamps
   `ca_distrust_after=2027-02-23, ca_distrust_program=Microsoft
   Trusted Root Program (Windows)` and report.md reads "Windows
   removes trust in such P-256 roots from 2027-02-23"; `watch`
   (baseline 2.0.2 → signed 2.0.3 store) raises Action
   `ca-root-distrust … chain through a ECDSA-P256 root CA:
   anchor.example (CN=P256 Intermediate); Windows removes trust
   in such P-256 roots from 2027-02-23`, exit 1.
   Fix direction: root-ness must come from the certificate itself
   (subject == issuer with verifying self-signature — computed
   without the `IsCA` requirement `CheckSignatureFrom` imposes, so
   BC-less true roots still count), not from local trust. Mind
   old scans: verified roots there carry only `trust_anchor`, so
   dropping the anchor term needs an explicit migration story
   (e.g. record root-ness explicitly in new evidence and treat
   anchor-only old evidence as before, documented).

2. **Evidence truncation can drop the P-256 root, silently
   understating the deadline to Chrome's date.** `chainEvidence`
   (`internal/probe/chain.go`, cap `maxChainEvidence=16`) retains
   named offenders in path order — intermediates first, root last
   — with no root priority. A chain with ≥16 P-256 intermediates
   above the leaf plus a P-256 root loses the root from recorded
   evidence; stamp then sees intermediates only (2027-03-15/
   Chrome, no `ca_root_distrust_after`) and watch can never raise
   `ca-root-distrust` for that host. The generic "chain evidence
   truncated" note does not say the earliest date may be missing.
   Repro (scratch copy, real certs): leaf ← 16 P-256 intermediates
   ← P-256 root, presented-only → `status=p256-ca offenders=17
   evidence=16 rootInEvidence=false`, note only "chain evidence
   truncated at 16 certificates". v1.2 was safe here (any retained
   P-256 offender stamped the one date); the root/intermediate
   distinction is new in v1.3, so retention must become
   root-aware (e.g. retain one root offender per algorithm before
   intermediate offenders).

3. **Clean-with-dirty-alternate: JSON stamps Feb 23 and watch
   alerts, while probe/report/CBOM hide the date and call the
   host clean.** Stamp and `distrustExposure` flatten all
   on-chain evidence across verified paths, so a host with a
   complete clean path plus a dirty alternate path through a
   P-256 root gets `chain_status=clean` with
   `ca_distrust_after=2027-02-23` + Microsoft programme in
   scan.json, and watch raises Action `ca-root-distrust` naming
   it — but `chainLine`, report chain cell/exposure sentence, and
   CBOM render only the clean verdict + alternate-path note, no
   date anywhere; CBOM even reads "clean (no ECDSA P-256 CA) —
   an alternate verified path goes through a P-256 CA …".
   Conservative stamping/alerting is defensible (earliest across
   presented/verified paths), hiding it on every human surface is
   not: the operator who reads the report sees clean, the
   operator who runs watch gets an Action alert for a "clean"
   host. Repro: scratch-copy `AnalyzeChain` clean P-384 path +
   alternate P-256-root path → `status=clean`, evidence contains
   the P-256 root `onChain=true isRoot=true`; crafted-scan
   `rescore` → clean + Feb 23/Microsoft in scan.json, report.md
   and cbom.json contain no "2027-02-23"; `watch` baseline→2.0.3
   alert names `clean.example` alongside the genuinely
   root-exposed host. Fix: render the stamped phrase on
   clean/unverified verdicts when present (qualified as alternate
   path), or key stamp/watch off the verdict — either way the
   surfaces must agree.

### Minor

1. **Programme attribution is a code literal, so a custom
   `--registry` date is misattributed in the present tense.**
   Stamp hardcodes "Chrome Root Program" for any
   `ca_distrust_after` and "Microsoft Trusted Root Program
   (Windows)" for any `ca_root_distrust_after`, ignoring the
   registry's own source field; report/CBOM/scan.json carry no
   registry provenance, so the artifact is indistinguishable from
   an embedded-registry result. Repro: `rescore --registry` with
   `ca_root_distrust_source: "Example Programme announcement"`,
   date 2026-06-01 → scan.json/report claim "Windows removes
   trust in such P-256 roots from 2026-06-01". Symmetrically a
   neutered registry (root fields removed) silently downgrades a
   root host to Chrome-only with no marker in the outputs.
   User-supplied registry is an explicit act, hence Minor; render
   the registry source, or stamp the programme from registry data.
2. **Pre-v1.3 binary renders a v1.3 scan's Feb 23 as Chrome.**
   README warns the old binary refuses the 2.0.3 feed, but not
   that it misrenders new scan.json: verified with the HEAD-built
   binary, `pqc report` on a Feb-23-stamped scan prints "Chrome
   rejects such chains from 2027-02-23". One README sentence.
3. **Expired presented P-256 root flags Feb 23 with no expiry in
   the wording or note.** Repro: expired root (notAfter
   2026-12-27) presented → `p256-ca`, offender named, note empty;
   expiry lives only in evidence `not_after`, which no renderer
   shows. Conservative and consistent with expired intermediates,
   but the date claim is moot for an already-expired root — name
   the expiry like the evidence does.
4. **BC-less presented root: note claims the root key "was not
   seen" while the root sits in evidence as a stray.** Repro:
   leaf ← P-384 intermediate ← BC-less P-256 root presented →
   `unverified`, note "presented chain does not reach a trusted
   root … the root CA key was not seen", evidence records the
   root `onChain=false`. Fail-closed (never clean, no stamp) —
   wording only.

### Checked and cleared

- Forged/tampered feed claiming root dates: signature refusal
  (above); hash-chain `previous_hash` exact; rollback refused;
  first install into an empty store accepts the signed 2.0.3
  without seeing 2.0.2 — signature is the trust anchor there, by
  design. `--verify-key` and store paths unchanged by this diff.
- Watch dedup/state: distinct `ca-root-distrust` type prevents
  same-feed swallowing; intermediate-only silent; moved-later /
  removed / source-rewording silent (unit tests pass); state
  tampering fails closed in existing tests. One pre-existing
  wart, not v1.3: watch against a store that previously installed
  2.0.2 then 2.0.3, with state baselined from the 2.0.2 file,
  additionally raises `feed-verification-failed` (rollback check
  on the transition prefix) alongside the correct
  `ca-root-distrust` alert — extra alert, nothing swallowed;
  DEMO's fresh-store flow does not hit it.
- Unverified never false-clean: presented-only caps at
  `p256-ca`/`unverified`; clean requires a complete path;
  enumeration cap fails closed. Root evidence in unverified
  chains stamps (fail-closed direction) — surface inconsistency
  is Major 3.
- Cross-signed / multiple presented paths: earliest date across
  linked paths stamps; stray presented roots never stamp or
  alert (`OnChain` gate, verified by crafted scan).
- Baseline/check gate: chain distrust outside check/diff/agility
  is documented in README with the operational consequence
  spelled out.
- DEMO-v1.3.md output plausibility vs code paths: verified
  (above); no claim in DEMO/README found that behavior contradicts
  except as covered by Majors 1–3 (README "February 23 is never
  stamped for an intermediate-only chain" is false under Major 1;
  "clean is never silent about seen P-256 evidence" is
  date-silent under Major 3).
