# REVIEW v1.3 — Windows Feb 23, 2027 P-256 root distrust date

**Verdict: READY** (no blockers, no majors; 4 minors, none gating)

Scope reviewed: uncommitted working tree on main (HEAD 71ddb9e), 21 modified
files + `DEMO-v1.3.md`, `registry-2.0.3.yaml(.sig)`. No source edited, nothing
committed/pushed. Maintainer key never read/copied/printed.

## Evidence (independently run)

- `~/go/bin/go test -count=1 ./...` — all packages pass. `go vet ./...` clean,
  `gofmt -l .` empty.
- Targeted: `TestStampCADistrust*`, `TestDecideCARootDistrustAlert`,
  `TestAnalyzeChainRootEvidence`, `TestCADistrustValidation`,
  `TestDiffCARootDistrust`, `TestLoadRealRegistry` — pass.
- Feed chain/signature, via the built binary's real install path into a scratch
  store: `registry-2.0.2.yaml` installs (sha256 f7e34883…83c3f5, fingerprint
  `ec5c297783e1f514`), then `registry-2.0.3.yaml` installs on top (sha256
  8954dd62…246e, same fingerprint), exit 0 both. `previous_hash` in the 2.0.3
  manifest equals sha256 of `registry-2.0.2.yaml` exactly. Feed body is
  byte-identical to embedded `internal/registry/algorithms.yaml` (2.0.3) apart
  from the feed manifest. `pqc version` → 1.3.0.
- Scope discipline: no workflow/cache files touched (pqc-watch cache fix NOT
  included); no Apple/Firefox/Edge dates anywhere in code/registry — README:453
  and DEMO-v1.3.md explicitly disclaim that coverage. Version-pin churn in
  `run_watch_test.go`/`rescore_test.go` is a systematic +1 bump of synthetic
  fixtures (2.0.2→2.0.3 embedded, 2.0.3→2.0.4 synthetic feed), preserving the
  historical gap shapes; suite green confirms no fixture corruption.
  `baseline.json` refreshed to registry 2.0.3 with only line-number evidence
  drift.

## Semantics verified against the approved spec

- Stamp (`cmd/pqc/main.go:568` `stampCADistrust`): root (TrustAnchor ||
  SelfSigned, `model.ChainCert.IsRoot`) stamps 2027-02-23 +
  "Microsoft Trusted Root Program (Windows)"; intermediate-only stamps only
  2027-03-15/Chrome with empty root field; both → earliest (Feb 23);
  leaf-only/stray stamp nothing; stale stamps cleared. Covered by
  `TestStampCADistrustWindowsRoot` incl. rendered wording (no "Chrome" on the
  root line, no "Windows" on the intermediate line, presented-only qualifier
  names the Microsoft programme).
- Root evidence (`internal/probe/chain.go:471`): SelfSigned = subject==issuer
  AND self-signature verifies, so same-name rekey intermediates don't count;
  presented untrusted roots count as roots, intermediates don't
  (`TestAnalyzeChainRootEvidence`, incl. leaf-only P-256 clean).
- Registry: `ca_root_distrust_after/source/announced` distinct fields, strict
  allowlist (`registry.go:161`), parser cases, and fail-closed validation
  symmetric with `ca_distrust_*` — date requires source+announced, provenance
  without date refused, malformed/announced-after-date refused
  (`registry.go:794`, tests for each root-field failure shape). Embedded 2.0.3
  carries the root date on ECDSA-P256 only, announced 2026-12-04.
- Renderers share `ProbeResult.DistrustPhrase()` (probe line, report cell +
  exposure sentence, CBOM) so programme attribution can't drift; pre-v1.3
  scans (no programme field) render as Chrome, the only date they could carry.
  JSON is additive (`ca_distrust_program`, `ca_root_distrust_after`,
  `self_signed`, all omitempty); `ca_distrust_after` = earliest-applicable is
  documented in model.go and README:514.
- Watch: distinct `ca-root-distrust` type (`watch.go:77`) so dedup key
  (type, version, affected set) can't swallow either alert; root-only exposure
  filter in `distrustExposure`; intermediate-only raises nothing; both dates
  in one feed → two alerts with distinct dedup keys; moved-later/removed
  silent (`TestDecideCARootDistrustAlert`). Diff carries root provenance;
  source rewording is cosmetic (`TestDiffCARootDistrust`). Alert Detail names
  Windows/roots only, never intermediates.
- README + DEMO-v1.3.md state both dates/scopes, the intermediate exclusion,
  the pre-v1.3-binary feed refusal, the old-scan `self_signed` re-probe limit,
  and the embedded-path watch reachability limit. DEMO hashes/fingerprint match
  the files as verified above.

## Findings

### Minor

1. **Programme/algorithm names are literals, not registry-derived.**
   `cmd/pqc/main.go:592,605` hardcode "Chrome Root Program" / "Microsoft
   Trusted Root Program (Windows)"; `internal/model/model.go:113,119` and
   `internal/watch/watch.go:807-809` hardcode "such P-256 roots" / Chrome
   wording. Correct for the only entry that exists (ECDSA-P256), and mirrors
   v1.2's Chrome literal — but README's "stamping and watch alert are generic
   over algorithms" overstates it: a future non-P-256 or non-Microsoft
   root-distrust entry would be misattributed. Fix when a second entry lands,
   or soften the README sentence.
2. **Report exposure sentence applies the earliest phrase to all flagged
   hosts.** `internal/report/report.go:121-126` + `distrustPhrase` (earliest
   probe wins): with mixed root/intermediate hosts it reads "N hosts chain
   through an ECDSA P-256 CA (Windows removes trust in such P-256 roots from
   2027-02-23)", implying all N are root-exposed. Per-host cells are correct.
   Consider "earliest: …" wording.
3. **Stale Chrome-only framing in README periphery.** Quick-start comment
   (README:572), architecture tree (README:692) still say only "Chrome
   distrust 2027-03-15"; FAQ (README:743) is Chrome-scoped by its question so
   fine, but a Windows-root reader isn't pointed at Feb 23 there. Not wrong,
   just incomplete.
4. **No Windows-wording test for report/CBOM renderers.** Only probe
   `chainLine` rendering is asserted; report/CBOM rely on the shared
   `DistrustPhrase()` (low risk, but a one-case test each would lock it).

### Checked and cleared (adversarial passes)

- BC-less presented root: excluded by the IsCA||TrustAnchor stamp/watch gate,
  consistent with the v1.2 presented-offender rule; verified BC-less root
  stamps via TrustAnchor. No inconsistency introduced.
- Equal any-CA/root dates: any-CA considered first, Chrome wins the tie —
  documented in `stampEarliest`.
- Root date with no any-CA date (future registry): stamps and alerts
  standalone; `printChainEvidenceHint` updated to trigger on either field.
- No hardcoded environment values (paths/IPs/hosts) in the diff; DEMO's
  127.0.0.1 dogfood ports are documentation of a local run, not code.
