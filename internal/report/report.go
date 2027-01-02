// Package report renders a ScanResult as Markdown, as a full static
// HTML report, and as a one-page board report. All HTML is rendered
// with html/template (values are escaped) and uses no JavaScript
// framework and no external assets.
//
// Accuracy rules (architect verdict v2 §3, §7): the reports never claim
// a system is "quantum-safe" after migrating to ML-KEM; they never
// present Cloudflare CEO Matthew Prince's "assume RSA/ECC" gloss as a
// US Government finding; RSA-2048 is not broken; the Dec 2 ONCD/NSA/CISA
// joint statement is quoted accurately.
package report

import (
	"fmt"
	"html/template"
	"sort"
	"strings"

	"github.com/tamtunnel/pqc-scan/internal/model"
)

// Dec 2 wording, shared by all three renderers. Quoted accurately;
// Prince's gloss is labelled as his.
const (
	dec2JointQuote = "Our current assessment, in consultation with these technology companies, " +
		"is that recent SI advances do not present an immediate and widespread threat to that cryptography."
	dec2JointContext = "ONCD / NSA / CISA joint statement, Dec 2, 2026. It names no company, " +
		"no algorithm, and no system."
	dec2NSA = "The separate NSA advisory (PP-26-4956, Dec 2, 2026) tells owners, operators and " +
		"vendors of National Security Systems and defence contractors to immediately accelerate " +
		"the transition to post-quantum cryptography. Its six priorities are: (1) inventory " +
		"cryptographic dependencies across TLS, IPsec, SSH, PKI and code signing; (2) move TLS " +
		"services to TLS 1.3 with approved PQC/hybrid profiles; (3) stand up PQC-capable CAs " +
		"and roots of trust; (4) reissue X.509 certificates and re-sign firmware; (5) update " +
		"software/firmware to disable legacy defaults; (6) isolate non-upgradable systems and " +
		"enable live detection for residual weak crypto."
	dec2Does = "What this scan does: step (1), the inventory, and the live-detection half of " +
		"step (6) — the TLS probe that catches silent downgrades from hybrid to classical. " +
		"What it does not do: migrate anything, reissue certificates, change keys, " +
		"certificates, code or traffic, or claim any system is quantum-safe."
	dec2RSANotBroken = "RSA-2048 is not broken. No 2048-bit key has been factored; the largest " +
		"public factor remains RSA-896 (September 2026). The NSA advisory does not name RSA " +
		"or elliptic-curve cryptography as broken."
	dec2Prince = "Cloudflare CEO Matthew Prince has separately urged organisations to " +
		"“assume anything that uses RSA or Elliptic Curve cryptography.” That is his gloss, " +
		"not a US Government statement, and it is not presented as one here."
	dec30Schedule = "December 30, 2026 NIST acceleration: curves under 384 bits (P-256, Ed25519 and peers) are deprecated now and disallowed for new signatures / new key establishment after 2027-12-31 (verifying old data is legacy use). RSA >=2048 and P-384/P-521/Ed448 are acceptable through 2028, deprecated after 2028-12-31, with general quantum-vulnerable disallowance planned after 2032-12-31. DSA signing is disallowed now. This supersedes the IR 8547 2030/2035 dates."
	dec30Scope    = "Scope, honestly: NIST dates bind federal systems (FISMA / SP 800-131A, EO 14412); for the private sector Dec 30 is guidance, not a mandate — force arrives via contracts, auditors, FIPS-validated products, PCI DSS 12.3.3 crypto-inventory duties, and vendor mandates. X25519 and secp256k1 are named nowhere in the primary Dec 30 documents; they are covered by the category wording for prime-field curves other than P-384/P-521, and this report labels them category-covered, not named."
	dec30Hybrid   = "Hybrid carveout: after disallowance a classical scheme may remain one input to an approved hybrid or one component of a dual signature. X25519MLKEM768 stays legitimate — standalone X25519 key establishment is what ends, not the hybrid."
	dec30CAChain  = "March 15, 2027 CA-chain date, explained: Chrome/Edge/Firefox/Apple block chains whose CA key is ECDSA P-256 — the CA key, not your leaf key. A P-256 leaf under a P-384/RSA CA is not blocked by that rule (it is still deprecated under Dec 30); a P-256 intermediate or root above any leaf is. Windows removes trust in P-256 roots earlier, from 2027-02-23."
	dec2MLKEM     = "ML-KEM / ML-DSA are the current NIST-approved replacements, not a final " +
		"endpoint: a November 30, 2026 lattice result (assessed the same day by the " +
		"Cryptography Incident Review Group as requiring “galactic” computation at deployed " +
		"sizes) lowered long-term confidence in structured lattices. Migrate hybrid-first, " +
		"keep a documented swap path, and watch the agility score — not just the migration percentage."
)

// counts summarises a scan.
type counts struct {
	Total              int
	Vulnerable         int // quantum-vulnerable + deprecated + disallowed
	Deprecated         int
	Disallowed         int
	Sub384             int // deprecated/disallowed with disallowance <= 2027-12-31: the burn-down estate
	Urgent             int // Mosca urgency=urgent
	Hybrid             int
	ApprovedPQC        int
	Probes             int
	Downgrade          int
	DowngradeCandidate int
	HybridOK           int
	P256CA             int // probed hosts chaining through an ECDSA P-256 CA (v1.2)
	ChainVerdicts      int // probed hosts with a chain verdict (denominator for P256CA)
	HighRisk           int // Mosca high-risk findings (lead the board report when > 0)
	SkippedFiles       int
	SkippedDirs        int
}

func countFindings(r model.ScanResult) counts {
	c := counts{Total: len(r.Findings), Probes: len(r.Probes), SkippedFiles: len(r.SkippedFiles), SkippedDirs: len(r.SkippedDirs)}
	for _, m := range r.Mosca {
		if m.Risk == "high" {
			c.HighRisk++
		}
		if m.Urgency == "urgent" {
			c.Urgent++
		}
	}
	for _, f := range r.Findings {
		switch f.Status {
		case "quantum-vulnerable", "deprecated", "disallowed":
			c.Vulnerable++
		}
		switch f.Status {
		case "deprecated":
			c.Deprecated++
		case "disallowed":
			c.Disallowed++
		}
		if (f.Status == "deprecated" || f.Status == "disallowed") && f.DisallowedAfter != "" && f.DisallowedAfter <= "2027-12-31" {
			c.Sub384++
		}
		switch f.Family {
		case "hybrid":
			c.Hybrid++
		case "structured-lattice", "unstructured-lattice", "code-based", "hash-based":
			if f.Status == "approved" {
				c.ApprovedPQC++
			}
		}
	}
	for _, p := range r.Probes {
		switch p.Classification {
		case "downgrade":
			c.Downgrade++
		case "downgrade-candidate":
			c.DowngradeCandidate++
		case "hybrid":
			c.HybridOK++
		}
		if p.ChainStatus == "p256-ca" {
			c.P256CA++
		}
		if p.ChainStatus != "" {
			c.ChainVerdicts++
		}
	}
	return c
}

// exposureSentence states the exposure in one sentence.
func exposureSentence(r model.ScanResult) string {
	c := countFindings(r)
	s := fmt.Sprintf("%d of %d findings use quantum-vulnerable, deprecated or disallowed cryptography (%d deprecated, %d disallowed; sub-384 burn-down: %d finding(s) must reach zero by 2027-12-31)", c.Vulnerable, c.Total, c.Deprecated, c.Disallowed, c.Sub384)
	if c.Probes > 0 {
		if c.Downgrade > 0 {
			s += fmt.Sprintf("; %d of %d probed hosts silently downgrade from hybrid to classical", c.Downgrade, c.Probes)
		}
		if c.DowngradeCandidate > 0 {
			s += fmt.Sprintf("; %d of %d probed hosts pick classical when hybrid is offered (hybrid-only verification failed — downgrade candidate)", c.DowngradeCandidate, c.Probes)
		}
		if c.P256CA > 0 {
			s += fmt.Sprintf("; %d of %d probed hosts with a chain verdict chain through an ECDSA P-256 CA", c.P256CA, c.ChainVerdicts)
			if phrase := distrustPhrase(r); phrase != "" {
				s += " (" + phrase + ")"
			}
		}
	}
	s += fmt.Sprintf("; crypto-agility score %d/100.", r.Agility.Total)
	return s
}

func riskRank(m map[string]string, id string) int {
	switch m[id] {
	case "high":
		return 0
	case "medium":
		return 1
	case "low":
		return 2
	default:
		return 3
	}
}

type topFinding struct {
	Finding   model.Finding
	Risk      string
	Reason    string
	Countdown string // e.g. "364 days to disallowance (2027-12-31)"
}

// topFindings returns the top n findings, Mosca high-risk first.
func topFindings(r model.ScanResult, n int) []topFinding {
	mosca := map[string]model.MoscaScore{}
	for _, m := range r.Mosca {
		mosca[m.FindingID] = m
	}
	riskOf := map[string]string{}
	for id, m := range mosca {
		riskOf[id] = m.Risk
	}
	fs := append([]model.Finding{}, r.Findings...)
	sort.SliceStable(fs, func(i, j int) bool {
		ri, rj := riskRank(riskOf, fs[i].ID), riskRank(riskOf, fs[j].ID)
		if ri != rj {
			return ri < rj
		}
		if fs[i].Algorithm != fs[j].Algorithm {
			return fs[i].Algorithm < fs[j].Algorithm
		}
		return fs[i].ID < fs[j].ID
	})
	if len(fs) > n {
		fs = fs[:n]
	}
	out := make([]topFinding, 0, len(fs))
	for _, f := range fs {
		tf := topFinding{Finding: f, Risk: riskOf[f.ID]}
		if m, ok := mosca[f.ID]; ok {
			tf.Reason = m.Reason
			if m.DaysToDisallowance != nil && m.DisallowedAfter != "" {
				tf.Countdown = fmt.Sprintf("%d days to disallowance (%s)", *m.DaysToDisallowance, m.DisallowedAfter)
				if m.Urgency == "urgent" {
					tf.Countdown = "URGENT: " + tf.Countdown
				}
			}
			if m.ResidualRisk != "" {
				tf.Reason += " (" + m.ResidualRisk + ")"
			}
		}
		out = append(out, tf)
	}
	return out
}

// nextWave returns the first planned wave with entries, if any.
func nextWave(r model.ScanResult) *model.Wave {
	for i := range r.Plan.Waves {
		if len(r.Plan.Waves[i].Entries) > 0 {
			return &r.Plan.Waves[i]
		}
	}
	return nil
}

func mdEscape(s string) string {
	// Pipes break table cells; newlines/control chars in
	// server-controlled strings (CA subjects) break rows and
	// inject terminal escapes.
	s = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return ' '
		}
		return r
	}, s)
	return strings.ReplaceAll(s, "|", "\\|")
}

// chainCell renders a probe result's CA-chain verdict (v1.2) for
// report tables: offending CA subjects plus the distrust date when
// flagged, the honest limit when unverified, "clean" only when a
// complete clean path was seen, "—" when the probe never handshook
// (or the scan predates the chain check).
func chainCell(p model.ProbeResult) string {
	switch p.ChainStatus {
	case "p256-ca":
		s := "P-256 CA: " + strings.Join(p.P256CAs, ", ")
		if phrase := p.DistrustPhrase(); phrase != "" {
			s += " (" + phrase + ")"
		}
		if p.ChainNote != "" {
			s += "; " + p.ChainNote
		}
		return s
	case "clean", "unverified":
		s := p.ChainStatus
		if p.ChainNote != "" {
			s += " — " + p.ChainNote
		}
		// A stamped alternate-path date renders here too: the
		// report must not call a host clean while scan.json and
		// watch carry its distrust date.
		if phrase := p.DistrustPhrase(); phrase != "" {
			s += " (alternate path: " + phrase + ")"
		}
		return s
	}
	return "—"
}

// distrustPhrase returns the distrust phrase (date + owning
// programme) of the earliest-dated flagged probe, or "" when none
// carries a date. The programme travels with the date: a Windows
// root date must never render as a Chrome rejection. When flagged
// hosts carry different phrases (a P-256-root host beside a
// P-256-intermediate host), the earliest is labeled as such — it
// does not apply to every flagged host; per-host dates are in the
// probe table.
func distrustPhrase(r model.ScanResult) string {
	phrase, earliest := "", ""
	distinct := map[string]bool{}
	for _, p := range r.Probes {
		if p.ChainStatus == "p256-ca" && p.CADistrustAfter != "" {
			distinct[p.DistrustPhrase()] = true
			if earliest == "" || p.CADistrustAfter < earliest {
				earliest = p.CADistrustAfter
				phrase = p.DistrustPhrase()
			}
		}
	}
	if len(distinct) > 1 {
		return "earliest: " + phrase + "; per-host dates in the probe table"
	}
	return phrase
}

// Markdown renders the full report as Markdown.
func Markdown(result model.ScanResult) string {
	c := countFindings(result)
	var b strings.Builder
	fmt.Fprintf(&b, "# PQC scan report — %s\n\n", mdEscape(result.Root))
	fmt.Fprintf(&b, "Registry version: %s\n\n", mdEscape(result.RegistryVersion))
	fmt.Fprintf(&b, "## Exposure\n\n%s\n\n", exposureSentence(result))
	if c.HighRisk > 0 {
		fmt.Fprintf(&b, "**Mosca risk first: %d finding(s) are high-risk.** Address those before quoting the agility score — a high agility number next to high-risk findings is not a clean bill of health.\n\n", c.HighRisk)
	}
	fmt.Fprintf(&b, "- Findings: %d total, %d quantum-vulnerable/deprecated/disallowed (%d deprecated, %d disallowed), %d hybrid, %d approved post-quantum\n",
		c.Total, c.Vulnerable, c.Deprecated, c.Disallowed, c.Hybrid, c.ApprovedPQC)
	fmt.Fprintf(&b, "- **Sub-384 burn-down: %d finding(s) deprecated/disallowed with disallowance by 2027-12-31 — target zero by 2027-12-31.**\n", c.Sub384)
	if result.ScoredAt != "" {
		fmt.Fprintf(&b, "- Scored at: %s (countdowns are as of this date)\n", mdEscape(result.ScoredAt))
	}
	if c.SkippedFiles > 0 || c.SkippedDirs > 0 {
		fmt.Fprintf(&b, "- Skipped: %d file(s) not read (oversized or unreadable) and %d director(ies) not walked — see scan.json skipped_files / skipped_dirs. A 0-finding report with skipped files is not a clean bill of health.\n", c.SkippedFiles, c.SkippedDirs)
	}
	fmt.Fprintf(&b, "- Probes: %d hosts, %d downgrade, %d hybrid\n\n", c.Probes, c.Downgrade, c.HybridOK)
	fmt.Fprintf(&b, "## Crypto-agility score: %d/100\n\n", result.Agility.Total)
	fmt.Fprintf(&b, "| Component | Score | Max |\n|---|---|---|\n")
	fmt.Fprintf(&b, "| Family concentration | %d | 25 |\n", result.Agility.FamilyConcentration)
	fmt.Fprintf(&b, "| Hybrid coverage | %d | 25 |\n", result.Agility.HybridCoverage)
	fmt.Fprintf(&b, "| Fallback presence | %d | 20 |\n", result.Agility.FallbackPresence)
	fmt.Fprintf(&b, "| Swap path | %d | 20 |\n", result.Agility.SwapPath)
	fmt.Fprintf(&b, "| Vendor / HSM lock | %d | 10 |\n", result.Agility.VendorHSMLock)
	if result.Agility.Reason != "" {
		fmt.Fprintf(&b, "\n%s\n", result.Agility.Reason)
	}
	fmt.Fprintf(&b, "\nA system fully migrated to ML-KEM but single-family, with no hybrid and no fallback, scores worse on agility than a half-migrated system with hybrid + fallback. That inversion is intentional: agility measures how fast you could swap if the algorithm you just migrated to weakens.\n")
	fmt.Fprintf(&b, "\n## Top findings\n\n")
	fmt.Fprintf(&b, "| Algorithm | Role | File | Risk | Deadline countdown | Evidence |\n|---|---|---|---|---|---|\n")
	for _, tf := range topFindings(result, 5) {
		f := tf.Finding
		loc := f.File
		if f.Line > 0 {
			loc = fmt.Sprintf("%s:%d", f.File, f.Line)
		}
		fmt.Fprintf(&b, "| %s | %s | %s | %s | %s | %s |\n",
			mdEscape(f.Algorithm), mdEscape(f.Role), mdEscape(loc),
			mdEscape(tf.Risk), mdEscape(tf.Countdown), mdEscape(f.Evidence))
	}
	if len(result.Findings) > 5 {
		fmt.Fprintf(&b, "\n%d findings total; top 5 shown above. See the CBOM for the full inventory.\n", len(result.Findings))
	}
	if len(result.Probes) > 0 {
		fmt.Fprintf(&b, "\n## TLS probes\n\n| Host | Hybrid-first | Hybrid-only | Classification | CA chain |\n|---|---|---|---|---|\n")
		for _, p := range result.Probes {
			fmt.Fprintf(&b, "| %s | %s | %s | %s | %s |\n",
				mdEscape(p.Host), mdEscape(p.HybridFirstGroup), mdEscape(p.HybridOnlyGroup), mdEscape(p.Classification), mdEscape(chainCell(p)))
		}
	}
	if w := nextWave(result); w != nil {
		fmt.Fprintf(&b, "\n## Next wave — Wave %d: %s\n\n", w.Number, mdEscape(w.Title))
		for _, e := range w.Entries {
			fmt.Fprintf(&b, "- %s — %s (swap: %s; rollback: `%s`)\n",
				mdEscape(e.FindingID), mdEscape(e.Action), mdEscape(e.TimeToSwap), mdEscape(e.Rollback))
		}
	}
	for i := range result.Plan.Waves {
		w := result.Plan.Waves[i]
		if w.Number == 0 {
			continue
		}
		if nw := nextWave(result); nw != nil && nw.Number == w.Number {
			continue
		}
		fmt.Fprintf(&b, "\n## Wave %d: %s\n\n", w.Number, mdEscape(w.Title))
		for _, e := range w.Entries {
			fmt.Fprintf(&b, "- %s — %s\n", mdEscape(e.FindingID), mdEscape(e.Action))
		}
	}
	if result.Plan.SingleFamilyFlag {
		fmt.Fprintf(&b, "\n> **Single-family concentration:** one mathematical family carries more than 80%% of key exchange or signatures. The plan includes a diversification wave; do not migrate everything to a single family.\n")
	}
	fmt.Fprintf(&b, "\n## What December 2, 2026 changed — and what it did not\n\n")
	fmt.Fprintf(&b, "> %s\n>\n> %s\n\n", dec2JointQuote, dec2JointContext)
	fmt.Fprintf(&b, "%s\n\n%s\n\n%s\n\n%s\n", dec2NSA, dec2Does, dec2RSANotBroken, dec2Prince)
	fmt.Fprintf(&b, "\n%s\n", dec2MLKEM)
	fmt.Fprintf(&b, "\n---\n\n*Generated by pqc scan (read-only). This report inventories cryptography; it does not change keys, certificates, code or traffic, and it does not claim any system is quantum-safe.*\n")
	return b.String()
}

// probeView is a probe result plus its precomputed CA-chain cell
// for the HTML template.
type probeView struct {
	model.ProbeResult
	Chain string
}

// view is the data passed to the HTML templates.
type view struct {
	Root        string
	Registry    string
	Exposure    string
	Counts      counts
	Agility     model.AgilityScore
	Top         []topFinding
	All         []topFinding
	Probes      []probeView
	Waves       []model.Wave
	Next        *model.Wave
	SingleFam   bool
	Dec2Quote   string
	Dec2Ctx     string
	Dec2NSA     string
	Dec2Does    string
	Dec2RSA     string
	Dec2Prince  string
	Dec2MLKEM   string
	Dec30       string
	Dec30Scope  string
	Dec30Hybrid string
	Dec30CA     string
	ScoredAt    string
}

func buildView(result model.ScanResult) view {
	all := topFindings(result, len(result.Findings))
	probes := make([]probeView, len(result.Probes))
	for i, p := range result.Probes {
		probes[i] = probeView{ProbeResult: p, Chain: chainCell(p)}
	}
	return view{
		Root: result.Root, Registry: result.RegistryVersion,
		Exposure: exposureSentence(result), Counts: countFindings(result),
		Agility: result.Agility, Top: topFindings(result, 5), All: all,
		Probes: probes, Waves: result.Plan.Waves,
		Next: nextWave(result), SingleFam: result.Plan.SingleFamilyFlag,
		Dec2Quote: dec2JointQuote, Dec2Ctx: dec2JointContext, Dec2NSA: dec2NSA,
		Dec2Does: dec2Does, Dec2RSA: dec2RSANotBroken, Dec2Prince: dec2Prince,
		Dec2MLKEM: dec2MLKEM,
		Dec30:     dec30Schedule, Dec30Scope: dec30Scope, Dec30Hybrid: dec30Hybrid, Dec30CA: dec30CAChain,
		ScoredAt: result.ScoredAt,
	}
}

const htmlStyle = `body{font-family:system-ui,-apple-system,sans-serif;max-width:960px;margin:2rem auto;padding:0 1rem;color:#111;line-height:1.5}
h1{font-size:1.6rem}h2{font-size:1.25rem;margin-top:2rem}
table{border-collapse:collapse;width:100%}th,td{border:1px solid #ccc;padding:.4rem .6rem;text-align:left;vertical-align:top}
th{background:#f0f0f0}.score{font-size:2rem;font-weight:700}
.note{background:#fff8e1;border-left:4px solid #e6a700;padding:.6rem 1rem;margin:1rem 0}
.warn{background:#fdecea;border-left:4px solid #b3261e;padding:.6rem 1rem;margin:1rem 0}
blockquote{border-left:4px solid #666;padding-left:1rem;color:#333}
code{background:#f0f0f0;padding:.1rem .3rem}
footer{color:#666;font-size:.85rem;margin-top:2rem}`

const htmlTemplate = `<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<title>PQC scan report — {{.Root}}</title>
<style>{{.Style}}</style></head><body>
<h1>PQC scan report — {{.Root}}</h1>
<p>Registry version: {{.Registry}}</p>
<h2>Exposure</h2>
<p>{{.Exposure}}</p>
{{if .Counts.HighRisk}}<p class="warn"><strong>Mosca risk first: {{.Counts.HighRisk}} finding(s) are high-risk.</strong> Address those before quoting the agility score — a high agility number next to high-risk findings is not a clean bill of health.</p>{{end}}
<ul>
<li>Findings: {{.Counts.Total}} total, {{.Counts.Vulnerable}} quantum-vulnerable/deprecated/disallowed ({{.Counts.Deprecated}} deprecated, {{.Counts.Disallowed}} disallowed), {{.Counts.Hybrid}} hybrid, {{.Counts.ApprovedPQC}} approved post-quantum</li>
<li><strong>Sub-384 burn-down: {{.Counts.Sub384}} finding(s) must reach zero by 2027-12-31.</strong>{{if .ScoredAt}} Scored at {{.ScoredAt}}; countdowns as of that date.{{end}}</li>
{{if or .Counts.SkippedFiles .Counts.SkippedDirs}}<li>Skipped: {{.Counts.SkippedFiles}} file(s) not read (oversized or unreadable) and {{.Counts.SkippedDirs}} director(ies) not walked — see scan.json skipped_files / skipped_dirs.</li>{{end}}
<li>Probes: {{.Counts.Probes}} hosts, {{.Counts.Downgrade}} downgrade, {{.Counts.HybridOK}} hybrid</li>
</ul>
<h2>Crypto-agility score: <span class="score">{{.Agility.Total}}/100</span></h2>
<table><tr><th>Component</th><th>Score</th><th>Max</th></tr>
<tr><td>Family concentration</td><td>{{.Agility.FamilyConcentration}}</td><td>25</td></tr>
<tr><td>Hybrid coverage</td><td>{{.Agility.HybridCoverage}}</td><td>25</td></tr>
<tr><td>Fallback presence</td><td>{{.Agility.FallbackPresence}}</td><td>20</td></tr>
<tr><td>Swap path</td><td>{{.Agility.SwapPath}}</td><td>20</td></tr>
<tr><td>Vendor / HSM lock</td><td>{{.Agility.VendorHSMLock}}</td><td>10</td></tr></table>
{{if .Agility.Reason}}<p>{{.Agility.Reason}}</p>{{end}}
<p class="note">A system fully migrated to ML-KEM but single-family, with no hybrid and no fallback, scores worse on agility than a half-migrated system with hybrid + fallback. That inversion is intentional: agility measures how fast you could swap if the algorithm you just migrated to weakens.</p>
<h2>Findings ({{len .All}})</h2>
<table><tr><th>Algorithm</th><th>Role</th><th>File</th><th>Risk</th><th>Deadline countdown</th><th>Evidence</th></tr>
{{range .All}}<tr><td>{{.Finding.Algorithm}}</td><td>{{.Finding.Role}}</td><td>{{.Finding.File}}{{if .Finding.Line}}:{{.Finding.Line}}{{end}}</td><td>{{.Risk}}</td><td>{{.Countdown}}</td><td>{{.Finding.Evidence}}</td></tr>{{end}}</table>
{{if .Probes}}<h2>TLS probes</h2>
<table><tr><th>Host</th><th>Hybrid-first</th><th>Hybrid-only</th><th>Classification</th><th>Cert signature</th><th>CA chain</th></tr>
{{range .Probes}}<tr><td>{{.Host}}</td><td>{{.HybridFirstGroup}}</td><td>{{.HybridOnlyGroup}}</td><td>{{.Classification}}</td><td>{{.CertSigAlg}}</td><td>{{.Chain}}</td></tr>{{end}}</table>{{end}}
{{if .Waves}}<h2>Migration plan</h2>
{{range .Waves}}<h3>Wave {{.Number}}: {{.Title}}</h3><ul>
{{range .Entries}}<li><strong>{{.FindingID}}</strong> — {{.Action}} (swap: {{.TimeToSwap}}; rollback: <code>{{.Rollback}}</code>){{if .Note}} {{.Note}}{{end}}</li>{{end}}</ul>{{end}}{{end}}
{{if .SingleFam}}<p class="warn"><strong>Single-family concentration:</strong> one mathematical family carries more than 80% of key exchange or signatures. The plan includes a diversification wave; do not migrate everything to a single family.</p>{{end}}
<h2>What December 30, 2026 changed</h2>
<p>{{.Dec30}}</p><p>{{.Dec30Scope}}</p><p>{{.Dec30Hybrid}}</p><p>{{.Dec30CA}}</p>
<h2>What December 2, 2026 changed — and what it did not</h2>
<blockquote>{{.Dec2Quote}}<br>{{.Dec2Ctx}}</blockquote>
<p>{{.Dec2NSA}}</p><p>{{.Dec2Does}}</p><p>{{.Dec2RSA}}</p><p>{{.Dec2Prince}}</p><p>{{.Dec2MLKEM}}</p>
<footer>Generated by pqc scan (read-only). This report inventories cryptography; it does not change keys, certificates, code or traffic, and it does not claim any system is quantum-safe.</footer>
</body></html>`

const boardTemplate = `<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<title>Board report — PQC exposure for {{.Root}}</title>
<style>{{.Style}}</style></head><body>
<h1>Post-quantum exposure — {{.Root}}</h1>
{{if .Counts.HighRisk}}<p class="warn"><strong>Mosca risk first: {{.Counts.HighRisk}} finding(s) are high-risk.</strong> Fix those before quoting the agility score below — a high agility number next to high-risk findings is not a clean bill of health.</p>{{end}}
<h2>Exposure in one sentence</h2>
<p><strong>{{.Exposure}}</strong></p>
{{if or .Counts.SkippedFiles .Counts.SkippedDirs}}<p class="warn"><strong>Skipped:</strong> {{.Counts.SkippedFiles}} file(s) not read and {{.Counts.SkippedDirs}} director(ies) not walked — see scan.json skipped_files / skipped_dirs. A 0-finding report with skipped files is not a clean bill of health.</p>{{end}}
<h2>Agility score: <span class="score">{{.Agility.Total}}/100</span></h2>
<table><tr><th>Component</th><th>Score</th><th>Max</th><th>What it means</th></tr>
<tr><td>Family concentration</td><td>{{.Agility.FamilyConcentration}}</td><td>25</td><td>How much of key exchange and signatures rests on one mathematical family</td></tr>
<tr><td>Hybrid coverage</td><td>{{.Agility.HybridCoverage}}</td><td>25</td><td>Share of endpoints that actually negotiate a hybrid group when offered both</td></tr>
<tr><td>Fallback presence</td><td>{{.Agility.FallbackPresence}}</td><td>20</td><td>Whether a classical fallback and a documented rollback exist per target</td></tr>
<tr><td>Swap path</td><td>{{.Agility.SwapPath}}</td><td>20</td><td>Whether the algorithm can change by config alone or needs code, firmware or hardware</td></tr>
<tr><td>Vendor / HSM lock</td><td>{{.Agility.VendorHSMLock}}</td><td>10</td><td>Findings the owner cannot swap unilaterally</td></tr></table>
{{if .Agility.Reason}}<p>{{.Agility.Reason}}</p>{{end}}
<p class="note">A fully ML-KEM-migrated system that is single-family, with no hybrid and no fallback, scores below 60 on agility even though its Mosca risk is low. Agility — how fast you could swap if the replacement weakens — is the point, not the migration percentage.</p>
<h2>Top 5 findings</h2>
<table><tr><th>#</th><th>Algorithm</th><th>Role</th><th>Where</th><th>Risk</th><th>Why it matters</th></tr>
{{range $i, $t := .Top}}<tr><td>{{add $i 1}}</td><td>{{$t.Finding.Algorithm}}</td><td>{{$t.Finding.Role}}</td><td>{{$t.Finding.File}}{{if $t.Finding.Line}}:{{$t.Finding.Line}}{{end}}</td><td>{{$t.Risk}}</td><td>{{$t.Reason}}</td></tr>{{end}}</table>
{{if .Next}}<h2>Next wave — Wave {{.Next.Number}}: {{.Next.Title}}</h2>
<ul>{{range .Next.Entries}}<li><strong>{{.FindingID}}</strong> — {{.Action}} (swap: {{.TimeToSwap}}; rollback: <code>{{.Rollback}}</code>)</li>{{end}}</ul>
{{else}}<h2>Next wave</h2><p>No migration waves planned yet. Review the full report and the CBOM, then plan wave 1 (hybrid key exchange first).</p>{{end}}
{{if .SingleFam}}<p class="warn"><strong>Single-family concentration:</strong> more than 80% of key exchange or signatures sits on one mathematical family. Diversify before declaring the migration done.</p>{{end}}
<h2>December 30, 2026 schedule</h2>
<p>{{.Dec30}}</p><p>{{.Dec30Scope}}</p><p>{{.Dec30Hybrid}}</p><p>{{.Dec30CA}}</p>
<p><strong>Sub-384 burn-down: {{.Counts.Sub384}} finding(s) must reach zero by 2027-12-31.</strong></p>
<h2>What the December 2, 2026 NSA advisory asks for — and what this repo does</h2>
<blockquote>{{.Dec2Quote}}<br>{{.Dec2Ctx}}</blockquote>
<p>{{.Dec2NSA}}</p>
<p>{{.Dec2Does}}</p>
<p>{{.Dec2RSA}}</p>
<p>{{.Dec2Prince}}</p>
<p>{{.Dec2MLKEM}}</p>
<footer>One-page board report from pqc scan (read-only). It inventories cryptography; it does not change keys, certificates, code or traffic, and it does not claim any system is quantum-safe. Full detail: report.html and the CycloneDX CBOM (cbom.json).</footer>
</body></html>`

type htmlView struct {
	view
	Style template.CSS
}

func render(tmplSrc string, v view) (string, error) {
	tmpl, err := template.New("report").Funcs(template.FuncMap{
		"add": func(a, b int) int { return a + b },
	}).Parse(tmplSrc)
	if err != nil {
		return "", fmt.Errorf("report: parse template: %w", err)
	}
	var b strings.Builder
	hv := htmlView{view: v, Style: template.CSS(htmlStyle)}
	if err := tmpl.Execute(&b, hv); err != nil {
		return "", fmt.Errorf("report: render template: %w", err)
	}
	return b.String(), nil
}

// HTML renders the full static HTML report. No JavaScript framework, no
// external assets. All values are HTML-escaped by html/template.
func HTML(result model.ScanResult) string {
	out, err := render(htmlTemplate, buildView(result))
	if err != nil {
		// Template is a package constant; this is unreachable in
		// practice. Return a minimal escaped page rather than failing.
		return "<!DOCTYPE html><html><body><p>report render error: " +
			template.HTMLEscapeString(err.Error()) + "</p></body></html>"
	}
	return out
}

// Board renders the one-page board report: exposure in one sentence,
// the agility score with its five components, the top 5 findings, the
// next wave, and the Dec 2 mapping. A reviewer who has not seen the
// repo must be able to state exposure, agility score, and next wave
// from this page alone in 5 minutes.
func Board(result model.ScanResult) string {
	out, err := render(boardTemplate, buildView(result))
	if err != nil {
		return "<!DOCTYPE html><html><body><p>report render error: " +
			template.HTMLEscapeString(err.Error()) + "</p></body></html>"
	}
	return out
}
