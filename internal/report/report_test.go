package report

import (
	"strings"
	"testing"

	"github.com/tamtunnel/pqc-scan/internal/model"
)

func syntheticResult() model.ScanResult {
	return model.ScanResult{
		Root:            "demo-repo",
		RegistryVersion: "2.0.0",
		Findings: []model.Finding{
			{ID: "code|RSA-2048|main.go|12", Source: "code", Algorithm: "RSA-2048", Role: "signature", File: "main.go", Line: 12, Confidence: 0.95, Evidence: "rsa.SignPKCS1v15", Family: "classical", Status: "quantum-vulnerable"},
			{ID: "code|ECDSA-P256|tls.go|30", Source: "code", Algorithm: "ECDSA-P256", Role: "signature", File: "tls.go", Line: 30, Confidence: 0.9, Evidence: "ecdsa.Sign", Family: "classical", Status: "quantum-vulnerable"},
			{ID: "code|ML-KEM-768|kem.go|7", Source: "code", Algorithm: "ML-KEM-768", Role: "key-establishment", File: "kem.go", Line: 7, Confidence: 0.9, Evidence: "mlkem.GenerateKey768()", Family: "structured-lattice", Status: "approved"},
			{ID: "code|X25519MLKEM768|net.go|5", Source: "code", Algorithm: "X25519MLKEM768", Role: "key-establishment", File: "net.go", Line: 5, Confidence: 0.9, Family: "hybrid", Status: "approved"},
			{ID: "code|SHA-256|hash.go|2", Source: "code", Algorithm: "SHA-256", Role: "hash", File: "hash.go", Line: 2, Confidence: 1, Family: "hash", Status: "sound"},
			{ID: "code|Ed25519|sig.go|9", Source: "code", Algorithm: "Ed25519", Role: "signature", File: "sig.go", Line: 9, Confidence: 0.9, Evidence: "<script>alert(1)</script>", Family: "classical", Status: "quantum-vulnerable"},
		},
		Probes: []model.ProbeResult{
			{Host: "example.com", HybridFirstGroup: "X25519", HybridOnlyGroup: "X25519MLKEM768", TLSVersion: "1.3", CertSigAlg: "ECDSA-SHA256", Classification: "downgrade"},
		},
		Mosca: []model.MoscaScore{
			{FindingID: "code|RSA-2048|main.go|12", Risk: "high", DataLifetimeY: 10, MigrationY: 3, Deadline: "2030", Reason: "long-lived data, RSA-2048 deprecated 2030"},
			{FindingID: "code|ECDSA-P256|tls.go|30", Risk: "high", DataLifetimeY: 10, MigrationY: 3, Deadline: "2030", Reason: "long-lived data"},
			{FindingID: "code|Ed25519|sig.go|9", Risk: "medium", DataLifetimeY: 5, MigrationY: 2, Deadline: "2035", Reason: "signatures, forge-later risk"},
		},
		Agility: model.AgilityScore{
			Total: 42, FamilyConcentration: 10, HybridCoverage: 5,
			FallbackPresence: 10, SwapPath: 12, VendorHSMLock: 5,
			Reason: "single-family concentration on classical; one hybrid endpoint",
		},
		Plan: model.Plan{
			RegistryVersion: "2.0.0",
			Waves: []model.Wave{
				{Number: 1, Title: "Hybrid key exchange first", Entries: []model.WaveEntry{
					{FindingID: "code|RSA-2048|main.go|12", Action: "migrate KEX to X25519MLKEM768 (hybrid)", ConfigChange: "tls: enable X25519MLKEM768", ProbeCommand: "pqc probe example.com", Rollback: "remove X25519MLKEM768 from curve list", TimeToSwap: "minutes"},
				}},
				{Number: 2, Title: "Composite signatures", Entries: []model.WaveEntry{
					{FindingID: "code|ECDSA-P256|tls.go|30", Action: "migrate signatures to composite ML-DSA-65", ConfigChange: "cert: reissue composite", ProbeCommand: "pqc probe example.com", Rollback: "reissue ECDSA cert", TimeToSwap: "days"},
				}},
			},
		},
	}
}

func TestBoardContainsRequiredSections(t *testing.T) {
	b := Board(syntheticResult())
	for _, want := range []string{
		"3 of 6 findings use quantum-vulnerable, deprecated or disallowed cryptography", // exposure sentence
		"Sub-384 burn-down",
		"December 30, 2026",
		"guidance, not a mandate",
		"X25519MLKEM768 stays legitimate",
		"42/100", // agility total
		"Family concentration",
		"Hybrid coverage",
		"Fallback presence",
		"Swap path",
		"Vendor / HSM lock",
		"RSA-2048", "ECDSA-P256", "Ed25519", // top 5 findings
		"Hybrid key exchange first", // next wave
		"migrate KEX to X25519MLKEM768",
		"not broken", // Dec 2 wording: RSA is not broken
		"do not present an immediate and widespread threat",
		"Prince", // Prince's gloss labelled as his
	} {
		if !strings.Contains(b, want) {
			t.Errorf("Board missing %q", want)
		}
	}
	// Must not claim quantum-safe: the only allowed occurrences are the
	// disclaimers ("does not claim any system is quantum-safe" /
	// "does not do … or claim any system is quantum-safe").
	withoutDisclaimer := strings.ReplaceAll(strings.ToLower(b), "does not claim any system is quantum-safe", "")
	withoutDisclaimer = strings.ReplaceAll(withoutDisclaimer, "or claim any system is quantum-safe", "")
	if strings.Contains(withoutDisclaimer, "quantum-safe") {
		t.Errorf("Board must never claim quantum-safe")
	}
}

func TestBoardEmptyResult(t *testing.T) {
	b := Board(model.ScanResult{Root: "empty"})
	for _, want := range []string{"0 of 0 findings", "0/100", "No migration waves planned yet"} {
		if !strings.Contains(b, want) {
			t.Errorf("empty Board missing %q", want)
		}
	}
}

func TestHTMLEscapesEvidence(t *testing.T) {
	h := HTML(syntheticResult())
	if strings.Contains(h, "<script>alert(1)</script>") {
		t.Fatalf("HTML contains unescaped script from evidence")
	}
	if !strings.Contains(h, "&lt;script&gt;") {
		t.Fatalf("expected escaped script in HTML")
	}
	// Board too.
	b := Board(syntheticResult())
	if strings.Contains(b, "<script>alert(1)</script>") {
		t.Fatalf("Board contains unescaped script from evidence")
	}
}

func TestMarkdownContents(t *testing.T) {
	m := Markdown(syntheticResult())
	for _, want := range []string{
		"# PQC scan report", "42/100", "RSA-2048", "Hybrid key exchange first",
		"do not present an immediate and widespread threat", "not broken",
	} {
		if !strings.Contains(m, want) {
			t.Errorf("Markdown missing %q", want)
		}
	}
	withoutDisclaimer := strings.ReplaceAll(strings.ToLower(m), "does not claim any system is quantum-safe", "")
	withoutDisclaimer = strings.ReplaceAll(withoutDisclaimer, "or claim any system is quantum-safe", "")
	if strings.Contains(withoutDisclaimer, "quantum-safe") {
		t.Errorf("Markdown must never claim quantum-safe")
	}
}

func TestHTMLIsSelfContained(t *testing.T) {
	h := HTML(syntheticResult())
	for _, bad := range []string{"<script src", "http://", "https://"} {
		if strings.Contains(h, bad) {
			t.Errorf("HTML must have no external assets; contains %q", bad)
		}
	}
	if !strings.Contains(h, "<!DOCTYPE html>") {
		t.Errorf("HTML missing doctype")
	}
}

func TestTopFindingsOrdering(t *testing.T) {
	top := topFindings(syntheticResult(), 5)
	if len(top) != 5 {
		t.Fatalf("top = %d", len(top))
	}
	// High-risk findings first.
	if top[0].Risk != "high" || top[1].Risk != "high" {
		t.Errorf("top findings not risk-ordered: %v %v", top[0].Risk, top[1].Risk)
	}
}

// CA-chain verdicts (v1.2) render in the exposure sentence and the
// probe tables, with the offending CA named and the distrust date
// attached; unverified is never rendered as clean.
func TestReportChainVerdict(t *testing.T) {
	r := syntheticResult()
	r.Probes = []model.ProbeResult{
		{Host: "flagged.example", HybridFirstGroup: "X25519MLKEM768", HybridOnlyGroup: "X25519MLKEM768",
			Classification: "hybrid", ChainStatus: "p256-ca",
			P256CAs: []string{"CN=WE1,O=Google Trust Services"}, CADistrustAfter: "2027-03-15"},
		{Host: "unknown.example", HybridFirstGroup: "X25519MLKEM768", HybridOnlyGroup: "X25519MLKEM768",
			Classification: "hybrid", ChainStatus: "unverified",
			ChainNote: "server presented no CA certificates; the chain above the leaf was not seen"},
	}
	md := Markdown(r)
	for _, want := range []string{
		"1 of 2 probed hosts with a chain verdict chain through an ECDSA P-256 CA",
		"Chrome rejects such chains from 2027-03-15",
		"P-256 CA: CN=WE1,O=Google Trust Services (Chrome rejects such chains from 2027-03-15)",
		"unverified — server presented no CA certificates",
	} {
		if !strings.Contains(md, want) {
			t.Errorf("Markdown missing %q", want)
		}
	}
	html := HTML(r)
	for _, want := range []string{"CA chain", "CN=WE1,O=Google Trust Services", "2027-03-15", "unverified"} {
		if !strings.Contains(html, want) {
			t.Errorf("HTML missing %q", want)
		}
	}
}

// Judge-1/4: clean notes render in report and CBOM; a
// verification-failure probe with a chain verdict but no negotiated
// group still gets a CBOM component.
func TestReportCleanNoteRendered(t *testing.T) {
	r := syntheticResult()
	r.Probes = []model.ProbeResult{
		{Host: "clean.example", HybridFirstGroup: "X25519MLKEM768", Classification: "hybrid",
			ChainStatus: "clean",
			ChainNote:   "an alternate verified path goes through a P-256 CA (CN=P256 Root); a clean path also exists"},
	}
	if md := Markdown(r); !strings.Contains(md, "clean —") || !strings.Contains(md, "P256 Root") {
		t.Errorf("Markdown dropped the clean note")
	}
	if html := HTML(r); !strings.Contains(html, "P256 Root") {
		t.Errorf("HTML dropped the clean note")
	}
}

// Windows root date renders with Microsoft wording in the probe
// table; a mixed root/intermediate scan labels the exposure
// sentence's earliest phrase instead of applying it to all hosts.
func TestReportWindowsRootVerdict(t *testing.T) {
	r := syntheticResult()
	r.Probes = []model.ProbeResult{
		{Host: "root.example", HybridFirstGroup: "X25519MLKEM768", HybridOnlyGroup: "X25519MLKEM768",
			Classification: "hybrid", ChainStatus: "p256-ca",
			P256CAs: []string{"CN=P256 Root"}, CADistrustAfter: "2027-02-23",
			CADistrustProgram: "Microsoft Trusted Root Program (Windows)", CARootDistrustAfter: "2027-02-23"},
		{Host: "inter.example", HybridFirstGroup: "X25519MLKEM768", HybridOnlyGroup: "X25519MLKEM768",
			Classification: "hybrid", ChainStatus: "p256-ca",
			P256CAs: []string{"CN=P256 Inter"}, CADistrustAfter: "2027-03-15",
			CADistrustProgram: "Chrome Root Program"},
	}
	md := Markdown(r)
	for _, want := range []string{
		"P-256 CA: CN=P256 Root (Windows removes trust in such P-256 roots from 2027-02-23)",
		"P-256 CA: CN=P256 Inter (Chrome rejects such chains from 2027-03-15)",
		"(earliest: Windows removes trust in such P-256 roots from 2027-02-23; per-host dates in the probe table)",
	} {
		if !strings.Contains(md, want) {
			t.Errorf("Markdown missing %q", want)
		}
	}
}
