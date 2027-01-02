package score

import (
	"os"
	"strings"
	"testing"

	"github.com/tamtunnel/pqc-scan/internal/model"
	"github.com/tamtunnel/pqc-scan/internal/registry"
)

func testRegistry(t *testing.T) *model.Registry {
	t.Helper()
	reg, err := registry.Load()
	if err != nil {
		t.Fatalf("registry.Load() failed: %v", err)
	}
	return reg.Model()
}

func TestMoscaHighForRSA2048LongLifetime(t *testing.T) {
	reg := testRegistry(t)
	findings := []model.Finding{{ID: "f1", Algorithm: "RSA-2048", Role: "key-establishment"}}
	scores := Mosca(findings, reg, 15, 2)
	if len(scores) != 1 {
		t.Fatalf("len(scores) = %d, want 1", len(scores))
	}
	s := scores[0]
	if s.Risk != "high" {
		t.Errorf("Risk = %q, want high (reason: %s)", s.Risk, s.Reason)
	}
	if s.Deadline != "2032-12-31" {
		t.Errorf("Deadline = %q, want 2032-12-31 (registry disallowed_after; 15y+2y crosses it)", s.Deadline)
	}
	if s.DataLifetimeY != 15 || s.MigrationY != 2 {
		t.Errorf("lifetime/migration = %d/%d, want 15/2", s.DataLifetimeY, s.MigrationY)
	}
	// The hybrid replacement is high-confidence, so no residual risk.
	if s.ResidualRisk != "" {
		t.Errorf("ResidualRisk = %q, want empty", s.ResidualRisk)
	}
}

func TestMoscaHorizonBands(t *testing.T) {
	reg := testRegistry(t)
	cases := []struct {
		lifetime, migration int
		wantRisk            string
		wantDeadline        string
	}{
		// Anchored at the registry date (2026-12-30); RSA-2048 is
		// deprecated after 2028-12-31, disallowed after 2032-12-31.
		{0, 1, "low", "2032-12-31"},  // horizon inside deprecation, short migration
		{2, 1, "high", "2028-12-31"}, // crosses deprecation
		{8, 2, "high", "2032-12-31"}, // crosses disallowance
	}
	for _, tc := range cases {
		scores := Mosca([]model.Finding{{ID: "f1", Algorithm: "RSA-2048", Role: "key-establishment"}}, reg, tc.lifetime, tc.migration)
		if scores[0].Risk != tc.wantRisk {
			t.Errorf("lifetime=%d migration=%d: Risk = %q, want %q (%s)", tc.lifetime, tc.migration, scores[0].Risk, tc.wantRisk, scores[0].Reason)
		}
		if scores[0].Deadline != tc.wantDeadline {
			t.Errorf("lifetime=%d migration=%d: Deadline = %q, want %q", tc.lifetime, tc.migration, scores[0].Deadline, tc.wantDeadline)
		}
	}
}

func TestMoscaBrokenWeakAndApproved(t *testing.T) {
	reg := testRegistry(t)
	findings := []model.Finding{
		{ID: "b1", Algorithm: "MD5", Role: "hash"},
		{ID: "b2", Algorithm: "SHA-1", Role: "hash"},
		{ID: "b3", Algorithm: "AES-256-GCM", Role: "symmetric"},
		{ID: "b4", Algorithm: "ML-KEM-768", Role: "key-establishment"},
	}
	scores := Mosca(findings, reg, 10, 2)
	want := map[string]string{"b1": "high", "b2": "medium", "b3": "low", "b4": "low"}
	for _, s := range scores {
		if s.Risk != want[s.FindingID] {
			t.Errorf("%s: Risk = %q, want %q (%s)", s.FindingID, s.Risk, want[s.FindingID], s.Reason)
		}
	}
}

func TestMoscaResidualRiskOnWatch(t *testing.T) {
	reg := testRegistry(t)
	// HQC-256 itself is status watch: medium risk, and the residual
	// uncertainty must be printed, not hidden.
	scores := Mosca([]model.Finding{{ID: "w1", Algorithm: "HQC-256", Role: "key-establishment"}}, reg, 5, 1)
	if scores[0].Risk != "medium" {
		t.Errorf("Risk = %q, want medium", scores[0].Risk)
	}
	if !strings.Contains(scores[0].ResidualRisk, "high replacement uncertainty") {
		t.Errorf("ResidualRisk = %q, want it to name high replacement uncertainty", scores[0].ResidualRisk)
	}
}

func TestMoscaResidualRiskFollowsRegistryDowngrade(t *testing.T) {
	// With ML-KEM-768 confidence lowered, a finding whose primary
	// replacement is ML-KEM-768 gains residual risk — registry edit only.
	downgraded := downgradeMLKEM768(t)
	findings := []model.Finding{{ID: "m1", Algorithm: "ML-KEM-512", Role: "key-establishment"}}
	before := Mosca(findings, testRegistry(t), 5, 1)
	if before[0].ResidualRisk != "" {
		t.Fatalf("baseline ResidualRisk = %q, want empty", before[0].ResidualRisk)
	}
	after := Mosca(findings, downgraded, 5, 1)
	if !strings.Contains(after[0].ResidualRisk, "high replacement uncertainty") {
		t.Errorf("downgraded ResidualRisk = %q, want high replacement uncertainty", after[0].ResidualRisk)
	}
}

func TestMoscaUnknownAlgorithm(t *testing.T) {
	reg := testRegistry(t)
	scores := Mosca([]model.Finding{{ID: "u1", Algorithm: "UNKNOWN-FOO", Role: "signature"}}, reg, 5, 1)
	if scores[0].Risk != "medium" {
		t.Errorf("Risk = %q, want medium for an unknown algorithm", scores[0].Risk)
	}
	if scores[0].ResidualRisk == "" {
		t.Error("ResidualRisk is empty for an unknown algorithm, want it set")
	}
}

// downgradeMLKEM768 returns a registry with ML-KEM-768 confidence
// lowered to medium and status watch — the registry-downgrade fixture.
// It reads the real algorithms.yaml (sibling package directory; go test
// runs with cwd = this package dir) and edits bytes only.
func downgradeMLKEM768(t *testing.T) *model.Registry {
	t.Helper()
	data, err := os.ReadFile("../registry/algorithms.yaml")
	if err != nil {
		t.Fatal(err)
	}
	const block = "  - id: ML-KEM-768\n    family: structured-lattice\n    assumption: Module-LWE\n    standard: FIPS 203\n    status: approved\n    confidence: high"
	if strings.Count(string(data), block) != 1 {
		t.Fatal("ML-KEM-768 block not found exactly once in algorithms.yaml")
	}
	downgraded := strings.Replace(string(data), block,
		"  - id: ML-KEM-768\n    family: structured-lattice\n    assumption: Module-LWE\n    standard: FIPS 203\n    status: watch\n    confidence: medium", 1)
	reg, err := registry.LoadFromBytes([]byte(downgraded))
	if err != nil {
		t.Fatalf("LoadFromBytes(downgraded) failed: %v", err)
	}
	return reg.Model()
}

// --- agility ---

func pureSingleFamily() []model.Finding {
	return []model.Finding{
		{ID: "a1", Algorithm: "ML-KEM-768", Role: "key-establishment", File: "kex.go"},
		{ID: "a2", Algorithm: "ML-DSA-65", Role: "signature", File: "sig.go"},
	}
}

func TestAgilityPureSingleFamilyBelow60(t *testing.T) {
	reg := testRegistry(t)
	s := Agility(pureSingleFamily(), nil, reg)
	if s.Total >= 60 {
		t.Errorf("Total = %d, want < 60 for a pure single-family system with no hybrid/fallback", s.Total)
	}
	if s.FamilyConcentration != 0 {
		t.Errorf("FamilyConcentration = %d, want 0 (100%% single family)", s.FamilyConcentration)
	}
	if s.HybridCoverage != 0 {
		t.Errorf("HybridCoverage = %d, want 0 (no probe data)", s.HybridCoverage)
	}
	if s.FallbackPresence != 0 {
		t.Errorf("FallbackPresence = %d, want 0 (no classical fallback)", s.FallbackPresence)
	}
	for _, comp := range []string{"family_concentration", "hybrid_coverage", "fallback_presence", "swap_path", "vendor_hsm_lock"} {
		if !strings.Contains(s.Reason, comp) {
			t.Errorf("Reason %q does not print component %q", s.Reason, comp)
		}
	}
	t.Logf("pure single-family agility: total=%d reason=%q", s.Total, s.Reason)
}

func TestAgilityHybridScoresHigherThanPure(t *testing.T) {
	reg := testRegistry(t)
	pure := Agility(pureSingleFamily(), nil, reg)
	hybrid := append(append([]model.Finding{}, pureSingleFamily()...),
		model.Finding{ID: "b3", Algorithm: "X25519", Role: "key-establishment", File: "kex.go"})
	probes := []model.ProbeResult{{
		Host: "example.com", HybridFirstGroup: "X25519MLKEM768",
		HybridOnlyGroup: "X25519MLKEM768", TLSVersion: "1.3", Classification: "hybrid",
	}}
	mixed := Agility(hybrid, probes, reg)
	if mixed.Total <= pure.Total {
		t.Errorf("hybrid+fallback total=%d, want > pure total=%d", mixed.Total, pure.Total)
	}
	if mixed.HybridCoverage != 25 {
		t.Errorf("HybridCoverage = %d, want 25 (hybrid probe)", mixed.HybridCoverage)
	}
	// Fallback is 0 here (judge M8): the X25519 finding is itself
	// quantum-vulnerable, so it cannot earn fallback credit — a
	// classical finding alongside PQC is a risk, not a fallback.
	// Fallback credit needs a hybrid finding or a probe that proves a
	// fallback (see TestAgilityDowngradeProbeHalfCredit). The hybrid
	// repo still scores above pure via hybrid coverage.
	if mixed.FallbackPresence != 0 {
		t.Errorf("FallbackPresence = %d, want 0 (X25519 is vulnerable, not a fallback)", mixed.FallbackPresence)
	}
	// Total is the sum of the components unless the 40-point cap for
	// vulnerable findings applies (judge M8); the cap is printed in
	// the reason when it bites.
	sum := mixed.FamilyConcentration + mixed.HybridCoverage + mixed.FallbackPresence + mixed.SwapPath + mixed.VendorHSMLock
	if mixed.Total != sum && !(mixed.Total == 40 && strings.Contains(mixed.Reason, "capped at 40")) {
		t.Errorf("Total %d != sum of components %d (and no cap applies)", mixed.Total, sum)
	}
	t.Logf("hybrid+fallback agility: total=%d reason=%q", mixed.Total, mixed.Reason)
}

func TestAgilityEmptyFindings(t *testing.T) {
	reg := testRegistry(t)
	s := Agility(nil, nil, reg)
	if s.Total != 0 {
		t.Errorf("Total = %d, want 0 for empty findings (judge r2 m11: no crypto to be agile about)", s.Total)
	}
	if !strings.Contains(s.Reason, "no crypto found — agility not applicable") {
		t.Errorf("Reason = %q, want it to say agility is not applicable", s.Reason)
	}
	for _, c := range []int{s.FamilyConcentration, s.HybridCoverage, s.FallbackPresence, s.SwapPath, s.VendorHSMLock} {
		if c != 0 {
			t.Errorf("empty-inventory component = %d, want 0", c)
		}
	}
}

func TestAgilityDowngradeProbeHalfCredit(t *testing.T) {
	reg := testRegistry(t)
	probes := []model.ProbeResult{{
		Host: "example.com", HybridFirstGroup: "X25519",
		HybridOnlyGroup: "X25519MLKEM768", TLSVersion: "1.3", Classification: "downgrade",
	}}
	s := Agility(pureSingleFamily(), probes, reg)
	// Downgrade = half hybrid credit (12 or 13 of 25) and proves a
	// classical fallback exists (20/20).
	if s.HybridCoverage < 12 || s.HybridCoverage > 13 {
		t.Errorf("HybridCoverage = %d, want 12-13 for a downgrade probe", s.HybridCoverage)
	}
	if s.FallbackPresence != 20 {
		t.Errorf("FallbackPresence = %d, want 20 (downgrade proves a fallback path)", s.FallbackPresence)
	}
}

// Judge M8: the gaming repro. A pure ML-KEM repo must not score
// HIGHER than the same repo with a HIGH-risk RSA-2048 finding added
// — the vulnerable finding itself must never earn fallback or
// diversity credit (it is excluded from the countable set), so adding
// RSA does not raise agility. And when the raw total would exceed 40,
// the cap bites and says so.
func TestAgilityGameRepoScoresBelowPure(t *testing.T) {
	reg := testRegistry(t)
	pure := Agility([]model.Finding{
		{ID: "a1", Algorithm: "ML-KEM-768", Role: "key-establishment", File: "kex.go"},
	}, nil, reg)
	game := Agility([]model.Finding{
		{ID: "a1", Algorithm: "ML-KEM-768", Role: "key-establishment", File: "kex.go"},
		{ID: "a2", Algorithm: "RSA-2048", Role: "key-establishment", File: "tls.go"},
		{ID: "a3", Algorithm: "SHA-256", Role: "hash", File: "hash.go"},
	}, nil, reg)
	if game.Total > pure.Total {
		t.Errorf("game repo agility=%d, want <= pure repo agility=%d (adding RSA must not raise agility)", game.Total, pure.Total)
	}
	if game.Total >= 60 {
		t.Errorf("game repo agility=%d, want < 60 while a quantum-vulnerable finding is present", game.Total)
	}
	// Cap variant: the same game repo plus a real hybrid finding and
	// a hybrid probe would score well over 40 raw — the cap must
	// hold it at 40 and say so.
	capped := Agility([]model.Finding{
		{ID: "a1", Algorithm: "ML-KEM-768", Role: "key-establishment", File: "kex.go"},
		{ID: "a2", Algorithm: "RSA-2048", Role: "key-establishment", File: "tls.go"},
		{ID: "a3", Algorithm: "X25519MLKEM768", Role: "key-establishment", File: "tls.go"},
	}, []model.ProbeResult{{
		Host: "example.com", HybridFirstGroup: "X25519MLKEM768",
		HybridOnlyGroup: "X25519MLKEM768", TLSVersion: "1.3", Classification: "hybrid",
	}}, reg)
	if capped.Total != 40 {
		t.Errorf("capped game repo agility=%d, want exactly 40", capped.Total)
	}
	if !strings.Contains(capped.Reason, "capped at 40") {
		t.Errorf("capped game repo reason=%q, want it to say the total is capped at 40", capped.Reason)
	}
	t.Logf("pure=%d game=%d capped=%d", pure.Total, game.Total, capped.Total)
}
