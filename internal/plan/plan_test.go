package plan

import (
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"testing"

	"github.com/tamtunnel/pqc-scan/internal/model"
	"github.com/tamtunnel/pqc-scan/internal/registry"
	"github.com/tamtunnel/pqc-scan/internal/score"
)

func testFindings() []model.Finding {
	return []model.Finding{
		{ID: "f1", Algorithm: "RSA-2048", Role: "key-establishment", File: "tls.go", Host: "example.com"},
		{ID: "f2", Algorithm: "ECDSA-P256", Role: "signature", File: "sign.go"},
	}
}

func testRegistry(t *testing.T) *model.Registry {
	t.Helper()
	reg, err := registry.Load()
	if err != nil {
		t.Fatalf("registry.Load() failed: %v", err)
	}
	return reg.Model()
}

func buildPlan(t *testing.T, findings []model.Finding, reg *model.Registry) model.Plan {
	t.Helper()
	mosca := score.Mosca(findings, reg, 10, 2)
	agility := score.Agility(findings, nil, reg)
	return Build(findings, mosca, agility, reg)
}

func waveByNumber(p model.Plan, n int) (model.Wave, bool) {
	for _, w := range p.Waves {
		if w.Number == n {
			return w, true
		}
	}
	return model.Wave{}, false
}

func TestBuildBasic(t *testing.T) {
	reg := testRegistry(t)
	p := buildPlan(t, testFindings(), reg)

	if p.RegistryVersion != "2.0.1" {
		t.Errorf("RegistryVersion = %q, want 2.0.1", p.RegistryVersion)
	}
	if len(p.Waves) != 4 {
		t.Fatalf("len(Waves) = %d, want 4: %+v", len(p.Waves), p.Waves)
	}
	for i, w := range p.Waves {
		if w.Number != i+1 {
			t.Errorf("Waves[%d].Number = %d, want %d", i, w.Number, i+1)
		}
	}
	if !p.SingleFamilyFlag {
		t.Error("SingleFamilyFlag = false, want true (100% of KEX and signatures rest on the classical family)")
	}

	// Wave 1: KEX hybrid first, never pure PQC.
	w1, _ := waveByNumber(p, 1)
	if len(w1.Entries) == 0 {
		t.Fatal("wave 1 has no entries")
	}
	for _, e := range w1.Entries {
		if !strings.Contains(e.Action, "hybrid") {
			t.Errorf("wave 1 entry %q does not name a hybrid target", e.Action)
		}
		if strings.Contains(e.Action, "migrate KEX to ML-KEM") {
			t.Errorf("wave 1 entry %q migrates KEX to pure ML-KEM", e.Action)
		}
	}
	if w1.Entries[0].Action != "migrate KEX to X25519MLKEM768 (hybrid)" {
		t.Errorf("wave 1 action = %q, want hybrid migration", w1.Entries[0].Action)
	}

	// Wave 2: signatures pure on the baseline registry (high confidence).
	w2, _ := waveByNumber(p, 2)
	if len(w2.Entries) == 0 {
		t.Fatal("wave 2 has no entries")
	}
	for _, e := range w2.Entries {
		if strings.Contains(e.Action, "composite") {
			t.Errorf("baseline wave 2 entry %q is composite, want pure", e.Action)
		}
	}
	if !strings.Contains(w2.Entries[0].Action, "ML-DSA-65") {
		t.Errorf("wave 2 action = %q, want it to name the registry replacement", w2.Entries[0].Action)
	}

	// Wave 3: diversification names a second-family backup.
	w3, _ := waveByNumber(p, 3)
	if len(w3.Entries) == 0 {
		t.Fatal("wave 3 has no entries")
	}
	joined := ""
	for _, e := range w3.Entries {
		joined += e.Action + "\n"
		if !strings.Contains(e.Action, "backup") {
			t.Errorf("wave 3 entry %q does not name a backup", e.Action)
		}
	}
	if !strings.Contains(joined, "HQC-256") {
		t.Errorf("wave 3 does not name the code-based KEX backup HQC-256:\n%s", joined)
	}
	if !strings.Contains(joined, "SLH-DSA") {
		t.Errorf("wave 3 does not name the hash-based signature backup SLH-DSA:\n%s", joined)
	}

	// Wave 4: code/firmware signing audit exists.
	w4, _ := waveByNumber(p, 4)
	if len(w4.Entries) == 0 {
		t.Fatal("wave 4 has no entries")
	}

	// Every entry carries a complete swap runbook.
	for _, w := range p.Waves {
		for _, e := range w.Entries {
			if e.ConfigChange == "" {
				t.Errorf("wave %d entry %q: empty ConfigChange", w.Number, e.Action)
			}
			if e.ProbeCommand == "" {
				t.Errorf("wave %d entry %q: empty ProbeCommand", w.Number, e.Action)
			}
			if e.Rollback == "" {
				t.Errorf("wave %d entry %q: empty Rollback", w.Number, e.Action)
			}
			if e.TimeToSwap == "" {
				t.Errorf("wave %d entry %q: empty TimeToSwap", w.Number, e.Action)
			}
		}
	}
	// Host findings get a live probe command.
	if w1.Entries[0].ProbeCommand != "pqc probe example.com:443" {
		t.Errorf("ProbeCommand = %q, want %q", w1.Entries[0].ProbeCommand, "pqc probe example.com:443")
	}
}

func TestBuildNoPureKEXAcrossAllWaves(t *testing.T) {
	reg := testRegistry(t)
	findings := []model.Finding{
		{ID: "k1", Algorithm: "X25519", Role: "key-establishment", File: "a.go"},
		{ID: "k2", Algorithm: "ML-KEM-768", Role: "key-establishment", File: "b.go"},
		{ID: "k3", Algorithm: "DH", Role: "key-establishment", File: "c.go"},
	}
	p := buildPlan(t, findings, reg)
	for _, w := range p.Waves {
		for _, e := range w.Entries {
			if strings.Contains(e.Action, "migrate KEX to ML-KEM") ||
				strings.Contains(e.Action, "migrate KEX to HQC") {
				t.Errorf("wave %d entry migrates KEX to pure PQC: %q", w.Number, e.Action)
			}
		}
	}
}

// downgradedRegistryBytes returns algorithms.yaml with ML-KEM-768
// confidence lowered to medium and status watch — a registry edit only,
// no code change.
func downgradedRegistryBytes(t *testing.T) []byte {
	t.Helper()
	data, err := os.ReadFile("../registry/algorithms.yaml")
	if err != nil {
		t.Fatal(err)
	}
	const block = "  - id: ML-KEM-768\n    family: structured-lattice\n    assumption: Module-LWE\n    standard: FIPS 203\n    status: approved\n    confidence: high"
	if strings.Count(string(data), block) != 1 {
		t.Fatal("ML-KEM-768 block not found exactly once in algorithms.yaml")
	}
	return []byte(strings.Replace(string(data), block,
		"  - id: ML-KEM-768\n    family: structured-lattice\n    assumption: Module-LWE\n    standard: FIPS 203\n    status: watch\n    confidence: medium", 1))
}

func TestRegistryDowngradeRescore(t *testing.T) {
	findings := testFindings()

	// Baseline: high confidence — signatures migrate pure.
	baseline := buildPlan(t, findings, testRegistry(t))
	w2base, ok := waveByNumber(baseline, 2)
	if !ok || len(w2base.Entries) == 0 {
		t.Fatal("baseline wave 2 missing")
	}
	for _, e := range w2base.Entries {
		if strings.Contains(e.Action, "composite") {
			t.Errorf("baseline wave 2 entry is composite, want pure: %q", e.Action)
		}
	}

	// Downgraded registry: ML-KEM-768 (same family as the ML-DSA
	// replacement) is now watch/medium — composite/dual must move up,
	// with no code change: only the registry bytes differ.
	dreg, err := registry.LoadFromBytes(downgradedRegistryBytes(t))
	if err != nil {
		t.Fatalf("LoadFromBytes(downgraded) failed: %v", err)
	}
	if e, ok := dreg.Lookup("ML-KEM-768"); !ok || e.Status != "watch" || e.Confidence != "medium" {
		t.Fatalf("downgraded lookup = %+v ok=%v, want status watch / confidence medium", e, ok)
	}
	downgraded := buildPlan(t, findings, dreg.Model())
	w2down, ok := waveByNumber(downgraded, 2)
	if !ok || len(w2down.Entries) == 0 {
		t.Fatal("downgraded wave 2 missing")
	}
	composite := 0
	for _, e := range w2down.Entries {
		if strings.Contains(e.Action, "composite/dual") {
			composite++
		} else if strings.Contains(e.Action, "migrate signatures to ML-DSA") {
			t.Errorf("downgraded wave 2 entry is still pure: %q", e.Action)
		}
	}
	if composite == 0 {
		t.Errorf("downgraded wave 2 has no composite/dual entries: %+v", w2down.Entries)
	}
	// Composite entries sort first within wave 2 (they moved up).
	if composite > 0 && !strings.Contains(w2down.Entries[0].Action, "composite/dual") {
		t.Errorf("downgraded wave 2 first entry is not composite: %q", w2down.Entries[0].Action)
	}
	// KEX stays hybrid under the downgrade.
	w1down, _ := waveByNumber(downgraded, 1)
	for _, e := range w1down.Entries {
		if !strings.Contains(e.Action, "hybrid") {
			t.Errorf("downgraded wave 1 entry lost its hybrid target: %q", e.Action)
		}
	}
}

// TestNoLiteralAlgorithmComparisons enforces the architecture rule that
// scorer, planner and policy code never compare against a literal
// algorithm name (e.g. `== "ML-KEM"`, `case "RSA-2048"`). They must read
// the registry and use Status / Family / Confidence / SwapCost / Role
// fields. Only non-test source files are scanned: tests legitimately
// assert on expected algorithm strings.
func TestNoLiteralAlgorithmComparisons(t *testing.T) {
	_, thisFile, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("runtime.Caller failed")
	}
	planDir := filepath.Dir(thisFile)
	pkgDirs := []string{
		filepath.Join(planDir, "..", "registry"),
		filepath.Join(planDir, "..", "probe"),
		filepath.Join(planDir, "..", "score"),
		planDir,
	}
	// Algorithm-name prefixes (case-sensitive). Status/family/role
	// values such as "classical", "hybrid", "config" are NOT in this
	// list: comparing against registry field values is the sanctioned
	// pattern.
	forbidden := []string{
		"ML-KEM", "ML-DSA", "SLH-DSA", "HQC", "FN-DSA",
		"RSA", "ECDSA", "Ed25519", "X25519", "ECDH", "DH",
		"AES", "SHA", "MD5", "DES", "3DES", "bcrypt", "HMAC",
		"CSPRNG", "PRNG", "LMS", "XMSS", "ChaCha", "Curve25519",
		"P-256", "P-384", "P-521", "secp",
	}
	cmpRe := regexp.MustCompile(`(==|case)\s*"([^"]*)"`)
	for _, dir := range pkgDirs {
		entries, err := os.ReadDir(dir)
		if err != nil {
			t.Fatal(err)
		}
		for _, de := range entries {
			name := de.Name()
			if !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
				continue
			}
			path := filepath.Join(dir, name)
			data, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			for i, line := range strings.Split(string(data), "\n") {
				for _, m := range cmpRe.FindAllStringSubmatch(line, -1) {
					lit := m[2]
					for _, prefix := range forbidden {
						if strings.HasPrefix(lit, prefix) {
							t.Errorf("%s:%d: literal algorithm comparison %q (prefix %q) — use registry Lookup + Status/Family fields instead", path, i+1, m[0], prefix)
						}
					}
				}
			}
		}
	}
}

func TestBuildEmptyFindings(t *testing.T) {
	reg := testRegistry(t)
	p := Build(nil, nil, model.AgilityScore{Total: 50}, reg)
	if len(p.Waves) != 0 {
		t.Errorf("len(Waves) = %d, want 0 for empty findings", len(p.Waves))
	}
	if p.RegistryVersion != "2.0.1" {
		t.Errorf("RegistryVersion = %q, want 2.0.1", p.RegistryVersion)
	}
	if p.SingleFamilyFlag {
		t.Error("SingleFamilyFlag = true for empty findings, want false")
	}
}

// Judge M7 (defense in depth): even if a registry with a bogus
// candidate somehow reaches the planner (load-time validation is the
// first line), the candidate must never appear in a wave or runbook.
func TestBuildBogusCandidateNeverPlanned(t *testing.T) {
	reg := &model.Registry{
		Version: "2.0.1",
		Algorithms: []model.AlgorithmEntry{
			{ID: "RSA-2048", Family: "classical", Status: "quantum-vulnerable", Confidence: "high", Role: []string{"key-establishment"}, SwapCost: "config",
				ReplacementCandidates: []model.ReplacementCandidate{
					{ID: "BOGUS-999", Family: "hybrid", Note: "typo"},
					{ID: "X25519MLKEM768", Family: "hybrid", Note: "hybrid"},
				}},
			{ID: "X25519MLKEM768", Family: "hybrid", Status: "approved", Confidence: "high", Role: []string{"key-establishment"}, SwapCost: "config"},
			{ID: "ML-KEM-768", Family: "structured-lattice", Status: "approved", Confidence: "high", Role: []string{"key-establishment"}, SwapCost: "config"},
		},
	}
	findings := []model.Finding{{ID: "f1", Algorithm: "RSA-2048", Role: "key-establishment", File: "tls.go"}}
	p := buildPlan(t, findings, reg)
	for _, w := range p.Waves {
		for _, e := range w.Entries {
			for _, field := range []string{e.Action, e.ConfigChange, e.ProbeCommand, e.Rollback} {
				if strings.Contains(field, "BOGUS-999") {
					t.Fatalf("wave %d entry mentions BOGUS-999: %+v", w.Number, e)
				}
			}
		}
	}
}
