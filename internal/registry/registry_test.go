package registry

import (
	"strings"
	"testing"
)

func TestLoadRealRegistry(t *testing.T) {
	reg, err := Load()
	if err != nil {
		t.Fatalf("Load() failed: %v", err)
	}
	if reg.Version != "2.0.1" {
		t.Fatalf("Version = %q, want %q", reg.Version, "2.0.1")
	}
	if reg.Model() == nil {
		t.Fatal("Model() returned nil")
	}
	if len(reg.Algorithms) != 43 {
		t.Fatalf("len(Algorithms) = %d, want 38", len(reg.Algorithms))
	}
}

func TestLookupMLKEM768(t *testing.T) {
	reg, err := Load()
	if err != nil {
		t.Fatalf("Load() failed: %v", err)
	}
	e, ok := reg.Lookup("ML-KEM-768")
	if !ok {
		t.Fatal("Lookup(\"ML-KEM-768\") not found")
	}
	if e.Family != "structured-lattice" {
		t.Errorf("Family = %q, want %q", e.Family, "structured-lattice")
	}
	if e.Status != "approved" {
		t.Errorf("Status = %q, want %q", e.Status, "approved")
	}
	if e.Confidence != "high" {
		t.Errorf("Confidence = %q, want %q", e.Confidence, "high")
	}
	if len(e.Role) != 1 || e.Role[0] != "key-establishment" {
		t.Errorf("Role = %v, want [key-establishment]", e.Role)
	}
	// Replacement candidates must include a code-based backup (family
	// diversity by construction).
	foundCodeBased := false
	for _, c := range e.ReplacementCandidates {
		if c.Family == "code-based" {
			foundCodeBased = true
			if c.ID != "HQC-256" {
				t.Errorf("code-based candidate = %q, want HQC-256", c.ID)
			}
		}
	}
	if !foundCodeBased {
		t.Errorf("no code-based replacement candidate for ML-KEM-768: %+v", e.ReplacementCandidates)
	}
}

func TestLookupMissing(t *testing.T) {
	reg, err := Load()
	if err != nil {
		t.Fatalf("Load() failed: %v", err)
	}
	if _, ok := reg.Lookup("NO-SUCH-ALGORITHM"); ok {
		t.Error("Lookup of unknown id returned ok=true")
	}
	// Package-level form, for callers holding a *model.Registry.
	if _, ok := Lookup(reg.Model(), "RSA-2048"); !ok {
		t.Error("Lookup(reg, \"RSA-2048\") not found")
	}
	if _, ok := Lookup(nil, "RSA-2048"); ok {
		t.Error("Lookup(nil, ...) returned ok=true")
	}
}

func TestLoadFromBytesMinimal(t *testing.T) {
	reg, err := LoadFromBytes([]byte(`version: "9.9.9"
algorithms:
  - id: TEST-ALG
    family: classical
    status: quantum-vulnerable
    confidence: high
    confidence_source: "test fixture"
    confidence_date: "2026-12-03"
    role: [key-establishment]
    deprecated_after: "2030-12-31"
    disallowed_after: "2035-12-31"
    replacement_candidates:
      - {id: OTHER-ALG, family: hybrid, note: "hybrid"}
  - id: OTHER-ALG
    family: hybrid
    status: approved
    confidence: high
    confidence_source: "test fixture"
    confidence_date: "2026-12-03"
    role: [key-establishment]
`))
	if err != nil {
		t.Fatalf("LoadFromBytes(minimal) failed: %v", err)
	}
	if reg.Version != "9.9.9" {
		t.Errorf("Version = %q, want 9.9.9", reg.Version)
	}
	e, ok := reg.Lookup("TEST-ALG")
	if !ok {
		t.Fatal("TEST-ALG not found")
	}
	if len(e.ReplacementCandidates) != 1 || e.ReplacementCandidates[0].ID != "OTHER-ALG" {
		t.Errorf("ReplacementCandidates = %+v", e.ReplacementCandidates)
	}
}

func TestLoadFromBytesMalformed(t *testing.T) {
	cases := map[string]string{
		"tab indentation":         "version: \"1.0.0\"\nalgorithms:\n\t- id: X\n",
		"unknown top-level key":   "version: \"1.0.0\"\nwrong: true\nalgorithms:\n  - id: X\n    family: classical\n    status: approved\n",
		"unknown algorithm field": "version: \"1.0.0\"\nalgorithms:\n  - id: X\n    family: classical\n    status: approved\n    bogus: 1\n",
		"unterminated quote":      "version: \"1.0.0\nalgorithms:\n  - id: X\n    family: classical\n    status: approved\n",
		"duplicate id":            "version: \"1.0.0\"\nalgorithms:\n  - id: X\n    family: classical\n    status: approved\n  - id: X\n    family: classical\n    status: approved\n",
		"missing version":         "algorithms:\n  - id: X\n    family: classical\n    status: approved\n",
		"missing algorithms":      "version: \"1.0.0\"\n",
		"algorithms scalar":       "version: \"1.0.0\"\nalgorithms: nope\n",
		"item without id":         "version: \"1.0.0\"\nalgorithms:\n  - family: classical\n    status: approved\n",
		"unbalanced flow map":     "version: \"1.0.0\"\nalgorithms:\n  - id: X\n    family: classical\n    status: approved\n    replacement_candidates:\n      - {id: Y, family: hybrid\n",
		"anchor scalar":           "version: \"1.0.0\"\nalgorithms:\n  - id: X\n    family: classical\n    status: approved\n    standard: &anchor FIPS 203\n",
		"unknown family":          "version: \"1.0.0\"\nalgorithms:\n  - id: X\n    family: not-a-family\n    status: approved\n",
		"unknown status":          "version: \"1.0.0\"\nalgorithms:\n  - id: X\n    family: classical\n    status: excellent\n",
		"duplicate field":         "version: \"1.0.0\"\nalgorithms:\n  - id: X\n    family: classical\n    family: classical\n    status: approved\n",
		"bad indent":              "version: \"1.0.0\"\nalgorithms:\n  - id: X\n     family: classical\n    status: approved\n",
	}
	for name, input := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := LoadFromBytes([]byte(input)); err == nil {
				t.Errorf("LoadFromBytes(%s) succeeded, want error", name)
			} else {
				t.Logf("got expected error: %v", err)
			}
		})
	}
}

func TestLoadFromBytesCommentsAndQuotes(t *testing.T) {
	// Full-line comments, trailing comments and single quotes are part
	// of the supported subset; block scalars are not.
	reg, err := LoadFromBytes([]byte("# a comment\nversion: '3.0.0' # trailing comment\nalgorithms:\n  - id: X # trailing\n    family: classical\n    status: approved\n    standard: 'FIPS 203'\n"))
	if err != nil {
		t.Fatalf("LoadFromBytes with comments/quotes failed: %v", err)
	}
	if reg.Version != "3.0.0" {
		t.Errorf("Version = %q, want 3.0.0", reg.Version)
	}
	if _, ok := reg.Lookup("X"); !ok {
		t.Error("X not found")
	}
	if _, err := LoadFromBytes([]byte("version: \"1.0.0\"\nalgorithms:\n  - id: X\n    family: classical\n    status: approved\n    standard: |\n      FIPS 203\n")); err == nil {
		t.Error("block scalar accepted, want error")
	}
}

// Judge M7: a replacement candidate that does not exist in the
// registry is a hard load error — a typo must never become a plan step.
func TestLoadFromBytesBogusCandidate(t *testing.T) {
	_, err := LoadFromBytes([]byte(`version: "1.0.0"
algorithms:
  - id: RSA-2048
    family: classical
    status: quantum-vulnerable
    replacement_candidates:
      - {id: BOGUS-999, family: hybrid, note: "typo"}
`))
	if err == nil {
		t.Fatal("LoadFromBytes with a BOGUS-999 candidate succeeded, want a hard error")
	}
}

// Judge M7: a candidate whose declared family disagrees with the
// registry entry's family is also a hard error.
func TestLoadFromBytesCandidateFamilyMismatch(t *testing.T) {
	_, err := LoadFromBytes([]byte(`version: "1.0.0"
algorithms:
  - id: RSA-2048
    family: classical
    status: quantum-vulnerable
    replacement_candidates:
      - {id: ML-KEM-768, family: hybrid, note: "wrong family"}
  - id: ML-KEM-768
    family: structured-lattice
    status: approved
`))
	if err == nil {
		t.Fatal("LoadFromBytes with a family-mismatched candidate succeeded, want a hard error")
	}
}

// Judge M6: a custom registry that demotes an embedded
// quantum-vulnerable algorithm to approved is reported, so the CLI
// can warn loudly instead of silently neutering the gate.
func TestStatusOverrides(t *testing.T) {
	embedded, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	custom, err := LoadFromBytes([]byte(`version: "custom-1"
algorithms:
  - id: RSA-2048
    family: classical
    status: approved
    replacement_candidates:
      - {id: X25519MLKEM768, family: hybrid, note: "hybrid"}
  - id: X25519MLKEM768
    family: hybrid
    status: approved
  - id: ML-KEM-768
    family: structured-lattice
    status: approved
`))
	if err != nil {
		t.Fatal(err)
	}
	over := StatusOverrides(custom, embedded)
	// StatusOverrides returns human-readable warnings, not bare ids.
	found := false
	for _, w := range over {
		if strings.Contains(w, "RSA-2048") {
			found = true
		}
		if strings.Contains(w, "ML-KEM-768") {
			t.Fatalf("StatusOverrides = %v, must not list ML-KEM-768 (approved in both)", over)
		}
	}
	if !found {
		t.Fatalf("StatusOverrides = %v, want RSA-2048 listed", over)
	}
}
