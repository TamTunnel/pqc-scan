package plan

import (
	"strings"
	"testing"

	"github.com/tamtunnel/pqc-scan/internal/model"
	"github.com/tamtunnel/pqc-scan/internal/registry"
)

// v1.4: a deprecated signature algorithm stays in the signature
// wave (status flip must not empty the wave) with its deadline.
func TestDeprecatedSignatureStaysInWave(t *testing.T) {
	reg, err := registry.Load()
	if err != nil {
		t.Fatal(err)
	}
	findings := []model.Finding{{
		ID: "code|Ed25519|sig.go|1", Source: "code", Algorithm: "Ed25519",
		Role: "signature", File: "sig.go", Line: 1, Confidence: 0.95,
		Family: "classical", Status: "deprecated",
		DeprecatedAfter: "2026-12-30", DisallowedAfter: "2027-12-31", Coverage: "named",
	}}
	p := Build(findings, nil, model.AgilityScore{Total: 40}, reg.Model())
	found, deadline := false, false
	for _, w := range p.Waves {
		for _, e := range w.Entries {
			if e.FindingID == findings[0].ID {
				found = true
				blob := e.Action + e.ConfigChange + e.Rollback + e.Note
				if strings.Contains(blob, "2027-12-31") {
					deadline = true
				}
			}
		}
	}
	if !found {
		t.Fatalf("deprecated Ed25519 missing from plan waves: %+v", p.Waves)
	}
	if !deadline {
		t.Error("no wave entry carries the 2027-12-31 disallowance deadline")
	}
}
