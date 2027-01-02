package evidence

import (
	"strings"
	"testing"

	"github.com/tamtunnel/pqc-scan/internal/model"
)

func TestEvidenceExport(t *testing.T) {
	days := 364
	r := model.ScanResult{
		Root: "demo", RegistryVersion: "2.1.0", ScoredAt: "2027-01-01",
		Findings: []model.Finding{
			{ID: "a", Algorithm: "Ed25519", Role: "signature", File: "sig.go", Line: 1,
				Status: "deprecated", Coverage: "named", DisallowedAfter: "2027-12-31"},
			{ID: "b", Algorithm: "X25519", Role: "key-establishment", File: "net.go", Line: 2,
				Status: "deprecated", Coverage: "category", DisallowedAfter: "2027-12-31"},
		},
		Mosca: []model.MoscaScore{
			{FindingID: "a", Risk: "high", Urgency: "urgent", DaysToDisallowance: &days},
			{FindingID: "b", Risk: "high", Urgency: "urgent", DaysToDisallowance: &days},
		},
	}
	e := Build(r)
	if e.Sub384BurnDown != 2 {
		t.Errorf("burn-down = %d, want 2", e.Sub384BurnDown)
	}
	md := Markdown(r)
	for _, want := range []string{"12.3.3", "evidence input, not a QSA finding", "category", "2027-12-31"} {
		if !strings.Contains(md, want) {
			t.Errorf("evidence markdown missing %q", want)
		}
	}
	js, err := JSON(r)
	if err != nil || !strings.Contains(string(js), "Ed25519") {
		t.Errorf("evidence JSON = %v %s", err, js)
	}
}
