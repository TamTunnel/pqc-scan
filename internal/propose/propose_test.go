package propose

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/tamtunnel/pqc-scan/internal/model"
)

// Proposer is dry-run only: it must never modify the files it reads.
func TestProposeDryRunNeverWrites(t *testing.T) {
	dir := t.TempDir()
	conf := "ssl_ecdh_curve X25519:prime256v1;\n"
	p := filepath.Join(dir, "nginx.conf")
	if err := os.WriteFile(p, []byte(conf), 0o644); err != nil {
		t.Fatal(err)
	}
	r := model.ScanResult{Findings: []model.Finding{
		{ID: "config|X25519|nginx.conf|1", Source: "config", Algorithm: "X25519",
			Role: "key-establishment", File: "nginx.conf", Line: 1, Status: "deprecated"},
		{ID: "code|Ed25519|sig.go|1", Source: "code", Algorithm: "Ed25519",
			Role: "signature", File: "sig.go", Line: 1, Status: "deprecated"},
	}}
	res := Propose(dir, r)
	after, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	if string(after) != conf {
		t.Fatalf("proposer modified nginx.conf: %q", after)
	}
	out := Render(res)
	if !strings.Contains(out, "X25519MLKEM768") {
		t.Errorf("proposal should prepend hybrid group:\n%s", out)
	}
	if !strings.Contains(strings.ToLower(out), "manual") {
		t.Errorf("deprecated signature should be a manual item:\n%s", out)
	}
}
