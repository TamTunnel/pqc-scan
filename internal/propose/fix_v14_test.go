package propose

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/tamtunnel/pqc-scan/internal/model"
)

// Judge v1.4 should-fix: the proposer must not follow ../ or
// symlinks outside --root, nor echo full lines from outside files
// (scan.json is untrusted input).
func TestProposeDoesNotEscapeRoot(t *testing.T) {
	base := t.TempDir()
	root := filepath.Join(base, "root")
	outside := filepath.Join(base, "outside")
	if err := os.MkdirAll(root, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(outside, 0o755); err != nil {
		t.Fatal(err)
	}
	secret := "ssl_ecdh_curve X25519:prime256v1; # OUTSIDE-SECRET-LINE\n"
	if err := os.WriteFile(filepath.Join(outside, "nginx.conf"), []byte(secret), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(outside, "nginx.conf"), filepath.Join(root, "link.conf")); err != nil {
		t.Fatal(err)
	}
	r := model.ScanResult{Findings: []model.Finding{
		{ID: "1", Source: "config", Algorithm: "X25519", Role: "key-establishment", File: "../outside/nginx.conf", Line: 1},
		{ID: "2", Source: "config", Algorithm: "X25519", Role: "key-establishment", File: "link.conf", Line: 1},
		{ID: "3", Source: "config", Algorithm: "X25519", Role: "key-establishment", File: filepath.Join(outside, "nginx.conf"), Line: 1},
	}}
	res := Propose(root, r)
	if len(res.Proposals) != 0 {
		t.Errorf("proposals escaped root: %+v", res.Proposals)
	}
	if strings.Contains(Render(res), "OUTSIDE-SECRET-LINE") {
		t.Errorf("proposer echoed an outside file line:\n%s", Render(res))
	}
	// A file genuinely inside root still gets its proposal.
	if err := os.WriteFile(filepath.Join(root, "nginx.conf"), []byte("ssl_ecdh_curve X25519:prime256v1;\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	r.Findings = []model.Finding{
		{ID: "4", Source: "config", Algorithm: "X25519", Role: "key-establishment", File: "nginx.conf", Line: 1},
	}
	if res := Propose(root, r); len(res.Proposals) != 1 {
		t.Errorf("inside-root proposal lost: %+v", res)
	}
}
