package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/tamtunnel/pqc-scan/internal/cbom"
	"github.com/tamtunnel/pqc-scan/internal/model"
	"github.com/tamtunnel/pqc-scan/internal/policy"
)

// capture swaps the package-level output writers for the duration of f.
func capture(t *testing.T, f func() int) (int, string, string) {
	t.Helper()
	var outBuf, errBuf bytes.Buffer
	oldOut, oldErr := stdout, stderr
	stdout, stderr = &outBuf, &errBuf
	defer func() { stdout, stderr = oldOut, oldErr }()
	code := f()
	return code, outBuf.String(), errBuf.String()
}

func TestVersion(t *testing.T) {
	code, out, _ := capture(t, func() int { return run([]string{"version"}) })
	if code != 0 {
		t.Fatalf("version exit = %d", code)
	}
	if !strings.Contains(out, Version) || !strings.Contains(out, "pqc version") {
		t.Fatalf("version output = %q", out)
	}
}

func TestHelpAndUnknown(t *testing.T) {
	if code, _, _ := capture(t, func() int { return run([]string{"help"}) }); code != 0 {
		t.Fatalf("help exit = %d", code)
	}
	if code, _, _ := capture(t, func() int { return run([]string{"frobnicate"}) }); code != 2 {
		t.Fatalf("unknown subcommand exit = %d, want 2", code)
	}
	if code, out, _ := capture(t, func() int { return run([]string{"help"}) }); code != 0 || !strings.Contains(out, "read-only") || !strings.Contains(out, "quantum-safe") {
		t.Fatalf("help must state read-only and no quantum-safe claim (exit %d): %q", code, out)
	}
	if code, _, _ := capture(t, func() int { return run(nil) }); code != 2 {
		t.Fatalf("no args exit = %d, want 2", code)
	}
}

func seedRepo(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "main.go"), []byte(
		"package main\n\nfunc main() {}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	return dir
}

func TestScanProducesOutputs(t *testing.T) {
	dir := seedRepo(t)
	outDir := filepath.Join(dir, "out")
	code, out, errOut := capture(t, func() int {
		return run([]string{"scan", "--out", outDir, dir})
	})
	if code != 0 {
		t.Fatalf("scan exit = %d: %s %s", code, out, errOut)
	}
	for _, name := range []string{"scan.json", "cbom.json", "report.md", "report.html", "board.html"} {
		if _, err := os.Stat(filepath.Join(outDir, name)); err != nil {
			t.Errorf("scan did not produce %s: %v", name, err)
		}
	}
	scanData, err := os.ReadFile(filepath.Join(outDir, "scan.json"))
	if err != nil {
		t.Fatal(err)
	}
	var result model.ScanResult
	if err := json.Unmarshal(scanData, &result); err != nil {
		t.Fatalf("scan.json is not a ScanResult: %v", err)
	}
	cbData, err := os.ReadFile(filepath.Join(outDir, "cbom.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := cbom.Validate(cbData); err != nil {
		t.Fatalf("cbom.json does not validate: %v", err)
	}
	board, err := os.ReadFile(filepath.Join(outDir, "board.html"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(board), "Exposure in one sentence") {
		t.Fatalf("board.html missing exposure section")
	}
}

func TestCheckFailsAfterAddingRSA(t *testing.T) {
	dir := seedRepo(t)
	outDir := filepath.Join(dir, "out")
	baselinePath := filepath.Join(dir, "baseline.json")

	// Baseline scan of the clean repo.
	if code, _, errOut := capture(t, func() int {
		return run([]string{"scan", "--out", outDir, dir})
	}); code != 0 {
		t.Fatalf("baseline scan exit = %d: %s", code, errOut)
	}
	scanData, err := os.ReadFile(filepath.Join(outDir, "scan.json"))
	if err != nil {
		t.Fatal(err)
	}
	var result model.ScanResult
	if err := json.Unmarshal(scanData, &result); err != nil {
		t.Fatal(err)
	}
	if err := policy.SaveBaseline(baselinePath, result.Findings); err != nil {
		t.Fatal(err)
	}

	// check on the clean repo passes.
	if code, _, errOut := capture(t, func() int {
		return run([]string{"check", "--baseline", baselinePath, dir})
	}); code != 0 {
		t.Fatalf("check on clean repo exit = %d: %s", code, errOut)
	}

	// Add an RSA use; check must now fail (exit 1).
	rsaFile := filepath.Join(dir, "rsa.go")
	if err := os.WriteFile(rsaFile, []byte(
		"package main\n\nimport (\n\t\"crypto/rand\"\n\t\"crypto/rsa\"\n)\n\nfunc makeKey() {\n\t_, _ = rsa.GenerateKey(rand.Reader, 2048)\n}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	code, out, _ := capture(t, func() int {
		return run([]string{"check", "--baseline", baselinePath, dir})
	})
	if code != 1 {
		t.Fatalf("check after adding RSA exit = %d, want 1: %s", code, out)
	}
	if !strings.Contains(out, "RSA-2048") {
		t.Fatalf("check output should name the denied finding: %q", out)
	}

	// diff reports the addition.
	code, out, _ = capture(t, func() int {
		return run([]string{"diff", "--baseline", baselinePath, dir})
	})
	if code != 0 {
		t.Fatalf("diff exit = %d", code)
	}
	if !strings.Contains(out, "+1 added") || !strings.Contains(out, "RSA-2048") {
		t.Fatalf("diff output unexpected: %q", out)
	}

	// Removing the RSA file makes check pass again.
	if err := os.Remove(rsaFile); err != nil {
		t.Fatal(err)
	}
	if code, _, errOut := capture(t, func() int {
		return run([]string{"check", "--baseline", baselinePath, dir})
	}); code != 0 {
		t.Fatalf("check after removal exit = %d: %s", code, errOut)
	}
}

func TestReportRegenerates(t *testing.T) {
	dir := seedRepo(t)
	outDir := filepath.Join(dir, "out")
	if code, _, errOut := capture(t, func() int {
		return run([]string{"scan", "--out", outDir, dir})
	}); code != 0 {
		t.Fatalf("scan exit = %d: %s", code, errOut)
	}
	out2 := filepath.Join(dir, "out2")
	code, _, errOut := capture(t, func() int {
		return run([]string{"report", "--cbom", filepath.Join(outDir, "scan.json"), "--out", out2})
	})
	if code != 0 {
		t.Fatalf("report exit = %d: %s", code, errOut)
	}
	for _, name := range []string{"cbom.json", "report.md", "report.html", "board.html"} {
		if _, err := os.Stat(filepath.Join(out2, name)); err != nil {
			t.Errorf("report did not produce %s: %v", name, err)
		}
	}
	// report requires an input file.
	if code, _, _ := capture(t, func() int { return run([]string{"report"}) }); code != 2 {
		t.Fatalf("report without --cbom exit = %d, want 2", code)
	}
}

func TestFlagsAfterPositional(t *testing.T) {
	// Usage shows `scan <root> [--out dir]`; flags must work after the root.
	dir := seedRepo(t)
	outDir := filepath.Join(dir, "out")
	code, _, errOut := capture(t, func() int {
		return run([]string{"scan", dir, "--out", outDir})
	})
	if code != 0 {
		t.Fatalf("scan with flags after root exit = %d: %s", code, errOut)
	}
	if _, err := os.Stat(filepath.Join(outDir, "cbom.json")); err != nil {
		t.Fatalf("cbom.json not in --out dir: %v", err)
	}
}

func TestProbeRequiresHost(t *testing.T) {
	if code, _, _ := capture(t, func() int { return run([]string{"probe"}) }); code != 2 {
		t.Fatalf("probe without host exit = %d, want 2", code)
	}
}

// TestScanSuccessorFamilyStatus pins the M3 fix (REVIEW-v0.1): the
// CLI must fill Finding.Family/Status from the registry (the fix at
// doScan), so scan.json/CBOM/report agree and the quantum-vulnerable
// count in the scan summary is correct. Scans the successor repo
// end-to-end via run() and asserts every finding carries Family and
// Status, and that the quantum-vulnerable count is exactly the 4
// Ed25519 findings of the Dec 1 ground truth (9 real + 2 test = 11
// code findings). Skipped when the repo is absent.
func TestScanSuccessorFamilyStatus(t *testing.T) {
	successor := os.Getenv("PQC_SUCCESSOR_DIR")
	if successor == "" {
		successor = "/home/hatch/workspace/successor"
	}
	if _, err := os.Stat(successor); err != nil {
		t.Skipf("successor repo absent at %s", successor)
	}
	outDir := filepath.Join(t.TempDir(), "out")
	code, out, errOut := capture(t, func() int {
		return run([]string{"scan", "--out", outDir, successor})
	})
	if code != 0 {
		t.Fatalf("scan successor exit = %d: %s %s", code, out, errOut)
	}
	scanData, err := os.ReadFile(filepath.Join(outDir, "scan.json"))
	if err != nil {
		t.Fatal(err)
	}
	var result model.ScanResult
	if err := json.Unmarshal(scanData, &result); err != nil {
		t.Fatal(err)
	}
	if len(result.Findings) != 11 {
		t.Fatalf("successor findings = %d, want 11: %+v", len(result.Findings), result.Findings)
	}
	vuln := 0
	for _, f := range result.Findings {
		if f.Family == "" {
			t.Errorf("finding %s has empty Family", f.ID)
		}
		if f.Status == "" {
			t.Errorf("finding %s has empty Status", f.ID)
		}
		if f.Status == "quantum-vulnerable" {
			vuln++
			if f.Algorithm != "Ed25519" {
				t.Errorf("quantum-vulnerable finding %s is %s, want Ed25519", f.ID, f.Algorithm)
			}
		}
	}
	if vuln != 4 {
		t.Errorf("quantum-vulnerable findings = %d, want 4", vuln)
	}
	if !strings.Contains(out, "4 quantum-vulnerable") {
		t.Errorf("scan summary = %q, want it to report 4 quantum-vulnerable", out)
	}
}

// TestScanWithRegistryFile pins the M1 fix (REVIEW-v0.1): --registry
// loads a registry file end-to-end via the CLI, so a user can re-rank
// with a downgraded registry and no code change. The downgraded file
// demotes RSA-2048 from quantum-vulnerable to degraded; the scan must
// report the new status and the file's version. A missing registry
// file is a hard error, not a silent fallback to the embedded one.
func TestScanWithRegistryFile(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "main.go"), []byte(
		"package main\n\nimport (\n\t\"crypto/rand\"\n\t\"crypto/rsa\"\n)\n\nfunc f() {\n\t_, _ = rsa.GenerateKey(rand.Reader, 2048)\n}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	regFile := filepath.Join(dir, "registry.yaml")
	if err := os.WriteFile(regFile, []byte(
		"version: \"test-downgraded-1\"\n\n"+
			"algorithms:\n"+
			"  - id: RSA-2048\n"+
			"    family: classical\n"+
			"    assumption: factoring\n"+
			"    standard: FIPS 186-5\n"+
			"    status: degraded\n"+
			"    confidence: high\n"+
			"    confidence_source: \"test downgrade\"\n"+
			"    confidence_date: \"2026-12-03\"\n"+
			"    role: [key-establishment]\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	outDir := filepath.Join(dir, "out")
	code, out, errOut := capture(t, func() int {
		return run([]string{"scan", "--registry", regFile, "--out", outDir, dir})
	})
	if code != 0 {
		t.Fatalf("scan --registry exit = %d: %s %s", code, out, errOut)
	}
	scanData, err := os.ReadFile(filepath.Join(outDir, "scan.json"))
	if err != nil {
		t.Fatal(err)
	}
	var result model.ScanResult
	if err := json.Unmarshal(scanData, &result); err != nil {
		t.Fatal(err)
	}
	if result.RegistryVersion != "test-downgraded-1" {
		t.Errorf("RegistryVersion = %q, want %q", result.RegistryVersion, "test-downgraded-1")
	}
	if len(result.Findings) != 1 {
		t.Fatalf("findings = %d, want 1: %+v", len(result.Findings), result.Findings)
	}
	f := result.Findings[0]
	if f.Algorithm != "RSA-2048" || f.Family != "classical" || f.Status != "degraded" {
		t.Errorf("finding = %+v, want RSA-2048 / classical / degraded", f)
	}
	// Missing registry file: hard error, no silent embedded fallback.
	code, _, errOut = capture(t, func() int {
		return run([]string{"scan", "--registry", filepath.Join(dir, "nope.yaml"), "--out", outDir, dir})
	})
	if code == 0 {
		t.Fatalf("scan with missing --registry exit = 0, want non-zero")
	}
	if !strings.Contains(errOut, "load registry") {
		t.Errorf("missing --registry error = %q, want it to mention load registry", errOut)
	}
}
