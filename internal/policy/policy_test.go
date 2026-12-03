package policy

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/tamtunnel/pqc-scan/internal/model"
)

func finding(id, algo, status string) model.Finding {
	return model.Finding{
		ID: id, Source: "code", Algorithm: algo, Role: "signature",
		File: "a.go", Line: 1, Confidence: 0.9, Status: status,
	}
}

func TestParsePolicyBlockAndFlow(t *testing.T) {
	p, err := ParsePolicy([]byte("deny:\n  - RSA-*\n  - ECDSA-*\n"))
	if err != nil {
		t.Fatalf("parse block: %v", err)
	}
	if len(p.Deny) != 2 || p.Deny[0] != "RSA-*" || p.Deny[1] != "ECDSA-*" {
		t.Fatalf("block parse: %v", p.Deny)
	}
	p, err = ParsePolicy([]byte("# comment\ndeny: [RSA-*, 'Ed25519', \"X25519\"]\n"))
	if err != nil {
		t.Fatalf("parse flow: %v", err)
	}
	if len(p.Deny) != 3 || p.Deny[1] != "Ed25519" || p.Deny[2] != "X25519" {
		t.Fatalf("flow parse: %v", p.Deny)
	}
	p, err = ParsePolicy([]byte("deny: []\n"))
	if err != nil || len(p.Deny) != 0 {
		t.Fatalf("empty flow: %v %v", p, err)
	}
	if _, err := ParsePolicy([]byte("deny: [RSA-*\n")); err == nil {
		t.Fatalf("expected error for unclosed flow list")
	}
}

func TestLoadPolicyRoundTrip(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "policy.yaml")
	if err := os.WriteFile(path, []byte(DefaultPolicyYAML), 0o644); err != nil {
		t.Fatal(err)
	}
	p, err := LoadPolicy(path)
	if err != nil {
		t.Fatalf("LoadPolicy: %v", err)
	}
	if len(p.Deny) != 5 {
		t.Fatalf("default policy has %d entries: %v", len(p.Deny), p.Deny)
	}
	if _, err := LoadPolicy(filepath.Join(dir, "missing.yaml")); err == nil {
		t.Fatalf("expected error for missing policy file")
	}
}

func TestCheckFailsOnNewRSA(t *testing.T) {
	pol, err := DefaultPolicy()
	if err != nil {
		t.Fatal(err)
	}
	baseline := []model.Finding{finding("code|ECDSA-P256|a.go|1", "ECDSA-P256", "quantum-vulnerable")}
	current := append(append([]model.Finding{}, baseline...),
		finding("code|RSA-2048|b.go|2", "RSA-2048", "quantum-vulnerable"))
	failed, added := Check(baseline, current, pol)
	if !failed {
		t.Fatalf("expected check to fail on new RSA-2048")
	}
	if len(added) != 1 || added[0].Algorithm != "RSA-2048" {
		t.Fatalf("added = %v", added)
	}
}

func TestCheckPassesOnRemovalOnly(t *testing.T) {
	pol, err := DefaultPolicy()
	if err != nil {
		t.Fatal(err)
	}
	baseline := []model.Finding{
		finding("code|RSA-2048|b.go|2", "RSA-2048", "quantum-vulnerable"),
		finding("code|ECDSA-P256|a.go|1", "ECDSA-P256", "quantum-vulnerable"),
	}
	current := []model.Finding{finding("code|ECDSA-P256|a.go|1", "ECDSA-P256", "quantum-vulnerable")}
	failed, added := Check(baseline, current, pol)
	if failed {
		t.Fatalf("removal only must not fail")
	}
	if len(added) != 0 {
		t.Fatalf("added = %v", added)
	}
}

func TestCheckPassesOnHybridIntroduction(t *testing.T) {
	pol, err := DefaultPolicy()
	if err != nil {
		t.Fatal(err)
	}
	// Ed25519 -> ML-KEM hybrid introduction: the classical finding is
	// removed and a hybrid finding is added. Neither the removal nor
	// the hybrid addition may fail the check.
	baseline := []model.Finding{finding("code|Ed25519|s.go|3", "Ed25519", "quantum-vulnerable")}
	current := []model.Finding{
		finding("code|X25519MLKEM768|k.go|4", "X25519MLKEM768", "approved"),
	}
	failed, added := Check(baseline, current, pol)
	if failed {
		t.Fatalf("hybrid introduction must not fail; added = %v", added)
	}
	if len(added) != 1 || added[0].Algorithm != "X25519MLKEM768" {
		t.Fatalf("added = %v", added)
	}
}

func TestCheckApprovedStatusNotDenied(t *testing.T) {
	// Even if a deny pattern textually matches, a finding whose
	// registry Status is not quantum-vulnerable does not fail.
	pol, _ := ParsePolicy([]byte("deny:\n  - RSA-*\n"))
	baseline := []model.Finding{}
	current := []model.Finding{finding("code|RSA-2048|b.go|2", "RSA-2048", "approved")}
	if failed, _ := Check(baseline, current, pol); failed {
		t.Fatalf("approved-status finding must not fail")
	}
	// ...but with no Status at all the pattern decides, fail-closed.
	current[0].Status = ""
	if failed, _ := Check(baseline, current, pol); !failed {
		t.Fatalf("unenriched finding matching a deny pattern must fail (fail-closed)")
	}
}

func TestCheckNilPolicyNeverFails(t *testing.T) {
	baseline := []model.Finding{}
	current := []model.Finding{finding("code|RSA-2048|b.go|2", "RSA-2048", "quantum-vulnerable")}
	if failed, _ := Check(baseline, current, nil); failed {
		t.Fatalf("nil policy must never fail")
	}
}

func TestDiffAddedRemovedChanged(t *testing.T) {
	baseline := []model.Finding{
		finding("code|RSA-2048|b.go|2", "RSA-2048", "quantum-vulnerable"),
		finding("code|ECDSA-P256|a.go|1", "ECDSA-P256", "quantum-vulnerable"),
		finding("code|SHA-256|c.go|5", "SHA-256", "sound"),
	}
	changed := finding("code|SHA-256|c.go|5", "SHA-256", "sound")
	changed.Line = 6
	current := []model.Finding{
		finding("code|ECDSA-P256|a.go|1", "ECDSA-P256", "quantum-vulnerable"),
		changed,
		finding("code|ML-KEM-768|k.go|9", "ML-KEM-768", "approved"),
	}
	added, removed, ch := Diff(baseline, current)
	if len(added) != 1 || added[0].Algorithm != "ML-KEM-768" {
		t.Fatalf("added = %v", added)
	}
	if len(removed) != 1 || removed[0].Algorithm != "RSA-2048" {
		t.Fatalf("removed = %v", removed)
	}
	if len(ch) != 1 || ch[0].Algorithm != "SHA-256" {
		t.Fatalf("changed = %v", ch)
	}
	// Identical inputs: empty diff.
	if a, r, c := Diff(baseline, baseline); len(a) != 0 || len(r) != 0 || len(c) != 0 {
		t.Fatalf("identical diff not empty: %v %v %v", a, r, c)
	}
}

func TestBaselineSaveLoad(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "sub", "baseline.json")
	fs := []model.Finding{finding("code|RSA-2048|b.go|2", "RSA-2048", "quantum-vulnerable")}
	if err := SaveBaseline(path, fs); err != nil {
		t.Fatalf("SaveBaseline: %v", err)
	}
	loaded, err := LoadBaseline(path)
	if err != nil {
		t.Fatalf("LoadBaseline: %v", err)
	}
	if len(loaded) != 1 || loaded[0] != fs[0] {
		t.Fatalf("round-trip mismatch: %v", loaded)
	}
	// A full ScanResult JSON is also an acceptable baseline file.
	scanPath := filepath.Join(dir, "scan.json")
	if err := os.WriteFile(scanPath, []byte(`{"root":"x","findings":[{"id":"code|RSA-2048|b.go|2","source":"code","algorithm":"RSA-2048","role":"signature","confidence":0.9}]}`), 0o644); err != nil {
		t.Fatal(err)
	}
	loaded, err = LoadBaseline(scanPath)
	if err != nil || len(loaded) != 1 || loaded[0].Algorithm != "RSA-2048" {
		t.Fatalf("scan-result baseline: %v %v", loaded, err)
	}
	if _, err := LoadBaseline(filepath.Join(dir, "nope.json")); err == nil {
		t.Fatalf("expected error for missing baseline")
	}
}
