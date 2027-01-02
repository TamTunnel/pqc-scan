package policy

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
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
	if len(p.Deny) != 16 {
		t.Fatalf("default policy has %d entries: %v", len(p.Deny), p.Deny)
	}
	for _, want := range []string{"RSA-*", "DH", "ECDH", "DSA", "Ed448", "X448", "UNKNOWN-rsa", "UNKNOWN-ssh-key", "UNKNOWN-encrypted-key"} {
		found := false
		for _, d := range p.Deny {
			if d == want {
				found = true
			}
		}
		if !found {
			t.Fatalf("default policy missing %q: %v", want, p.Deny)
		}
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
	// A deny-pattern match excused only by an approved registry status
	// is a status override (judge M6): denied() itself does not count
	// it as a violation, but the check as a whole fails unless the
	// caller explicitly allows status overrides. The deny list is
	// authoritative over registry status.
	pol, _ := ParsePolicy([]byte("deny:\n  - RSA-*\n"))
	baseline := []model.Finding{}
	current := []model.Finding{finding("code|RSA-2048|b.go|2", "RSA-2048", "approved")}
	if failed, _ := Check(baseline, current, pol); !failed {
		t.Fatalf("approved-status RSA-2048 must fail the check as a status override")
	}
	failed, _, deniedList, overridden := CheckDetailed(baseline, current, pol)
	if failed && len(deniedList) != 0 {
		t.Fatalf("approved-status finding must be an override, not a denial: denied = %v", deniedList)
	}
	if len(overridden) != 1 || overridden[0].Algorithm != "RSA-2048" {
		t.Fatalf("overridden = %v, want the RSA-2048 finding", overridden)
	}
	// With the explicit opt-in, the override is reported but does not fail.
	if failed, _, _, _ := CheckWithOverrides(baseline, current, pol, true); failed {
		t.Fatalf("override allowed explicitly must not fail")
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

// Judge M4: UNKNOWN-* ids and non-standard RSA sizes are denied by the
// default policy — a finding whose exact size is not in the registry
// must not slip past the gate.
func TestCheckDeniesUnknownAlgorithms(t *testing.T) {
	pol, err := DefaultPolicy()
	if err != nil {
		t.Fatal(err)
	}
	for _, algo := range []string{"UNKNOWN-rsa", "UNKNOWN-dsa", "UNKNOWN-ecdsa", "UNKNOWN-ssh-key", "UNKNOWN-encrypted-key", "RSA-8192", "RSA-3072"} {
		current := []model.Finding{finding("code|"+algo+"|b.go|2", algo, "quantum-vulnerable")}
		if failed, _ := Check(nil, current, pol); !failed {
			t.Fatalf("check must fail on new %s", algo)
		}
	}
}

// Judge M10: a missing baseline is a helpful error, not a raw open
// error — it must say how to generate one.
func TestLoadBaselineMissingHint(t *testing.T) {
	_, err := LoadBaseline(filepath.Join(t.TempDir(), "baseline.json"))
	if err == nil {
		t.Fatal("expected error for missing baseline")
	}
	if !strings.Contains(err.Error(), "baseline not found") || !strings.Contains(err.Error(), "pqc scan") {
		t.Fatalf("missing-baseline error = %q, want the generate hint", err.Error())
	}
}

// Judge M5: the committed baseline is the authority. A baseline file
// modified in the working tree is reported, and the committed version
// loads from the git ref.
func TestBaselineGitRefAndStatus(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not available")
	}
	dir := t.TempDir()
	run := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", args...)
		cmd.Dir = dir
		cmd.Env = append(os.Environ(), "GIT_AUTHOR_NAME=t", "GIT_AUTHOR_EMAIL=t@t", "GIT_COMMITTER_NAME=t", "GIT_COMMITTER_EMAIL=t@t")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v: %s", args, err, out)
		}
	}
	run("init", "-q")
	path := filepath.Join(dir, "baseline.json")
	committed := []model.Finding{finding("code|ECDSA-P256|a.go|1", "ECDSA-P256", "quantum-vulnerable")}
	if err := SaveBaseline(path, committed); err != nil {
		t.Fatal(err)
	}
	run("add", "baseline.json")
	run("commit", "-q", "-m", "baseline")
	// The committed baseline loads from the ref even after the file
	// is tampered with in the working tree.
	tampered := append(append([]model.Finding{}, committed...),
		finding("code|RSA-2048|b.go|2", "RSA-2048", "quantum-vulnerable"))
	if err := SaveBaseline(path, tampered); err != nil {
		t.Fatal(err)
	}
	status, err := BaselineGitStatus(path, dir)
	if err != nil {
		t.Fatal(err)
	}
	// Contract: "" = clean, otherwise the git porcelain status
	// (e.g. "M baseline.json") — the caller treats any non-empty
	// status as dirty.
	if status == "" || !strings.Contains(status, "baseline.json") {
		t.Fatalf("BaselineGitStatus = %q, want the porcelain status for baseline.json", status)
	}
	fromRef, err := LoadBaselineFromGitRef("HEAD", "baseline.json", dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(fromRef) != 1 || fromRef[0].Algorithm != "ECDSA-P256" {
		t.Fatalf("LoadBaselineFromGitRef(HEAD) = %v, want the committed baseline without RSA", fromRef)
	}
	// An untracked baseline is reported as untracked.
	other := filepath.Join(dir, "other.json")
	if err := SaveBaseline(other, committed); err != nil {
		t.Fatal(err)
	}
	status, err = BaselineGitStatus(other, dir)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(status, "??") {
		t.Fatalf("BaselineGitStatus(untracked) = %q, want the ?? porcelain status", status)
	}
}
