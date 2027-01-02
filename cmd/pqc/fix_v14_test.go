package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/tamtunnel/pqc-scan/internal/model"
	"github.com/tamtunnel/pqc-scan/internal/registry"
)

// Judge v1.4 must-fix 4: a genuine pre-v1.4 scan (v1.3 under
// registry 2.0.3, no scored_at) under the v1.4 binary gets an
// honest re-scan-on-upgrade refusal — not "the scan file was
// edited".
func TestWatchPreV14ScanHonestMessage(t *testing.T) {
	reg203, err := registry.LoadFile("../../registry-2.0.3.yaml")
	if err != nil {
		t.Fatal(err)
	}
	stored := model.ScanResult{
		RegistryVersion: "2.0.3",
		// No ScoredAt: the pre-v1.4 shape.
		Findings: []model.Finding{
			{ID: "f1", Algorithm: "Ed25519", Role: "signature", File: "sig.go", Line: 1,
				Family: "classical", Status: "quantum-vulnerable"},
		},
		Mosca:   []model.MoscaScore{{FindingID: "f1", Risk: "medium", DataLifetimeY: 10, MigrationY: 3}},
		Agility: model.AgilityScore{Total: 40},
		Plan:    model.Plan{RegistryVersion: "2.0.3"},
	}
	err = verifyScanVersionClaim(stored, []*registry.Registry{reg203}, 10, 3)
	if err == nil {
		t.Fatal("pre-v1.4 scan must still be refused (unverified claim), not silently accepted")
	}
	msg := err.Error()
	for _, want := range []string{"pre-v1.4", "does not mean the scan file was edited", "re-scan is required when upgrading to v1.4"} {
		if !strings.Contains(msg, want) {
			t.Errorf("legacy message missing %q: %s", want, msg)
		}
	}
	// A top-level-only version edit keeps the tamper message.
	forged := stored
	forged.Plan.RegistryVersion = "2.1.0"
	err = verifyScanVersionClaim(forged, []*registry.Registry{reg203}, 10, 3)
	if err == nil || !strings.Contains(err.Error(), "was edited") ||
		strings.Contains(err.Error(), "does not mean") {
		t.Errorf("forged scan message = %v, want edited-file refusal", err)
	}
}

// Judge v1.4 should-fix: rescore states its countdown anchor in
// stdout and rescore-diff.json.
func TestRescoreStatesCountdownAnchor(t *testing.T) {
	isolateHome(t)
	scan, dir := seedWatchScan(t)
	raw, err := os.ReadFile(scan)
	if err != nil {
		t.Fatal(err)
	}
	var stored model.ScanResult
	if err := json.Unmarshal(raw, &stored); err != nil {
		t.Fatal(err)
	}
	if stored.ScoredAt == "" {
		t.Fatal("baseline scan has no scored_at")
	}
	out := filepath.Join(dir, "rescore-out")
	code, stdout, stderr := capture(t, func() int {
		return runRescore([]string{"--scan", scan, "--out", out})
	})
	if code != 0 {
		t.Fatalf("rescore exit = %d: %s", code, stderr)
	}
	if !strings.Contains(stdout, "countdowns anchored at "+stored.ScoredAt) ||
		!strings.Contains(stdout, "not the rescore day") {
		t.Errorf("rescore stdout does not state anchor: %s", stdout)
	}
	diffRaw, err := os.ReadFile(filepath.Join(out, "rescore-diff.json"))
	if err != nil {
		t.Fatal(err)
	}
	var diff struct {
		CountdownAnchor string `json:"countdown_anchor"`
	}
	if err := json.Unmarshal(diffRaw, &diff); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(diff.CountdownAnchor, stored.ScoredAt) {
		t.Errorf("rescore-diff countdown_anchor = %q, want %s…", diff.CountdownAnchor, stored.ScoredAt)
	}
}

// Judge v1.4 should-fix: registry install prints BOTH key
// fingerprints for a dual-signed feed (real 2.0.3 -> 2.1.0 chain).
func TestRegistryInstallPrintsBothFingerprints(t *testing.T) {
	isolateHome(t)
	store := t.TempDir()
	code, _, stderr := capture(t, func() int {
		return runRegistry([]string{"update", "../../registry-2.0.3.yaml", "--store", store})
	})
	if code != 0 {
		t.Fatalf("install 2.0.3 exit = %d: %s", code, stderr)
	}
	code, stdout, stderr := capture(t, func() int {
		return runRegistry([]string{"update", "../../registry-2.1.0.yaml", "--store", store})
	})
	if code != 0 {
		t.Fatalf("install 2.1.0 exit = %d: %s", code, stderr)
	}
	for _, want := range []string{"installed version 2.1.0", "ed25519 key fingerprint ec5c297783e1f514", "mldsa65 key fingerprint b139a21c579d769f"} {
		if !strings.Contains(stdout, want) {
			t.Errorf("install output missing %q: %s", want, stdout)
		}
	}
}
