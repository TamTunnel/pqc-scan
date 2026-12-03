package watch

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/tamtunnel/pqc-scan/internal/registry"
)

func TestStateRoundTrip(t *testing.T) {
	dir := t.TempDir()
	st := &WatchState{
		RegistryVersion:    "2.0.2",
		FeedHash:           "abc123",
		AgilityTotal:       40,
		AgilityComponents:  AgilityComponents{FamilyConcentration: 0, HybridCoverage: 0, FallbackPresence: 20, SwapPath: 20, VendorHSMLock: 10},
		LastAlertedVersion: "2.0.2",
		AlertHistory: []AlertHistoryEntry{
			{Date: "2026-12-03", RegistryVersion: "2.0.2", AlertType: AlertStatusChange, AffectedAlgorithms: []string{"ML-KEM-768"}, ScoreDelta: 0},
		},
		LastFeedError: "check 1 (signature): bad signature",
	}
	if err := SaveState(dir, st); err != nil {
		t.Fatal(err)
	}
	loaded, status, err := LoadState(dir)
	if err != nil || status != StateOK {
		t.Fatalf("LoadState = %v, %v, want OK", status, err)
	}
	if loaded.RegistryVersion != "2.0.2" || loaded.FeedHash != "abc123" || loaded.AgilityTotal != 40 {
		t.Fatalf("loaded state = %+v", loaded)
	}
	if len(loaded.AlertHistory) != 1 || loaded.AlertHistory[0].AlertType != AlertStatusChange {
		t.Fatalf("loaded history = %+v", loaded.AlertHistory)
	}
	if loaded.LastFeedError != "check 1 (signature): bad signature" {
		t.Fatalf("loaded last_feed_error = %q", loaded.LastFeedError)
	}
	// History is append-only across saves.
	loaded.AlertHistory = append(loaded.AlertHistory, AlertHistoryEntry{Date: "2026-12-04", RegistryVersion: "2.0.3", AlertType: AlertAgilityDrop, AffectedAlgorithms: []string{"ML-KEM-768"}, ScoreDelta: -8})
	if err := SaveState(dir, loaded); err != nil {
		t.Fatal(err)
	}
	loaded2, _, err := LoadState(dir)
	if err != nil || len(loaded2.AlertHistory) != 2 {
		t.Fatalf("history after second save = %+v, err %v", loaded2.AlertHistory, err)
	}
}

func TestStateMissingAndCorrupt(t *testing.T) {
	dir := t.TempDir()
	if _, status, err := LoadState(dir); err != nil || status != StateMissing {
		t.Fatalf("missing state: status = %v, err = %v, want StateMissing", status, err)
	}
	if err := os.WriteFile(filepath.Join(dir, StateFileName), []byte("{not json"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, status, err := LoadState(dir); err == nil || status != StateCorrupt {
		t.Fatalf("corrupt state: status = %v, err = %v, want StateCorrupt with error", status, err)
	}
	// Valid JSON but no registry_version is corrupt too.
	if err := os.WriteFile(filepath.Join(dir, StateFileName), []byte(`{"feed_hash": "x"}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, status, err := LoadState(dir); err == nil || status != StateCorrupt {
		t.Fatalf("versionless state: status = %v, err = %v, want StateCorrupt", status, err)
	}
}

func TestSemanticHashStableUnderReformat(t *testing.T) {
	raw, err := os.ReadFile("../registry/algorithms.yaml")
	if err != nil {
		t.Fatal(err)
	}
	orig, err := registry.LoadFromBytes(raw)
	if err != nil {
		t.Fatal(err)
	}
	// Reformat: unquote the version, switch one source to single
	// quotes, add blank lines and trailing spaces. Same semantics.
	reformatted := strings.Replace(string(raw), `version: "2.0.1"`, "version: 2.0.1", 1)
	reformatted = strings.Replace(reformatted, `confidence_source: "NIST IR 8547 final 2026-10-27"`, `confidence_source: 'NIST IR 8547 final 2026-10-27'`, 1)
	reformatted = strings.Replace(reformatted, "\n  - id: RSA-1024", "\n\n  - id: RSA-1024", 1)
	reformatted = strings.Replace(reformatted, "\n  - id: RSA-2048", "\n  - id: RSA-2048   \n", 1)
	ref, err := registry.LoadFromBytes([]byte(reformatted))
	if err != nil {
		t.Fatalf("reformatted registry does not parse: %v", err)
	}
	// The real semantic diff agrees: nothing material moved.
	if diff := registry.Diff(orig.Model(), ref.Model()); len(diff) != 0 {
		t.Fatalf("reformatted registry diffs: %+v", diff)
	}
	if SemanticHash(orig.Model()) != SemanticHash(ref.Model()) {
		t.Fatal("semantic hash changed under a reformat")
	}
	// A version bump changes the hash.
	bumped := strings.Replace(string(raw), `version: "2.0.1"`, `version: "2.0.2"`, 1)
	bumpedReg, err := registry.LoadFromBytes([]byte(bumped))
	if err != nil {
		t.Fatal(err)
	}
	if SemanticHash(orig.Model()) == SemanticHash(bumpedReg.Model()) {
		t.Fatal("semantic hash did not change on a version bump")
	}
}

func TestLastRegistryRoundTrip(t *testing.T) {
	dir := t.TempDir()
	if _, ok, err := LoadLastRegistry(dir); err != nil || ok {
		t.Fatalf("missing last registry: ok = %v, err = %v", ok, err)
	}
	raw, err := os.ReadFile("../registry/algorithms.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if err := WriteLastRegistry(dir, raw); err != nil {
		t.Fatal(err)
	}
	reg, ok, err := LoadLastRegistry(dir)
	if err != nil || !ok {
		t.Fatalf("LoadLastRegistry = %v, %v", ok, err)
	}
	if reg.Version != "2.0.1" {
		t.Fatalf("last registry version = %q", reg.Version)
	}
	// Corrupt copy: loud error, reported as present-but-corrupt.
	if err := os.WriteFile(filepath.Join(dir, LastRegistryFile), []byte("not: [valid"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, ok, err := LoadLastRegistry(dir); err == nil || !ok {
		t.Fatalf("corrupt last registry: ok = %v, err = %v, want error", ok, err)
	}
	// Removal is silent when absent.
	if err := RemoveLastRegistry(dir); err != nil {
		t.Fatal(err)
	}
	if _, ok, err := LoadLastRegistry(dir); err != nil || ok {
		t.Fatalf("after removal: ok = %v, err = %v", ok, err)
	}
	if err := RemoveLastRegistry(dir); err != nil {
		t.Fatalf("double removal: %v", err)
	}
}
