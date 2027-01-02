package watch

import (
	"strings"
	"testing"

	"github.com/tamtunnel/pqc-scan/internal/model"
	"github.com/tamtunnel/pqc-scan/internal/registry"
)

// v1.4: quantum-vulnerable -> deprecated is a demotion and alerts
// (the status-flip trap: it must not read as an improvement).
func TestQuantumVulnerableToDeprecatedAlerts(t *testing.T) {
	old := testEntry("Ed25519", "classical", "quantum-vulnerable", "high")
	newE := testEntry("Ed25519", "classical", "deprecated", "high")
	newE.DeprecatedAfter = "2026-12-30"
	newE.DisallowedAfter = "2027-12-31"
	changes := []registry.RegistryChange{
		changed("Ed25519", "classical", "deprecated", "high",
			statusChange("quantum-vulnerable", "deprecated"),
			registry.FieldChange{Field: "disallowed_after", Old: "", New: "2027-12-31"}),
	}
	alerts, err := DecideAlerts(decideInput(changes,
		testReg("2.0.3", old), testReg("2.1.0", newE),
		[]model.Finding{testFinding("Ed25519")}, 40, 40))
	if err != nil {
		t.Fatal(err)
	}
	if len(alerts) != 1 {
		t.Fatalf("alerts = %+v, want exactly 1 demotion alert", alerts)
	}
	if alerts[0].Type == AlertScheduleChange {
		t.Errorf("status demotion should win over schedule-change, got %+v", alerts[0])
	}
	if !strings.Contains(alerts[0].Detail, "2027-12-31") {
		t.Errorf("detail should carry the disallowance date: %q", alerts[0].Detail)
	}
}

// v1.4 schedule-change: disallowance moved earlier with no status
// change alerts as schedule-change (Action), and dedups by detail.
func TestScheduleChangeAlertAndDedup(t *testing.T) {
	old := testEntry("RSA-2048", "classical", "quantum-vulnerable", "high")
	old.DeprecatedAfter = "2030-12-31"
	old.DisallowedAfter = "2035-12-31"
	newE := testEntry("RSA-2048", "classical", "quantum-vulnerable", "high")
	newE.DeprecatedAfter = "2028-12-31"
	newE.DisallowedAfter = "2032-12-31"
	changes := []registry.RegistryChange{
		changed("RSA-2048", "classical", "quantum-vulnerable", "high",
			registry.FieldChange{Field: "deprecated_after", Old: "2030-12-31", New: "2028-12-31"},
			registry.FieldChange{Field: "disallowed_after", Old: "2035-12-31", New: "2032-12-31"}),
	}
	alerts, err := DecideAlerts(decideInput(changes,
		testReg("2.0.3", old), testReg("2.1.0", newE),
		[]model.Finding{testFinding("RSA-2048")}, 40, 40))
	if err != nil {
		t.Fatal(err)
	}
	if len(alerts) != 1 || alerts[0].Type != AlertScheduleChange {
		t.Fatalf("alerts = %+v, want 1 schedule-change", alerts)
	}
	if alerts[0].Severity != SeverityAction {
		t.Errorf("severity = %q, want Action (disallowance moved earlier)", alerts[0].Severity)
	}
	// Dedup: recorded history with same detail suppresses re-fire;
	// a different (earlier) date is a new alert.
	st := &WatchState{AlertHistory: []AlertHistoryEntry{{
		AlertType: AlertScheduleChange, RegistryVersion: alerts[0].RegistryVersion, AffectedAlgorithms: []string{"RSA-2048"},
		Detail: alerts[0].Detail,
	}}}
	if !AlreadyAlerted(st, alerts[0]) {
		t.Error("same schedule-change should dedup (alert fires once)")
	}
	other := alerts[0]
	other.Detail = "disallowed_after 2032-12-31 -> 2030-12-31"
	if AlreadyAlerted(st, other) {
		t.Error("a further-earlier disallowance must alert again")
	}
}
