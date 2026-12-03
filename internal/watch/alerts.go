package watch

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// AlertsFile is the machine-readable alert file (alerts.json): the
// alert set raised for the registry version it records. It is
// overwritten whenever a run advances the recorded version or raises
// alerts — including with an empty list when a new version raised
// nothing, so a stale alert set can never linger past a version
// bump. A pure no-op re-run against the same version (same semantic
// hash, no new alerts) leaves it untouched: it already describes
// that version's alerts. History lives in watch-state.json, not here.
type AlertsFile struct {
	RegistryVersion string  `json:"registry_version"`
	FeedDate        string  `json:"feed_date"`
	Alerts          []Alert `json:"alerts"`
}

// WriteAlerts writes alerts.json and alerts.md into the state
// directory, carrying the current alert set (possibly empty). It
// never writes key material: alerts carry provenance (version,
// source, dates), never keys.
func WriteAlerts(dir, registryVersion, feedDate string, alerts []Alert) error {
	if alerts == nil {
		alerts = []Alert{}
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return fmt.Errorf("create state dir: %w", err)
	}
	data, err := json.MarshalIndent(AlertsFile{
		RegistryVersion: registryVersion,
		FeedDate:        feedDate,
		Alerts:          alerts,
	}, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal alerts: %w", err)
	}
	if err := os.WriteFile(filepath.Join(dir, AlertsJSONFileName), data, 0o644); err != nil {
		return fmt.Errorf("write alerts.json: %w", err)
	}
	if err := os.WriteFile(filepath.Join(dir, AlertsMDFileName), []byte(RenderAlertsMarkdown(registryVersion, feedDate, alerts)), 0o644); err != nil {
		return fmt.Errorf("write alerts.md: %w", err)
	}
	return nil
}

// RenderAlertsMarkdown renders the human-readable alert file.
func RenderAlertsMarkdown(registryVersion, feedDate string, alerts []Alert) string {
	var b strings.Builder
	fmt.Fprintf(&b, "# pqc watch alerts\n\nChecked registry %s (feed date %s).\n\n", registryVersion, feedDate)
	if len(alerts) == 0 {
		b.WriteString("No alerts — nothing material moved under this registry.\n")
		return b.String()
	}
	fmt.Fprintf(&b, "%d alert(s):\n\n", len(alerts))
	sorted := append([]Alert(nil), alerts...)
	sort.Slice(sorted, func(i, j int) bool {
		if sorted[i].Type != sorted[j].Type {
			return sorted[i].Type < sorted[j].Type
		}
		return strings.Join(sorted[i].AffectedAlgorithms, ",") < strings.Join(sorted[j].AffectedAlgorithms, ",")
	})
	for _, a := range sorted {
		fmt.Fprintf(&b, "## [%s] %s — %s\n\n", a.Severity, a.Type, strings.Join(a.AffectedAlgorithms, ", "))
		if a.Family != "" {
			fmt.Fprintf(&b, "- Family: %s\n", a.Family)
		}
		fmt.Fprintf(&b, "- Registry version: %s (feed date %s)\n", a.RegistryVersion, a.FeedDate)
		fmt.Fprintf(&b, "- Agility: %d → %d (Δ%+d)\n", a.AgilityBefore, a.AgilityAfter, a.ScoreDelta)
		fmt.Fprintf(&b, "- Confidence source: %s (date %s)\n", a.Source, a.Date)
		for _, m := range a.MoscaMoves {
			fmt.Fprintf(&b, "- Mosca: %s risk %s → %s\n", m.FindingID, m.RiskBefore, m.RiskAfter)
		}
		for _, m := range a.PlanMoves {
			fmt.Fprintf(&b, "- Plan: %s\n  - before: %s\n  - after: %s\n", m.FindingID, m.ActionBefore, m.ActionAfter)
		}
		b.WriteString("\n")
	}
	return b.String()
}
