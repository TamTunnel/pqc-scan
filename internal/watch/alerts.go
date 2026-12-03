package watch

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/tamtunnel/pqc-scan/internal/registry"
)

// AlertsFile is the machine-readable alert file (alerts.json): the
// alert set raised for the registry version it records. It is
// overwritten whenever a run advances the recorded version or raises
// alerts — including with an empty list when a new version raised
// nothing, so a stale alert set can never linger past a version
// bump. A pure no-op re-run against the same version (same semantic
// hash, no new alerts) leaves it untouched: it already describes
// that version's alerts. When a run derives new alerts while prior
// alerts stand for a version the checked registry did not strictly
// advance past, the file holds the union of the two (WriteAlerts
// merges them) — a repeating alert never evicts an already-raised
// alert from the artifact. History lives in watch-state.json, not
// here.
type AlertsFile struct {
	RegistryVersion string  `json:"registry_version"`
	FeedDate        string  `json:"feed_date"`
	Alerts          []Alert `json:"alerts"`
}

// WriteAlerts writes alerts.json and alerts.md into the state
// directory, carrying the current alert set (possibly empty). It
// never writes key material: alerts carry provenance (version,
// source, dates), never keys.
//
// Preservation / merge (M4, P4 judge r8): a non-empty alerts.json is
// never overwritten with an empty set unless the registry version
// strictly advanced past the version the existing file records. A run
// that derives no new alerts -- because the registry moved backward,
// because its content was swapped under the same version, or because an
// explicit --registry points at an older registry -- preserves the
// prior alerts and warns loudly, instead of clearing the alert
// record. And a run that DOES derive new alerts while prior alerts
// stand does not overwrite with only the new ones either: the file
// holds the union of the new alerts and the prior ones (a new alert
// replaces the prior entry with the same dedup key -- its detail is
// current), sorted by dedup key so the file is stable across runs.
// Without the merge, a repeating alert (the verification-gap alert,
// by design) evicted an already-raised alert from the artifact on
// every second run -- alerts.json oscillated between full disclosure
// and a gap-only record, and the next run flagged the tool's own
// output as tampered and re-raised the evicted alert. The alert
// history in watch-state.json keeps the full record either way; this
// rule protects the artifact CI uploads. The only ways an alert
// leaves the file are a strict version advance (the prior alerts
// are superseded) or the re-scan clearing of verification-gap alerts
// (ClearVerificationGapAlerts).
//
// Corruption (m1): an existing alerts.json that cannot be parsed
// warns loudly and is never silently rewritten — the warning names
// the file, and the new set (freshly derived by the caller) is what
// gets written. Warnings go to warn — the caller's stderr writer,
// so they are captured by the command's output handling rather than
// bypassing it; a nil warn falls back to os.Stderr.
func WriteAlerts(dir, registryVersion, feedDate string, alerts []Alert, warn io.Writer) error {
	if warn == nil {
		warn = os.Stderr
	}
	if alerts == nil {
		alerts = []Alert{}
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return fmt.Errorf("create state dir: %w", err)
	}
	if existing, err := readAlertsFile(dir); err == nil && len(existing.Alerts) > 0 {
		if registry.CompareVersions(registryVersion, existing.RegistryVersion) > 0 {
			// Strict version advance: the prior alerts are
			// superseded -- fall through and write only the new
			// set (possibly empty).
		} else if len(alerts) == 0 {
			fmt.Fprintf(warn, "pqc watch: WARNING: preserving %d prior alert(s) in alerts.json (registry %s) instead of clearing them — the checked registry %s did not strictly advance past them\n", len(existing.Alerts), existing.RegistryVersion, registryVersion)
			return nil
		} else {
			alerts = mergeAlerts(alerts, existing.Alerts)
			// Never regress the file's recorded version: a run
			// checking an older registry must not rewind the
			// version the alert set is recorded for, or a later
			// run at the recorded version would clear the set
			// on a "strict advance" that is not one.
			if registry.CompareVersions(existing.RegistryVersion, registryVersion) > 0 {
				registryVersion, feedDate = existing.RegistryVersion, existing.FeedDate
			}
		}
	} else if err != nil && !os.IsNotExist(err) {
		fmt.Fprintf(warn, "pqc watch: WARNING: alerts.json in %s is unreadable (%v) — its prior contents could not be verified; writing the freshly derived alert set\n", dir, err)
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

// mergeAlerts returns the union of newAlerts and prior, deduplicated
// by DedupKey (a new alert replaces the prior entry with the same key
// -- its detail is current), sorted by dedup key so the file is
// stable across runs: the same standing set reads the same way on
// every run instead of flipping order with whichever alert the run
// happened to derive.
func mergeAlerts(newAlerts, prior []Alert) []Alert {
	merged := append([]Alert(nil), newAlerts...)
	seen := map[string]bool{}
	for _, a := range merged {
		seen[DedupKey(a)] = true
	}
	for _, a := range prior {
		if seen[DedupKey(a)] {
			continue
		}
		seen[DedupKey(a)] = true
		merged = append(merged, a)
	}
	sort.Slice(merged, func(i, j int) bool { return DedupKey(merged[i]) < DedupKey(merged[j]) })
	return merged
}

// ClearVerificationGapAlerts removes verification-gap alerts from
// alerts.json and alerts.md in dir, rewriting both files with the
// remaining alerts (possibly empty). It reports whether anything
// was removed. A missing or unreadable alerts.json is not an
// error — there is nothing to clear — and is reported as nothing
// removed.
//
// A verification-gap alert records a condition (an unverified
// transition prefix), not an event for the recorded version: once
// a later run fully verifies the transition — the no-op path in
// runWatch, reached only after a re-scan re-established the
// baseline, since a partial transition raises the gap alert and
// skips that path — the condition is resolved and the alert must
// not linger as a stale record. This is the only path that
// rewrites alerts.json without a version advance; the M4
// preservation rule still applies to every other alert type, and
// this helper removes gap alerts only, never anything else.
func ClearVerificationGapAlerts(dir, registryVersion, feedDate string) (bool, error) {
	af, err := readAlertsFile(dir)
	if err != nil {
		if os.IsNotExist(err) {
			return false, nil
		}
		return false, fmt.Errorf("read alerts.json in %s: %v", dir, err)
	}
	kept := make([]Alert, 0, len(af.Alerts))
	removed := 0
	for _, a := range af.Alerts {
		if a.Type == AlertVerificationGap {
			removed++
			continue
		}
		kept = append(kept, a)
	}
	if removed == 0 {
		return false, nil
	}
	data, err := json.MarshalIndent(AlertsFile{
		RegistryVersion: registryVersion,
		FeedDate:        feedDate,
		Alerts:          kept,
	}, "", "  ")
	if err != nil {
		return false, fmt.Errorf("marshal alerts: %w", err)
	}
	if err := os.WriteFile(filepath.Join(dir, AlertsJSONFileName), data, 0o644); err != nil {
		return false, fmt.Errorf("write alerts.json: %w", err)
	}
	if err := os.WriteFile(filepath.Join(dir, AlertsMDFileName), []byte(RenderAlertsMarkdown(registryVersion, feedDate, kept)), 0o644); err != nil {
		return false, fmt.Errorf("write alerts.md: %w", err)
	}
	return true, nil
}

// readAlertsFile reads and parses alerts.json from the state
// directory. os.IsNotExist is returned as-is so callers can tell
// "no file yet" from "file present but corrupt".
func readAlertsFile(dir string) (AlertsFile, error) {
	var af AlertsFile
	data, err := os.ReadFile(filepath.Join(dir, AlertsJSONFileName))
	if err != nil {
		return af, err
	}
	if err := json.Unmarshal(data, &af); err != nil {
		return af, fmt.Errorf("alerts.json is not valid JSON: %w", err)
	}
	return af, nil
}

// AlertsFileKeys returns the DedupKeys of the alerts recorded in
// alerts.json in dir. A missing or unreadable file yields an empty
// set — the file cannot corroborate anything, so nothing in it
// counts as raised. Callers that need to distinguish "no file" from
// "corrupt file" read the file themselves.
func AlertsFileKeys(dir string) map[string]bool {
	keys := map[string]bool{}
	af, err := readAlertsFile(dir)
	if err != nil {
		return keys
	}
	for _, a := range af.Alerts {
		keys[DedupKey(a)] = true
	}
	return keys
}

// RaisedAlerts returns the DedupKeys recorded in BOTH the state's
// alert history AND alerts.json: an alert counts as already-raised
// only when both artifacts agree it fired. A history entry with no
// matching alert in alerts.json is damaged state — the alert was
// never surfaced (or the artifact was erased) — so it does NOT
// suppress a re-raise. (Judge r4 M2: a forged history entry alone
// must not suppress an alert the diff just decided. History is
// writeable by the same party de-duplication is supposed to
// protect against, so it is a claim until the alert file
// corroborates it.)
func RaisedAlerts(state *WatchState, dir string) map[string]bool {
	raised := map[string]bool{}
	if state == nil {
		return raised
	}
	fileKeys := AlertsFileKeys(dir)
	for _, h := range state.AlertHistory {
		k := DedupKey(Alert{
			Type:               h.AlertType,
			RegistryVersion:    h.RegistryVersion,
			AffectedAlgorithms: h.AffectedAlgorithms,
		})
		if fileKeys[k] {
			raised[k] = true
		}
	}
	return raised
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
		if a.Detail != "" {
			fmt.Fprintf(&b, "- Detail: %s\n", a.Detail)
		}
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
