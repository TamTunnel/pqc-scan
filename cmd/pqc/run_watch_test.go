package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/tamtunnel/pqc-scan/internal/registry"
	"github.com/tamtunnel/pqc-scan/internal/watch"
)

// --- watch e2e helpers ---
//
// Downgraded registries are built in-test from the embedded
// algorithms.yaml by string replacement, exactly as the coordinator's
// V-1 harness did. The state dir and HOME are isolated per test so
// no test touches the real $HOME/.pqc store.

func loadEmbeddedYAML(t *testing.T) string {
	t.Helper()
	raw, err := os.ReadFile("../../internal/registry/algorithms.yaml")
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

func isolateHome(t *testing.T) string {
	t.Helper()
	home := t.TempDir()
	t.Setenv("HOME", home)
	return home
}

// bumpVersion changes the registry version line.
func bumpVersion(yaml, version string) string {
	old := `version: "2.0.1"`
	if !strings.Contains(yaml, old) {
		panic("bumpVersion: version line not found")
	}
	return strings.Replace(yaml, old, `version: "`+version+`"`, 1)
}

// downgradeEntry rewrites one entry's status/confidence/source/date
// inside its own block (status, confidence, confidence_source and
// confidence_date lines only — note text is untouched).
func downgradeEntry(t *testing.T, yaml, id, status, confidence string) string {
	t.Helper()
	lines := strings.Split(yaml, "\n")
	start := -1
	for i, ln := range lines {
		if ln == "  - id: "+id {
			start = i
			break
		}
	}
	if start < 0 {
		t.Fatalf("downgradeEntry: entry %s not found", id)
	}
	end := len(lines)
	for i := start + 1; i < len(lines); i++ {
		if strings.HasPrefix(lines[i], "  - id: ") {
			end = i
			break
		}
	}
	replaced := map[string]bool{}
	for i := start; i < end; i++ {
		switch {
		case strings.HasPrefix(lines[i], "    status: "):
			lines[i] = "    status: " + status
			replaced["status"] = true
		case strings.HasPrefix(lines[i], "    confidence: "):
			lines[i] = "    confidence: " + confidence
			replaced["confidence"] = true
		case strings.HasPrefix(lines[i], "    confidence_source: "):
			lines[i] = `    confidence_source: "CIRG assessment 2026-12-03"`
			replaced["source"] = true
		case strings.HasPrefix(lines[i], "    confidence_date: "):
			lines[i] = `    confidence_date: "2026-12-03"`
			replaced["date"] = true
		}
	}
	for _, k := range []string{"status", "confidence", "source", "date"} {
		if !replaced[k] {
			t.Fatalf("downgradeEntry %s: %s line not found", id, k)
		}
	}
	return strings.Join(lines, "\n")
}

// downgradeFamily downgrades every entry of a family (by parsed
// family, so the fixture cannot drift from the registry).
func downgradeFamily(t *testing.T, yaml, family, status, confidence string) string {
	t.Helper()
	reg, err := registry.LoadFromBytes([]byte(yaml))
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range reg.Algorithms {
		if e.Family == family {
			yaml = downgradeEntry(t, yaml, e.ID, status, confidence)
		}
	}
	return yaml
}

func writeFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

// seedWatchScan copies the committed baseline.json (23 findings,
// registry 2.0.1, agility 40) into a temp dir as scan.json and
// returns the scan path and dir.
func seedWatchScan(t *testing.T) (scanPath, dir string) {
	t.Helper()
	dir = t.TempDir()
	raw, err := os.ReadFile("../../baseline.json")
	if err != nil {
		t.Fatal(err)
	}
	scanPath = filepath.Join(dir, "scan.json")
	writeFile(t, scanPath, string(raw))
	return scanPath, dir
}

func readAlerts(t *testing.T, stateDir string) watch.AlertsFile {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(stateDir, "alerts.json"))
	if err != nil {
		t.Fatalf("read alerts.json: %v", err)
	}
	var af struct {
		RegistryVersion string        `json:"registry_version"`
		FeedDate        string        `json:"feed_date"`
		Alerts          []watch.Alert `json:"alerts"`
	}
	if err := json.Unmarshal(data, &af); err != nil {
		t.Fatalf("alerts.json is not valid: %v", err)
	}
	return watch.AlertsFile{RegistryVersion: af.RegistryVersion, FeedDate: af.FeedDate, Alerts: af.Alerts}
}

func readWatchState(t *testing.T, stateDir string) watch.WatchState {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(stateDir, "watch-state.json"))
	if err != nil {
		t.Fatalf("read watch-state.json: %v", err)
	}
	var st watch.WatchState
	if err := json.Unmarshal(data, &st); err != nil {
		t.Fatalf("watch-state.json is not valid: %v", err)
	}
	return st
}

// writeStore builds a fake feed store: registry.yaml + feed-state.json
// with the correct SHA-256 hash. sig is deliberately absent — watch
// never verifies signatures (that is VerifyFeed's job); it verifies
// the store hash via registry.LoadStore.
func writeStore(t *testing.T, regYAML, fingerprint, date, lastErr string) string {
	t.Helper()
	reg, err := registry.LoadFromBytes([]byte(regYAML))
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256([]byte(regYAML))
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "registry.yaml"), regYAML)
	fs := registry.FeedState{
		Version: reg.Version, Hash: hex.EncodeToString(sum[:]),
		KeyFingerprint: fingerprint, Date: date, LastError: lastErr,
	}
	data, err := json.MarshalIndent(fs, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(dir, "feed-state.json"), string(data))
	return dir
}

// writeKeyFile writes a base64 public-key file (the --verify-key /
// registry.pub form) and returns the path and the key.
func writeKeyFile(t *testing.T, pub ed25519.PublicKey) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "key.pub")
	writeFile(t, path, base64.StdEncoding.EncodeToString(pub))
	return path
}

func mustContain(t *testing.T, s, sub, what string) {
	t.Helper()
	if !strings.Contains(s, sub) {
		t.Fatalf("%s: %q does not contain %q", what, s, sub)
	}
}

// TestWatchW1DowngradeAlerts: the W-1 probe end to end. A feed
// lowering ML-KEM-768 to confidence medium / status watch alerts
// with full provenance, the plan flips to composite/dual, and the
// agility score does not move (V-1 nuance: the alert fires on the
// replacement weakening, not on an agility drop).
func TestWatchW1DowngradeAlerts(t *testing.T) {
	isolateHome(t)
	scan, dir := seedWatchScan(t)

	// First run: baseline against the embedded registry (2.0.1).
	code, out, errOut := capture(t, func() int { return runWatch([]string{"--scan", scan}) })
	if code != 0 {
		t.Fatalf("baseline run exit = %d: %s %s", code, out, errOut)
	}
	mustContain(t, out, "baseline established", "baseline stdout")
	mustContain(t, out, "2.0.1", "baseline stdout")

	// Downgraded registry: ML-KEM-768 approved/high -> watch/medium.
	yaml := bumpVersion(loadEmbeddedYAML(t), "2.0.2")
	yaml = downgradeEntry(t, yaml, "ML-KEM-768", "watch", "medium")
	regFile := filepath.Join(dir, "registry-2.0.2.yaml")
	writeFile(t, regFile, yaml)

	code, out, errOut = capture(t, func() int { return runWatch([]string{"--scan", scan, "--registry", regFile}) })
	if code != 1 {
		t.Fatalf("downgrade run exit = %d, want 1 (alert): %s %s", code, out, errOut)
	}
	mustContain(t, out, "ALERT", "downgrade stdout")
	mustContain(t, out, "ML-KEM-768", "downgrade stdout")
	mustContain(t, out, "2.0.2", "downgrade stdout")

	af := readAlerts(t, dir)
	if len(af.Alerts) != 1 {
		t.Fatalf("alerts.json has %d alerts, want 1: %+v", len(af.Alerts), af.Alerts)
	}
	a := af.Alerts[0]
	if a.Type != watch.AlertStatusChange || a.Severity != watch.SeverityAdvisory {
		t.Errorf("alert = %s/%s, want status-change/Advisory", a.Type, a.Severity)
	}
	if len(a.AffectedAlgorithms) != 1 || a.AffectedAlgorithms[0] != "ML-KEM-768" {
		t.Errorf("affected = %v, want [ML-KEM-768]", a.AffectedAlgorithms)
	}
	// W-14: all four provenance fields.
	if a.RegistryVersion != "2.0.2" || a.Source != "CIRG assessment 2026-12-03" || a.Date != "2026-12-03" || a.FeedDate == "" {
		t.Errorf("alert missing provenance: %+v", a)
	}
	// V-1 nuance: agility 40 -> 40; the alert fires anyway.
	if a.AgilityBefore != 40 || a.AgilityAfter != 40 || a.ScoreDelta != 0 {
		t.Errorf("agility = %d -> %d (Δ%d), want 40 -> 40 (Δ0)", a.AgilityBefore, a.AgilityAfter, a.ScoreDelta)
	}
	// The plan flipped to composite/dual: the alert carries the
	// plan move as evidence.
	flipped := false
	for _, m := range a.PlanMoves {
		if strings.Contains(m.ActionAfter, "composite/dual") && !strings.Contains(m.ActionBefore, "composite/dual") {
			flipped = true
		}
	}
	if !flipped {
		t.Fatalf("alert carries no composite flip in plan_moves: %+v", a.PlanMoves)
	}

	// State: version advanced, history has the one alert.
	st := readWatchState(t, dir)
	if st.RegistryVersion != "2.0.2" || st.LastAlertedVersion != "2.0.2" {
		t.Errorf("state versions = %q/%q, want 2.0.2/2.0.2", st.RegistryVersion, st.LastAlertedVersion)
	}
	if len(st.AlertHistory) != 1 || st.AlertHistory[0].AlertType != watch.AlertStatusChange {
		t.Errorf("history = %+v", st.AlertHistory)
	}
}

// TestWatchW5RoutineEditNoAlert: a note-text-only feed bumps the
// version, alerts nothing, exits 0 (W-5).
func TestWatchW5RoutineEditNoAlert(t *testing.T) {
	isolateHome(t)
	scan, dir := seedWatchScan(t)
	if code, _, errOut := capture(t, func() int { return runWatch([]string{"--scan", scan}) }); code != 0 {
		t.Fatalf("baseline exit = %d: %s", code, errOut)
	}
	yaml := bumpVersion(loadEmbeddedYAML(t), "2.0.2")
	yaml = strings.Replace(yaml, `note: "FIPS 203 default"`, `note: "FIPS 203 default (note updated)"`, 1)
	if !strings.Contains(yaml, "note updated") {
		t.Fatal("note-edit fixture did not change any note text")
	}
	regFile := filepath.Join(dir, "registry-2.0.2.yaml")
	writeFile(t, regFile, yaml)
	code, out, errOut := capture(t, func() int { return runWatch([]string{"--scan", scan, "--registry", regFile}) })
	if code != 0 {
		t.Fatalf("routine-edit run exit = %d, want 0: %s %s", code, out, errOut)
	}
	// W-15: the no-alerts output names the version and date checked.
	mustContain(t, out, "2.0.2", "no-alerts stdout")
	mustContain(t, out, "2026-12-03", "no-alerts stdout")
	mustContain(t, out, "no alerts", "no-alerts stdout")
	af := readAlerts(t, dir)
	if len(af.Alerts) != 0 {
		t.Fatalf("routine edit raised %d alerts: %+v", len(af.Alerts), af.Alerts)
	}
	st := readWatchState(t, dir)
	if st.RegistryVersion != "2.0.2" {
		t.Errorf("state version = %q, want 2.0.2 (version updates on routine edits)", st.RegistryVersion)
	}
	if len(st.AlertHistory) != 0 {
		t.Errorf("history = %+v, want empty", st.AlertHistory)
	}
}

// TestWatchW8Dedup: running watch twice with the same feed and
// inventory raises nothing new the second time (W-8).
func TestWatchW8Dedup(t *testing.T) {
	isolateHome(t)
	scan, dir := seedWatchScan(t)
	if code, _, errOut := capture(t, func() int { return runWatch([]string{"--scan", scan}) }); code != 0 {
		t.Fatalf("baseline exit = %d: %s", code, errOut)
	}
	yaml := bumpVersion(loadEmbeddedYAML(t), "2.0.2")
	yaml = downgradeEntry(t, yaml, "ML-KEM-768", "watch", "medium")
	regFile := filepath.Join(dir, "registry-2.0.2.yaml")
	writeFile(t, regFile, yaml)
	if code, _, errOut := capture(t, func() int { return runWatch([]string{"--scan", scan, "--registry", regFile}) }); code != 1 {
		t.Fatalf("first downgrade exit = %d, want 1: %s", code, errOut)
	}
	code, out, errOut := capture(t, func() int { return runWatch([]string{"--scan", scan, "--registry", regFile}) })
	if code != 0 {
		t.Fatalf("second run exit = %d, want 0: %s %s", code, out, errOut)
	}
	mustContain(t, out, "no alerts", "second-run stdout")
	mustContain(t, out, "2.0.2", "second-run stdout")
	st := readWatchState(t, dir)
	if len(st.AlertHistory) != 1 {
		t.Errorf("history grew on re-run: %+v", st.AlertHistory)
	}
	// alerts.json still holds the current version's alert set (the
	// run raised nothing new, but the 2.0.2 weakening still stands).
	af := readAlerts(t, dir)
	if len(af.Alerts) != 1 || af.Alerts[0].Type != watch.AlertStatusChange {
		t.Errorf("second run alerts.json = %+v, want the one 2.0.2 alert", af.Alerts)
	}
}

// TestWatchW9FamilyWeakeningOneEvent: a feed dropping confidence on
// every structured-lattice entry is ONE family-weakening alert, not
// six per-algorithm alerts (W-9).
func TestWatchW9FamilyWeakeningOneEvent(t *testing.T) {
	isolateHome(t)
	scan, dir := seedWatchScan(t)
	if code, _, errOut := capture(t, func() int { return runWatch([]string{"--scan", scan}) }); code != 0 {
		t.Fatalf("baseline exit = %d: %s", code, errOut)
	}
	yaml := bumpVersion(loadEmbeddedYAML(t), "2.0.2")
	yaml = downgradeFamily(t, yaml, "structured-lattice", "watch", "medium")
	regFile := filepath.Join(dir, "registry-2.0.2.yaml")
	writeFile(t, regFile, yaml)
	code, out, errOut := capture(t, func() int { return runWatch([]string{"--scan", scan, "--registry", regFile}) })
	if code != 1 {
		t.Fatalf("family run exit = %d, want 1: %s %s", code, out, errOut)
	}
	af := readAlerts(t, dir)
	var family []watch.Alert
	for _, a := range af.Alerts {
		if a.Type == watch.AlertFamilyWeakening {
			family = append(family, a)
		}
		if a.Type == watch.AlertConfidenceDrop || a.Type == watch.AlertStatusChange {
			t.Errorf("family weakening also raised a per-algorithm alert: %+v", a)
		}
	}
	if len(family) != 1 {
		t.Fatalf("family alerts = %d, want exactly 1: %+v", len(family), af.Alerts)
	}
	a := family[0]
	if a.Severity != watch.SeverityAction || a.Family != "structured-lattice" {
		t.Errorf("family alert = %+v, want Action/structured-lattice", a)
	}
	want := []string{"ML-DSA-44", "ML-DSA-65", "ML-DSA-87", "ML-KEM-1024", "ML-KEM-512", "ML-KEM-768"}
	if len(a.AffectedAlgorithms) != len(want) {
		t.Fatalf("family affected = %v, want %v", a.AffectedAlgorithms, want)
	}
	for i, id := range want {
		if a.AffectedAlgorithms[i] != id {
			t.Fatalf("family affected = %v, want %v", a.AffectedAlgorithms, want)
		}
	}
}

// TestWatchW10ReplacementDemotion: demoting HQC-256 — the
// diversification backup, named by no inventory finding — alerts
// (W-10).
func TestWatchW10ReplacementDemotion(t *testing.T) {
	isolateHome(t)
	scan, dir := seedWatchScan(t)
	if code, _, errOut := capture(t, func() int { return runWatch([]string{"--scan", scan}) }); code != 0 {
		t.Fatalf("baseline exit = %d: %s", code, errOut)
	}
	yaml := bumpVersion(loadEmbeddedYAML(t), "2.0.2")
	yaml = downgradeEntry(t, yaml, "HQC-256", "watch", "low")
	regFile := filepath.Join(dir, "registry-2.0.2.yaml")
	writeFile(t, regFile, yaml)
	code, out, errOut := capture(t, func() int { return runWatch([]string{"--scan", scan, "--registry", regFile}) })
	if code != 1 {
		t.Fatalf("HQC demotion exit = %d, want 1: %s %s", code, out, errOut)
	}
	af := readAlerts(t, dir)
	if len(af.Alerts) != 1 || af.Alerts[0].Type != watch.AlertReplacementDemotion {
		t.Fatalf("alerts = %+v, want one replacement-demotion", af.Alerts)
	}
	a := af.Alerts[0]
	if len(a.AffectedAlgorithms) != 1 || a.AffectedAlgorithms[0] != "HQC-256" {
		t.Errorf("affected = %v, want [HQC-256]", a.AffectedAlgorithms)
	}
	if a.Severity != watch.SeverityAdvisory {
		t.Errorf("severity = %s, want Advisory", a.Severity)
	}
}

// TestWatchW13DeletedStateReAlerts: deleting the state directory and
// re-running re-alerts from scratch (W-13).
func TestWatchW13DeletedStateReAlerts(t *testing.T) {
	isolateHome(t)
	scan, dir := seedWatchScan(t)
	stateDir := filepath.Join(dir, "watch-state")
	yaml := bumpVersion(loadEmbeddedYAML(t), "2.0.2")
	yaml = downgradeEntry(t, yaml, "ML-KEM-768", "watch", "medium")
	regFile := filepath.Join(dir, "registry-2.0.2.yaml")
	writeFile(t, regFile, yaml)
	run := func() (int, string, string) {
		return capture(t, func() int { return runWatch([]string{"--scan", scan, "--state", stateDir, "--registry", regFile}) })
	}
	// First run with the downgraded registry: no state, scan version
	// 2.0.1, embedded matches the scan — the old side is
	// reconstructed and the downgrade alerts (not a silent baseline).
	if code, out, errOut := run(); code != 1 {
		t.Fatalf("first run exit = %d, want 1: %s %s", code, out, errOut)
	}
	if _, err := os.Stat(filepath.Join(stateDir, "watch-state.json")); err != nil {
		t.Fatalf("state was not written: %v", err)
	}
	// Delete the whole state directory and re-run: re-alerts.
	if err := os.RemoveAll(stateDir); err != nil {
		t.Fatal(err)
	}
	code, out, errOut := run()
	if code != 1 {
		t.Fatalf("post-delete run exit = %d, want 1 (re-alert): %s %s", code, out, errOut)
	}
	mustContain(t, out, "ML-KEM-768", "post-delete stdout")
	af := readAlerts(t, stateDir)
	if len(af.Alerts) != 1 || af.Alerts[0].Type != watch.AlertStatusChange {
		t.Fatalf("post-delete alerts = %+v", af.Alerts)
	}
	// A corrupt state file is the same fail-safe direction: the old
	// side is reconstructed from the stored scan's registry version
	// (last-registry.yaml is untrusted when state is damaged, B1)
	// and the downgrade re-alerts. Corrupting the state file alone
	// (recorded registry intact) is covered by
	// TestWatchPartialStateDeletionReAlerts; here the recorded
	// registry is dropped too, the combined-damage case.
	writeFile(t, filepath.Join(stateDir, "watch-state.json"), "{corrupt")
	if err := os.Remove(filepath.Join(stateDir, "last-registry.yaml")); err != nil {
		t.Fatal(err)
	}
	code, out, errOut = run()
	if code != 1 {
		t.Fatalf("corrupt-state run exit = %d, want 1 (re-alert): %s %s", code, out, errOut)
	}
	mustContain(t, errOut, "missing or corrupt", "corrupt-state stderr")
}

// TestWatchPartialStateDeletionReAlerts (B1): deleting or corrupting
// ONLY watch-state.json — last-registry.yaml intact — must re-alert
// from scratch, never report "no alerts" and never clear the alert
// record. The old side is resolved from the stored scan's registry
// version, not from the surviving last-registry.yaml, which is
// untrusted once state is damaged.
func TestWatchPartialStateDeletionReAlerts(t *testing.T) {
	isolateHome(t)
	scan, dir := seedWatchScan(t)
	stateDir := filepath.Join(dir, "watch-state")
	yaml := bumpVersion(loadEmbeddedYAML(t), "2.0.2")
	yaml = downgradeEntry(t, yaml, "ML-KEM-768", "watch", "medium")
	regFile := filepath.Join(dir, "registry-2.0.2.yaml")
	writeFile(t, regFile, yaml)
	run := func() (int, string, string) {
		return capture(t, func() int { return runWatch([]string{"--scan", scan, "--state", stateDir, "--registry", regFile}) })
	}
	// First run raises the downgrade alert.
	if code, out, errOut := run(); code != 1 {
		t.Fatalf("first run exit = %d, want 1: %s %s", code, out, errOut)
	}
	if af := readAlerts(t, stateDir); len(af.Alerts) != 1 {
		t.Fatalf("first run alerts = %d, want 1", len(af.Alerts))
	}
	// Delete ONLY watch-state.json (last-registry.yaml survives):
	// the run must re-alert, not report "no alerts".
	if err := os.Remove(filepath.Join(stateDir, "watch-state.json")); err != nil {
		t.Fatal(err)
	}
	code, out, errOut := run()
	if code != 1 {
		t.Fatalf("partial-delete run exit = %d, want 1 (re-alert): %s %s", code, out, errOut)
	}
	mustContain(t, out, "ML-KEM-768", "partial-delete stdout")
	mustContain(t, errOut, "missing or corrupt", "partial-delete stderr")
	af := readAlerts(t, stateDir)
	if len(af.Alerts) != 1 || af.Alerts[0].Type != watch.AlertStatusChange {
		t.Fatalf("partial-delete alerts = %+v, want the re-raised status-change", af.Alerts)
	}
	if st := readWatchState(t, stateDir); len(st.AlertHistory) != 1 {
		t.Fatalf("partial-delete history = %d entries, want 1", len(st.AlertHistory))
	}
	// Corrupt ONLY watch-state.json (last-registry.yaml survives):
	// the same fail-safe direction.
	writeFile(t, filepath.Join(stateDir, "watch-state.json"), "{corrupt")
	code, out, errOut = run()
	if code != 1 {
		t.Fatalf("corrupt-state run exit = %d, want 1 (re-alert): %s %s", code, out, errOut)
	}
	mustContain(t, out, "ML-KEM-768", "corrupt-state stdout")
	mustContain(t, errOut, "missing or corrupt", "corrupt-state stderr")
	af = readAlerts(t, stateDir)
	if len(af.Alerts) != 1 || af.Alerts[0].Type != watch.AlertStatusChange {
		t.Fatalf("corrupt-state alerts = %+v, want the re-raised status-change", af.Alerts)
	}
}

// TestWatchFirstRunBaseline: the first run establishes a baseline
// and does not alert.
func TestWatchFirstRunBaseline(t *testing.T) {
	isolateHome(t)
	scan, dir := seedWatchScan(t)
	code, out, errOut := capture(t, func() int { return runWatch([]string{"--scan", scan}) })
	if code != 0 {
		t.Fatalf("first run exit = %d: %s %s", code, out, errOut)
	}
	mustContain(t, out, "baseline established", "first-run stdout")
	mustContain(t, out, "2.0.1", "first-run stdout")
	mustContain(t, out, "no prior state to compare", "first-run stdout")
	st := readWatchState(t, dir)
	if st.RegistryVersion != "2.0.1" || st.AgilityTotal != 40 {
		t.Errorf("baseline state = %+v", st)
	}
	if len(st.AlertHistory) != 0 {
		t.Errorf("baseline history = %+v, want empty", st.AlertHistory)
	}
	af := readAlerts(t, dir)
	if len(af.Alerts) != 0 {
		t.Errorf("baseline alerts = %+v, want none", af.Alerts)
	}
	// Embedded registry has no source bytes: no last-registry.yaml.
	if _, err := os.Stat(filepath.Join(dir, "last-registry.yaml")); !os.IsNotExist(err) {
		t.Errorf("last-registry.yaml exists after an embedded baseline run")
	}
}

// TestWatchReformatNoStateChange: a reformatted registry with
// identical semantics produces no alert and no state change (W-5).
func TestWatchReformatNoStateChange(t *testing.T) {
	isolateHome(t)
	scan, dir := seedWatchScan(t)
	if code, _, errOut := capture(t, func() int { return runWatch([]string{"--scan", scan}) }); code != 0 {
		t.Fatalf("baseline exit = %d: %s", code, errOut)
	}
	before, err := os.ReadFile(filepath.Join(dir, "watch-state.json"))
	if err != nil {
		t.Fatal(err)
	}
	yaml := loadEmbeddedYAML(t)
	yaml = strings.Replace(yaml, `version: "2.0.1"`, "version: 2.0.1", 1)
	yaml = strings.Replace(yaml, `confidence_source: "NIST IR 8547 final 2026-10-27"`, `confidence_source: 'NIST IR 8547 final 2026-10-27'`, 1)
	yaml = strings.Replace(yaml, "\n  - id: RSA-1024", "\n\n  - id: RSA-1024", 1)
	regFile := filepath.Join(dir, "registry-reformatted.yaml")
	writeFile(t, regFile, yaml)
	code, out, errOut := capture(t, func() int { return runWatch([]string{"--scan", scan, "--registry", regFile}) })
	if code != 0 {
		t.Fatalf("reformat run exit = %d, want 0: %s %s", code, out, errOut)
	}
	after, err := os.ReadFile(filepath.Join(dir, "watch-state.json"))
	if err != nil {
		t.Fatal(err)
	}
	if string(before) != string(after) {
		t.Fatalf("watch-state.json changed on a reformat:\nbefore %s\nafter %s", before, after)
	}
	if _, err := os.Stat(filepath.Join(dir, "last-registry.yaml")); !os.IsNotExist(err) {
		t.Errorf("last-registry.yaml appeared on a reformat run (no state change expected)")
	}
}

// TestWatchStoreHashMismatch: a store whose registry hash does not
// match feed-state.json is refused loudly.
func TestWatchStoreHashMismatch(t *testing.T) {
	isolateHome(t)
	scan, dir := seedWatchScan(t)
	yaml := bumpVersion(loadEmbeddedYAML(t), "2.0.2")
	yaml = downgradeEntry(t, yaml, "ML-KEM-768", "watch", "medium")
	store := writeStore(t, yaml, "", "2026-12-03", "")
	// Corrupt the hash: rewrite feed-state.json with a wrong hash.
	data, err := os.ReadFile(filepath.Join(store, "feed-state.json"))
	if err != nil {
		t.Fatal(err)
	}
	var fs registry.FeedState
	if err := json.Unmarshal(data, &fs); err != nil {
		t.Fatal(err)
	}
	fs.Hash = strings.Repeat("0", 64)
	bad, _ := json.MarshalIndent(fs, "", "  ")
	writeFile(t, filepath.Join(store, "feed-state.json"), string(bad))
	code, _, errOut := capture(t, func() int { return runWatch([]string{"--scan", scan, "--store", store}) })
	if code != 1 {
		t.Fatalf("hash-mismatch exit = %d, want 1", code)
	}
	mustContain(t, errOut, "feed store inconsistent, re-run pqc registry update", "hash-mismatch stderr")
	// No state was written: nothing was silently used.
	if _, err := os.Stat(filepath.Join(dir, "watch-state.json")); !os.IsNotExist(err) {
		t.Errorf("watch-state.json was written despite the inconsistent store")
	}
}

// TestWatchStoreKeyFingerprint: the store's recorded key fingerprint
// must match the verifying key (embedded, or --verify-key).
func TestWatchStoreKeyFingerprint(t *testing.T) {
	isolateHome(t)
	scan, dir := seedWatchScan(t)
	yaml := bumpVersion(loadEmbeddedYAML(t), "2.0.2")
	yaml = downgradeEntry(t, yaml, "ML-KEM-768", "watch", "medium")

	embedded, err := registry.TrustedKey()
	if err != nil {
		t.Fatal(err)
	}
	embeddedFP := registry.KeyFingerprint(embedded)

	// Good store (embedded key fingerprint): proceeds, alerts on the downgrade.
	store := writeStore(t, yaml, embeddedFP, "2026-12-03", "")
	code, out, errOut := capture(t, func() int { return runWatch([]string{"--scan", scan, "--store", store}) })
	if code != 1 {
		t.Fatalf("good-store exit = %d, want 1 (alert): %s %s", code, out, errOut)
	}

	// Wrong key recorded: refused loudly even though the hash is fine.
	_, other, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	otherPub := other.Public().(ed25519.PublicKey)
	storeBad := writeStore(t, yaml, registry.KeyFingerprint(otherPub), "2026-12-03", "")
	code, _, errOut = capture(t, func() int { return runWatch([]string{"--scan", scan, "--store", storeBad}) })
	if code != 1 {
		t.Fatalf("key-mismatch exit = %d, want 1", code)
	}
	mustContain(t, errOut, "key fingerprint mismatch", "key-mismatch stderr")
	mustContain(t, errOut, "possible silent key swap", "key-mismatch stderr")

	// The same store verifies fine under --verify-key naming the
	// recorded key.
	keyFile := writeKeyFile(t, otherPub)
	stateDir := filepath.Join(dir, "watch-state-verify")
	code, out, errOut = capture(t, func() int {
		return runWatch([]string{"--scan", scan, "--store", storeBad, "--verify-key", keyFile, "--state", stateDir})
	})
	if code != 1 {
		t.Fatalf("--verify-key run exit = %d, want 1 (alert): %s %s", code, out, errOut)
	}
}

// TestWatchFeedVerificationFailed: a last_error in the store's
// feed-state.json surfaces as a distinct alert, once per failure.
func TestWatchFeedVerificationFailed(t *testing.T) {
	isolateHome(t)
	scan, dir := seedWatchScan(t)
	yaml := bumpVersion(loadEmbeddedYAML(t), "2.0.2")
	yaml = downgradeEntry(t, yaml, "ML-KEM-768", "watch", "medium")
	embedded, err := registry.TrustedKey()
	if err != nil {
		t.Fatal(err)
	}
	store := writeStore(t, yaml, registry.KeyFingerprint(embedded), "2026-12-03",
		"check 1 (signature): Ed25519 signature does not verify")
	code, out, errOut := capture(t, func() int { return runWatch([]string{"--scan", scan, "--store", store}) })
	if code != 1 {
		t.Fatalf("feed-error run exit = %d, want 1: %s %s", code, out, errOut)
	}
	af := readAlerts(t, dir)
	var feedAlert *watch.Alert
	var weakening int
	for i := range af.Alerts {
		if af.Alerts[i].Type == watch.AlertFeedVerificationFail {
			feedAlert = &af.Alerts[i]
		} else {
			weakening++
		}
	}
	if feedAlert == nil {
		t.Fatalf("no feed-verification-failed alert in %+v", af.Alerts)
	}
	if weakening != 1 {
		t.Fatalf("want exactly 1 weakening alert alongside the feed alert, got %d", weakening)
	}
	if feedAlert.Severity != watch.SeverityAction {
		t.Errorf("feed alert severity = %s, want Action", feedAlert.Severity)
	}
	// W-14 applies to this alert too: all four provenance fields.
	if feedAlert.RegistryVersion == "" || feedAlert.Source == "" || feedAlert.Date == "" || feedAlert.FeedDate == "" {
		t.Errorf("feed alert missing provenance: %+v", feedAlert)
	}
	// m2: the source cites the failing check verbatim — a
	// verification failure has no confidence source, so the check
	// that failed IS its provenance.
	mustContain(t, feedAlert.Source, "check 1 (signature)", "feed alert source")
	mustContain(t, out, "feed-verification-failed", "feed-error stdout")
	st := readWatchState(t, dir)
	if len(st.AlertHistory) != 2 {
		t.Fatalf("history = %d entries, want 2", len(st.AlertHistory))
	}
	// Second run: the standing failure is not re-raised. alerts.json
	// still holds the current version's alert set.
	code, out, errOut = capture(t, func() int { return runWatch([]string{"--scan", scan, "--store", store}) })
	if code != 0 {
		t.Fatalf("second run exit = %d, want 0: %s %s", code, out, errOut)
	}
	af = readAlerts(t, dir)
	if len(af.Alerts) != 2 {
		t.Fatalf("second run alerts.json = %d alerts, want the 2 raised for 2.0.2", len(af.Alerts))
	}
	if st2 := readWatchState(t, dir); len(st2.AlertHistory) != 2 {
		t.Fatalf("history grew on re-run: %d entries", len(st2.AlertHistory))
	}
}

// TestWatchRegistryWinsOverBadStore: an explicit --registry is used
// as-is; a broken store is not consulted.
func TestWatchRegistryWinsOverBadStore(t *testing.T) {
	isolateHome(t)
	scan, dir := seedWatchScan(t)
	yaml := bumpVersion(loadEmbeddedYAML(t), "2.0.2")
	yaml = downgradeEntry(t, yaml, "ML-KEM-768", "watch", "medium")
	regFile := filepath.Join(dir, "registry-2.0.2.yaml")
	writeFile(t, regFile, yaml)
	// A store with a bad hash that must be ignored.
	store := writeStore(t, yaml, "", "2026-12-03", "")
	data, _ := os.ReadFile(filepath.Join(store, "feed-state.json"))
	var fs registry.FeedState
	_ = json.Unmarshal(data, &fs)
	fs.Hash = strings.Repeat("0", 64)
	bad, _ := json.MarshalIndent(fs, "", "  ")
	writeFile(t, filepath.Join(store, "feed-state.json"), string(bad))
	code, out, errOut := capture(t, func() int {
		return runWatch([]string{"--scan", scan, "--registry", regFile, "--store", store})
	})
	if code != 1 {
		t.Fatalf("exit = %d, want 1 (alert from --registry): %s %s", code, out, errOut)
	}
	if strings.Contains(errOut, "feed store inconsistent") {
		t.Fatalf("bad store was consulted despite --registry: %s", errOut)
	}
}

// TestWatchRefusesNonScanInput: a CBOM, a JSON file without
// "findings", and a null findings list are all refused.
func TestWatchRefusesNonScanInput(t *testing.T) {
	isolateHome(t)
	_, dir := seedWatchScan(t)
	cbom := filepath.Join(dir, "cbom.json")
	writeFile(t, cbom, `{"bomFormat": "CycloneDX", "specVersion": "1.7", "components": []}`)
	if code, _, errOut := capture(t, func() int { return runWatch([]string{"--scan", cbom}) }); code != 1 || !strings.Contains(errOut, "CycloneDX CBOM") {
		t.Fatalf("CBOM input: exit = %d, err = %q", code, errOut)
	}
	noFindings := filepath.Join(dir, "nofindings.json")
	writeFile(t, noFindings, `{"root": ".", "registry_version": "2.0.1"}`)
	if code, _, errOut := capture(t, func() int { return runWatch([]string{"--scan", noFindings}) }); code != 1 || !strings.Contains(errOut, "no \"findings\" field") {
		t.Fatalf("no-findings input: exit = %d, err = %q", code, errOut)
	}
	nullFindings := filepath.Join(dir, "nullfindings.json")
	writeFile(t, nullFindings, `{"root": ".", "registry_version": "2.0.1", "findings": null}`)
	if code, _, errOut := capture(t, func() int { return runWatch([]string{"--scan", nullFindings}) }); code != 1 {
		t.Fatalf("null-findings input: exit = %d, want 1 (err = %q)", code, errOut)
	}
	if code, _, _ := capture(t, func() int { return runWatch([]string{}) }); code != 2 {
		t.Fatalf("missing --scan: exit = %d, want 2", code)
	}
	if code, _, _ := capture(t, func() int { return runWatch([]string{"--scan", "x", "--agility-advisory", "0"}) }); code != 2 {
		t.Fatalf("advisory threshold 0: exit = %d, want 2", code)
	}
}

// TestWatchNoPEMMarkers (W-20): no key material in any watch output.
func TestWatchNoPEMMarkers(t *testing.T) {
	isolateHome(t)
	scan, dir := seedWatchScan(t)
	if code, _, errOut := capture(t, func() int { return runWatch([]string{"--scan", scan}) }); code != 0 {
		t.Fatalf("baseline exit = %d: %s", code, errOut)
	}
	yaml := bumpVersion(loadEmbeddedYAML(t), "2.0.2")
	yaml = downgradeEntry(t, yaml, "ML-KEM-768", "watch", "medium")
	regFile := filepath.Join(dir, "registry-2.0.2.yaml")
	writeFile(t, regFile, yaml)
	code, out, errOut := capture(t, func() int { return runWatch([]string{"--scan", scan, "--registry", regFile}) })
	if code != 1 {
		t.Fatalf("downgrade exit = %d, want 1", code)
	}
	for _, name := range []string{"watch-state.json", "alerts.json", "alerts.md", "last-registry.yaml"} {
		data, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Fatalf("read %s: %v", name, err)
		}
		if strings.Contains(string(data), "-----BEGIN") {
			t.Fatalf("%s contains a PEM marker", name)
		}
	}
	if strings.Contains(out, "-----BEGIN") || strings.Contains(errOut, "-----BEGIN") {
		t.Fatal("stdout/stderr contains a PEM marker")
	}
}

// TestWatchWritesOnlyStateDir: the watch run leaves the scan file
// untouched and writes nothing outside the state directory.
func TestWatchWritesOnlyStateDir(t *testing.T) {
	isolateHome(t)
	scan, dir := seedWatchScan(t)
	before, err := os.ReadFile(scan)
	if err != nil {
		t.Fatal(err)
	}
	yaml := bumpVersion(loadEmbeddedYAML(t), "2.0.2")
	yaml = downgradeEntry(t, yaml, "ML-KEM-768", "watch", "medium")
	regFile := filepath.Join(dir, "registry-2.0.2.yaml")
	writeFile(t, regFile, yaml)
	if code, _, errOut := capture(t, func() int { return runWatch([]string{"--scan", scan, "--registry", regFile}) }); code != 1 {
		t.Fatalf("exit = %d, want 1: %s", code, errOut)
	}
	after, err := os.ReadFile(scan)
	if err != nil {
		t.Fatal(err)
	}
	if string(before) != string(after) {
		t.Fatal("watch rewrote the input scan.json")
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]bool{
		"scan.json": true, "registry-2.0.2.yaml": true,
		"watch-state.json": true, "alerts.json": true, "alerts.md": true,
		"last-registry.yaml": true,
	}
	for _, e := range entries {
		if !want[e.Name()] {
			t.Errorf("unexpected file in state dir: %s", e.Name())
		}
	}
}
