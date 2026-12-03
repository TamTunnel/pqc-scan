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
	"regexp"
	"sort"
	"strings"
	"testing"

	"github.com/tamtunnel/pqc-scan/internal/model"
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

// seedWatchScan copies the committed baseline.json (38 findings,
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

// writeStore builds a REAL signed store via registry.InstallFeed
// with a fresh throwaway keypair, and returns the store dir and the
// keypair. The feed is signed with priv and installed under pub, so
// the store carries a valid .sig, the recorded public key, and a
// correct hash — exactly what LoadStore re-verifies at load. The old
// hand-built fake store (hash-only, no .sig, no recorded key) is
// refused by LoadStore now, so tests that need a store must build it
// this way. A store built here verifies only under --verify-key
// naming the returned pub: the embedded maintainer key's private
// half is not available in tests.
func writeStore(t *testing.T, regYAML string) (string, ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	feedDir := t.TempDir()
	feedPath := filepath.Join(feedDir, "registry.yaml")
	sigPath := feedPath + ".sig"
	writeFile(t, feedPath, regYAML)
	writeFile(t, sigPath, base64.StdEncoding.EncodeToString(ed25519.Sign(priv, []byte(regYAML)))+"\n")
	store := t.TempDir()
	if _, err := registry.InstallFeed(feedPath, sigPath, store, pub, false, nil); err != nil {
		t.Fatalf("InstallFeed in writeStore failed: %v", err)
	}
	return store, pub, priv
}

// installFeed installs one feed YAML into an existing store with
// the given keypair, via registry.InstallFeed (real verification).
// Use it to build a multi-step feed chain in one store: each
// install verifies against the previous feed (version monotonicity
// and the previous_hash chain), so the store ends at the last
// installed feed with the whole chain verified.
func installFeed(t *testing.T, store string, pub ed25519.PublicKey, priv ed25519.PrivateKey, regYAML string) {
	t.Helper()
	feedDir := t.TempDir()
	feedPath := filepath.Join(feedDir, "registry.yaml")
	sigPath := feedPath + ".sig"
	writeFile(t, feedPath, regYAML)
	writeFile(t, sigPath, base64.StdEncoding.EncodeToString(ed25519.Sign(priv, []byte(regYAML)))+"\n")
	if _, err := registry.InstallFeed(feedPath, sigPath, store, pub, false, nil); err != nil {
		t.Fatalf("InstallFeed failed: %v", err)
	}
}

// installFeedGap mirrors installFeed but installs with a hash-chain
// gap (allowGap=true) — a feed whose manifest names a previous
// version the store does not hold, e.g. a restore feed that skips
// the downgraded version. The gap is recorded loudly in
// feed-state.json, exactly like `pqc registry update
// --allow-feed-gap`.
func installFeedGap(t *testing.T, store string, pub ed25519.PublicKey, priv ed25519.PrivateKey, regYAML string) {
	t.Helper()
	feedDir := t.TempDir()
	feedPath := filepath.Join(feedDir, "registry.yaml")
	sigPath := feedPath + ".sig"
	writeFile(t, feedPath, regYAML)
	writeFile(t, sigPath, base64.StdEncoding.EncodeToString(ed25519.Sign(priv, []byte(regYAML)))+"\n")
	if _, err := registry.InstallFeed(feedPath, sigPath, store, pub, true, nil); err != nil {
		t.Fatalf("InstallFeed (gap) failed: %v", err)
	}
}

// rewriteScanVersionAll rewrites every "registry_version" value in
// a scan JSON (the top-level claim and the plan's own stamp) to
// version — what a real re-scan produces. A re-scan rebuilds the
// plan under the new registry, so both strings move together;
// rewriting only the top-level claim is exactly the forged scan
// the scan-version check refuses (judge r6 P2), not a re-scan.
func rewriteScanVersionAll(t *testing.T, scanPath, version string) {
	t.Helper()
	raw, err := os.ReadFile(scanPath)
	if err != nil {
		t.Fatal(err)
	}
	re := regexp.MustCompile(`"registry_version": "[^"]*"`)
	writeFile(t, scanPath, re.ReplaceAllString(string(raw), `"registry_version": "`+version+`"`))
}

// seedWatchScanAtVersion copies the committed baseline.json into a
// temp dir as scan.json with its registry_version rewritten to
// version — both the top-level claim and the plan's stamp, as a
// real scan scored under that version would carry them. The
// findings are the baseline's (they are the input the watch
// re-scores); only the recorded version changes, which is the
// metadata the transition logic reads.
func seedWatchScanAtVersion(t *testing.T, version string) (scanPath, dir string) {
	t.Helper()
	scanPath, dir = seedWatchScan(t)
	rewriteScanVersionAll(t, scanPath, version)
	return scanPath, dir
}

// rewriteStoreHash recomputes feed-state.json's hash to match the
// current registry.yaml bytes — what an attacker with state-write
// access does after editing the registry in place.
func rewriteStoreHash(t *testing.T, store string) {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(store, "registry.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(filepath.Join(store, "feed-state.json"))
	if err != nil {
		t.Fatal(err)
	}
	var fs registry.FeedState
	if err := json.Unmarshal(data, &fs); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(b)
	fs.Hash = hex.EncodeToString(sum[:])
	out, err := json.MarshalIndent(fs, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(store, "feed-state.json"), string(out))
}

// rewriteStoreState applies mutate to the store's feed-state.json and writes it back.
func rewriteStoreState(t *testing.T, store string, mutate func(*registry.FeedState)) {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(store, "feed-state.json"))
	if err != nil {
		t.Fatal(err)
	}
	var fs registry.FeedState
	if err := json.Unmarshal(data, &fs); err != nil {
		t.Fatal(err)
	}
	mutate(&fs)
	out, err := json.MarshalIndent(fs, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(store, "feed-state.json"), string(out))
}

// rewriteWatchState applies mutate to the watch-state.json in dir and writes it back.
func rewriteWatchState(t *testing.T, dir string, mutate func(*watch.WatchState)) {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(dir, "watch-state.json"))
	if err != nil {
		t.Fatal(err)
	}
	var st watch.WatchState
	if err := json.Unmarshal(data, &st); err != nil {
		t.Fatal(err)
	}
	mutate(&st)
	out, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(dir, "watch-state.json"), string(out))
}

// feedHashOf returns the semantic hash of a registry YAML: the
// value a legitimate watch run records as feed_hash in
// watch-state.json.
func feedHashOf(t *testing.T, yaml string) string {
	t.Helper()
	reg, err := registry.LoadFromBytes([]byte(yaml))
	if err != nil {
		t.Fatal(err)
	}
	return watch.SemanticHash(reg.Model())
}

// withFeedManifest inserts a signed-feed manifest block after the
// top-level version line of a registry YAML: the feed is the
// registry itself plus this block, so previous_hash names the
// SHA-256 of the previous feed's exact bytes.
func withFeedManifest(t *testing.T, yaml, version, date, prevVersion, prevHash string) string {
	t.Helper()
	lines := strings.Split(yaml, "\n")
	if len(lines) == 0 || !strings.HasPrefix(lines[0], `version: "`) {
		t.Fatalf("withFeedManifest: first line is not a version line: %q", lines[0])
	}
	manifest := "feed:\n" +
		"  version: \"" + version + "\"\n" +
		"  date: \"" + date + "\"\n" +
		"  previous_version: \"" + prevVersion + "\"\n" +
		"  previous_hash: \"" + prevHash + "\""
	out := append([]string(nil), lines[:1]...)
	out = append(out, manifest)
	out = append(out, lines[1:]...)
	return strings.Join(out, "\n")
}

// sha256HexOf returns the lowercase hex SHA-256 of s (the byte hash
// a feed manifest's previous_hash names).
func sha256HexOf(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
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
	store, pub, _ := writeStore(t, yaml)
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
	keyFile := writeKeyFile(t, pub)
	code, _, errOut := capture(t, func() int { return runWatch([]string{"--scan", scan, "--store", store, "--verify-key", keyFile}) })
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

	// Good store (test key, verified via --verify-key): proceeds,
	// alerts on the downgrade.
	store, pub, _ := writeStore(t, yaml)
	keyFile := writeKeyFile(t, pub)
	code, out, errOut := capture(t, func() int { return runWatch([]string{"--scan", scan, "--store", store, "--verify-key", keyFile}) })
	if code != 1 {
		t.Fatalf("good-store exit = %d, want 1 (alert): %s %s", code, out, errOut)
	}

	// Wrong key (the default embedded key) against the test-key
	// store: refused loudly even though the hash is fine.
	code, _, errOut = capture(t, func() int { return runWatch([]string{"--scan", scan, "--store", store}) })
	if code != 1 {
		t.Fatalf("key-mismatch exit = %d, want 1", code)
	}
	mustContain(t, errOut, "key fingerprint mismatch", "key-mismatch stderr")
	mustContain(t, errOut, "possible silent key swap", "key-mismatch stderr")

	// The same store verifies fine under --verify-key naming the
	// recorded key — in a fresh state dir, so the first run's
	// baseline does not mask it.
	stateDir := filepath.Join(dir, "watch-state-verify")
	code, out, errOut = capture(t, func() int {
		return runWatch([]string{"--scan", scan, "--store", store, "--verify-key", keyFile, "--state", stateDir})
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
	store, pub, priv := writeStore(t, yaml)
	// Record a verification failure the honest way: attempt to
	// install a tampered feed — the failure is recorded in
	// LastError while the good 2.0.2 registry stays installed.
	badFeed := append([]byte(nil), []byte(yaml)...)
	badFeed[len(badFeed)-2] ^= 0x01
	badPath := filepath.Join(dir, "bad.yaml")
	badSigPath := badPath + ".sig"
	writeFile(t, badPath, string(badFeed))
	writeFile(t, badSigPath, base64.StdEncoding.EncodeToString(ed25519.Sign(priv, []byte(yaml)))+"\n")
	if _, err := registry.InstallFeed(badPath, badSigPath, store, pub, false, nil); err == nil || !strings.Contains(err.Error(), "check 1") {
		t.Fatalf("tampered install = %v, want a check 1 error", err)
	}
	keyFile := writeKeyFile(t, pub)
	code, out, errOut := capture(t, func() int { return runWatch([]string{"--scan", scan, "--store", store, "--verify-key", keyFile}) })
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
	code, out, errOut = capture(t, func() int { return runWatch([]string{"--scan", scan, "--store", store, "--verify-key", keyFile}) })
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
	store, _, _ := writeStore(t, yaml)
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

// --- v1.1 judge fix-round regressions (M1, M2, M4, m1, m2) ---

func TestWatchTamperedStoreWithRecomputedHashRefused(t *testing.T) {
	// M1, the judge's repro end to end: install the downgraded
	// 2.0.2 feed, restore ML-KEM-768 to approved/high in place,
	// recompute the SHA-256 in feed-state.json, keep the stale
	// .sig. Watch must refuse with a check 1 (signature) error —
	// never exit 0 with "no alerts" — and write no state.
	isolateHome(t)
	scan, dir := seedWatchScan(t)
	yaml := bumpVersion(loadEmbeddedYAML(t), "2.0.2")
	yaml = downgradeEntry(t, yaml, "ML-KEM-768", "watch", "medium")
	store, pub, _ := writeStore(t, yaml)
	restored := bumpVersion(loadEmbeddedYAML(t), "2.0.2")
	writeFile(t, filepath.Join(store, "registry.yaml"), restored)
	rewriteStoreHash(t, store)
	keyFile := writeKeyFile(t, pub)
	code, _, errOut := capture(t, func() int { return runWatch([]string{"--scan", scan, "--store", store, "--verify-key", keyFile}) })
	if code != 1 {
		t.Fatalf("tampered-store exit = %d, want 1", code)
	}
	mustContain(t, errOut, "check 1", "tampered-store stderr")
	if _, err := os.Stat(filepath.Join(dir, "watch-state.json")); !os.IsNotExist(err) {
		t.Errorf("watch-state.json was written despite the refused store")
	}
}

func TestWatchRollbackStoreRefused(t *testing.T) {
	// M2: alert on 2.0.2, then restore a legitimately-signed 2.0.1
	// store. The second run must refuse loudly — never exit 0 with
	// no alerts — and must not touch the alert record.
	isolateHome(t)
	scan, dir := seedWatchScan(t)
	yaml2 := bumpVersion(loadEmbeddedYAML(t), "2.0.2")
	yaml2 = downgradeEntry(t, yaml2, "ML-KEM-768", "watch", "medium")
	store2, pub2, _ := writeStore(t, yaml2)
	key2 := writeKeyFile(t, pub2)
	code, _, errOut := capture(t, func() int { return runWatch([]string{"--scan", scan, "--store", store2, "--verify-key", key2}) })
	if code != 1 {
		t.Fatalf("2.0.2 run exit = %d, want 1 (alert): %s", code, errOut)
	}
	before := readAlerts(t, dir)
	if len(before.Alerts) == 0 {
		t.Fatal("no alerts recorded for 2.0.2")
	}
	// Roll back: a legitimately-signed 2.0.1 store.
	yaml1 := loadEmbeddedYAML(t)
	store1, pub1, _ := writeStore(t, yaml1)
	key1 := writeKeyFile(t, pub1)
	code, _, errOut = capture(t, func() int { return runWatch([]string{"--scan", scan, "--store", store1, "--verify-key", key1}) })
	if code != 1 {
		t.Fatalf("rollback run exit = %d, want 1 (refusal)", code)
	}
	mustContain(t, errOut, "older than the registry version watch last applied", "rollback stderr")
	after := readAlerts(t, dir)
	if len(after.Alerts) != len(before.Alerts) {
		t.Errorf("alerts.json changed across the refused rollback: %d -> %d", len(before.Alerts), len(after.Alerts))
	}
}

func TestWatchForgedStateVersionRefused(t *testing.T) {
	// Judge r2 M1 end to end: alert on 2.0.2, then restore a
	// legitimately-signed 2.0.1 store and edit one string in
	// feed-state.json — the version — to the anchor ("2.0.2",
	// stealth) or past it ("9.9.9", loud). The run must refuse
	// at load — the rollback check reads the signed registry
	// version now, and LoadStore binds the state to it — never
	// exit 0 with "no alerts", and the alert record must survive.
	for _, forged := range []string{"9.9.9", "2.0.2"} {
		isolateHome(t)
		scan, dir := seedWatchScan(t)
		yaml2 := bumpVersion(loadEmbeddedYAML(t), "2.0.2")
		yaml2 = downgradeEntry(t, yaml2, "ML-KEM-768", "watch", "medium")
		store2, pub2, _ := writeStore(t, yaml2)
		key2 := writeKeyFile(t, pub2)
		code, _, errOut := capture(t, func() int { return runWatch([]string{"--scan", scan, "--store", store2, "--verify-key", key2}) })
		if code != 1 {
			t.Fatalf("2.0.2 run exit = %d, want 1 (alert): %s", code, errOut)
		}
		before := readAlerts(t, dir)
		if len(before.Alerts) == 0 {
			t.Fatal("no alerts recorded for 2.0.2")
		}
		// Roll back + forge the state version.
		yaml1 := loadEmbeddedYAML(t)
		store1, pub1, _ := writeStore(t, yaml1)
		key1 := writeKeyFile(t, pub1)
		rewriteStoreState(t, store1, func(fs *registry.FeedState) { fs.Version = forged })
		code, _, errOut = capture(t, func() int { return runWatch([]string{"--scan", scan, "--store", store1, "--verify-key", key1}) })
		if code != 1 {
			t.Fatalf("forged-version %q run exit = %d, want 1 (refusal)", forged, code)
		}
		mustContain(t, errOut, "records version", "forged-version stderr")
		after := readAlerts(t, dir)
		if len(after.Alerts) != len(before.Alerts) {
			t.Errorf("alerts.json changed across the refused forged-version run: %d -> %d", len(before.Alerts), len(after.Alerts))
		}
	}
}

func TestWatchRegistryRollbackPreservesAlerts(t *testing.T) {
	// M4: after alerting on 2.0.2, an explicit --registry pointing
	// at the 2.0.1 registry derives no new alerts — but it must not
	// clear the alert record. alerts.json keeps the 2.0.2 alerts
	// and the run warns loudly.
	isolateHome(t)
	scan, dir := seedWatchScan(t)
	yaml2 := bumpVersion(loadEmbeddedYAML(t), "2.0.2")
	yaml2 = downgradeEntry(t, yaml2, "ML-KEM-768", "watch", "medium")
	store, pub, _ := writeStore(t, yaml2)
	keyFile := writeKeyFile(t, pub)
	code, _, errOut := capture(t, func() int { return runWatch([]string{"--scan", scan, "--store", store, "--verify-key", keyFile}) })
	if code != 1 {
		t.Fatalf("2.0.2 run exit = %d, want 1 (alert): %s", code, errOut)
	}
	before := readAlerts(t, dir)
	if len(before.Alerts) == 0 {
		t.Fatal("no alerts recorded for 2.0.2")
	}
	regFile := filepath.Join(dir, "registry-2.0.1.yaml")
	writeFile(t, regFile, loadEmbeddedYAML(t))
	code, _, errOut = capture(t, func() int { return runWatch([]string{"--scan", scan, "--registry", regFile}) })
	if code != 0 {
		t.Fatalf("--registry rollback run exit = %d, want 0: %s", code, errOut)
	}
	mustContain(t, errOut, "WARNING", "rollback-run stderr")
	mustContain(t, errOut, "preserving", "rollback-run stderr")
	after := readAlerts(t, dir)
	if len(after.Alerts) != len(before.Alerts) || after.RegistryVersion != before.RegistryVersion {
		t.Errorf("alerts.json cleared or rewritten by the rollback run: %+v -> %+v", before, after)
	}
}

func TestWatchCorruptAlertsPreservedOnNoOp(t *testing.T) {
	// m1 (updated for judge r4 M2): a truncated/corrupt
	// alerts.json is never silently treated as an empty alert
	// set. The alert history says the alert fired, but the
	// artifact cannot corroborate it — so the recorded
	// transition is re-derived and the alert is re-raised
	// (fail-closed, exit 1), and alerts.json is rewritten with
	// the freshly derived alert set. The corrupt file is not
	// silently left as the record, and the alert is never erased:
	// the run warns loudly (both the verification warning and
	// WriteAlerts' "unreadable" warning) and the record is
	// restored, not cleared.
	isolateHome(t)
	scan, dir := seedWatchScan(t)
	yaml := bumpVersion(loadEmbeddedYAML(t), "2.0.2")
	yaml = downgradeEntry(t, yaml, "ML-KEM-768", "watch", "medium")
	store, pub, _ := writeStore(t, yaml)
	keyFile := writeKeyFile(t, pub)
	code, _, errOut := capture(t, func() int { return runWatch([]string{"--scan", scan, "--store", store, "--verify-key", keyFile}) })
	if code != 1 {
		t.Fatalf("first run exit = %d, want 1 (alert): %s", code, errOut)
	}
	alertsPath := filepath.Join(dir, "alerts.json")
	writeFile(t, alertsPath, `{"registry_version": "2.0.2", "alerts": [{broken`)
	code, _, errOut = capture(t, func() int { return runWatch([]string{"--scan", scan, "--store", store, "--verify-key", keyFile}) })
	if code != 1 {
		t.Fatalf("second run exit = %d, want 1 (re-raised alert): %s", code, errOut)
	}
	mustContain(t, errOut, "WARNING", "corrupt-alerts stderr")
	mustContain(t, errOut, "unreadable", "corrupt-alerts stderr")
	mustContain(t, errOut, "was never raised", "corrupt-alerts stderr")
	af := readAlerts(t, dir)
	if af.RegistryVersion != "2.0.2" {
		t.Errorf("alerts.json version = %q, want 2.0.2", af.RegistryVersion)
	}
	if len(af.Alerts) != 1 {
		t.Fatalf("alerts.json = %d alerts, want the 1 re-raised alert", len(af.Alerts))
	}
	if af.Alerts[0].Type != watch.AlertStatusChange {
		t.Errorf("re-raised alert type = %q, want status-change", af.Alerts[0].Type)
	}
}

func TestWatchCorruptAlertsWarnedOnWrite(t *testing.T) {
	// m1 on the write path: when a newer registry raises new
	// alerts, a corrupt alerts.json warns loudly — and the freshly
	// derived alert set is what gets written (the corrupt file
	// cannot be preserved, but the warning names it).
	isolateHome(t)
	scan, dir := seedWatchScan(t)
	yaml2 := bumpVersion(loadEmbeddedYAML(t), "2.0.2")
	yaml2 = downgradeEntry(t, yaml2, "ML-KEM-768", "watch", "medium")
	store2, pub2, _ := writeStore(t, yaml2)
	key2 := writeKeyFile(t, pub2)
	code, _, errOut := capture(t, func() int { return runWatch([]string{"--scan", scan, "--store", store2, "--verify-key", key2}) })
	if code != 1 {
		t.Fatalf("2.0.2 run exit = %d, want 1 (alert): %s", code, errOut)
	}
	writeFile(t, filepath.Join(dir, "alerts.json"), `{"registry_version": "2.0.2", "alerts": [{broken`)
	// 2.0.3 downgrades a second algorithm: a new alert is derived.
	yaml3 := bumpVersion(loadEmbeddedYAML(t), "2.0.3")
	yaml3 = downgradeEntry(t, yaml3, "ML-KEM-768", "watch", "medium")
	yaml3 = downgradeEntry(t, yaml3, "ML-KEM-1024", "watch", "medium")
	store3, pub3, _ := writeStore(t, yaml3)
	key3 := writeKeyFile(t, pub3)
	code, _, errOut = capture(t, func() int { return runWatch([]string{"--scan", scan, "--store", store3, "--verify-key", key3}) })
	if code != 1 {
		t.Fatalf("2.0.3 run exit = %d, want 1 (alert): %s", code, errOut)
	}
	mustContain(t, errOut, "WARNING", "corrupt-alerts stderr")
	mustContain(t, errOut, "unreadable", "corrupt-alerts stderr")
	af := readAlerts(t, dir)
	if af.RegistryVersion != "2.0.3" {
		t.Errorf("alerts.json version = %q, want 2.0.3", af.RegistryVersion)
	}
	found := false
	for _, a := range af.Alerts {
		for _, id := range a.AffectedAlgorithms {
			if id == "ML-KEM-1024" {
				found = true
			}
		}
	}
	if !found {
		t.Errorf("no ML-KEM-1024 alert in %+v", af.Alerts)
	}
}

func TestWatchNoAlertPrintsAgility(t *testing.T) {
	// m2: the no-alert output always prints the agility numbers,
	// including a sub-threshold drop. The fixture is a sound-only
	// inventory (no quantum-vulnerable findings, so the M8 cap does
	// not apply): 6 findings, agility 30 under the embedded
	// registry. Changing SHA-512's swap_cost from config to code
	// drops the total by 2 (30 -> 28) — below the advisory
	// threshold, so no alert fires, but the numbers must be
	// printed.
	isolateHome(t)
	dir := t.TempDir()
	srcDir := filepath.Join(dir, "src")
	if err := os.MkdirAll(srcDir, 0o755); err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(srcDir, "main.go"), "package main\n\nimport (\n\t\"crypto/aes\"\n\t\"crypto/cipher\"\n\t\"crypto/sha256\"\n\t\"fmt\"\n)\n\nfunc main() {\n\tkey := make([]byte, 32)\n\tblock, _ := aes.NewCipher(key)\n\tgcm, _ := cipher.NewGCM(block)\n\t_ = gcm\n\th := sha256.Sum256([]byte(\"hello\"))\n\tfmt.Printf(\"%x\\n\", h)\n}\n")
	writeFile(t, filepath.Join(srcDir, "multi.go"), "package main\n\nimport (\n\t\"crypto/aes\"\n\t\"crypto/cipher\"\n\t\"crypto/hmac\"\n\t\"crypto/sha256\"\n\t\"crypto/sha512\"\n\t\"fmt\"\n)\n\nfunc multi() {\n\tk16 := make([]byte, 16)\n\tb128, _ := aes.NewCipher(k16)\n\t_, _ = cipher.NewGCM(b128)\n\tk32 := make([]byte, 32)\n\tb256, _ := aes.NewCipher(k32)\n\t_, _ = cipher.NewGCM(b256)\n\th1 := sha256.Sum256([]byte(\"a\"))\n\th2 := sha512.Sum512([]byte(\"b\"))\n\tm := hmac.New(sha256.New, k32)\n\tm.Write([]byte(\"c\"))\n\tfmt.Printf(\"%x %x %x\\n\", h1, h2, m.Sum(nil))\n}\n")
	scanRes, err := doScan(srcDir, 10, 3, nil, "", false, false)
	if err != nil {
		t.Fatalf("doScan failed: %v", err)
	}
	if scanRes.Agility.Total != 30 {
		t.Fatalf("fixture agility = %d, want 30", scanRes.Agility.Total)
	}
	scanPath := filepath.Join(dir, "scan.json")
	data, err := json.Marshal(scanRes)
	if err != nil {
		t.Fatal(err)
	}
	writeFile(t, scanPath, string(data))
	// Baseline run under the embedded registry: no alerts, and
	// the baseline print carries the agility numbers.
	code, out, errOut := capture(t, func() int { return runWatch([]string{"--scan", scanPath}) })
	if code != 0 {
		t.Fatalf("baseline run exit = %d, want 0: %s %s", code, out, errOut)
	}
	mustContain(t, out, "agility 30", "baseline stdout")
	// Second run, same registry: the no-op print carries them too.
	code, out, _ = capture(t, func() int { return runWatch([]string{"--scan", scanPath}) })
	if code != 0 {
		t.Fatalf("no-op run exit = %d, want 0", code)
	}
	mustContain(t, out, "agility 30", "no-op stdout")
	// Registry with SHA-512's swap_cost config -> code: agility
	// drops 30 -> 28, below the advisory threshold — no alert,
	// but the move is printed.
	regYAML := loadEmbeddedYAML(t)
	lines := strings.Split(regYAML, "\n")
	for i, ln := range lines {
		if ln == "  - id: SHA-512" {
			for j := i; j < i+15 && j < len(lines); j++ {
				if strings.HasPrefix(strings.TrimSpace(lines[j]), "swap_cost:") {
					lines[j] = strings.Replace(lines[j], "config", "code", 1)
					break
				}
			}
			break
		}
	}
	regFile := filepath.Join(dir, "registry.yaml")
	writeFile(t, regFile, strings.Join(lines, "\n"))
	code, out, _ = capture(t, func() int { return runWatch([]string{"--scan", scanPath, "--registry", regFile}) })
	if code != 0 {
		t.Fatalf("sub-threshold run exit = %d, want 0 (no alert)", code)
	}
	mustContain(t, out, "agility 30 -> 28", "sub-threshold stdout")
}

func TestWatchForgedLastRegistryRefused(t *testing.T) {
	// Judge r3 M1 end to end: establish a baseline under the
	// 2.0.1 store, install the downgraded 2.0.2 feed, then
	// overwrite last-registry.yaml with the NEW (2.0.2) registry
	// bytes before the watch run. The diff against the forged
	// copy is empty, so without the binding the ML-KEM-768
	// downgrade never alerts. Watch must refuse loudly — the
	// recorded registry does not match the feed hash recorded in
	// watch-state.json — never exit 0 with "no alerts", and the
	// state must not advance. Restoring the true 2.0.1 copy
	// recovers the run: the alert is then raised, proving the
	// refusal does not brick the state.
	isolateHome(t)
	scan, dir := seedWatchScan(t)
	// Baseline under the 2.0.1 store.
	yaml1 := loadEmbeddedYAML(t)
	store1, pub1, _ := writeStore(t, yaml1)
	key1 := writeKeyFile(t, pub1)
	code, _, errOut := capture(t, func() int { return runWatch([]string{"--scan", scan, "--store", store1, "--verify-key", key1}) })
	if code != 0 {
		t.Fatalf("baseline run exit = %d, want 0: %s", code, errOut)
	}
	st := readWatchState(t, dir)
	if st.RegistryVersion != "2.0.1" {
		t.Fatalf("baseline state version = %q, want 2.0.1", st.RegistryVersion)
	}
	// Install the downgraded 2.0.2 feed, then forge the recorded
	// registry: overwrite last-registry.yaml with the 2.0.2 bytes.
	yaml2 := bumpVersion(loadEmbeddedYAML(t), "2.0.2")
	yaml2 = downgradeEntry(t, yaml2, "ML-KEM-768", "watch", "medium")
	store2, pub2, _ := writeStore(t, yaml2)
	key2 := writeKeyFile(t, pub2)
	forged, err := os.ReadFile(filepath.Join(store2, "registry.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(dir, "last-registry.yaml"), string(forged))
	code, _, errOut = capture(t, func() int { return runWatch([]string{"--scan", scan, "--store", store2, "--verify-key", key2}) })
	if code != 1 {
		t.Fatalf("forged last-registry run exit = %d, want 1 (refusal)", code)
	}
	mustContain(t, errOut, "does not match the feed hash", "forged last-registry stderr")
	st = readWatchState(t, dir)
	if st.RegistryVersion != "2.0.1" {
		t.Errorf("state advanced across the refused run: %q, want 2.0.1", st.RegistryVersion)
	}
	// Recovery: restore the true 2.0.1 copy; the run alerts.
	writeFile(t, filepath.Join(dir, "last-registry.yaml"), yaml1)
	code, _, errOut = capture(t, func() int { return runWatch([]string{"--scan", scan, "--store", store2, "--verify-key", key2}) })
	if code != 1 {
		t.Fatalf("recovery run exit = %d, want 1 (alert): %s", code, errOut)
	}
	af := readAlerts(t, dir)
	if len(af.Alerts) == 0 {
		t.Error("recovery run raised no alert")
	}
}

func TestWatchEmptiedStoreFallbackRefused(t *testing.T) {
	// Judge r3 M2 end to end: alert on 2.0.2, then empty the
	// store — delete registry.yaml + feed-state.json, leaving
	// only the .sig — or delete the whole store directory. The
	// next run must refuse loudly (the embedded registry 2.0.1
	// is older than the version watch last applied), never exit 0
	// with "no alerts" under the rolled-back registry, and the
	// alert record and the state anchor must survive.
	//
	// m1 (judge r8) splits the two variants: a store reduced
	// to only its .sig is a damaged store, refused at the store
	// load ("no registry installed") before any fallback; only
	// a genuinely absent store falls through to embedded and
	// refuses on the older-version check. Both are exit 1.
	for _, variant := range []string{"files", "dir"} {
		isolateHome(t)
		scan, dir := seedWatchScan(t)
		yaml2 := bumpVersion(loadEmbeddedYAML(t), "2.0.2")
		yaml2 = downgradeEntry(t, yaml2, "ML-KEM-768", "watch", "medium")
		store, pub, _ := writeStore(t, yaml2)
		keyFile := writeKeyFile(t, pub)
		code, _, errOut := capture(t, func() int { return runWatch([]string{"--scan", scan, "--store", store, "--verify-key", keyFile}) })
		if code != 1 {
			t.Fatalf("[%s] 2.0.2 run exit = %d, want 1 (alert): %s", variant, code, errOut)
		}
		before := readAlerts(t, dir)
		if len(before.Alerts) == 0 {
			t.Fatalf("[%s] no alerts recorded for 2.0.2", variant)
		}
		// Empty the store.
		if variant == "files" {
			if err := os.Remove(filepath.Join(store, "registry.yaml")); err != nil {
				t.Fatal(err)
			}
			if err := os.Remove(filepath.Join(store, "feed-state.json")); err != nil {
				t.Fatal(err)
			}
		} else {
			if err := os.RemoveAll(store); err != nil {
				t.Fatal(err)
			}
		}
		code, _, errOut = capture(t, func() int { return runWatch([]string{"--scan", scan, "--store", store, "--verify-key", keyFile}) })
		if code != 1 {
			t.Fatalf("[%s] emptied-store run exit = %d, want 1 (refusal)", variant, code)
		}
		if variant == "files" {
			// m1 (judge r8): lone .sig is a damaged store.
			mustContain(t, errOut, "no registry installed", "emptied-store stderr")
		} else {
			mustContain(t, errOut, "older than the registry version watch last applied", "emptied-store stderr")
		}
		after := readAlerts(t, dir)
		if len(after.Alerts) != len(before.Alerts) {
			t.Errorf("[%s] alerts.json changed across the refused run: %d -> %d", variant, len(before.Alerts), len(after.Alerts))
		}
		st := readWatchState(t, dir)
		if st.RegistryVersion != "2.0.2" {
			t.Errorf("[%s] state regressed across the refused run: %q, want 2.0.2", variant, st.RegistryVersion)
		}
	}
}

// --- judge r4 round 5 regression tests ---
//
// The r3 fix bound two unauthenticated values to each other
// (last-registry.yaml against feed_hash in watch-state.json), so a
// consistent forgery of both silenced the alert. These tests pin
// the r4 general fix: every trust decision terminates in the
// signed feed chain.

func TestWatchConsistentForgeryRefused(t *testing.T) {
	// M1 (judge r4, diff path): forging last-registry.yaml (2.0.2
	// bytes) AND feed_hash (the semantic hash of 2.0.2) must not
	// silence the alert. The recorded registry must be bound to
	// the SIGNED feed chain: the 2.0.2 feed's manifest names
	// 2.0.1 as its predecessor with previous_hash = SHA-256 of
	// the true 2.0.1 feed bytes, and neither forgery variant
	// satisfies it. Variant "bytes" is the judge's repro (2.0.2
	// bytes as-is); variant "hybrid" is the smarter forgery
	// (2.0.2 entries with both version lines rewritten to
	// 2.0.1, so the version-agreement check passes — only the
	// PreviousHash binding catches it). Restoring the true 2.0.1
	// copy recovers with the alert.
	isolateHome(t)
	scan, dir := seedWatchScan(t)
	yaml201 := loadEmbeddedYAML(t)
	yaml202 := bumpVersion(yaml201, "2.0.2")
	yaml202 = downgradeEntry(t, yaml202, "ML-KEM-768", "watch", "medium")
	yaml202 = withFeedManifest(t, yaml202, "2.0.2", "2026-12-03", "2.0.1", sha256HexOf(yaml201))
	store201, pub201, _ := writeStore(t, yaml201)
	store202, pub202, _ := writeStore(t, yaml202)
	key201 := writeKeyFile(t, pub201)
	key202 := writeKeyFile(t, pub202)
	code, _, errOut := capture(t, func() int { return runWatch([]string{"--scan", scan, "--store", store201, "--verify-key", key201}) })
	if code != 0 {
		t.Fatalf("baseline exit = %d, want 0: %s", code, errOut)
	}
	hybrid := strings.ReplaceAll(yaml202, `version: "2.0.2"`, `version: "2.0.1"`)
	for _, tc := range []struct {
		name       string
		forgedYAML string
		wantSub    string
	}{
		{"bytes", yaml202, "records version \"2.0.2\" but watch-state.json records \"2.0.1\""},
		{"hybrid", hybrid, "does not match the signed feed chain"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			writeFile(t, filepath.Join(dir, "last-registry.yaml"), tc.forgedYAML)
			rewriteWatchState(t, dir, func(st *watch.WatchState) {
				st.FeedHash = feedHashOf(t, tc.forgedYAML)
			})
			code, out, errOut := capture(t, func() int { return runWatch([]string{"--scan", scan, "--store", store202, "--verify-key", key202}) })
			if code != 1 {
				t.Fatalf("forged run exit = %d, want 1 (refusal): %s", code, errOut)
			}
			mustContain(t, errOut, tc.wantSub, "forged-run stderr")
			if strings.Contains(out, "status-change") {
				t.Errorf("forged run raised the alert on stdout: %s", out)
			}
			st := readWatchState(t, dir)
			if st.RegistryVersion != "2.0.1" {
				t.Errorf("state advanced across the refused run: %q, want 2.0.1", st.RegistryVersion)
			}
			// Restore the true recorded registry: the alert is raised.
			writeFile(t, filepath.Join(dir, "last-registry.yaml"), yaml201)
			rewriteWatchState(t, dir, func(st *watch.WatchState) {
				st.FeedHash = feedHashOf(t, yaml201)
			})
			code, out, errOut = capture(t, func() int { return runWatch([]string{"--scan", scan, "--store", store202, "--verify-key", key202}) })
			if code != 1 {
				t.Fatalf("restored run exit = %d, want 1 (alert): %s", code, errOut)
			}
			mustContain(t, out, "status-change", "restored-run stdout")
			af := readAlerts(t, dir)
			if len(af.Alerts) != 1 || af.Alerts[0].Type != watch.AlertStatusChange {
				t.Fatalf("alerts.json after restore = %+v, want 1 status-change alert", af.Alerts)
			}
			// Reset to the forged state for the next variant: the
			// restored run advanced the state to 2.0.2, so
			// re-run the baseline to re-establish 2.0.1.
			if tc.name == "bytes" {
				_ = os.Remove(filepath.Join(dir, "watch-state.json"))
				_ = os.Remove(filepath.Join(dir, "alerts.json"))
				_ = os.Remove(filepath.Join(dir, "alerts.md"))
				_ = os.Remove(filepath.Join(dir, "last-registry.yaml"))
				code, _, errOut = capture(t, func() int { return runWatch([]string{"--scan", scan, "--store", store201, "--verify-key", key201}) })
				if code != 0 {
					t.Fatalf("re-baseline exit = %d, want 0: %s", code, errOut)
				}
			}
		})
	}
}

func TestWatchForgedStateVersionReAlerts(t *testing.T) {
	// M1 (judge r4, no-op path): forging the state's version to
	// 2.0.2 (with the matching feed_hash and the 2.0.2 recorded
	// registry) must not silence the alert. The recorded
	// transition is re-derived from signed material — the
	// embedded registry is the registry the scan was scored
	// under — and the alert it warranted is re-raised.
	isolateHome(t)
	scan, dir := seedWatchScan(t)
	yaml201 := loadEmbeddedYAML(t)
	yaml202 := bumpVersion(yaml201, "2.0.2")
	yaml202 = downgradeEntry(t, yaml202, "ML-KEM-768", "watch", "medium")
	yaml202 = withFeedManifest(t, yaml202, "2.0.2", "2026-12-03", "2.0.1", sha256HexOf(yaml201))
	store201, pub201, _ := writeStore(t, yaml201)
	store202, pub202, _ := writeStore(t, yaml202)
	key201 := writeKeyFile(t, pub201)
	key202 := writeKeyFile(t, pub202)
	code, _, errOut := capture(t, func() int { return runWatch([]string{"--scan", scan, "--store", store201, "--verify-key", key201}) })
	if code != 0 {
		t.Fatalf("baseline exit = %d, want 0: %s", code, errOut)
	}
	writeFile(t, filepath.Join(dir, "last-registry.yaml"), yaml202)
	rewriteWatchState(t, dir, func(st *watch.WatchState) {
		st.RegistryVersion = "2.0.2"
		st.FeedHash = feedHashOf(t, yaml202)
		st.AlertHistory = []watch.AlertHistoryEntry{}
	})
	code, out, errOut := capture(t, func() int { return runWatch([]string{"--scan", scan, "--store", store202, "--verify-key", key202}) })
	if code != 1 {
		t.Fatalf("forged-state run exit = %d, want 1 (re-raised alert): %s", code, errOut)
	}
	mustContain(t, out, "status-change", "forged-state stdout")
	mustContain(t, errOut, "was never raised", "forged-state stderr")
	af := readAlerts(t, dir)
	if len(af.Alerts) != 1 || af.Alerts[0].Type != watch.AlertStatusChange {
		t.Fatalf("alerts.json = %+v, want 1 status-change alert", af.Alerts)
	}
	st := readWatchState(t, dir)
	if len(st.AlertHistory) != 1 {
		t.Fatalf("history = %d entries, want 1 (the re-raised alert)", len(st.AlertHistory))
	}
	if st.AlertHistory[0].AlertType != watch.AlertStatusChange {
		t.Errorf("history type = %q, want status-change", st.AlertHistory[0].AlertType)
	}
}

func TestWatchForgedHistoryDoesNotSuppress(t *testing.T) {
	// M2 (judge r4): a forged alert_history entry for the 2.0.2
	// status-change must not suppress the real alert. An alert
	// counts as raised only when it is in BOTH the history and
	// alerts.json; a history-only entry is re-raised with a loud
	// warning, and the history is not duplicated.
	isolateHome(t)
	scan, dir := seedWatchScan(t)
	yaml := bumpVersion(loadEmbeddedYAML(t), "2.0.2")
	yaml = downgradeEntry(t, yaml, "ML-KEM-768", "watch", "medium")
	store, pub, _ := writeStore(t, yaml)
	keyFile := writeKeyFile(t, pub)
	store201, pub201, _ := writeStore(t, loadEmbeddedYAML(t))
	key201 := writeKeyFile(t, pub201)
	code, _, errOut := capture(t, func() int { return runWatch([]string{"--scan", scan, "--store", store201, "--verify-key", key201}) })
	if code != 0 {
		t.Fatalf("baseline exit = %d, want 0: %s", code, errOut)
	}
	rewriteWatchState(t, dir, func(st *watch.WatchState) {
		st.AlertHistory = []watch.AlertHistoryEntry{{
			Date:               "2026-12-03",
			RegistryVersion:    "2.0.2",
			AlertType:          watch.AlertStatusChange,
			AffectedAlgorithms: []string{"ML-KEM-768"},
			ScoreDelta:         0,
		}}
	})
	code, out, errOut := capture(t, func() int { return runWatch([]string{"--scan", scan, "--store", store, "--verify-key", keyFile}) })
	if code != 1 {
		t.Fatalf("forged-history run exit = %d, want 1 (re-raised alert): %s", code, errOut)
	}
	mustContain(t, out, "status-change", "forged-history stdout")
	mustContain(t, errOut, "WARNING", "forged-history stderr")
	mustContain(t, errOut, "alerts.json does not hold it", "forged-history stderr")
	af := readAlerts(t, dir)
	if len(af.Alerts) != 1 || af.Alerts[0].Type != watch.AlertStatusChange {
		t.Fatalf("alerts.json = %+v, want 1 status-change alert", af.Alerts)
	}
	st := readWatchState(t, dir)
	if len(st.AlertHistory) != 1 {
		t.Fatalf("history = %d entries, want 1 (no duplicate)", len(st.AlertHistory))
	}
}

func TestWatchTruncatedAlertsReAlerts(t *testing.T) {
	// m1 (judge r4): alerts.json truncated to a valid empty set
	// must not erase the alert. The history still records it,
	// the artifact does not hold it, so the recorded transition
	// is re-derived and the alert is re-raised (fail-closed),
	// and alerts.json is restored.
	isolateHome(t)
	scan, dir := seedWatchScan(t)
	yaml := bumpVersion(loadEmbeddedYAML(t), "2.0.2")
	yaml = downgradeEntry(t, yaml, "ML-KEM-768", "watch", "medium")
	store, pub, _ := writeStore(t, yaml)
	keyFile := writeKeyFile(t, pub)
	code, _, errOut := capture(t, func() int { return runWatch([]string{"--scan", scan, "--store", store, "--verify-key", keyFile}) })
	if code != 1 {
		t.Fatalf("first run exit = %d, want 1 (alert): %s", code, errOut)
	}
	writeFile(t, filepath.Join(dir, "alerts.json"), `{"registry_version": "2.0.2", "feed_date": "2026-12-03", "alerts": []}`)
	code, out, errOut := capture(t, func() int { return runWatch([]string{"--scan", scan, "--store", store, "--verify-key", keyFile}) })
	if code != 1 {
		t.Fatalf("truncated run exit = %d, want 1 (re-raised alert): %s", code, errOut)
	}
	mustContain(t, out, "status-change", "truncated-run stdout")
	mustContain(t, errOut, "WARNING", "truncated-run stderr")
	af := readAlerts(t, dir)
	if len(af.Alerts) != 1 || af.Alerts[0].Type != watch.AlertStatusChange {
		t.Fatalf("alerts.json after re-raise = %+v, want 1 status-change alert", af.Alerts)
	}
}

func TestWatchClearedFeedErrorWarns(t *testing.T) {
	// m2 (judge r4): clearing feed-state.json's last_error must
	// not suppress the feed-verification-failed alert. While the
	// alert stands in alerts.json the run warns loudly about the
	// cleared record and exits 0 (nothing new to raise); once
	// alerts.json is truncated too, the alert is re-raised from
	// the history record (the store's error text is gone, so the
	// alert cites the record itself).
	isolateHome(t)
	scan, dir := seedWatchScan(t)
	yaml := bumpVersion(loadEmbeddedYAML(t), "2.0.2")
	yaml = downgradeEntry(t, yaml, "ML-KEM-768", "watch", "medium")
	store, pub, priv := writeStore(t, yaml)
	keyFile := writeKeyFile(t, pub)
	// Record a verification failure the honest way: attempt to
	// install a tampered feed — the failure is recorded in
	// LastError while the good 2.0.2 registry stays installed.
	// The first watch run then raises BOTH alerts in one set
	// (weakening + feed error).
	badFeed := append([]byte(nil), []byte(yaml)...)
	badFeed[len(badFeed)-2] ^= 0x01
	badPath := filepath.Join(dir, "bad.yaml")
	badSigPath := badPath + ".sig"
	writeFile(t, badPath, string(badFeed))
	writeFile(t, badSigPath, base64.StdEncoding.EncodeToString(ed25519.Sign(priv, []byte(yaml)))+"\n")
	if _, err := registry.InstallFeed(badPath, badSigPath, store, pub, false, nil); err == nil || !strings.Contains(err.Error(), "check 1") {
		t.Fatalf("tampered install = %v, want a check 1 error", err)
	}
	code, out, errOut := capture(t, func() int { return runWatch([]string{"--scan", scan, "--store", store, "--verify-key", keyFile}) })
	if code != 1 {
		t.Fatalf("first run exit = %d, want 1 (alerts): %s %s", code, out, errOut)
	}
	mustContain(t, out, "feed-verification-failed", "first-run stdout")
	af := readAlerts(t, dir)
	if len(af.Alerts) != 2 {
		t.Fatalf("alerts.json = %d alerts, want 2 (weakening + feed error)", len(af.Alerts))
	}
	// Clear the store's failure record.
	rewriteStoreState(t, store, func(fs *registry.FeedState) { fs.LastError = "" })
	code, out, errOut = capture(t, func() int { return runWatch([]string{"--scan", scan, "--store", store, "--verify-key", keyFile}) })
	if code != 0 {
		t.Fatalf("cleared-record run exit = %d, want 0: %s", code, errOut)
	}
	mustContain(t, errOut, "WARNING", "cleared-record stderr")
	mustContain(t, errOut, "was cleared without a version advance", "cleared-record stderr")
	af = readAlerts(t, dir)
	if len(af.Alerts) != 2 {
		t.Fatalf("alerts.json after cleared-record run = %d alerts, want 2 (preserved)", len(af.Alerts))
	}
	st := readWatchState(t, dir)
	if st.LastFeedError != "" {
		t.Errorf("state LastFeedError = %q, want \"\" (clearing absorbed)", st.LastFeedError)
	}
	// Also truncate alerts.json: the feed-error alert is re-raised
	// from the history record, alongside the weakening alert.
	writeFile(t, filepath.Join(dir, "alerts.json"), `{"registry_version": "2.0.2", "feed_date": "2026-12-03", "alerts": []}`)
	code, out, errOut = capture(t, func() int { return runWatch([]string{"--scan", scan, "--store", store, "--verify-key", keyFile}) })
	if code != 1 {
		t.Fatalf("cleared+truncated run exit = %d, want 1 (re-raised alerts): %s", code, errOut)
	}
	mustContain(t, out, "feed-verification-failed", "cleared+truncated stdout")
	mustContain(t, out, "status-change", "cleared+truncated stdout")
	af = readAlerts(t, dir)
	if len(af.Alerts) != 2 {
		t.Fatalf("alerts.json after re-raise = %d alerts, want 2", len(af.Alerts))
	}
	for _, a := range af.Alerts {
		if a.Type == watch.AlertFeedVerificationFail && !strings.Contains(a.Source, "recorded in watch-state.json") {
			t.Errorf("re-raised feed-error source = %q, want it to cite the history record", a.Source)
		}
	}
}

func TestWatchRegistryRecordedStateCrossChecked(t *testing.T) {
	// B1 (review r6, scenario B6): a state recorded via explicit
	// --registry must not be the sole basis for "no alerts" when
	// the active registry comes from the signed store. Forging
	// last-registry.yaml (2.0.2 algorithms, version edited back
	// to 2.0.1, feed: stripped) AND feed_hash makes the main diff
	// empty while a real weakening is current — the state version
	// equals the scan's, so the version-claim backstop never
	// fires. The cross-check re-derives the transition from the
	// embedded registry (the registry the scan was scored under)
	// and re-raises the alert it warranted.
	isolateHome(t)
	scan, dir := seedWatchScan(t)
	yaml201 := loadEmbeddedYAML(t)
	yaml202 := bumpVersion(yaml201, "2.0.2")
	yaml202 = downgradeEntry(t, yaml202, "ML-KEM-768", "watch", "medium")
	yaml202 = withFeedManifest(t, yaml202, "2.0.2", "2026-12-03", "2.0.1", sha256HexOf(yaml201))
	store202, pub202, _ := writeStore(t, yaml202)
	key202 := writeKeyFile(t, pub202)

	// Baseline via explicit --registry (2.0.1, plain file): the
	// state records source "registry".
	reg201Path := filepath.Join(dir, "reg-2.0.1.yaml")
	writeFile(t, reg201Path, yaml201)
	code, _, errOut := capture(t, func() int { return runWatch([]string{"--scan", scan, "--registry", reg201Path}) })
	if code != 0 {
		t.Fatalf("baseline exit = %d, want 0: %s", code, errOut)
	}
	st := readWatchState(t, dir)
	if st.RegistrySource != "registry" {
		t.Fatalf("baseline source = %q, want \"registry\"", st.RegistrySource)
	}

	// Forge the recorded registry: 2.0.2 algorithms, version
	// edited back to 2.0.1, no feed block — plus the matching
	// forged feed_hash.
	forged := bumpVersion(yaml201, "2.0.2")
	forged = downgradeEntry(t, forged, "ML-KEM-768", "watch", "medium")
	forged = strings.Replace(forged, `version: "2.0.2"`, `version: "2.0.1"`, 1)
	writeFile(t, filepath.Join(dir, "last-registry.yaml"), forged)
	rewriteWatchState(t, dir, func(st *watch.WatchState) {
		st.FeedHash = feedHashOf(t, forged)
	})
	code, out, errOut := capture(t, func() int { return runWatch([]string{"--scan", scan, "--store", store202, "--verify-key", key202}) })
	if code != 1 {
		t.Fatalf("forged run exit = %d, want 1 (re-raised alert): %s", code, errOut)
	}
	mustContain(t, out, "status-change", "forged-run stdout")
	mustContain(t, errOut, "was never raised", "forged-run stderr")
	// m2: the re-raised alert prints its real description, not
	// an empty one — the main diff is empty, so the description
	// comes from the alert itself.
	mustContain(t, out, "status approved -> watch", "forged-run stdout")
	mustContain(t, out, "confidence high -> medium", "forged-run stdout")
	af := readAlerts(t, dir)
	if len(af.Alerts) != 1 || af.Alerts[0].Type != watch.AlertStatusChange {
		t.Fatalf("alerts.json = %+v, want 1 status-change alert", af.Alerts)
	}
	st = readWatchState(t, dir)
	if st.RegistryVersion != "2.0.2" || st.RegistrySource != "store" {
		t.Errorf("state = %q/%q, want 2.0.2/store", st.RegistryVersion, st.RegistrySource)
	}
}

func TestWatchPartialTransitionWarns(t *testing.T) {
	// B2 (review r6, scenario B8) + P1 (judge r5): a
	// downgrade-then-revert feed history must not be laundered by
	// a clean suffix. The scan is at 2.0.0, the feed went 2.0.0 ->
	// 2.0.1d (ML-KEM-768 downgraded) -> 2.0.2c (restored), and the
	// state is forged to claim 2.0.2 with the real 2.0.2c bytes.
	// The suffix check (embedded 2.0.1 -> 2.0.2c) is clean, but
	// the prefix (2.0.0 -> 2.0.1) was never checked from signed
	// material: the run must warn loudly naming the unchecked
	// span, and must raise a first-class verification-gap alert
	// (exit 1, alerts.json) — not exit 0 with a scoped "no
	// alerts", which the warning alone could not distinguish
	// from the honest flow. The control proves the downgrade is
	// real: the honest 2.0.0 -> 2.0.1d step alerts.
	isolateHome(t)
	scan, _ := seedWatchScanAtVersion(t, "2.0.0")

	yaml200 := bumpVersion(loadEmbeddedYAML(t), "2.0.0")
	yaml201d := downgradeEntry(t, bumpVersion(loadEmbeddedYAML(t), "2.0.1"), "ML-KEM-768", "watch", "medium")
	yaml201d = withFeedManifest(t, yaml201d, "2.0.1", "2026-12-03", "2.0.0", sha256HexOf(yaml200))
	yaml202c := bumpVersion(loadEmbeddedYAML(t), "2.0.2")
	yaml202c = withFeedManifest(t, yaml202c, "2.0.2", "2026-12-03", "2.0.1", sha256HexOf(yaml201d))

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	store := t.TempDir()
	keyFile := writeKeyFile(t, pub)

	// Control: baseline under 2.0.0, then the honest 2.0.0 ->
	// 2.0.1d step alerts (exit 1, status-change).
	installFeed(t, store, pub, priv, yaml200)
	code, _, errOut := capture(t, func() int { return runWatch([]string{"--scan", scan, "--store", store, "--verify-key", keyFile}) })
	if code != 0 {
		t.Fatalf("control baseline exit = %d, want 0: %s", code, errOut)
	}
	installFeed(t, store, pub, priv, yaml201d)
	code, out, errOut := capture(t, func() int { return runWatch([]string{"--scan", scan, "--store", store, "--verify-key", keyFile}) })
	if code != 1 {
		t.Fatalf("control downgrade exit = %d, want 1 (alert): %s", code, errOut)
	}
	mustContain(t, out, "status-change", "control stdout")

	// Repro: install the restored 2.0.2c feed, and forge a state
	// claiming 2.0.2 (real 2.0.2c bytes, matching feed_hash,
	// empty history) in a separate state dir.
	installFeed(t, store, pub, priv, yaml202c)
	forgedDir := t.TempDir()
	writeFile(t, filepath.Join(forgedDir, "last-registry.yaml"), yaml202c)
	forgedState := watch.WatchState{
		RegistryVersion: "2.0.2",
		RegistrySource:  "store",
		FeedHash:        feedHashOf(t, yaml202c),
		AgilityTotal:    40,
		AlertHistory:    []watch.AlertHistoryEntry{},
	}
	outBytes, err := json.MarshalIndent(forgedState, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(forgedDir, "watch-state.json"), string(outBytes))
	code, out, errOut = capture(t, func() int {
		return runWatch([]string{"--scan", scan, "--store", store, "--verify-key", keyFile, "--state", forgedDir})
	})
	if code != 1 {
		t.Fatalf("forged-state run exit = %d, want 1 (verification-gap alert): %s", code, errOut)
	}
	// The loud warning names the unchecked prefix step.
	mustContain(t, errOut, "only partially verified", "forged-state stderr")
	mustContain(t, errOut, "2.0.0 -> 2.0.1", "forged-state stderr")
	// The gap alert is a first-class alert: exit 1, alerts.json,
	// and stdout — stating that nothing is on record for the
	// unchecked step (the forged case: the weakening was never
	// raised).
	mustContain(t, out, "verification-gap", "forged-state stdout")
	mustContain(t, out, "0 alert(s) currently on record", "forged-state stdout")
	mustContain(t, out, "1 alert(s)", "forged-state stdout")
	// The verified-suffix verdict is still reported alongside
	// the gap alert — the suffix was clean — but never as a bare
	// "no alerts" for the whole transition.
	mustContain(t, out, "no alerts in the verified step 2.0.1 -> 2.0.2", "forged-state stdout")
	if strings.Contains(out, ": no alerts;") {
		t.Errorf("forged-state stdout reports a bare \"no alerts\": %s", out)
	}
	af := readAlerts(t, forgedDir)
	if len(af.Alerts) != 1 || af.Alerts[0].Type != watch.AlertVerificationGap {
		t.Fatalf("alerts.json = %+v, want 1 verification-gap alert", af.Alerts)
	}
	// The gap alert is persistent: a second run repeats it
	// (exit 1) instead of settling to exit 0.
	code, out, _ = capture(t, func() int {
		return runWatch([]string{"--scan", scan, "--store", store, "--verify-key", keyFile, "--state", forgedDir})
	})
	if code != 1 {
		t.Fatalf("second forged-state run exit = %d, want 1 (gap alert repeats): %s", code, out)
	}
	mustContain(t, out, "verification-gap", "second forged-state stdout")
	st := readWatchState(t, forgedDir)
	if st.RegistryVersion != "2.0.2" {
		t.Errorf("forged state version = %q, want 2.0.2", st.RegistryVersion)
	}
	if len(st.AlertHistory) != 1 || st.AlertHistory[0].AlertType != watch.AlertVerificationGap {
		t.Errorf("forged state history = %+v, want 1 verification-gap entry (no duplicates)", st.AlertHistory)
	}
}

func TestWatchVerificationGapAlert(t *testing.T) {
	// P1 (judge r5): the judge's exact repro — a scan scored
	// under 2.0.0 (HQC-256 approved/high), a forged state at
	// 2.0.1 built from a scratch baseline run using public
	// inputs (real 2.0.1 bytes, correct feed_hash, empty
	// history), and a legitimately signed 2.0.2c feed (content
	// = embedded 2.0.1, HQC-256 watch/medium). Before the fix
	// this exited 0 with an empty alerts.json and a warning
	// byte-identical to the honest flow; after the fix it must
	// exit 1 with a persistent verification-gap alert in
	// alerts.json, stating that 0 alerts are on record for the
	// unchecked step. The honest counterpart proves the alert
	// discriminates: the same weakening, already raised by an
	// earlier watch run at 2.0.1, produces a gap alert stating
	// "1 alert(s) currently on record" and naming it.
	isolateHome(t)

	yaml201 := bumpVersion(loadEmbeddedYAML(t), "2.0.1")
	yaml202c := bumpVersion(loadEmbeddedYAML(t), "2.0.2")
	yaml202c = withFeedManifest(t, yaml202c, "2.0.2", "2026-12-03", "2.0.1", sha256HexOf(yaml201))

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	keyFile := writeKeyFile(t, pub)

	// --- Judge's repro: forged state at 2.0.1 ---
	// Scratch baseline under 2.0.1 (the scan starts at 2.0.1,
	// the version the baseline records), then copy the state
	// it wrote — real 2.0.1 bytes, correct feed_hash, empty
	// history — into the forged dir.
	scan, _ := seedWatchScan(t)
	scratchStore := t.TempDir()
	installFeed(t, scratchStore, pub, priv, yaml201)
	scratchDir := t.TempDir()
	code, _, errOut := capture(t, func() int {
		return runWatch([]string{"--scan", scan, "--store", scratchStore, "--verify-key", keyFile, "--state", scratchDir})
	})
	if code != 0 {
		t.Fatalf("scratch baseline exit = %d, want 0: %s", code, errOut)
	}
	scratchState := readWatchState(t, scratchDir)
	if len(scratchState.AlertHistory) != 0 {
		t.Fatalf("scratch baseline history = %+v, want empty", scratchState.AlertHistory)
	}
	forgedDir := t.TempDir()
	for _, name := range []string{"watch-state.json", "last-registry.yaml"} {
		raw, rerr := os.ReadFile(filepath.Join(scratchDir, name))
		if rerr != nil {
			t.Fatal(rerr)
		}
		writeFile(t, filepath.Join(forgedDir, name), string(raw))
	}
	// Re-score the scan under 2.0.0 (simulated older scan).
	raw, rerr := os.ReadFile(scan)
	if rerr != nil {
		t.Fatal(rerr)
	}
	writeFile(t, scan, strings.Replace(string(raw), `"registry_version": "2.0.1"`, `"registry_version": "2.0.0"`, 1))

	mainStore := t.TempDir()
	installFeed(t, mainStore, pub, priv, yaml202c)
	code, out, errOut := capture(t, func() int {
		return runWatch([]string{"--scan", scan, "--store", mainStore, "--verify-key", keyFile, "--state", forgedDir})
	})
	if code != 1 {
		t.Fatalf("judge repro exit = %d, want 1 (verification-gap alert): %s", code, errOut)
	}
	mustContain(t, errOut, "only partially verified", "judge repro stderr")
	mustContain(t, errOut, "2.0.0 -> 2.0.1", "judge repro stderr")
	mustContain(t, out, "verification-gap", "judge repro stdout")
	mustContain(t, out, "0 alert(s) currently on record", "judge repro stdout")
	mustContain(t, out, "not currently recorded in the alert artifact", "judge repro stdout")
	af := readAlerts(t, forgedDir)
	if len(af.Alerts) != 1 || af.Alerts[0].Type != watch.AlertVerificationGap {
		t.Fatalf("judge repro alerts.json = %+v, want exactly 1 verification-gap alert", af.Alerts)
	}
	if af.Alerts[0].Severity != watch.SeverityAction {
		t.Errorf("gap alert severity = %q, want Action", af.Alerts[0].Severity)
	}
	// The distinguishing text is persisted in the artifact, not
	// only on stdout: a reader of alerts.json alone must be able
	// to tell the forged case (nothing on record) from the
	// honest case (the weakening was already raised).
	if !strings.Contains(af.Alerts[0].Detail, "0 alert(s) currently on record") {
		t.Errorf("judge repro alerts.json detail = %q, want it to state 0 alert(s) currently on record", af.Alerts[0].Detail)
	}
	// Persistent: a second run repeats the gap alert.
	code, out, _ = capture(t, func() int {
		return runWatch([]string{"--scan", scan, "--store", mainStore, "--verify-key", keyFile, "--state", forgedDir})
	})
	if code != 1 {
		t.Fatalf("second judge repro exit = %d, want 1 (gap alert repeats): %s", code, out)
	}
	mustContain(t, out, "verification-gap", "second judge repro stdout")
	// P5 (judge r8): the second forged run must STILL say 0
	// alert(s) on record — the history now holds the gap entry
	// itself (recorded at the active version), and the on-record
	// lookup must not name the gap alert as the weakening it
	// is supposed to be discriminating about. (A range lookup
	// without the verification-gap exclusion would fail this.)
	af = readAlerts(t, forgedDir)
	if len(af.Alerts) != 1 || af.Alerts[0].Type != watch.AlertVerificationGap {
		t.Fatalf("second judge repro alerts.json = %+v, want exactly 1 verification-gap alert", af.Alerts)
	}
	if !strings.Contains(af.Alerts[0].Detail, "0 alert(s) currently on record") {
		t.Errorf("second judge repro alerts.json detail = %q, want it to still state 0 alert(s) currently on record", af.Alerts[0].Detail)
	}

	// --- Honest counterpart: the weakening was already raised ---
	// Baseline under 2.0.0, watch at 2.0.1d (ML-KEM-768
	// downgraded — alerts), then watch at 2.0.2c (restored —
	// the suffix is clean, but the 2.0.0 -> 2.0.1 prefix was
	// never checked from signed material). The gap alert must
	// say the step's alert is on record, naming it.
	yaml200 := bumpVersion(loadEmbeddedYAML(t), "2.0.0")
	yaml201d := downgradeEntry(t, bumpVersion(loadEmbeddedYAML(t), "2.0.1"), "ML-KEM-768", "watch", "medium")
	yaml201d = withFeedManifest(t, yaml201d, "2.0.1", "2026-12-03", "2.0.0", sha256HexOf(yaml200))
	yaml202c2 := bumpVersion(loadEmbeddedYAML(t), "2.0.2")
	yaml202c2 = withFeedManifest(t, yaml202c2, "2.0.2", "2026-12-03", "2.0.1", sha256HexOf(yaml201d))
	honestScan, _ := seedWatchScanAtVersion(t, "2.0.0")
	honestStore := t.TempDir()
	installFeed(t, honestStore, pub, priv, yaml200)
	code, _, errOut = capture(t, func() int {
		return runWatch([]string{"--scan", honestScan, "--store", honestStore, "--verify-key", keyFile})
	})
	if code != 0 {
		t.Fatalf("honest baseline exit = %d, want 0: %s", code, errOut)
	}
	installFeed(t, honestStore, pub, priv, yaml201d)
	code, out, errOut = capture(t, func() int {
		return runWatch([]string{"--scan", honestScan, "--store", honestStore, "--verify-key", keyFile})
	})
	if code != 1 {
		t.Fatalf("honest downgrade exit = %d, want 1 (alert): %s", code, errOut)
	}
	mustContain(t, out, "status-change", "honest downgrade stdout")
	installFeed(t, honestStore, pub, priv, yaml202c2)
	code, out, errOut = capture(t, func() int {
		return runWatch([]string{"--scan", honestScan, "--store", honestStore, "--verify-key", keyFile})
	})
	if code != 1 {
		t.Fatalf("honest restore exit = %d, want 1 (verification-gap alert): %s", code, errOut)
	}
	mustContain(t, out, "verification-gap", "honest restore stdout")
	mustContain(t, out, "1 alert(s) currently on record", "honest restore stdout")
	mustContain(t, out, "status-change ML-KEM-768", "honest restore stdout")
	mustContain(t, out, "was already raised", "honest restore stdout")
	mustContain(t, out, "no alerts in the verified step 2.0.1 -> 2.0.2", "honest restore stdout")
	af = readAlerts(t, filepath.Dir(honestScan))
	// m2 (judge r10): the ML-KEM alert was raised at 2.0.1 — inside
	// the unchecked span [2.0.0, 2.0.1] — so it stands in the
	// artifact while the gap stands, even though the weakening is
	// restored at 2.0.2 and the version strictly advanced. The
	// step it belongs to was never re-verified from signed
	// material, so the suffix re-derivation cannot re-decide it;
	// superseding it would make the gap text say it was never
	// raised from the next run on. It clears with the gap on
	// re-scan (the re-scan finds nothing live at 2.0.2). This is
	// the same shape as the judge's HQC repro, with the weakening
	// restored instead of still live — the preservation rule does
	// not distinguish, and must not: the step is unverified either
	// way. (The restore flow that must still supersede is the
	// r11/r12 one in TestWatchAlertsDoNotOscillate, where the
	// alert is recorded at 2.0.2 — outside the span.)
	if len(af.Alerts) != 2 || af.Alerts[0].Type != watch.AlertStatusChange || af.Alerts[1].Type != watch.AlertVerificationGap {
		t.Fatalf("honest restore alerts.json = %+v, want [status-change ML-KEM-768 @ 2.0.1, verification-gap @ 2.0.2]", af.Alerts)
	}
	// The artifact distinguishes the honest case from the
	// forged one (see the judge-repro assertions above): the
	// on-record statement is persisted in the detail.
	if !strings.Contains(af.Alerts[1].Detail, "1 alert(s) currently on record") || !strings.Contains(af.Alerts[1].Detail, "status-change ML-KEM-768") {
		t.Errorf("honest restore alerts.json detail = %q, want it to name the on-record status-change", af.Alerts[1].Detail)
	}
}

func TestWatchGapOnRecordRequiresCorroboration(t *testing.T) {
	// m1 (judge r9): the gap alert's "on record" lookup trusted
	// a history entry at face value — it is the one history
	// consumer that did not corroborate against signed material
	// or the artifact. A single forged history entry
	// (status-change HQC-256 at 2.0.2) in an otherwise honest
	// state made the gap alert claim the weakening "was already
	// raised" when it was never raised anywhere and no such
	// alert exists in alerts.json. After the fix the lookup
	// counts a history entry only if the named alert is also
	// present in alerts.json or in the run's own newAlerts, so
	// the forged run must truthfully say 0 on record. The
	// setup mirrors the judge repro in
	// TestWatchVerificationGapAlert, with the forged entry
	// added to the otherwise honest state.
	isolateHome(t)

	yaml201 := bumpVersion(loadEmbeddedYAML(t), "2.0.1")
	yaml202c := bumpVersion(loadEmbeddedYAML(t), "2.0.2")
	yaml202c = withFeedManifest(t, yaml202c, "2.0.2", "2026-12-03", "2.0.1", sha256HexOf(yaml201))

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	keyFile := writeKeyFile(t, pub)

	// Forged state at 2.0.1 from a scratch baseline (real
	// 2.0.1 bytes, correct feed_hash, empty history), as in
	// TestWatchVerificationGapAlert — then forge one history
	// entry claiming the HQC-256 weakening was already raised
	// at 2.0.2.
	scan, _ := seedWatchScan(t)
	scratchStore := t.TempDir()
	installFeed(t, scratchStore, pub, priv, yaml201)
	scratchDir := t.TempDir()
	code, _, errOut := capture(t, func() int {
		return runWatch([]string{"--scan", scan, "--store", scratchStore, "--verify-key", keyFile, "--state", scratchDir})
	})
	if code != 0 {
		t.Fatalf("scratch baseline exit = %d, want 0: %s", code, errOut)
	}
	forgedDir := t.TempDir()
	for _, name := range []string{"watch-state.json", "last-registry.yaml"} {
		raw, rerr := os.ReadFile(filepath.Join(scratchDir, name))
		if rerr != nil {
			t.Fatal(rerr)
		}
		writeFile(t, filepath.Join(forgedDir, name), string(raw))
	}
	forgedState := readWatchState(t, forgedDir)
	forgedState.AlertHistory = append(forgedState.AlertHistory, watch.AlertHistoryEntry{
		Date:               "2026-12-03",
		RegistryVersion:    "2.0.2",
		AlertType:          watch.AlertStatusChange,
		AffectedAlgorithms: []string{"HQC-256"},
	})
	forgedBytes, err := json.MarshalIndent(forgedState, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(forgedDir, "watch-state.json"), string(forgedBytes))
	// Re-score the scan under 2.0.0 (simulated older scan).
	raw, rerr := os.ReadFile(scan)
	if rerr != nil {
		t.Fatal(rerr)
	}
	writeFile(t, scan, strings.Replace(string(raw), `"registry_version": "2.0.1"`, `"registry_version": "2.0.0"`, 1))

	mainStore := t.TempDir()
	installFeed(t, mainStore, pub, priv, yaml202c)
	code, out, errOut := capture(t, func() int {
		return runWatch([]string{"--scan", scan, "--store", mainStore, "--verify-key", keyFile, "--state", forgedDir})
	})
	if code != 1 {
		t.Fatalf("forged-entry run exit = %d, want 1 (verification-gap alert): %s", code, errOut)
	}
	mustContain(t, out, "verification-gap", "forged-entry stdout")
	// The phantom must not be named as on record: the gap
	// text must say nothing was raised for the unchecked step,
	// even though the history claims otherwise.
	mustContain(t, out, "0 alert(s) currently on record", "forged-entry stdout")
	mustContain(t, out, "not currently recorded in the alert artifact", "forged-entry stdout")
	if strings.Contains(out, "status-change HQC-256") {
		t.Errorf("forged-entry stdout names the phantom alert as on record: %s", out)
	}
	af := readAlerts(t, forgedDir)
	if len(af.Alerts) != 1 || af.Alerts[0].Type != watch.AlertVerificationGap {
		t.Fatalf("forged-entry alerts.json = %+v, want exactly 1 verification-gap alert", af.Alerts)
	}
	if !strings.Contains(af.Alerts[0].Detail, "0 alert(s) currently on record") {
		t.Errorf("forged-entry alerts.json detail = %q, want it to state 0 alert(s) currently on record", af.Alerts[0].Detail)
	}
	if strings.Contains(af.Alerts[0].Detail, "HQC-256") {
		t.Errorf("forged-entry alerts.json detail names the phantom alert: %q", af.Alerts[0].Detail)
	}
	// A second run repeats the gap alert and still says 0 —
	// the forged entry is in the history on every run, so a
	// lookup that trusted it would lie every time.
	code, out, _ = capture(t, func() int {
		return runWatch([]string{"--scan", scan, "--store", mainStore, "--verify-key", keyFile, "--state", forgedDir})
	})
	if code != 1 {
		t.Fatalf("second forged-entry run exit = %d, want 1 (gap alert repeats): %s", code, out)
	}
	mustContain(t, out, "0 alert(s) currently on record", "second forged-entry stdout")
	if strings.Contains(out, "status-change HQC-256") {
		t.Errorf("second forged-entry stdout names the phantom alert as on record: %s", out)
	}
}

func TestWatchVerificationGapClearsOnRescan(t *testing.T) {
	// P1 (judge r5): the verification-gap alert is a persistent
	// condition, not a one-time event — it clears only when the
	// user re-scans under the current registry (or deletes the
	// state). After the gap alert, a re-scan at the current
	// version must exit 0, the gap alert must be gone from
	// alerts.json, and stderr must note the clearing; a further
	// run settles (no clearing note repeated, still exit 0).
	isolateHome(t)
	scan, _ := seedWatchScanAtVersion(t, "2.0.0")

	yaml201 := bumpVersion(loadEmbeddedYAML(t), "2.0.1")
	yaml202c := bumpVersion(loadEmbeddedYAML(t), "2.0.2")
	yaml202c = withFeedManifest(t, yaml202c, "2.0.2", "2026-12-03", "2.0.1", sha256HexOf(yaml201))

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	keyFile := writeKeyFile(t, pub)

	// Forged state at 2.0.1 from a scratch baseline (as in
	// TestWatchVerificationGapAlert).
	scratchStore := t.TempDir()
	installFeed(t, scratchStore, pub, priv, yaml201)
	scratchDir := t.TempDir()
	scan201, _ := seedWatchScan(t)
	code, _, errOut := capture(t, func() int {
		return runWatch([]string{"--scan", scan201, "--store", scratchStore, "--verify-key", keyFile, "--state", scratchDir})
	})
	if code != 0 {
		t.Fatalf("scratch baseline exit = %d, want 0: %s", code, errOut)
	}
	forgedDir := t.TempDir()
	for _, name := range []string{"watch-state.json", "last-registry.yaml"} {
		raw, rerr := os.ReadFile(filepath.Join(scratchDir, name))
		if rerr != nil {
			t.Fatal(rerr)
		}
		writeFile(t, filepath.Join(forgedDir, name), string(raw))
	}

	mainStore := t.TempDir()
	installFeed(t, mainStore, pub, priv, yaml202c)
	code, out, errOut := capture(t, func() int {
		return runWatch([]string{"--scan", scan, "--store", mainStore, "--verify-key", keyFile, "--state", forgedDir})
	})
	if code != 1 {
		t.Fatalf("gap run exit = %d, want 1: %s", code, errOut)
	}
	mustContain(t, out, "verification-gap", "gap run stdout")

	// Re-scan under the current registry: rewrite BOTH version
	// strings (top-level claim and plan stamp), as a real re-scan
	// would — rewriting only the top-level claim is exactly the
	// forged scan the scan-version check (judge r6 P2) refuses,
	// not a re-scan.
	rewriteScanVersionAll(t, scan, "2.0.2")
	code, out, errOut = capture(t, func() int {
		return runWatch([]string{"--scan", scan, "--store", mainStore, "--verify-key", keyFile, "--state", forgedDir})
	})
	if code != 0 {
		t.Fatalf("re-scan run exit = %d, want 0: %s", code, errOut)
	}
	mustContain(t, errOut, "verification-gap alert for registry 2.0.2 cleared", "re-scan stderr")
	af := readAlerts(t, forgedDir)
	for _, a := range af.Alerts {
		if a.Type == watch.AlertVerificationGap {
			t.Errorf("re-scan alerts.json still holds a verification-gap alert: %+v", af.Alerts)
		}
	}
	// Settled: a further run reports no alerts and does not
	// repeat the clearing note — and does not warn that the
	// alert artifact was edited or truncated. The history
	// legitimately retains the (resolved) gap entry while
	// alerts.json no longer holds it; the mismatch warning
	// must not fire on that tool-created state, or every
	// settled run after a clearing would cry tampering.
	code, out, errOut = capture(t, func() int {
		return runWatch([]string{"--scan", scan, "--store", mainStore, "--verify-key", keyFile, "--state", forgedDir})
	})
	if code != 0 {
		t.Fatalf("settled run exit = %d, want 0: %s", code, errOut)
	}
	if strings.Contains(errOut, "verification-gap alert for registry") {
		t.Errorf("settled run repeats the clearing note: %s", errOut)
	}
	if strings.Contains(errOut, "that alerts.json does not hold") {
		t.Errorf("settled run warns of a history/alerts.json mismatch for the resolved gap alert: %s", errOut)
	}
	mustContain(t, out, "no alerts", "settled stdout")
}

func TestWatchForgedScanVersionRefused(t *testing.T) {
	// P2 (judge r6): the judge's exact repro — a scan scored
	// under 2.0.0 with its top-level registry_version edited to
	// 2.0.2 (the plan's stamp still says 2.0.0), against an
	// honest state at 2.0.1 and a signed 2.0.2c feed. Before the
	// fix this exited 0 "no alerts" with the real weakening
	// never raised; after the fix it must exit 1 with a loud
	// refusal naming the mismatch, and the state must not
	// advance. The faithful re-scan (both version strings
	// rewritten, as a real re-scan produces) must still clear
	// with exit 0, and the true 2.0.0 scan must still exit 1
	// with the gap alert — the check refuses forgeries, not
	// lagging scans.
	isolateHome(t)

	yaml201 := bumpVersion(loadEmbeddedYAML(t), "2.0.1")
	yaml202c := bumpVersion(loadEmbeddedYAML(t), "2.0.2")
	yaml202c = withFeedManifest(t, yaml202c, "2.0.2", "2026-12-03", "2.0.1", sha256HexOf(yaml201))

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	keyFile := writeKeyFile(t, pub)

	// Honest state at 2.0.1, from a scratch baseline (as in
	// TestWatchVerificationGapAlert).
	scan, _ := seedWatchScan(t)
	scratchStore := t.TempDir()
	installFeed(t, scratchStore, pub, priv, yaml201)
	scratchDir := t.TempDir()
	code, _, errOut := capture(t, func() int {
		return runWatch([]string{"--scan", scan, "--store", scratchStore, "--verify-key", keyFile, "--state", scratchDir})
	})
	if code != 0 {
		t.Fatalf("scratch baseline exit = %d, want 0: %s", code, errOut)
	}
	forgedDir := t.TempDir()
	for _, name := range []string{"watch-state.json", "last-registry.yaml"} {
		raw, rerr := os.ReadFile(filepath.Join(scratchDir, name))
		if rerr != nil {
			t.Fatal(rerr)
		}
		writeFile(t, filepath.Join(forgedDir, name), string(raw))
	}
	// The scan is really from 2.0.0 (both version strings).
	rewriteScanVersionAll(t, scan, "2.0.0")

	mainStore := t.TempDir()
	installFeed(t, mainStore, pub, priv, yaml202c)

	// --- Forged scan: top-level claim edited to the active
	// version, plan stamp left at 2.0.0. ---
	raw, rerr := os.ReadFile(scan)
	if rerr != nil {
		t.Fatal(rerr)
	}
	writeFile(t, scan, strings.Replace(string(raw), `"registry_version": "2.0.0"`, `"registry_version": "2.0.2"`, 1))
	code, out, errOut := capture(t, func() int {
		return runWatch([]string{"--scan", scan, "--store", mainStore, "--verify-key", keyFile, "--state", forgedDir})
	})
	if code != 1 {
		t.Fatalf("forged scan exit = %d, want 1 (refusal): %s", code, out)
	}
	mustContain(t, errOut, "claims registry version 2.0.2 but its plan was built under registry 2.0.0", "forged scan stderr")
	mustContain(t, errOut, "re-scan under the current registry", "forged scan stderr")
	// The refusal happens before any state write: the state
	// must still be at 2.0.1 and no alerts.json may appear.
	st := readWatchState(t, forgedDir)
	if st.RegistryVersion != "2.0.1" {
		t.Errorf("forged run advanced the state to %q, want 2.0.1", st.RegistryVersion)
	}
	if _, err := os.Stat(filepath.Join(forgedDir, "alerts.json")); err == nil {
		t.Errorf("forged run wrote alerts.json — a refused run must not write alerts")
	}

	// --- Faithful re-scan: both version strings at 2.0.2
	// (a real re-scan rebuilds the plan, so the stamp moves
	// with the claim) — must exit 0 with no alerts. ---
	rewriteScanVersionAll(t, scan, "2.0.2")
	code, out, errOut = capture(t, func() int {
		return runWatch([]string{"--scan", scan, "--store", mainStore, "--verify-key", keyFile, "--state", forgedDir})
	})
	if code != 0 {
		t.Fatalf("faithful re-scan exit = %d, want 0: %s", code, errOut)
	}
	mustContain(t, out, "no alerts", "faithful re-scan stdout")
	st = readWatchState(t, forgedDir)
	if st.RegistryVersion != "2.0.2" {
		t.Errorf("faithful re-scan state = %q, want 2.0.2", st.RegistryVersion)
	}

	// --- The same check with different watch flags: the
	// content check uses the scan's own Mosca flags, so a
	// genuine scan checked with --lifetime/--migration
	// different from the scan's must not be refused. ---
	code, out, errOut = capture(t, func() int {
		return runWatch([]string{"--scan", scan, "--store", mainStore, "--verify-key", keyFile, "--state", forgedDir, "--lifetime", "20", "--migration", "5"})
	})
	if code != 0 {
		t.Fatalf("different-flags run exit = %d, want 0: %s", code, errOut)
	}
	mustContain(t, out, "no alerts", "different-flags stdout")

	// --- True-scan control: the honest 2.0.0 scan against a
	// fresh honest state at 2.0.1 still exits 1 with the gap
	// alert (the check refuses forgeries, not lagging scans). ---
	controlDir := t.TempDir()
	for _, name := range []string{"watch-state.json", "last-registry.yaml"} {
		raw, rerr := os.ReadFile(filepath.Join(scratchDir, name))
		if rerr != nil {
			t.Fatal(rerr)
		}
		writeFile(t, filepath.Join(controlDir, name), string(raw))
	}
	rewriteScanVersionAll(t, scan, "2.0.0")
	code, out, errOut = capture(t, func() int {
		return runWatch([]string{"--scan", scan, "--store", mainStore, "--verify-key", keyFile, "--state", controlDir})
	})
	if code != 1 {
		t.Fatalf("true-scan control exit = %d, want 1 (gap alert): %s", code, errOut)
	}
	mustContain(t, out, "verification-gap", "true-scan control stdout")
}

func TestWatchForgedScanVersionAtStateRefused(t *testing.T) {
	// P2 (judge r6), the other claim values: the scan's version
	// is also load-bearing when it equals the state's recorded
	// version (the run concludes the recorded transition needs
	// no re-derivation from an older side) and when it equals
	// the embedded version while the state is ahead (the run
	// takes the embedded registry as the old side). A forged
	// claim at either value must be refused by the same content
	// check, not silently trusted.
	isolateHome(t)

	yaml201 := bumpVersion(loadEmbeddedYAML(t), "2.0.1")
	yaml202c := bumpVersion(loadEmbeddedYAML(t), "2.0.2")
	yaml202c = withFeedManifest(t, yaml202c, "2.0.2", "2026-12-03", "2.0.1", sha256HexOf(yaml201))

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	keyFile := writeKeyFile(t, pub)

	scan, _ := seedWatchScan(t)
	scratchStore := t.TempDir()
	installFeed(t, scratchStore, pub, priv, yaml201)
	scratchDir := t.TempDir()
	code, _, errOut := capture(t, func() int {
		return runWatch([]string{"--scan", scan, "--store", scratchStore, "--verify-key", keyFile, "--state", scratchDir})
	})
	if code != 0 {
		t.Fatalf("scratch baseline exit = %d, want 0: %s", code, errOut)
	}
	forgedDir := t.TempDir()
	for _, name := range []string{"watch-state.json", "last-registry.yaml"} {
		raw, rerr := os.ReadFile(filepath.Join(scratchDir, name))
		if rerr != nil {
			t.Fatal(rerr)
		}
		writeFile(t, filepath.Join(forgedDir, name), string(raw))
	}
	// The scan is really from 2.0.0 (both version strings).
	rewriteScanVersionAll(t, scan, "2.0.0")

	mainStore := t.TempDir()
	installFeed(t, mainStore, pub, priv, yaml202c)

	// --- Forged claim == state version (2.0.1): top-level
	// claim edited to 2.0.1, plan stamp left at 2.0.0. ---
	raw, rerr := os.ReadFile(scan)
	if rerr != nil {
		t.Fatal(rerr)
	}
	writeFile(t, scan, strings.Replace(string(raw), `"registry_version": "2.0.0"`, `"registry_version": "2.0.1"`, 1))
	code, _, errOut = capture(t, func() int {
		return runWatch([]string{"--scan", scan, "--store", mainStore, "--verify-key", keyFile, "--state", forgedDir})
	})
	if code != 1 {
		t.Fatalf("forged claim==state exit = %d, want 1 (refusal)", code)
	}
	mustContain(t, errOut, "claims registry version 2.0.1 but its plan was built under registry 2.0.0", "forged claim==state stderr")
	st := readWatchState(t, forgedDir)
	if st.RegistryVersion != "2.0.1" {
		t.Errorf("forged claim==state run advanced the state to %q, want 2.0.1", st.RegistryVersion)
	}

	// --- Advance the state to 2.0.2 with a faithful re-scan,
	// then forge a claim == embedded version (2.0.1). ---
	rewriteScanVersionAll(t, scan, "2.0.2")
	code, _, errOut = capture(t, func() int {
		return runWatch([]string{"--scan", scan, "--store", mainStore, "--verify-key", keyFile, "--state", forgedDir})
	})
	if code != 0 {
		t.Fatalf("faithful re-scan exit = %d, want 0: %s", code, errOut)
	}
	// Back to the real 2.0.0 scan, then forge only the
	// top-level claim to the embedded version 2.0.1.
	rewriteScanVersionAll(t, scan, "2.0.0")
	raw, rerr = os.ReadFile(scan)
	if rerr != nil {
		t.Fatal(rerr)
	}
	writeFile(t, scan, strings.Replace(string(raw), `"registry_version": "2.0.0"`, `"registry_version": "2.0.1"`, 1))
	code, _, errOut = capture(t, func() int {
		return runWatch([]string{"--scan", scan, "--store", mainStore, "--verify-key", keyFile, "--state", forgedDir})
	})
	if code != 1 {
		t.Fatalf("forged claim==embedded exit = %d, want 1 (refusal)", code)
	}
	mustContain(t, errOut, "claims registry version 2.0.1 but its plan was built under registry 2.0.0", "forged claim==embedded stderr")
	st = readWatchState(t, forgedDir)
	if st.RegistryVersion != "2.0.2" {
		t.Errorf("forged claim==embedded run moved the state to %q, want 2.0.2", st.RegistryVersion)
	}
}

func TestWatchFirstRunForgedScanRefused(t *testing.T) {
	// P2 (judge r6): the content check runs before the
	// first-run baseline too — a forged scan must not poison
	// the baseline the next run would trust. A scan claiming
	// the active version with a stale plan stamp is refused
	// and no baseline is written; the genuine scan baselines
	// with exit 0.
	isolateHome(t)

	yaml201 := bumpVersion(loadEmbeddedYAML(t), "2.0.1")
	yaml202 := bumpVersion(loadEmbeddedYAML(t), "2.0.2")
	yaml202 = withFeedManifest(t, yaml202, "2.0.2", "2026-12-03", "2.0.1", sha256HexOf(yaml201))
	reg202Path := filepath.Join(t.TempDir(), "reg-2.0.2.yaml")
	writeFile(t, reg202Path, yaml202)

	// Forged scan: claims 2.0.2, plan stamp still 2.0.1.
	scan, _ := seedWatchScan(t)
	raw, err := os.ReadFile(scan)
	if err != nil {
		t.Fatal(err)
	}
	writeFile(t, scan, strings.Replace(string(raw), `"registry_version": "2.0.1"`, `"registry_version": "2.0.2"`, 1))
	stateDir := t.TempDir()
	code, _, errOut := capture(t, func() int {
		return runWatch([]string{"--scan", scan, "--registry", reg202Path, "--state", stateDir})
	})
	if code != 1 {
		t.Fatalf("forged first run exit = %d, want 1 (refusal)", code)
	}
	mustContain(t, errOut, "claims registry version 2.0.2 but its plan was built under registry 2.0.1", "forged first run stderr")
	if _, err := os.Stat(filepath.Join(stateDir, "watch-state.json")); err == nil {
		t.Errorf("forged first run wrote watch-state.json — a refused run must not establish a baseline")
	}

	// Positive control: the genuine scan baselines.
	scan2, _ := seedWatchScan(t)
	reg201Path := filepath.Join(t.TempDir(), "reg-2.0.1.yaml")
	writeFile(t, reg201Path, yaml201)
	stateDir2 := t.TempDir()
	code, _, errOut = capture(t, func() int {
		return runWatch([]string{"--scan", scan2, "--registry", reg201Path, "--state", stateDir2})
	})
	if code != 0 {
		t.Fatalf("genuine first run exit = %d, want 0: %s", code, errOut)
	}
	st := readWatchState(t, stateDir2)
	if st.RegistryVersion != "2.0.1" {
		t.Errorf("genuine first run state = %q, want 2.0.1", st.RegistryVersion)
	}
}

func TestWatchNoCandidateRegistryRefused(t *testing.T) {
	// P3 (judge r7): the judge's exact repro — a scan claiming a
	// version matching NO trusted registry (9.9.9, 2.0.3,
	// 2.0.1.5), honest state, no state forgery. Before the fix
	// these exited 0 "no alerts" and advanced the state to 2.0.2
	// as fully verified, suppressing the ML-KEM-768 alert the
	// honest flow raises; after the fix each is refused loudly
	// (exit 1), the state does not advance, and no alerts.json
	// is written. The old-version flow is preserved (1.5.0 still
	// gap-alerts), and the honest control still raises the
	// ML-KEM-768 status-change alert + the verification-gap
	// alert — deterministically (m5): the control is run twice
	// and both runs must raise exactly the same alerts, with no
	// HQC-256 alert in either.
	//
	// The lab mirrors the judge's ML-KEM lab: 2.0.1m downgrades
	// ML-KEM-768 approved/high -> watch/medium, 2.0.2e carries
	// the 2.0.1m bytes at version 2.0.2, the state STm is a
	// scratch baseline at 2.0.1, and the scan is the baseline
	// relabelled 2.0.0.
	isolateHome(t)

	yaml201m := downgradeEntry(t, bumpVersion(loadEmbeddedYAML(t), "2.0.1"), "ML-KEM-768", "watch", "medium")
	yaml202e := downgradeEntry(t, bumpVersion(loadEmbeddedYAML(t), "2.0.2"), "ML-KEM-768", "watch", "medium")
	yaml202e = withFeedManifest(t, yaml202e, "2.0.2", "2026-12-03", "2.0.1", sha256HexOf(yaml201m))

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	keyFile := writeKeyFile(t, pub)

	// Honest state STm at 2.0.1: scratch baseline under 2.0.1m.
	baseScan, _ := seedWatchScan(t)
	scratchStore := t.TempDir()
	installFeed(t, scratchStore, pub, priv, yaml201m)
	scratchDir := t.TempDir()
	code, _, errOut := capture(t, func() int {
		return runWatch([]string{"--scan", baseScan, "--store", scratchStore, "--verify-key", keyFile, "--state", scratchDir})
	})
	if code != 0 {
		t.Fatalf("scratch baseline exit = %d, want 0: %s", code, errOut)
	}

	// Main store S1m at 2.0.2e (installed 2.0.1m, then 2.0.2e).
	mainStore := t.TempDir()
	installFeed(t, mainStore, pub, priv, yaml201m)
	installFeed(t, mainStore, pub, priv, yaml202e)

	// fresh builds a fresh scan (baseline relabelled 2.0.0) and
	// a fresh state dir copied from the scratch baseline, so no
	// case's state advance leaks into the next.
	fresh := func() (string, string) {
		t.Helper()
		scan, _ := seedWatchScanAtVersion(t, "2.0.0")
		dir := t.TempDir()
		for _, name := range []string{"watch-state.json", "last-registry.yaml"} {
			raw, rerr := os.ReadFile(filepath.Join(scratchDir, name))
			if rerr != nil {
				t.Fatal(rerr)
			}
			writeFile(t, filepath.Join(dir, name), string(raw))
		}
		return scan, dir
	}
	run := func(scan, dir string) (int, string, string) {
		return capture(t, func() int {
			return runWatch([]string{"--scan", scan, "--store", mainStore, "--verify-key", keyFile, "--state", dir})
		})
	}

	// --- Forged versions with no trusted registry: refuse. ---
	for _, forged := range []string{"9.9.9", "2.0.3", "2.0.1.5"} {
		// Both-strings forgery (a real re-scan's shape).
		scan, dir := fresh()
		rewriteScanVersionAll(t, scan, forged)
		code, _, errOut := run(scan, dir)
		if code != 1 {
			t.Fatalf("forged %s (both strings) exit = %d, want 1 (refusal)", forged, code)
		}
		mustContain(t, errOut, "claims registry \""+forged+"\"", "forged "+forged+" stderr")
		mustContain(t, errOut, "no trusted registry", "forged "+forged+" stderr")
		st := readWatchState(t, dir)
		if st.RegistryVersion != "2.0.1" {
			t.Errorf("forged %s advanced the state to %q, want 2.0.1", forged, st.RegistryVersion)
		}
		if _, serr := os.Stat(filepath.Join(dir, "alerts.json")); serr == nil {
			t.Errorf("forged %s wrote alerts.json — a refused run must not write alerts", forged)
		}
		// Top-level-only forgery (the judge's original repro).
		scan, dir = fresh()
		raw, rerr := os.ReadFile(scan)
		if rerr != nil {
			t.Fatal(rerr)
		}
		writeFile(t, scan, strings.Replace(string(raw), `"registry_version": "2.0.0"`, `"registry_version": "`+forged+`"`, 1))
		code, _, errOut = run(scan, dir)
		if code != 1 {
			t.Fatalf("forged %s (top-level) exit = %d, want 1 (refusal)", forged, code)
		}
		mustContain(t, errOut, "claims registry \""+forged+"\"", "forged "+forged+" top-level stderr")
		st = readWatchState(t, dir)
		if st.RegistryVersion != "2.0.1" {
			t.Errorf("forged %s (top-level) advanced the state to %q, want 2.0.1", forged, st.RegistryVersion)
		}
	}

	// --- Old-version flow preserved: 1.5.0 still gap-alerts. ---
	scan, dir := fresh()
	rewriteScanVersionAll(t, scan, "1.5.0")
	code, out, errOut := run(scan, dir)
	if code != 1 {
		t.Fatalf("forged 1.5.0 exit = %d, want 1 (gap alert): %s", code, errOut)
	}
	mustContain(t, out, "verification-gap", "forged 1.5.0 stdout")

	// --- Honest control, twice (m5 determinism): the true 2.0.0
	// scan raises the named ML-KEM-768 status-change alert + the
	// verification-gap alert, and both runs raise exactly the
	// same alerts — no HQC-256 alert in either. ---
	var firstAlerts string
	for i := 0; i < 2; i++ {
		scan, dir := fresh()
		code, out, errOut := run(scan, dir)
		if code != 1 {
			t.Fatalf("honest control run %d exit = %d, want 1 (alerts): %s", i, code, errOut)
		}
		mustContain(t, out, "status-change ML-KEM-768", "honest control stdout")
		mustContain(t, out, "verification-gap", "honest control stdout")
		if strings.Contains(out, "HQC-256") {
			t.Errorf("honest control run %d raised an HQC-256 alert — the HQC weakening sits in the unverifiable 2.0.0 -> 2.0.1 prefix and only the gap alert may disclose it: %s", i, out)
		}
		af := readAlerts(t, dir)
		var got []string
		for _, a := range af.Alerts {
			got = append(got, a.Type+" "+strings.Join(a.AffectedAlgorithms, ","))
		}
		sort.Strings(got)
		joined := strings.Join(got, "; ")
		if i == 0 {
			firstAlerts = joined
			if len(got) != 2 {
				t.Fatalf("honest control alerts.json = %v, want exactly 2 (status-change + verification-gap)", got)
			}
		} else if joined != firstAlerts {
			t.Errorf("honest control run %d alerts = %v, want %v (deterministic)", i, got, firstAlerts)
		}
	}

	// --- Genuine 2.0.2 control: a real rescore under 2.0.2e
	// still exits 0 "no alerts". ---
	scan, dir = fresh()
	outDir := filepath.Join(t.TempDir(), "rescored")
	code, _, errOut = capture(t, func() int {
		return runRescore([]string{"--scan", scan, "--store", mainStore, "--verify-key", keyFile, "--out", outDir})
	})
	if code != 0 {
		t.Fatalf("genuine rescore exit = %d, want 0: %s", code, errOut)
	}
	rescored := filepath.Join(outDir, "scan.json")
	code, out, errOut = run(rescored, dir)
	if code != 0 {
		t.Fatalf("genuine 2.0.2 exit = %d, want 0: %s", code, errOut)
	}
	mustContain(t, out, "no alerts", "genuine 2.0.2 stdout")
}

func TestWatchUnversionedScanGapSpan(t *testing.T) {
	// m2 (judge r7): an unversioned scan (registry_version "")
	// names the unchecked span plainly — "the step before
	// 2.0.1" — never the garbled "the  -> 2.0.1 step". The run
	// still exits 1 with the verification-gap alert.
	isolateHome(t)

	yaml201 := bumpVersion(loadEmbeddedYAML(t), "2.0.1")
	yaml202c := bumpVersion(loadEmbeddedYAML(t), "2.0.2")
	yaml202c = withFeedManifest(t, yaml202c, "2.0.2", "2026-12-03", "2.0.1", sha256HexOf(yaml201))

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	keyFile := writeKeyFile(t, pub)

	// Honest state at 2.0.1, from a scratch baseline.
	scan, _ := seedWatchScan(t)
	scratchStore := t.TempDir()
	installFeed(t, scratchStore, pub, priv, yaml201)
	scratchDir := t.TempDir()
	code, _, errOut := capture(t, func() int {
		return runWatch([]string{"--scan", scan, "--store", scratchStore, "--verify-key", keyFile, "--state", scratchDir})
	})
	if code != 0 {
		t.Fatalf("scratch baseline exit = %d, want 0: %s", code, errOut)
	}
	// Unversioned scan: strip both registry_version values.
	rewriteScanVersionAll(t, scan, "")
	mainStore := t.TempDir()
	installFeed(t, mainStore, pub, priv, yaml202c)
	dir := t.TempDir()
	for _, name := range []string{"watch-state.json", "last-registry.yaml"} {
		raw, rerr := os.ReadFile(filepath.Join(scratchDir, name))
		if rerr != nil {
			t.Fatal(rerr)
		}
		writeFile(t, filepath.Join(dir, name), string(raw))
	}
	code, out, errOut := capture(t, func() int {
		return runWatch([]string{"--scan", scan, "--store", mainStore, "--verify-key", keyFile, "--state", dir})
	})
	if code != 1 {
		t.Fatalf("unversioned scan exit = %d, want 1 (gap alert): %s", code, errOut)
	}
	mustContain(t, out, "verification-gap", "unversioned scan stdout")
	for _, s := range []string{out, errOut} {
		if strings.Contains(s, "the  -> 2.0.1") {
			t.Errorf("garbled gap span in output: %s", s)
		}
	}
	mustContain(t, errOut, "from an unversioned scan to registry 2.0.2", "unversioned scan stderr")
	mustContain(t, errOut, "the step before 2.0.1 was not checked", "unversioned scan stderr")
	mustContain(t, out, "the step before 2.0.1 was NOT checked", "unversioned scan stdout")
	af := readAlerts(t, dir)
	if len(af.Alerts) != 1 || af.Alerts[0].Type != watch.AlertVerificationGap {
		t.Fatalf("unversioned scan alerts.json = %+v, want exactly 1 verification-gap alert", af.Alerts)
	}
	if !strings.Contains(af.Alerts[0].Detail, "the step before 2.0.1 was not checked") {
		t.Errorf("unversioned scan gap detail = %q, want it to name the step before 2.0.1", af.Alerts[0].Detail)
	}
	if strings.Contains(af.Alerts[0].Detail, "the  -> 2.0.1") {
		t.Errorf("unversioned scan gap detail has the garbled span: %q", af.Alerts[0].Detail)
	}
}

func TestWatchRegistryBaselineStoreAdvanceAlerts(t *testing.T) {
	// m2 (judge r5): the honest --registry-baseline +
	// store-advance flow must alert like the store-baseline
	// path, not refuse loudly. Baseline under 2.0.0 via an
	// explicit --registry file (the feed file itself), then
	// install the signed 2.0.1 feed (ML-KEM-768 downgraded,
	// manifest previous 2.0.0 with previous_hash = sha256 of
	// the 2.0.0 bytes) into the store and watch: the recorded
	// bytes ARE the previous feed's bytes, so the
	// previous_hash binding applies and the run alerts
	// (status-change) instead of refusing.
	isolateHome(t)
	scan, dir := seedWatchScanAtVersion(t, "2.0.0")

	yaml200 := bumpVersion(loadEmbeddedYAML(t), "2.0.0")
	yaml201d := downgradeEntry(t, bumpVersion(loadEmbeddedYAML(t), "2.0.1"), "ML-KEM-768", "watch", "medium")
	yaml201d = withFeedManifest(t, yaml201d, "2.0.1", "2026-12-03", "2.0.0", sha256HexOf(yaml200))

	reg200Path := filepath.Join(dir, "reg-2.0.0.yaml")
	writeFile(t, reg200Path, yaml200)
	code, _, errOut := capture(t, func() int { return runWatch([]string{"--scan", scan, "--registry", reg200Path}) })
	if code != 0 {
		t.Fatalf("baseline exit = %d, want 0: %s", code, errOut)
	}
	st := readWatchState(t, dir)
	if st.RegistrySource != "registry" || st.RegistryVersion != "2.0.0" {
		t.Fatalf("baseline state = %q/%q, want 2.0.0/registry", st.RegistryVersion, st.RegistrySource)
	}

	store, pub, _ := writeStore(t, yaml201d)
	keyFile := writeKeyFile(t, pub)
	code, out, errOut := capture(t, func() int {
		return runWatch([]string{"--scan", scan, "--store", store, "--verify-key", keyFile})
	})
	if code != 1 {
		t.Fatalf("store-advance run exit = %d, want 1 (status-change alert): %s", code, errOut)
	}
	if strings.Contains(errOut, "does not match the signed feed chain") {
		t.Errorf("store-advance run refused on the previous_hash binding: %s", errOut)
	}
	mustContain(t, out, "status-change", "store-advance stdout")
	mustContain(t, out, "ML-KEM-768", "store-advance stdout")
	af := readAlerts(t, dir)
	if len(af.Alerts) != 1 || af.Alerts[0].Type != watch.AlertStatusChange {
		t.Fatalf("alerts.json = %+v, want 1 status-change alert", af.Alerts)
	}
	st = readWatchState(t, dir)
	if st.RegistryVersion != "2.0.1" || st.RegistrySource != "store" {
		t.Errorf("state = %q/%q, want 2.0.1/store", st.RegistryVersion, st.RegistrySource)
	}
}

func TestWatchMismatchWarningOnce(t *testing.T) {
	// m1 (review r6): the history/alerts.json mismatch warning
	// prints exactly once on a run about to report "no alerts".
	// The trigger is residual (c): the scan was re-scored past
	// the recorded transition, so the transition cannot be
	// re-derived — the history records an alert for the current
	// version that alerts.json does not hold, and the tool warns
	// rather than re-raising what it cannot recompute.
	//
	// The re-scored scan is genuine (produced by `pqc rescore`
	// under the store's 2.0.2 registry): a forged version edit
	// to an unmatched version is refused loudly by the P3 check
	// (judge r7) and no longer reaches this path.
	isolateHome(t)
	scan, dir := seedWatchScan(t)
	yaml := bumpVersion(loadEmbeddedYAML(t), "2.0.2")
	yaml = downgradeEntry(t, yaml, "ML-KEM-768", "watch", "medium")
	store, pub, _ := writeStore(t, yaml)
	keyFile := writeKeyFile(t, pub)
	code, _, errOut := capture(t, func() int { return runWatch([]string{"--scan", scan, "--store", store, "--verify-key", keyFile}) })
	if code != 1 {
		t.Fatalf("first run exit = %d, want 1 (alert): %s", code, errOut)
	}
	// Re-score the scan under the store's 2.0.2 registry (a
	// genuine re-score: both version strings move together and
	// the derived outputs are rebuilt) and truncate alerts.json
	// to a valid empty set. The scan is now at the end of the
	// recorded transition, so verifyRecordedTransition is not
	// called and the history/alerts.json mismatch can only warn.
	outDir := filepath.Join(dir, "rescored")
	code, _, errOut = capture(t, func() int {
		return runRescore([]string{"--scan", scan, "--store", store, "--verify-key", keyFile, "--out", outDir})
	})
	if code != 0 {
		t.Fatalf("rescore exit = %d, want 0: %s", code, errOut)
	}
	rescored := filepath.Join(outDir, "scan.json")
	writeFile(t, filepath.Join(dir, "alerts.json"), `{"registry_version": "2.0.2", "feed_date": "2026-12-03", "alerts": []}`)
	code, _, errOut = capture(t, func() int {
		return runWatch([]string{"--scan", rescored, "--store", store, "--verify-key", keyFile, "--state", dir})
	})
	if code != 0 {
		t.Fatalf("mismatch run exit = %d, want 0 (warn, no re-raise): %s", code, errOut)
	}
	const want = "records 1 alert(s) for registry 2.0.2 that alerts.json does not hold"
	if n := strings.Count(errOut, want); n != 1 {
		t.Errorf("mismatch warning printed %d times, want 1: %s", n, errOut)
	}
}

func TestWatchReRaisedAlertPrintsDescription(t *testing.T) {
	// m2 (review r6): a re-raised alert prints its real
	// description on stdout, not an empty one. The setup is the
	// judge r4 no-op-path forgery (state forged to 2.0.2 with
	// the matching feed_hash and recorded registry): the main
	// diff is empty, so the description must come from the alert
	// itself — the field moves behind it.
	isolateHome(t)
	scan, dir := seedWatchScan(t)
	yaml201 := loadEmbeddedYAML(t)
	yaml202 := bumpVersion(yaml201, "2.0.2")
	yaml202 = downgradeEntry(t, yaml202, "ML-KEM-768", "watch", "medium")
	yaml202 = withFeedManifest(t, yaml202, "2.0.2", "2026-12-03", "2.0.1", sha256HexOf(yaml201))
	store201, pub201, _ := writeStore(t, yaml201)
	store202, pub202, _ := writeStore(t, yaml202)
	key201 := writeKeyFile(t, pub201)
	key202 := writeKeyFile(t, pub202)
	code, _, errOut := capture(t, func() int { return runWatch([]string{"--scan", scan, "--store", store201, "--verify-key", key201}) })
	if code != 0 {
		t.Fatalf("baseline exit = %d, want 0: %s", code, errOut)
	}
	writeFile(t, filepath.Join(dir, "last-registry.yaml"), yaml202)
	rewriteWatchState(t, dir, func(st *watch.WatchState) {
		st.RegistryVersion = "2.0.2"
		st.FeedHash = feedHashOf(t, yaml202)
		st.AlertHistory = []watch.AlertHistoryEntry{}
	})
	code, out, errOut := capture(t, func() int { return runWatch([]string{"--scan", scan, "--store", store202, "--verify-key", key202}) })
	if code != 1 {
		t.Fatalf("forged-state run exit = %d, want 1 (re-raised alert): %s", code, errOut)
	}
	mustContain(t, out, "status-change", "forged-state stdout")
	mustContain(t, out, "status approved -> watch", "forged-state stdout")
	mustContain(t, out, "confidence high -> medium", "forged-state stdout")
	if strings.Contains(out, "):; agility") {
		t.Errorf("forged-state stdout has an empty description: %s", out)
	}
}

// rescoreScanUnder re-scores baseline.json under regYAML and writes
// the result as scan.json in a fresh temp dir — a scan genuinely
// scored under that registry (the same construction as `pqc
// rescore`), so the P2 scan-version binding accepts it. The Mosca
// lifetime/migration come from the stored scan itself, as
// verifyScanVersionClaim reads them.
func rescoreScanUnder(t *testing.T, regYAML string) (scanPath, dir string) {
	t.Helper()
	dir = t.TempDir()
	raw, err := os.ReadFile("../../baseline.json")
	if err != nil {
		t.Fatal(err)
	}
	var stored model.ScanResult
	if err := json.Unmarshal(raw, &stored); err != nil {
		t.Fatal(err)
	}
	reg, err := registry.LoadFromBytes([]byte(regYAML))
	if err != nil {
		t.Fatal(err)
	}
	lifetime, migration := 10, 3
	if len(stored.Mosca) > 0 {
		lifetime = stored.Mosca[0].DataLifetimeY
		migration = stored.Mosca[0].MigrationY
	}
	out, _, err := rescoreResult(stored, reg, nil, lifetime, migration)
	if err != nil {
		t.Fatal(err)
	}
	b, err := json.MarshalIndent(out, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	scanPath = filepath.Join(dir, "scan.json")
	writeFile(t, scanPath, string(b))
	return scanPath, dir
}

func TestWatchAlertsDoNotOscillate(t *testing.T) {
	// P4 + P5 (judge r8): the judge's ML-KEM lab — a scan scored
	// under 2.0.0, a state at 2.0.1 whose recorded registry is
	// the 2.0.1m bytes (ML-KEM-768 watch/medium), and a store at
	// 2.0.2e (the same bytes at 2.0.2, chained to 2.0.1m). The
	// weakening is re-derived by the cross-check on every run
	// and the gap alert repeats; before the fix, four
	// consecutive runs held [status-change + gap], [gap only],
	// [status-change + gap], [gap only] in alerts.json — the
	// write path overwrote the file with only the current run's
	// new alerts, and run 3 flagged the tool's own output as
	// tampered. After the fix every run must hold BOTH alerts,
	// with no re-raise warning after run 1 — and from run 2 on
	// the gap alert must name the ML-KEM-768 alert as on record
	// (it was re-derived at the active version, so the old
	// exactly-To lookup missed it).
	isolateHome(t)

	yaml201 := loadEmbeddedYAML(t)
	yaml201m := downgradeEntry(t, bumpVersion(yaml201, "2.0.1"), "ML-KEM-768", "watch", "medium")
	yaml202e := withFeedManifest(t, bumpVersion(yaml201m, "2.0.2"), "2.0.2", "2026-12-03", "2.0.1", sha256HexOf(yaml201m))

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	keyFile := writeKeyFile(t, pub)

	// Baseline state at 2.0.1 with the 2.0.1m bytes as the
	// recorded registry (explicit --registry, like the judge's
	// STm). The baseline scan is genuinely scored under
	// 2.0.1m, or the P2 binding refuses it.
	scan201, _ := rescoreScanUnder(t, yaml201m)
	reg201mPath := filepath.Join(t.TempDir(), "reg-2.0.1m.yaml")
	writeFile(t, reg201mPath, yaml201m)
	stateDir := t.TempDir()
	code, _, errOut := capture(t, func() int {
		return runWatch([]string{"--scan", scan201, "--registry", reg201mPath, "--state", stateDir})
	})
	if code != 0 {
		t.Fatalf("baseline exit = %d, want 0: %s", code, errOut)
	}

	store := t.TempDir()
	installFeed(t, store, pub, priv, yaml201m)
	installFeed(t, store, pub, priv, yaml202e)

	scan200, _ := seedWatchScanAtVersion(t, "2.0.0")
	for run := 1; run <= 4; run++ {
		code, out, errOut := capture(t, func() int {
			return runWatch([]string{"--scan", scan200, "--store", store, "--verify-key", keyFile, "--state", stateDir})
		})
		if code != 1 {
			t.Fatalf("run %d exit = %d, want 1 (alerts): %s %s", run, code, out, errOut)
		}
		af := readAlerts(t, stateDir)
		if len(af.Alerts) != 2 {
			t.Fatalf("run %d alerts.json = %d alerts, want 2 (status-change + verification-gap)", run, len(af.Alerts))
		}
		var gap *watch.Alert
		types := map[string]bool{}
		for i := range af.Alerts {
			types[af.Alerts[i].Type] = true
			if af.Alerts[i].Type == watch.AlertVerificationGap {
				gap = &af.Alerts[i]
			}
		}
		if !types[watch.AlertStatusChange] || !types[watch.AlertVerificationGap] {
			t.Fatalf("run %d alerts.json types = %v, want status-change + verification-gap", run, types)
		}
		if gap == nil {
			t.Fatalf("run %d: no gap alert in alerts.json", run)
		}
		if run == 1 {
			// Run 1: the ML-KEM alert is being raised in the
			// same run, so the history does not yet hold it.
			if !strings.Contains(gap.Detail, "0 alert(s) currently on record") {
				t.Errorf("run 1 gap detail = %q, want 0 alert(s) currently on record", gap.Detail)
			}
			continue
		}
		// Runs 2-4: no re-raise warning (nothing was dropped),
		// and the gap alert names the on-record weakening.
		if strings.Contains(errOut, "does not hold it") || strings.Contains(errOut, "re-raising") {
			t.Errorf("run %d stderr re-raises an alert the tool itself dropped: %s", run, errOut)
		}
		if !strings.Contains(gap.Detail, "1 alert(s) currently on record") || !strings.Contains(gap.Detail, "status-change ML-KEM-768") {
			t.Errorf("run %d gap detail = %q, want it to name the on-record status-change ML-KEM-768", run, gap.Detail)
		}
	}
	st := readWatchState(t, stateDir)
	if len(st.AlertHistory) != 2 {
		t.Errorf("history = %d entries, want 2 (no duplicates across the four runs)", len(st.AlertHistory))
	}
}

func TestWatchPrefixStepAlertSurvivesVersionAdvance(t *testing.T) {
	// m2 (judge r10): prefix-step alerts are superseded out of
	// alerts.json on a strict version advance while their step
	// remains unverified. The judge's HQC lab: HQC-256 genuinely
	// raised at 2.0.1 (approved/high at 2.0.0, watch/medium at
	// 2.0.1), then a 2.0.2 feed installed with the weakening
	// still live (HQC watch/medium at 2.0.2). Before the fix,
	// run 1 at 2.0.2 named the alert (still in the file at read
	// time) and its write superseded it, so runs 2–3 said
	// "0 alert(s) currently on record" while the history still
	// held the genuine entry and the weakening was live. After
	// the fix the status-change alert — recorded inside the
	// unchecked span [2.0.0, 2.0.1] — stands in the artifact
	// while the gap stands, the gap names it on every run, and
	// both clear together on re-scan.
	isolateHome(t)

	yaml200 := downgradeEntry(t, bumpVersion(loadEmbeddedYAML(t), "2.0.0"), "HQC-256", "approved", "high")
	yaml201h := withFeedManifest(t, bumpVersion(loadEmbeddedYAML(t), "2.0.1"), "2.0.1", "2026-12-03", "2.0.0", sha256HexOf(yaml200))
	yaml202h := withFeedManifest(t, bumpVersion(loadEmbeddedYAML(t), "2.0.2"), "2.0.2", "2026-12-03", "2.0.1", sha256HexOf(yaml201h))

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	keyFile := writeKeyFile(t, pub)

	// Baseline at 2.0.0: the scan is genuinely scored under
	// yaml200, or the P2 binding refuses it.
	scan200, _ := rescoreScanUnder(t, yaml200)
	store := t.TempDir()
	stateDir := t.TempDir()
	installFeed(t, store, pub, priv, yaml200)
	code, _, errOut := capture(t, func() int {
		return runWatch([]string{"--scan", scan200, "--store", store, "--verify-key", keyFile, "--state", stateDir})
	})
	if code != 0 {
		t.Fatalf("baseline exit = %d, want 0: %s", code, errOut)
	}

	// Watch at 2.0.1h: the weakening is raised for the verified
	// 2.0.0 -> 2.0.1 step.
	installFeed(t, store, pub, priv, yaml201h)
	code, out, errOut := capture(t, func() int {
		return runWatch([]string{"--scan", scan200, "--store", store, "--verify-key", keyFile, "--state", stateDir})
	})
	if code != 1 {
		t.Fatalf("downgrade exit = %d, want 1 (alert): %s", code, errOut)
	}
	mustContain(t, out, "status-change", "downgrade stdout")
	af := readAlerts(t, stateDir)
	if len(af.Alerts) != 1 || af.Alerts[0].Type != watch.AlertStatusChange || af.Alerts[0].RegistryVersion != "2.0.1" {
		t.Fatalf("downgrade alerts.json = %+v, want exactly 1 status-change @ 2.0.1", af.Alerts)
	}
	st := readWatchState(t, stateDir)
	if len(st.AlertHistory) != 1 {
		t.Fatalf("downgrade history = %d entries, want 1", len(st.AlertHistory))
	}

	// Watch at 2.0.2h, three runs: the weakening is still live,
	// the 2.0.0 -> 2.0.1 prefix is unchecked, and the gap alert
	// must name the HQC alert on every run — not just run 1.
	installFeed(t, store, pub, priv, yaml202h)
	for run := 1; run <= 3; run++ {
		code, out, errOut := capture(t, func() int {
			return runWatch([]string{"--scan", scan200, "--store", store, "--verify-key", keyFile, "--state", stateDir})
		})
		if code != 1 {
			t.Fatalf("run %d exit = %d, want 1 (gap alert): %s %s", run, code, out, errOut)
		}
		af := readAlerts(t, stateDir)
		if len(af.Alerts) != 2 {
			t.Fatalf("run %d alerts.json = %d alerts, want 2 (status-change @ 2.0.1 + verification-gap @ 2.0.2)", run, len(af.Alerts))
		}
		var gap *watch.Alert
		types := map[string]bool{}
		for i := range af.Alerts {
			types[af.Alerts[i].Type] = true
			if af.Alerts[i].Type == watch.AlertVerificationGap {
				gap = &af.Alerts[i]
			}
			if af.Alerts[i].Type == watch.AlertStatusChange && af.Alerts[i].RegistryVersion != "2.0.1" {
				t.Errorf("run %d status-change recorded at %s, want 2.0.1 (the prefix step's end version)", run, af.Alerts[i].RegistryVersion)
			}
		}
		if !types[watch.AlertStatusChange] || !types[watch.AlertVerificationGap] {
			t.Fatalf("run %d alerts.json types = %v, want status-change + verification-gap", run, types)
		}
		if gap == nil {
			t.Fatalf("run %d: no gap alert in alerts.json", run)
		}
		if !strings.Contains(gap.Detail, "1 alert(s) currently on record") || !strings.Contains(gap.Detail, "status-change HQC-256") {
			t.Errorf("run %d gap detail = %q, want it to name the on-record status-change HQC-256", run, gap.Detail)
		}
		// The gap text must not claim nothing is on record: the
		// weakening is live, it was raised, and it stands in
		// the artifact.
		if strings.Contains(gap.Detail, "0 alert(s) currently on record") {
			t.Errorf("run %d gap detail = %q, want the live weakening named, not 0 on record", run, gap.Detail)
		}
	}
	st = readWatchState(t, stateDir)
	if len(st.AlertHistory) != 2 {
		t.Errorf("history = %d entries, want 2 (status-change + gap, no duplicates across the three runs)", len(st.AlertHistory))
	}

	// Re-scan under the current registry: the transition is now
	// fully verified, so the gap clears — and the prefix-step
	// alert it preserved clears with it. A re-scan under 2.0.2h
	// finds nothing live (HQC is watch/medium there, and the
	// plan already accounts for it).
	scan202, _ := rescoreScanUnder(t, yaml202h)
	code, _, errOut = capture(t, func() int {
		return runWatch([]string{"--scan", scan202, "--store", store, "--verify-key", keyFile, "--state", stateDir})
	})
	if code != 0 {
		t.Fatalf("re-scan exit = %d, want 0: %s", code, errOut)
	}
	mustContain(t, errOut, "verification-gap alert for registry 2.0.2 cleared", "re-scan stderr")
	af = readAlerts(t, stateDir)
	if len(af.Alerts) != 0 {
		t.Fatalf("re-scan alerts.json = %+v, want empty (gap and preserved prefix-step alert both cleared)", af.Alerts)
	}

	// Settled run: exit 0, no clearing note, no mismatch warning.
	code, _, errOut = capture(t, func() int {
		return runWatch([]string{"--scan", scan202, "--store", store, "--verify-key", keyFile, "--state", stateDir})
	})
	if code != 0 {
		t.Fatalf("settled exit = %d, want 0: %s", code, errOut)
	}
	if strings.Contains(errOut, "cleared") || strings.Contains(errOut, "does not hold it") || strings.Contains(errOut, "re-raising") {
		t.Errorf("settled stderr = %q, want no clearing note or re-raise warning", errOut)
	}
}

// hqcSpanLab builds the judge-r10 HQC lab through the 2.0.1
// downgrade: baseline scan genuinely scored under 2.0.0,
// HQC-256 genuinely raised at 2.0.1 (approved/high at 2.0.0,
// watch/medium at 2.0.1), store at 2.0.1. It returns the store,
// state dir, key file, the 2.0.0 scan path, the signed 2.0.2 feed
// YAML the caller installs to drive the gap runs, and the lab
// keypair.
func hqcSpanLab(t *testing.T) (store, stateDir, keyFile, scan200, yaml202h string, pub ed25519.PublicKey, priv ed25519.PrivateKey) {
	t.Helper()
	isolateHome(t)

	yaml200 := downgradeEntry(t, bumpVersion(loadEmbeddedYAML(t), "2.0.0"), "HQC-256", "approved", "high")
	yaml201h := withFeedManifest(t, bumpVersion(loadEmbeddedYAML(t), "2.0.1"), "2.0.1", "2026-12-03", "2.0.0", sha256HexOf(yaml200))
	yaml202h = withFeedManifest(t, bumpVersion(loadEmbeddedYAML(t), "2.0.2"), "2.0.2", "2026-12-03", "2.0.1", sha256HexOf(yaml201h))

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	keyFile = writeKeyFile(t, pub)

	scan200, _ = rescoreScanUnder(t, yaml200)
	store = t.TempDir()
	stateDir = t.TempDir()
	installFeed(t, store, pub, priv, yaml200)
	code, _, errOut := capture(t, func() int {
		return runWatch([]string{"--scan", scan200, "--store", store, "--verify-key", keyFile, "--state", stateDir})
	})
	if code != 0 {
		t.Fatalf("baseline exit = %d, want 0: %s", code, errOut)
	}

	installFeed(t, store, pub, priv, yaml201h)
	code, out, errOut := capture(t, func() int {
		return runWatch([]string{"--scan", scan200, "--store", store, "--verify-key", keyFile, "--state", stateDir})
	})
	if code != 1 {
		t.Fatalf("downgrade exit = %d, want 1 (alert): %s", code, errOut)
	}
	mustContain(t, out, "status-change", "downgrade stdout")
	af := readAlerts(t, stateDir)
	if len(af.Alerts) != 1 || af.Alerts[0].Type != watch.AlertStatusChange || af.Alerts[0].RegistryVersion != "2.0.1" {
		t.Fatalf("downgrade alerts.json = %+v, want exactly 1 status-change @ 2.0.1", af.Alerts)
	}
	return store, stateDir, keyFile, scan200, yaml202h, pub, priv
}

// plantPhantomInAlerts adds a forged status-change alert for alg
// at version to alerts.json in stateDir, leaving the history
// untouched — the file-only phantom of judge r11 m1. It copies
// the first alert in the file (a genuinely raised one) so the
// phantom is well-formed, changing only the affected algorithms
// and the recorded version.
func plantPhantomInAlerts(t *testing.T, stateDir, alg, version string) {
	t.Helper()
	af := readAlerts(t, stateDir)
	if len(af.Alerts) == 0 {
		t.Fatal("plantPhantomInAlerts: alerts.json is empty, nothing to copy")
	}
	phantom := af.Alerts[0]
	phantom.AffectedAlgorithms = []string{alg}
	phantom.RegistryVersion = version
	af.Alerts = append(af.Alerts, phantom)
	raw, err := json.MarshalIndent(af, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(stateDir, "alerts.json"), string(raw))
}

func TestWatchFileOnlyPhantomInSpanNotPreserved(t *testing.T) {
	// m1 (judge r11): PreserveSpan also preserved a FILE-ONLY
	// phantom inside the span — planting a phantom status-change
	// (ML-KEM-768 @2.0.1) in alerts.json alone, with no history
	// entry, made it stand in the artifact while the gap stood.
	// After the fix the span merge carries forward only alerts
	// corroborated by the history: the phantom is dropped on the
	// version-advancing run, while the genuinely raised HQC-256
	// alert (history entry @2.0.1, inside the span) still stands
	// and the gap still names it on every run.
	store, stateDir, keyFile, scan200, yaml202h, pub, priv := hqcSpanLab(t)

	plantPhantomInAlerts(t, stateDir, "ML-KEM-768", "2.0.1")
	installFeed(t, store, pub, priv, yaml202h)
	for run := 1; run <= 2; run++ {
		code, out, errOut := capture(t, func() int {
			return runWatch([]string{"--scan", scan200, "--store", store, "--verify-key", keyFile, "--state", stateDir})
		})
		if code != 1 {
			t.Fatalf("run %d exit = %d, want 1 (gap alert): %s %s", run, code, out, errOut)
		}
		if strings.Contains(out, "ML-KEM-768") {
			t.Errorf("run %d stdout names the file-only phantom: %s", run, out)
		}
		af := readAlerts(t, stateDir)
		if len(af.Alerts) != 2 {
			t.Fatalf("run %d alerts.json = %d alerts, want 2 (genuine status-change @ 2.0.1 + verification-gap @ 2.0.2)", run, len(af.Alerts))
		}
		var gap *watch.Alert
		for i := range af.Alerts {
			if af.Alerts[i].Type == watch.AlertStatusChange {
				if af.Alerts[i].RegistryVersion != "2.0.1" || len(af.Alerts[i].AffectedAlgorithms) != 1 || af.Alerts[i].AffectedAlgorithms[0] != "HQC-256" {
					t.Errorf("run %d status-change = %+v, want the genuine HQC-256 @ 2.0.1 only", run, af.Alerts[i])
				}
			}
			if af.Alerts[i].Type == watch.AlertVerificationGap {
				gap = &af.Alerts[i]
			}
		}
		if gap == nil {
			t.Fatalf("run %d: no gap alert in alerts.json", run)
		}
		if !strings.Contains(gap.Detail, "1 alert(s) currently on record") || !strings.Contains(gap.Detail, "status-change HQC-256") {
			t.Errorf("run %d gap detail = %q, want it to name the on-record status-change HQC-256", run, gap.Detail)
		}
	}
	st := readWatchState(t, stateDir)
	if len(st.AlertHistory) != 2 {
		t.Errorf("history = %d entries, want 2 (status-change + gap, no duplicates)", len(st.AlertHistory))
	}
}

func TestWatchPhantomInSpanWithEmptiedHistory(t *testing.T) {
	// m1 (judge r11), attack D as judged: the phantom planted
	// in alerts.json with the history emptied. Before the fix
	// the phantom stood in alerts.json alongside the gap on
	// both runs at 2.0.2. After the fix the span merge has
	// nothing to corroborate against, so the phantom — and the
	// genuine HQC alert, whose history is also gone — drop on
	// the version-advancing run; the gap still fires (exit 1)
	// and truthfully says 0 currently on record. No silence is
	// manufactured: the run still reports the gap, and a
	// re-scan re-establishes the baseline.
	store, stateDir, keyFile, scan200, yaml202h, pub, priv := hqcSpanLab(t)

	plantPhantomInAlerts(t, stateDir, "ML-KEM-768", "2.0.1")
	st := readWatchState(t, stateDir)
	st.AlertHistory = []watch.AlertHistoryEntry{}
	raw, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(stateDir, "watch-state.json"), string(raw))

	installFeed(t, store, pub, priv, yaml202h)
	for run := 1; run <= 2; run++ {
		code, out, errOut := capture(t, func() int {
			return runWatch([]string{"--scan", scan200, "--store", store, "--verify-key", keyFile, "--state", stateDir})
		})
		if code != 1 {
			t.Fatalf("run %d exit = %d, want 1 (gap alert): %s %s", run, code, out, errOut)
		}
		if strings.Contains(out, "ML-KEM-768") || strings.Contains(out, "status-change HQC-256") {
			t.Errorf("run %d stdout names an uncorroborated alert: %s", run, out)
		}
		af := readAlerts(t, stateDir)
		if len(af.Alerts) != 1 || af.Alerts[0].Type != watch.AlertVerificationGap {
			t.Fatalf("run %d alerts.json = %+v, want exactly 1 verification-gap alert", run, af.Alerts)
		}
		if !strings.Contains(af.Alerts[0].Detail, "0 alert(s) currently on record") {
			t.Errorf("run %d gap detail = %q, want 0 alert(s) currently on record", run, af.Alerts[0].Detail)
		}
	}
}

func TestWatchRestoredAlertNotResurrected(t *testing.T) {
	// m2 guard (judge r10): the prefix-span preservation must not
	// resurrect an alert the version advance legitimately
	// superseded. This is the r11/r12 restore flow: the ML-KEM
	// alert was re-derived at the ACTIVE version (2.0.2) —
	// outside the unchecked span [2.0.0, 2.0.1] — so the restore
	// at 2.0.3 supersedes it as before. Run 3 at 2.0.3 still
	// names it (the alert is in the file at read time); run 4
	// must say "0 alert(s) currently on record" while the
	// history still holds the genuinely-raised entry. The gap
	// still fires (exit 1) on every run; the weakening is
	// restored, so no live risk is hidden — a re-scan under
	// 2.0.3 finds nothing.
	isolateHome(t)

	yaml201m := downgradeEntry(t, bumpVersion(loadEmbeddedYAML(t), "2.0.1"), "ML-KEM-768", "watch", "medium")
	yaml202e := withFeedManifest(t, bumpVersion(yaml201m, "2.0.2"), "2.0.2", "2026-12-03", "2.0.1", sha256HexOf(yaml201m))
	yaml203g := withFeedManifest(t, bumpVersion(loadEmbeddedYAML(t), "2.0.3"), "2.0.3", "2026-12-03", "2.0.1", sha256HexOf(yaml201m))

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	keyFile := writeKeyFile(t, pub)

	// Baseline state at 2.0.1 with the 2.0.1m bytes as the
	// recorded registry (explicit --registry, like the judge's
	// STm). The baseline scan is genuinely scored under
	// 2.0.1m, or the P2 binding refuses it.
	scan201, _ := rescoreScanUnder(t, yaml201m)
	reg201mPath := filepath.Join(t.TempDir(), "reg-2.0.1m.yaml")
	writeFile(t, reg201mPath, yaml201m)
	stateDir := t.TempDir()
	code, _, errOut := capture(t, func() int {
		return runWatch([]string{"--scan", scan201, "--registry", reg201mPath, "--state", stateDir})
	})
	if code != 0 {
		t.Fatalf("baseline exit = %d, want 0: %s", code, errOut)
	}

	store := t.TempDir()
	installFeed(t, store, pub, priv, yaml201m)
	installFeed(t, store, pub, priv, yaml202e)

	scan200, _ := seedWatchScanAtVersion(t, "2.0.0")
	for run := 1; run <= 2; run++ {
		code, out, errOut := capture(t, func() int {
			return runWatch([]string{"--scan", scan200, "--store", store, "--verify-key", keyFile, "--state", stateDir})
		})
		if code != 1 {
			t.Fatalf("run %d exit = %d, want 1 (alerts): %s %s", run, code, out, errOut)
		}
		af := readAlerts(t, stateDir)
		if len(af.Alerts) != 2 {
			t.Fatalf("run %d alerts.json = %d alerts, want 2 (status-change @ 2.0.2 + verification-gap @ 2.0.2)", run, len(af.Alerts))
		}
		var gap *watch.Alert
		for i := range af.Alerts {
			if af.Alerts[i].Type == watch.AlertVerificationGap {
				gap = &af.Alerts[i]
			}
		}
		if gap == nil {
			t.Fatalf("run %d: no gap alert in alerts.json", run)
		}
		if run == 1 {
			if !strings.Contains(gap.Detail, "0 alert(s) currently on record") {
				t.Errorf("run 1 gap detail = %q, want 0 alert(s) currently on record", gap.Detail)
			}
			continue
		}
		if !strings.Contains(gap.Detail, "1 alert(s) currently on record") || !strings.Contains(gap.Detail, "status-change ML-KEM-768") {
			t.Errorf("run 2 gap detail = %q, want it to name the on-record status-change ML-KEM-768", gap.Detail)
		}
	}

	// Restore at 2.0.3: ML-KEM-768 approved/high again. The feed
	// skips 2.0.2 (manifest chained to 2.0.1), so it installs
	// with the loud chain gap — exactly the reviewer's restore
	// flow.
	installFeedGap(t, store, pub, priv, yaml203g)
	code, out, errOut := capture(t, func() int {
		return runWatch([]string{"--scan", scan200, "--store", store, "--verify-key", keyFile, "--state", stateDir})
	})
	if code != 1 {
		t.Fatalf("run 3 exit = %d, want 1 (gap alert): %s %s", code, out, errOut)
	}
	mustContain(t, out, "verification-gap", "run 3 stdout")
	af := readAlerts(t, stateDir)
	if len(af.Alerts) != 1 || af.Alerts[0].Type != watch.AlertVerificationGap || af.Alerts[0].RegistryVersion != "2.0.3" {
		t.Fatalf("run 3 alerts.json = %+v, want exactly 1 verification-gap @ 2.0.3 (the ML-KEM alert superseded — outside the span)", af.Alerts)
	}
	// Run 3 still names the ML-KEM alert: it was in the file at
	// read time, so the on-record lookup corroborates it.
	if !strings.Contains(af.Alerts[0].Detail, "1 alert(s) currently on record") || !strings.Contains(af.Alerts[0].Detail, "status-change ML-KEM-768") {
		t.Errorf("run 3 gap detail = %q, want it to name the on-record status-change ML-KEM-768", af.Alerts[0].Detail)
	}

	// Run 4: the ML-KEM alert no longer stands in the artifact,
	// so the gap truthfully says 0 currently on record — the
	// fix must not resurrect it. The history still holds the
	// genuinely-raised entry; the gap still fires.
	code, out, errOut = capture(t, func() int {
		return runWatch([]string{"--scan", scan200, "--store", store, "--verify-key", keyFile, "--state", stateDir})
	})
	if code != 1 {
		t.Fatalf("run 4 exit = %d, want 1 (gap alert): %s %s", code, out, errOut)
	}
	af = readAlerts(t, stateDir)
	if len(af.Alerts) != 1 || af.Alerts[0].Type != watch.AlertVerificationGap {
		t.Fatalf("run 4 alerts.json = %+v, want exactly 1 verification-gap alert", af.Alerts)
	}
	if !strings.Contains(af.Alerts[0].Detail, "0 alert(s) currently on record") {
		t.Errorf("run 4 gap detail = %q, want 0 alert(s) currently on record", af.Alerts[0].Detail)
	}
	st := readWatchState(t, stateDir)
	found := false
	for _, h := range st.AlertHistory {
		if h.AlertType == watch.AlertStatusChange && h.RegistryVersion == "2.0.2" {
			found = true
		}
	}
	if !found {
		t.Errorf("history = %+v, want it to still hold the genuinely-raised status-change @ 2.0.2", st.AlertHistory)
	}
}

func TestWatchSigOnlyStoreRefused(t *testing.T) {
	// m1 (judge r8): a store reduced to only its .sig is a
	// damaged store, not an empty one — watch must refuse
	// loudly instead of silently falling back to the embedded
	// registry (which could mask a downgrade the store's
	// registry once held).
	isolateHome(t)
	scan, _ := seedWatchScan(t)
	yaml := loadEmbeddedYAML(t)
	store, pub, _ := writeStore(t, yaml)
	keyFile := writeKeyFile(t, pub)
	if err := os.Remove(filepath.Join(store, "registry.yaml")); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(store, "feed-state.json")); err != nil {
		t.Fatal(err)
	}
	stateDir := t.TempDir()
	code, _, errOut := capture(t, func() int {
		return runWatch([]string{"--scan", scan, "--store", store, "--verify-key", keyFile, "--state", stateDir})
	})
	if code == 0 {
		t.Fatalf("watch with .sig-only store exit = 0, want non-zero (refused)")
	}
	mustContain(t, errOut, "no registry installed", "watch .sig-only stderr")
}

func TestWatchManifestlessRescanRecovers(t *testing.T) {
	// m2 (judge r8): an honest old scan against a manifest-less
	// active registry is refused — that refusal is correct
	// (there is no verified suffix to scope a gap alert to: the
	// transition is wholly unverifiable from signed material).
	// But the refusal message's "(or re-scan under the current
	// registry)" must be true: a genuine re-scan under the
	// manifest-less registry must recover with exit 0 and the
	// state advancing. Before the fix-round-10 cross-check
	// change (start = min(scan, state)) the re-scan was refused
	// too, by the same unverifiable-transition error.
	isolateHome(t)
	yaml201 := loadEmbeddedYAML(t)
	yaml202nm := bumpVersion(yaml201, "2.0.2") // no feed manifest

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	keyFile := writeKeyFile(t, pub)

	// Store holding only the manifest-less 2.0.2 feed.
	store := t.TempDir()
	installFeed(t, store, pub, priv, yaml202nm)

	// Baseline state at 2.0.1 via explicit --registry.
	scan201, _ := seedWatchScan(t)
	reg201Path := filepath.Join(t.TempDir(), "reg-2.0.1.yaml")
	writeFile(t, reg201Path, yaml201)
	stateDir := t.TempDir()
	code, _, errOut := capture(t, func() int {
		return runWatch([]string{"--scan", scan201, "--registry", reg201Path, "--state", stateDir})
	})
	if code != 0 {
		t.Fatalf("baseline exit = %d, want 0: %s", code, errOut)
	}

	// Honest old scan: refused, not gap-alerted.
	scan200, _ := seedWatchScanAtVersion(t, "2.0.0")
	code, _, errOut = capture(t, func() int {
		return runWatch([]string{"--scan", scan200, "--store", store, "--verify-key", keyFile, "--state", stateDir})
	})
	if code == 0 {
		t.Fatalf("old scan vs manifest-less registry exit = 0, want non-zero (refused)")
	}
	mustContain(t, errOut, "cannot be verified", "old-scan refusal stderr")

	// Genuine re-scan under the manifest-less registry recovers.
	scan202, _ := rescoreScanUnder(t, yaml202nm)
	code, out, errOut := capture(t, func() int {
		return runWatch([]string{"--scan", scan202, "--store", store, "--verify-key", keyFile, "--state", stateDir})
	})
	if code != 0 {
		t.Fatalf("re-scan exit = %d, want 0: %s %s", code, out, errOut)
	}
	st := readWatchState(t, stateDir)
	if st.RegistryVersion != "2.0.2" {
		t.Errorf("state version = %q, want 2.0.2 (advanced by the re-scan)", st.RegistryVersion)
	}
}

func TestWatchCrossCheckScanAheadGap(t *testing.T) {
	// Cross-check prefix hole found while fixing judge r8 m2:
	// a state at 2.0.0 established via --registry (source
	// "registry", unbound), a forged last-registry.yaml (2.0.2c
	// bytes — HQC-256 approved/high — relabeled version 2.0.0,
	// with a consistent forged feed_hash), a genuine scan at
	// 2.0.1 (ahead of the state), and a clean store at 2.0.2c.
	// Before the fix the transition resolved at the scan's
	// version, silently skipping the state's span, and the run
	// exited 0 "no alerts" with the real HQC-256 weakening
	// never raised. After the fix the transition starts at
	// min(scan, state), the 2.0.0 -> 2.0.1 prefix is named in
	// the partial, and the run exits 1 with a verification-gap
	// alert for that span.
	isolateHome(t)

	yaml201 := loadEmbeddedYAML(t)
	yaml200h := downgradeEntry(t, bumpVersion(yaml201, "2.0.0"), "HQC-256", "approved", "high")
	// 2.0.2c: the 2.0.0 bytes (HQC-256 approved/high) at 2.0.2,
	// chained to 2.0.1 — built from the embedded base, since
	// bumpVersion only rewrites the 2.0.1 version line.
	yaml202c := withFeedManifest(t, downgradeEntry(t, bumpVersion(yaml201, "2.0.2"), "HQC-256", "approved", "high"), "2.0.2", "2026-12-03", "2.0.1", sha256HexOf(yaml201))

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	keyFile := writeKeyFile(t, pub)

	// Baseline state at 2.0.0 via explicit --registry. The
	// baseline scan is genuinely scored under the 2.0.0 bytes.
	scan200, _ := rescoreScanUnder(t, yaml200h)
	reg200Path := filepath.Join(t.TempDir(), "reg-2.0.0.yaml")
	writeFile(t, reg200Path, yaml200h)
	stateDir := t.TempDir()
	code, _, errOut := capture(t, func() int {
		return runWatch([]string{"--scan", scan200, "--registry", reg200Path, "--state", stateDir})
	})
	if code != 0 {
		t.Fatalf("baseline exit = %d, want 0: %s", code, errOut)
	}

	// Forge the recorded registry: the 2.0.2c bytes (HQC-256
	// approved/high) at version 2.0.0, plus the matching forged
	// feed_hash. The manifest's version must agree with the
	// top-level version (the parser enforces it), so the
	// forged bytes are the 2.0.0 bytes carrying a 2.0.0
	// manifest — the same model the judge's relabeled 2.0.2c
	// bytes carry.
	forged := withFeedManifest(t, yaml200h, "2.0.0", "2026-12-03", "2.0.1", sha256HexOf(yaml201))
	writeFile(t, filepath.Join(stateDir, "last-registry.yaml"), forged)
	rewriteWatchState(t, stateDir, func(st *watch.WatchState) {
		st.FeedHash = feedHashOf(t, forged)
	})

	// Store at 2.0.2c (2.0.1, then 2.0.2c chained to it).
	store := t.TempDir()
	installFeed(t, store, pub, priv, yaml201)
	installFeed(t, store, pub, priv, yaml202c)

	// Genuine scan ahead of the state.
	scan201, _ := seedWatchScanAtVersion(t, "2.0.1")
	code, out, errOut := capture(t, func() int {
		return runWatch([]string{"--scan", scan201, "--store", store, "--verify-key", keyFile, "--state", stateDir})
	})
	if code != 1 {
		t.Fatalf("forged-prefix run exit = %d, want 1 (verification-gap alert): %s %s", code, out, errOut)
	}
	mustContain(t, out, "verification-gap", "forged-prefix stdout")
	mustContain(t, out, "2.0.0 -> 2.0.1", "forged-prefix stdout")
	mustContain(t, out, "0 alert(s) currently on record", "forged-prefix stdout")
	af := readAlerts(t, stateDir)
	if len(af.Alerts) != 1 || af.Alerts[0].Type != watch.AlertVerificationGap {
		t.Fatalf("forged-prefix alerts.json = %+v, want exactly 1 verification-gap alert", af.Alerts)
	}
}
