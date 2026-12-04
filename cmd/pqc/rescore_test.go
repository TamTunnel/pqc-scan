package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/tamtunnel/pqc-scan/internal/model"
	"github.com/tamtunnel/pqc-scan/internal/registry"
)

// --- fixtures ---

// loadBaselineScan reads the committed baseline.json (39 findings,
// registry 2.0.1, agility 40) into a ScanResult plus its raw bytes.
func loadBaselineScan(t *testing.T) (model.ScanResult, []byte) {
	t.Helper()
	raw, err := os.ReadFile("../../baseline.json")
	if err != nil {
		t.Fatal(err)
	}
	var result model.ScanResult
	if err := json.Unmarshal(raw, &result); err != nil {
		t.Fatal(err)
	}
	return result, raw
}

// writeBaselineScan copies baseline.json into dir as scan.json and
// returns its path plus the input bytes (for the never-overwrite
// check).
func writeBaselineScan(t *testing.T, dir string) (string, []byte) {
	t.Helper()
	_, raw := loadBaselineScan(t)
	path := filepath.Join(dir, "scan.json")
	if err := os.WriteFile(path, raw, 0o644); err != nil {
		t.Fatal(err)
	}
	return path, raw
}

func embeddedYAML(t *testing.T) string {
	t.Helper()
	b, err := os.ReadFile("../../internal/registry/algorithms.yaml")
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// downgradedMLKEM768Registry builds the V-1 scenario registry in
// dir: the embedded algorithms.yaml with ML-KEM-768 downgraded
// approved/high -> watch/medium (CIRG source, dated 2026-12-03)
// and version bumped 2.0.1 -> 2.0.2. Same string-replacement
// approach as the coordinator's V-1 harness.
func downgradedMLKEM768Registry(t *testing.T, dir string) string {
	t.Helper()
	embedded := embeddedYAML(t)
	if strings.Count(embedded, `version: "2.0.1"`) != 1 {
		t.Fatal("version 2.0.1 not found exactly once in algorithms.yaml")
	}
	const mlkemBlock = "  - id: ML-KEM-768\n" +
		"    family: structured-lattice\n" +
		"    assumption: Module-LWE\n" +
		"    standard: FIPS 203\n" +
		"    status: approved\n" +
		"    confidence: high\n" +
		"    confidence_source: \"CIRG initial assessment 2026-11-30; Anthropic 2026-11-30\"\n" +
		"    confidence_date: \"2026-11-30\""
	if strings.Count(embedded, mlkemBlock) != 1 {
		t.Fatal("ML-KEM-768 entry block not found exactly once in algorithms.yaml")
	}
	downgraded := strings.Replace(embedded, `version: "2.0.1"`, `version: "2.0.2"`, 1)
	downgraded = strings.Replace(downgraded, mlkemBlock,
		"  - id: ML-KEM-768\n"+
			"    family: structured-lattice\n"+
			"    assumption: Module-LWE\n"+
			"    standard: FIPS 203\n"+
			"    status: watch\n"+
			"    confidence: medium\n"+
			"    confidence_source: \"CIRG reassessment 2026-12-03\"\n"+
			"    confidence_date: \"2026-12-03\"", 1)
	path := filepath.Join(dir, "registry.yaml")
	if err := os.WriteFile(path, []byte(downgraded), 0o644); err != nil {
		t.Fatal(err)
	}
	return path
}

// cutEntriesRegistry builds a registry with the named algorithm
// entries removed entirely (same block-cutting technique as
// TestScanRegistryMissingAlgorithm). Callers must only cut IDs no
// replacement candidate references.
func cutEntriesRegistry(t *testing.T, dir string, ids ...string) string {
	t.Helper()
	embedded := embeddedYAML(t)
	var kept []string
	skipping := false
	for _, ln := range strings.Split(embedded, "\n") {
		skip := false
		for _, id := range ids {
			if strings.HasPrefix(ln, "  - id: "+id) {
				skip = true
			}
		}
		if skip {
			skipping = true
			continue
		}
		if skipping && strings.HasPrefix(ln, "  - id: ") {
			skipping = false
		}
		if !skipping {
			kept = append(kept, ln)
		}
	}
	path := filepath.Join(dir, "registry.yaml")
	if err := os.WriteFile(path, []byte(strings.Join(kept, "\n")), 0o644); err != nil {
		t.Fatal(err)
	}
	return path
}

func readScanResult(t *testing.T, path string) model.ScanResult {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var result model.ScanResult
	if err := json.Unmarshal(data, &result); err != nil {
		t.Fatal(err)
	}
	return result
}

func readRescoreDiff(t *testing.T, path string) rescoreDiff {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var diff rescoreDiff
	if err := json.Unmarshal(data, &diff); err != nil {
		t.Fatal(err)
	}
	return diff
}

func waveByNumber(t *testing.T, result model.ScanResult, num int) model.Wave {
	t.Helper()
	for _, w := range result.Plan.Waves {
		if w.Number == num {
			return w
		}
	}
	t.Fatalf("no wave %d in plan %+v", num, result.Plan.Waves)
	return model.Wave{}
}

// --- V-1 / W-1: downgrade re-ranks the plan ---

func TestRescoreDowngradeFlipsSignatures(t *testing.T) {
	dir := t.TempDir()
	scanPath, before := writeBaselineScan(t, dir)
	regPath := downgradedMLKEM768Registry(t, dir)
	outDir := filepath.Join(dir, "out")

	code, out, errOut := capture(t, func() int {
		return runRescore([]string{"--scan", scanPath, "--registry", regPath, "--out", outDir})
	})
	if code != 0 {
		t.Fatalf("rescore exit = %d: %s %s", code, out, errOut)
	}
	if !strings.Contains(out, "registry 2.0.2") || !strings.Contains(out, "file:") {
		t.Fatalf("rescore stdout should record the registry used and its version: %q", out)
	}
	for _, name := range []string{"scan.json", "cbom.json", "report.md", "report.html", "board.html", "rescore-diff.json"} {
		if _, err := os.Stat(filepath.Join(outDir, name)); err != nil {
			t.Errorf("rescore did not produce %s: %v", name, err)
		}
	}
	// The input file is never overwritten.
	after, err := os.ReadFile(scanPath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(before, after) {
		t.Fatal("rescore overwrote the input scan.json")
	}

	result := readScanResult(t, filepath.Join(outDir, "scan.json"))
	if result.RegistryVersion != "2.0.2" {
		t.Errorf("RegistryVersion = %q, want 2.0.2", result.RegistryVersion)
	}
	if len(result.Findings) != 39 {
		t.Errorf("findings = %d, want 39 (rescore re-scores, it does not re-scan)", len(result.Findings))
	}
	// Signature wave: pure ML-DSA-65/87 actions flip to composite/dual.
	sig := waveByNumber(t, result, 2)
	composite := 0
	for _, e := range sig.Entries {
		if e.Action == "migrate signatures to ML-DSA-65" || e.Action == "migrate signatures to ML-DSA-87" {
			t.Errorf("signature entry %s still pure: %q", e.FindingID, e.Action)
		}
		if strings.Contains(e.Action, "composite/dual") && (strings.Contains(e.Action, "ML-DSA-65") || strings.Contains(e.Action, "ML-DSA-87")) {
			composite++
		}
	}
	if composite == 0 {
		t.Fatalf("no signature entry flipped to composite/dual ML-DSA: %+v", sig.Entries)
	}

	diff := readRescoreDiff(t, filepath.Join(outDir, "rescore-diff.json"))
	if diff.OldRegistryVersion != "2.0.1" || diff.NewRegistryVersion != "2.0.2" {
		t.Errorf("diff versions = %q -> %q, want 2.0.1 -> 2.0.2", diff.OldRegistryVersion, diff.NewRegistryVersion)
	}
	if !diff.DiffAvailable {
		t.Error("diff should be available: stored 2.0.1 matches the embedded registry")
	}
	if !strings.HasPrefix(diff.RegistrySource, "file:") {
		t.Errorf("diff registry_source = %q, want file:<path>", diff.RegistrySource)
	}
	// V-1 nuance, recorded not fixed: agility is insensitive to a
	// single replacement's confidence drop on this inventory (no
	// ML-KEM findings), so 40 -> 40 with all components unchanged.
	if diff.Agility.Before.Total != 40 || diff.Agility.After.Total != 40 {
		t.Errorf("agility = %d -> %d, want 40 -> 40 (V-1 nuance)", diff.Agility.Before.Total, diff.Agility.After.Total)
	}
	if diff.Agility.Delta.Total != 0 {
		t.Errorf("agility delta = %+v, want all zeros", diff.Agility.Delta)
	}
	// V-1: no finding's Mosca risk moved on this inventory.
	if len(diff.MoscaChanges) != 0 {
		t.Errorf("mosca changes = %+v, want none (V-1: 0/38 moved)", diff.MoscaChanges)
	}
	// The diff names ML-KEM-768 with both field moves, and annotates
	// the signature findings/waves it moved.
	var mlkem *annotatedRegistryChange
	for i := range diff.RegistryChanges {
		if diff.RegistryChanges[i].Algorithm == "ML-KEM-768" {
			mlkem = &diff.RegistryChanges[i]
		}
	}
	if mlkem == nil {
		t.Fatalf("registry changes %+v do not name ML-KEM-768", diff.RegistryChanges)
	}
	if mlkem.Kind != "changed" {
		t.Errorf("ML-KEM-768 kind = %q, want changed", mlkem.Kind)
	}
	fields := map[string][2]string{}
	for _, fc := range mlkem.Changes {
		fields[fc.Field] = [2]string{fc.Old, fc.New}
	}
	if fields["status"] != [2]string{"approved", "watch"} {
		t.Errorf("ML-KEM-768 status change = %v, want approved->watch", fields["status"])
	}
	if fields["confidence"] != [2]string{"high", "medium"} {
		t.Errorf("ML-KEM-768 confidence change = %v, want high->medium", fields["confidence"])
	}
	if len(mlkem.AffectedFindings) == 0 {
		t.Error("ML-KEM-768 change annotates no affected findings, want the flipped signature findings")
	}
	foundWave2 := false
	for _, w := range mlkem.AffectedWaves {
		if w == 2 {
			foundWave2 = true
		}
	}
	if !foundWave2 {
		t.Errorf("ML-KEM-768 affected waves = %v, want wave 2 among them", mlkem.AffectedWaves)
	}
	// Wave 2 re-order is reported with moved entries.
	foundWave2Change := false
	for _, wc := range diff.WaveChanges {
		if wc.Wave == 2 {
			foundWave2Change = true
			if len(wc.Moved) == 0 {
				t.Errorf("wave 2 change has no moved entries: %+v", wc)
			}
		}
	}
	if !foundWave2Change {
		t.Fatalf("wave changes %+v do not include wave 2", diff.WaveChanges)
	}
}

// --- W-12: inventory algorithm removed -> hard error ---

func TestRescoreMissingAlgorithmErrors(t *testing.T) {
	dir := t.TempDir()
	scanPath, _ := writeBaselineScan(t, dir)
	// Baseline names RSA-2048 and SHA-1; cut both from the registry.
	regPath := cutEntriesRegistry(t, dir, "RSA-2048", "SHA-1")
	outDir := filepath.Join(dir, "out")

	code, _, errOut := capture(t, func() int {
		return runRescore([]string{"--scan", scanPath, "--registry", regPath, "--out", outDir})
	})
	if code == 0 {
		t.Fatal("rescore with an inventory algorithm removed exit = 0, want non-zero")
	}
	if !strings.Contains(errOut, "RSA-2048") || !strings.Contains(errOut, "SHA-1") {
		t.Fatalf("rescore error should name every missing algorithm: %q", errOut)
	}
	if _, err := os.Stat(filepath.Join(outDir, "scan.json")); err == nil {
		t.Fatal("failed rescore wrote scan.json anyway")
	}
}

// rescoreResult returns a nil diff when there is no old registry to
// diff against.
func TestRescoreResultNilOldReg(t *testing.T) {
	stored, _ := loadBaselineScan(t)
	reg, err := registry.Load()
	if err != nil {
		t.Fatal(err)
	}
	result, diff, err := rescoreResult(stored, reg, nil, 10, 3)
	if err != nil {
		t.Fatal(err)
	}
	if diff != nil {
		t.Fatalf("diff = %+v, want nil with no old registry", diff)
	}
	if result.RegistryVersion != "2.0.1" {
		t.Errorf("RegistryVersion = %q, want 2.0.1", result.RegistryVersion)
	}
	if len(result.Findings) != len(stored.Findings) {
		t.Errorf("findings = %d, want %d", len(result.Findings), len(stored.Findings))
	}
}

// --- W-18: determinism ---

func TestRescoreDeterministic(t *testing.T) {
	dir := t.TempDir()
	scanPath, _ := writeBaselineScan(t, dir)
	regPath := downgradedMLKEM768Registry(t, dir)
	out1 := filepath.Join(dir, "out1")
	out2 := filepath.Join(dir, "out2")
	for _, out := range []string{out1, out2} {
		if code, _, errOut := capture(t, func() int {
			return runRescore([]string{"--scan", scanPath, "--registry", regPath, "--out", out})
		}); code != 0 {
			t.Fatalf("rescore to %s exit = %d: %s", out, code, errOut)
		}
	}
	for _, name := range []string{"scan.json", "cbom.json", "report.md", "report.html", "board.html", "rescore-diff.json"} {
		b1, err := os.ReadFile(filepath.Join(out1, name))
		if err != nil {
			t.Fatal(err)
		}
		b2, err := os.ReadFile(filepath.Join(out2, name))
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(b1, b2) {
			t.Errorf("%s differs between two identical rescore runs (%d vs %d bytes)", name, len(b1), len(b2))
		}
	}
}

// --- W-5-adjacent: routine edit does not move anything ---

func TestRescoreRoutineEditNoMaterialChange(t *testing.T) {
	dir := t.TempDir()
	scanPath, _ := writeBaselineScan(t, dir)
	embedded := embeddedYAML(t)
	// Only candidate note text changes (9 occurrences), plus the
	// version bump that identifies the new registry.
	if strings.Count(embedded, `note: "FIPS 203 default"`) == 0 {
		t.Fatal("expected candidate note text not found in algorithms.yaml")
	}
	routine := strings.ReplaceAll(embedded, `note: "FIPS 203 default"`, `note: "FIPS 203 default (reworded)"`)
	routine = strings.Replace(routine, `version: "2.0.1"`, `version: "2.0.2"`, 1)
	regPath := filepath.Join(dir, "registry.yaml")
	if err := os.WriteFile(regPath, []byte(routine), 0o644); err != nil {
		t.Fatal(err)
	}
	outDir := filepath.Join(dir, "out")
	code, _, errOut := capture(t, func() int {
		return runRescore([]string{"--scan", scanPath, "--registry", regPath, "--out", outDir})
	})
	if code != 0 {
		t.Fatalf("rescore exit = %d: %s", code, errOut)
	}
	stored, _ := loadBaselineScan(t)
	result := readScanResult(t, filepath.Join(outDir, "scan.json"))
	if result.RegistryVersion != "2.0.2" {
		t.Errorf("RegistryVersion = %q, want 2.0.2", result.RegistryVersion)
	}
	diff := readRescoreDiff(t, filepath.Join(outDir, "rescore-diff.json"))
	if len(diff.RegistryChanges) != 0 {
		t.Errorf("registry changes = %+v, want none for a note-only edit", diff.RegistryChanges)
	}
	if len(diff.MoscaChanges) != 0 || len(diff.WaveChanges) != 0 {
		t.Errorf("mosca/wave changes = %+v / %+v, want none for a note-only edit", diff.MoscaChanges, diff.WaveChanges)
	}
	if diff.Agility.Before != diff.Agility.After {
		t.Errorf("agility moved on a note-only edit: %+v -> %+v", diff.Agility.Before, diff.Agility.After)
	}
	// Plan identical apart from the registry version stamp.
	storedJSON, _ := json.Marshal(stored.Plan.Waves)
	resultJSON, _ := json.Marshal(result.Plan.Waves)
	if !bytes.Equal(storedJSON, resultJSON) {
		t.Error("plan waves moved on a note-only registry edit")
	}
	storedMosca, _ := json.Marshal(stored.Mosca)
	resultMosca, _ := json.Marshal(result.Mosca)
	if !bytes.Equal(storedMosca, resultMosca) {
		t.Error("mosca moved on a note-only registry edit")
	}
}

// --- input validation (runReport pattern) ---

func TestRescoreRejectsCBOM(t *testing.T) {
	dir := seedRepo(t)
	outDir := filepath.Join(dir, "out")
	if err := os.WriteFile(filepath.Join(dir, "rsa.go"), []byte(
		"package main\n\nimport (\n\t\"crypto/rand\"\n\t\"crypto/rsa\"\n)\n\nfunc makeKey() {\n\t_, _ = rsa.GenerateKey(rand.Reader, 2048)\n}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if code, _, errOut := capture(t, func() int {
		return run([]string{"scan", "--out", outDir, dir})
	}); code != 0 {
		t.Fatalf("scan exit = %d: %s", code, errOut)
	}
	cbomPath := filepath.Join(outDir, "cbom.json")
	before, err := os.ReadFile(filepath.Join(outDir, "scan.json"))
	if err != nil {
		t.Fatal(err)
	}
	code, _, errOut := capture(t, func() int {
		return runRescore([]string{"--scan", cbomPath, "--out", filepath.Join(dir, "rescored")})
	})
	if code == 0 {
		t.Fatal("rescore of a CBOM exit = 0, want non-zero")
	}
	if !strings.Contains(errOut, "CycloneDX CBOM") {
		t.Fatalf("rescore CBOM error = %q, want it to name the CBOM", errOut)
	}
	after, err := os.ReadFile(filepath.Join(outDir, "scan.json"))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(before, after) {
		t.Fatal("rescore with a CBOM input overwrote scan.json")
	}
}

func TestRescoreRejectsMissingFindings(t *testing.T) {
	dir := t.TempDir()
	for name, content := range map[string]string{
		"nofield":  `{"root": ".", "registry_version": "2.0.1"}`,
		"nullfind": `{"root": ".", "registry_version": "2.0.1", "findings": null}`,
	} {
		path := filepath.Join(dir, name+".json")
		if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
		code, _, errOut := capture(t, func() int {
			return runRescore([]string{"--scan", path, "--out", filepath.Join(dir, name+"-out")})
		})
		if code == 0 {
			t.Fatalf("rescore of %s exit = 0, want non-zero", name)
		}
		if !strings.Contains(errOut, "findings") {
			t.Fatalf("rescore of %s error = %q, want it to name the findings list", name, errOut)
		}
	}
}

// --- strict parser: no fallback to embedded ---

func TestRescoreBadRegistryNoFallback(t *testing.T) {
	dir := t.TempDir()
	scanPath, _ := writeBaselineScan(t, dir)
	badPath := filepath.Join(dir, "bad.yaml")
	if err := os.WriteFile(badPath, []byte("version: \"9.9.9\"\nbogus_key: true\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	outDir := filepath.Join(dir, "out")
	code, _, errOut := capture(t, func() int {
		return runRescore([]string{"--scan", scanPath, "--registry", badPath, "--out", outDir})
	})
	if code == 0 {
		t.Fatal("rescore with an unparsable --registry exit = 0, want non-zero")
	}
	if !strings.Contains(errOut, "unknown top-level key") {
		t.Fatalf("rescore error = %q, want the strict parser's error, not a fallback", errOut)
	}
	if _, err := os.Stat(filepath.Join(outDir, "scan.json")); err == nil {
		t.Fatal("failed rescore wrote scan.json anyway (silent embedded fallback?)")
	}
}

// --- defaults: out dir, store, old-registry ---

func TestRescoreDefaultOutIsRescoreSubdir(t *testing.T) {
	dir := t.TempDir()
	scanPath, before := writeBaselineScan(t, dir)
	if code, _, errOut := capture(t, func() int {
		return runRescore([]string{"--scan", scanPath})
	}); code != 0 {
		t.Fatalf("rescore exit = %d: %s", code, errOut)
	}
	outDir := filepath.Join(dir, "rescore")
	for _, name := range []string{"scan.json", "cbom.json", "report.md", "report.html", "board.html", "rescore-diff.json"} {
		if _, err := os.Stat(filepath.Join(outDir, name)); err != nil {
			t.Errorf("default --out did not produce %s: %v", name, err)
		}
	}
	after, err := os.ReadFile(scanPath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(before, after) {
		t.Fatal("rescore overwrote the input scan.json")
	}
	// An explicit --out equal to the input dir is refused.
	code, _, errOut := capture(t, func() int {
		return runRescore([]string{"--scan", scanPath, "--out", dir})
	})
	if code == 0 {
		t.Fatal("rescore with --out equal to the input dir exit = 0, want non-zero")
	}
	if !strings.Contains(errOut, "overwrite the input") {
		t.Fatalf("rescore --out refusal = %q, want it to name the overwrite", errOut)
	}
}

func TestRescoreStoreRegistry(t *testing.T) {
	dir := t.TempDir()
	scanPath, _ := writeBaselineScan(t, dir)

	// Store holding the downgraded registry: it wins over embedded.
	// A real store (registry.yaml + feed-state.json with the matching
	// hash, as `pqc registry update` installs it) — a registry.yaml
	// on its own is an inconsistent store and is refused (B2).
	tmp := t.TempDir()
	regPath := downgradedMLKEM768Registry(t, tmp)
	yaml, err := os.ReadFile(regPath)
	if err != nil {
		t.Fatal(err)
	}
	storeDir, pub, _ := writeStore(t, string(yaml))
	keyFile := writeKeyFile(t, pub)
	outDir := filepath.Join(dir, "out")
	code, out, errOut := capture(t, func() int {
		return runRescore([]string{"--scan", scanPath, "--store", storeDir, "--verify-key", keyFile, "--out", outDir})
	})
	if code != 0 {
		t.Fatalf("rescore --store exit = %d: %s %s", code, out, errOut)
	}
	result := readScanResult(t, filepath.Join(outDir, "scan.json"))
	if result.RegistryVersion != "2.0.2" {
		t.Errorf("RegistryVersion = %q, want 2.0.2 from the store registry", result.RegistryVersion)
	}
	if !strings.Contains(out, "store:") {
		t.Errorf("rescore stdout should record the store source: %q", out)
	}

	// Empty store dir: falls through to the embedded registry.
	emptyStore := filepath.Join(dir, "empty-store")
	if err := os.MkdirAll(emptyStore, 0o755); err != nil {
		t.Fatal(err)
	}
	outDir2 := filepath.Join(dir, "out2")
	code, out, errOut = capture(t, func() int {
		return runRescore([]string{"--scan", scanPath, "--store", emptyStore, "--out", outDir2})
	})
	if code != 0 {
		t.Fatalf("rescore with empty --store exit = %d: %s %s", code, out, errOut)
	}
	result = readScanResult(t, filepath.Join(outDir2, "scan.json"))
	if result.RegistryVersion != "2.0.1" {
		t.Errorf("RegistryVersion = %q, want 2.0.1 (embedded fallback for an empty store)", result.RegistryVersion)
	}
	if !strings.Contains(out, "embedded") {
		t.Errorf("rescore stdout should record the embedded source: %q", out)
	}
}

// TestRescoreTamperedStoreRegistryRefused (B2): a store registry
// edited in place after install — hash no longer matching
// feed-state.json — is refused loudly, never silently re-scored
// against. The reviewer's repro: install the downgraded 2.0.2 feed,
// restore ML-KEM-768 to approved/high in place, rescore must fail
// while the same store's hash still matches nothing.
func TestRescoreTamperedStoreRegistryRefused(t *testing.T) {
	dir := t.TempDir()
	scanPath, _ := writeBaselineScan(t, dir)

	tmp := t.TempDir()
	regPath := downgradedMLKEM768Registry(t, tmp)
	yaml, err := os.ReadFile(regPath)
	if err != nil {
		t.Fatal(err)
	}
	storeDir, pub, _ := writeStore(t, string(yaml))
	keyFile := writeKeyFile(t, pub)

	// Sanity: the untampered store rescores fine.
	outDir := filepath.Join(dir, "out-good")
	code, _, errOut := capture(t, func() int {
		return runRescore([]string{"--scan", scanPath, "--store", storeDir, "--verify-key", keyFile, "--out", outDir})
	})
	if code != 0 {
		t.Fatalf("rescore against the good store exit = %d: %s", code, errOut)
	}

	// Tamper: restore ML-KEM-768 to approved/high in place, version
	// unchanged, feed-state.json untouched — exactly the reviewer's
	// repro. The installed file is now the embedded registry with
	// only its version bumped to 2.0.2.
	restored := bumpVersion(loadEmbeddedYAML(t), "2.0.2")
	writeFile(t, filepath.Join(storeDir, "registry.yaml"), restored)

	outDir2 := filepath.Join(dir, "out-tampered")
	code, _, errOut = capture(t, func() int {
		return runRescore([]string{"--scan", scanPath, "--store", storeDir, "--verify-key", keyFile, "--out", outDir2})
	})
	if code != 1 {
		t.Fatalf("rescore against the tampered store exit = %d, want 1", code)
	}
	mustContain(t, errOut, "store inconsistent", "tampered-store stderr")
	if _, err := os.Stat(filepath.Join(outDir2, "scan.json")); !os.IsNotExist(err) {
		t.Errorf("rescore wrote outputs against a tampered store")
	}
}

func TestRescoreOldRegistryFlagAndUnavailableDiff(t *testing.T) {
	dir := t.TempDir()
	scanPath, _ := writeBaselineScan(t, dir)
	regPath := downgradedMLKEM768Registry(t, dir)

	// Explicit --old-registry (a copy of the embedded registry):
	// diff available, old 2.0.1 -> new 2.0.2.
	embeddedPath := filepath.Join(dir, "old.yaml")
	embedded, err := os.ReadFile("../../internal/registry/algorithms.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(embeddedPath, embedded, 0o644); err != nil {
		t.Fatal(err)
	}
	outDir := filepath.Join(dir, "out")
	code, _, errOut := capture(t, func() int {
		return runRescore([]string{"--scan", scanPath, "--registry", regPath, "--old-registry", embeddedPath, "--out", outDir})
	})
	if code != 0 {
		t.Fatalf("rescore --old-registry exit = %d: %s", code, errOut)
	}
	diff := readRescoreDiff(t, filepath.Join(outDir, "rescore-diff.json"))
	if !diff.DiffAvailable || diff.OldRegistryVersion != "2.0.1" || diff.NewRegistryVersion != "2.0.2" {
		t.Errorf("diff with --old-registry = %+v, want available 2.0.1 -> 2.0.2", diff)
	}

	// Stored scan whose registry version matches nothing and no
	// --old-registry: rescore still succeeds, but the diff is
	// reported unavailable — never invented.
	stored, raw := loadBaselineScan(t)
	_ = stored
	unknown := strings.Replace(string(raw), `"registry_version": "2.0.1"`, `"registry_version": "9.9.9"`, 1)
	unknownPath := filepath.Join(dir, "unknown.json")
	if err := os.WriteFile(unknownPath, []byte(unknown), 0o644); err != nil {
		t.Fatal(err)
	}
	outDir2 := filepath.Join(dir, "out2")
	code, out, errOut := capture(t, func() int {
		return runRescore([]string{"--scan", unknownPath, "--registry", regPath, "--out", outDir2})
	})
	if code != 0 {
		t.Fatalf("rescore with unknown stored version exit = %d: %s %s", code, out, errOut)
	}
	diff = readRescoreDiff(t, filepath.Join(outDir2, "rescore-diff.json"))
	if diff.DiffAvailable {
		t.Error("diff should be unavailable when no old registry can be established")
	}
	if diff.OldRegistryVersion != "9.9.9" || len(diff.RegistryChanges) != 0 {
		t.Errorf("unavailable diff = old %q changes %+v, want old 9.9.9 and no invented changes", diff.OldRegistryVersion, diff.RegistryChanges)
	}
	if !strings.Contains(out, "diff unavailable") {
		t.Errorf("rescore stdout should say the diff is unavailable: %q", out)
	}
}

// --- v1.1 judge fix-round regressions (M1, M2, M3) ---

func TestRescoreTamperedStoreWithRecomputedHashRefused(t *testing.T) {
	// M1, the judge's repro via rescore: install the downgraded
	// 2.0.2 feed, restore ML-KEM-768 to approved/high in place,
	// recompute the SHA-256 in feed-state.json, keep the stale
	// .sig. Rescore must refuse with a check 1 (signature) error
	// and write no outputs.
	dir := t.TempDir()
	scanPath, _ := writeBaselineScan(t, dir)
	tmp := t.TempDir()
	regPath := downgradedMLKEM768Registry(t, tmp)
	yaml, err := os.ReadFile(regPath)
	if err != nil {
		t.Fatal(err)
	}
	storeDir, pub, _ := writeStore(t, string(yaml))
	keyFile := writeKeyFile(t, pub)
	// Sanity: the untampered store rescores fine.
	outDir := filepath.Join(dir, "out-good")
	code, _, errOut := capture(t, func() int {
		return runRescore([]string{"--scan", scanPath, "--store", storeDir, "--verify-key", keyFile, "--out", outDir})
	})
	if code != 0 {
		t.Fatalf("rescore against the good store exit = %d: %s", code, errOut)
	}
	// Tamper: restore the embedded registry (version bumped) in
	// place, recompute the hash, keep the stale .sig.
	restored := bumpVersion(loadEmbeddedYAML(t), "2.0.2")
	writeFile(t, filepath.Join(storeDir, "registry.yaml"), restored)
	rewriteStoreHash(t, storeDir)
	outDir2 := filepath.Join(dir, "out-tampered")
	code, _, errOut = capture(t, func() int {
		return runRescore([]string{"--scan", scanPath, "--store", storeDir, "--verify-key", keyFile, "--out", outDir2})
	})
	if code != 1 {
		t.Fatalf("rescore against the tampered store exit = %d, want 1", code)
	}
	mustContain(t, errOut, "check 1", "tampered-store stderr")
	if _, err := os.Stat(filepath.Join(outDir2, "scan.json")); !os.IsNotExist(err) {
		t.Errorf("rescore wrote outputs against a tampered store")
	}
}

func TestRescoreRollbackStoreRefused(t *testing.T) {
	// M2: rescore the baseline scan under the downgraded 2.0.2
	// registry (via --registry), then roll the store back to a
	// legitimately-signed 2.0.1 store. The second rescore must
	// refuse loudly — never silently re-score the alerted registry
	// as sound.
	dir := t.TempDir()
	scanPath, _ := writeBaselineScan(t, dir)
	tmp := t.TempDir()
	regPath := downgradedMLKEM768Registry(t, tmp)
	outDir := filepath.Join(dir, "out-202")
	code, _, errOut := capture(t, func() int {
		return runRescore([]string{"--scan", scanPath, "--registry", regPath, "--out", outDir})
	})
	if code != 0 {
		t.Fatalf("rescore under 2.0.2 exit = %d: %s", code, errOut)
	}
	rescoredPath := filepath.Join(outDir, "scan.json")
	rescored := readScanResult(t, rescoredPath)
	if rescored.RegistryVersion != "2.0.2" {
		t.Fatalf("rescored RegistryVersion = %q, want 2.0.2", rescored.RegistryVersion)
	}
	// Roll back: a legitimately-signed 2.0.1 store.
	storeDir, pub, _ := writeStore(t, loadEmbeddedYAML(t))
	keyFile := writeKeyFile(t, pub)
	outDir2 := filepath.Join(dir, "out-rollback")
	code, _, errOut = capture(t, func() int {
		return runRescore([]string{"--scan", rescoredPath, "--store", storeDir, "--verify-key", keyFile, "--out", outDir2})
	})
	if code != 1 {
		t.Fatalf("rollback rescore exit = %d, want 1 (refusal)", code)
	}
	mustContain(t, errOut, "older than the registry version the stored scan was scored under", "rollback stderr")
	if _, err := os.Stat(filepath.Join(outDir2, "scan.json")); !os.IsNotExist(err) {
		t.Errorf("rescore wrote outputs against a rolled-back store")
	}
}

func TestRescoreStoreKeyFingerprint(t *testing.T) {
	// M3: rescore enforces the same key-fingerprint binding watch
	// does. A store signed by a test key is refused under the
	// default (embedded) key, and re-scores fine under --verify-key
	// naming its key.
	dir := t.TempDir()
	scanPath, _ := writeBaselineScan(t, dir)
	tmp := t.TempDir()
	regPath := downgradedMLKEM768Registry(t, tmp)
	yaml, err := os.ReadFile(regPath)
	if err != nil {
		t.Fatal(err)
	}
	storeDir, pub, _ := writeStore(t, string(yaml))
	// Default key (embedded): refused loudly.
	outDir := filepath.Join(dir, "out-default-key")
	code, _, errOut := capture(t, func() int {
		return runRescore([]string{"--scan", scanPath, "--store", storeDir, "--out", outDir})
	})
	if code != 1 {
		t.Fatalf("rescore under the wrong key exit = %d, want 1", code)
	}
	mustContain(t, errOut, "key fingerprint mismatch", "key-mismatch stderr")
	mustContain(t, errOut, "possible silent key swap", "key-mismatch stderr")
	// --verify-key naming the store's key: re-scores fine.
	keyFile := writeKeyFile(t, pub)
	outDir2 := filepath.Join(dir, "out-verify-key")
	code, _, errOut = capture(t, func() int {
		return runRescore([]string{"--scan", scanPath, "--store", storeDir, "--verify-key", keyFile, "--out", outDir2})
	})
	if code != 0 {
		t.Fatalf("rescore under --verify-key exit = %d: %s", code, errOut)
	}
	result := readScanResult(t, filepath.Join(outDir2, "scan.json"))
	if result.RegistryVersion != "2.0.2" {
		t.Errorf("RegistryVersion = %q, want 2.0.2 from the store registry", result.RegistryVersion)
	}
}

func TestRescoreForgedStateVersionRefused(t *testing.T) {
	// Judge r2 M1 via rescore: rescore the baseline scan under
	// the downgraded 2.0.2 registry, then roll the store back to
	// a legitimately-signed 2.0.1 store with the state version
	// forged to the anchor ("2.0.2"). Rescore must refuse at
	// load and write no outputs — the rollback check reads the
	// signed registry version now, and LoadStore binds the state
	// to it.
	dir := t.TempDir()
	scanPath, _ := writeBaselineScan(t, dir)
	tmp := t.TempDir()
	regPath := downgradedMLKEM768Registry(t, tmp)
	outDir := filepath.Join(dir, "out-202")
	code, _, errOut := capture(t, func() int {
		return runRescore([]string{"--scan", scanPath, "--registry", regPath, "--out", outDir})
	})
	if code != 0 {
		t.Fatalf("rescore under 2.0.2 exit = %d: %s", code, errOut)
	}
	rescoredPath := filepath.Join(outDir, "scan.json")
	rescored := readScanResult(t, rescoredPath)
	if rescored.RegistryVersion != "2.0.2" {
		t.Fatalf("rescored RegistryVersion = %q, want 2.0.2", rescored.RegistryVersion)
	}
	// Roll back + forge the state version to the anchor.
	storeDir, pub, _ := writeStore(t, loadEmbeddedYAML(t))
	keyFile := writeKeyFile(t, pub)
	rewriteStoreState(t, storeDir, func(fs *registry.FeedState) { fs.Version = "2.0.2" })
	outDir2 := filepath.Join(dir, "out-forged")
	code, _, errOut = capture(t, func() int {
		return runRescore([]string{"--scan", rescoredPath, "--store", storeDir, "--verify-key", keyFile, "--out", outDir2})
	})
	if code != 1 {
		t.Fatalf("forged-version rescore exit = %d, want 1 (refusal)", code)
	}
	mustContain(t, errOut, "records version", "forged-version stderr")
	if _, err := os.Stat(filepath.Join(outDir2, "scan.json")); !os.IsNotExist(err) {
		t.Errorf("rescore wrote outputs against a forged-version store")
	}
}

func TestRescoreMissingScanRegistryVersionRefused(t *testing.T) {
	// Judge r2 m2: a stored scan with no recorded registry version
	// carries no rollback anchor, so a store registry must not be
	// used against it — fail-closed, never silent acceptance.
	dir := t.TempDir()
	_, raw := loadBaselineScan(t)
	noversion := strings.Replace(string(raw), `"registry_version": "2.0.1"`, `"registry_version": ""`, 1)
	if noversion == string(raw) {
		t.Fatal("baseline scan has no registry_version to blank")
	}
	noversionPath := filepath.Join(dir, "noversion.json")
	if err := os.WriteFile(noversionPath, []byte(noversion), 0o644); err != nil {
		t.Fatal(err)
	}
	storeDir, pub, _ := writeStore(t, loadEmbeddedYAML(t))
	keyFile := writeKeyFile(t, pub)
	outDir := filepath.Join(dir, "out")
	code, _, errOut := capture(t, func() int {
		return runRescore([]string{"--scan", noversionPath, "--store", storeDir, "--verify-key", keyFile, "--out", outDir})
	})
	if code != 1 {
		t.Fatalf("rescore with unversioned scan exit = %d, want 1 (refusal)", code)
	}
	mustContain(t, errOut, "no registry version", "unversioned-scan stderr")
	if _, err := os.Stat(filepath.Join(outDir, "scan.json")); !os.IsNotExist(err) {
		t.Errorf("rescore wrote outputs against an unversioned scan")
	}
}

func TestRescoreEmptiedStoreFallbackRefused(t *testing.T) {
	// Judge r3 M2 via rescore: rescore the baseline scan under
	// the downgraded 2.0.2 registry (via --registry), then empty
	// the store — delete registry.yaml + feed-state.json, or the
	// whole store directory. The next rescore must refuse loudly
	// (the embedded registry 2.0.1 is older than the 2.0.2 the
	// stored scan was scored under) and write no outputs. The
	// legitimate embedded path is unaffected: re-scoring the
	// baseline scan (2.0.1) with an empty store exits 0 — anchor
	// equals resolved version, so no regression.
	//
	// m1 (judge r8) splits the two variants: a store reduced
	// to only its .sig is a damaged store, refused at the store
	// load ("no registry installed") before any fallback — so
	// the baseline rescore refuses there too. Only a genuinely
	// absent store falls through to embedded.
	for _, variant := range []string{"files", "dir"} {
		dir := t.TempDir()
		scanPath, _ := writeBaselineScan(t, dir)
		tmp := t.TempDir()
		regPath := downgradedMLKEM768Registry(t, tmp)
		outDir := filepath.Join(dir, "out-202")
		code, _, errOut := capture(t, func() int {
			return runRescore([]string{"--scan", scanPath, "--registry", regPath, "--out", outDir})
		})
		if code != 0 {
			t.Fatalf("[%s] rescore under 2.0.2 exit = %d: %s", variant, code, errOut)
		}
		rescoredPath := filepath.Join(outDir, "scan.json")
		// Empty the store (a 2.0.1 store, emptied — its contents
		// no longer matter, only its absence does).
		storeDir, pub, _ := writeStore(t, loadEmbeddedYAML(t))
		keyFile := writeKeyFile(t, pub)
		if variant == "files" {
			if err := os.Remove(filepath.Join(storeDir, "registry.yaml")); err != nil {
				t.Fatal(err)
			}
			if err := os.Remove(filepath.Join(storeDir, "feed-state.json")); err != nil {
				t.Fatal(err)
			}
		} else {
			if err := os.RemoveAll(storeDir); err != nil {
				t.Fatal(err)
			}
		}
		outDir2 := filepath.Join(dir, "out-emptied")
		code, _, errOut = capture(t, func() int {
			return runRescore([]string{"--scan", rescoredPath, "--store", storeDir, "--verify-key", keyFile, "--out", outDir2})
		})
		if code != 1 {
			t.Fatalf("[%s] emptied-store rescore exit = %d, want 1 (refusal)", variant, code)
		}
		if variant == "files" {
			// m1 (judge r8): lone .sig is a damaged store.
			mustContain(t, errOut, "no registry installed", "emptied-store stderr")
		} else {
			mustContain(t, errOut, "older than the registry version the stored scan was scored under", "emptied-store stderr")
		}
		if _, err := os.Stat(filepath.Join(outDir2, "scan.json")); !os.IsNotExist(err) {
			t.Errorf("[%s] rescore wrote outputs against an emptied store", variant)
		}
		// Legitimate embedded path: the baseline scan (2.0.1)
		// against the empty store exits 0. A lone .sig is not
		// an empty store (m1): the baseline rescore refuses
		// there too.
		if variant == "files" {
			outDir3 := filepath.Join(dir, "out-baseline")
			code, _, errOut = capture(t, func() int {
				return runRescore([]string{"--scan", scanPath, "--store", storeDir, "--verify-key", keyFile, "--out", outDir3})
			})
			if code == 0 {
				t.Fatalf("[%s] baseline rescore with .sig-only store exit = 0, want non-zero (refused)", variant)
			}
			mustContain(t, errOut, "no registry installed", "baseline .sig-only stderr")
			continue
		}
		outDir3 := filepath.Join(dir, "out-baseline")
		code, _, errOut = capture(t, func() int {
			return runRescore([]string{"--scan", scanPath, "--store", storeDir, "--verify-key", keyFile, "--out", outDir3})
		})
		if code != 0 {
			t.Fatalf("[%s] baseline rescore with empty store exit = %d, want 0: %s", variant, code, errOut)
		}
	}
}

func TestRescoreSigOnlyStoreRefused(t *testing.T) {
	// m1 (judge r8): a store reduced to only its .sig is a
	// damaged store, not an empty one — rescore must refuse
	// loudly instead of silently falling back to the embedded
	// registry (which could mask a downgrade the store's
	// registry once held). An empty store dir still falls
	// through to embedded (TestRescoreStoreRegistry); a lone
	// .sig proves a store existed and lost its registry.
	dir := t.TempDir()
	scanPath, _ := writeBaselineScan(t, dir)
	storeDir, pub, _ := writeStore(t, loadEmbeddedYAML(t))
	keyFile := writeKeyFile(t, pub)
	if err := os.Remove(filepath.Join(storeDir, "registry.yaml")); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(storeDir, "feed-state.json")); err != nil {
		t.Fatal(err)
	}
	outDir := filepath.Join(dir, "out")
	code, _, errOut := capture(t, func() int {
		return runRescore([]string{"--scan", scanPath, "--store", storeDir, "--verify-key", keyFile, "--out", outDir})
	})
	if code == 0 {
		t.Fatalf("rescore with .sig-only store exit = 0, want non-zero (refused)")
	}
	mustContain(t, errOut, "no registry installed", "rescore .sig-only stderr")
	if _, err := os.Stat(filepath.Join(outDir, "scan.json")); !os.IsNotExist(err) {
		t.Errorf("rescore wrote outputs against a .sig-only store")
	}
}
