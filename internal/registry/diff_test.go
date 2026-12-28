package registry

import (
	"testing"

	"github.com/tamtunnel/pqc-scan/internal/model"
)

func testRegistry(entries ...model.AlgorithmEntry) *model.Registry {
	return &model.Registry{Version: "9.9.9", Algorithms: entries}
}

func testEntry(id, family, status, confidence string) model.AlgorithmEntry {
	return model.AlgorithmEntry{
		ID: id, Family: family, Status: status, Confidence: confidence,
		ConfidenceSource: "test", ConfidenceDate: "2026-12-03",
		Role: []string{"key-establishment"},
		ReplacementCandidates: []model.ReplacementCandidate{
			{ID: "HQC-256", Family: "code-based", Note: "backup"},
		},
	}
}

// Note-text-only edits are not semantic: a reworded replacement
// note, size_notes, confidence_source wording and confidence_date
// must diff to nothing (W-5: routine edits never alert).
func TestDiffIgnoresNoteText(t *testing.T) {
	old := testRegistry(testEntry("ML-KEM-768", "structured-lattice", "approved", "high"))
	entry := testEntry("ML-KEM-768", "structured-lattice", "approved", "high")
	entry.ReplacementCandidates[0].Note = "backup (reworded)"
	entry.SizeNotes = "ek 1184 / ct 1088 (reworded)"
	entry.ConfidenceSource = "test (reworded)"
	entry.ConfidenceDate = "2026-12-04"
	entry.Assumption = "Module-LWE (reworded)"
	entry.Standard = "FIPS 203 (reworded)"
	nw := testRegistry(entry)
	if got := Diff(old, nw); len(got) != 0 {
		t.Fatalf("note-only edit diff = %+v, want no entries", got)
	}
}

// A status + confidence downgrade is one entry with both fields,
// sorted by field name.
func TestDiffDowngrade(t *testing.T) {
	old := testRegistry(testEntry("ML-KEM-768", "structured-lattice", "approved", "high"))
	entry := testEntry("ML-KEM-768", "structured-lattice", "watch", "medium")
	entry.ConfidenceSource = "CIRG reassessment 2026-12-03"
	entry.ConfidenceDate = "2026-12-03"
	nw := testRegistry(entry)
	got := Diff(old, nw)
	if len(got) != 1 {
		t.Fatalf("diff = %+v, want exactly 1 entry", got)
	}
	c := got[0]
	if c.Algorithm != "ML-KEM-768" || c.Kind != "changed" {
		t.Fatalf("change = %+v, want ML-KEM-768/changed", c)
	}
	if c.Status != "watch" || c.Confidence != "medium" {
		t.Fatalf("change snapshot = status %q confidence %q, want watch/medium", c.Status, c.Confidence)
	}
	if c.ConfidenceSource != "CIRG reassessment 2026-12-03" || c.ConfidenceDate != "2026-12-03" {
		t.Fatalf("change provenance = %q/%q, want the new source/date", c.ConfidenceSource, c.ConfidenceDate)
	}
	if len(c.Changes) != 2 {
		t.Fatalf("field changes = %+v, want exactly status + confidence", c.Changes)
	}
	if c.Changes[0].Field != "confidence" || c.Changes[0].Old != "high" || c.Changes[0].New != "medium" {
		t.Fatalf("changes[0] = %+v, want confidence high->medium", c.Changes[0])
	}
	if c.Changes[1].Field != "status" || c.Changes[1].Old != "approved" || c.Changes[1].New != "watch" {
		t.Fatalf("changes[1] = %+v, want status approved->watch", c.Changes[1])
	}
}

// Replacement-candidate reorder is a change; candidate note text is
// not; candidate add/remove is a change.
func TestDiffReplacementCandidates(t *testing.T) {
	base := testEntry("ML-KEM-768", "structured-lattice", "approved", "high")
	base.ReplacementCandidates = []model.ReplacementCandidate{
		{ID: "ML-KEM-1024", Family: "structured-lattice", Note: "a"},
		{ID: "HQC-256", Family: "code-based", Note: "b"},
	}
	old := testRegistry(base)

	reordered := base
	reordered.ReplacementCandidates = []model.ReplacementCandidate{
		{ID: "HQC-256", Family: "code-based", Note: "b"},
		{ID: "ML-KEM-1024", Family: "structured-lattice", Note: "a"},
	}
	if got := Diff(old, testRegistry(reordered)); len(got) != 1 || got[0].Changes[0].Field != "replacement_candidates" {
		t.Fatalf("reordered candidates diff = %+v, want 1 replacement_candidates change", got)
	}

	renoted := base
	renoted.ReplacementCandidates = []model.ReplacementCandidate{
		{ID: "ML-KEM-1024", Family: "structured-lattice", Note: "reworded"},
		{ID: "HQC-256", Family: "code-based", Note: "reworded"},
	}
	if got := Diff(old, testRegistry(renoted)); len(got) != 0 {
		t.Fatalf("reworded candidate notes diff = %+v, want no entries", got)
	}
}

// Added and removed algorithms are entries, sorted by algorithm ID
// alongside changes.
func TestDiffAddedRemoved(t *testing.T) {
	old := testRegistry(
		testEntry("AAA-1", "classical", "quantum-vulnerable", "high"),
		testEntry("ML-KEM-768", "structured-lattice", "approved", "high"),
	)
	nw := testRegistry(
		testEntry("ML-KEM-768", "structured-lattice", "watch", "medium"),
		testEntry("ZZZ-9", "code-based", "approved", "high"),
	)
	got := Diff(old, nw)
	if len(got) != 3 {
		t.Fatalf("diff = %+v, want 3 entries", got)
	}
	if got[0].Algorithm != "AAA-1" || got[0].Kind != "removed" {
		t.Fatalf("diff[0] = %+v, want AAA-1/removed", got[0])
	}
	if got[1].Algorithm != "ML-KEM-768" || got[1].Kind != "changed" {
		t.Fatalf("diff[1] = %+v, want ML-KEM-768/changed", got[1])
	}
	if got[2].Algorithm != "ZZZ-9" || got[2].Kind != "added" {
		t.Fatalf("diff[2] = %+v, want ZZZ-9/added", got[2])
	}
}

func TestDiffNilRegistry(t *testing.T) {
	r := testRegistry(testEntry("ML-KEM-768", "structured-lattice", "approved", "high"))
	if got := Diff(nil, r); got != nil {
		t.Fatalf("Diff(nil, r) = %+v, want nil", got)
	}
	if got := Diff(r, nil); got != nil {
		t.Fatalf("Diff(r, nil) = %+v, want nil", got)
	}
	if got := Diff(r, r); len(got) != 0 {
		t.Fatalf("Diff(r, r) = %+v, want no entries", got)
	}
}

// A CA-distrust date appearing (or moving) is material (v1.2):
// watch decides ca-distrust alerts from this diff. Rewording the
// distrust source/announced provenance alone is cosmetic.
func TestDiffCADistrust(t *testing.T) {
	old := testRegistry(testEntry("ECDSA-P256", "classical", "quantum-vulnerable", "high"))
	entry := testEntry("ECDSA-P256", "classical", "quantum-vulnerable", "high")
	entry.CADistrustAfter = "2027-03-15"
	entry.CADistrustSource = "Chrome Root Program announcement 2026-12-03"
	entry.CADistrustAnnounced = "2026-12-03"
	got := Diff(old, testRegistry(entry))
	if len(got) != 1 {
		t.Fatalf("diff = %+v, want exactly 1 entry", got)
	}
	c := got[0]
	if len(c.Changes) != 1 || c.Changes[0].Field != "ca_distrust_after" ||
		c.Changes[0].Old != "" || c.Changes[0].New != "2027-03-15" {
		t.Fatalf("changes = %+v, want ca_distrust_after '' -> 2027-03-15", c.Changes)
	}
	if c.CADistrustAfter != "2027-03-15" || c.CADistrustAnnounced != "2026-12-03" ||
		c.CADistrustSource == "" {
		t.Fatalf("change snapshot must carry distrust provenance: %+v", c)
	}
	// Provenance rewording alone diffs to nothing.
	reworded := entry
	reworded.CADistrustSource = "Chrome Root Program (reworded)"
	if got := Diff(testRegistry(entry), testRegistry(reworded)); len(got) != 0 {
		t.Fatalf("source-reword diff = %+v, want no entries", got)
	}
}

// The root-only distrust date is material the same way: watch
// decides ca-root-distrust alerts from this diff, and the change
// snapshot carries its provenance. Source rewording is cosmetic.
func TestDiffCARootDistrust(t *testing.T) {
	old := testRegistry(testEntry("ECDSA-P256", "classical", "quantum-vulnerable", "high"))
	entry := testEntry("ECDSA-P256", "classical", "quantum-vulnerable", "high")
	entry.CARootDistrustAfter = "2027-02-23"
	entry.CARootDistrustSource = "Microsoft Trusted Root Program announcement 2026-12-04"
	entry.CARootDistrustAnnounced = "2026-12-04"
	got := Diff(old, testRegistry(entry))
	if len(got) != 1 {
		t.Fatalf("diff = %+v, want exactly 1 entry", got)
	}
	c := got[0]
	if len(c.Changes) != 1 || c.Changes[0].Field != "ca_root_distrust_after" ||
		c.Changes[0].Old != "" || c.Changes[0].New != "2027-02-23" {
		t.Fatalf("changes = %+v, want ca_root_distrust_after '' -> 2027-02-23", c.Changes)
	}
	if c.CARootDistrustAfter != "2027-02-23" || c.CARootDistrustAnnounced != "2026-12-04" ||
		c.CARootDistrustSource == "" {
		t.Fatalf("change snapshot must carry root-distrust provenance: %+v", c)
	}
	reworded := entry
	reworded.CARootDistrustSource = "Microsoft Trusted Root Program (reworded)"
	if got := Diff(testRegistry(entry), testRegistry(reworded)); len(got) != 0 {
		t.Fatalf("source-reword diff = %+v, want no entries", got)
	}
}
