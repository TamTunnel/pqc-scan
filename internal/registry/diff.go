// Semantic registry diff.
//
// Diff compares two registries field by field and reports only
// material moves: status, confidence, family, role, swap cost,
// deprecation/disallowance dates, CA-distrust dates, and
// replacement-candidate sets
// (IDs and families, in registry order — a reorder is a change).
// Cosmetic edits produce no entry at all: note text (including
// replacement-candidate notes), size_notes, confidence_source /
// confidence_date wording, ca_distrust_source /
// ca_distrust_announced and ca_root_distrust_source /
// ca_root_distrust_announced wording, assumption and standard strings
// are not semantic, so a reformatted or reworded registry with
// identical semantics diffs to nothing (ASSESSMENT-watch-v1.1 §5:
// routine edits never alert). Added and removed algorithms are entries too — the
// caller decides whether an addition matters (an added algorithm
// nothing uses is noise); a removal of an inventory algorithm is a
// hard error upstream (rescoreResult, W-12), never a silent drop.
//
// The result is sorted by algorithm ID, so the same two registries
// always produce the same diff bytes (W-18).
package registry

import (
	"fmt"
	"sort"
	"strings"

	"github.com/tamtunnel/pqc-scan/internal/model"
)

// FieldChange is one semantic field that moved on one algorithm.
type FieldChange struct {
	Field string `json:"field"` // status | confidence | family | role | swap_cost | deprecated_after | disallowed_after | ca_distrust_after | ca_root_distrust_after | replacement_candidates
	Old   string `json:"old"`
	New   string `json:"new"`
}

// RegistryChange is one algorithm's semantic move between two
// registries. Kind is "changed", "added" or "removed". For "changed",
// Changes lists the material fields that moved (sorted by field);
// Family/Status/Confidence/ConfidenceSource/ConfidenceDate and the
// CADistrust* fields carry the NEW entry's values (the OLD entry's
// for "removed", the new entry's for "added"), so an alert can cite
// the current state and its provenance without a second lookup.
type RegistryChange struct {
	Algorithm        string        `json:"algorithm"`
	Kind             string        `json:"kind"` // changed | added | removed
	Changes          []FieldChange `json:"changes,omitempty"`
	Family           string        `json:"family,omitempty"`
	Status           string        `json:"status,omitempty"`
	Confidence       string        `json:"confidence,omitempty"`
	ConfidenceSource string        `json:"confidence_source,omitempty"`
	ConfidenceDate   string        `json:"confidence_date,omitempty"`
	// CADistrust* is the entry's CA-distrust date and provenance
	// (v1.2), carried for the watch ca-distrust alert.
	CADistrustAfter     string `json:"ca_distrust_after,omitempty"`
	CADistrustSource    string `json:"ca_distrust_source,omitempty"`
	CADistrustAnnounced string `json:"ca_distrust_announced,omitempty"`
	// CARootDistrust* is the root-only counterpart (Windows
	// P-256 roots, 2027-02-23), carried for the watch
	// ca-root-distrust alert.
	CARootDistrustAfter     string `json:"ca_root_distrust_after,omitempty"`
	CARootDistrustSource    string `json:"ca_root_distrust_source,omitempty"`
	CARootDistrustAnnounced string `json:"ca_root_distrust_announced,omitempty"`
}

// Detail renders the change's field moves as one line, e.g.
// "confidence high -> medium; status approved -> watch" (an added
// or removed algorithm renders as "added <id>" / "removed <id>").
// It is the single rendering shared by alertLine (which renders
// the deciding diff's moves) and DecideAlerts (which carries it on
// the alert), so a re-raised alert prints its real description
// even when the diff being printed is a different, empty one
// (m2, review r6) — the two can never drift apart.
func (c RegistryChange) Detail() string {
	var moves []string
	for _, fc := range c.Changes {
		moves = append(moves, fmt.Sprintf("%s %s -> %s", fc.Field, fc.Old, fc.New))
	}
	if c.Kind == "added" || c.Kind == "removed" {
		moves = append(moves, fmt.Sprintf("%s %s", c.Kind, c.Algorithm))
	}
	return strings.Join(moves, "; ")
}

// Diff returns the semantic diff of old vs new, sorted by algorithm
// ID. It returns nil when either registry is nil or when nothing
// material moved. A nil old registry means "no baseline to diff
// against" — the caller reports the diff as unavailable rather than
// inventing one.
func Diff(old, new *model.Registry) []RegistryChange {
	if old == nil || new == nil {
		return nil
	}
	oldByID := make(map[string]model.AlgorithmEntry, len(old.Algorithms))
	for _, e := range old.Algorithms {
		oldByID[e.ID] = e
	}
	newByID := make(map[string]model.AlgorithmEntry, len(new.Algorithms))
	for _, e := range new.Algorithms {
		newByID[e.ID] = e
	}
	ids := make(map[string]bool, len(oldByID)+len(newByID))
	for id := range oldByID {
		ids[id] = true
	}
	for id := range newByID {
		ids[id] = true
	}
	sortedIDs := make([]string, 0, len(ids))
	for id := range ids {
		sortedIDs = append(sortedIDs, id)
	}
	sort.Strings(sortedIDs)

	var out []RegistryChange
	for _, id := range sortedIDs {
		o, inOld := oldByID[id]
		n, inNew := newByID[id]
		switch {
		case inOld && !inNew:
			out = append(out, RegistryChange{
				Algorithm: id, Kind: "removed",
				Family: o.Family, Status: o.Status, Confidence: o.Confidence,
				ConfidenceSource: o.ConfidenceSource, ConfidenceDate: o.ConfidenceDate,
				CADistrustAfter: o.CADistrustAfter, CADistrustSource: o.CADistrustSource,
				CADistrustAnnounced: o.CADistrustAnnounced,
				CARootDistrustAfter: o.CARootDistrustAfter, CARootDistrustSource: o.CARootDistrustSource,
				CARootDistrustAnnounced: o.CARootDistrustAnnounced,
			})
		case !inOld && inNew:
			out = append(out, RegistryChange{
				Algorithm: id, Kind: "added",
				Family: n.Family, Status: n.Status, Confidence: n.Confidence,
				ConfidenceSource: n.ConfidenceSource, ConfidenceDate: n.ConfidenceDate,
				CADistrustAfter: n.CADistrustAfter, CADistrustSource: n.CADistrustSource,
				CADistrustAnnounced: n.CADistrustAnnounced,
				CARootDistrustAfter: n.CARootDistrustAfter, CARootDistrustSource: n.CARootDistrustSource,
				CARootDistrustAnnounced: n.CARootDistrustAnnounced,
			})
		default:
			if changes := diffEntry(o, n); len(changes) > 0 {
				out = append(out, RegistryChange{
					Algorithm: id, Kind: "changed", Changes: changes,
					Family: n.Family, Status: n.Status, Confidence: n.Confidence,
					ConfidenceSource: n.ConfidenceSource, ConfidenceDate: n.ConfidenceDate,
					CADistrustAfter: n.CADistrustAfter, CADistrustSource: n.CADistrustSource,
					CADistrustAnnounced:     n.CADistrustAnnounced,
					CARootDistrustAfter:     n.CARootDistrustAfter,
					CARootDistrustSource:    n.CARootDistrustSource,
					CARootDistrustAnnounced: n.CARootDistrustAnnounced,
				})
			}
		}
	}
	return out
}

// diffEntry compares the material fields of one algorithm's old and
// new entries. The returned changes are sorted by field name.
func diffEntry(old, new model.AlgorithmEntry) []FieldChange {
	var out []FieldChange
	add := func(field, o, n string) {
		if o != n {
			out = append(out, FieldChange{Field: field, Old: o, New: n})
		}
	}
	add("status", old.Status, new.Status)
	add("confidence", old.Confidence, new.Confidence)
	add("family", old.Family, new.Family)
	add("role", strings.Join(old.Role, ", "), strings.Join(new.Role, ", "))
	add("swap_cost", old.SwapCost, new.SwapCost)
	add("deprecated_after", old.DeprecatedAfter, new.DeprecatedAfter)
	add("disallowed_after", old.DisallowedAfter, new.DisallowedAfter)
	add("coverage", old.Coverage, new.Coverage)
	add("ca_distrust_after", old.CADistrustAfter, new.CADistrustAfter)
	add("ca_root_distrust_after", old.CARootDistrustAfter, new.CARootDistrustAfter)
	add("replacement_candidates", candidateSignature(old.ReplacementCandidates), candidateSignature(new.ReplacementCandidates))
	sort.Slice(out, func(i, j int) bool { return out[i].Field < out[j].Field })
	return out
}

// candidateSignature renders a replacement-candidate list as one
// comparable string: ordered "id(family)" pairs. Order is part of
// the signature (a reorder changes the primary replacement); note
// text is not (a reworded note changes nothing semantic).
func candidateSignature(cands []model.ReplacementCandidate) string {
	parts := make([]string, 0, len(cands))
	for _, c := range cands {
		parts = append(parts, c.ID+"("+c.Family+")")
	}
	return strings.Join(parts, ", ")
}
