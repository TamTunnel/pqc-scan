// Package watch implements the pqc watch one-shot check: it loads a
// stored scan result, re-scores it under a new registry (via
// rescoreResult in cmd/pqc), diffs the new registry against the last
// recorded one (via registry.Diff), and raises alerts when something
// material moved. It writes only to its own state directory
// (alerts.json, alerts.md, watch-state.json, last-registry.yaml) and
// makes no network calls.
//
// Alerting semantics follow ASSESSMENT-watch-v1.1.md §5 exactly:
// alerts fire on confidence drops, status demotions, family-level
// weakening, agility drops at or above the flag thresholds, and
// replacement weakening/removal — on algorithms the inventory uses
// or the plan recommends. Since v1.2 they also fire when a registry
// entry gains (or moves earlier) a CA-distrust date and the stored
// scan's probed hosts chain through a CA using that algorithm
// (Chrome's ECDSA P-256 CA distrust, 2027-03-15). Note-text edits,
// size_notes changes, new unused algorithms, confidence increases
// and status improvements are noise and never alert. A reformatted registry YAML with
// identical semantics produces no alert and no state change: the
// diff is semantic (registry.Diff on parsed entries, not bytes) and
// the recorded feed hash is a hash of the parsed registry, not of
// the file bytes.
//
// Fail-safe rules: every alert must carry registry version,
// confidence source, confidence date and feed date — an alert
// missing any of the four is refused at construction (NewAlert
// returns an error, never a sourceless alert). Deleted, corrupt or
// inconsistent state re-alerts from scratch; it never reports
// "nothing moved" from an empty state.
package watch

import (
	"errors"
	"fmt"
	"sort"
	"strings"

	"github.com/tamtunnel/pqc-scan/internal/model"
	"github.com/tamtunnel/pqc-scan/internal/registry"
)

// Severity levels, printed on every alert.
const (
	SeverityAdvisory = "Advisory" // re-plan, no emergency
	SeverityAction   = "Action"   // the plan's destination just moved
)

// Alert types.
const (
	AlertConfidenceDrop       = "confidence-drop"
	AlertStatusChange         = "status-change"
	AlertFamilyWeakening      = "family-weakening"
	AlertAgilityDrop          = "agility-drop"
	AlertReplacementDemotion  = "replacement-demotion"
	AlertReplacementRemoved   = "replacement-removed"
	AlertFeedVerificationFail = "feed-verification-failed"
	// AlertCADistrust (v1.2): a registry entry gained a CA-distrust
	// date (or the date moved earlier) and probed hosts in the
	// stored scan chain through a CA certificate using that
	// algorithm — their chains break in Chrome on that date
	// (ECDSA P-256 CAs, 2027-03-15). Severity Action: the fix
	// (re-issue under a non-distrusted CA) is the operator's to
	// chase with their CA, and the date does not move. Provenance
	// is the distrust source/announcement, not the entry's
	// confidence source. The Detail names the hosts and CA
	// subjects from the stored probe evidence.
	AlertCADistrust = "ca-distrust"
	// AlertCARootDistrust: the root-only counterpart (Microsoft
	// Trusted Root Program removing trust in ECDSA P-256 ROOT
	// certificates, 2027-02-23). A distinct type, not a second
	// ca-distrust alert: dedup is keyed by (type, version,
	// affected set), so two same-type alerts for one algorithm
	// in one feed would dedupe into one and the earlier Windows
	// date could be swallowed by the Chrome alert. Exposure is
	// root certs only — an intermediate-only chain never alerts
	// here.
	AlertCARootDistrust = "ca-root-distrust"
	// AlertVerificationGap is a first-class alert for an unverified
	// transition prefix (P1, judge r5): the recorded transition
	// from the stored scan's registry version to the active
	// registry could only be partially verified from signed
	// material, so the run cannot confirm no weakening occurred
	// in the unchecked step. It is a persistent condition, not a
	// one-time event: it repeats every run until the user
	// re-scans under the current registry or deletes the state,
	// and it clears only then. It carries no affected algorithms
	// — the weakening, if any, is in the unchecked step and is
	// unknown — and its Detail names the unchecked span and
	// whether any alert is on record in the history for it.
	AlertVerificationGap = "verification-gap"
	// AlertScheduleChange (v1.4): a used/recommended algorithm's
	// deprecated_after or disallowed_after date moved earlier (or
	// was newly stated) — the Dec 30, 2026 acceleration shape.
	// Date edits were watch noise before v1.4, which is why a
	// dates-only feed would have alerted nobody. Severity Action
	// when the disallowance date moved earlier.
	AlertScheduleChange = "schedule-change"
)

// MoscaMove is one finding whose Mosca risk moved between the old and
// the new re-score. It is evidence attached to an alert, never an
// alert on its own.
type MoscaMove struct {
	FindingID  string `json:"finding_id"`
	RiskBefore string `json:"risk_before"`
	RiskAfter  string `json:"risk_after"`
}

// PlanMove is one plan entry whose action changed between the old and
// the new plan — e.g. a signature migration flipping from pure
// ML-DSA to composite/dual. Evidence attached to an alert, never an
// alert on its own.
type PlanMove struct {
	FindingID    string `json:"finding_id"`
	ActionBefore string `json:"action_before"`
	ActionAfter  string `json:"action_after"`
}

// Alert is one watch alert. Every alert carries all four provenance
// fields — RegistryVersion, Source (confidence source), Date
// (confidence date) and FeedDate — enforced by NewAlert: an alert
// missing any of the four is refused at construction.
type Alert struct {
	Type               string      `json:"type"`
	Severity           string      `json:"severity"` // Advisory | Action
	RegistryVersion    string      `json:"registry_version"`
	FeedDate           string      `json:"feed_date"`
	AffectedAlgorithms []string    `json:"affected_algorithms"`
	Family             string      `json:"family,omitempty"`
	AgilityBefore      int         `json:"agility_before"`
	AgilityAfter       int         `json:"agility_after"`
	ScoreDelta         int         `json:"score_delta"`
	MoscaMoves         []MoscaMove `json:"mosca_moves"`
	PlanMoves          []PlanMove  `json:"plan_moves,omitempty"`
	Source             string      `json:"source"`
	Date               string      `json:"date"`
	// Detail is the decided change's one-line description (e.g.
	// "confidence high -> medium; status approved -> watch"),
	// set by DecideAlerts from the RegistryChange that produced
	// the alert. It is serialized (json:"detail", omitted when
	// empty) so the artifact carries the human-readable
	// description, not just the structured fields: a reader of
	// alerts.json alone must be able to tell what moved — in
	// particular a verification-gap alert's Detail states
	// whether the unchecked span has any alert on record,
	// which is what distinguishes the honest case from the
	// forged one, and that distinction must survive in the
	// artifact, not only on stdout. A re-raised alert prints
	// its real description even when the diff being printed is
	// a different, empty one (m2, review r6). Agility-drop
	// alerts leave it empty — their detail is the agility numbers.
	Detail string `json:"detail,omitempty"`
}

// NewAlert builds an alert, refusing (with an error) any alert that
// lacks registry version, confidence source, confidence date or feed
// date. A sourceless alert is never written.
func NewAlert(alertType, severity, registryVersion, feedDate string, affected []string, family string, agilityBefore, agilityAfter int, source, date string) (Alert, error) {
	if alertType == "" {
		return Alert{}, errors.New("alert refused: missing alert type")
	}
	if severity != SeverityAdvisory && severity != SeverityAction {
		return Alert{}, fmt.Errorf("alert refused: unknown severity %q", severity)
	}
	if registryVersion == "" {
		return Alert{}, errors.New("alert refused: missing registry version")
	}
	if feedDate == "" {
		return Alert{}, errors.New("alert refused: missing feed date")
	}
	if source == "" {
		return Alert{}, errors.New("alert refused: missing confidence source")
	}
	if date == "" {
		return Alert{}, errors.New("alert refused: missing confidence date")
	}
	if affected == nil {
		affected = []string{}
	}
	return Alert{
		Type:               alertType,
		Severity:           severity,
		RegistryVersion:    registryVersion,
		FeedDate:           feedDate,
		AffectedAlgorithms: affected,
		Family:             family,
		AgilityBefore:      agilityBefore,
		AgilityAfter:       agilityAfter,
		ScoreDelta:         agilityAfter - agilityBefore,
		MoscaMoves:         []MoscaMove{},
		Source:             source,
		Date:               date,
	}, nil
}

// DedupKey identifies an alert for de-duplication: one alert per
// (registry version, alert type, affected set).
func DedupKey(a Alert) string {
	affected := append([]string(nil), a.AffectedAlgorithms...)
	sort.Strings(affected)
	key := a.Type + "\x00" + a.RegistryVersion + "\x00" + strings.Join(affected, ",")
	if a.Type == AlertScheduleChange {
		// Schedule alerts carry their dates in Detail: two
		// different date moves for the same algorithm in one
		// registry version are two alerts, and the same move
		// re-derived next run is one (dedup fires once).
		key += "\x00" + a.Detail
	}
	return key
}

// AlreadyAlerted reports whether an alert with the same type, registry
// version and affected set is already in the state's append-only
// history.
func AlreadyAlerted(state *WatchState, a Alert) bool {
	if state == nil {
		return false
	}
	want := DedupKey(a)
	for _, h := range state.AlertHistory {
		hist := Alert{
			Type:               h.AlertType,
			RegistryVersion:    h.RegistryVersion,
			AffectedAlgorithms: h.AffectedAlgorithms,
			Detail:             h.Detail,
		}
		if DedupKey(hist) == want {
			return true
		}
	}
	return false
}

// AlertHistoryEntry is one append-only history record in the state
// file: what was alerted, when (feed date), and the score delta.
type AlertHistoryEntry struct {
	Date               string   `json:"date"`
	RegistryVersion    string   `json:"registry_version"`
	AlertType          string   `json:"alert_type"`
	AffectedAlgorithms []string `json:"affected_algorithms"`
	ScoreDelta         int      `json:"score_delta"`
	// Detail is recorded for schedule-change alerts so dedup can
	// tell two different date moves apart across runs (v1.4).
	Detail string `json:"detail,omitempty"`
}

// AgilityComponents is the five agility components, recorded in state
// alongside the total so a later run can show what moved.
type AgilityComponents struct {
	FamilyConcentration int `json:"family_concentration"`
	HybridCoverage      int `json:"hybrid_coverage"`
	FallbackPresence    int `json:"fallback_presence"`
	SwapPath            int `json:"swap_path"`
	VendorHSMLock       int `json:"vendor_hsm_lock"`
}

// WatchState is the watch state file (watch-state.json). Alert history
// is append-only; clearing history requires deleting the state file,
// which causes re-alerting from scratch (the safe direction).
// RegistrySource records which source the recorded registry came
// from — "store" (a signed feed installed in the feed store),
// "registry" (an explicit --registry file), or "embedded" (the
// registry compiled into the binary). The PreviousHash binding on
// the recorded registry (judge r4 M1) is attempted whenever the
// active feed names the recorded version as its predecessor: a
// match binds whatever the source — an explicit --registry file
// pointing at the feed file itself is the previous feed's bytes
// (m2, judge r5) — and a mismatch refuses loudly only for a
// feed-recorded source, since an explicit file's bytes need not
// be the feed's. Older states predate the field (""), which is
// treated as "store" — fail-closed, since a recorded registry
// from a feed is the common case.
type WatchState struct {
	RegistryVersion    string              `json:"registry_version"`
	RegistrySource     string              `json:"registry_source,omitempty"`
	FeedHash           string              `json:"feed_hash"`
	AgilityTotal       int                 `json:"agility_total"`
	AgilityComponents  AgilityComponents   `json:"agility_components"`
	LastAlertedVersion string              `json:"last_alerted_version"`
	AlertHistory       []AlertHistoryEntry `json:"alert_history"`
	// LastFeedError records the last feed-verification failure surfaced
	// as an alert, so a standing failure is alerted once, not on every
	// run. Empty when the last checked feed had no recorded failure.
	LastFeedError string `json:"last_feed_error,omitempty"`
}

// ComponentsOf converts a model.AgilityScore to AgilityComponents.
func ComponentsOf(a model.AgilityScore) AgilityComponents {
	return AgilityComponents{
		FamilyConcentration: a.FamilyConcentration,
		HybridCoverage:      a.HybridCoverage,
		FallbackPresence:    a.FallbackPresence,
		SwapPath:            a.SwapPath,
		VendorHSMLock:       a.VendorHSMLock,
	}
}

// confidenceRank orders confidence values; "" (unstated) ranks below low.
func confidenceRank(c string) int {
	switch c {
	case "high":
		return 3
	case "medium":
		return 2
	case "low":
		return 1
	default:
		return 0
	}
}

// statusRank orders registry statuses from sound (high) to broken
// (low) for demotion detection. v1.4 fix: quantum-vulnerable ranks
// ABOVE deprecated/disallowed, so the Dec 30 flip
// quantum-vulnerable -> deprecated (sub-384 class) is a demotion
// that alerts. Before v1.4 quantum-vulnerable sat at the bottom
// with weak/broken, so that flip ranked as an improvement and
// never alerted — the status-flip trap.
func statusRank(s string) int {
	switch s {
	case "approved", "sound":
		return 7
	case "watch":
		return 6
	case "degraded":
		return 5
	case "quantum-vulnerable":
		return 4
	case "weak":
		return 3
	case "deprecated":
		return 2
	case "disallowed":
		return 1
	default: // broken, "" — already worst
		return 0
	}
}

// isDemotionStatus reports whether a status change is a demotion to
// one of the alert-worthy statuses (watch/degraded/deprecated/
// disallowed). A change between two already-bad statuses, or an
// improvement, is not a demotion.
func isDemotionStatus(old, new string) bool {
	if statusRank(new) >= statusRank(old) {
		return false
	}
	switch new {
	case "watch", "degraded", "deprecated", "disallowed":
		return true
	default:
		return false
	}
}

// RegistryDate returns the registry's date: the feed manifest date
// when the registry carries one, else the latest confidence_date
// across its entries (dates are YYYY-MM-DD, so lexicographic max is
// chronological max). Empty when no date can be found.
func RegistryDate(reg *model.Registry) string {
	if reg == nil {
		return ""
	}
	if reg.Feed != nil && reg.Feed.Date != "" {
		return reg.Feed.Date
	}
	latest := ""
	for _, e := range reg.Algorithms {
		if e.ConfidenceDate > latest {
			latest = e.ConfidenceDate
		}
	}
	return latest
}

// usedAlgorithms returns the set of algorithm IDs named by the stored
// findings.
func usedAlgorithms(findings []model.Finding) map[string]bool {
	used := make(map[string]bool, len(findings))
	for _, f := range findings {
		used[f.Algorithm] = true
	}
	return used
}

// recommendedAlgorithms returns the set of algorithm IDs the plan
// recommends: every replacement candidate of a used algorithm's entry
// (old and new registries), plus the candidates of those candidates
// (one level deeper — the diversification backups, which are
// candidates of the primary replacement, not of the finding).
func recommendedAlgorithms(findings []model.Finding, oldReg, newReg *model.Registry) map[string]bool {
	rec := map[string]bool{}
	addCandidates := func(id string) {
		for _, reg := range []*model.Registry{oldReg, newReg} {
			if e, ok := registry.Lookup(reg, id); ok {
				for _, c := range e.ReplacementCandidates {
					rec[c.ID] = true
				}
			}
		}
	}
	for _, f := range findings {
		addCandidates(f.Algorithm)
	}
	// One level deeper: candidates of the candidates.
	level1 := make([]string, 0, len(rec))
	for id := range rec {
		level1 = append(level1, id)
	}
	for _, id := range level1 {
		addCandidates(id)
	}
	return rec
}

// candidatesOf returns the union of the replacement candidates of one
// finding's entry across the old and new registries.
func candidatesOf(f model.Finding, oldReg, newReg *model.Registry) []model.ReplacementCandidate {
	seen := map[string]bool{}
	var out []model.ReplacementCandidate
	for _, reg := range []*model.Registry{oldReg, newReg} {
		if e, ok := registry.Lookup(reg, f.Algorithm); ok {
			for _, c := range e.ReplacementCandidates {
				if !seen[c.ID] {
					seen[c.ID] = true
					out = append(out, c)
				}
			}
		}
	}
	return out
}

// familyOf returns a finding's family under the given registry,
// falling back to the finding's recorded family.
func familyOf(f model.Finding, reg *model.Registry) string {
	if e, ok := registry.Lookup(reg, f.Algorithm); ok && e.Family != "" {
		return e.Family
	}
	return f.Family
}

// MoscaMoves returns the findings whose Mosca risk changed between
// the old and new re-scores, sorted by finding ID.
func MoscaMoves(old, new []model.MoscaScore) []MoscaMove {
	byID := map[string]model.MoscaScore{}
	for _, m := range old {
		byID[m.FindingID] = m
	}
	var moves []MoscaMove
	for _, m := range new {
		if o, ok := byID[m.FindingID]; ok && o.Risk != m.Risk {
			moves = append(moves, MoscaMove{FindingID: m.FindingID, RiskBefore: o.Risk, RiskAfter: m.Risk})
		}
	}
	sort.Slice(moves, func(i, j int) bool { return moves[i].FindingID < moves[j].FindingID })
	return moves
}

// PlanMoves returns the plan entries whose action or note changed
// between the old and new plans, sorted by finding ID.
func PlanMoves(old, new model.Plan) []PlanMove {
	flatten := func(p model.Plan) map[string]model.WaveEntry {
		out := map[string]model.WaveEntry{}
		for _, w := range p.Waves {
			for _, e := range w.Entries {
				out[e.FindingID] = e
			}
		}
		return out
	}
	oldE, newE := flatten(old), flatten(new)
	var moves []PlanMove
	for id, n := range newE {
		if o, ok := oldE[id]; ok && (o.Action != n.Action || o.Note != n.Note) {
			moves = append(moves, PlanMove{FindingID: id, ActionBefore: o.Action, ActionAfter: n.Action})
		}
	}
	sort.Slice(moves, func(i, j int) bool { return moves[i].FindingID < moves[j].FindingID })
	return moves
}

// --- reading registry.RegistryChange values ---

// fieldChange returns the FieldChange for field in c, if present.
func fieldChange(c registry.RegistryChange, field string) (registry.FieldChange, bool) {
	for _, fc := range c.Changes {
		if fc.Field == field {
			return fc, true
		}
	}
	return registry.FieldChange{}, false
}

// confidenceDrop returns the old/new confidence when c carries a
// confidence drop, and whether it is one.
func confidenceDrop(c registry.RegistryChange) (string, string, bool) {
	fc, ok := fieldChange(c, "confidence")
	if !ok {
		return "", "", false
	}
	if confidenceRank(fc.New) < confidenceRank(fc.Old) {
		return fc.Old, fc.New, true
	}
	return "", "", false
}

// statusDemotion returns the old/new status when c carries a status
// demotion to an alert-worthy status, and whether it is one.
func statusDemotion(c registry.RegistryChange) (string, string, bool) {
	fc, ok := fieldChange(c, "status")
	if !ok {
		return "", "", false
	}
	if isDemotionStatus(fc.Old, fc.New) {
		return fc.Old, fc.New, true
	}
	return "", "", false
}

// parseCandidateIDs parses a registry.Diff replacement-candidate
// signature — ordered "id(family)" pairs, comma-separated — into the
// candidate IDs in order. An empty signature parses to no IDs.
func parseCandidateIDs(sig string) []string {
	sig = strings.TrimSpace(sig)
	if sig == "" {
		return nil
	}
	parts := strings.Split(sig, ",")
	ids := make([]string, 0, len(parts))
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if i := strings.Index(p, "("); i >= 0 {
			p = p[:i]
		}
		p = strings.TrimSpace(p)
		if p != "" {
			ids = append(ids, p)
		}
	}
	return ids
}

// scheduleMove returns the schedule field changes that moved a
// deadline earlier: deprecated_after/disallowed_after newly stated
// or moved to an earlier date. A date moved later or removed is an
// improvement and never alerts.
func scheduleMove(c registry.RegistryChange) (moves []registry.FieldChange, disallowedEarlier bool) {
	for _, field := range []string{"deprecated_after", "disallowed_after"} {
		fc, ok := fieldChange(c, field)
		if !ok || fc.New == "" {
			continue
		}
		if fc.Old == "" || fc.New < fc.Old {
			moves = append(moves, fc)
			if field == "disallowed_after" {
				disallowedEarlier = true
			}
		}
	}
	return moves, disallowedEarlier
}

// movedDown reports whether a RegistryChange is a downward move on
// its algorithm: a confidence drop or a status demotion.
func movedDown(c registry.RegistryChange) bool {
	if _, _, ok := confidenceDrop(c); ok {
		return true
	}
	if _, _, ok := statusDemotion(c); ok {
		return true
	}
	return false
}

// DecideInput is everything DecideAlerts needs.
type DecideInput struct {
	Changes         []registry.RegistryChange
	OldReg, NewReg  *model.Registry
	OldResult       model.ScanResult // re-scored under the old registry
	NewResult       model.ScanResult // re-scored under the new registry
	AgilityAdvisory int              // alert when the agility drop is >= this (default 5)
	AgilityAction   int              // Action severity when the drop is >= this (default 15)
	FeedDate        string           // resolved feed date, for provenance
}

// familyWeakening detects families where every entry moved down in
// this feed (confidence drop or status demotion on all of the
// family's old entries). A family with fewer than two entries cannot
// be a family event — a single-entry "family" weakening is a
// per-algorithm alert. It returns one entry per weakened family:
// the family name and the moved entry IDs, sorted.
type familyEvent struct {
	family string
	moved  []string // sorted entry IDs that moved down
}

func detectFamilyWeakening(changes []registry.RegistryChange, oldReg *model.Registry) []familyEvent {
	if oldReg == nil {
		return nil
	}
	down := map[string]bool{} // algorithm ID -> moved down
	for _, c := range changes {
		if movedDown(c) {
			down[c.Algorithm] = true
		}
	}
	if len(down) == 0 {
		return nil
	}
	byFamily := map[string][]string{}
	for _, e := range oldReg.Algorithms {
		byFamily[e.Family] = append(byFamily[e.Family], e.ID)
	}
	var events []familyEvent
	for fam, ids := range byFamily {
		if len(ids) < 2 {
			continue
		}
		allDown := true
		for _, id := range ids {
			if !down[id] {
				allDown = false
				break
			}
		}
		if !allDown {
			continue
		}
		moved := append([]string(nil), ids...)
		sort.Strings(moved)
		events = append(events, familyEvent{family: fam, moved: moved})
	}
	sort.Slice(events, func(i, j int) bool { return events[i].family < events[j].family })
	return events
}

// DecideAlerts decides what alerts a registry change raises, from the
// semantic diff (registry.Diff) plus the old/new re-scored results.
// It implements ASSESSMENT-watch-v1.1.md §5 exactly: alert on
// confidence drops, status demotions, family weakening, agility drops
// at or above the thresholds, and replacement weakening/removal — for
// algorithms the inventory uses or the plan recommends — plus, since
// v1.2, CA-distrust dates that newly apply to probed hosts' chains.
// Noise (note edits, new unused algorithms, confidence increases,
// status improvements, candidate additions, pure reorders that keep
// the primary, and role edits) never alerts. Since v1.4 a
// deprecated_after/disallowed_after date moving earlier DOES alert
// (schedule-change), and quantum-vulnerable -> deprecated is a
// status demotion. The agility
// score is recorded on every alert as before/after/delta, and the
// numbers are always printed alongside the severity label by the
// caller.
//
// An alert whose provenance cannot be built (the changed entry
// carries no confidence source/date) is refused with an error —
// fail-safe, never a sourceless alert. A removal of an algorithm the
// inventory uses or the plan recommends is likewise an error:
// rescoreResult already refuses it upstream (W-12), so reaching
// DecideAlerts with one means the rescore was bypassed.
func DecideAlerts(in DecideInput) ([]Alert, error) {
	if in.OldReg == nil || in.NewReg == nil {
		return nil, errors.New("DecideAlerts: old and new registries are required")
	}
	if in.FeedDate == "" {
		return nil, errors.New("DecideAlerts: feed date is required for alert provenance")
	}
	if in.AgilityAdvisory < 1 {
		return nil, fmt.Errorf("DecideAlerts: agility advisory threshold must be >= 1, got %d", in.AgilityAdvisory)
	}
	if in.AgilityAction < in.AgilityAdvisory {
		return nil, fmt.Errorf("DecideAlerts: agility action threshold (%d) must be >= advisory threshold (%d)", in.AgilityAction, in.AgilityAdvisory)
	}
	used := usedAlgorithms(in.OldResult.Findings)
	recommended := recommendedAlgorithms(in.OldResult.Findings, in.OldReg, in.NewReg)
	newVersion := in.NewReg.Version
	agilityBefore := in.OldResult.Agility.Total
	agilityAfter := in.NewResult.Agility.Total

	// Provenance for an alert comes straight off the RegistryChange:
	// the NEW entry's confidence source/date (the OLD entry's for a
	// removal).
	byAlg := map[string]registry.RegistryChange{}
	for _, c := range in.Changes {
		byAlg[c.Algorithm] = c
	}

	var alerts []Alert
	subsumed := map[string]bool{} // algorithms covered by a family event

	// Family weakening: one event per weakened family, per-entry
	// moves listed underneath (W-9). It subsumes the per-algorithm
	// alerts for those entries.
	for _, ev := range detectFamilyWeakening(in.Changes, in.OldReg) {
		prov := byAlg[ev.moved[0]]
		a, err := NewAlert(AlertFamilyWeakening, SeverityAction, newVersion, in.FeedDate,
			ev.moved, ev.family, agilityBefore, agilityAfter, prov.ConfidenceSource, prov.ConfidenceDate)
		if err != nil {
			return nil, err
		}
		// Carry the decided change's description (m2): the
		// family alert's stdout line is rendered from the
		// family branch, but a re-raised copy must still
		// describe the move that produced it.
		a.Detail = prov.Detail()
		alerts = append(alerts, a)
		for _, id := range ev.moved {
			subsumed[id] = true
		}
	}

	// Per-algorithm alerts, in deterministic (diff) order: registry.Diff
	// returns changes sorted by algorithm ID. At most one alert per
	// algorithm per run: the most severe applicable type wins
	// (status-change > confidence-drop/replacement-demotion >
	// replacement-removed), so one downgraded algorithm is one alert.
	for _, c := range in.Changes {
		algID := c.Algorithm
		if subsumed[algID] {
			continue
		}
		if !used[algID] && !recommended[algID] {
			continue // noise: nothing in the inventory uses it, no plan recommends it
		}
		if c.Kind == "removed" {
			// rescoreResult (W-12) refuses this upstream; reaching
			// here means the rescore was bypassed. Fail-safe: error,
			// never silently score the finding as gone.
			return nil, fmt.Errorf("DecideAlerts: registry %s removes %s, which the stored scan uses or the plan recommends — re-scan with a registry that covers it", newVersion, algID)
		}
		if c.Kind != "changed" {
			continue // added: noise (nothing uses it yet)
		}
		_, _, isStatusDemotion := statusDemotion(c)
		_, _, isConfidenceDrop := confidenceDrop(c)
		repl, hasRepl := fieldChange(c, "replacement_candidates")
		schedMoves, disEarlier := scheduleMove(c)
		if !isStatusDemotion && !isConfidenceDrop && !hasRepl && len(schedMoves) == 0 {
			continue // improvement, swap-cost/family/role edit alone: no alert
		}
		var alertType, severity string
		switch {
		case len(schedMoves) > 0 && !isStatusDemotion && !isConfidenceDrop && !hasRepl:
			alertType = AlertScheduleChange
			severity = SeverityAdvisory
			if disEarlier {
				severity = SeverityAction
			}
		case isStatusDemotion:
			_, newStatus, _ := statusDemotion(c)
			alertType = AlertStatusChange
			if newStatus == "watch" {
				severity = SeverityAdvisory
			} else {
				severity = SeverityAction
			}
		case isConfidenceDrop:
			if used[algID] {
				alertType = AlertConfidenceDrop
			} else {
				alertType = AlertReplacementDemotion
			}
			severity = SeverityAdvisory
		case hasRepl:
			oldIDs := parseCandidateIDs(repl.Old)
			newIDs := parseCandidateIDs(repl.New)
			removed := false
			for _, oc := range oldIDs {
				if !containsString(newIDs, oc) {
					removed = true
					break
				}
			}
			if !removed {
				// Same candidate set, different order, primary
				// unchanged: noise. A reorder that demotes the
				// plan's primary counts as a demotion.
				oldPrimary, newPrimary := "", ""
				if len(oldIDs) > 0 {
					oldPrimary = oldIDs[0]
				}
				if len(newIDs) > 0 {
					newPrimary = newIDs[0]
				}
				if oldPrimary == newPrimary {
					continue
				}
				alertType = AlertReplacementDemotion
				severity = SeverityAdvisory
			} else {
				alertType = AlertReplacementRemoved
				if len(newIDs) == 0 {
					severity = SeverityAction // no replacement left at all
				} else {
					severity = SeverityAdvisory
				}
			}
		}
		a, err := NewAlert(alertType, severity, newVersion, in.FeedDate,
			[]string{algID}, c.Family, agilityBefore, agilityAfter, c.ConfidenceSource, c.ConfidenceDate)
		if err != nil {
			return nil, err
		}
		// Carry the decided change's description (m2): alertLine
		// renders the description from the diff being printed,
		// which is empty for a re-raised alert — so the alert
		// itself carries the description of the move that
		// produced it, and alertLine falls back to it.
		a.Detail = c.Detail()
		if alertType == AlertScheduleChange {
			a.Detail += "; NIST dates bind federal systems, private-sector guidance not a mandate; hybrid/dual component carveout applies"
		}
		alerts = append(alerts, a)
	}

	// CA-distrust alerts (v1.2 any-CA / Windows root-only): an
	// entry that gained a distrust date, or whose date moved
	// earlier, alerts when the stored scan's probed hosts chain
	// through a CA certificate using that algorithm — for the
	// root-only date, through a ROOT certificate using it.
	// Unlike the per-algorithm alerts above this does not require
	// the algorithm in the findings or the plan — the exposure
	// lives in the probe chain evidence, and a host can break
	// with no ECDSA-P256 finding anywhere in the code inventory.
	// It is also not subsumed by a family event: different fact,
	// different fix (re-issue under a non-distrusted CA). A date
	// moved later or removed is an improvement and never alerts.
	// Stored scans from before v1.2 carry no chain evidence and
	// cannot alert — the host needs a re-probe; watch never
	// invents chain data. Reachability limit, same for both
	// dates: on the embedded-registry path the exposure surfaces
	// at probe/scan/report time; the watch alert fires when the
	// date arrives via a signed feed after evidence was recorded.
	for _, c := range in.Changes {
		if c.Kind == "removed" {
			continue
		}
		for _, d := range []struct {
			field, after, source, announced, alertType string
			rootOnly                                   bool
		}{
			{"ca_distrust_after", c.CADistrustAfter, c.CADistrustSource, c.CADistrustAnnounced, AlertCADistrust, false},
			{"ca_root_distrust_after", c.CARootDistrustAfter, c.CARootDistrustSource, c.CARootDistrustAnnounced, AlertCARootDistrust, true},
		} {
			if d.after == "" {
				continue
			}
			if c.Kind == "changed" {
				fc, ok := fieldChange(c, d.field)
				if !ok || fc.New == "" || (fc.Old != "" && fc.New >= fc.Old) {
					continue // unchanged, removed, or moved later
				}
			}
			hosts := distrustExposure(in.NewResult.Probes, c.Algorithm, d.rootOnly,
				model.LegacyAnchorEvidence(in.OldResult.Probes, in.OldResult.RegistryVersion))
			if len(hosts) == 0 {
				continue // no probed host chains through such a CA
			}
			a, err := NewAlert(d.alertType, SeverityAction, newVersion, in.FeedDate,
				[]string{c.Algorithm}, c.Family, agilityBefore, agilityAfter,
				d.source, d.announced)
			if err != nil {
				return nil, err
			}
			if d.rootOnly {
				a.Detail = fmt.Sprintf("ca_root_distrust_after %s; probed host(s) chain through a %s root CA: %s; Windows removes trust in such P-256 roots from %s",
					distrustMove(c, d.field, d.after), c.Algorithm, strings.Join(hosts, ", "), d.after)
			} else {
				a.Detail = fmt.Sprintf("ca_distrust_after %s; probed host(s) chain through a %s CA: %s; Chrome rejects such chains from %s",
					distrustMove(c, d.field, d.after), c.Algorithm, strings.Join(hosts, ", "), d.after)
			}
			alerts = append(alerts, a)
		}
	}

	// Agility drop attributable to the registry change: the re-scores
	// share findings and probes, so any delta is the registry's doing.
	delta := agilityAfter - agilityBefore
	if delta <= -in.AgilityAdvisory {
		severity := SeverityAdvisory
		if delta <= -in.AgilityAction {
			severity = SeverityAction
		}
		// Affected algorithms: the material downward moves on used or
		// recommended algorithms; falling back to all downward moves.
		var affected []string
		seen := map[string]bool{}
		for _, pass := range []bool{true, false} {
			for _, c := range in.Changes {
				if seen[c.Algorithm] {
					continue
				}
				down := movedDown(c)
				if !down {
					if _, ok := fieldChange(c, "swap_cost"); ok {
						down = true
					}
					if _, ok := fieldChange(c, "family"); ok {
						down = true
					}
				}
				if !down {
					continue
				}
				if pass && !used[c.Algorithm] && !recommended[c.Algorithm] {
					continue
				}
				seen[c.Algorithm] = true
				affected = append(affected, c.Algorithm)
			}
			if len(affected) > 0 {
				break
			}
		}
		sort.Strings(affected)
		// Provenance: the first affected entry's source/date; if no
		// single entry can be blamed, the drop is an aggregate
		// effect (e.g. a replacement-candidate removal, which
		// movedDown does not count) — cite the confidence sources
		// of every changed entry that could have moved it, instead
		// of inventing a source. When no change carries provenance
		// at all, aggregateProvenance says so explicitly.
		source, date := "", ""
		if len(affected) > 0 {
			prov := byAlg[affected[0]]
			source, date = prov.ConfidenceSource, prov.ConfidenceDate
		} else {
			source, date = aggregateProvenance(in.Changes, in.FeedDate, newVersion)
		}
		a, err := NewAlert(AlertAgilityDrop, severity, newVersion, in.FeedDate,
			affected, "", agilityBefore, agilityAfter, source, date)
		if err != nil {
			return nil, err
		}
		alerts = append(alerts, a)
	}

	// Attach Mosca + plan moves as evidence. A Mosca move attaches
	// to alerts naming the finding's own algorithm (or, for a family
	// alert, its family). A plan move attaches more broadly: the
	// finding's algorithm, any of its replacement candidates, or any
	// candidate's family — a plan flip is caused by a replacement or
	// family weakening, not by the finding's own entry. Moves no
	// alert covers are dropped: they are improvements (noise), and
	// the rescore — not the watch — is where they are visible.
	moscaMoves := MoscaMoves(in.OldResult.Mosca, in.NewResult.Mosca)
	planMoves := PlanMoves(in.OldResult.Plan, in.NewResult.Plan)
	findingByID := map[string]model.Finding{}
	for _, f := range in.OldResult.Findings {
		findingByID[f.ID] = f
	}
	for i := range alerts {
		a := &alerts[i]
		for _, m := range moscaMoves {
			f, ok := findingByID[m.FindingID]
			if !ok {
				continue
			}
			if containsString(a.AffectedAlgorithms, f.Algorithm) ||
				(a.Family != "" && familyOf(f, in.NewReg) == a.Family) {
				a.MoscaMoves = append(a.MoscaMoves, m)
			}
		}
		for _, m := range planMoves {
			f, ok := findingByID[m.FindingID]
			if !ok {
				continue
			}
			if planMoveMatches(a, f, in.OldReg, in.NewReg) {
				a.PlanMoves = append(a.PlanMoves, m)
			}
		}
	}

	sort.Slice(alerts, func(i, j int) bool {
		if alerts[i].Type != alerts[j].Type {
			return alerts[i].Type < alerts[j].Type
		}
		fi, fj := "", ""
		if len(alerts[i].AffectedAlgorithms) > 0 {
			fi = alerts[i].AffectedAlgorithms[0]
		}
		if len(alerts[j].AffectedAlgorithms) > 0 {
			fj = alerts[j].AffectedAlgorithms[0]
		}
		return fi < fj
	})
	return alerts, nil
}

// distrustExposure returns one "host (CA subject, …)" string per
// probed host whose recorded CA chain contains a CA certificate
// using algID, sorted by host with subjects sorted and deduplicated.
// Only IsCA certificates count — the same offender rule as the
// probe's chain check. With rootOnly, only root certificates
// (self-signed; legacy anchor fallback for pre-self_signed scans)
// count: the Windows date names roots, and an intermediate-only
// chain — including a locally-trusted intermediate acting as
// trust anchor — must not alert on it. Probes with no chain evidence (pre-v1.2 scans, handshake
// errors) never match.
func distrustExposure(probes []model.ProbeResult, algID string, rootOnly, legacyAnchor bool) []string {
	byHost := map[string]map[string]bool{}
	for _, p := range probes {
		for _, cc := range p.CAChain {
			// On-chain CA certs only: stray/alternate evidence
			// must not fabricate exposure the verdict denied.
			if !cc.OnChain || (!cc.IsCA && !cc.TrustAnchor) || cc.KeyAlgorithm != algID {
				continue
			}
			if rootOnly && !cc.IsRootForEvidence(legacyAnchor) {
				continue
			}
			if byHost[p.Host] == nil {
				byHost[p.Host] = map[string]bool{}
			}
			byHost[p.Host][model.SanitizeCertName(cc.Subject)] = true
		}
	}
	hosts := make([]string, 0, len(byHost))
	for h := range byHost {
		hosts = append(hosts, h)
	}
	sort.Strings(hosts)
	out := make([]string, 0, len(hosts))
	for _, h := range hosts {
		subjects := make([]string, 0, len(byHost[h]))
		for s := range byHost[h] {
			subjects = append(subjects, s)
		}
		sort.Strings(subjects)
		out = append(out, fmt.Sprintf("%s (%s)", h, strings.Join(subjects, ", ")))
	}
	return out
}

// distrustMove renders a distrust-date move for the alert Detail:
// "(none) -> 2027-03-15" for a newly added date (including a newly
// added algorithm), "2027-06-01 -> 2027-03-15" for a date moved
// earlier. field/after select the any-CA or root-only date.
func distrustMove(c registry.RegistryChange, field, after string) string {
	if fc, ok := fieldChange(c, field); ok && fc.Old != "" {
		return fc.Old + " -> " + fc.New
	}
	return "(none) -> " + after
}

// aggregateProvenance cites the confidence sources of the registry
// changes behind an agility drop that no single entry can be blamed
// for. Only changes that could have moved agility are cited: downward
// moves (confidence drop, status demotion) and replacement-candidate
// changes. Distinct sources are joined in diff order; the date is
// the latest confidence date among them, or the feed date when none
// carries a date. When no change carries a source at all —
// unreachable in practice, since every entry requires one — the
// fallback says so explicitly instead of presenting a made-up source
// as a real one.
func aggregateProvenance(changes []registry.RegistryChange, feedDate, version string) (string, string) {
	seen := map[string]bool{}
	var sources []string
	latest := ""
	for _, c := range changes {
		_, hasRepl := fieldChange(c, "replacement_candidates")
		if !movedDown(c) && !hasRepl {
			continue
		}
		if c.ConfidenceSource == "" {
			continue
		}
		if !seen[c.ConfidenceSource] {
			seen[c.ConfidenceSource] = true
			sources = append(sources, c.ConfidenceSource)
		}
		if c.ConfidenceDate > latest {
			latest = c.ConfidenceDate
		}
	}
	if len(sources) == 0 {
		return "registry " + version + " (agility re-score: no single entry to blame and no changed entry carries a confidence source — aggregate effect, see rescore-diff.json)", feedDate
	}
	if latest == "" {
		latest = feedDate
	}
	if len(sources) == 1 {
		return sources[0], latest
	}
	return strings.Join(sources, "; ") + " (aggregate agility re-score, registry " + version + ")", latest
}

// planMoveMatches reports whether a plan move for finding f is
// evidence for alert a: the finding's algorithm is affected, one of
// its replacement candidates is affected, or one of its candidates'
// families is the alert's family.
func planMoveMatches(a *Alert, f model.Finding, oldReg, newReg *model.Registry) bool {
	if containsString(a.AffectedAlgorithms, f.Algorithm) {
		return true
	}
	if a.Family != "" && familyOf(f, newReg) == a.Family {
		return true
	}
	for _, c := range candidatesOf(f, oldReg, newReg) {
		if containsString(a.AffectedAlgorithms, c.ID) {
			return true
		}
		if a.Family != "" && c.Family == a.Family {
			return true
		}
	}
	return false
}

func containsString(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}
