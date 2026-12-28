// Shared rescore core (v1.1 continuous watch).
//
// rescoreResult is the pure re-scoring step both `pqc rescore` and
// `pqc watch` run: re-derive Mosca + agility + planner on a stored
// scan result under a new registry, with no re-scan and no re-probe.
// Stored probes are reused as-is; the baseline is never touched.
//
// W-12: a new registry that drops an algorithm present in the stored
// findings is a hard error naming every missing algorithm — the
// finding is never silently scored as "gone".
//
// W-21: no network calls anywhere in this path.
package main

import (
	"fmt"
	"sort"
	"strings"

	"github.com/tamtunnel/pqc-scan/internal/model"
	"github.com/tamtunnel/pqc-scan/internal/plan"
	"github.com/tamtunnel/pqc-scan/internal/registry"
	"github.com/tamtunnel/pqc-scan/internal/score"
)

// rescoreResult re-runs Mosca + agility + planner on stored findings/probes
// with reg. It returns the new ScanResult (RegistryVersion = reg.Version),
// the semantic registry diff vs oldReg (nil when oldReg is nil), and an
// error if the new registry drops an algorithm present in the findings (W-12).
func rescoreResult(stored model.ScanResult, reg *registry.Registry, oldReg *model.Registry, lifetime, migration int) (model.ScanResult, []registry.RegistryChange, error) {
	if reg == nil {
		return model.ScanResult{}, nil, fmt.Errorf("rescore: no registry to re-score against")
	}
	// W-12 first: nothing is scored until the new registry is known
	// to cover the whole stored inventory.
	missing := missingAlgorithms(stored.Findings, reg)
	if len(missing) > 0 {
		return model.ScanResult{}, nil, fmt.Errorf("rescore: registry %s does not cover algorithm(s) present in the stored scan: %s — re-scan with a registry that covers them, or supply a registry that does (a finding is never silently scored as gone)", reg.Version, strings.Join(missing, ", "))
	}
	// Re-derive Family/Status per finding from the NEW registry
	// lookup (same rule as doScan: registry lookup, else
	// defaultFamilyStatus). The stored values are stale the moment
	// the registry moves.
	findings := make([]model.Finding, len(stored.Findings))
	copy(findings, stored.Findings)
	for i := range findings {
		if e, ok := reg.Lookup(findings[i].Algorithm); ok {
			findings[i].Family = e.Family
			findings[i].Status = e.Status
		} else if fam, status, ok := defaultFamilyStatus(findings[i].Algorithm); ok {
			findings[i].Family = fam
			findings[i].Status = status
		}
	}
	// Probes are reused as-is (no re-probe), but copied before
	// re-stamping: the stored result must not mutate under the
	// caller, and old/new re-scores in one watch run must not
	// share a backing array. The CA-distrust date is re-stamped
	// from the new registry (v1.2) so a rescored result cites the
	// registry it was scored under; the chain evidence itself is
	// never altered.
	probes := append([]model.ProbeResult(nil), stored.Probes...)
	if probes == nil {
		probes = []model.ProbeResult{}
	}
	stampCADistrust(probes, reg, model.LegacyAnchorEvidence(stored.Probes, stored.RegistryVersion))
	mosca := score.Mosca(findings, reg.Model(), lifetime, migration)
	agility := score.Agility(findings, probes, reg.Model())
	pl := plan.Build(findings, mosca, agility, reg.Model())

	out := stored
	out.Findings = findings
	out.Probes = probes
	out.Mosca = mosca
	out.Agility = agility
	out.Plan = pl
	out.RegistryVersion = reg.Version
	if out.SkippedFiles == nil {
		out.SkippedFiles = []model.SkippedFile{}
	}
	if out.SkippedDirs == nil {
		out.SkippedDirs = []model.SkippedDir{}
	}

	var diff []registry.RegistryChange
	if oldReg != nil {
		diff = registry.Diff(oldReg, reg.Model())
	}
	return out, diff, nil
}

// missingAlgorithms returns the sorted, de-duplicated algorithm IDs
// in findings that the registry does not contain.
func missingAlgorithms(findings []model.Finding, reg *registry.Registry) []string {
	seen := map[string]bool{}
	var out []string
	for _, f := range findings {
		if _, ok := reg.Lookup(f.Algorithm); ok {
			continue
		}
		if !seen[f.Algorithm] {
			seen[f.Algorithm] = true
			out = append(out, f.Algorithm)
		}
	}
	sort.Strings(out)
	return out
}
