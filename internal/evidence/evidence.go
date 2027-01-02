// Package evidence exports a scan result as compliance evidence:
// a PCI DSS 12.3.3 mapping (cryptographic inventory + viability
// monitoring, mandatory since 2025-03-31) and an EO 14412 / CBOM
// minimum-elements mapping, as JSON and Markdown.
//
// Honesty rules: this is an evidence export, not an attestation.
// It maps what the scan found to the inventory/monitoring elements
// those frameworks ask for, states the schedule verdict per
// algorithm with named-vs-category coverage, and lists what the
// scan does NOT cover. NIST dates bind federal systems; for the
// private sector they are guidance, not a mandate.
package evidence

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"

	"github.com/tamtunnel/pqc-scan/internal/model"
)

// Entry is one algorithm's evidence row.
type Entry struct {
	Algorithm       string   `json:"algorithm"`
	Role            string   `json:"role"`
	Count           int      `json:"count"`
	Status          string   `json:"status"`
	Coverage        string   `json:"coverage,omitempty"` // named | category
	DeprecatedAfter string   `json:"deprecated_after,omitempty"`
	DisallowedAfter string   `json:"disallowed_after,omitempty"`
	DaysToDisallow  *int     `json:"days_to_disallowance,omitempty"`
	Locations       []string `json:"locations"`
}

// Export is the evidence document.
type Export struct {
	Root            string   `json:"root"`
	RegistryVersion string   `json:"registry_version"`
	ScoredAt        string   `json:"scored_at,omitempty"`
	Sub384BurnDown  int      `json:"sub384_burn_down_count"`
	BurnDownTarget  string   `json:"sub384_burn_down_target"` // zero by this date
	Inventory       []Entry  `json:"inventory"`
	PCI1233         Mapping  `json:"pci_dss_12_3_3"`
	EOCBOM          Mapping  `json:"eo_cbom"`
	ScopeNote       string   `json:"scope_note"`
	Residuals       []string `json:"residuals"`
}

// Mapping is one framework mapping.
type Mapping struct {
	Framework  string   `json:"framework"`
	Elements   []string `json:"elements_satisfied_by_this_export"`
	NotCovered []string `json:"not_covered"`
}

// Build builds the evidence export from a scan result.
func Build(r model.ScanResult) Export {
	mosca := map[string]model.MoscaScore{}
	for _, m := range r.Mosca {
		mosca[m.FindingID] = m
	}
	byKey := map[string]*Entry{}
	var order []string
	burn := 0
	for _, f := range r.Findings {
		if (f.Status == "deprecated" || f.Status == "disallowed") && f.DisallowedAfter != "" && f.DisallowedAfter <= "2027-12-31" {
			burn++
		}
		key := f.Algorithm + "|" + f.Role
		e, ok := byKey[key]
		if !ok {
			e = &Entry{Algorithm: f.Algorithm, Role: f.Role, Status: f.Status,
				Coverage: f.Coverage, DeprecatedAfter: f.DeprecatedAfter,
				DisallowedAfter: f.DisallowedAfter}
			if m, ok := mosca[f.ID]; ok {
				e.DaysToDisallow = m.DaysToDisallowance
			}
			byKey[key] = e
			order = append(order, key)
		}
		e.Count++
		loc := f.File
		if f.Line > 0 {
			loc = fmt.Sprintf("%s:%d", f.File, f.Line)
		}
		if loc != "" {
			e.Locations = append(e.Locations, loc)
		}
	}
	sort.Strings(order)
	inv := make([]Entry, 0, len(order))
	for _, k := range order {
		inv = append(inv, *byKey[k])
	}
	return Export{
		Root: r.Root, RegistryVersion: r.RegistryVersion, ScoredAt: r.ScoredAt,
		Sub384BurnDown: burn, BurnDownTarget: "2027-12-31",
		Inventory: inv,
		PCI1233: Mapping{
			Framework: "PCI DSS 12.3.3 (cryptographic inventory and viability monitoring)",
			Elements: []string{
				"inventory of cryptographic algorithms in use, with locations (this export + cbom.json)",
				"viability verdict per algorithm against the Dec 30, 2026 NIST schedule (status, deprecated/disallowed dates, countdown)",
				"monitoring mechanism: signed registry watch (pqc watch) alerts on schedule/status moves",
				"burn-down metric: sub-384 count to zero by 2027-12-31",
			},
			NotCovered: []string{
				"key management procedures, key custodians, and HSM inventory",
				"cryptography in binaries, firmware, network devices, and third-party services not in the scanned tree",
				"formal attestation — this export is evidence input, not a QSA finding",
			},
		},
		EOCBOM: Mapping{
			Framework: "EO 14412 cryptographic inventory / CycloneDX CBOM minimum elements",
			Elements: []string{
				"CycloneDX 1.7 CBOM (cbom.json) with algorithm, role, and location per asset",
				"transition deadlines per algorithm (federal HVA/high-impact: PQC key establishment by 2030-12-31, signatures by 2031-12-31; Dec 30 schedule is earlier for sub-384)",
				"registry version + scored-at date for reproducibility",
			},
			NotCovered: []string{
				"systems outside the scanned repository / probed hosts",
				"data-classification and harvest-now-decrypt-later exposure assessment",
			},
		},
		ScopeNote: "NIST Dec 30, 2026 dates bind federal systems; for the private sector they are guidance, not a mandate. X25519/secp256k1 are category-covered, not named. Hybrid X25519MLKEM768 remains legitimate after classical disallowance.",
		Residuals: []string{
			"languages beyond Go/Python/JS-TS are not code-scanned",
			"config scanning covers nginx/Apache/OpenSSL/sshd/YAML/Dockerfile directive lines, not every config dialect",
			"probe chain verdicts cover presented/verified chains only",
		},
	}
}

// JSON renders the export as indented JSON.
func JSON(r model.ScanResult) ([]byte, error) {
	return json.MarshalIndent(Build(r), "", "  ")
}

// Markdown renders the export as Markdown.
func Markdown(r model.ScanResult) string {
	e := Build(r)
	var b strings.Builder
	fmt.Fprintf(&b, "# Cryptographic evidence export — %s\n\n", e.Root)
	fmt.Fprintf(&b, "Registry %s, scored at %s. Sub-384 burn-down: **%d finding(s) to zero by %s**.\n\n",
		e.RegistryVersion, e.ScoredAt, e.Sub384BurnDown, e.BurnDownTarget)
	b.WriteString("## Inventory\n\n| Algorithm | Role | Count | Status | Coverage | Deprecated after | Disallowed after | Days to disallowance |\n|---|---|---|---|---|---|---|---|\n")
	for _, en := range e.Inventory {
		days := ""
		if en.DaysToDisallow != nil {
			days = fmt.Sprintf("%d", *en.DaysToDisallow)
		}
		fmt.Fprintf(&b, "| %s | %s | %d | %s | %s | %s | %s | %s |\n",
			en.Algorithm, en.Role, en.Count, en.Status, en.Coverage, en.DeprecatedAfter, en.DisallowedAfter, days)
	}
	for _, m := range []Mapping{e.PCI1233, e.EOCBOM} {
		fmt.Fprintf(&b, "\n## %s\n\nSatisfied by this export:\n", m.Framework)
		for _, el := range m.Elements {
			fmt.Fprintf(&b, "- %s\n", el)
		}
		b.WriteString("\nNot covered:\n")
		for _, el := range m.NotCovered {
			fmt.Fprintf(&b, "- %s\n", el)
		}
	}
	fmt.Fprintf(&b, "\n## Scope\n\n%s\n\nResiduals:\n", e.ScopeNote)
	for _, r := range e.Residuals {
		fmt.Fprintf(&b, "- %s\n", r)
	}
	return b.String()
}
