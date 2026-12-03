// Package policy implements CI gating for pqc-scan: a minimal YAML-subset
// policy file (a deny list of registry algorithm IDs), a baseline store,
// and the check/diff operations the `pqc check` and `pqc diff` commands
// use.
//
// Design choice (architect verdict v2 §4): no algorithm name is
// hardcoded in the matching logic. Deny patterns come from the policy
// file and are glob-matched against registry IDs; whether a denied
// finding actually fails the check is decided by the finding's
// registry-derived Status field (Status "quantum-vulnerable", filled by
// score/plan via registry lookup), not by a list in code. The default
// deny list below is data — the contents of a policy file, parsed by the
// same parser as a user-supplied file — not matching logic. When a
// finding has no Status yet (it has not been through registry
// enrichment), the pattern match alone decides, fail-closed, so CI
// gating still works on raw scanner output.
//
// Consequence: introducing a hybrid (e.g. X25519MLKEM768) never fails a
// check against the default policy — hybrid IDs are not denied, and
// their registry Status is "approved", not "quantum-vulnerable".
package policy

import (
	"encoding/json"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"

	"github.com/tamtunnel/pqc-scan/internal/model"
)

// Policy is a CI policy. Only the deny list exists in v0.1.
type Policy struct {
	Deny []string `yaml:"deny"`
}

// DefaultPolicyYAML is the default policy, as a policy file would state
// it: deny newly introduced classical, quantum-vulnerable algorithms.
// Hybrid and post-quantum IDs are deliberately absent.
const DefaultPolicyYAML = `deny:
  - RSA-*
  - ECDSA-*
  - DH-*
  - Ed25519
  - X25519
`

// DefaultPolicy returns the default policy, parsed by the same parser
// used for user-supplied policy files.
func DefaultPolicy() (*Policy, error) {
	return ParsePolicy([]byte(DefaultPolicyYAML))
}

// ParsePolicy parses the minimal YAML subset used by policy files:
//
//	deny:
//	  - RSA-*
//	  - ECDSA-*
//
// or the flow form:
//
//	deny: [RSA-*, ECDSA-*]
//
// Unknown keys are ignored; comments (# ...) and blank lines are
// skipped; list items may be single- or double-quoted.
func ParsePolicy(data []byte) (*Policy, error) {
	p := &Policy{}
	lines := strings.Split(string(data), "\n")
	inDeny := false
	for i, raw := range lines {
		line := stripComment(raw)
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			continue
		}
		if strings.HasPrefix(trimmed, "deny:") {
			inDeny = true
			rest := strings.TrimSpace(strings.TrimPrefix(trimmed, "deny:"))
			if rest == "" {
				continue
			}
			items, err := parseFlowList(rest)
			if err != nil {
				return nil, fmt.Errorf("policy line %d: %w", i+1, err)
			}
			p.Deny = append(p.Deny, items...)
			continue
		}
		if inDeny && strings.HasPrefix(trimmed, "- ") || inDeny && trimmed == "-" {
			item := strings.TrimSpace(strings.TrimPrefix(trimmed, "-"))
			item = unquote(item)
			if item == "" {
				return nil, fmt.Errorf("policy line %d: empty deny entry", i+1)
			}
			p.Deny = append(p.Deny, item)
			continue
		}
		// Any other top-level key ends the deny block.
		if !strings.HasPrefix(line, " ") && !strings.HasPrefix(line, "\t") {
			inDeny = false
		}
	}
	return p, nil
}

// stripComment removes a # comment. A # inside quotes is kept.
func stripComment(s string) string {
	var quote byte
	for i := 0; i < len(s); i++ {
		c := s[i]
		if quote != 0 {
			if c == quote {
				quote = 0
			}
			continue
		}
		if c == '\'' || c == '"' {
			quote = c
			continue
		}
		if c == '#' {
			return s[:i]
		}
	}
	return s
}

func unquote(s string) string {
	s = strings.TrimSpace(s)
	if len(s) >= 2 {
		if (s[0] == '"' && s[len(s)-1] == '"') || (s[0] == '\'' && s[len(s)-1] == '\'') {
			return s[1 : len(s)-1]
		}
	}
	return s
}

// parseFlowList parses "[a, b, c]" (or "[]" / a single bare value).
func parseFlowList(s string) ([]string, error) {
	s = strings.TrimSpace(s)
	if s == "[]" {
		return nil, nil
	}
	if !strings.HasPrefix(s, "[") {
		// Bare single value after "deny:".
		return []string{unquote(s)}, nil
	}
	if !strings.HasSuffix(s, "]") {
		return nil, fmt.Errorf("unclosed flow list %q", s)
	}
	inner := strings.TrimSpace(s[1 : len(s)-1])
	if inner == "" {
		return nil, nil
	}
	var out []string
	for _, part := range strings.Split(inner, ",") {
		item := unquote(strings.TrimSpace(part))
		if item == "" {
			return nil, fmt.Errorf("empty entry in flow list %q", s)
		}
		out = append(out, item)
	}
	return out, nil
}

// LoadPolicy reads and parses a policy file.
func LoadPolicy(path string) (*Policy, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("policy: read %s: %w", path, err)
	}
	p, err := ParsePolicy(data)
	if err != nil {
		return nil, fmt.Errorf("policy: parse %s: %w", path, err)
	}
	return p, nil
}

// matchPattern glob-matches a deny pattern against a registry algorithm
// ID. Patterns are matched with path.Match semantics ("RSA-*" matches
// "RSA-2048"); a pattern with no glob metacharacters must match exactly.
// An invalid pattern never matches.
func matchPattern(pattern, id string) bool {
	if !strings.ContainsAny(pattern, "*?[") {
		return pattern == id
	}
	ok, err := path.Match(pattern, id)
	return err == nil && ok
}

// denied reports whether a finding violates the policy: its algorithm ID
// matches a deny pattern AND the registry says it is
// quantum-vulnerable. When Status is empty (finding not yet enriched
// from the registry) the pattern match alone decides, fail-closed.
func denied(f model.Finding, pol *Policy) bool {
	if pol == nil {
		return false
	}
	for _, pattern := range pol.Deny {
		if matchPattern(pattern, f.Algorithm) {
			if f.Status == "" || f.Status == "quantum-vulnerable" {
				return true
			}
			return false
		}
	}
	return false
}

// Diff compares a baseline against current findings by Finding.ID.
// added: in current, not in baseline. removed: in baseline, not in
// current. changed: same ID, different content. All slices are sorted
// by ID for deterministic output.
func Diff(baseline, current []model.Finding) (added, removed, changed []model.Finding) {
	base := map[string]model.Finding{}
	for _, f := range baseline {
		base[f.ID] = f
	}
	cur := map[string]model.Finding{}
	for _, f := range current {
		cur[f.ID] = f
	}
	for id, f := range cur {
		if bf, ok := base[id]; !ok {
			added = append(added, f)
		} else if bf != f {
			changed = append(changed, f)
		}
	}
	for id, f := range base {
		if _, ok := cur[id]; !ok {
			removed = append(removed, f)
		}
	}
	sortByID(added)
	sortByID(removed)
	sortByID(changed)
	return added, removed, changed
}

func sortByID(fs []model.Finding) {
	sort.Slice(fs, func(i, j int) bool { return fs[i].ID < fs[j].ID })
}

// Check fails (returns failed=true) if any finding that is NEW versus
// the baseline violates the policy. `added` returns all newly added
// findings, so callers can report them; `failed` is true only when at
// least one added finding is denied. Removing a finding never fails.
// A nil policy means "no policy": nothing is denied.
func Check(baseline, current []model.Finding, pol *Policy) (failed bool, added []model.Finding) {
	added, _, _ = Diff(baseline, current)
	for _, f := range added {
		if denied(f, pol) {
			failed = true
		}
	}
	return failed, added
}

// SaveBaseline writes findings as JSON to path, creating parent
// directories as needed.
func SaveBaseline(path string, findings []model.Finding) error {
	if findings == nil {
		findings = []model.Finding{}
	}
	data, err := json.MarshalIndent(findings, "", "  ")
	if err != nil {
		return fmt.Errorf("policy: marshal baseline: %w", err)
	}
	if dir := filepath.Dir(path); dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return fmt.Errorf("policy: create baseline dir: %w", err)
		}
	}
	if err := os.WriteFile(path, data, 0o644); err != nil {
		return fmt.Errorf("policy: write baseline %s: %w", path, err)
	}
	return nil
}

// LoadBaseline reads a baseline JSON file. It accepts both the plain
// []model.Finding array written by SaveBaseline and a full
// model.ScanResult JSON object (whose findings are used).
func LoadBaseline(path string) ([]model.Finding, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("policy: read baseline %s: %w", path, err)
	}
	var findings []model.Finding
	if err := json.Unmarshal(data, &findings); err == nil {
		return findings, nil
	}
	var result model.ScanResult
	if err := json.Unmarshal(data, &result); err != nil {
		return nil, fmt.Errorf("policy: parse baseline %s: not a finding list or scan result: %w", path, err)
	}
	if result.Findings == nil {
		return nil, fmt.Errorf("policy: parse baseline %s: no findings found", path)
	}
	return result.Findings, nil
}
