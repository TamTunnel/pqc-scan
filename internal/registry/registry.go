// Package registry loads the versioned algorithm registry (algorithms.yaml,
// v2 schema) and provides lookups for the scorer, planner and policy code.
//
// The registry is data, not code: scorer/planner/policy must read algorithm
// properties (status, family, confidence, replacement candidates, swap cost,
// and since v1.4 the per-class deprecated_after/disallowed_after schedule
// dates plus named-vs-category coverage) from here and must never compare
// against a literal algorithm name in code. A new algorithm, a new
// confidence level or a new deprecation date within a schema the binary
// understands is a registry edit plus a test. A schedule/schema change the
// binary does NOT understand is refused loudly: registry 2.1.0 carries
// min_binary_version and per-entry coverage/schedule_* fields that
// pre-v1.4 strict parsers reject as unknown keys, so an old binary can
// never silently mis-score the Dec 30, 2026 NIST schedule.
//
// YAML parsing: Go's standard library has no YAML parser and v0.1 adds no
// third-party dependencies, so this package implements a small strict parser
// for exactly the YAML subset used by algorithms.yaml:
//
//   - top-level "key: value" mappings (keys: version, feed, algorithms only)
//   - block sequences ("- id: ..." items)
//   - "key: value" scalars (plain, double-quoted, single-quoted)
//   - inline flow maps "{id: ..., family: ..., note: ...}"
//   - inline flow lists "[a, b]"
//
// The "feed:" top-level key (v1.1 watch) is a block mapping with
// exactly four scalar fields — version, date, previous_version,
// previous_hash — parsed by parseFeedBlock. A feed block is optional;
// when present, its version must equal the registry's version.
//
// Anything else (tabs, anchors, tags, block scalars, flow maps spanning
// lines, unknown keys/fields, duplicate keys/ids) is rejected with an error.
package registry

import (
	_ "embed"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/tamtunnel/pqc-scan/internal/model"
)

//go:embed algorithms.yaml
var algorithmsYAML []byte

// BinaryVersion is this binary's version. A registry whose
// min_binary_version is newer is refused at load (see parseRegistry):
// consuming a schedule the scorer does not understand would silently
// mis-score, which is the one outcome the strict parser exists to
// prevent. cmd/pqc's Version is this constant.
const BinaryVersion = "1.4.0"

// Registry is a loaded, indexed view of a model.Registry. It embeds
// *model.Registry so Version and Algorithms are accessed directly
// (reg.Version, reg.Algorithms); pass reg.Registry (or reg.Model()) to
// functions such as score.Mosca or plan.Build that take a *model.Registry.
type Registry struct {
	*model.Registry
	byID map[string]model.AlgorithmEntry
}

// Load loads the embedded algorithms.yaml.
func Load() (*Registry, error) {
	return LoadFromBytes(algorithmsYAML)
}

// LoadFile loads a registry from a YAML file on disk, in exactly the
// same format as the embedded algorithms.yaml (same strict parser, so
// a malformed or downgraded file is rejected, not silently accepted).
// This is how a user re-ranks with a changed registry — e.g. a family
// moved to "degraded" after a new weakness — with no code change:
// pqc scan --registry file.yaml. The file's "version" is reported as
// RegistryVersion in the scan result, so a re-rank is attributable.
func LoadFile(path string) (*Registry, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read registry file %s: %w", path, err)
	}
	return LoadFromBytes(b)
}

// LoadFromBytes parses registry YAML. It rejects anything outside the
// supported subset (see package docs) with an error.
func LoadFromBytes(b []byte) (*Registry, error) {
	m, err := parseRegistry(b)
	if err != nil {
		return nil, err
	}
	r := &Registry{Registry: m, byID: make(map[string]model.AlgorithmEntry, len(m.Algorithms))}
	for _, e := range m.Algorithms {
		r.byID[e.ID] = e
	}
	return r, nil
}

// Model returns the underlying *model.Registry for APIs that take one
// (score.Mosca, score.Agility, plan.Build).
func (r *Registry) Model() *model.Registry {
	if r == nil {
		return nil
	}
	return r.Registry
}

// Lookup returns the registry entry for an algorithm ID.
func (r *Registry) Lookup(id string) (model.AlgorithmEntry, bool) {
	if r == nil {
		return model.AlgorithmEntry{}, false
	}
	e, ok := r.byID[id]
	return e, ok
}

// StatusOverrides compares a custom registry against the embedded
// one and reports every algorithm whose embedded status is
// quantum-vulnerable (or worse) but whose custom status is approved
// or sound — a registry edit that would whitewash a denied algorithm
// (judge M6). The deny list, not the registry, decides gate outcomes
// (see internal/policy), so an override never silently neuters a
// check; this warning makes it loud at load time.
func StatusOverrides(custom, embedded *Registry) []string {
	if custom == nil || embedded == nil {
		return nil
	}
	var out []string
	for _, e := range embedded.Algorithms {
		switch e.Status {
		case "quantum-vulnerable", "weak", "broken", "degraded", "deprecated", "disallowed":
		default:
			continue
		}
		if c, ok := custom.Lookup(e.ID); ok && (c.Status == "approved" || c.Status == "sound") {
			out = append(out, fmt.Sprintf("registry overrides deny-list status for %s: %s -> %s", e.ID, e.Status, c.Status))
		}
	}
	return out
}

// Lookup is the package-level form for callers holding a *model.Registry.
func Lookup(reg *model.Registry, id string) (model.AlgorithmEntry, bool) {
	if reg == nil {
		return model.AlgorithmEntry{}, false
	}
	for _, e := range reg.Algorithms {
		if e.ID == id {
			return e, true
		}
	}
	return model.AlgorithmEntry{}, false
}

// --- strict YAML-subset parser ---

var (
	allowedTopKeys = map[string]bool{"version": true, "min_binary_version": true, "feed": true, "algorithms": true}
	// allowedFeedKeys is the exact field set of the feed manifest
	// block. Unknown fields are rejected, duplicates are rejected,
	// and all four must be present (previous_version /
	// previous_hash may be empty strings, for a genesis feed).
	allowedFeedKeys = map[string]bool{
		"version": true, "date": true,
		"previous_version": true, "previous_hash": true,
	}
	allowedAlgKeys = map[string]bool{
		"id": true, "family": true, "assumption": true, "standard": true,
		"status": true, "confidence": true, "confidence_source": true,
		"confidence_date": true, "role": true, "deprecated_after": true,
		"disallowed_after": true, "replacement_candidates": true,
		"swap_cost": true, "size_notes": true,
		"ca_distrust_after": true, "ca_distrust_source": true,
		"ca_distrust_announced":  true,
		"ca_root_distrust_after": true, "ca_root_distrust_source": true,
		"ca_root_distrust_announced": true,
		"coverage":                   true, "schedule_source": true, "schedule_announced": true,
	}
	allowedReplKeys = map[string]bool{"id": true, "family": true, "note": true}
	allowedFamilies = map[string]bool{
		"structured-lattice": true, "unstructured-lattice": true,
		"code-based": true, "hash-based": true, "classical": true,
		"hybrid": true, "symmetric": true, "hash": true,
		"password-hash": true, "random": true,
	}
	allowedStatuses = map[string]bool{
		"approved": true, "watch": true, "degraded": true,
		"deprecated": true, "disallowed": true, "quantum-vulnerable": true,
		"sound": true, "weak": true, "broken": true,
	}
	allowedConfidences = map[string]bool{"high": true, "medium": true, "low": true}
	allowedSwapCosts   = map[string]bool{
		"config": true, "code": true, "firmware": true, "hardware": true, "vendor": true,
	}
	allowedRoles = map[string]bool{
		"key-establishment": true, "signature": true, "hash": true,
		"symmetric": true, "random": true, "password-hash": true,
	}
)

type srcLine struct {
	indent int
	text   string // content after indent, trailing comment stripped
	num    int    // 1-based line number
}

type parser struct {
	lines []srcLine
	pos   int
}

func parseRegistry(b []byte) (*model.Registry, error) {
	p, err := newParser(b)
	if err != nil {
		return nil, err
	}
	reg := &model.Registry{}
	seenTop := map[string]bool{}
	for p.pos < len(p.lines) {
		ln := p.lines[p.pos]
		if ln.indent != 0 {
			return nil, fmt.Errorf("line %d: top-level key must start at column 0", ln.num)
		}
		key, val, hasVal, err := splitKeyValue(ln.text)
		if err != nil {
			return nil, fmt.Errorf("line %d: %w", ln.num, err)
		}
		if !allowedTopKeys[key] {
			return nil, fmt.Errorf("line %d: unknown top-level key %q", ln.num, key)
		}
		if seenTop[key] {
			return nil, fmt.Errorf("line %d: duplicate top-level key %q", ln.num, key)
		}
		seenTop[key] = true
		p.pos++
		switch key {
		case "version":
			if !hasVal {
				return nil, fmt.Errorf("line %d: version requires a scalar value", ln.num)
			}
			v, err := parseScalar(val, ln.num)
			if err != nil {
				return nil, err
			}
			reg.Version = v
		case "min_binary_version":
			if !hasVal {
				return nil, fmt.Errorf("line %d: min_binary_version requires a scalar value", ln.num)
			}
			v, err := parseScalar(val, ln.num)
			if err != nil {
				return nil, err
			}
			reg.MinBinaryVersion = v
		case "feed":
			if hasVal {
				return nil, fmt.Errorf("line %d: feed must be a block mapping, not a scalar", ln.num)
			}
			fm, err := p.parseFeedBlock()
			if err != nil {
				return nil, err
			}
			reg.Feed = fm
		case "algorithms":
			if hasVal {
				return nil, fmt.Errorf("line %d: algorithms must be a block sequence, not a scalar", ln.num)
			}
			algs, err := p.parseAlgorithmList()
			if err != nil {
				return nil, err
			}
			reg.Algorithms = algs
		}
	}
	if reg.Version == "" {
		return nil, fmt.Errorf("registry: missing required top-level key \"version\"")
	}
	if reg.MinBinaryVersion != "" && model.CompareVersions(reg.MinBinaryVersion, BinaryVersion) > 0 {
		return nil, fmt.Errorf("registry %s requires pqc binary >= %s (this binary is %s) — upgrade pqc; refusing to score a schedule this binary does not understand", reg.Version, reg.MinBinaryVersion, BinaryVersion)
	}
	// The manifest is the feed's identity: its version must be the
	// registry's version. Checked here (after the loop) so the two
	// keys may appear in either order in the file.
	if reg.Feed != nil && reg.Feed.Version != reg.Version {
		return nil, fmt.Errorf("registry: feed version %q does not match registry version %q", reg.Feed.Version, reg.Version)
	}
	if len(reg.Algorithms) == 0 {
		return nil, fmt.Errorf("registry: missing or empty required top-level key \"algorithms\"")
	}
	seenIDs := map[string]bool{}
	for _, e := range reg.Algorithms {
		if seenIDs[e.ID] {
			return nil, fmt.Errorf("registry: duplicate algorithm id %q", e.ID)
		}
		seenIDs[e.ID] = true
	}
	// Replacement candidates are semantic, not just syntactic (judge
	// M7): every candidate id must exist in the registry, and its
	// declared family must match the entry's family. A typo must fail
	// the load, never produce a plan step telling an engineer to
	// migrate to an algorithm that does not exist.
	byID := map[string]model.AlgorithmEntry{}
	for _, e := range reg.Algorithms {
		byID[e.ID] = e
	}
	for _, e := range reg.Algorithms {
		for _, c := range e.ReplacementCandidates {
			target, ok := byID[c.ID]
			if !ok {
				return nil, fmt.Errorf("registry: algorithm %q replacement candidate %q does not exist in the registry", e.ID, c.ID)
			}
			if target.Family != c.Family {
				return nil, fmt.Errorf("registry: algorithm %q replacement candidate %q declares family %q but the registry entry has family %q", e.ID, c.ID, c.Family, target.Family)
			}
		}
	}
	// The registry file is the single source of ordering truth, so file
	// order is preserved as-is (no sorting).
	return reg, nil
}

func newParser(b []byte) (*parser, error) {
	var lines []srcLine
	for i, raw := range strings.Split(string(b), "\n") {
		raw = strings.TrimSuffix(raw, "\r")
		if strings.ContainsRune(raw, '\t') {
			return nil, fmt.Errorf("line %d: tab indentation is not allowed", i+1)
		}
		indent := 0
		for indent < len(raw) && raw[indent] == ' ' {
			indent++
		}
		text := stripComment(raw[indent:])
		text = strings.TrimRight(text, " ")
		if strings.TrimSpace(text) == "" {
			continue
		}
		lines = append(lines, srcLine{indent: indent, text: text, num: i + 1})
	}
	return &parser{lines: lines}, nil
}

// stripComment removes a trailing " #..." comment outside quotes.
func stripComment(s string) string {
	inSingle, inDouble := false, false
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case inSingle:
			if c == '\'' {
				if i+1 < len(s) && s[i+1] == '\'' {
					i++
				} else {
					inSingle = false
				}
			}
		case inDouble:
			if c == '\\' {
				i++
			} else if c == '"' {
				inDouble = false
			}
		case c == '\'':
			inSingle = true
		case c == '"':
			inDouble = true
		case c == '#' && i > 0 && s[i-1] == ' ':
			return s[:i]
		case c == '#' && i == 0:
			return ""
		}
	}
	return s
}

// splitKeyValue splits "key: value" or "key:" into key, value, hasValue.
// It errors on lines without a ": " or trailing ":" separator.
func splitKeyValue(s string) (key, val string, hasVal bool, err error) {
	// Find the first ':' that ends the key: followed by space or EOL.
	for i := 0; i < len(s); i++ {
		if s[i] == ':' && (i+1 == len(s) || s[i+1] == ' ') {
			key = strings.TrimSpace(s[:i])
			if key == "" || strings.ContainsAny(key, " \t\"'{}[],&*!|>%@`") {
				return "", "", false, fmt.Errorf("invalid key %q", s[:i])
			}
			if i+1 == len(s) {
				return key, "", false, nil
			}
			return key, strings.TrimSpace(s[i+2:]), true, nil
		}
	}
	return "", "", false, fmt.Errorf("expected \"key: value\", got %q", s)
}

// parseScalar parses a plain, double-quoted or single-quoted scalar.
func parseScalar(s string, lineNum int) (string, error) {
	if s == "" {
		return "", fmt.Errorf("line %d: empty scalar value", lineNum)
	}
	switch s[0] {
	case '"':
		if len(s) < 2 || s[len(s)-1] != '"' {
			return "", fmt.Errorf("line %d: unterminated double-quoted string %q", lineNum, s)
		}
		v, err := strconv.Unquote(s)
		if err != nil {
			return "", fmt.Errorf("line %d: invalid double-quoted string %q: %v", lineNum, s, err)
		}
		return v, nil
	case '\'':
		if len(s) < 2 || s[len(s)-1] != '\'' {
			return "", fmt.Errorf("line %d: unterminated single-quoted string %q", lineNum, s)
		}
		return strings.ReplaceAll(s[1:len(s)-1], "''", "'"), nil
	case '{', '[', '&', '*', '!', '|', '>', '%', '@', '`':
		return "", fmt.Errorf("line %d: unsupported scalar construct %q", lineNum, s)
	default:
		if strings.Contains(s, ": ") || strings.HasSuffix(s, ":") {
			return "", fmt.Errorf("line %d: plain scalar %q contains a mapping separator", lineNum, s)
		}
		if strings.ContainsAny(s, "{}[]") {
			return "", fmt.Errorf("line %d: plain scalar %q contains flow characters", lineNum, s)
		}
		return s, nil
	}
}

// splitFlow splits a comma-separated flow value at depth 0, respecting
// single/double quotes. It errors on unbalanced quotes or brackets.
func splitFlow(s string, lineNum int) ([]string, error) {
	var parts []string
	depth := 0
	inSingle, inDouble := false, false
	start := 0
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case inSingle:
			if c == '\'' {
				if i+1 < len(s) && s[i+1] == '\'' {
					i++
				} else {
					inSingle = false
				}
			}
		case inDouble:
			if c == '\\' {
				i++
			} else if c == '"' {
				inDouble = false
			}
		case c == '\'':
			inSingle = true
		case c == '"':
			inDouble = true
		case c == '{' || c == '[':
			depth++
		case c == '}' || c == ']':
			depth--
			if depth < 0 {
				return nil, fmt.Errorf("line %d: unbalanced closing bracket in %q", lineNum, s)
			}
		case c == ',' && depth == 0:
			parts = append(parts, strings.TrimSpace(s[start:i]))
			start = i + 1
		}
	}
	if inSingle || inDouble {
		return nil, fmt.Errorf("line %d: unterminated quote in %q", lineNum, s)
	}
	if depth != 0 {
		return nil, fmt.Errorf("line %d: unbalanced brackets in %q", lineNum, s)
	}
	parts = append(parts, strings.TrimSpace(s[start:]))
	return parts, nil
}

// parseFlowList parses "[a, b, ...]" into scalars.
func parseFlowList(s string, lineNum int) ([]string, error) {
	if !strings.HasPrefix(s, "[") || !strings.HasSuffix(s, "]") {
		return nil, fmt.Errorf("line %d: expected flow list [a, b], got %q", lineNum, s)
	}
	inner := strings.TrimSpace(s[1 : len(s)-1])
	if inner == "" {
		return []string{}, nil
	}
	parts, err := splitFlow(inner, lineNum)
	if err != nil {
		return nil, err
	}
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		v, err := parseScalar(p, lineNum)
		if err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, nil
}

// parseFlowMap parses "{k: v, ...}" into key/value pairs.
func parseFlowMap(s string, lineNum int) (map[string]string, error) {
	if !strings.HasPrefix(s, "{") || !strings.HasSuffix(s, "}") {
		return nil, fmt.Errorf("line %d: expected flow map {k: v}, got %q", lineNum, s)
	}
	inner := strings.TrimSpace(s[1 : len(s)-1])
	if inner == "" {
		return map[string]string{}, nil
	}
	parts, err := splitFlow(inner, lineNum)
	if err != nil {
		return nil, err
	}
	out := make(map[string]string, len(parts))
	for _, p := range parts {
		k, v, hasVal, err := splitKeyValue(p)
		if err != nil || !hasVal {
			return nil, fmt.Errorf("line %d: invalid flow-map entry %q", lineNum, p)
		}
		if _, dup := out[k]; dup {
			return nil, fmt.Errorf("line %d: duplicate key %q in flow map", lineNum, k)
		}
		sv, err := parseScalar(v, lineNum)
		if err != nil {
			return nil, err
		}
		out[k] = sv
	}
	return out, nil
}

// parseFeedBlock parses the block mapping under "feed:". The block
// holds exactly the four manifest fields; all four must be present
// (previous_version / previous_hash may be empty, for a genesis
// feed with no predecessor). Unknown fields, duplicate fields and
// non-scalar values are rejected.
func (p *parser) parseFeedBlock() (*model.FeedManifest, error) {
	if p.pos >= len(p.lines) {
		return nil, fmt.Errorf("feed: empty block mapping")
	}
	indent := p.lines[p.pos].indent
	if indent == 0 {
		return nil, fmt.Errorf("line %d: feed fields must be indented", p.lines[p.pos].num)
	}
	fm := &model.FeedManifest{}
	seen := map[string]bool{}
	for p.pos < len(p.lines) {
		ln := p.lines[p.pos]
		if ln.indent != indent {
			break
		}
		fkey, fval, fhas, err := splitKeyValue(ln.text)
		if err != nil {
			return nil, fmt.Errorf("line %d: %w", ln.num, err)
		}
		if !allowedFeedKeys[fkey] {
			return nil, fmt.Errorf("line %d: unknown feed field %q", ln.num, fkey)
		}
		if seen[fkey] {
			return nil, fmt.Errorf("line %d: duplicate feed field %q", ln.num, fkey)
		}
		seen[fkey] = true
		if !fhas {
			return nil, fmt.Errorf("line %d: feed field %q requires a scalar value", ln.num, fkey)
		}
		v, err := parseScalar(fval, ln.num)
		if err != nil {
			return nil, err
		}
		switch fkey {
		case "version":
			fm.Version = v
		case "date":
			fm.Date = v
		case "previous_version":
			fm.PreviousVersion = v
		case "previous_hash":
			fm.PreviousHash = v
		}
		p.pos++
	}
	for _, k := range []string{"version", "date", "previous_version", "previous_hash"} {
		if !seen[k] {
			return nil, fmt.Errorf("feed: missing required field %q", k)
		}
	}
	if fm.Version == "" {
		return nil, fmt.Errorf("feed: field \"version\" must not be empty")
	}
	if fm.Date == "" {
		return nil, fmt.Errorf("feed: field \"date\" must not be empty")
	}
	return fm, nil
}

// parseAlgorithmList parses the block sequence under "algorithms:".
func (p *parser) parseAlgorithmList() ([]model.AlgorithmEntry, error) {
	if p.pos >= len(p.lines) {
		return nil, fmt.Errorf("algorithms: empty block sequence")
	}
	indent := p.lines[p.pos].indent
	var out []model.AlgorithmEntry
	for p.pos < len(p.lines) {
		ln := p.lines[p.pos]
		if ln.indent != indent || !strings.HasPrefix(ln.text, "- ") {
			break
		}
		entry, err := p.parseAlgorithmEntry(indent)
		if err != nil {
			return nil, err
		}
		out = append(out, entry)
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("algorithms: empty block sequence")
	}
	return out, nil
}

// parseAlgorithmEntry parses one "- id: ..." item and its indented fields.
func (p *parser) parseAlgorithmEntry(dashIndent int) (model.AlgorithmEntry, error) {
	ln := p.lines[p.pos]
	rest := strings.TrimSpace(strings.TrimPrefix(ln.text, "-"))
	if rest == "" {
		return model.AlgorithmEntry{}, fmt.Errorf("line %d: list item must start with \"- id: ...\"", ln.num)
	}
	key, val, hasVal, err := splitKeyValue(rest)
	if err != nil || key != "id" || !hasVal {
		return model.AlgorithmEntry{}, fmt.Errorf("line %d: list item must start with \"- id: ...\"", ln.num)
	}
	entry := model.AlgorithmEntry{}
	id, err := parseScalar(val, ln.num)
	if err != nil {
		return model.AlgorithmEntry{}, err
	}
	entry.ID = id
	fieldIndent := dashIndent + 2
	seen := map[string]bool{"id": true}
	p.pos++
	for p.pos < len(p.lines) {
		fl := p.lines[p.pos]
		if fl.indent < fieldIndent {
			break
		}
		if fl.indent != fieldIndent {
			return model.AlgorithmEntry{}, fmt.Errorf("line %d: unexpected indentation %d, expected %d", fl.num, fl.indent, fieldIndent)
		}
		fkey, fval, fhas, err := splitKeyValue(fl.text)
		if err != nil {
			return model.AlgorithmEntry{}, fmt.Errorf("line %d: %w", fl.num, err)
		}
		if !allowedAlgKeys[fkey] {
			return model.AlgorithmEntry{}, fmt.Errorf("line %d: unknown algorithm field %q", fl.num, fkey)
		}
		if seen[fkey] {
			return model.AlgorithmEntry{}, fmt.Errorf("line %d: duplicate field %q", fl.num, fkey)
		}
		seen[fkey] = true
		p.pos++
		if err := p.parseAlgorithmField(&entry, fkey, fval, fhas, fl.num, fieldIndent); err != nil {
			return model.AlgorithmEntry{}, err
		}
	}
	if err := validateEntry(entry); err != nil {
		return model.AlgorithmEntry{}, err
	}
	return entry, nil
}

func (p *parser) parseAlgorithmField(e *model.AlgorithmEntry, key, val string, hasVal bool, lineNum, fieldIndent int) error {
	setScalar := func(dst *string) error {
		if !hasVal {
			return fmt.Errorf("line %d: field %q requires a scalar value", lineNum, key)
		}
		v, err := parseScalar(val, lineNum)
		if err != nil {
			return err
		}
		*dst = v
		return nil
	}
	switch key {
	case "family", "assumption", "standard", "status", "confidence",
		"confidence_source", "confidence_date", "deprecated_after",
		"disallowed_after", "swap_cost", "size_notes",
		"ca_distrust_after", "ca_distrust_source", "ca_distrust_announced",
		"ca_root_distrust_after", "ca_root_distrust_source", "ca_root_distrust_announced",
		"coverage", "schedule_source", "schedule_announced":
		var dst *string
		switch key {
		case "family":
			dst = &e.Family
		case "assumption":
			dst = &e.Assumption
		case "standard":
			dst = &e.Standard
		case "status":
			dst = &e.Status
		case "confidence":
			dst = &e.Confidence
		case "confidence_source":
			dst = &e.ConfidenceSource
		case "confidence_date":
			dst = &e.ConfidenceDate
		case "deprecated_after":
			dst = &e.DeprecatedAfter
		case "disallowed_after":
			dst = &e.DisallowedAfter
		case "swap_cost":
			dst = &e.SwapCost
		case "size_notes":
			dst = &e.SizeNotes
		case "ca_distrust_after":
			dst = &e.CADistrustAfter
		case "ca_distrust_source":
			dst = &e.CADistrustSource
		case "ca_distrust_announced":
			dst = &e.CADistrustAnnounced
		case "ca_root_distrust_after":
			dst = &e.CARootDistrustAfter
		case "ca_root_distrust_source":
			dst = &e.CARootDistrustSource
		case "ca_root_distrust_announced":
			dst = &e.CARootDistrustAnnounced
		case "coverage":
			dst = &e.Coverage
		case "schedule_source":
			dst = &e.ScheduleSource
		case "schedule_announced":
			dst = &e.ScheduleAnnounced
		}
		return setScalar(dst)
	case "role":
		if !hasVal {
			return fmt.Errorf("line %d: field \"role\" requires an inline list [a, b]", lineNum)
		}
		roles, err := parseFlowList(val, lineNum)
		if err != nil {
			return err
		}
		e.Role = roles
		return nil
	case "replacement_candidates":
		if hasVal {
			return fmt.Errorf("line %d: replacement_candidates must be a block sequence, not a scalar", lineNum)
		}
		cands, err := p.parseReplacementList(fieldIndent + 2)
		if err != nil {
			return err
		}
		e.ReplacementCandidates = cands
		return nil
	default:
		return fmt.Errorf("line %d: unhandled field %q", lineNum, key)
	}
}

// parseReplacementList parses the block sequence of "- {id: ..., ...}" items.
func (p *parser) parseReplacementList(indent int) ([]model.ReplacementCandidate, error) {
	var out []model.ReplacementCandidate
	for p.pos < len(p.lines) {
		ln := p.lines[p.pos]
		if ln.indent != indent || !strings.HasPrefix(ln.text, "- ") {
			break
		}
		rest := strings.TrimSpace(strings.TrimPrefix(ln.text, "-"))
		m, err := parseFlowMap(rest, ln.num)
		if err != nil {
			return nil, err
		}
		for k := range m {
			if !allowedReplKeys[k] {
				return nil, fmt.Errorf("line %d: unknown replacement-candidate field %q", ln.num, k)
			}
		}
		c := model.ReplacementCandidate{ID: m["id"], Family: m["family"], Note: m["note"]}
		if c.ID == "" {
			return nil, fmt.Errorf("line %d: replacement candidate requires an id", ln.num)
		}
		if c.Family == "" {
			return nil, fmt.Errorf("line %d: replacement candidate %q requires a family", ln.num, c.ID)
		}
		if !allowedFamilies[c.Family] {
			return nil, fmt.Errorf("line %d: replacement candidate %q has unknown family %q", ln.num, c.ID, c.Family)
		}
		out = append(out, c)
		p.pos++
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("replacement_candidates: empty block sequence")
	}
	return out, nil
}

func validateEntry(e model.AlgorithmEntry) error {
	if e.ID == "" {
		return fmt.Errorf("algorithm entry missing required field \"id\"")
	}
	if e.Family == "" {
		return fmt.Errorf("algorithm %q missing required field \"family\"", e.ID)
	}
	if !allowedFamilies[e.Family] {
		return fmt.Errorf("algorithm %q has unknown family %q", e.ID, e.Family)
	}
	if e.Status == "" {
		return fmt.Errorf("algorithm %q missing required field \"status\"", e.ID)
	}
	if !allowedStatuses[e.Status] {
		return fmt.Errorf("algorithm %q has unknown status %q", e.ID, e.Status)
	}
	if e.Confidence != "" && !allowedConfidences[e.Confidence] {
		return fmt.Errorf("algorithm %q has unknown confidence %q", e.ID, e.Confidence)
	}
	// A confidence value without a source is a label, not evidence
	// (assessment §6 / W-11): the watch's alerts cite sources, so a
	// feed entry carrying confidence but no confidence_source or
	// confidence_date is refused at load. Entries with no confidence
	// value need no source. This is a strict-parser rule, so it
	// applies to every registry load (scan --registry included),
	// not only to signed feeds.
	if e.Confidence != "" && (e.ConfidenceSource == "" || e.ConfidenceDate == "") {
		return fmt.Errorf("algorithm %q has confidence %q but no confidence_source or confidence_date", e.ID, e.Confidence)
	}
	// A CA-distrust date without provenance is the same failure
	// shape (v1.2): watch alerts cite the distrust source and
	// announcement date, so each distrust date requires both, and
	// both dates must be real YYYY-MM-DD dates. Provenance without
	// a date is refused too — it would be dead data that looks
	// like evidence. The root-only date (Windows P-256 roots,
	// 2027-02-23) follows the identical rule.
	for _, d := range []struct{ prefix, after, source, announced string }{
		{"ca_distrust", e.CADistrustAfter, e.CADistrustSource, e.CADistrustAnnounced},
		{"ca_root_distrust", e.CARootDistrustAfter, e.CARootDistrustSource, e.CARootDistrustAnnounced},
	} {
		if d.after != "" {
			if strings.TrimSpace(d.source) == "" || d.announced == "" {
				return fmt.Errorf("algorithm %q has %s_after %q but no %s_source or %s_announced", e.ID, d.prefix, d.after, d.prefix, d.prefix)
			}
			for _, f := range []struct{ field, value string }{
				{d.prefix + "_after", d.after},
				{d.prefix + "_announced", d.announced},
			} {
				if _, err := time.Parse("2006-01-02", f.value); err != nil {
					return fmt.Errorf("algorithm %q has %s %q, want a YYYY-MM-DD date", e.ID, f.field, f.value)
				}
			}
			if d.announced > d.after {
				return fmt.Errorf("algorithm %q has %s_announced %q after %s_after %q", e.ID, d.prefix, d.announced, d.prefix, d.after)
			}
		} else if d.source != "" || d.announced != "" {
			return fmt.Errorf("algorithm %q has %s_source/%s_announced but no %s_after", e.ID, d.prefix, d.prefix, d.prefix)
		}
	}
	// Schedule provenance (v1.4): once an entry claims the Dec 30
	// schedule (coverage set, or status deprecated/disallowed) its
	// dates are policy verdicts and require a source and
	// announcement date. Pre-2.1 registries carry bare
	// deprecated/disallowed dates with no provenance fields; those
	// still load (the scorer consumes the dates) so a 2.0.x store /
	// last-registry.yaml remains readable. Dates must always be
	// real YYYY-MM-DD values with deprecated <= disallowed, and
	// provenance without dates is dead data: refused.
	if e.Coverage != "" && e.Coverage != "named" && e.Coverage != "category" {
		return fmt.Errorf("algorithm %q has unknown coverage %q (want named or category)", e.ID, e.Coverage)
	}
	if e.DeprecatedAfter != "" || e.DisallowedAfter != "" {
		claimsSchedule := e.Coverage != "" || e.Status == "deprecated" || e.Status == "disallowed"
		if claimsSchedule && (strings.TrimSpace(e.ScheduleSource) == "" || e.ScheduleAnnounced == "") {
			return fmt.Errorf("algorithm %q has schedule dates but no schedule_source or schedule_announced", e.ID)
		}
		for _, f := range []struct{ field, value string }{
			{"deprecated_after", e.DeprecatedAfter},
			{"disallowed_after", e.DisallowedAfter},
			{"schedule_announced", e.ScheduleAnnounced},
		} {
			if f.value == "" {
				continue
			}
			if _, err := time.Parse("2006-01-02", f.value); err != nil {
				return fmt.Errorf("algorithm %q has %s %q, want a YYYY-MM-DD date", e.ID, f.field, f.value)
			}
		}
		if e.DeprecatedAfter != "" && e.DisallowedAfter != "" && e.DeprecatedAfter > e.DisallowedAfter {
			return fmt.Errorf("algorithm %q has deprecated_after %q after disallowed_after %q", e.ID, e.DeprecatedAfter, e.DisallowedAfter)
		}
	} else if e.ScheduleSource != "" || e.ScheduleAnnounced != "" || e.Coverage != "" {
		return fmt.Errorf("algorithm %q has coverage/schedule_source/schedule_announced but no schedule dates", e.ID)
	}
	if e.SwapCost != "" && !allowedSwapCosts[e.SwapCost] {
		return fmt.Errorf("algorithm %q has unknown swap_cost %q", e.ID, e.SwapCost)
	}
	for _, r := range e.Role {
		if !allowedRoles[r] {
			return fmt.Errorf("algorithm %q has unknown role %q", e.ID, r)
		}
	}
	return nil
}
