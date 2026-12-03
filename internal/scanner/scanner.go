// Package scanner finds cryptographic uses in source code, certificates,
// keys, and dependency manifests. It is read-only and uses only the Go
// standard library. Scanners emit raw canonical algorithm IDs (see
// internal/model); they never do registry lookups.
//
// Counting unit (Dec 1 validation): one algorithm+role per file. Import
// lines count only when they are the sole evidence in that file. A file
// using the same algorithm at import + call sites is ONE finding.
package scanner

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/tamtunnel/pqc-scan/internal/model"
)

// skipDirs are never walked: vendored code, VCS metadata, build output.
var skipDirs = map[string]bool{
	"node_modules": true,
	"vendor":       true,
	".git":         true,
	"dist":         true,
	".hg":          true,
	".svn":         true,
}

// maxCodeBytes caps how much of one source file is read (5 MiB). Generated
// or minified blobs larger than this are skipped rather than scanned.
const maxCodeBytes = 5 << 20

// findingBuilder accumulates evidence for one algorithm+role in one file
// and collapses it into a single model.Finding (earliest line wins).
type findingBuilder struct {
	source     string
	algorithm  string
	role       string
	file       string // slash-separated path relative to the scan root
	library    string
	callSite   string
	firstLine  int
	keySize    int
	curve      string
	confidence float64
	isTest     bool
	parts      []string // "line N: symbol" evidence, capped
	seenPart   map[string]bool
	extraLines int
	hasCall    bool // true once non-import (call/site) evidence was added
}

func newBuilder(source, algorithm, role, file, library string, isTest bool) *findingBuilder {
	return &findingBuilder{
		source: source, algorithm: algorithm, role: role,
		file: file, library: library, isTest: isTest,
		seenPart: map[string]bool{},
	}
}

// add records one evidence site. The earliest line wins; the highest
// confidence wins; duplicate (line, symbol) pairs are dropped.
func (b *findingBuilder) add(line int, symbol string, conf float64) {
	if line > 0 && (b.firstLine == 0 || line < b.firstLine) {
		b.firstLine = line
	}
	if conf > b.confidence {
		b.confidence = conf
	}
	if b.callSite == "" && !strings.HasPrefix(symbol, "import ") {
		b.callSite = symbol
	}
	if !strings.HasPrefix(symbol, "import ") {
		b.hasCall = true
	}
	part := fmt.Sprintf("line %d: %s", line, symbol)
	if b.seenPart[part] {
		return
	}
	b.seenPart[part] = true
	if len(b.parts) < 12 {
		b.parts = append(b.parts, part)
	} else {
		b.extraLines++
	}
}

func (b *findingBuilder) setKeySize(n int) {
	if b.keySize == 0 && n > 0 {
		b.keySize = n
	}
}

func (b *findingBuilder) setCurve(c string) {
	if b.curve == "" && c != "" {
		b.curve = c
	}
}

func (b *findingBuilder) build() model.Finding {
	evidence := strings.Join(b.parts, "; ")
	if b.extraLines > 0 {
		evidence += fmt.Sprintf("; +%d more lines", b.extraLines)
	}
	callSite := b.callSite
	if callSite == "" {
		callSite = "import " + b.library
	}
	return model.Finding{
		ID:         fmt.Sprintf("%s|%s|%s|%d", b.source, b.algorithm, b.file, b.firstLine),
		Source:     b.source,
		Algorithm:  b.algorithm,
		Role:       b.role,
		File:       b.file,
		Line:       b.firstLine,
		Library:    b.library,
		CallSite:   callSite,
		KeySize:    b.keySize,
		Curve:      b.curve,
		Confidence: b.confidence,
		Evidence:   evidence,
		IsTest:     b.isTest,
	}
}

// builders collects findings keyed by source|algorithm|role|file.
type builders struct {
	m map[string]*findingBuilder
}

func newBuilders() *builders { return &builders{m: map[string]*findingBuilder{}} }

func (bs *builders) get(source, algorithm, role, file, library string, isTest bool) *findingBuilder {
	key := source + "|" + algorithm + "|" + role + "|" + file
	if b, ok := bs.m[key]; ok {
		return b
	}
	b := newBuilder(source, algorithm, role, file, library, isTest)
	bs.m[key] = b
	return b
}

// dropIfImportOnly removes the builder for algorithm/role/file when its
// only evidence is an import line (no call evidence). Used when a later
// call resolves to a different algorithm than the import suggested
// (e.g. a jsonwebtoken import defaults to HMAC-SHA256, but jwt.sign with
// RS256 is really RSA-2048).
func (bs *builders) dropIfImportOnly(algorithm, role, file, library string) {
	key := "code|" + algorithm + "|" + role + "|" + file
	if b, ok := bs.m[key]; ok && !b.hasCall && b.library == library {
		delete(bs.m, key)
	}
}

func (bs *builders) findings() []model.Finding {
	out := make([]model.Finding, 0, len(bs.m))
	for _, b := range bs.m {
		out = append(out, b.build())
	}
	sortFindings(out)
	return out
}

func sortFindings(fs []model.Finding) {
	sort.Slice(fs, func(i, j int) bool {
		if fs[i].File != fs[j].File {
			return fs[i].File < fs[j].File
		}
		if fs[i].Source != fs[j].Source {
			return fs[i].Source < fs[j].Source
		}
		if fs[i].Algorithm != fs[j].Algorithm {
			return fs[i].Algorithm < fs[j].Algorithm
		}
		if fs[i].Role != fs[j].Role {
			return fs[i].Role < fs[j].Role
		}
		return fs[i].Line < fs[j].Line
	})
}

// isTestFile reports whether a slash-separated relative path is a test file:
// *_test.go, test_*.py, *_test.py, *.test.* / *.spec.* (JS/TS), or anything
// under a test/, tests/, or __tests__/ directory.
func isTestFile(rel string) bool {
	base := rel[strings.LastIndex(rel, "/")+1:]
	if strings.HasSuffix(base, "_test.go") ||
		strings.HasPrefix(base, "test_") ||
		strings.HasSuffix(base, "_test.py") {
		return true
	}
	for _, suf := range []string{
		".test.ts", ".test.js", ".test.tsx", ".test.jsx",
		".spec.ts", ".spec.js", ".spec.tsx", ".spec.jsx",
	} {
		if strings.HasSuffix(base, suf) {
			return true
		}
	}
	for _, seg := range strings.Split(rel, "/") {
		if seg == "test" || seg == "tests" || seg == "__tests__" {
			return true
		}
	}
	return false
}

// walkRoot calls fn for every file under root (or for root itself when root
// is a file). Skipped directories are never descended into. Unreadable
// entries are skipped, not fatal.
func walkRoot(root string, fn func(path, rel string) error) error {
	info, err := os.Stat(root)
	if err != nil {
		return err
	}
	if !info.IsDir() {
		return fn(root, filepath.Base(root))
	}
	return filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if d.IsDir() {
			if path != root && skipDirs[d.Name()] {
				return filepath.SkipDir
			}
			return nil
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return nil
		}
		return fn(path, filepath.ToSlash(rel))
	})
}

// ScanCode walks root and finds crypto uses in .go/.py/.js/.ts/.tsx/.jsx
// files, skipping node_modules, vendor/, .git, and dist/.
func ScanCode(root string) ([]model.Finding, error) {
	bs := newBuilders()
	err := walkRoot(root, func(path, rel string) error {
		switch strings.ToLower(filepath.Ext(path)) {
		case ".go", ".py", ".js", ".ts", ".tsx", ".jsx":
		default:
			return nil
		}
		data, err := readCapped(path, maxCodeBytes)
		if err != nil {
			return nil
		}
		scanCodeFile(bs, path, rel, data)
		return nil
	})
	if err != nil {
		return nil, err
	}
	return bs.findings(), nil
}

// ScanCerts walks root and parses .pem/.crt/.cer/.key/.der X.509 certs and
// keys. Evidence records the SHA-256 fingerprint plus subject/issuer/expiry;
// key material is never included.
func ScanCerts(root string) ([]model.Finding, error) {
	bs := newBuilders()
	err := walkRoot(root, func(path, rel string) error {
		switch strings.ToLower(filepath.Ext(path)) {
		case ".pem", ".crt", ".cer", ".key", ".der":
		default:
			return nil
		}
		data, err := readCapped(path, maxCodeBytes)
		if err != nil {
			return nil
		}
		scanCertFile(bs, rel, data)
		return nil
	})
	if err != nil {
		return nil, err
	}
	return bs.findings(), nil
}

// ScanManifests walks root and records crypto libraries declared in go.mod,
// requirements.txt, pyproject.toml, and package.json. Declared-but-unused
// pgcrypto is deliberately NOT reported (see manifest.go).
func ScanManifests(root string) ([]model.Finding, error) {
	bs := newBuilders()
	err := walkRoot(root, func(path, rel string) error {
		base := strings.ToLower(filepath.Base(path))
		switch base {
		case "go.mod", "requirements.txt", "pyproject.toml", "package.json":
		default:
			return nil
		}
		data, err := readCapped(path, maxCodeBytes)
		if err != nil {
			return nil
		}
		scanManifestFile(bs, base, rel, data)
		return nil
	})
	if err != nil {
		return nil, err
	}
	return bs.findings(), nil
}

// Scan runs the code, cert, and manifest scanners and dedupes by finding ID.
func Scan(root string) ([]model.Finding, error) {
	var all []model.Finding
	for _, fn := range []func(string) ([]model.Finding, error){
		ScanCode, ScanCerts, ScanManifests,
	} {
		fs, err := fn(root)
		if err != nil {
			return nil, err
		}
		all = append(all, fs...)
	}
	seen := map[string]bool{}
	out := all[:0]
	for _, f := range all {
		if seen[f.ID] {
			continue
		}
		seen[f.ID] = true
		out = append(out, f)
	}
	sortFindings(out)
	return out, nil
}

// readCapped reads a file, returning an error (and no data) when it exceeds
// cap bytes, so oversized blobs are skipped instead of scanned.
func readCapped(path string, cap int64) ([]byte, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if info.Size() > cap {
		return nil, fmt.Errorf("file too large: %s", path)
	}
	return os.ReadFile(path)
}
