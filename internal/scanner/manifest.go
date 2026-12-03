package scanner

import (
	"encoding/json"
	"regexp"
	"sort"
	"strings"
)

// scanManifestFile records crypto libraries declared in one manifest.
// Declared-but-unused pgcrypto is deliberately NOT reported: pgcrypto is
// a Postgres extension, not a callable library, and a bare CREATE
// EXTENSION with no crypt()/digest()/gen_salt() call is not a crypto use
// (Dec 1 ground truth T5). No manifest format can express a pgcrypto use,
// so emitting a finding for it would always be wrong.
func scanManifestFile(bs *builders, base, rel string, data []byte) {
	switch base {
	case "go.mod":
		scanGoMod(bs, rel, data)
	case "requirements.txt":
		scanRequirements(bs, rel, data)
	case "pyproject.toml":
		scanPyproject(bs, rel, data)
	case "package.json":
		scanPackageJSON(bs, rel, data)
	}
}

// libHit is one known crypto library mapping.
type libHit struct {
	algorithm string
	role      string // "" for generic libraries: no single role applies
	conf      float64
}

// libTable maps a lowercased dependency name (or substring, for go.mod
// module paths) to its finding. bcrypt is the only library that names a
// canonical algorithm outright; the rest are UNKNOWN-<name> at 0.5, per
// the model contract (closest canonical if certain, else UNKNOWN).
var libTable = map[string]libHit{
	"bcrypt":              {"bcrypt", "password-hash", 0.8},
	"bcryptjs":            {"bcrypt", "password-hash", 0.8},
	"pycryptodome":        {"UNKNOWN-pycryptodome", "", 0.5},
	"pycrypto":            {"UNKNOWN-pycrypto", "", 0.5},
	"cryptography":        {"UNKNOWN-cryptography", "", 0.5},
	"pyopenssl":           {"UNKNOWN-openssl", "", 0.5},
	"openssl":             {"UNKNOWN-openssl", "", 0.5},
	"libsodium":           {"UNKNOWN-libsodium", "", 0.5},
	"libsodium-wrappers":  {"UNKNOWN-libsodium", "", 0.5},
	"nacl":                {"UNKNOWN-libsodium", "", 0.5},
	"pynacl":              {"UNKNOWN-libsodium", "", 0.5},
	"argon2":              {"UNKNOWN-argon2", "", 0.5},
	"argon2-cffi":         {"UNKNOWN-argon2", "", 0.5},
	"jsonwebtoken":        {"HMAC-SHA256", "signature", 0.5},
	"crypto-js":           {"UNKNOWN-crypto-js", "", 0.5},
	"node-forge":          {"UNKNOWN-node-forge", "", 0.5},
	"tweetnacl":           {"UNKNOWN-tweetnacl", "", 0.5},
	"openpgp":             {"UNKNOWN-openpgp", "", 0.5},
	"passlib":             {"UNKNOWN-passlib", "", 0.5},
	"golang.org/x/crypto": {"UNKNOWN-x-crypto", "", 0.5},
}

// addManifest records one declared library.
func addManifest(bs *builders, rel, library string, line int, hit libHit, version string) {
	b := bs.get("manifest", hit.algorithm, hit.role, rel, library, false)
	ev := "dependency " + library
	if version != "" {
		ev += " " + version
	}
	ev += " in " + rel[strings.LastIndex(rel, "/")+1:]
	b.add(line, ev, hit.conf)
}

// lookup finds a library in the table by exact lowercased name.
func lookup(name string) (libHit, bool) {
	hit, ok := libTable[strings.ToLower(name)]
	return hit, ok
}

// ---------------------------------------------------------------------------
// go.mod
// ---------------------------------------------------------------------------

var goModRequire = regexp.MustCompile(`^\s*(?:require\s+)?([A-Za-z0-9._\-/]+)(?:\s+v[^\s]+)?`)

func scanGoMod(bs *builders, rel string, data []byte) {
	for i, raw := range strings.Split(string(data), "\n") {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "//") || strings.HasPrefix(line, "module ") ||
			strings.HasPrefix(line, "go ") || strings.HasPrefix(line, "toolchain ") ||
			line == "require (" || line == ")" {
			continue
		}
		m := goModRequire.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		mod := m[1]
		lower := strings.ToLower(mod)
		// Most specific first: the last path element (e.g. bcrypt in
		// golang.org/x/crypto/bcrypt), then a deterministic substring
		// scan (map iteration order is random, so sort the keys).
		last := lower[strings.LastIndex(lower, "/")+1:]
		if hit, ok := lookup(last); ok {
			addManifest(bs, rel, mod, i+1, hit, "")
			continue
		}
		keys := make([]string, 0, len(libTable))
		for name := range libTable {
			keys = append(keys, name)
		}
		sort.Strings(keys)
		for _, name := range keys {
			if strings.Contains(lower, name) {
				addManifest(bs, rel, mod, i+1, libTable[name], "")
				break
			}
		}
	}
}

// ---------------------------------------------------------------------------
// requirements.txt
// ---------------------------------------------------------------------------

var reqName = regexp.MustCompile(`^\s*([A-Za-z0-9_.\-]+)`)

func scanRequirements(bs *builders, rel string, data []byte) {
	for i, raw := range strings.Split(string(data), "\n") {
		line := raw
		if idx := strings.Index(line, "#"); idx >= 0 {
			line = line[:idx]
		}
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "-") {
			continue
		}
		m := reqName.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		name := m[1]
		if hit, ok := lookup(name); ok {
			version := strings.TrimSpace(strings.TrimPrefix(line, name))
			addManifest(bs, rel, name, i+1, hit, version)
		}
	}
}

// ---------------------------------------------------------------------------
// pyproject.toml
// ---------------------------------------------------------------------------

var (
	pyQuotedEntry = regexp.MustCompile(`^\s*"([A-Za-z0-9_.\-]+)(?:\[[^\]]*\])?(?:[<>=!~ ].*)?"\s*,?\s*$`)
	pyBareKey     = regexp.MustCompile(`^\s*([A-Za-z0-9_.\-]+)\s*=`)
	pyDepLine     = regexp.MustCompile(`"([A-Za-z0-9_.\-]+)(?:\[[^\]]*\])?(?:[<>=!~ ].*)?"`)
)

func scanPyproject(bs *builders, rel string, data []byte) {
	for i, raw := range strings.Split(string(data), "\n") {
		line := raw
		if idx := strings.Index(line, "#"); idx >= 0 {
			line = line[:idx]
		}
		// Bare quoted entry inside a dependencies = [ ... ] array.
		if m := pyQuotedEntry.FindStringSubmatch(line); m != nil {
			if hit, ok := lookup(m[1]); ok {
				addManifest(bs, rel, m[1], i+1, hit, "")
			}
			continue
		}
		// `dependencies = ["bcrypt>=4", ...]` on one line.
		if strings.Contains(line, "dependencies") && strings.Contains(line, "=") {
			for _, m := range pyDepLine.FindAllStringSubmatch(line, -1) {
				if hit, ok := lookup(m[1]); ok {
					addManifest(bs, rel, m[1], i+1, hit, "")
				}
			}
			continue
		}
		// Poetry-style bare key: `cryptography = "^42"`.
		if m := pyBareKey.FindStringSubmatch(line); m != nil {
			if hit, ok := lookup(m[1]); ok {
				addManifest(bs, rel, m[1], i+1, hit, "")
			}
		}
	}
}

// ---------------------------------------------------------------------------
// package.json
// ---------------------------------------------------------------------------

type packageJSON struct {
	Dependencies    map[string]string `json:"dependencies"`
	DevDependencies map[string]string `json:"devDependencies"`
}

func scanPackageJSON(bs *builders, rel string, data []byte) {
	var pkg packageJSON
	if err := json.Unmarshal(data, &pkg); err != nil {
		return
	}
	lines := strings.Split(string(data), "\n")
	findLine := func(name string) int {
		needle := `"` + name + `"`
		for i, l := range lines {
			if strings.Contains(l, needle) {
				return i + 1
			}
		}
		return 0
	}
	names := map[string]string{} // dep -> version
	for n, v := range pkg.Dependencies {
		names[n] = v
	}
	for n, v := range pkg.DevDependencies {
		if _, ok := names[n]; !ok {
			names[n] = v
		}
	}
	sorted := make([]string, 0, len(names))
	for n := range names {
		sorted = append(sorted, n)
	}
	sort.Strings(sorted)
	for _, name := range sorted {
		if hit, ok := lookup(name); ok {
			addManifest(bs, rel, name, findLine(name), hit, names[name])
		}
	}
}
