package scanner

import (
	"testing"

	"github.com/tamtunnel/pqc-scan/internal/model"
)

func scanManifests(t *testing.T, dir string) []model.Finding {
	t.Helper()
	fs, err := ScanManifests(dir)
	if err != nil {
		t.Fatalf("ScanManifests(%s): %v", dir, err)
	}
	return fs
}

func TestManifestPackageJSON(t *testing.T) {
	dir := t.TempDir()
	writeSeed(t, dir, "package.json", `{
  "name": "filliz",
  "dependencies": {
    "@fastify/cookie": "^11.0.2",
    "bcryptjs": "^3.0.2",
    "fastify": "^5.6.1",
    "jsonwebtoken": "^9.0.0",
    "pg": "^8.16.3"
  },
  "devDependencies": {
    "typescript": "^5.9.2"
  }
}
`)
	fs := scanManifests(t, dir)
	b := mustAlgo(t, fs, "bcrypt", "package.json")
	if b.Source != "manifest" || b.Library != "bcryptjs" || b.Role != "password-hash" {
		t.Fatalf("bcrypt finding = %+v", b)
	}
	if b.Line != 5 {
		t.Fatalf("bcrypt Line = %d, want 5", b.Line)
	}
	j := mustAlgo(t, fs, "HMAC-SHA256", "package.json")
	if j.Library != "jsonwebtoken" {
		t.Fatalf("jsonwebtoken finding = %+v", j)
	}
	if len(fs) != 2 {
		t.Fatalf("want exactly 2 manifest findings, got %+v", fs)
	}
}

func TestManifestRequirements(t *testing.T) {
	dir := t.TempDir()
	writeSeed(t, dir, "requirements.txt", `flask==3.0.0
pycryptodome==3.20.0
cryptography>=42.0.0
bcrypt==4.1.2
# a comment line
requests>=2.31
`)
	fs := scanManifests(t, dir)
	mustAlgo(t, fs, "UNKNOWN-pycryptodome", "requirements.txt")
	mustAlgo(t, fs, "UNKNOWN-cryptography", "requirements.txt")
	mustAlgo(t, fs, "bcrypt", "requirements.txt")
	if len(fs) != 3 {
		t.Fatalf("want exactly 3 manifest findings, got %+v", fs)
	}
}

func TestManifestPyproject(t *testing.T) {
	dir := t.TempDir()
	writeSeed(t, dir, "pyproject.toml", `[project]
name = "demo"
dependencies = [
    "cryptography>=42",
    "bcrypt>=4",
    "requests>=2",
]
`)
	writeSeed(t, dir, "sub/pyproject.toml", `[tool.poetry.dependencies]
python = "^3.12"
pycryptodome = "^3.20"
flask = "^3.0"
`)
	fs := scanManifests(t, dir)
	mustAlgo(t, fs, "UNKNOWN-cryptography", "pyproject.toml")
	mustAlgo(t, fs, "bcrypt", "pyproject.toml")
	mustAlgo(t, fs, "UNKNOWN-pycryptodome", "sub/pyproject.toml")
	if len(fs) != 3 {
		t.Fatalf("want exactly 3 manifest findings, got %+v", fs)
	}
}

func TestManifestGoMod(t *testing.T) {
	dir := t.TempDir()
	writeSeed(t, dir, "go.mod", `module example.com/demo

go 1.24

require (
	golang.org/x/crypto v0.40.0
	github.com/example/other v1.0.0
)
`)
	writeSeed(t, dir, "sub/go.mod", `module example.com/other

go 1.24

require golang.org/x/crypto/bcrypt v0.40.0
`)
	fs := scanManifests(t, dir)
	x := mustAlgo(t, fs, "UNKNOWN-x-crypto", "go.mod")
	if x.Library != "golang.org/x/crypto" {
		t.Fatalf("x/crypto finding = %+v", x)
	}
	// The bcrypt submodule path resolves to bcrypt, not generic x/crypto.
	b := mustAlgo(t, fs, "bcrypt", "sub/go.mod")
	if b.Library != "golang.org/x/crypto/bcrypt" {
		t.Fatalf("bcrypt finding = %+v", b)
	}
	if len(fs) != 2 {
		t.Fatalf("want exactly 2 manifest findings, got %+v", fs)
	}
}

func TestManifestNoCrypto(t *testing.T) {
	dir := t.TempDir()
	writeSeed(t, dir, "package.json", `{"name": "plain", "dependencies": {"react": "^19.0.0"}}`)
	writeSeed(t, dir, "requirements.txt", "flask==3.0.0\n")
	fs := scanManifests(t, dir)
	if len(fs) != 0 {
		t.Fatalf("want 0 manifest findings, got %+v", fs)
	}
}
