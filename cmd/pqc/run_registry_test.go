package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// runRegistry tests use throwaway keys and feeds (never the real
// maintainer key) and call runRegistry directly — the coordinator
// wires it into main.go's switch; these tests cover the function
// itself, not the wiring.

// registryFeed renders a minimal signed-feed registry: two
// algorithms, one chained from the other, with a feed manifest.
func registryFeed(version, date, prevVersion, prevHash string) []byte {
	return []byte(fmt.Sprintf(`version: %q
feed:
  version: %q
  date: %q
  previous_version: %q
  previous_hash: %q
algorithms:
  - id: ALG-A
    family: classical
    status: quantum-vulnerable
    confidence: high
    confidence_source: "test"
    confidence_date: "2026-12-03"
    role: [key-establishment]
    replacement_candidates:
      - {id: ALG-B, family: hybrid, note: "hybrid"}
  - id: ALG-B
    family: hybrid
    status: approved
    confidence: high
    confidence_source: "test"
    confidence_date: "2026-12-03"
    role: [key-establishment]
`, version, version, date, prevVersion, prevHash))
}

func testKeypair(t *testing.T) (ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return pub, priv
}

func writeSignedFeed(t *testing.T, dir string, feed []byte, priv ed25519.PrivateKey) string {
	t.Helper()
	feedPath := filepath.Join(dir, "registry.yaml")
	if err := os.WriteFile(feedPath, feed, 0o644); err != nil {
		t.Fatal(err)
	}
	sig := base64.StdEncoding.EncodeToString(ed25519.Sign(priv, feed)) + "\n"
	if err := os.WriteFile(feedPath+".sig", []byte(sig), 0o644); err != nil {
		t.Fatal(err)
	}
	return feedPath
}

func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func TestRunRegistryUpdateLocal(t *testing.T) {
	// A user-key feed needs --verify-key; use the embedded key here
	// by signing with it? No — the embedded private key is not
	// available (and must never be in a test). Sign with a user key
	// and pass --verify-key, which exercises the override path.
	pub, priv := testKeypair(t)
	feed := registryFeed("2.0.1", "2026-10-27", "", "")
	dir := t.TempDir()
	feedPath := writeSignedFeed(t, dir, feed, priv)
	keyFile := filepath.Join(dir, "user.pub")
	if err := os.WriteFile(keyFile, []byte(base64.StdEncoding.EncodeToString(pub)+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	store := filepath.Join(t.TempDir(), "store")
	code, out, errOut := capture(t, func() int {
		return runRegistry([]string{"update", feedPath, "--store", store, "--verify-key", keyFile})
	})
	if code != 0 {
		t.Fatalf("runRegistry exit = %d, stderr %q", code, errOut)
	}
	if !strings.Contains(out, "installed version 2.0.1") || !strings.Contains(out, sha256Hex(feed)) {
		t.Errorf("output = %q, want installed version + hash", out)
	}
	if _, err := os.Stat(filepath.Join(store, "registry.yaml")); err != nil {
		t.Errorf("registry.yaml missing after install: %v", err)
	}
	if _, err := os.Stat(filepath.Join(store, "feed-state.json")); err != nil {
		t.Errorf("feed-state.json missing after install: %v", err)
	}
}

func TestRunRegistryUpdateTamperedKeepsStore(t *testing.T) {
	pub, priv := testKeypair(t)
	keyFile := filepath.Join(t.TempDir(), "user.pub")
	if err := os.WriteFile(keyFile, []byte(base64.StdEncoding.EncodeToString(pub)+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	store := filepath.Join(t.TempDir(), "store")
	feedV1 := registryFeed("2.0.1", "2026-10-27", "", "")
	dir := t.TempDir()
	feedPath := writeSignedFeed(t, dir, feedV1, priv)
	if code, _, errOut := capture(t, func() int {
		return runRegistry([]string{"update", feedPath, "--store", store, "--verify-key", keyFile})
	}); code != 0 {
		t.Fatalf("first install exit = %d: %s", code, errOut)
	}
	// Tampered v2 (one byte changed after signing).
	feedV2 := registryFeed("2.0.2", "2026-12-03", "2.0.1", sha256Hex(feedV1))
	tampered := append([]byte(nil), feedV2...)
	tampered[20] ^= 0x01
	feedPath2 := writeSignedFeed(t, dir, tampered, priv)
	// Re-signing is NOT done: the .sig on disk is for the untampered
	// bytes. writeSignedFeed signs the tampered bytes, so overwrite
	// the .sig with the signature of the ORIGINAL feed bytes.
	origSig := base64.StdEncoding.EncodeToString(ed25519.Sign(priv, feedV2)) + "\n"
	if err := os.WriteFile(feedPath2+".sig", []byte(origSig), 0o644); err != nil {
		t.Fatal(err)
	}
	code, _, errOut := capture(t, func() int {
		return runRegistry([]string{"update", feedPath2, "--store", store, "--verify-key", keyFile})
	})
	if code != 1 {
		t.Fatalf("tampered update exit = %d, want 1", code)
	}
	if !strings.Contains(errOut, "check 1") {
		t.Errorf("stderr = %q, want it to name check 1", errOut)
	}
	if got, _ := os.ReadFile(filepath.Join(store, "registry.yaml")); string(got) != string(feedV1) {
		t.Error("tampered update changed the installed registry")
	}
}

func TestRunRegistryUpdateMissingSig(t *testing.T) {
	feed := registryFeed("2.0.1", "2026-10-27", "", "")
	dir := t.TempDir()
	feedPath := filepath.Join(dir, "registry.yaml")
	if err := os.WriteFile(feedPath, feed, 0o644); err != nil {
		t.Fatal(err)
	}
	code, _, errOut := capture(t, func() int {
		return runRegistry([]string{"update", feedPath, "--store", filepath.Join(t.TempDir(), "store")})
	})
	if code != 1 {
		t.Fatalf("unsigned update exit = %d, want 1", code)
	}
	if !strings.Contains(errOut, ".sig") {
		t.Errorf("stderr = %q, want it to mention the missing .sig", errOut)
	}
}

func TestRunRegistryUpdateVerifyKey(t *testing.T) {
	// W-16: a user-signed feed fails under the embedded key and
	// verifies with --verify-key.
	pub, priv := testKeypair(t)
	feed := registryFeed("2.0.1", "2026-10-27", "", "")
	dir := t.TempDir()
	feedPath := writeSignedFeed(t, dir, feed, priv)
	store := filepath.Join(t.TempDir(), "store")
	// Under the embedded maintainer key (no --verify-key): refused.
	code, _, errOut := capture(t, func() int {
		return runRegistry([]string{"update", feedPath, "--store", store})
	})
	if code != 1 || !strings.Contains(errOut, "check 1") {
		t.Fatalf("user-signed under embedded key: exit = %d, stderr = %q, want 1 + check 1", code, errOut)
	}
	// With --verify-key naming the user key: accepted.
	keyFile := filepath.Join(dir, "user.pub")
	if err := os.WriteFile(keyFile, []byte(base64.StdEncoding.EncodeToString(pub)+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	code, out, errOut := capture(t, func() int {
		return runRegistry([]string{"update", feedPath, "--store", store, "--verify-key", keyFile})
	})
	if code != 0 {
		t.Fatalf("user-signed with --verify-key: exit = %d, stderr = %q", code, errOut)
	}
	if !strings.Contains(out, "installed version 2.0.1") {
		t.Errorf("output = %q", out)
	}
}

func TestRunRegistryUpdateURL(t *testing.T) {
	pub, priv := testKeypair(t)
	feed := registryFeed("2.0.1", "2026-10-27", "", "")
	sig := base64.StdEncoding.EncodeToString(ed25519.Sign(priv, feed)) + "\n"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/feed.yaml":
			w.Write([]byte(feed))
		case "/feed.yaml.sig":
			w.Write([]byte(sig))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	keyFile := filepath.Join(t.TempDir(), "user.pub")
	if err := os.WriteFile(keyFile, []byte(base64.StdEncoding.EncodeToString(pub)+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	store := filepath.Join(t.TempDir(), "store")
	code, out, errOut := capture(t, func() int {
		return runRegistry([]string{"update", srv.URL + "/feed.yaml", "--store", store, "--verify-key", keyFile})
	})
	if code != 0 {
		t.Fatalf("URL update exit = %d, stderr = %q", code, errOut)
	}
	if !strings.Contains(out, "installed version 2.0.1") {
		t.Errorf("output = %q", out)
	}
}

func TestRunRegistryUpdateURLFailureNoFallback(t *testing.T) {
	// A fetch failure is loud, with no fallback to any cached feed:
	// the store stays empty and the error names the fetch.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	srv.Close() // connection refused
	store := filepath.Join(t.TempDir(), "store")
	code, _, errOut := capture(t, func() int {
		return runRegistry([]string{"update", srv.URL + "/feed.yaml", "--store", store})
	})
	if code != 1 {
		t.Fatalf("failed fetch exit = %d, want 1", code)
	}
	if !strings.Contains(errOut, "no fallback") {
		t.Errorf("stderr = %q, want it to state there is no fallback to a cached feed", errOut)
	}
	if _, err := os.Stat(filepath.Join(store, "registry.yaml")); !os.IsNotExist(err) {
		t.Error("failed fetch installed a registry anyway")
	}
}

func TestRunRegistryUpdateRollbackAndGap(t *testing.T) {
	pub, priv := testKeypair(t)
	keyFile := filepath.Join(t.TempDir(), "user.pub")
	if err := os.WriteFile(keyFile, []byte(base64.StdEncoding.EncodeToString(pub)+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	store := filepath.Join(t.TempDir(), "store")
	dir := t.TempDir()
	install := func(feed []byte, extra ...string) (int, string, string) {
		feedPath := writeSignedFeed(t, dir, feed, priv)
		args := []string{"update", feedPath, "--store", store, "--verify-key", keyFile}
		args = append(args, extra...)
		return capture(t, func() int { return runRegistry(args) })
	}
	feedV2 := registryFeed("2.0.2", "2026-12-03", "2.0.1", "aaa")
	if code, _, errOut := install(feedV2); code != 0 {
		t.Fatalf("install v2 exit = %d: %s", code, errOut)
	}
	// Rollback to a validly-signed older feed: refused, check 2.
	feedV1 := registryFeed("2.0.1", "2026-10-27", "", "")
	if code, _, errOut := install(feedV1); code != 1 || !strings.Contains(errOut, "check 2") {
		t.Fatalf("rollback exit = %d, stderr = %q, want 1 + check 2", code, errOut)
	}
	// Gap feed: refused without the flag, accepted with it.
	feedV4 := registryFeed("2.0.4", "2026-12-03", "2.0.3", "deadbeef")
	if code, _, errOut := install(feedV4); code != 1 || !strings.Contains(errOut, "check 3") {
		t.Fatalf("gap (no flag) exit = %d, stderr = %q, want 1 + check 3", code, errOut)
	}
	code, out, errOut := install(feedV4, "--allow-feed-gap")
	if code != 0 {
		t.Fatalf("gap (--allow-feed-gap) exit = %d: %s", code, errOut)
	}
	if !strings.Contains(out, "gap") {
		t.Errorf("gap install output = %q, want it to note the gap", out)
	}
}

func TestRunRegistryUpdateScanInventory(t *testing.T) {
	// m1 (judge r7): check 5 (inventory removal) is wired in
	// the CLI via --scan. A feed that removes an algorithm the
	// scan's inventory uses is refused (check 5); the same feed
	// installs without --scan, because the update then has no
	// inventory to protect and W-12 is the backstop.
	pub, priv := testKeypair(t)
	keyFile := filepath.Join(t.TempDir(), "user.pub")
	if err := os.WriteFile(keyFile, []byte(base64.StdEncoding.EncodeToString(pub)+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	store := filepath.Join(t.TempDir(), "store")
	dir := t.TempDir()
	feedV1 := registryFeed("2.0.1", "2026-10-27", "", "")
	feedPath := writeSignedFeed(t, dir, feedV1, priv)
	if code, _, errOut := capture(t, func() int {
		return runRegistry([]string{"update", feedPath, "--store", store, "--verify-key", keyFile})
	}); code != 0 {
		t.Fatalf("install v1 exit = %d: %s", code, errOut)
	}
	// Minimal scan whose inventory uses ALG-A (and ALG-B).
	scanPath := filepath.Join(dir, "scan.json")
	scanJSON := `{"root": "/tmp/x", "registry_version": "2.0.1", "findings": [{"algorithm": "ALG-A"}, {"algorithm": "ALG-B"}]}`
	if err := os.WriteFile(scanPath, []byte(scanJSON), 0o644); err != nil {
		t.Fatal(err)
	}
	// v2 removes ALG-A, keeps ALG-B, chained from v1.
	feedV2 := []byte(fmt.Sprintf(`version: %q
feed:
  version: %q
  date: %q
  previous_version: %q
  previous_hash: %q
algorithms:
  - id: ALG-B
    family: hybrid
    status: approved
    confidence: high
    confidence_source: "test"
    confidence_date: "2026-12-03"
    role: [key-establishment]
`, "2.0.2", "2.0.2", "2026-12-03", "2.0.1", sha256Hex(feedV1)))
	feedPath2 := writeSignedFeed(t, dir, feedV2, priv)
	// With --scan: refused, check 5 names ALG-A, store keeps v1.
	code, _, errOut := capture(t, func() int {
		return runRegistry([]string{"update", feedPath2, "--store", store, "--verify-key", keyFile, "--scan", scanPath})
	})
	if code != 1 || !strings.Contains(errOut, "check 5") || !strings.Contains(errOut, "ALG-A") {
		t.Fatalf("--scan install exit = %d, stderr = %q, want 1 + check 5 + ALG-A", code, errOut)
	}
	if got, _ := os.ReadFile(filepath.Join(store, "registry.yaml")); string(got) != string(feedV1) {
		t.Error("refused --scan update changed the installed registry")
	}
	// Without --scan: installed (check 5 skipped, W-12 is the
	// backstop at watch/rescore time).
	code, out, errOut := capture(t, func() int {
		return runRegistry([]string{"update", feedPath2, "--store", store, "--verify-key", keyFile})
	})
	if code != 0 {
		t.Fatalf("no --scan install exit = %d: %s", code, errOut)
	}
	if !strings.Contains(out, "installed version 2.0.2") {
		t.Errorf("output = %q, want installed version 2.0.2", out)
	}
}

func TestRunRegistryUpdateUsage(t *testing.T) {
	for _, args := range [][]string{
		{},
		{"frobnicate"},
		{"update"},
		{"update", "a", "b"},
	} {
		if code, _, _ := capture(t, func() int { return runRegistry(args) }); code != 2 {
			t.Errorf("runRegistry(%v) exit = %d, want 2", args, code)
		}
	}
}
