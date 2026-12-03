package registry

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// --- test helpers: throwaway keys and feeds (never the real key) ---

// testKey generates a throwaway Ed25519 keypair for one test.
func testKey(t *testing.T) (ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return pub, priv
}

// feedYAML renders a minimal two-algorithm registry with a feed
// manifest. prevHash "" means a genesis feed (previous_version /
// previous_hash empty). Pass date "" to omit the feed block entirely
// (a manifest-less feed); pass version "2.0.1" with prevHash "" for a
// first feed.
func feedYAML(version, date, prevVersion, prevHash string) []byte {
	feed := ""
	if date != "" {
		feed = fmt.Sprintf("feed:\n  version: %q\n  date: %q\n  previous_version: %q\n  previous_hash: %q\n",
			version, date, prevVersion, prevHash)
	}
	return []byte(fmt.Sprintf(`version: %q
%salgorithms:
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
`, version, feed))
}

// feedYAMLNoB renders a registry with ALG-A only and no replacement
// candidates — the feed that "removes" ALG-B for check 5.
func feedYAMLNoB(version, date, prevVersion, prevHash string) []byte {
	feed := fmt.Sprintf("feed:\n  version: %q\n  date: %q\n  previous_version: %q\n  previous_hash: %q\n",
		version, date, prevVersion, prevHash)
	return []byte(fmt.Sprintf(`version: %q
%salgorithms:
  - id: ALG-A
    family: classical
    status: quantum-vulnerable
    confidence: high
    confidence_source: "test"
    confidence_date: "2026-12-03"
    role: [key-establishment]
`, version, feed))
}

// signFeed signs feed bytes and returns the .sig file contents
// (base64, one line).
func signFeed(t *testing.T, priv ed25519.PrivateKey, feed []byte) []byte {
	t.Helper()
	return []byte(base64.StdEncoding.EncodeToString(ed25519.Sign(priv, feed)) + "\n")
}

// writeFeedPair writes feed + .sig files into dir and returns their paths.
func writeFeedPair(t *testing.T, dir string, feed, sig []byte) (feedPath, sigPath string) {
	t.Helper()
	feedPath = filepath.Join(dir, "registry.yaml")
	sigPath = feedPath + ".sig"
	if err := os.WriteFile(feedPath, feed, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(sigPath, sig, 0o644); err != nil {
		t.Fatal(err)
	}
	return feedPath, sigPath
}

// installOK installs feed into a fresh store dir and returns the state.
func installOK(t *testing.T, store string, pub ed25519.PublicKey, priv ed25519.PrivateKey, feed []byte) *FeedState {
	t.Helper()
	dir := t.TempDir()
	feedPath, sigPath := writeFeedPair(t, dir, feed, signFeed(t, priv, feed))
	st, err := InstallFeed(feedPath, sigPath, store, pub, false, nil)
	if err != nil {
		t.Fatalf("InstallFeed failed: %v", err)
	}
	return st
}

func hashOf(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// --- feed manifest parsing ---

func TestFeedManifestParsingValid(t *testing.T) {
	feed := feedYAML("2.0.2", "2026-12-03", "2.0.1", hashOf(feedYAML("2.0.1", "2026-10-27", "", "")))
	reg, err := LoadFromBytes(feed)
	if err != nil {
		t.Fatalf("LoadFromBytes(feed) failed: %v", err)
	}
	if reg.Feed == nil {
		t.Fatal("Feed is nil, want a parsed manifest")
	}
	if reg.Feed.Version != "2.0.2" || reg.Feed.Date != "2026-12-03" ||
		reg.Feed.PreviousVersion != "2.0.1" || reg.Feed.PreviousHash != hashOf(feedYAML("2.0.1", "2026-10-27", "", "")) {
		t.Errorf("Feed = %+v", reg.Feed)
	}
}

func TestFeedManifestAbsentIsNil(t *testing.T) {
	// The embedded v0.1 registry has no feed block: behaviour unchanged.
	reg, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if reg.Feed != nil {
		t.Errorf("embedded registry Feed = %+v, want nil", reg.Feed)
	}
	// A feed block is also optional in a file registry.
	reg2, err := LoadFromBytes(feedYAML("2.0.1", "", "", ""))
	if err != nil {
		t.Fatalf("LoadFromBytes(manifest-less) failed: %v", err)
	}
	if reg2.Feed != nil {
		t.Errorf("manifest-less Feed = %+v, want nil", reg2.Feed)
	}
}

func TestFeedManifestVersionMismatchRefused(t *testing.T) {
	feed := []byte(`version: "2.0.2"
feed:
  version: "2.0.1"
  date: "2026-12-03"
  previous_version: ""
  previous_hash: ""
algorithms:
  - id: ALG-A
    family: classical
    status: approved
`)
	if _, err := LoadFromBytes(feed); err == nil {
		t.Error("feed version != registry version accepted, want a load error")
	} else {
		t.Logf("got expected error: %v", err)
	}
}

func TestFeedManifestUnknownFieldRefused(t *testing.T) {
	feed := []byte(`version: "2.0.2"
feed:
  version: "2.0.2"
  date: "2026-12-03"
  previous_version: ""
  previous_hash: ""
  next_key: "bogus"
algorithms:
  - id: ALG-A
    family: classical
    status: approved
`)
	if _, err := LoadFromBytes(feed); err == nil {
		t.Error("unknown feed field accepted, want a load error")
	} else {
		t.Logf("got expected error: %v", err)
	}
}

func TestFeedManifestDuplicateFieldRefused(t *testing.T) {
	feed := []byte(`version: "2.0.2"
feed:
  version: "2.0.2"
  date: "2026-12-03"
  date: "2026-12-04"
  previous_version: ""
  previous_hash: ""
algorithms:
  - id: ALG-A
    family: classical
    status: approved
`)
	if _, err := LoadFromBytes(feed); err == nil {
		t.Error("duplicate feed field accepted, want a load error")
	} else {
		t.Logf("got expected error: %v", err)
	}
}

func TestFeedManifestMissingFieldRefused(t *testing.T) {
	feed := []byte(`version: "2.0.2"
feed:
  version: "2.0.2"
  previous_version: ""
  previous_hash: ""
algorithms:
  - id: ALG-A
    family: classical
    status: approved
`)
	if _, err := LoadFromBytes(feed); err == nil {
		t.Error("feed block missing date accepted, want a load error")
	} else {
		t.Logf("got expected error: %v", err)
	}
}

// --- W-11: sourceless confidence refused ---

func TestSourcelessConfidenceRefused(t *testing.T) {
	feed := []byte(`version: "1.0.0"
algorithms:
  - id: ALG-A
    family: classical
    status: approved
    confidence: high
`)
	if _, err := LoadFromBytes(feed); err == nil {
		t.Error("entry with confidence but no confidence_source/date accepted, want a load error (W-11)")
	} else {
		t.Logf("got expected error: %v", err)
	}
	// The same feed, validly signed, must fail VerifyFeed check 4 —
	// the signature verifies, the parser must still refuse it.
	_, priv := testKey(t)
	sig := signFeed(t, priv, feed)
	// VerifyFeed needs a valid key; the parse failure is reported
	// after the signature check, so sign with the same key.
	pub := priv.Public().(ed25519.PublicKey)
	err := VerifyFeed(feed, sig, pub, nil, nil, false)
	if err == nil || !strings.Contains(err.Error(), "check 4") {
		t.Errorf("VerifyFeed(sourceless) = %v, want a check 4 error", err)
	}
}

// --- trusted key ---

func TestTrustedKeyMatchesRegistryPub(t *testing.T) {
	key, err := TrustedKey()
	if err != nil {
		t.Fatalf("TrustedKey() failed: %v", err)
	}
	if len(key) != ed25519.PublicKeySize {
		t.Fatalf("trusted key is %d bytes, want %d", len(key), ed25519.PublicKeySize)
	}
	raw, err := os.ReadFile("../../registry.pub")
	if err != nil {
		t.Fatalf("read registry.pub: %v", err)
	}
	if got := strings.TrimSpace(string(raw)); got != TrustedPublicKeyBase64 {
		t.Errorf("registry.pub = %q, want embedded %q", got, TrustedPublicKeyBase64)
	}
	if got := KeyFingerprint(key); got != "ec5c297783e1f514" {
		t.Errorf("trusted key fingerprint = %q, want ec5c297783e1f514 (the generated maintainer key)", got)
	}
	if fp := KeyFingerprint(key); len(fp) != 16 {
		t.Errorf("fingerprint %q is not 16 chars", fp)
	}
	for _, c := range KeyFingerprint(key) {
		if !strings.ContainsRune("0123456789abcdef", c) {
			t.Errorf("fingerprint %q is not lowercase hex", KeyFingerprint(key))
		}
	}
}

// --- version comparison ---

func TestCompareVersions(t *testing.T) {
	cases := []struct {
		a, b string
		want int
	}{
		{"2.0.1", "2.0.2", -1},
		{"2.0.2", "2.0.1", 1},
		{"2.0.2", "2.0.2", 0},
		{"2.0.10", "2.0.9", 1}, // numeric, not lexical
		{"2.0", "2.0.1", -1},   // missing segment counts as 0
		{"2.0.1", "2.0", 1},
		{"", "2.0.1", -1}, // empty sorts below everything
		{"10.0.0", "9.9.9", 1},
	}
	for _, c := range cases {
		if got := CompareVersions(c.a, c.b); got != c.want {
			t.Errorf("CompareVersions(%q, %q) = %d, want %d", c.a, c.b, got, c.want)
		}
	}
}

// --- VerifyFeed: the six checks ---

func TestVerifyFeedValid(t *testing.T) {
	pub, priv := testKey(t)
	feed := feedYAML("2.0.2", "2026-12-03", "2.0.1", hashOf(feedYAML("2.0.1", "2026-10-27", "", "")))
	if err := VerifyFeed(feed, signFeed(t, priv, feed), pub, nil, nil, false); err != nil {
		t.Errorf("VerifyFeed(valid) = %v, want nil", err)
	}
}

func TestVerifyFeedTamperedRefused(t *testing.T) {
	// W-2: one byte changed after signing.
	pub, priv := testKey(t)
	feed := feedYAML("2.0.2", "2026-12-03", "2.0.1", "abc")
	sig := signFeed(t, priv, feed)
	tampered := append([]byte(nil), feed...)
	tampered[len(tampered)-2] ^= 0x01
	err := VerifyFeed(tampered, sig, pub, nil, nil, false)
	if err == nil || !strings.Contains(err.Error(), "check 1") {
		t.Errorf("VerifyFeed(tampered) = %v, want a check 1 error", err)
	}
}

func TestVerifyFeedWrongKeyRefused(t *testing.T) {
	pubA, _ := testKey(t)
	_, privB := testKey(t)
	feed := feedYAML("2.0.2", "2026-12-03", "2.0.1", "abc")
	// Signed by B, verified under A: check 1 must fail.
	err := VerifyFeed(feed, signFeed(t, privB, feed), pubA, nil, nil, false)
	if err == nil || !strings.Contains(err.Error(), "check 1") {
		t.Errorf("VerifyFeed(wrong key) = %v, want a check 1 error", err)
	}
}

func TestVerifyFeedRollbackRefused(t *testing.T) {
	// W-4: a validly-signed OLDER feed, against a newer applied state.
	pub, priv := testKey(t)
	oldFeed := feedYAML("2.0.1", "2026-10-27", "", "")
	prev := &FeedState{Version: "2.0.2", Hash: hashOf(feedYAML("2.0.2", "2026-12-03", "2.0.1", hashOf(oldFeed)))}
	err := VerifyFeed(oldFeed, signFeed(t, priv, oldFeed), pub, prev, nil, false)
	if err == nil || !strings.Contains(err.Error(), "check 2") {
		t.Errorf("VerifyFeed(rollback) = %v, want a check 2 error", err)
	}
}

func TestVerifyFeedSameVersionDifferentBytesRefused(t *testing.T) {
	pub, priv := testKey(t)
	feedV1 := feedYAML("2.0.2", "2026-12-03", "2.0.1", "aaa")
	// Same version, different content (different date line): refused.
	feedV2 := feedYAML("2.0.2", "2026-12-04", "2.0.1", "aaa")
	prev := &FeedState{Version: "2.0.2", Hash: hashOf(feedV1)}
	err := VerifyFeed(feedV2, signFeed(t, priv, feedV2), pub, prev, nil, false)
	if err == nil || !strings.Contains(err.Error(), "check 2") || errors.Is(err, ErrFeedAlreadyApplied) {
		t.Errorf("VerifyFeed(same version, different bytes) = %v, want a check 2 error that is NOT ErrFeedAlreadyApplied", err)
	}
}

func TestVerifyFeedAlreadyAppliedIsNoOpError(t *testing.T) {
	pub, priv := testKey(t)
	feed := feedYAML("2.0.2", "2026-12-03", "2.0.1", "aaa")
	prev := &FeedState{Version: "2.0.2", Hash: hashOf(feed)}
	err := VerifyFeed(feed, signFeed(t, priv, feed), pub, prev, nil, false)
	if !errors.Is(err, ErrFeedAlreadyApplied) {
		t.Errorf("VerifyFeed(already applied) = %v, want ErrFeedAlreadyApplied", err)
	}
	if err == nil || !strings.Contains(err.Error(), "check 2") {
		t.Errorf("VerifyFeed(already applied) = %v, want the error to name check 2", err)
	}
}

func TestVerifyFeedGapRefusedWithoutFlagAcceptedWith(t *testing.T) {
	pub, priv := testKey(t)
	prev := &FeedState{Version: "2.0.1", Hash: hashOf(feedYAML("2.0.1", "2026-10-27", "", ""))}
	// Jump from 2.0.1 to 2.0.4 with a previous_hash that is not the
	// applied feed's hash: a gap.
	feed := feedYAML("2.0.4", "2026-12-03", "2.0.3", "deadbeef")
	err := VerifyFeed(feed, signFeed(t, priv, feed), pub, prev, nil, false)
	if err == nil || !strings.Contains(err.Error(), "check 3") {
		t.Errorf("VerifyFeed(gap, no flag) = %v, want a check 3 error", err)
	}
	if err := VerifyFeed(feed, signFeed(t, priv, feed), pub, prev, nil, true); err != nil {
		t.Errorf("VerifyFeed(gap, --allow-feed-gap) = %v, want nil", err)
	}
}

func TestVerifyFeedMissingManifestWithPrevRefused(t *testing.T) {
	pub, priv := testKey(t)
	prev := &FeedState{Version: "2.0.1", Hash: hashOf(feedYAML("2.0.1", "2026-10-27", "", ""))}
	feed := feedYAML("2.0.2", "", "", "") // manifest-less, after a chained state
	err := VerifyFeed(feed, signFeed(t, priv, feed), pub, prev, nil, false)
	if err == nil || !strings.Contains(err.Error(), "check 3") {
		t.Errorf("VerifyFeed(manifest-less after state) = %v, want a check 3 error", err)
	}
}

func TestVerifyFeedInventoryRemovalRefused(t *testing.T) {
	pub, priv := testKey(t)
	// Feed without ALG-B; the inventory names ALG-B (check 5).
	feed := feedYAMLNoB("2.0.2", "2026-12-03", "2.0.1", "aaa")
	err := VerifyFeed(feed, signFeed(t, priv, feed), pub, nil, map[string]bool{"ALG-B": true}, false)
	if err == nil || !strings.Contains(err.Error(), "check 5") || !strings.Contains(err.Error(), "ALG-B") {
		t.Errorf("VerifyFeed(inventory removal) = %v, want a check 5 error naming ALG-B", err)
	}
	// Empty inventory skips the check.
	if err := VerifyFeed(feed, signFeed(t, priv, feed), pub, nil, map[string]bool{}, false); err != nil {
		t.Errorf("VerifyFeed(empty inventory) = %v, want nil", err)
	}
	if err := VerifyFeed(feed, signFeed(t, priv, feed), pub, nil, nil, false); err != nil {
		t.Errorf("VerifyFeed(nil inventory) = %v, want nil", err)
	}
}

func TestVerifyFeedFutureDateRefused(t *testing.T) {
	pub, priv := testKey(t)
	feed := feedYAML("2.0.2", "2100-01-01", "2.0.1", "aaa")
	err := VerifyFeed(feed, signFeed(t, priv, feed), pub, nil, nil, false)
	if err == nil || !strings.Contains(err.Error(), "check 6") {
		t.Errorf("VerifyFeed(future date) = %v, want a check 6 error", err)
	}
	// Unparseable date is also a check 6 error.
	feed = feedYAML("2.0.2", "03/12/2026", "2.0.1", "aaa")
	err = VerifyFeed(feed, signFeed(t, priv, feed), pub, nil, nil, false)
	if err == nil || !strings.Contains(err.Error(), "check 6") {
		t.Errorf("VerifyFeed(unparseable date) = %v, want a check 6 error", err)
	}
}

func TestVerifyFeedBadBase64SigRefused(t *testing.T) {
	pub, _ := testKey(t)
	feed := feedYAML("2.0.2", "2026-12-03", "2.0.1", "aaa")
	err := VerifyFeed(feed, []byte("!!! not base64 !!!"), pub, nil, nil, false)
	if err == nil || !strings.Contains(err.Error(), "check 1") {
		t.Errorf("VerifyFeed(bad base64 sig) = %v, want a check 1 error", err)
	}
}

// --- InstallFeed / LoadStore ---

func TestInstallFeedValid(t *testing.T) {
	pub, priv := testKey(t)
	store := t.TempDir()
	feed := feedYAML("2.0.2", "2026-12-03", "2.0.1", hashOf(feedYAML("2.0.1", "2026-10-27", "", "")))
	st := installOK(t, store, pub, priv, feed)
	if st.Version != "2.0.2" || st.Hash != hashOf(feed) || st.Date != "2026-12-03" {
		t.Errorf("state = %+v", st)
	}
	if st.KeyFingerprint != KeyFingerprint(pub) {
		t.Errorf("KeyFingerprint = %q, want %q", st.KeyFingerprint, KeyFingerprint(pub))
	}
	if st.KeyPublicKey != base64.StdEncoding.EncodeToString(pub) {
		t.Errorf("KeyPublicKey = %q, want the base64 public key (load-time verification needs the key, not just its fingerprint)", st.KeyPublicKey)
	}
	if st.PreviousHash != hashOf(feedYAML("2.0.1", "2026-10-27", "", "")) {
		t.Errorf("PreviousHash = %q, want the hash of the 2.0.1 feed (load-time hash-chain check)", st.PreviousHash)
	}
	if st.LastError != "" {
		t.Errorf("LastError = %q, want empty after a successful install", st.LastError)
	}
	if st.Gap {
		t.Errorf("Gap = true, want false for a chained install")
	}
	// The three store files exist; registry.yaml is the feed verbatim.
	if got, err := os.ReadFile(filepath.Join(store, "registry.yaml")); err != nil || string(got) != string(feed) {
		t.Errorf("registry.yaml = %v, err %v, want the feed bytes verbatim", len(got), err)
	}
	if _, err := os.Stat(filepath.Join(store, "registry.yaml.sig")); err != nil {
		t.Errorf("registry.yaml.sig missing: %v", err)
	}
	// LoadStore round-trips and verifies the hash.
	reg, loaded, err := LoadStore(store, pub)
	if err != nil {
		t.Fatalf("LoadStore failed: %v", err)
	}
	if reg.Version != "2.0.2" || loaded.Hash != st.Hash || loaded.Version != st.Version {
		t.Errorf("LoadStore = version %q hash %q, state %+v", reg.Version, loaded.Hash, loaded)
	}
	// feed-state.json on disk parses and matches.
	b, err := os.ReadFile(filepath.Join(store, "feed-state.json"))
	if err != nil {
		t.Fatal(err)
	}
	var onDisk FeedState
	if err := json.Unmarshal(b, &onDisk); err != nil {
		t.Fatalf("feed-state.json does not parse: %v", err)
	}
	if onDisk != *st {
		t.Errorf("on-disk state %+v != returned state %+v", onDisk, *st)
	}
}

func TestInstallFeedTamperedKeepsOldStore(t *testing.T) {
	// W-2 through InstallFeed: tampered v2 refused, v1 store intact,
	// and the failure recorded in last_error.
	pub, priv := testKey(t)
	store := t.TempDir()
	feedV1 := feedYAML("2.0.1", "2026-10-27", "", "")
	installOK(t, store, pub, priv, feedV1)

	feedV2 := feedYAML("2.0.2", "2026-12-03", "2.0.1", hashOf(feedV1))
	sig := signFeed(t, priv, feedV2)
	tampered := append([]byte(nil), feedV2...)
	tampered[10] ^= 0x01
	dir := t.TempDir()
	feedPath, sigPath := writeFeedPair(t, dir, tampered, sig)
	_, err := InstallFeed(feedPath, sigPath, store, pub, false, nil)
	if err == nil || !strings.Contains(err.Error(), "check 1") {
		t.Fatalf("InstallFeed(tampered) = %v, want a check 1 error", err)
	}
	// Old registry bytes and version untouched.
	if got, _ := os.ReadFile(filepath.Join(store, "registry.yaml")); string(got) != string(feedV1) {
		t.Error("tampered install changed registry.yaml")
	}
	_, st, err := LoadStore(store, pub)
	if err != nil {
		t.Fatal(err)
	}
	if st.Version != "2.0.1" {
		t.Errorf("state version = %q, want 2.0.1", st.Version)
	}
	if !strings.Contains(st.LastError, "check 1") {
		t.Errorf("LastError = %q, want it to name check 1", st.LastError)
	}
}

func TestInstallFeedUnsignedRefused(t *testing.T) {
	// W-3: no .sig file at all.
	pub, priv := testKey(t)
	store := t.TempDir()
	feed := feedYAML("2.0.1", "2026-10-27", "", "")
	installOK(t, store, pub, priv, feed)
	feedV2 := feedYAML("2.0.2", "2026-12-03", "2.0.1", hashOf(feed))
	dir := t.TempDir()
	feedPath := filepath.Join(dir, "registry.yaml")
	if err := os.WriteFile(feedPath, feedV2, 0o644); err != nil {
		t.Fatal(err)
	}
	_, err := InstallFeed(feedPath, feedPath+".sig", store, pub, false, nil)
	if err == nil {
		t.Fatal("InstallFeed(unsigned) succeeded, want refusal")
	}
	if got, _ := os.ReadFile(filepath.Join(store, "registry.yaml")); string(got) != string(feed) {
		t.Error("unsigned install changed registry.yaml")
	}
}

func TestInstallFeedRollbackRefused(t *testing.T) {
	// W-4 through InstallFeed: validly-signed older feed refused.
	pub, priv := testKey(t)
	store := t.TempDir()
	feedV2 := feedYAML("2.0.2", "2026-12-03", "2.0.1", "aaa")
	installOK(t, store, pub, priv, feedV2)
	feedV1 := feedYAML("2.0.1", "2026-10-27", "", "")
	dir := t.TempDir()
	feedPath, sigPath := writeFeedPair(t, dir, feedV1, signFeed(t, priv, feedV1))
	_, err := InstallFeed(feedPath, sigPath, store, pub, false, nil)
	if err == nil || !strings.Contains(err.Error(), "check 2") {
		t.Fatalf("InstallFeed(rollback) = %v, want a check 2 error", err)
	}
	if got, _ := os.ReadFile(filepath.Join(store, "registry.yaml")); string(got) != string(feedV2) {
		t.Error("rollback install changed registry.yaml")
	}
}

func TestInstallFeedGapRecorded(t *testing.T) {
	pub, priv := testKey(t)
	store := t.TempDir()
	feedV1 := feedYAML("2.0.1", "2026-10-27", "", "")
	installOK(t, store, pub, priv, feedV1)
	// Jump to 2.0.4 with a previous_hash that is not the v1 hash.
	feedV4 := feedYAML("2.0.4", "2026-12-03", "2.0.3", "deadbeef")
	dir := t.TempDir()
	feedPath, sigPath := writeFeedPair(t, dir, feedV4, signFeed(t, priv, feedV4))
	if _, err := InstallFeed(feedPath, sigPath, store, pub, false, nil); err == nil || !strings.Contains(err.Error(), "check 3") {
		t.Fatalf("InstallFeed(gap, no flag) = %v, want a check 3 error", err)
	}
	st, err := InstallFeed(feedPath, sigPath, store, pub, true, nil)
	if err != nil {
		t.Fatalf("InstallFeed(gap, --allow-feed-gap) failed: %v", err)
	}
	if !st.Gap || st.GapFrom != "2.0.1" {
		t.Errorf("gap state = %+v, want Gap=true GapFrom=2.0.1", st)
	}
	if st.Version != "2.0.4" {
		t.Errorf("state version = %q, want 2.0.4", st.Version)
	}
}

func TestInstallFeedAlreadyAppliedIsNoOp(t *testing.T) {
	pub, priv := testKey(t)
	store := t.TempDir()
	feed := feedYAML("2.0.1", "2026-10-27", "", "")
	installOK(t, store, pub, priv, feed)
	dir := t.TempDir()
	feedPath, sigPath := writeFeedPair(t, dir, feed, signFeed(t, priv, feed))
	_, err := InstallFeed(feedPath, sigPath, store, pub, false, nil)
	if !errors.Is(err, ErrFeedAlreadyApplied) {
		t.Errorf("re-install = %v, want ErrFeedAlreadyApplied", err)
	}
	// A no-op is not a failure: last_error stays empty.
	_, st, err := LoadStore(store, pub)
	if err != nil {
		t.Fatal(err)
	}
	if st.LastError != "" {
		t.Errorf("LastError = %q after a no-op re-install, want empty", st.LastError)
	}
}

// W-16/W-17: a feed signed by a user (or new) key fails under the
// embedded maintainer key — refusal, not a warning — and verifies
// when that key is the trusted key.
func TestInstallFeedUserKeyFailsUnderEmbeddedKey(t *testing.T) {
	userPub, userPriv := testKey(t)
	embedded, err := TrustedKey()
	if err != nil {
		t.Fatal(err)
	}
	store := t.TempDir()
	feed := feedYAML("2.0.1", "2026-10-27", "", "")
	dir := t.TempDir()
	feedPath, sigPath := writeFeedPair(t, dir, feed, signFeed(t, userPriv, feed))
	// Under the embedded key: refused (check 1), old store untouched.
	if _, err := InstallFeed(feedPath, sigPath, store, embedded, false, nil); err == nil || !strings.Contains(err.Error(), "check 1") {
		t.Fatalf("InstallFeed(user-signed, embedded key) = %v, want a check 1 refusal", err)
	}
	// Under the user key (--verify-key): accepted, fingerprint recorded.
	st, err := InstallFeed(feedPath, sigPath, store, userPub, false, nil)
	if err != nil {
		t.Fatalf("InstallFeed(user-signed, user key) failed: %v", err)
	}
	if st.KeyFingerprint != KeyFingerprint(userPub) {
		t.Errorf("KeyFingerprint = %q, want the user key's %q", st.KeyFingerprint, KeyFingerprint(userPub))
	}
}

func TestLoadStoreHashMismatchRefused(t *testing.T) {
	pub, priv := testKey(t)
	store := t.TempDir()
	feed := feedYAML("2.0.1", "2026-10-27", "", "")
	installOK(t, store, pub, priv, feed)
	// Tamper with the installed registry bytes in place.
	p := filepath.Join(store, "registry.yaml")
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	b[len(b)-2] ^= 0x01
	if err := os.WriteFile(p, b, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, _, err := LoadStore(store, pub); err == nil || !strings.Contains(err.Error(), "store inconsistent") {
		t.Errorf("LoadStore(tampered store) = %v, want a store-inconsistent error", err)
	}
}

func TestLoadStoreMissingRefused(t *testing.T) {
	pub, _ := testKey(t)
	if _, _, err := LoadStore(t.TempDir(), pub); err == nil {
		t.Error("LoadStore(empty dir) succeeded, want an error (no fallback to the embedded registry)")
	}
}

func TestInstallFeedInconsistentStoreRefused(t *testing.T) {
	pub, priv := testKey(t)
	store := t.TempDir()
	// Registry present, state missing: refuse, do not silently start fresh.
	if err := os.WriteFile(filepath.Join(store, "registry.yaml"), feedYAML("2.0.1", "2026-10-27", "", ""), 0o644); err != nil {
		t.Fatal(err)
	}
	feed := feedYAML("2.0.2", "2026-12-03", "2.0.1", "aaa")
	dir := t.TempDir()
	feedPath, sigPath := writeFeedPair(t, dir, feed, signFeed(t, priv, feed))
	if _, err := InstallFeed(feedPath, sigPath, store, pub, false, nil); err == nil || !strings.Contains(err.Error(), "store inconsistent") {
		t.Errorf("InstallFeed(inconsistent store) = %v, want a store-inconsistent error", err)
	}
}

// --- Load-time re-verification (v1.1 judge M1–M3) ---
//
// Trust is established at install and must be re-checked at load:
// LoadStore re-verifies the signature, the key-fingerprint binding,
// the recorded public key, and the hash chain against the trusted
// key, before any caller may use the registry. A recomputed hash in
// feed-state.json does not help an attacker — the signature is
// re-checked over the exact bytes.

// rewriteStateHash rewrites feed-state.json's hash to the hash of
// the current registry.yaml bytes — what an attacker with
// state-write access would do after editing the registry in place.
func rewriteStateHash(t *testing.T, store string) {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(store, "registry.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	statePath := filepath.Join(store, "feed-state.json")
	raw, err := os.ReadFile(statePath)
	if err != nil {
		t.Fatal(err)
	}
	var st FeedState
	if err := json.Unmarshal(raw, &st); err != nil {
		t.Fatal(err)
	}
	st.Hash = hashOf(b)
	raw, err = json.Marshal(st)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(statePath, raw, 0o644); err != nil {
		t.Fatal(err)
	}
}

// rewriteState applies mutate to the store's feed-state.json and writes it back.
func rewriteState(t *testing.T, store string, mutate func(*FeedState)) {
	t.Helper()
	statePath := filepath.Join(store, "feed-state.json")
	raw, err := os.ReadFile(statePath)
	if err != nil {
		t.Fatal(err)
	}
	var st FeedState
	if err := json.Unmarshal(raw, &st); err != nil {
		t.Fatal(err)
	}
	mutate(&st)
	raw, err = json.Marshal(st)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(statePath, raw, 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestLoadStoreTamperedBytesWithRecomputedHashRefused(t *testing.T) {
	// M1, the judge's repro: tamper the installed registry bytes
	// (ALG-A restored from quantum-vulnerable to approved — the
	// fixture's analogue of restoring ML-KEM-768 to approved/high),
	// recompute the SHA-256 in feed-state.json, keep the stale
	// .sig. Load must refuse with a check 1 (signature) error —
	// the same bytes fail check 1 on a fresh install.
	pub, priv := testKey(t)
	store := t.TempDir()
	feed := feedYAML("2.0.2", "2026-12-03", "2.0.1", hashOf(feedYAML("2.0.1", "2026-10-27", "", "")))
	installOK(t, store, pub, priv, feed)
	p := filepath.Join(store, "registry.yaml")
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	tampered := strings.Replace(string(b), "status: quantum-vulnerable", "status: approved", 1)
	if tampered == string(b) {
		t.Fatal("fixture has no quantum-vulnerable status to tamper")
	}
	if err := os.WriteFile(p, []byte(tampered), 0o644); err != nil {
		t.Fatal(err)
	}
	rewriteStateHash(t, store)
	if _, _, err := LoadStore(store, pub); err == nil || !strings.Contains(err.Error(), "check 1") {
		t.Errorf("LoadStore(tampered bytes, recomputed hash, stale sig) = %v, want a check 1 (signature) error", err)
	}
}

func TestLoadStoreMissingSigRefused(t *testing.T) {
	// M1: a store with no .sig file at all is refused — a feed
	// with no signature is not trusted at load any more than at
	// install.
	pub, priv := testKey(t)
	store := t.TempDir()
	feed := feedYAML("2.0.1", "2026-10-27", "", "")
	installOK(t, store, pub, priv, feed)
	if err := os.Remove(filepath.Join(store, "registry.yaml.sig")); err != nil {
		t.Fatal(err)
	}
	if _, _, err := LoadStore(store, pub); err == nil || !strings.Contains(err.Error(), "signature") {
		t.Errorf("LoadStore(no .sig) = %v, want a signature error", err)
	}
}

func TestLoadStoreWrongKeyRefused(t *testing.T) {
	// M3 at load: a store installed under key A, loaded under key
	// B, is refused on the fingerprint binding — before the
	// signature is even consulted.
	pub, priv := testKey(t)
	otherPub, _ := testKey(t)
	store := t.TempDir()
	feed := feedYAML("2.0.1", "2026-10-27", "", "")
	installOK(t, store, pub, priv, feed)
	if _, _, err := LoadStore(store, otherPub); err == nil || !strings.Contains(err.Error(), "fingerprint mismatch") {
		t.Errorf("LoadStore(wrong key) = %v, want a fingerprint-mismatch error", err)
	}
}

func TestLoadStoreOldStoreWithoutKeyRefused(t *testing.T) {
	// M1/M3: a store installed by an older version that recorded
	// only the fingerprint (no public key) cannot be verified at
	// load — refused, with the fix named (re-run registry update).
	pub, priv := testKey(t)
	store := t.TempDir()
	feed := feedYAML("2.0.1", "2026-10-27", "", "")
	installOK(t, store, pub, priv, feed)
	statePath := filepath.Join(store, "feed-state.json")
	raw, err := os.ReadFile(statePath)
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	delete(m, "key_public_key")
	raw, err = json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(statePath, raw, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, _, err := LoadStore(store, pub); err == nil || !strings.Contains(err.Error(), "no recorded public key") {
		t.Errorf("LoadStore(store without recorded key) = %v, want a no-recorded-public-key error", err)
	}
}

func TestLoadStoreHashChainMismatchRefused(t *testing.T) {
	// The hash chain is re-checked at load: edit previous_hash in
	// the installed feed, re-sign the edited bytes with the same
	// key (so the signature passes), recompute the state hash —
	// LoadStore must still refuse, on check 3.
	pub, priv := testKey(t)
	store := t.TempDir()
	feedV1 := feedYAML("2.0.1", "2026-10-27", "", "")
	feed := feedYAML("2.0.2", "2026-12-03", "2.0.1", hashOf(feedV1))
	installOK(t, store, pub, priv, feed)
	p := filepath.Join(store, "registry.yaml")
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	edited := strings.Replace(string(b), hashOf(feedV1), "deadbeef", 1)
	if edited == string(b) {
		t.Fatal("fixture has no previous_hash to tamper")
	}
	if err := os.WriteFile(p, []byte(edited), 0o644); err != nil {
		t.Fatal(err)
	}
	// Re-sign the edited bytes so only the chain check can fail.
	if err := os.WriteFile(filepath.Join(store, "registry.yaml.sig"), signFeed(t, priv, []byte(edited)), 0o644); err != nil {
		t.Fatal(err)
	}
	rewriteStateHash(t, store)
	if _, _, err := LoadStore(store, pub); err == nil || !strings.Contains(err.Error(), "check 3") {
		t.Errorf("LoadStore(chain-broken bytes, fresh sig) = %v, want a check 3 (hash chain) error", err)
	}
}

func TestLoadStoreGapStoreLoads(t *testing.T) {
	// A store whose gap was explicitly accepted and recorded at
	// install loads fine — the chain check is skipped for it, not
	// for a store whose chain was broken after install.
	pub, priv := testKey(t)
	store := t.TempDir()
	feedV1 := feedYAML("2.0.1", "2026-10-27", "", "")
	installOK(t, store, pub, priv, feedV1)
	feedV4 := feedYAML("2.0.4", "2026-12-03", "2.0.3", "deadbeef")
	dir := t.TempDir()
	feedPath, sigPath := writeFeedPair(t, dir, feedV4, signFeed(t, priv, feedV4))
	if _, err := InstallFeed(feedPath, sigPath, store, pub, true, nil); err != nil {
		t.Fatalf("InstallFeed(gap) failed: %v", err)
	}
	reg, st, err := LoadStore(store, pub)
	if err != nil {
		t.Fatalf("LoadStore(gap store) failed: %v", err)
	}
	if reg.Version != "2.0.4" || !st.Gap {
		t.Errorf("LoadStore(gap store) = version %q gap %v, want 2.0.4 true", reg.Version, st.Gap)
	}
}

func TestLoadStoreForgedStateVersionRefused(t *testing.T) {
	// Judge r2 M1: the rollback checks used to read the version
	// from feed-state.json, so editing one string defeated them.
	// LoadStore now binds the state to the signed bytes: a state
	// version that disagrees with the signed registry version is
	// a loud refusal, never silent use. Both the loud forgery
	// ("9.9.9") and the stealth one (exactly the anchor, "2.0.2").
	for _, forged := range []string{"9.9.9", "2.0.2"} {
		pub, priv := testKey(t)
		store := t.TempDir()
		feed := feedYAML("2.0.1", "2026-10-27", "", "")
		installOK(t, store, pub, priv, feed)
		rewriteState(t, store, func(st *FeedState) { st.Version = forged })
		if _, _, err := LoadStore(store, pub); err == nil || !strings.Contains(err.Error(), "records version") {
			t.Errorf("LoadStore(state version forged to %q) = %v, want a state-version-binding refusal", forged, err)
		}
	}
}

func TestLoadStoreForgedStateDateRefused(t *testing.T) {
	// Judge r2 m1: the state's feed date is unauthenticated, so a
	// forged date reached alert provenance. LoadStore now binds
	// the state's date to the signed manifest date.
	pub, priv := testKey(t)
	store := t.TempDir()
	feedV1 := feedYAML("2.0.1", "2026-10-27", "", "")
	feed := feedYAML("2.0.2", "2026-12-03", "2.0.1", hashOf(feedV1))
	installOK(t, store, pub, priv, feed)
	rewriteState(t, store, func(st *FeedState) { st.Date = "1999-01-01" })
	if _, _, err := LoadStore(store, pub); err == nil || !strings.Contains(err.Error(), "records feed date") {
		t.Errorf("LoadStore(state date forged to 1999-01-01) = %v, want a state-date-binding refusal", err)
	}
}

func TestLoadStoreForgedGapRefused(t *testing.T) {
	// Judge r2 M1 (gap half): the gap flag in feed-state.json is
	// forgeable, and it used to skip the chain check at load. A
	// forged gap must not pass LoadStore: the chain check now runs
	// even for a gap store, and a gap flag must be structurally
	// consistent with a genuine gap install (it names the strictly
	// older version it jumped from).
	pub, priv := testKey(t)

	// (a) A genuine gap store whose GapFrom is erased: refused.
	store := t.TempDir()
	feedV1 := feedYAML("2.0.1", "2026-10-27", "", "")
	installOK(t, store, pub, priv, feedV1)
	feedV4 := feedYAML("2.0.4", "2026-12-03", "2.0.3", "deadbeef")
	dir := t.TempDir()
	feedPath, sigPath := writeFeedPair(t, dir, feedV4, signFeed(t, priv, feedV4))
	if _, err := InstallFeed(feedPath, sigPath, store, pub, true, nil); err != nil {
		t.Fatalf("InstallFeed(gap) failed: %v", err)
	}
	rewriteState(t, store, func(st *FeedState) { st.GapFrom = "" })
	if _, _, err := LoadStore(store, pub); err == nil || !strings.Contains(err.Error(), "gap") {
		t.Errorf("LoadStore(gap store, GapFrom erased) = %v, want a gap refusal", err)
	}

	// (b) The same gap store claiming it jumped from itself: refused.
	store2 := t.TempDir()
	installOK(t, store2, pub, priv, feedV1)
	dir2 := t.TempDir()
	feedPath2, sigPath2 := writeFeedPair(t, dir2, feedV4, signFeed(t, priv, feedV4))
	if _, err := InstallFeed(feedPath2, sigPath2, store2, pub, true, nil); err != nil {
		t.Fatalf("InstallFeed(gap) failed: %v", err)
	}
	rewriteState(t, store2, func(st *FeedState) { st.GapFrom = "2.0.4" })
	if _, _, err := LoadStore(store2, pub); err == nil || !strings.Contains(err.Error(), "gap") {
		t.Errorf("LoadStore(gap store, GapFrom == installed version) = %v, want a gap refusal", err)
	}

	// (c) A chain-broken state hidden behind a forged gap: the
	// chain check runs even for a gap store, so the forgery is
	// refused on check 3 — the gap flag buys nothing.
	store3 := t.TempDir()
	installOK(t, store3, pub, priv, feedV1)
	feedV2 := feedYAML("2.0.2", "2026-12-03", "2.0.1", hashOf(feedV1))
	installOK(t, store3, pub, priv, feedV2)
	rewriteState(t, store3, func(st *FeedState) {
		st.PreviousHash = "deadbeef"
		st.Gap = true
		st.GapFrom = "2.0.1"
	})
	if _, _, err := LoadStore(store3, pub); err == nil || !strings.Contains(err.Error(), "check 3") {
		t.Errorf("LoadStore(chain-broken state, forged gap) = %v, want a check 3 (hash chain) error", err)
	}
}
