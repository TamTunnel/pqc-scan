package registry

import (
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rand"
	"encoding/base64"
	"strings"
	"testing"
)

// v1.4 dual-sign: a >=2.1.0 feed signed by both keys verifies;
// either half alone, or a tampered ML-DSA half, is refused when
// both maintainer keys are supplied. Legacy Ed25519-only feeds
// below 2.1.0 still verify.
func TestDualSignVerify(t *testing.T) {
	edPub, edPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	mlPriv, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	mlPub := mlPriv.PublicKey()

	sign := func(feed []byte, ed, ml bool) []byte {
		var lines []string
		if ed {
			lines = append(lines, "ed25519:"+base64.StdEncoding.EncodeToString(ed25519.Sign(edPriv, feed)))
		}
		if ml {
			sig, err := mlPriv.Sign(nil, feed, nil)
			if err != nil {
				t.Fatal(err)
			}
			lines = append(lines, "mldsa65:"+base64.StdEncoding.EncodeToString(sig))
		}
		return []byte(strings.Join(lines, "\n") + "\n")
	}

	feed := []byte(strings.Replace(string(feedYAML("2.1.0", "2027-01-01", "", "")),
		"version: \"2.1.0\"\n", "version: \"2.1.0\"\nmin_binary_version: \"1.4.0\"\n", 1))
	if err := VerifyFeedDual(feed, sign(feed, true, true), edPub, mlPub, nil, nil, false); err != nil {
		t.Fatalf("dual-signed 2.1.0 refused: %v", err)
	}
	if err := VerifyFeedDual(feed, sign(feed, true, false), edPub, mlPub, nil, nil, false); err == nil {
		t.Error("Ed25519-only 2.1.0 must be refused when ML-DSA key is pinned")
	}
	if err := VerifyFeedDual(feed, sign(feed, false, true), edPub, mlPub, nil, nil, false); err == nil {
		t.Error("ML-DSA-only 2.1.0 must be refused (Ed25519 half required this cycle)")
	}
	// Tampered ML-DSA half.
	good := sign(feed, true, true)
	bad := []byte(strings.Replace(string(good), "mldsa65:A", "mldsa65:B", 1))
	if string(bad) == string(good) {
		bad[len(bad)-3] ^= 1
	}
	if err := VerifyFeedDual(feed, bad, edPub, mlPub, nil, nil, false); err == nil {
		t.Error("tampered ML-DSA half must be refused")
	}
	// Legacy single-line Ed25519 sig on a pre-2.1.0 feed verifies.
	legacy := feedYAML("2.0.3", "2026-12-03", "", "")
	legacySig := []byte(base64.StdEncoding.EncodeToString(ed25519.Sign(edPriv, legacy)) + "\n")
	if err := VerifyFeedDual(legacy, legacySig, edPub, mlPub, nil, nil, false); err != nil {
		t.Errorf("legacy Ed25519-only 2.0.3 refused: %v", err)
	}
}

// v1.4 schema gate: min_binary_version above this binary refuses
// loudly; unknown schedule fields are refused by the strict parser
// (which is what makes pre-v1.4 binaries refuse 2.1.0).
func TestMinBinaryVersionRefusal(t *testing.T) {
	raw := "version: \"9.9.9\"\nmin_binary_version: \"9.9.9\"\nalgorithms:\n" +
		"  - id: ALG-A\n    family: classical\n    status: approved\n" +
		"    confidence: high\n    confidence_source: \"test\"\n" +
		"    confidence_date: \"2027-01-01\"\n    role: [signature]\n"
	if _, err := LoadFromBytes([]byte(raw)); err == nil ||
		!strings.Contains(err.Error(), "requires pqc binary") {
		t.Errorf("future min_binary_version: err = %v, want loud refusal", err)
	}
	unknown := strings.Replace(raw, "min_binary_version: \"9.9.9\"\n", "future_field: \"x\"\n", 1)
	if _, err := LoadFromBytes([]byte(unknown)); err == nil {
		t.Error("unknown top-level field must be refused (old binaries refuse new schema)")
	}
}

func TestPinnedMLDSAKey(t *testing.T) {
	pub, err := TrustedMLDSAKey()
	if err != nil || pub == nil {
		t.Fatalf("pinned ML-DSA key does not parse: %v", err)
	}
	if got := MLDSAKeyFingerprint(pub); !strings.HasPrefix(got, "b139a21c579d769f") {
		t.Errorf("ML-DSA fingerprint = %q, want b139a21c579d769f…", got)
	}
}
