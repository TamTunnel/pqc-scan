package registry

import (
	"crypto/ed25519"
	"crypto/mldsa"
	"encoding/base64"
	"fmt"
)

// TrustedPublicKeyBase64 is the base64-encoded Ed25519 public key of
// the TamTunnel maintainer key — one of the two pinned default trust
// anchors for signed registry feeds (since 2.1.0 a feed must verify
// under BOTH this key and the ML-DSA-65 key below), unless the user
// passes --verify-key naming a different Ed25519 key.
//
// The matching private key lives outside the repo (and outside CI) at
// ~/.pqc/signing.key; it is never in the repo, never in a test, and
// never in any output. The same base64 value is published as
// registry.pub in the repo root; the two must agree (see
// TestTrustedKeyMatchesRegistryPub).
//
// Key rotation (pinned keys, rotation via release): rotation ships a
// new binary carrying the new key, plus a signed rotation notice in
// the repo (signed by the old key, stating the new key's fingerprint
// and the reason). There is no in-feed key rotation: the embedded
// keys are the only trusted keys, so a feed signed by any other key fails
// verification check 1 unless --verify-key names that key —
// including a feed signed by a superseded key after a rotation
// notice. That refusal is the whole mechanism; it is a refusal, not
// a warning. Known gap, stated plainly: if the signing key is
// compromised, users must upgrade the binary to get the new key, and
// a feed signed with the compromised key before the rotation lands is
// indistinguishable from a legitimate one — which is why the feed's
// date and the state's version monotonicity matter (a back-dated feed
// is refused by version, and a post-compromise feed is only trusted
// until the rotation notice lands).
const TrustedPublicKeyBase64 = "trF45sBkce2PwSNQNoS8CKtQ9gZKXnHVWJ2CZb3jJ5k="

// TrustedKey returns the embedded maintainer public key.
func TrustedKey() (ed25519.PublicKey, error) {
	raw, err := base64.StdEncoding.DecodeString(TrustedPublicKeyBase64)
	if err != nil {
		return nil, fmt.Errorf("embedded trusted public key is not valid base64: %w", err)
	}
	if len(raw) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("embedded trusted public key is %d bytes, want %d", len(raw), ed25519.PublicKeySize)
	}
	return ed25519.PublicKey(raw), nil
}

// TrustedMLDSAPublicKeyBase64 is the base64-encoded ML-DSA-65 public
// key (1952 bytes, FIPS 204) of the TamTunnel maintainer ML-DSA key,
// generated 2027-01-01 for the v1.4 dual-sign transition. The
// matching private key (32-byte seed, base64) lives outside the repo
// at ~/.pqc/mldsa-signing.key (0600), never in the repo or output.
// The same base64 value is published as registry-mldsa.pub; the two
// must agree (see TestTrustedMLDSAKeyMatchesRegistryPub).
//
// Transition: registry 2.1.0 is dual-signed (Ed25519 + ML-DSA-65)
// and a v1.4 binary verifying under the maintainer keys requires
// BOTH signatures. Ed25519 was deprecated Dec 30, 2026 and is
// disallowed for new signatures after 2027-12-31, so ML-DSA-65
// becomes the primary (then sole) feed signature next cycle; the
// Ed25519 pin is retained this cycle so pre-v1.4 binaries can still
// verify the Ed25519 half — though they will refuse the 2.1.0 feed
// itself loudly on its new schema fields, by design.
// ML-DSA public-key SHA-256 fingerprint:
// b139a21c579d769f77e1ccd947a25c459917a1d12efffeb4147721d3f933a826
const TrustedMLDSAPublicKeyBase64 = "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"

// TrustedMLDSAKey returns the embedded maintainer ML-DSA-65 public key.
func TrustedMLDSAKey() (*mldsa.PublicKey, error) {
	raw, err := base64.StdEncoding.DecodeString(TrustedMLDSAPublicKeyBase64)
	if err != nil {
		return nil, fmt.Errorf("embedded trusted ML-DSA public key is not valid base64: %w", err)
	}
	pk, err := mldsa.NewPublicKey(mldsa.MLDSA65(), raw)
	if err != nil {
		return nil, fmt.Errorf("embedded trusted ML-DSA public key is invalid: %w", err)
	}
	return pk, nil
}

// MLDSAKeyFingerprint is the first 16 hex chars of SHA-256(pubkey
// bytes), mirroring KeyFingerprint for Ed25519.
func MLDSAKeyFingerprint(pk *mldsa.PublicKey) string {
	if pk == nil {
		return ""
	}
	return keyFingerprintBytes(pk.Bytes())
}
