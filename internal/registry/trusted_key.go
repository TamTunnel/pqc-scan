package registry

import (
	"crypto/ed25519"
	"encoding/base64"
	"fmt"
)

// TrustedPublicKeyBase64 is the base64-encoded Ed25519 public key of
// the TamTunnel maintainer key — the pinned default trust anchor for
// signed registry feeds. It is the ONLY key a feed is trusted under,
// unless the user passes --verify-key naming a different key.
//
// The matching private key lives outside the repo (and outside CI) at
// ~/.pqc/signing.key; it is never in the repo, never in a test, and
// never in any output. The same base64 value is published as
// registry.pub in the repo root; the two must agree (see
// TestTrustedKeyMatchesRegistryPub).
//
// Key rotation (pinned key, rotation via release): rotation ships a
// new binary carrying the new key, plus a signed rotation notice in
// the repo (signed by the old key, stating the new key's fingerprint
// and the reason). There is no in-feed key rotation: the embedded key
// is the only trusted key, so a feed signed by any other key fails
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
