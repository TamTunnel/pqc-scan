package model

import "testing"

// Judge v1.4 should-fix: the sub-384 burn-down counts known
// sub-384 curves only — DSA, RSA <2048, UNKNOWN-* and generic
// DH/ECDH must not inflate it.
func TestIsSub384BurnDownExcludesNonCurves(t *testing.T) {
	mk := func(alg, status, dis string) Finding {
		return Finding{Algorithm: alg, Status: status, DisallowedAfter: dis}
	}
	for _, alg := range []string{"ECDSA-P224", "ECDSA-P256", "ECDH-P256", "Ed25519", "X25519", "ECDSA-secp256k1", "ECDSA-sect283k1"} {
		if !IsSub384BurnDown(mk(alg, "deprecated", "2027-12-31")) {
			t.Errorf("%s should be in the burn-down", alg)
		}
	}
	for _, f := range []Finding{
		mk("DSA", "disallowed", "2026-12-30"),
		mk("RSA-1024", "disallowed", "2026-12-30"),
		mk("RSA-512", "disallowed", "2026-12-30"),
		mk("UNKNOWN-rsa", "deprecated", "2027-12-31"),
		mk("UNKNOWN-ecdsa", "deprecated", "2027-12-31"),
		mk("UNKNOWN-ssh-key", "deprecated", "2027-12-31"),
		mk("DH", "deprecated", "2027-12-31"),
		mk("ECDH", "deprecated", "2027-12-31"),
		mk("DH-FFDHE", "quantum-vulnerable", "2032-12-31"),
		mk("Ed448", "quantum-vulnerable", "2032-12-31"),
	} {
		if IsSub384BurnDown(f) {
			t.Errorf("%s must not be in the sub-384 burn-down", f.Algorithm)
		}
	}
}

func TestIsPrimeFieldCategoryCovered(t *testing.T) {
	for _, id := range []string{"X25519", "ECDSA-secp256k1"} {
		if !IsPrimeFieldCategoryCovered(id) {
			t.Errorf("%s is prime-field category-covered", id)
		}
	}
	for _, id := range []string{"DH", "ECDH", "X448", "UNKNOWN-rsa", "ECDSA-P256", "ECDSA-sect283k1"} {
		if IsPrimeFieldCategoryCovered(id) {
			t.Errorf("%s is not prime-field category-covered", id)
		}
	}
}
