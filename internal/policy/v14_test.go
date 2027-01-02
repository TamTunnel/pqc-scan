package policy

import (
	"testing"

	"github.com/tamtunnel/pqc-scan/internal/model"
)

// v1.4: default policy gates bare DH/ECDH and the new IDs, matching
// the README deny-list claim.
func TestDefaultPolicyGatesDHAndECDH(t *testing.T) {
	pol, err := DefaultPolicy()
	if err != nil {
		t.Fatal(err)
	}
	for _, alg := range []string{"DH", "ECDH", "ECDH-P256", "DSA", "Ed448", "X448", "ECDSA-secp256k1"} {
		f := model.Finding{ID: "x|" + alg, Algorithm: alg, Status: "deprecated"}
		if !matchesDeny(f, pol) {
			t.Errorf("default policy does not deny %s", alg)
		}
	}
}
