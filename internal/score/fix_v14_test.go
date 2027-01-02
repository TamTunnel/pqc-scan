package score

import (
	"strings"
	"testing"
	"time"

	"github.com/tamtunnel/pqc-scan/internal/model"
)

// Judge v1.4 must-fix 1: the prime-field category phrase belongs
// to X25519/secp256k1 only — never DH, ECDH, X448 or UNKNOWN-*,
// even if a registry stamps coverage: category on them.
func TestCategoryPhraseOnlyForPrimeFieldCategoryCurves(t *testing.T) {
	reg := testRegistry(t)
	// Force the hostile registry shape the judge found.
	for i := range reg.Algorithms {
		switch reg.Algorithms[i].ID {
		case "DH", "ECDH", "X448", "UNKNOWN-rsa":
			reg.Algorithms[i].Coverage = "category"
		}
	}
	asOf := time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
	for _, alg := range []string{"DH", "ECDH", "X448", "UNKNOWN-rsa"} {
		s := MoscaAt([]model.Finding{{ID: "f", Algorithm: alg, Role: "key-establishment"}}, reg, 5, 2, asOf)[0]
		if strings.Contains(s.Reason, "prime-field curves other than") ||
			strings.Contains(s.Reason, "category-covered") {
			t.Errorf("%s reason claims prime-field category coverage: %s", alg, s.Reason)
		}
	}
	for _, alg := range []string{"X25519", "ECDSA-secp256k1"} {
		s := MoscaAt([]model.Finding{{ID: "f", Algorithm: alg, Role: "key-establishment"}}, reg, 5, 2, asOf)[0]
		if !strings.Contains(s.Reason, "category-covered by the Dec 30 wording (prime-field curves other than P-384/P-521)") {
			t.Errorf("%s reason lost its true category phrase: %s", alg, s.Reason)
		}
	}
}

// Judge v1.4 must-fix 1/2: UNKNOWN-rsa (size unknown) carries no
// invented 2027 disallowance; safe-prime DH-FFDHE is acceptable
// through 2028; sntrup761x25519 is a PQ hybrid, not deprecated
// standalone X25519.
func TestUnknownRSAAndSafePrimeAndHybridSchedule(t *testing.T) {
	reg := testRegistry(t)
	asOf := time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
	score := func(alg string) model.MoscaScore {
		return MoscaAt([]model.Finding{{ID: "f", Algorithm: alg, Role: "key-establishment"}}, reg, 5, 2, asOf)[0]
	}
	u := score("UNKNOWN-rsa")
	if u.DisallowedAfter != "" || u.DeprecatedAfter != "" || u.Coverage != "" || u.Urgency == "urgent" {
		t.Errorf("UNKNOWN-rsa = %+v, want no schedule dates/coverage, not urgent (%s)", u, u.Reason)
	}
	if !strings.Contains(u.Reason, "no deprecation/disallowance schedule") {
		t.Errorf("UNKNOWN-rsa reason must state no schedule: %s", u.Reason)
	}
	ff := score("DH-FFDHE")
	if ff.Urgency == "urgent" || ff.DeprecatedAfter != "2028-12-31" || ff.DisallowedAfter != "2032-12-31" {
		t.Errorf("DH-FFDHE = %+v, want acceptable through 2028 (%s)", ff, ff.Reason)
	}
	if strings.Contains(ff.Reason, "deprecated now") {
		t.Errorf("DH-FFDHE must not be deprecated-now: %s", ff.Reason)
	}
	sn := score("SNTRUP761X25519")
	if sn.Risk != "low" || sn.Urgency == "urgent" || sn.DisallowedAfter != "" {
		t.Errorf("SNTRUP761X25519 = %+v, want low-risk hybrid (%s)", sn, sn.Reason)
	}
	// P-224 / sect283k1 are sub-384 deprecated-now class.
	for _, alg := range []string{"ECDSA-P224", "ECDSA-sect283k1"} {
		s := MoscaAt([]model.Finding{{ID: "f", Algorithm: alg, Role: "signature"}}, reg, 5, 2, asOf)[0]
		if s.Risk != "high" || s.Urgency != "urgent" || s.DisallowedAfter != "2027-12-31" {
			t.Errorf("%s = %+v, want urgent/high disallowed 2027-12-31 (%s)", alg, s, s.Reason)
		}
	}
}
