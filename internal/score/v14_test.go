package score

import (
	"strings"
	"testing"
	"time"

	"github.com/tamtunnel/pqc-scan/internal/model"
)

// v1.4 status-flip trap: flipping a sub-384 algorithm from
// quantum-vulnerable to deprecated (the Dec 30, 2026 schedule) must
// RAISE urgency, never drop it to medium.
func TestDeprecatedSub384IsUrgentNotMedium(t *testing.T) {
	reg := testRegistry(t)
	asOf := time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
	for _, alg := range []string{"Ed25519", "ECDSA-P256", "X25519", "ECDSA-secp256k1"} {
		scores := MoscaAt([]model.Finding{{ID: "f", Algorithm: alg, Role: "signature"}}, reg, 5, 2, asOf)
		s := scores[0]
		if s.Risk != "high" || s.Urgency != "urgent" {
			t.Errorf("%s: risk/urgency = %q/%q, want high/urgent (%s)", alg, s.Risk, s.Urgency, s.Reason)
		}
		if s.DaysToDisallowance == nil || *s.DaysToDisallowance != 364 {
			t.Errorf("%s: days to disallowance = %v, want 364 (2027-01-01 -> 2027-12-31)", alg, s.DaysToDisallowance)
		}
		if s.DisallowedAfter != "2027-12-31" {
			t.Errorf("%s: disallowed_after = %q, want 2027-12-31", alg, s.DisallowedAfter)
		}
	}
}

func TestDisallowedIsUrgent(t *testing.T) {
	reg := testRegistry(t)
	asOf := time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
	s := MoscaAt([]model.Finding{{ID: "f", Algorithm: "DSA", Role: "signature"}}, reg, 5, 2, asOf)[0]
	if s.Risk != "high" || s.Urgency != "urgent" {
		t.Errorf("DSA risk/urgency = %q/%q, want high/urgent", s.Risk, s.Urgency)
	}
}

func TestHonestWordingCategoryAndGuidance(t *testing.T) {
	reg := testRegistry(t)
	asOf := time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
	// X25519/secp256k1 are category-covered, not named.
	for _, alg := range []string{"X25519", "ECDSA-secp256k1"} {
		s := MoscaAt([]model.Finding{{ID: "f", Algorithm: alg, Role: "key-establishment"}}, reg, 5, 2, asOf)[0]
		if !strings.Contains(s.Reason, "category-covered") || !strings.Contains(s.Reason, "not named") {
			t.Errorf("%s reason missing category-covered honesty: %s", alg, s.Reason)
		}
		if !strings.Contains(s.Reason, "guidance, not a mandate") {
			t.Errorf("%s reason missing guidance-not-mandate: %s", alg, s.Reason)
		}
	}
	// Hybrid carveout for key establishment.
	s := MoscaAt([]model.Finding{{ID: "f", Algorithm: "X25519", Role: "key-establishment"}}, reg, 5, 2, asOf)[0]
	if !strings.Contains(s.Reason, "X25519MLKEM768 stays legitimate") {
		t.Errorf("X25519 reason missing hybrid carveout: %s", s.Reason)
	}
	// Named class says named.
	s = MoscaAt([]model.Finding{{ID: "f", Algorithm: "Ed25519", Role: "signature"}}, reg, 5, 2, asOf)[0]
	if !strings.Contains(s.Reason, "named in the Dec 30, 2026 NIST schedule") {
		t.Errorf("Ed25519 reason missing named schedule: %s", s.Reason)
	}
}

func TestCountdownAnchoredNotWallClock(t *testing.T) {
	reg := testRegistry(t)
	f := []model.Finding{{ID: "f", Algorithm: "RSA-2048", Role: "key-establishment"}}
	a := MoscaAt(f, reg, 5, 2, time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC))[0]
	b := MoscaAt(f, reg, 5, 2, time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC))[0]
	if a.DaysToDisallowance == nil || b.DaysToDisallowance == nil ||
		*a.DaysToDisallowance != *b.DaysToDisallowance {
		t.Fatalf("countdown not deterministic: %v vs %v", a.DaysToDisallowance, b.DaysToDisallowance)
	}
	// 2027-01-01 -> 2032-12-31 is 2191 days.
	if *a.DaysToDisallowance != 2191 {
		t.Errorf("RSA-2048 days = %d, want 2191", *a.DaysToDisallowance)
	}
}
