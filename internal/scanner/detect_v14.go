package scanner

// v1.4 detection quick-wins that cut across languages, run as a
// line-pattern pass after the language scanner:
//
//   - secp256k1 as its own ID (ECDSA-secp256k1), never ECDSA-P256 —
//     the JS scanner previously had no secp256k1 mapping at all.
//   - Ed448 / X448 usage (previously undetected).
//   - ML-DSA / SLH-DSA usage, so a migrated repo scans as migrated
//     (previously ML-DSA usage was invisible).
//   - DSA key generation as DSA (disallowed now), not UNKNOWN-dsa.
//
// Patterns require a code context (call, import, constructor), not
// a bare algorithm name in prose, so documentation strings naming
// these algorithms do not fabricate findings.

import (
	"regexp"
	"strings"
)

type v14Pattern struct {
	re    *regexp.Regexp
	algo  string // may contain $1 for the captured parameter set
	role  string
	curve string
	conf  float64
}

var v14Patterns = []v14Pattern{
	// secp256k1
	{regexp.MustCompile(`createECDH\(\s*["']secp256k1["']`), "ECDSA-secp256k1", "key-establishment", "secp256k1", 0.9},
	{regexp.MustCompile(`namedCurve\s*:\s*["']secp256k1["']`), "ECDSA-secp256k1", "signature", "secp256k1", 0.9},
	{regexp.MustCompile(`\bSECP256K1\(\)`), "ECDSA-secp256k1", "signature", "secp256k1", 0.85},
	{regexp.MustCompile(`\bbtcec\.S256\(\)`), "ECDSA-secp256k1", "signature", "secp256k1", 0.85},
	{regexp.MustCompile(`ec\.generate_private_key\(\s*ec\.SECP256K1`), "ECDSA-secp256k1", "signature", "secp256k1", 0.9},
	// Ed448 / X448
	{regexp.MustCompile(`\bEd448PrivateKey\b|\bEd448PublicKey\b|generateKeyPair(?:Sync)?\(\s*["']ed448["']|\bed448\.GenerateKey\b`), "Ed448", "signature", "", 0.9},
	{regexp.MustCompile(`\bX448PrivateKey\b|\bX448PublicKey\b|generateKeyPair(?:Sync)?\(\s*["']x448["']|\bx448\.GenerateKey\b`), "X448", "key-establishment", "", 0.9},
	// ML-DSA usage: Go crypto/mldsa, noble, Python, generic constructors.
	{regexp.MustCompile(`mldsa\.MLDSA(44|65|87)\(\)`), "ML-DSA-$1", "signature", "", 0.95},
	{regexp.MustCompile(`["']crypto/mldsa["']`), "ML-DSA-65", "signature", "", 0.7},
	{regexp.MustCompile(`\bml_dsa(44|65|87)\b`), "ML-DSA-$1", "signature", "", 0.85},
	{regexp.MustCompile(`\bML_DSA_(44|65|87)\b`), "ML-DSA-$1", "signature", "", 0.85},
	{regexp.MustCompile(`generateKeyPair(?:Sync)?\(\s*["']ml-dsa-(44|65|87)["']`), "ML-DSA-$1", "signature", "", 0.9},
	// SLH-DSA / SPHINCS+ usage.
	{regexp.MustCompile(`\bslh_dsa\b|\bSLH_DSA\b|\bsphincs\b|\bSPHINCS\b|generateKeyPair(?:Sync)?\(\s*["']slh-dsa`), "SLH-DSA", "signature", "", 0.85},
	// Ed25519 via JWS EdDSA alg / did:key multicodec (the JS/TS
	// identity-stack shape: no generateKeyPair call to match).
	{regexp.MustCompile(`alg\s*[:=][^\n]*["']EdDSA["']|["']EdDSA["']\s*===?|===?\s*["']EdDSA["']|\bED25519_MULTICODEC\b|@noble/curves/ed25519`), "Ed25519", "signature", "", 0.85},
	// DSA generation.
	{regexp.MustCompile(`\bdsa\.GenerateParameters\b|\bDSA\.generate\b|generateKeyPair(?:Sync)?\(\s*["']dsa["']`), "DSA", "signature", "", 0.9},
}

// scanV14Patterns runs the cross-language v1.4 patterns over one
// source file. Comment-only lines are skipped for // and # styles.
func scanV14Patterns(bs *builders, rel string, data []byte, test bool) {
	lines := strings.Split(string(data), "\n")
	for i, raw := range lines {
		line := strings.TrimSpace(raw)
		if strings.HasPrefix(line, "//") || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "*") {
			continue
		}
		for _, pat := range v14Patterns {
			m := pat.re.FindStringSubmatch(raw)
			if m == nil {
				continue
			}
			algo := pat.algo
			if strings.Contains(algo, "$1") && len(m) > 1 {
				algo = strings.Replace(algo, "$1", m[1], 1)
			}
			b := bs.get("code", algo, pat.role, rel, "v1.4-patterns", test)
			b.add(i+1, strings.TrimSpace(m[0]), pat.conf)
			b.setCurve(pat.curve)
		}
	}
}
