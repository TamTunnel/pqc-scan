package scanner

// Config-file and SSH public-key scanning (v1.4 detection
// quick-wins). This is where sub-384 exposure actually hides after
// Dec 30, 2026: nginx/Apache/OpenSSL/sshd curve and algorithm
// lists, YAML TLS settings, Dockerfile OpenSSL invocations, and SSH
// public keys (*.pub, authorized_keys, known_hosts) — none of which
// the code/cert/manifest scanners saw before.
//
// Honesty rules: a config token maps to the algorithm it actually
// names (prime256v1 in a curve list is ECDH-P256 key establishment,
// not ECDSA-P256; secp256k1 is ECDSA-secp256k1, never P-256). Lines
// are only read when they carry a crypto-config keyword, so a YAML
// file mentioning "curve" in prose does not fabricate findings.
// Evidence is the directive name + token, never key material: SSH
// public-key blobs are fingerprinted, not reproduced.

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"regexp"
	"strings"
)

// configToken maps one config token to (algorithm, role, curve).
// Tokens are matched case-insensitively after splitting a directive
// value on separators. Hybrid tokens map to the hybrid ID so a
// migrated config scans as migrated.
var configTokens = map[string]struct {
	algo, role, curve string
}{
	// TLS groups / curves (nginx ssl_ecdh_curve, OpenSSL Curves/Groups,
	// Apache SSLOpenSSLConfCmd Curves, YAML curve lists).
	"x25519mlkem768": {"X25519MLKEM768", "key-establishment", ""},
	"mlkem768":       {"ML-KEM-768", "key-establishment", ""},
	"ml-kem-768":     {"ML-KEM-768", "key-establishment", ""},
	"x25519":         {"X25519", "key-establishment", ""},
	"curve25519":     {"X25519", "key-establishment", ""},
	"x448":           {"X448", "key-establishment", ""},
	"prime256v1":     {"ECDH-P256", "key-establishment", "P-256"},
	"secp256r1":      {"ECDH-P256", "key-establishment", "P-256"},
	"p-256":          {"ECDH-P256", "key-establishment", "P-256"},
	"nistp256":       {"ECDH-P256", "key-establishment", "P-256"},
	"secp384r1":      {"ECDH-P384", "key-establishment", "P-384"},
	"p-384":          {"ECDH-P384", "key-establishment", "P-384"},
	"nistp384":       {"ECDH-P384", "key-establishment", "P-384"},
	"secp521r1":      {"ECDH-P521", "key-establishment", "P-521"},
	"p-521":          {"ECDH-P521", "key-establishment", "P-521"},
	"nistp521":       {"ECDH-P521", "key-establishment", "P-521"},
	"secp256k1":      {"ECDSA-secp256k1", "signature", "secp256k1"},
	"ffdhe2048":      {"DH", "key-establishment", ""},
	"ffdhe3072":      {"DH", "key-establishment", ""},
	"ffdhe4096":      {"DH", "key-establishment", ""},
	"ffdhe6144":      {"DH", "key-establishment", ""},
	"ffdhe8192":      {"DH", "key-establishment", ""},
	// Signature algorithms (OpenSSL SignatureAlgorithms, sshd
	// HostKeyAlgorithms / PubkeyAcceptedAlgorithms).
	"ecdsa_secp256r1_sha256": {"ECDSA-P256", "signature", "P-256"},
	"ecdsa_secp384r1_sha384": {"ECDSA-P384", "signature", "P-384"},
	"ecdsa_secp521r1_sha512": {"ECDSA-P521", "signature", "P-521"},
	"ed25519":                {"Ed25519", "signature", ""},
	"ed448":                  {"Ed448", "signature", ""},
	"rsa_pss_rsae_sha256":    {"UNKNOWN-rsa", "signature", ""},
	"rsa_pkcs1_sha256":       {"UNKNOWN-rsa", "signature", ""},
	"mldsa44":                {"ML-DSA-44", "signature", ""},
	"mldsa65":                {"ML-DSA-65", "signature", ""},
	"mldsa87":                {"ML-DSA-87", "signature", ""},
	"ml-dsa-44":              {"ML-DSA-44", "signature", ""},
	"ml-dsa-65":              {"ML-DSA-65", "signature", ""},
	"ml-dsa-87":              {"ML-DSA-87", "signature", ""},
	"slh-dsa":                {"SLH-DSA", "signature", ""},
	// sshd KexAlgorithms / HostKeyAlgorithms names.
	"curve25519-sha256":                    {"X25519", "key-establishment", ""},
	"curve25519-sha256@libssh.org":         {"X25519", "key-establishment", ""},
	"ecdh-sha2-nistp256":                   {"ECDH-P256", "key-establishment", "P-256"},
	"ecdh-sha2-nistp384":                   {"ECDH-P384", "key-establishment", "P-384"},
	"ecdh-sha2-nistp521":                   {"ECDH-P521", "key-establishment", "P-521"},
	"diffie-hellman-group14-sha256":        {"DH", "key-establishment", ""},
	"diffie-hellman-group16-sha512":        {"DH", "key-establishment", ""},
	"diffie-hellman-group18-sha512":        {"DH", "key-establishment", ""},
	"diffie-hellman-group-exchange-sha256": {"DH", "key-establishment", ""},
	"sntrup761x25519-sha512@openssh.com":   {"X25519", "key-establishment", ""},
	"mlkem768x25519-sha256":                {"X25519MLKEM768", "key-establishment", ""},
	"ssh-ed25519":                          {"Ed25519", "signature", ""},
	"sk-ssh-ed25519@openssh.com":           {"Ed25519", "signature", ""},
	"ecdsa-sha2-nistp256":                  {"ECDSA-P256", "signature", "P-256"},
	"ecdsa-sha2-nistp384":                  {"ECDSA-P384", "signature", "P-384"},
	"ecdsa-sha2-nistp521":                  {"ECDSA-P521", "signature", "P-521"},
	"sk-ecdsa-sha2-nistp256@openssh.com":   {"ECDSA-P256", "signature", "P-256"},
	"ssh-rsa":                              {"UNKNOWN-rsa", "signature", ""},
	"rsa-sha2-256":                         {"UNKNOWN-rsa", "signature", ""},
	"rsa-sha2-512":                         {"UNKNOWN-rsa", "signature", ""},
	"ssh-dss":                              {"DSA", "signature", ""},
}

// configDirectiveRe matches lines carrying a crypto-config directive
// or key. Only such lines have their tokens read.
var configDirectiveRe = regexp.MustCompile(`(?i)(ssl_ecdh_curve|ssl_ciphers|ssl_prefer_server_ciphers|sslprotocols|sslcipher|sslopensslconfcmd|curves|groups|signaturealgorithms|ciphersuites|cipherstring|kexalgorithms|hostkeyalgorithms|pubkeyacceptedalgorithms|hostkey|curve|curves|groups|kex|cipher|tls|ssl|openssl|ssh-keygen|keygen)`)

var configTokenSplit = regexp.MustCompile(`[\s:,;=\[\]"'()]+`)

// scanConfigFile reads one config file (nginx/Apache/OpenSSL/sshd/
// YAML/Dockerfile) for curve/algorithm-list tokens on directive
// lines. Comment lines (#, //) are skipped.
func scanConfigFile(bs *builders, rel string, data []byte) {
	lines := strings.Split(string(data), "\n")
	for i, raw := range lines {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "//") {
			continue
		}
		if !configDirectiveRe.MatchString(line) {
			continue
		}
		// ssh-keygen -t ed25519 / -t ecdsa -b 256 in Dockerfiles/scripts.
		if strings.Contains(line, "ssh-keygen") {
			scanSSHKeygenLine(bs, rel, line, i+1)
			continue
		}
		for _, tok := range configTokenSplit.Split(line, -1) {
			tok = strings.Trim(tok, " \t\r")
			if tok == "" {
				continue
			}
			hit, ok := configTokens[strings.ToLower(tok)]
			if !ok {
				continue
			}
			b := bs.get("config", hit.algo, hit.role, rel, "config", false)
			b.add(i+1, fmt.Sprintf("config token %s", tok), 0.85)
			b.setCurve(hit.curve)
		}
	}
}

var sshKeygenTypeRe = regexp.MustCompile(`-t\s+(\w+)`)

func scanSSHKeygenLine(bs *builders, rel, line string, lineNo int) {
	m := sshKeygenTypeRe.FindStringSubmatch(line)
	if m == nil {
		return
	}
	algo, role := "", "signature"
	switch strings.ToLower(m[1]) {
	case "ed25519":
		algo = "Ed25519"
	case "ecdsa":
		algo = "ECDSA-P256" // ssh-keygen default ecdsa size is 256
		if strings.Contains(line, "384") {
			algo = "ECDSA-P384"
		} else if strings.Contains(line, "521") {
			algo = "ECDSA-P521"
		}
	case "rsa":
		algo = "UNKNOWN-rsa"
	case "dsa":
		algo = "DSA"
	default:
		return
	}
	b := bs.get("config", algo, role, rel, "ssh-keygen", false)
	b.add(lineNo, "ssh-keygen -t "+m[1], 0.85)
}

// --- SSH public keys: *.pub, authorized_keys, known_hosts ---

var sshKeyTypes = map[string]bool{
	"ssh-rsa": true, "ssh-ed25519": true, "ssh-dss": true,
	"ecdsa-sha2-nistp256": true, "ecdsa-sha2-nistp384": true,
	"ecdsa-sha2-nistp521":                true,
	"sk-ssh-ed25519@openssh.com":         true,
	"sk-ecdsa-sha2-nistp256@openssh.com": true,
	"ssh-ed448":                          true,
}

// scanSSHPublicKeyFile parses OpenSSH public-key lines. The blob is
// decoded only to read its type/size (parseOpenSSHPubBlob) and
// fingerprinted — public-key material itself is never emitted.
// authorized_keys option prefixes and known_hosts host fields (incl.
// hashed |1| entries) are skipped by scanning tokens for the key
// type. A line whose blob does not parse is UNKNOWN-ssh-key, never
// silently dropped.
func scanSSHPublicKeyFile(bs *builders, rel string, data []byte) {
	lines := strings.Split(string(data), "\n")
	for i, raw := range lines {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		// known_hosts marker lines start with @cert-authority/@revoked.
		start := 0
		if len(fields) > 0 && strings.HasPrefix(fields[0], "@") {
			start = 1
		}
		found := false
		for j := start; j+1 < len(fields); j++ {
			if !sshKeyTypes[fields[j]] {
				continue
			}
			found = true
			blob, err := base64.StdEncoding.DecodeString(fields[j+1])
			if err != nil {
				b := bs.get("ssh", "UNKNOWN-ssh-key", "signature", rel, "openssh", false)
				b.add(i+1, fmt.Sprintf("SSH public key %s (unparseable blob)", fields[j]), 0.5)
				break
			}
			algo, keySize, curve, ok := parseOpenSSHPubBlob(blob)
			if !ok || algo == "" {
				algo = "UNKNOWN-ssh-key"
			}
			if fields[j] == "ssh-ed448" {
				algo = "Ed448"
			}
			fp := sha256.Sum256(blob)
			conf := 0.95
			if algo == "UNKNOWN-ssh-key" {
				conf = 0.5
			}
			b := bs.get("ssh", algo, keyRole(algo), rel, "openssh", false)
			b.add(i+1, fmt.Sprintf("SSH public key %s fingerprint=%s", fields[j], hex.EncodeToString(fp[:])), conf)
			b.setKeySize(keySize)
			b.setCurve(curve)
			break
		}
		if !found && strings.Contains(rel, "known_hosts") && len(fields) >= 3 {
			// A known_hosts line with an unrecognised key type is
			// still a host key: fail closed, do not drop it.
			b := bs.get("ssh", "UNKNOWN-ssh-key", "signature", rel, "openssh", false)
			b.add(i+1, "SSH host key (unrecognised type)", 0.5)
		}
	}
}
