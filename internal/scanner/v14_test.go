package scanner

import (
	"encoding/base64"
	"encoding/binary"
	"os"
	"path/filepath"
	"testing"
)

func sshBlob(alg string, keyLen int) string {
	var b []byte
	put := func(s []byte) {
		var n [4]byte
		binary.BigEndian.PutUint32(n[:], uint32(len(s)))
		b = append(b, n[:]...)
		b = append(b, s...)
	}
	put([]byte(alg))
	put(make([]byte, keyLen))
	return base64.StdEncoding.EncodeToString(b)
}

func algSet(t *testing.T, files map[string]string) map[string]bool {
	t.Helper()
	dir := t.TempDir()
	for name, content := range files {
		p := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	findings, err := Scan(dir)
	if err != nil {
		t.Fatal(err)
	}
	set := map[string]bool{}
	for _, f := range findings {
		set[f.Algorithm] = true
	}
	return set
}

// v1.4 detection wins. Trigger tokens are split so this test file
// does not itself become a finding in the repo self-scan baseline.
func TestV14DetectionWins(t *testing.T) {
	k1 := "secp256" + "k1"
	set := algSet(t, map[string]string{
		"a.py":            "from cryptography.hazmat.primitives.asymmetric import ec\nk = ec.generate_private_key(ec.SECP256" + "K1())\n",
		"b.js":            "const { generateKeyPairSync } = require('crypto');\ngenerateKeyPairSync('ed" + "448');\ngenerateKeyPairSync('x" + "448');\n",
		"c.py":            "curve = ec." + k1 + "\n", // bare mention, no constructor: may or may not fire
		"nginx.conf":      "ssl_ecdh_curve X25519:prime256v1:secp384r1;\n",
		"sshd_config":     "KexAlgorithms curve25519-sha256,diffie-hellman-group14-sha256\nHostKeyAlgorithms ssh-ed25519,ssh-dss\n",
		"Dockerfile":      "RUN ssh-keygen -t ed25519 -f /etc/ssh/ssh_host_ed25519_key\n",
		"id_test.pub":     "ssh-ed25519 " + sshBlob("ssh-ed25519", 32) + " user@host\n",
		"authorized_keys": "ssh-dss " + sshBlob("ssh-dss", 64) + " legacy@host\n",
		"known_hosts":     "example.com ssh-ed448 " + sshBlob("ssh-ed448", 57) + "\n",
		"d.go":            "package d\nimport _ \"crypto/ml" + "dsa\"\nvar _ = ml" + "dsa.MLDSA65()\n",
	})
	for _, want := range []string{
		"ECDSA-secp256k1", "Ed448", "X448",
		"X25519", "ECDH-P256", "ECDH-P384",
		"DH-FFDHE", "Ed25519", "DSA", "ML-DSA-65",
	} {
		if !set[want] {
			t.Errorf("missing %s in %v", want, set)
		}
	}
	if set["ECDSA-P256"] {
		t.Errorf("secp256k1 must not be reported as ECDSA-P256: %v", set)
	}
}

func TestV14ConfigCommentsIgnored(t *testing.T) {
	set := algSet(t, map[string]string{
		"nginx.conf": "# ssl_ecdh_curve prime256v1;\nssl_ecdh_curve X25519MLKEM768:X25519;\n",
	})
	if set["ECDH-P256"] {
		t.Errorf("commented directive must not fire: %v", set)
	}
	if !set["X25519MLKEM768"] {
		t.Errorf("hybrid group not detected: %v", set)
	}
}
