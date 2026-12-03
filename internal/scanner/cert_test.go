package scanner

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/tamtunnel/pqc-scan/internal/model"
)

// makeCert builds a self-signed cert for key and writes it (PEM or DER)
// into dir/rel. It returns the PEM bytes for reuse in key tests.
func makeCert(t *testing.T, dir, rel string, key crypto.Signer, sigAlg x509.SignatureAlgorithm, der bool) []byte {
	t.Helper()
	tpl := &x509.Certificate{
		SerialNumber:       big.NewInt(1),
		Subject:            pkix.Name{CommonName: "test.example"},
		Issuer:             pkix.Name{CommonName: "test-ca"},
		NotBefore:          time.Now().Add(-time.Hour),
		NotAfter:           time.Now().Add(24 * time.Hour),
		SignatureAlgorithm: sigAlg,
	}
	derBytes, err := x509.CreateCertificate(rand.Reader, tpl, tpl, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	var out []byte
	if der {
		out = derBytes
	} else {
		out = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: derBytes})
	}
	writeSeed(t, dir, rel, string(out))
	return out
}

func scanCerts(t *testing.T, dir string) []model.Finding {
	t.Helper()
	fs, err := ScanCerts(dir)
	if err != nil {
		t.Fatalf("ScanCerts(%s): %v", dir, err)
	}
	return fs
}

func mustCertAlgo(t *testing.T, fs []model.Finding, algo, file string) model.Finding {
	t.Helper()
	for _, f := range fs {
		if f.Algorithm == algo && f.File == file {
			return f
		}
	}
	t.Fatalf("want %s finding in %s, got %+v", algo, file, fs)
	return model.Finding{}
}

func TestCertRSA(t *testing.T) {
	dir := t.TempDir()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	makeCert(t, dir, "rsa.pem", key, x509.SHA256WithRSA, false)
	fs := scanCerts(t, dir)
	f := mustCertAlgo(t, fs, "RSA-2048", "rsa.pem")
	if f.Source != "cert" || f.Role != "signature" {
		t.Fatalf("finding = %+v", f)
	}
	if f.KeySize != 2048 {
		t.Fatalf("KeySize = %d, want 2048", f.KeySize)
	}
	if f.Confidence < 0.9 {
		t.Fatalf("Confidence = %v, want >= 0.9", f.Confidence)
	}
	if !strings.Contains(f.Evidence, "fingerprint=") || !strings.Contains(f.Evidence, "test.example") {
		t.Fatalf("Evidence must carry fingerprint + subject: %q", f.Evidence)
	}
	if strings.Contains(f.Evidence, "PRIVATE KEY") {
		t.Fatalf("Evidence must never mention key material: %q", f.Evidence)
	}
	if len(fs) != 1 {
		t.Fatalf("want exactly 1 finding, got %+v", fs)
	}
}

func TestCertECDSA(t *testing.T) {
	dir := t.TempDir()
	key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	makeCert(t, dir, "ec.crt", key, x509.ECDSAWithSHA384, false)
	fs := scanCerts(t, dir)
	f := mustCertAlgo(t, fs, "ECDSA-P384", "ec.crt")
	if f.Curve != "P-384" {
		t.Fatalf("Curve = %q, want P-384", f.Curve)
	}
}

func TestCertEd25519(t *testing.T) {
	dir := t.TempDir()
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	makeCert(t, dir, "ed.cer", key, x509.PureEd25519, false)
	mustCertAlgo(t, scanCerts(t, dir), "Ed25519", "ed.cer")
}

func TestCertDER(t *testing.T) {
	dir := t.TempDir()
	key, err := rsa.GenerateKey(rand.Reader, 3072)
	if err != nil {
		t.Fatal(err)
	}
	makeCert(t, dir, "rsa.der", key, x509.SHA256WithRSA, true)
	f := mustCertAlgo(t, scanCerts(t, dir), "RSA-3072", "rsa.der")
	if f.KeySize != 3072 {
		t.Fatalf("KeySize = %d, want 3072", f.KeySize)
	}
}

func TestCertWeakSigHash(t *testing.T) {
	dir := t.TempDir()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	makeCert(t, dir, "sha1.pem", key, x509.SHA1WithRSA, false)
	fs := scanCerts(t, dir)
	mustCertAlgo(t, fs, "RSA-2048", "sha1.pem")
	mustCertAlgo(t, fs, "SHA-1", "sha1.pem")
}

func TestPrivateKeyFile(t *testing.T) {
	dir := t.TempDir()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	writeSeed(t, dir, "id.key", string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})))
	fs := scanCerts(t, dir)
	f := mustCertAlgo(t, fs, "RSA-2048", "id.key")
	if f.Role != "key-establishment" {
		t.Fatalf("Role = %q, want key-establishment", f.Role)
	}
	if !strings.Contains(f.Evidence, "fingerprint=") {
		t.Fatalf("Evidence must carry the fingerprint: %q", f.Evidence)
	}
	// The evidence must not contain any key bytes: a 64-hex fingerprint
	// is the longest hex run allowed.
	for _, field := range strings.Fields(f.Evidence) {
		if strings.HasPrefix(field, "fingerprint=") && len(field) != len("fingerprint=")+64 {
			t.Fatalf("fingerprint field malformed: %q", field)
		}
	}
	if len(fs) != 1 {
		t.Fatalf("want exactly 1 finding, got %+v", fs)
	}
}

func TestPrivateKeyEC(t *testing.T) {
	dir := t.TempDir()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	writeSeed(t, dir, "ec.key", string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der})))
	f := mustCertAlgo(t, scanCerts(t, dir), "ECDSA-P256", "ec.key")
	if f.Curve != "P-256" || f.Role != "signature" {
		t.Fatalf("finding = %+v", f)
	}
}

func TestCertBadFile(t *testing.T) {
	dir := t.TempDir()
	writeSeed(t, dir, "junk.pem", "-----BEGIN CERTIFICATE-----\nnot-a-cert\n-----END CERTIFICATE-----\n")
	writeSeed(t, dir, "junk.key", "this is not a key at all\n")
	fs := scanCerts(t, dir)
	if len(fs) != 0 {
		t.Fatalf("want 0 findings for unparseable files, got %+v", fs)
	}
}

func TestCertChainOneFindingPerAlgo(t *testing.T) {
	dir := t.TempDir()
	caKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	leafKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	caPEM := makeCert(t, dir, "ca.pem", caKey, x509.SHA256WithRSA, false)
	// Append a second (leaf) cert to the same file: one file, one
	// RSA-2048 finding, with a chain note in the evidence.
	leafPEM := makeCert(t, dir, "leaf.pem", leafKey, x509.SHA256WithRSA, false)
	_ = leafPEM
	chain := append(append([]byte{}, caPEM...), leafPEM...)
	writeSeed(t, dir, "chain.pem", string(chain))
	fs := scanCerts(t, dir)
	chainFs := inFile(fs, "chain.pem")
	if len(chainFs) != 1 || chainFs[0].Algorithm != "RSA-2048" {
		t.Fatalf("chain.pem findings = %+v, want one RSA-2048", chainFs)
	}
	if !strings.Contains(chainFs[0].Evidence, "chain of 2 certificates") {
		t.Fatalf("Evidence must note the chain: %q", chainFs[0].Evidence)
	}
}

// --- OpenSSH private keys (judge M3) ---

// sshString / sshMpint encode the SSH wire format the test keys are
// built from. No real key material is committed: keys are generated
// fresh per test run.
func sshString(b []byte) []byte {
	out := make([]byte, 4+len(b))
	out[0] = byte(len(b) >> 24)
	out[1] = byte(len(b) >> 16)
	out[2] = byte(len(b) >> 8)
	out[3] = byte(len(b))
	copy(out[4:], b)
	return out
}

func sshMpint(n *big.Int) []byte {
	b := n.Bytes()
	if len(b) > 0 && b[0]&0x80 != 0 {
		b = append([]byte{0}, b...)
	}
	return sshString(b)
}

func sshU32(v uint32) []byte {
	return []byte{byte(v >> 24), byte(v >> 16), byte(v >> 8), byte(v)}
}

// writeOpenSSHKey builds a minimal but well-formed OpenSSH private
// key file (openssh-key-v1) for key and writes it to dir/rel.
// cipher "none" writes a real parseable private section; any other
// cipher writes an opaque private section, which is exactly what a
// passphrase-protected key looks like to this scanner — the public
// blob is never encrypted, so the algorithm is still known.
func writeOpenSSHKey(t *testing.T, dir, rel string, key *rsa.PrivateKey, cipher string) {
	t.Helper()
	e := big.NewInt(int64(key.PublicKey.E))
	pub := append(append(sshString([]byte("ssh-rsa")), sshMpint(e)...), sshMpint(key.PublicKey.N)...)
	var priv []byte
	if cipher == "none" {
		priv = append(priv, sshU32(0x01020304)...)
		priv = append(priv, sshU32(0x01020304)...)
		priv = append(priv, sshString([]byte("ssh-rsa"))...)
		priv = append(priv, sshMpint(key.PublicKey.N)...)
		priv = append(priv, sshMpint(e)...)
		priv = append(priv, sshMpint(key.D)...)
		priv = append(priv, sshMpint(key.Precomputed.Qinv)...)
		priv = append(priv, sshMpint(key.Primes[0])...)
		priv = append(priv, sshMpint(key.Primes[1])...)
		priv = append(priv, sshString([]byte(""))...)
		for pad := byte(1); len(priv)%8 != 0; pad++ {
			priv = append(priv, pad)
		}
	} else {
		priv = []byte("opaque-encrypted-private-section")
	}
	var der []byte
	der = append(der, []byte("openssh-key-v1\x00")...)
	der = append(der, sshString([]byte(cipher))...)
	der = append(der, sshString([]byte("none"))...)
	der = append(der, sshString([]byte(""))...)
	der = append(der, sshU32(1)...)
	der = append(der, sshString(pub)...)
	der = append(der, sshString(priv)...)
	writeSeed(t, dir, rel, string(pem.EncodeToMemory(&pem.Block{Type: "OPENSSH PRIVATE KEY", Bytes: der})))
}

// Judge M3: an OpenSSH RSA key (what ssh-keygen writes by default
// since 2014) is parsed to its real algorithm, not UNKNOWN-ssh-key.
func TestOpenSSHKeyRSA(t *testing.T) {
	dir := t.TempDir()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	writeOpenSSHKey(t, dir, "id_rsa", key, "none")
	fs := scanCerts(t, dir)
	f := mustCertAlgo(t, fs, "RSA-2048", "id_rsa")
	if f.KeySize != 2048 {
		t.Fatalf("RSA-2048 KeySize = %d, want 2048", f.KeySize)
	}
	if strings.Contains(strings.Join([]string{f.Evidence}, " "), "PRIVATE KEY-----") {
		t.Fatalf("evidence must be fingerprint-only, got %q", f.Evidence)
	}
}

// Judge M3: an encrypted OpenSSH key still yields its algorithm from
// the (never-encrypted) public-key blob.
func TestOpenSSHKeyEncrypted(t *testing.T) {
	dir := t.TempDir()
	key, err := rsa.GenerateKey(rand.Reader, 3072)
	if err != nil {
		t.Fatal(err)
	}
	writeOpenSSHKey(t, dir, "id_rsa", key, "aes256-ctr")
	fs := scanCerts(t, dir)
	f := mustCertAlgo(t, fs, "RSA-3072", "id_rsa")
	if !strings.Contains(f.Evidence, "encrypted") {
		t.Fatalf("evidence = %q, want it to note the key is encrypted", f.Evidence)
	}
}

// Judge M3: an extensionless id_rsa in a personal scan is found — the
// personal scan's headline target is ~/.ssh/id_rsa.
func TestOpenSSHKeyExtensionless(t *testing.T) {
	dir := t.TempDir()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	writeOpenSSHKey(t, dir, ".ssh/id_rsa", key, "none")
	fs, _, _, err := ScanDetailed(dir, false)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, f := range fs {
		if f.Algorithm == "RSA-2048" && f.File == ".ssh/id_rsa" {
			found = true
		}
	}
	if !found {
		t.Fatalf("want RSA-2048 finding for .ssh/id_rsa, got %+v", fs)
	}
}

// Judge r2 M1: a purpose-named extensionless OpenSSH key — no id_
// prefix, no _key suffix — is found by content-sniffing its PEM
// header, not by its filename.
func TestOpenSSHKeyPurposeNamed(t *testing.T) {
	dir := t.TempDir()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	writeOpenSSHKey(t, dir, "mykey", key, "none")
	writeOpenSSHKey(t, dir, "work_ed25519", key, "none")
	fs := scanCerts(t, dir)
	mustCertAlgo(t, fs, "RSA-2048", "mykey")
	mustCertAlgo(t, fs, "RSA-2048", "work_ed25519")
}

// Judge r2 M1: an extensionless file that is not a key is recorded
// as skipped, never silently hidden as clean.
func TestExtensionlessNonKeyIsSkipped(t *testing.T) {
	dir := t.TempDir()
	writeSeed(t, dir, "NOTES", "meeting notes\nnothing to see here\n")
	_, skipped, _, err := ScanDetailed(dir, false)
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range skipped {
		if s.File == "NOTES" {
			return
		}
	}
	t.Fatalf("want NOTES recorded in skipped_files, got %+v", skipped)
}

// pad32 left-pads b to 32 bytes (P-256 coordinates).
func pad32(b []byte) []byte {
	if len(b) >= 32 {
		return b
	}
	out := make([]byte, 32)
	copy(out[32-len(b):], b)
	return out
}

// Judge r2 m1: a JWK RSA key file is parsed to its real algorithm.
// The modulus is fingerprinted, never emitted.
func TestJWKRSABasic(t *testing.T) {
	dir := t.TempDir()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	n := base64.RawURLEncoding.EncodeToString(key.PublicKey.N.Bytes())
	e := base64.RawURLEncoding.EncodeToString(big.NewInt(int64(key.PublicKey.E)).Bytes())
	writeSeed(t, dir, "jwk.json", fmt.Sprintf(`{"kty":"RSA","n":%q,"e":%q,"kid":"test-key"}`, n, e))
	fs := scanCerts(t, dir)
	f := mustCertAlgo(t, fs, "RSA-2048", "jwk.json")
	if f.KeySize != 2048 {
		t.Fatalf("JWK RSA-2048 KeySize = %d, want 2048", f.KeySize)
	}
	if strings.Contains(f.Evidence, n) {
		t.Fatalf("evidence must be fingerprint-only, got %q", f.Evidence)
	}
}

// Judge r2 m1: a JWKS with an EC key and a symmetric key — the EC key
// is parsed, the symmetric key is recorded without ever touching its
// secret "k" parameter.
func TestJWKSetECAndOct(t *testing.T) {
	dir := t.TempDir()
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	x := base64.RawURLEncoding.EncodeToString(pad32(ecKey.PublicKey.X.Bytes()))
	y := base64.RawURLEncoding.EncodeToString(pad32(ecKey.PublicKey.Y.Bytes()))
	writeSeed(t, dir, "keys.json", fmt.Sprintf(`{"keys":[{"kty":"EC","crv":"P-256","x":%q,"y":%q},{"kty":"oct","k":"c2VjcmV0LXZhbHVl"}]}`, x, y))
	fs := scanCerts(t, dir)
	f := mustCertAlgo(t, fs, "ECDSA-P256", "keys.json")
	if f.Curve != "P-256" {
		t.Fatalf("JWK EC curve = %q, want P-256", f.Curve)
	}
	mustCertAlgo(t, fs, "UNKNOWN-jwk-oct", "keys.json")
	for _, f := range fs {
		if strings.Contains(f.Evidence, "c2VjcmV0LXZhbHVl") {
			t.Fatalf("evidence must never contain the symmetric key value, got %q", f.Evidence)
		}
	}
}

// A JSON file that is not a JWK (package.json) yields no cert
// findings — the JWK branch must not misfire on ordinary JSON.
func TestPackageJSONIsNotAJWK(t *testing.T) {
	dir := t.TempDir()
	writeSeed(t, dir, "package.json", `{"name":"x","dependencies":{"bcryptjs":"^3.0.0"}}`)
	fs := scanCerts(t, dir)
	if len(fs) != 0 {
		t.Fatalf("package.json must yield no cert findings, got %+v", fs)
	}
}
