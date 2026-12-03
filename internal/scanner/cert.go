package scanner

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"strings"
)

// scanCertFile parses one certificate/key file. Evidence records the
// SHA-256 fingerprint plus subject/issuer/expiry; key material is NEVER
// included in any finding. Unparseable files are skipped silently.
func scanCertFile(bs *builders, rel string, data []byte) {
	if len(data) == 0 {
		return
	}
	// DER files have no PEM armor: try cert, then key forms.
	if !strings.Contains(string(data[:min(len(data), 64)]), "-----BEGIN") {
		if scanCertDER(bs, rel, data) {
			return
		}
	}
	rest := data
	certCount := 0
	for {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		switch block.Type {
		case "CERTIFICATE":
			cert, err := x509.ParseCertificate(block.Bytes)
			if err != nil {
				continue
			}
			certCount++
			scanCert(bs, rel, cert)
		case "PRIVATE KEY", "RSA PRIVATE KEY", "EC PRIVATE KEY":
			scanKeyBlock(bs, rel, block)
		case "PUBLIC KEY":
			scanPublicKeyBlock(bs, rel, block)
		// "ENCRYPTED PRIVATE KEY" and "OPENSSH PRIVATE KEY" cannot be
		// parsed with the stdlib alone; they are skipped, not guessed.
		default:
			continue
		}
	}
	if certCount > 1 {
		// Note the chain in the merged finding's evidence.
		for _, b := range bs.m {
			if b.file == rel && b.source == "cert" {
				b.parts = append(b.parts, fmt.Sprintf("chain of %d certificates", certCount))
			}
		}
	}
}

func scanCertDER(bs *builders, rel string, data []byte) bool {
	if cert, err := x509.ParseCertificate(data); err == nil {
		scanCert(bs, rel, cert)
		return true
	}
	if key, err := x509.ParsePKCS8PrivateKey(data); err == nil {
		scanPrivateKey(bs, rel, key, data)
		return true
	}
	if key, err := x509.ParsePKCS1PrivateKey(data); err == nil {
		scanPrivateKey(bs, rel, key, data)
		return true
	}
	if key, err := x509.ParseECPrivateKey(data); err == nil {
		scanPrivateKey(bs, rel, key, data)
		return true
	}
	return false
}

// certEvidence is the fingerprint + identity metadata for one certificate.
// No key material, ever.
func certEvidence(cert *x509.Certificate) string {
	fp := sha256.Sum256(cert.Raw)
	subj := cert.Subject.CommonName
	if subj == "" {
		subj = cert.Subject.String()
	}
	iss := cert.Issuer.CommonName
	if iss == "" {
		iss = cert.Issuer.String()
	}
	ev := fmt.Sprintf("subject=%s issuer=%s notAfter=%s fingerprint=%s",
		trunc(subj, 80), trunc(iss, 80),
		cert.NotAfter.Format("2006-01-02"), hex.EncodeToString(fp[:]))
	return ev
}

func trunc(s string, n int) string {
	if len(s) > n {
		return s[:n] + "…"
	}
	return s
}

// scanCert emits one finding per certificate, keyed on the signature
// algorithm (what proves the identity — the Dec 3 signatory result was
// about cert signature algorithms). The public-key type/size is recorded
// in KeySize/Curve. An MD5/SHA-1 signature hash additionally yields a
// hash finding: the weak hash is the point.
func scanCert(bs *builders, rel string, cert *x509.Certificate) {
	algo, keySize, curve, conf := certSig(cert)
	if algo == "" {
		return
	}
	b := bs.get("cert", algo, "signature", rel, "x509", false)
	b.add(0, certEvidence(cert), conf)
	b.setKeySize(keySize)
	b.setCurve(curve)
	// Weak signature hash is a second, distinct finding.
	switch cert.SignatureAlgorithm {
	case x509.MD5WithRSA:
		bs.get("cert", "MD5", "hash", rel, "x509", false).
			add(0, certEvidence(cert), 0.95)
	case x509.SHA1WithRSA, x509.ECDSAWithSHA1:
		bs.get("cert", "SHA-1", "hash", rel, "x509", false).
			add(0, certEvidence(cert), 0.95)
	}
}

// certSig maps a certificate to (algorithm, key size, curve, confidence).
func certSig(cert *x509.Certificate) (string, int, string, float64) {
	switch cert.SignatureAlgorithm {
	case x509.SHA256WithRSA, x509.SHA384WithRSA, x509.SHA512WithRSA,
		x509.SHA256WithRSAPSS, x509.SHA384WithRSAPSS, x509.SHA512WithRSAPSS,
		x509.SHA1WithRSA, x509.MD5WithRSA:
		if pub, ok := cert.PublicKey.(*rsa.PublicKey); ok {
			if algo := rsaID(pub.N.BitLen()); algo != "" {
				return algo, pub.N.BitLen(), "", 0.95
			}
			return "UNKNOWN-rsa", 0, "", 0.5
		}
		return "RSA-2048", 0, "", 0.6
	case x509.ECDSAWithSHA1, x509.ECDSAWithSHA256:
		return ecdsaCert(cert, "ECDSA-P256")
	case x509.ECDSAWithSHA384:
		return ecdsaCert(cert, "ECDSA-P384")
	case x509.ECDSAWithSHA512:
		return ecdsaCert(cert, "ECDSA-P521")
	case x509.PureEd25519:
		return "Ed25519", 0, "", 0.95
	}
	// Unknown signature algorithm: fall back to the public key type.
	return pubKeyAlg(cert.PublicKey)
}

func ecdsaCert(cert *x509.Certificate, def string) (string, int, string, float64) {
	if pub, ok := cert.PublicKey.(*ecdsa.PublicKey); ok {
		switch pub.Curve.Params().BitSize {
		case 256:
			return "ECDSA-P256", 0, "P-256", 0.95
		case 384:
			return "ECDSA-P384", 0, "P-384", 0.95
		case 521:
			return "ECDSA-P521", 0, "P-521", 0.95
		}
		return "UNKNOWN-ecdsa", 0, "", 0.5
	}
	return def, 0, "", 0.6
}

// pubKeyAlg maps a public key to its algorithm (fallback path).
func pubKeyAlg(pub crypto.PublicKey) (string, int, string, float64) {
	switch k := pub.(type) {
	case *rsa.PublicKey:
		if algo := rsaID(k.N.BitLen()); algo != "" {
			return algo, k.N.BitLen(), "", 0.95
		}
		return "UNKNOWN-rsa", 0, "", 0.5
	case *ecdsa.PublicKey:
		switch k.Curve.Params().BitSize {
		case 256:
			return "ECDSA-P256", 0, "P-256", 0.95
		case 384:
			return "ECDSA-P384", 0, "P-384", 0.95
		case 521:
			return "ECDSA-P521", 0, "P-521", 0.95
		}
		return "UNKNOWN-ecdsa", 0, "", 0.5
	case ed25519.PublicKey:
		return "Ed25519", 0, "", 0.95
	}
	return "", 0, "", 0
}

// scanKeyBlock parses a PEM private/public key block.
func scanKeyBlock(bs *builders, rel string, block *pem.Block) {
	switch block.Type {
	case "PRIVATE KEY":
		key, err := x509.ParsePKCS8PrivateKey(block.Bytes)
		if err != nil {
			return
		}
		scanPrivateKey(bs, rel, key, block.Bytes)
	case "RSA PRIVATE KEY":
		key, err := x509.ParsePKCS1PrivateKey(block.Bytes)
		if err != nil {
			return
		}
		scanPrivateKey(bs, rel, key, block.Bytes)
	case "EC PRIVATE KEY":
		key, err := x509.ParseECPrivateKey(block.Bytes)
		if err != nil {
			return
		}
		scanPrivateKey(bs, rel, key, block.Bytes)
	}
}

func scanPublicKeyBlock(bs *builders, rel string, block *pem.Block) {
	pub, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return
	}
	algo, keySize, curve, conf := pubKeyAlg(pub)
	if algo == "" {
		return
	}
	fp := sha256.Sum256(block.Bytes)
	b := bs.get("cert", algo, keyRole(algo), rel, "x509", false)
	b.add(0, fmt.Sprintf("public key fingerprint=%s", hex.EncodeToString(fp[:])), conf)
	b.setKeySize(keySize)
	b.setCurve(curve)
}

// scanPrivateKey emits one finding for a parsed private key. Evidence is
// the SHA-256 fingerprint of the DER bytes only — never key material.
func scanPrivateKey(bs *builders, rel string, key crypto.PrivateKey, der []byte) {
	algo, keySize, curve, conf := privKeyAlg(key)
	if algo == "" {
		return
	}
	fp := sha256.Sum256(der)
	b := bs.get("cert", algo, keyRole(algo), rel, "x509", false)
	b.add(0, fmt.Sprintf("private key fingerprint=%s", hex.EncodeToString(fp[:])), conf)
	b.setKeySize(keySize)
	b.setCurve(curve)
}

// keyRole is the role convention for key files: Ed25519/ECDSA keys only
// sign; RSA/DH/X25519 keys are key-establishment material.
func keyRole(algo string) string {
	switch algo {
	case "Ed25519", "ECDSA-P256", "ECDSA-P384", "ECDSA-P521":
		return "signature"
	}
	return "key-establishment"
}

// privKeyAlg maps a parsed private key to its algorithm.
func privKeyAlg(key crypto.PrivateKey) (string, int, string, float64) {
	switch k := key.(type) {
	case *rsa.PrivateKey:
		if algo := rsaID(k.N.BitLen()); algo != "" {
			return algo, k.N.BitLen(), "", 0.95
		}
		return "UNKNOWN-rsa", 0, "", 0.5
	case *ecdsa.PrivateKey:
		switch k.Curve.Params().BitSize {
		case 256:
			return "ECDSA-P256", 0, "P-256", 0.95
		case 384:
			return "ECDSA-P384", 0, "P-384", 0.95
		case 521:
			return "ECDSA-P521", 0, "P-521", 0.95
		}
		return "UNKNOWN-ecdsa", 0, "", 0.5
	case ed25519.PrivateKey:
		return "Ed25519", 0, "", 0.95
	}
	// crypto/ecdh keys are not produced by the stdlib x509 key parsers,
	// so anything unrecognized here is genuinely unknown.
	return "", 0, "", 0
}
