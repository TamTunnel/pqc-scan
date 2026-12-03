package probe

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// --- classifier (pure function, no network) ---

func TestClassify(t *testing.T) {
	cases := []struct {
		name        string
		first, only uint16
		version     uint16
		want        string
	}{
		{"hybrid negotiated when both offered", uint16(tls.X25519MLKEM768), uint16(tls.X25519MLKEM768), tls.VersionTLS13, "hybrid"},
		{"hybrid-only succeeds but both-offered picks classical", uint16(tls.X25519), uint16(tls.X25519MLKEM768), tls.VersionTLS13, "downgrade"},
		{"classical in both offerings", uint16(tls.X25519), uint16(tls.X25519), tls.VersionTLS13, "classical"},
		{"hybrid-only failed, classical in first", uint16(tls.X25519), 0, tls.VersionTLS13, "downgrade-candidate"},
		{"hybrid in first, hybrid-only failed", uint16(tls.X25519MLKEM768), 0, tls.VersionTLS13, "hybrid"},
		{"TLS 1.2 wins over group", uint16(tls.X25519), uint16(tls.X25519), tls.VersionTLS12, "tls12"},
		{"TLS 1.2 with hybrid group offered is still tls12", uint16(tls.X25519MLKEM768), uint16(tls.X25519MLKEM768), tls.VersionTLS12, "tls12"},
		{"no hybrid-first handshake", 0, 0, tls.VersionTLS13, "error"},
		{"no hybrid-first handshake, unknown version", 0, 0, 0, "error"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := Classify(tc.first, tc.only, tc.version); got != tc.want {
				t.Errorf("Classify(%v, %v, %v) = %q, want %q", tc.first, tc.only, tc.version, got, tc.want)
			}
		})
	}
}

// --- live probe against local TLS servers (localhost only) ---

// testCerts generates a CA plus a leaf for localhost/127.0.0.1 and points
// Go's system-root loader at the CA via SSL_CERT_FILE, so Probe's full
// verification succeeds against the local server.
func testCerts(t *testing.T) tls.Certificate {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caTpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "pqc-scan-test-ca"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		KeyUsage:              x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTpl, caTpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}
	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	leafTpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "localhost"},
		DNSNames:     []string{"localhost"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTpl, caCert, &leafKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caPath := filepath.Join(t.TempDir(), "ca.pem")
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})
	if err := os.WriteFile(caPath, caPEM, 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("SSL_CERT_FILE", caPath)
	return tls.Certificate{Certificate: [][]byte{leafDER}, PrivateKey: leafKey}
}

// startTestServer starts a TLS server on 127.0.0.1:0 with the given
// config and returns its address. The handshake runs in Accept.
func startTestServer(t *testing.T, cfg *tls.Config) string {
	t.Helper()
	ln, err := tls.Listen("tcp", "127.0.0.1:0", cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			// tls.Listener.Accept does NOT handshake — the handshake
			// happens lazily on first Read/Write — so run it here
			// and keep the connection open until the client is done.
			go func(c net.Conn) {
				defer c.Close()
				if tc, ok := c.(*tls.Conn); ok {
					_ = tc.Handshake()
				}
			}(c)
		}
	}()
	return ln.Addr().String()
}

// serverConfig builds a test server config. CurvePreferences is built
// with append so the curve-list element type never has to be named (it
// requires go1.25 in this module, whose go line is 1.24).
func serverConfig(leaf tls.Certificate, curves []uint16, maxVersion uint16) *tls.Config {
	cfg := &tls.Config{Certificates: []tls.Certificate{leaf}}
	for _, c := range curves {
		switch c {
		case uint16(tls.X25519MLKEM768):
			cfg.CurvePreferences = append(cfg.CurvePreferences, tls.X25519MLKEM768)
		case uint16(tls.X25519):
			cfg.CurvePreferences = append(cfg.CurvePreferences, tls.X25519)
		}
	}
	if maxVersion != 0 {
		cfg.MaxVersion = maxVersion
	}
	return cfg
}

func TestProbeLocalServers(t *testing.T) {
	leaf := testCerts(t)
	hybrid := uint16(tls.X25519MLKEM768)
	classical := uint16(tls.X25519)

	t.Run("hybrid server", func(t *testing.T) {
		addr := startTestServer(t, serverConfig(leaf, []uint16{hybrid, classical}, 0))
		res, err := Probe(addr)
		if err != nil {
			t.Fatalf("Probe(hybrid server) error: %v", err)
		}
		if res.Classification != "hybrid" {
			t.Errorf("Classification = %q, want hybrid (first=%q only=%q)", res.Classification, res.HybridFirstGroup, res.HybridOnlyGroup)
		}
		if res.HybridFirstGroup != "X25519MLKEM768" {
			t.Errorf("HybridFirstGroup = %q, want X25519MLKEM768", res.HybridFirstGroup)
		}
		if res.HybridOnlyGroup != "X25519MLKEM768" {
			t.Errorf("HybridOnlyGroup = %q, want X25519MLKEM768", res.HybridOnlyGroup)
		}
		if res.TLSVersion != "1.3" {
			t.Errorf("TLSVersion = %q, want 1.3", res.TLSVersion)
		}
		if res.CertSigAlg != "ECDSA-SHA256" {
			t.Errorf("CertSigAlg = %q, want ECDSA-SHA256", res.CertSigAlg)
		}
		if res.HandshakeBytes <= 0 {
			t.Errorf("HandshakeBytes = %d, want > 0", res.HandshakeBytes)
		}
	})

	// NOTE: there is deliberately no live "downgrade" server subtest.
	// A downgrade server must prefer classical when both groups are
	// offered yet accept hybrid when offered alone — but Go's stdlib
	// server cannot be configured to do that: its TLS 1.3 selection
	// sorts post-quantum groups first regardless of CurvePreferences
	// order ("First, if a post-quantum key exchange is available, use
	// one", handshake_server_tls13.go). The subtest below pins that
	// behaviour; downgrade classification itself is covered by the
	// pure-function TestClassify table with synthetic CurveIDs, which
	// is the coverage the task prescribes when live negotiation cannot
	// be forced.
	t.Run("stdlib server prefers PQ even when configured classical-first", func(t *testing.T) {
		addr := startTestServer(t, serverConfig(leaf, []uint16{classical, hybrid}, 0))
		res, err := Probe(addr)
		if err != nil {
			t.Fatalf("Probe error: %v", err)
		}
		if res.Classification != "hybrid" {
			t.Errorf("Classification = %q, want hybrid: Go's server sorts PQ first, so a live downgrade cannot be forced with crypto/tls (first=%q only=%q)", res.Classification, res.HybridFirstGroup, res.HybridOnlyGroup)
		}
	})

	t.Run("classical-only server", func(t *testing.T) {
		addr := startTestServer(t, serverConfig(leaf, []uint16{classical}, 0))
		res, err := Probe(addr)
		if err != nil {
			t.Fatalf("Probe(classical server) returned error: %v (want nil error with downgrade-candidate classification)", err)
		}
		// "downgrade-candidate", not "classical": the hybrid-only
		// handshake failed, and that failure cannot distinguish
		// "server has no hybrid support" from "server rejects a
		// hybrid-only offer" — the same failure is observed against
		// real hosts that do support hybrid (2026-12-03). The
		// candidate label is the honest one.
		if res.Classification != "downgrade-candidate" {
			t.Errorf("Classification = %q, want downgrade-candidate (first=%q only=%q err=%q)", res.Classification, res.HybridFirstGroup, res.HybridOnlyGroup, res.Error)
		}
		if res.HybridFirstGroup != "X25519" {
			t.Errorf("HybridFirstGroup = %q, want X25519", res.HybridFirstGroup)
		}
		if res.Error == "" {
			t.Error("Error is empty, want a note that the hybrid-only handshake failed")
		}
	})

	t.Run("TLS 1.2 server", func(t *testing.T) {
		cfg := serverConfig(leaf, []uint16{classical}, tls.VersionTLS12)
		cfg.MinVersion = tls.VersionTLS12
		addr := startTestServer(t, cfg)
		res, err := Probe(addr)
		if err != nil {
			t.Fatalf("Probe(TLS 1.2 server) error: %v", err)
		}
		if res.Classification != "tls12" {
			t.Errorf("Classification = %q, want tls12 (version=%q)", res.Classification, res.TLSVersion)
		}
		if res.TLSVersion != "1.2" {
			t.Errorf("TLSVersion = %q, want 1.2", res.TLSVersion)
		}
	})
}

func TestProbeUnreachable(t *testing.T) {
	for _, host := range []string{"localhost:1", "127.0.0.1:1"} {
		res, err := Probe(host)
		if err == nil {
			t.Errorf("Probe(%q) returned nil error, want an error", host)
		}
		if res.Classification != "error" {
			t.Errorf("Probe(%q) Classification = %q, want error", host, res.Classification)
		}
		if res.Error == "" {
			t.Errorf("Probe(%q) Error is empty", host)
		}
	}
}
