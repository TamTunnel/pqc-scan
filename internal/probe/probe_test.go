package probe

import (
	"bufio"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

var (
	testCACert *x509.Certificate
	testCAKey  *ecdsa.PrivateKey
)

// TestMain generates one test CA for the whole package and points Go's
// system-root loader at it via SSL_CERT_FILE. crypto/x509 caches the
// system roots ONCE per process (the same class of per-process stdlib
// cache as http.ProxyFromEnvironment's proxy function, which the M4
// test documents), so every test leaf must chain to this one CA: a
// per-test CA would verify in the first test that loads the roots and
// fail with "unknown authority" in every later test.
func TestMain(m *testing.M) {
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		panic(err)
	}
	caTpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "pqc-scan-test-ca"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		IsCA:                  true,
		KeyUsage:              x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTpl, caTpl, &caKey.PublicKey, caKey)
	if err != nil {
		panic(err)
	}
	testCACert, err = x509.ParseCertificate(caDER)
	if err != nil {
		panic(err)
	}
	testCAKey = caKey
	dir, err := os.MkdirTemp("", "pqc-scan-probe-test-ca")
	if err != nil {
		panic(err)
	}
	caPath := filepath.Join(dir, "ca.pem")
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})
	if err := os.WriteFile(caPath, caPEM, 0600); err != nil {
		panic(err)
	}
	if err := os.Setenv("SSL_CERT_FILE", caPath); err != nil {
		panic(err)
	}
	os.Exit(m.Run())
}

// --- proxy-first dial (M4) ---
//
// ORDERING CONSTRAINT — read before moving this test: http.ProxyFromEnvironment
// caches its proxy function ONCE per process (sync.Once in net/http,
// Go 1.26). The first Probe call in the test process freezes whichever
// proxy the environment names at that moment; later t.Setenv calls do
// not change it. This test therefore MUST run before any other test in
// this package that calls Probe, and it must not switch proxies by
// changing the environment mid-test. Instead it uses one proxy whose
// behaviour is flipped (splice vs refuse) while the URL stays the same,
// so the cached lookup is irrelevant. If this test ever starts failing
// with "proxy dial failed: unexpected EOF" after a reorder, check that
// it is still the first Probe caller in the package.

// startControllableProxy starts a minimal HTTP CONNECT proxy on
// 127.0.0.1:0 that records every CONNECT target. While refuse is false
// it answers 200 and splices the connection to targetAddr (ignoring
// the requested target — a test double); while refuse is true it
// answers 403 and closes. It returns the proxy address, a function
// returning the CONNECT targets seen so far, and a function flipping
// refuse.
func startControllableProxy(t *testing.T, targetAddr string) (string, func() []string, func(bool)) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	var mu sync.Mutex
	var targets []string
	var refuse atomic.Bool
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				br := bufio.NewReader(c)
				line, err := br.ReadString('\n')
				if err != nil {
					return
				}
				parts := strings.Fields(line)
				if len(parts) < 2 || parts[0] != "CONNECT" {
					return
				}
				mu.Lock()
				targets = append(targets, parts[1])
				mu.Unlock()
				// Consume headers until the blank line.
				for {
					h, err := br.ReadString('\n')
					if err != nil || h == "\r\n" || h == "\n" {
						break
					}
				}
				if refuse.Load() {
					fmt.Fprint(c, "HTTP/1.1 403 Forbidden\r\n\r\n")
					return
				}
				fmt.Fprint(c, "HTTP/1.1 200 OK\r\n\r\n")
				up, err := net.Dial("tcp", targetAddr)
				if err != nil {
					return
				}
				defer up.Close()
				done := make(chan struct{}, 2)
				go func() { io.Copy(up, br); done <- struct{}{} }()
				go func() { io.Copy(c, up); done <- struct{}{} }()
				<-done
				up.Close()
				c.Close()
				<-done
			}(c)
		}
	}()
	return ln.Addr().String(), func() []string {
		mu.Lock()
		defer mu.Unlock()
		return append([]string(nil), targets...)
	}, refuse.Store
}

// TestProbeProxyFirst pins the M4 fix (REVIEW-v0.1): when HTTPS_PROXY
// applies, the probe dials through the proxy FIRST — the environment's
// egress path — instead of dialling direct. A direct dial of probe.test
// cannot succeed (the name does not resolve and no listener exists),
// so a successful probe plus one CONNECT record per handshake proves
// proxy-first behaviour with no live network. Flipping the same proxy
// to refuse then pins the fallback: the proxy is still tried first
// (CONNECT recorded), the direct dial fails, and Probe reports an error.
func TestProbeProxyFirst(t *testing.T) {
	leaf := testCertsNamed(t, []string{"probe.test"}, nil)
	serverAddr := startTestServer(t, serverConfig(leaf, []uint16{uint16(tls.X25519MLKEM768), uint16(tls.X25519)}, 0))
	proxyAddr, targets, setRefuse := startControllableProxy(t, serverAddr)
	t.Setenv("HTTPS_PROXY", "http://"+proxyAddr)
	t.Setenv("NO_PROXY", "")

	res, err := Probe("probe.test:8443")
	if err != nil {
		t.Fatalf("Probe via proxy error: %v", err)
	}
	if res.Classification != "hybrid" {
		t.Errorf("Classification = %q, want hybrid (first=%q only=%q err=%q)", res.Classification, res.HybridFirstGroup, res.HybridOnlyGroup, res.Error)
	}
	got := targets()
	if len(got) != 2 {
		t.Fatalf("proxy saw %d CONNECTs, want 2 (one per handshake): %v", len(got), got)
	}
	for _, tgt := range got {
		if tgt != "probe.test:8443" {
			t.Errorf("CONNECT target = %q, want probe.test:8443", tgt)
		}
	}

	t.Run("refusing proxy is still tried first, then direct fails", func(t *testing.T) {
		setRefuse(true)
		res, err := Probe("probe.test:8443")
		if err == nil {
			t.Errorf("Probe with refusing proxy returned nil error, want an error")
		}
		if res.Classification != "error" {
			t.Errorf("Probe with refusing proxy Classification = %q, want error", res.Classification)
		}
		// The proxy was still tried first: one more CONNECT was
		// recorded even though it refused.
		if got := targets(); len(got) != 3 {
			t.Errorf("proxy saw %d CONNECTs, want 3 (2 splice + 1 refuse): %v", len(got), got)
		}
	})
}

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
		{"TLS 1.0 is tls-legacy, not tls12", uint16(tls.X25519), uint16(tls.X25519), tls.VersionTLS10, "tls-legacy"},
		{"TLS 1.1 is tls-legacy, not tls12", uint16(tls.X25519), uint16(tls.X25519), tls.VersionTLS11, "tls-legacy"},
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
	return testCertsNamed(t, []string{"localhost"}, []net.IP{net.ParseIP("127.0.0.1")})
}

// testCertsNamed is testCerts for an arbitrary server name. The M4
// proxy test needs a leaf for a non-loopback hostname (probe.test):
// ProxyFromEnvironment bypasses loopback hosts, so a localhost leaf
// cannot prove proxy-first behaviour. The leaf is signed by the
// package-wide test CA from TestMain (never a per-test CA — see there).
func testCertsNamed(t *testing.T, dnsNames []string, ips []net.IP) tls.Certificate {
	t.Helper()
	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	leafTpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: dnsNames[0]},
		DNSNames:     dnsNames,
		IPAddresses:  ips,
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTpl, testCACert, &leafKey.PublicKey, testCAKey)
	if err != nil {
		t.Fatal(err)
	}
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

// singleGroupRejectingConfig returns a server config that mimics the
// Dec 3 real-host behaviour (B1, REVIEW-v0.1): a hybrid-only offer
// fails, while a multi-group offer containing a supported classical
// group succeeds with the classical group preferred over hybrid.
// Implemented with GetConfigForClient, which sees the client's offered
// groups (ClientHelloInfo.SupportedCurves): the returned config offers
// only the classical groups present in the client's offer, in server
// preference order (X25519, P-256, P-384), and never the hybrid group.
// When the offer contains no supported classical group (e.g.
// hybrid-only), the config offers only X25519, so there is no common
// group and the handshake fails — the single-group rejection. This is
// stdlib-only behaviour shaping, not hand-rolled TLS: the handshake
// itself is still crypto/tls.
func singleGroupRejectingConfig(leaf tls.Certificate) *tls.Config {
	base := &tls.Config{Certificates: []tls.Certificate{leaf}}
	base.GetConfigForClient = func(hi *tls.ClientHelloInfo) (*tls.Config, error) {
		c := &tls.Config{Certificates: []tls.Certificate{leaf}}
		for _, pref := range []uint16{uint16(tls.X25519), uint16(tls.CurveP256), uint16(tls.CurveP384)} {
			for _, offered := range hi.SupportedCurves {
				if uint16(offered) != pref {
					continue
				}
				switch pref {
				case uint16(tls.X25519):
					c.CurvePreferences = append(c.CurvePreferences, tls.X25519)
				case uint16(tls.CurveP256):
					c.CurvePreferences = append(c.CurvePreferences, tls.CurveP256)
				case uint16(tls.CurveP384):
					c.CurvePreferences = append(c.CurvePreferences, tls.CurveP384)
				}
			}
		}
		if len(c.CurvePreferences) == 0 {
			c.CurvePreferences = append(c.CurvePreferences, tls.X25519)
		}
		return c, nil
	}
	return base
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
		// Chain check (v1.2): the package test CA is a P-256 root,
		// so the verified path ends at a P-256 CA and the probe
		// must flag it by name — even though the server presents
		// only the leaf. This pins the Probe()->AnalyzeChain wiring
		// end to end.
		if res.ChainStatus != ChainP256CA {
			t.Errorf("ChainStatus = %q, want %q (test CA is a P-256 root)", res.ChainStatus, ChainP256CA)
		}
		if len(res.P256CAs) != 1 || !strings.Contains(res.P256CAs[0], "pqc-scan-test-ca") {
			t.Errorf("P256CAs = %v, want the test CA named", res.P256CAs)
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

// TestProbeDowngradeCeiling pins the B1 fix (REVIEW-v0.1): for a host
// that rejects a hybrid-only offer, "downgrade-candidate" is the
// ceiling — the probe must never report a proven "downgrade" there.
// The server mimics the Dec 3 real hosts (google.com, cloudflare.com:
// hybrid-only fails with handshake_failure from both a Go client and
// OpenSSL 3.5.4, hybrid-first picks X25519, hybrid+P-256 picks P-256).
// A multi-group offer containing hybrid cannot distinguish "supports
// hybrid, prefers classical" from "no hybrid support" (both predict a
// classical pick), so it must not upgrade the classification; only a
// successful hybrid-only handshake may do that. If a future change
// upgrades candidates to downgrades, this test fails.
func TestProbeDowngradeCeiling(t *testing.T) {
	leaf := testCerts(t)
	addr := startTestServer(t, singleGroupRejectingConfig(leaf))
	res, err := Probe(addr)
	if err != nil {
		t.Fatalf("Probe(single-group-rejecting server) returned error: %v (want nil error with downgrade-candidate classification)", err)
	}
	if res.HybridFirstGroup != "X25519" {
		t.Errorf("HybridFirstGroup = %q, want X25519 (server prefers classical when both offered)", res.HybridFirstGroup)
	}
	if res.HybridOnlyGroup != "" {
		t.Errorf("HybridOnlyGroup = %q, want empty (hybrid-only handshake must fail)", res.HybridOnlyGroup)
	}
	if res.Error == "" {
		t.Error("Error is empty, want a note that the hybrid-only handshake failed")
	}
	if res.Classification != "downgrade-candidate" {
		t.Errorf("Classification = %q, want downgrade-candidate: the ceiling for a host that rejects hybrid-only offers (first=%q only=%q err=%q)", res.Classification, res.HybridFirstGroup, res.HybridOnlyGroup, res.Error)
	}
	// The mimic must also reproduce the third real-host behaviour:
	// [hybrid, P-256, P-384] succeeds and the server picks P-256
	// (reviewer's /tmp/minprobe3.go, and OpenSSL 3.5 s_client, Dec 3).
	// This validates the mimic's fidelity — the premise this test pins.
	cfg := &tls.Config{ServerName: "localhost", MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13}
	cfg.CurvePreferences = append(cfg.CurvePreferences, tls.X25519MLKEM768, tls.CurveP256, tls.CurveP384)
	conn, err := tls.Dial("tcp", addr, cfg)
	if err != nil {
		t.Fatalf("dial [hybrid, P-256, P-384] to mimic server failed: %v (want success with P-256)", err)
	}
	defer conn.Close()
	if g := negotiatedGroupID(conn.ConnectionState()); g != uint16(tls.CurveP256) {
		t.Errorf("negotiated group for [hybrid, P-256, P-384] = %d, want CurveP256 (24)", g)
	}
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

// Chain capture (v1.2 review finding 2): when the hybrid-first
// handshake fails certificate verification, the presented chain is
// still captured and judged — classification stays "error", the
// verdict is labeled presented-only, and it can flag but never
// claim clean.
func TestProbeChainCaptureOnVerifyFailure(t *testing.T) {
	hybrid := uint16(tls.X25519MLKEM768)
	classical := uint16(tls.X25519)

	mkIntermediate := func(t *testing.T, notAfter time.Time) (*x509.Certificate, []byte, *ecdsa.PrivateKey) {
		t.Helper()
		interKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		tpl := &x509.Certificate{
			SerialNumber:          big.NewInt(100),
			Subject:               pkix.Name{CommonName: "capture-test-intermediate"},
			NotBefore:             time.Now().Add(-48 * time.Hour),
			NotAfter:              notAfter,
			IsCA:                  true,
			BasicConstraintsValid: true,
			KeyUsage:              x509.KeyUsageCertSign,
		}
		der, err := x509.CreateCertificate(rand.Reader, tpl, testCACert, &interKey.PublicKey, testCAKey)
		if err != nil {
			t.Fatal(err)
		}
		cert, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatal(err)
		}
		return cert, der, interKey
	}
	mkLeaf := func(t *testing.T, issuer *x509.Certificate, signer *ecdsa.PrivateKey) ([]byte, *ecdsa.PrivateKey) {
		t.Helper()
		leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		tpl := &x509.Certificate{
			SerialNumber: big.NewInt(101),
			Subject:      pkix.Name{CommonName: "localhost"},
			DNSNames:     []string{"localhost"},
			IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
			NotBefore:    time.Now().Add(-time.Hour),
			NotAfter:     time.Now().Add(time.Hour),
			KeyUsage:     x509.KeyUsageDigitalSignature,
			ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		}
		der, err := x509.CreateCertificate(rand.Reader, tpl, issuer, &leafKey.PublicKey, signer)
		if err != nil {
			t.Fatal(err)
		}
		return der, leafKey
	}

	t.Run("expired P-256 intermediate still flags", func(t *testing.T) {
		inter, interDER, interKey := mkIntermediate(t, time.Now().Add(-time.Hour))
		leafDER, leafKey := mkLeaf(t, inter, interKey)
		cert := tls.Certificate{Certificate: [][]byte{leafDER, interDER}, PrivateKey: leafKey}
		addr := startTestServer(t, serverConfig(cert, []uint16{hybrid, classical}, 0))
		res, err := Probe(addr)
		if err == nil {
			t.Fatal("Probe error = nil, want verification failure")
		}
		if res.Classification != "error" {
			t.Fatalf("Classification = %q, want error", res.Classification)
		}
		if res.ChainStatus != ChainP256CA {
			t.Fatalf("ChainStatus = %q, want %q (expired presented P-256 intermediate)", res.ChainStatus, ChainP256CA)
		}
		if len(res.P256CAs) != 1 || !strings.Contains(res.P256CAs[0], "capture-test-intermediate") {
			t.Fatalf("P256CAs = %v, want the expired intermediate named", res.P256CAs)
		}
		if !strings.Contains(res.ChainNote, "verification failed") {
			t.Fatalf("ChainNote %q must label the verdict presented-only", res.ChainNote)
		}
	})

	t.Run("missing intermediate is unverified, not clean", func(t *testing.T) {
		inter, _, interKey := mkIntermediate(t, time.Now().Add(24*time.Hour))
		leafDER, leafKey := mkLeaf(t, inter, interKey)
		// Server presents the leaf only; the intermediate that
		// issued it is never sent.
		cert := tls.Certificate{Certificate: [][]byte{leafDER}, PrivateKey: leafKey}
		addr := startTestServer(t, serverConfig(cert, []uint16{hybrid, classical}, 0))
		res, err := Probe(addr)
		if err == nil {
			t.Fatal("Probe error = nil, want verification failure")
		}
		if res.Classification != "error" {
			t.Fatalf("Classification = %q, want error", res.Classification)
		}
		if res.ChainStatus != ChainUnverified {
			t.Fatalf("ChainStatus = %q, want %q (chain above leaf unseen)", res.ChainStatus, ChainUnverified)
		}
	})
}
