package scanner

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/tamtunnel/pqc-scan/internal/model"
)

// writeSeed creates dir/rel with content, creating parents as needed.
func writeSeed(t *testing.T, dir, rel, content string) string {
	t.Helper()
	p := filepath.Join(dir, rel)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

// scanCode is ScanCode with a fatal on error.
func scanCode(t *testing.T, dir string) []model.Finding {
	t.Helper()
	fs, err := ScanCode(dir)
	if err != nil {
		t.Fatalf("ScanCode(%s): %v", dir, err)
	}
	return fs
}

// inFile returns findings for one relative file path.
func inFile(fs []model.Finding, file string) []model.Finding {
	var out []model.Finding
	for _, f := range fs {
		if f.File == file {
			out = append(out, f)
		}
	}
	return out
}

// hasAlgo reports whether any finding in fs has the given algorithm.
func hasAlgo(fs []model.Finding, algo string) bool {
	for _, f := range fs {
		if f.Algorithm == algo {
			return true
		}
	}
	return false
}

// mustAlgo fails unless exactly one finding with algo exists in file, and
// returns it.
func mustAlgo(t *testing.T, fs []model.Finding, algo, file string) model.Finding {
	t.Helper()
	var got []model.Finding
	for _, f := range fs {
		if f.Algorithm == algo && f.File == file {
			got = append(got, f)
		}
	}
	if len(got) != 1 {
		t.Fatalf("want exactly 1 %s finding in %s, got %d: %+v", algo, file, len(got), got)
	}
	return got[0]
}

// mustAlgoRole is mustAlgo restricted to one role (an algorithm can appear
// twice in a file under different roles, e.g. RSA GenerateKey +
// RSA SignPSS).
func mustAlgoRole(t *testing.T, fs []model.Finding, algo, role, file string) model.Finding {
	t.Helper()
	var got []model.Finding
	for _, f := range fs {
		if f.Algorithm == algo && f.Role == role && f.File == file {
			got = append(got, f)
		}
	}
	if len(got) != 1 {
		t.Fatalf("want exactly 1 %s/%s finding in %s, got %d: %+v", algo, role, file, len(got), got)
	}
	return got[0]
}

// mustNone fails if any finding exists in file.
func mustNone(t *testing.T, fs []model.Finding, file string) {
	t.Helper()
	if got := inFile(fs, file); len(got) != 0 {
		t.Fatalf("want 0 findings in %s, got %+v", file, got)
	}
}

// ---------------------------------------------------------------------------
// Go
// ---------------------------------------------------------------------------

func TestGoRSAKeygenAndSign(t *testing.T) {
	dir := t.TempDir()
	writeSeed(t, dir, "rsa.go", `package x

import (
	"crypto/rand"
	"crypto/rsa"
)

func gen() {
	k, _ := rsa.GenerateKey(rand.Reader, 2048)
	_ = k
}

func sign(k *rsa.PrivateKey, msg []byte) []byte {
	s, _ := rsa.SignPSS(rand.Reader, k, 0, msg, nil)
	return s
}
`)
	fs := scanCode(t, dir)
	kex := mustAlgoRole(t, fs, "RSA-2048", "key-establishment", "rsa.go")
	// GenerateKey is key-establishment; SignPSS is a second, signature
	// finding for the same algorithm in the same file.
	if kex.KeySize != 2048 {
		t.Fatalf("RSA GenerateKey finding = %+v, want KeySize 2048", kex)
	}
	var sig []model.Finding
	for _, f := range inFile(fs, "rsa.go") {
		if f.Algorithm == "RSA-2048" && f.Role == "signature" {
			sig = append(sig, f)
		}
	}
	if len(sig) != 1 {
		t.Fatalf("want 1 RSA-2048 signature finding, got %+v", sig)
	}
	if len(inFile(fs, "rsa.go")) != 2 {
		t.Fatalf("want exactly 2 findings in rsa.go, got %+v", inFile(fs, "rsa.go"))
	}
}

func TestGoECDSACurve(t *testing.T) {
	dir := t.TempDir()
	writeSeed(t, dir, "ec.go", `package x

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
)

func gen() {
	k, _ := ecdsa.GenerateKey(rand.Reader, elliptic.P384())
	_ = k
}
`)
	fs := scanCode(t, dir)
	f := mustAlgo(t, fs, "ECDSA-P384", "ec.go")
	if f.Curve != "P-384" {
		t.Fatalf("Curve = %q, want P-384", f.Curve)
	}
	if f.Role != "signature" {
		t.Fatalf("Role = %q, want signature", f.Role)
	}
	// The elliptic.P384() inside GenerateKey must not also yield ECDH.
	if hasAlgo(inFile(fs, "ec.go"), "ECDH") {
		t.Fatalf("elliptic curve inside ecdsa.GenerateKey must not yield ECDH: %+v", inFile(fs, "ec.go"))
	}
}

func TestGoEd25519AndSHA256(t *testing.T) {
	dir := t.TempDir()
	writeSeed(t, dir, "audit.go", `package audit

import (
	"crypto/ed25519"
	"crypto/sha256"
)

func HashOf(b []byte) []byte {
	sum := sha256.Sum256(b)
	return sum[:]
}

func Sign(priv ed25519.PrivateKey, msg []byte) []byte {
	return ed25519.Sign(priv, msg)
}

func Verify(pub ed25519.PublicKey, msg, sig []byte) bool {
	return ed25519.Verify(pub, msg, sig)
}
`)
	fs := scanCode(t, dir)
	ed := mustAlgo(t, fs, "Ed25519", "audit.go")
	if ed.Line != 4 { // import line is the earliest evidence
		t.Fatalf("Ed25519 Line = %d, want 4 (import)", ed.Line)
	}
	if ed.CallSite != "ed25519.PrivateKey" && ed.CallSite != "ed25519.Sign" {
		t.Fatalf("CallSite = %q", ed.CallSite)
	}
	sha := mustAlgo(t, fs, "SHA-256", "audit.go")
	if sha.Line != 5 {
		t.Fatalf("SHA-256 Line = %d, want 5 (import)", sha.Line)
	}
	if len(inFile(fs, "audit.go")) != 2 {
		t.Fatalf("want exactly 2 findings, got %+v", inFile(fs, "audit.go"))
	}
}

// CryptoAgility miss #1: crypto/rand CSPRNG, and the trap that a bare
// rand.Reader passed to GenerateKey is NOT a CSPRNG use.
func TestGoCSPRNG(t *testing.T) {
	dir := t.TempDir()
	writeSeed(t, dir, "store.go", `package store

import "crypto/rand"

func GenULID() {
	var rnd [10]byte
	if _, err := rand.Read(rnd[:]); err != nil {
		panic(err)
	}
}
`)
	writeSeed(t, dir, "auditcmd.go", `package cli

import (
	"crypto/ed25519"
	"crypto/rand"
)

func Init() {
	_, k, _ := ed25519.GenerateKey(rand.Reader)
	_ = k
}
`)
	fs := scanCode(t, dir)
	cs := mustAlgo(t, fs, "CSPRNG", "store.go")
	if cs.Role != "random" || cs.Library != "crypto/rand" {
		t.Fatalf("CSPRNG finding = %+v", cs)
	}
	// auditcmd.go: Ed25519 only — rand.Reader as a GenerateKey argument
	// is not a CSPRNG use (Dec 1 ground truth G8).
	if got := inFile(fs, "auditcmd.go"); len(got) != 1 || got[0].Algorithm != "Ed25519" {
		t.Fatalf("auditcmd.go findings = %+v, want only Ed25519", got)
	}
}

func TestGoMLKEM(t *testing.T) {
	dir := t.TempDir()
	writeSeed(t, dir, "kem.go", `package x

import "crypto/mlkem"

func gen() {
	_, _, _ = mlkem.GenerateKey768()
	_ = mlkem.GenerateKey1024
}
`)
	// Note: GenerateKey1024 as a bare value is still a selector use.
	fs := scanCode(t, dir)
	mustAlgo(t, fs, "ML-KEM-768", "kem.go")
	mustAlgo(t, fs, "ML-KEM-1024", "kem.go")
}

func TestGoHashesAndHMAC(t *testing.T) {
	dir := t.TempDir()
	writeSeed(t, dir, "hash.go", `package x

import (
	"crypto/hmac"
	"crypto/md5"
	"crypto/sha1"
	"crypto/sha256"
)

func f(key, msg []byte) {
	_ = md5.Sum(msg)
	_ = sha1.Sum(msg)
	mac := hmac.New(sha256.New, key)
	_ = mac
}
`)
	fs := scanCode(t, dir)
	mustAlgo(t, fs, "MD5", "hash.go")
	mustAlgo(t, fs, "SHA-1", "hash.go")
	mustAlgo(t, fs, "HMAC-SHA256", "hash.go")
	// sha256.New inside hmac.New must NOT also yield a bare SHA-256.
	if hasAlgo(inFile(fs, "hash.go"), "SHA-256") {
		t.Fatalf("hmac.New(sha256.New) must not yield bare SHA-256: %+v", inFile(fs, "hash.go"))
	}
}

func TestGoAESDES(t *testing.T) {
	dir := t.TempDir()
	writeSeed(t, dir, "sym.go", `package x

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/des"
)

func f(key []byte) {
	block, _ := aes.NewCipher(key)
	gcm, _ := cipher.NewGCM(block)
	_ = gcm
	_, _ = des.NewCipher(key)
	_, _ = des.NewTripleDESCipher(key)
}
`)
	fs := scanCode(t, dir)
	aesF := mustAlgo(t, fs, "AES-256-GCM", "sym.go")
	if aesF.Confidence < 0.8 {
		t.Fatalf("AES-256-GCM confidence = %v, want >= 0.8 (cipher.NewGCM)", aesF.Confidence)
	}
	mustAlgo(t, fs, "DES", "sym.go")
	mustAlgo(t, fs, "3DES", "sym.go")
}

func TestGoTLSConfig(t *testing.T) {
	dir := t.TempDir()
	writeSeed(t, dir, "tls.go", `package x

import "crypto/tls"

var cfg = &tls.Config{
	CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.X25519},
	CipherSuites:     []uint16{tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256},
}
`)
	fs := scanCode(t, dir)
	mustAlgo(t, fs, "X25519MLKEM768", "tls.go")
	mustAlgo(t, fs, "X25519", "tls.go")
	mustAlgo(t, fs, "RSA-2048", "tls.go")
}

func TestGoTLSImportOnlyIsNothing(t *testing.T) {
	dir := t.TempDir()
	writeSeed(t, dir, "tls.go", `package x

import "crypto/tls"

func f() {
	_, _ = tls.Dial("tcp", "example.com:443", nil)
}
`)
	mustNone(t, scanCode(t, dir), "tls.go")
}

func TestGoX509SigAlg(t *testing.T) {
	dir := t.TempDir()
	writeSeed(t, dir, "cert.go", `package x

import (
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
)

func f() {
	tpl := &x509.Certificate{
		Subject:            pkix.Name{CommonName: "example"},
		SignatureAlgorithm: x509.ECDSAWithSHA256,
	}
	_, _ = x509.CreateCertificate(rand.Reader, tpl, tpl, nil, nil)
}
`)
	fs := scanCode(t, dir)
	mustAlgo(t, fs, "ECDSA-P256", "cert.go")
}

func TestGoImportOnly(t *testing.T) {
	dir := t.TempDir()
	writeSeed(t, dir, "imp.go", `package x

import "crypto/sha256"

var _ = sha256.BlockSize
`)
	// BlockSize alone is not a crypto use: referenced but no algorithm
	// evidence, so no finding at all.
	mustNone(t, scanCode(t, dir), "imp.go")

	writeSeed(t, dir, "imp2.go", `package x

import "crypto/sha256"
`)
	// Never referenced: the import is the sole evidence.
	fs := scanCode(t, dir)
	f := mustAlgo(t, fs, "SHA-256", "imp2.go")
	if f.Confidence != 0.5 {
		t.Fatalf("import-only confidence = %v, want 0.5", f.Confidence)
	}
}

func TestGoUnparseableFallback(t *testing.T) {
	dir := t.TempDir()
	writeSeed(t, dir, "broken.go", `package x

import "crypto/rsa"

func gen( {
	k, _ := rsa.GenerateKey(rand.Reader, 3072)
	_ = k
}
`)
	fs := scanCode(t, dir)
	f := mustAlgo(t, fs, "RSA-3072", "broken.go")
	if f.KeySize != 3072 {
		t.Fatalf("KeySize = %d, want 3072", f.KeySize)
	}
}

func TestGoDedup(t *testing.T) {
	dir := t.TempDir()
	writeSeed(t, dir, "dup.go", `package x

import "crypto/sha256"

func a(b []byte) { _, _ = sha256.Sum256(b), sha256.Sum256(b) }
func c(b []byte) { _ = sha256.Sum256(b) }
func d(b []byte) { _ = sha256.Sum256(b) }
`)
	fs := scanCode(t, dir)
	f := mustAlgo(t, fs, "SHA-256", "dup.go")
	if f.Line != 3 {
		t.Fatalf("Line = %d, want 3 (import)", f.Line)
	}
	if f.Evidence == "" {
		t.Fatal("Evidence must list the lines")
	}
}

func TestGoXCryptoBcrypt(t *testing.T) {
	dir := t.TempDir()
	writeSeed(t, dir, "pw.go", `package x

import "golang.org/x/crypto/bcrypt"

func f(pw string) {
	h, _ := bcrypt.GenerateFromPassword([]byte(pw), 12)
	_ = bcrypt.CompareHashAndPassword(h, []byte(pw))
}
`)
	fs := scanCode(t, dir)
	mustAlgo(t, fs, "bcrypt", "pw.go")
}

// ---------------------------------------------------------------------------
// Python
// ---------------------------------------------------------------------------

func TestPythonHashesAndCiphers(t *testing.T) {
	dir := t.TempDir()
	writeSeed(t, dir, "weak.py", `# Vulnerable: broken hash and cipher.
import hashlib

import Crypto.Cipher.DES


def hash_password(pw):
    return hashlib.md5(pw.encode()).hexdigest()


def legacy_decrypt(data, key):
    cipher = Crypto.Cipher.DES.new(key)
    return cipher.decrypt(data)
`)
	writeSeed(t, dir, "fixed.py", `# Fixed: SHA-256 for integrity; AES-GCM for encryption.
import hashlib

from Crypto.Cipher import AES


def hash_password(pw):
    return hashlib.sha256(pw.encode()).hexdigest()


def encrypt(data, key, nonce):
    cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)
    return cipher.encrypt(data)
`)
	fs := scanCode(t, dir)
	mustAlgo(t, fs, "MD5", "weak.py")
	// DES must be "DES", NOT "3DES" (CryptoAgility's mislabel).
	des := mustAlgo(t, fs, "DES", "weak.py")
	if hasAlgo(inFile(fs, "weak.py"), "3DES") {
		t.Fatalf("DES mislabeled as 3DES: %+v", inFile(fs, "weak.py"))
	}
	_ = des
	mustAlgo(t, fs, "SHA-256", "fixed.py")
	aesF := mustAlgo(t, fs, "AES-256-GCM", "fixed.py")
	if aesF.Confidence < 0.8 {
		t.Fatalf("AES-256-GCM confidence = %v, want >= 0.8 (MODE_GCM)", aesF.Confidence)
	}
}

func TestPythonDES3(t *testing.T) {
	dir := t.TempDir()
	writeSeed(t, dir, "t.py", `from Crypto.Cipher import DES3

def f(key, data):
    cipher = DES3.new(key, DES3.MODE_CBC)
    return cipher.decrypt(data)
`)
	fs := scanCode(t, dir)
	mustAlgo(t, fs, "3DES", "t.py")
	if hasAlgo(inFile(fs, "t.py"), "DES") {
		t.Fatalf("DES3 must not also yield DES: %+v", inFile(fs, "t.py"))
	}
}

func TestPythonRandom(t *testing.T) {
	dir := t.TempDir()
	writeSeed(t, dir, "vuln.py", `import random


def new_reset_token():
    token = random.randint(100000, 999999)
    return token
`)
	writeSeed(t, dir, "fixed.py", `import secrets


def new_reset_token():
    return secrets.token_hex(16)
`)
	writeSeed(t, dir, "hm.py", `import hashlib
import hmac

def sign(key, msg):
    return hmac.new(key, msg, hashlib.sha1).hexdigest()
`)
	fs := scanCode(t, dir)
	mustAlgo(t, fs, "PRNG-WEAK", "vuln.py")
	mustAlgo(t, fs, "CSPRNG", "fixed.py")
	mustAlgo(t, fs, "HMAC-SHA1", "hm.py")
}

func TestPythonCryptographyLib(t *testing.T) {
	dir := t.TempDir()
	writeSeed(t, dir, "c.py", `from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import rsa, ec, ed25519


def f():
    h = hashes.SHA256()
    k = rsa.generate_private_key(public_exponent=65537, key_size=3072)
    e = ec.generate_private_key(ec.SECP384R1())
    d = ed25519.Ed25519PrivateKey.generate()
    return h, k, e, d
`)
	fs := scanCode(t, dir)
	mustAlgo(t, fs, "SHA-256", "c.py")
	r := mustAlgo(t, fs, "RSA-3072", "c.py")
	if r.KeySize != 3072 {
		t.Fatalf("KeySize = %d, want 3072", r.KeySize)
	}
	mustAlgo(t, fs, "ECDSA-P384", "c.py")
	mustAlgo(t, fs, "Ed25519", "c.py")
}

func TestPythonBcrypt(t *testing.T) {
	dir := t.TempDir()
	writeSeed(t, dir, "pw.py", `import bcrypt

def f(pw):
    h = bcrypt.hashpw(pw, bcrypt.gensalt())
    return bcrypt.checkpw(pw, h)
`)
	mustAlgo(t, scanCode(t, dir), "bcrypt", "pw.py")
}

// ---------------------------------------------------------------------------
// JavaScript / TypeScript
// ---------------------------------------------------------------------------

func TestJSNodeCrypto(t *testing.T) {
	dir := t.TempDir()
	writeSeed(t, dir, "a.js", `const crypto = require("crypto");

function hashPassword(pw) {
  return crypto.createHash("md5").update(pw).digest("hex");
}

function legacyDecrypt(data, key) {
  const decipher = crypto.createDecipher("des", key);
  return decipher.update(data, "hex", "utf8");
}
`)
	writeSeed(t, dir, "b.js", `const crypto = require("crypto");

function encrypt(data, key, iv) {
  const cipher = crypto.createCipheriv("aes-256-gcm", key, iv);
  return Buffer.concat([cipher.update(data, "utf8"), cipher.final()]);
}

function token() {
  return crypto.randomBytes(32).toString("hex");
}
`)
	fs := scanCode(t, dir)
	mustAlgo(t, fs, "MD5", "a.js")
	mustAlgo(t, fs, "DES", "a.js")
	mustAlgo(t, fs, "AES-256-GCM", "b.js")
	mustAlgo(t, fs, "CSPRNG", "b.js")
}

func TestJSCreateHmac(t *testing.T) {
	dir := t.TempDir()
	writeSeed(t, dir, "provider.ts", `import { createHmac } from "node:crypto";

export function twilioSignature(authToken: string, url: string): string {
  return createHmac("sha1", authToken).update(url, "utf-8").digest("base64");
}
`)
	fs := scanCode(t, dir)
	mustAlgo(t, fs, "HMAC-SHA1", "provider.ts")
}

func TestJSBcryptAndJWT(t *testing.T) {
	dir := t.TempDir()
	writeSeed(t, dir, "auth.ts", `import bcrypt from "bcryptjs";

export async function hashPassword(password: string): Promise<string> {
  return bcrypt.hash(password, 10);
}

export async function verifyPassword(password: string, hash: string): Promise<boolean> {
  return bcrypt.compare(password, hash);
}
`)
	writeSeed(t, dir, "jwt.ts", `import jwt from "jsonwebtoken";

export function sign(payload: object, key: string): string {
  return jwt.sign(payload, key, { algorithm: "RS256" });
}
`)
	writeSeed(t, dir, "jwt2.ts", `import jwt from "jsonwebtoken";

export function sign(payload: object, key: string): string {
  return jwt.sign(payload, key);
}
`)
	fs := scanCode(t, dir)
	b := mustAlgo(t, fs, "bcrypt", "auth.ts")
	if b.Line != 1 {
		t.Fatalf("bcrypt Line = %d, want 1 (import)", b.Line)
	}
	if b.Library != "bcryptjs" {
		t.Fatalf("bcrypt Library = %q, want bcryptjs", b.Library)
	}
	mustAlgo(t, fs, "RSA-2048", "jwt.ts")
	// jwt.sign with no algorithm option defaults to HS256.
	mustAlgo(t, fs, "HMAC-SHA256", "jwt2.ts")
	// ... and the RS256 file must NOT also carry a spurious HMAC-SHA256
	// from the jsonwebtoken import default.
	if hasAlgo(inFile(fs, "jwt.ts"), "HMAC-SHA256") {
		t.Fatalf("RS256 jwt must not yield HMAC-SHA256: %+v", inFile(fs, "jwt.ts"))
	}
}

func TestJSCryptoJS(t *testing.T) {
	dir := t.TempDir()
	writeSeed(t, dir, "c.js", `const CryptoJS = require("crypto-js");

const h = CryptoJS.MD5("x").toString();
const s = CryptoJS.SHA256("y").toString();
const e = CryptoJS.AES.encrypt("data", "key").toString();
`)
	fs := scanCode(t, dir)
	mustAlgo(t, fs, "MD5", "c.js")
	mustAlgo(t, fs, "SHA-256", "c.js")
	// CryptoJS AES defaults to CBC, which has no canonical ID.
	mustAlgo(t, fs, "UNKNOWN-aes-cbc", "c.js")
	if hasAlgo(inFile(fs, "c.js"), "UNKNOWN-crypto-js") {
		t.Fatalf("concrete CryptoJS calls must supersede the import-only builder: %+v", inFile(fs, "c.js"))
	}
}

func TestJSWebCrypto(t *testing.T) {
	dir := t.TempDir()
	writeSeed(t, dir, "w.ts", `export async function gen() {
  const key = await crypto.subtle.generateKey(
    { name: "ECDSA", namedCurve: "P-384" },
    true,
    ["sign", "verify"],
  );
  return key;
}

export async function digest(data: BufferSource) {
  return crypto.subtle.digest("SHA-256", data);
}
`)
	writeSeed(t, dir, "kp.js", `const crypto = require("node:crypto");

crypto.generateKeyPair("rsa", { modulusLength: 4096 }, (err, pub, priv) => {});
`)
	fs := scanCode(t, dir)
	f := mustAlgo(t, fs, "ECDSA-P384", "w.ts")
	if f.Curve != "P-384" {
		t.Fatalf("Curve = %q, want P-384", f.Curve)
	}
	mustAlgo(t, fs, "SHA-256", "w.ts")
	r := mustAlgo(t, fs, "RSA-4096", "kp.js")
	if r.KeySize != 4096 {
		t.Fatalf("KeySize = %d, want 4096", r.KeySize)
	}
}

// Regression: subtle.digest('SHA-256') followed on the next line by an
// importKey({name:'AES-GCM'}) must report SHA-256, not AES-GCM — the
// lookahead window must not override the inline string on the call line
// (spendcap providerKeys.ts:35).
func TestJSWebCryptoDigestBeforeAESImport(t *testing.T) {
	dir := t.TempDir()
	writeSeed(t, dir, "w.ts", `export async function importWrappingKey(secret: string) {
  const raw = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(secret));
  return crypto.subtle.importKey('raw', raw, { name: 'AES-GCM' }, false, ['encrypt', 'decrypt']);
}
`)
	fs := scanCode(t, dir)
	f := mustAlgo(t, fs, "SHA-256", "w.ts")
	if f.Role != "hash" {
		t.Fatalf("SHA-256 Role = %q, want hash", f.Role)
	}
	for _, x := range inFile(fs, "w.ts") {
		if x.Algorithm == "AES-256-GCM" && x.Line == 2 {
			t.Fatalf("digest line must not be reported as AES-256-GCM: %+v", x)
		}
	}
}

// ---------------------------------------------------------------------------
// Traps: must produce zero findings.
// ---------------------------------------------------------------------------

func TestTrapJWTRegex(t *testing.T) {
	dir := t.TempDir()
	writeSeed(t, dir, "scan.go", "package scan\n\nimport \"regexp\"\n\nvar patterns = []struct {\n\tname string\n\tre   *regexp.Regexp\n}{\n\t{\"jwt\", regexp.MustCompile(`eyJ[A-Za-z0-9_-]+\\.[A-Za-z0-9_-]+\\.[A-Za-z0-9_-]+`)},\n\t{\"bearer-token\", regexp.MustCompile(`(?i)bearer\\s+[A-Za-z0-9._~+-]{20,}`)},\n}\n")
	mustNone(t, scanCode(t, dir), "scan.go")
}

func TestTrapBasicAuthAndSessionSecret(t *testing.T) {
	dir := t.TempDir()
	writeSeed(t, dir, "provider.ts", "export async function send(accountSid: string, authToken: string) {\n  const res = await fetch(\"https://api.twilio.com/x\", {\n    headers: {\n      Authorization: \"Basic \" + Buffer.from(accountSid + \":\" + authToken).toString(\"base64\"),\n    },\n  });\n  return res;\n}\n")
	writeSeed(t, dir, "config.ts", "export const config = {\n  sessionSecret: process.env.SESSION_SECRET || \"dev-only-session-secret-change-me\",\n};\n")
	writeSeed(t, dir, "db.ts", "const MIGRATIONS = \"CREATE EXTENSION IF NOT EXISTS pgcrypto;\";\n")
	fs := scanCode(t, dir)
	mustNone(t, fs, "provider.ts")
	mustNone(t, fs, "config.ts")
	mustNone(t, fs, "db.ts")
}

func TestTrapMathRandom(t *testing.T) {
	// Math.random() with no security context on the line is NOT
	// flagged: the schedwell test helper uses it for a fake email
	// local-part, not a token. Flagging every Math.random() call
	// would be a false positive against the Dec 1 ground truth.
	// The security-context cases are covered by TestJSMathRandomToken.
	dir := t.TempDir()
	writeSeed(t, dir, "helpers.ts", "export function fakeEmail(): string {\n  return \"staff\" + Date.now() + Math.random().toString(36).slice(2, 8) + \"@example.com\";\n}\n")
	mustNone(t, scanCode(t, dir), "helpers.ts")
}

// TestJSMathRandomToken pins the M2 fix (REVIEW-v0.1): Math.random()
// IS flagged as PRNG-WEAK when the same line names a security use.
// The seeds mirror the redteam testdata/sec-insecure-random fixtures
// (vulnerable.js / vulnerable.ts), which the old blanket exclusion
// left invisible. The negatives mirror real non-security uses: the
// spendcap test UID helper and a bare Math.random() call.
func TestJSMathRandomToken(t *testing.T) {
	dir := t.TempDir()
	writeSeed(t, dir, "vulnerable.js", "// Vulnerable: predictable PRNG used for a session token.\nfunction newSessionToken() {\n  const token = Math.random().toString(36).slice(2) + Math.random().toString(36).slice(2);\n  return token;\n}\n")
	writeSeed(t, dir, "vulnerable.ts", "// Vulnerable: predictable PRNG used for a session token.\nexport function newSessionToken(): string {\n  const token = Math.random().toString(36).slice(2) + Math.random().toString(36).slice(2);\n  return token;\n}\n")
	writeSeed(t, dir, "uid.ts", "const uid = () => `p${++n}_${Math.random().toString(36).slice(2, 10)}`;\n")
	writeSeed(t, dir, "bare.js", "const x = Math.random();\n")
	fs := scanCode(t, dir)
	for _, file := range []string{"vulnerable.js", "vulnerable.ts"} {
		got := inFile(fs, file)
		if len(got) != 1 || got[0].Algorithm != "PRNG-WEAK" {
			t.Errorf("%s: want exactly one PRNG-WEAK finding, got %+v", file, got)
		}
	}
	mustNone(t, fs, "uid.ts")
	mustNone(t, fs, "bare.js")
}

// ---------------------------------------------------------------------------
// IsTest / skip dirs
// ---------------------------------------------------------------------------

func TestIsTest(t *testing.T) {
	dir := t.TempDir()
	writeSeed(t, dir, "a_test.go", `package x

import (
	"crypto/ed25519"
	"crypto/rand"
)

func f() {
	_, _, _ = ed25519.GenerateKey(rand.Reader)
}
`)
	writeSeed(t, dir, "test_b.py", `import hashlib

def f(pw):
    return hashlib.sha256(pw.encode()).hexdigest()
`)
	writeSeed(t, dir, "c.spec.ts", `import { createHash } from "node:crypto";

export function f(x: string) {
  return createHash("sha256").update(x).digest("hex");
}
`)
	writeSeed(t, dir, "tests/d.test.ts", `import { createHash } from "node:crypto";

export function f(x: string) {
  return createHash("md5").update(x).digest("hex");
}
`)
	writeSeed(t, dir, "real.go", `package x

import "crypto/sha256"

func f(b []byte) { _ = sha256.Sum256(b) }
`)
	fs := scanCode(t, dir)
	for _, f := range fs {
		if f.File == "real.go" && f.IsTest {
			t.Fatalf("real.go must not be IsTest: %+v", f)
		}
		if f.File != "real.go" && !f.IsTest {
			t.Fatalf("%s must be IsTest: %+v", f.File, f)
		}
	}
	if len(fs) != 5 {
		t.Fatalf("want 5 findings (Ed25519 + SHA-256 + SHA-256 + MD5 + SHA-256), got %+v", fs)
	}
}

func TestSkipDirs(t *testing.T) {
	// Judge M1: vendored code is scanned, not skipped. node_modules/
	// and dist/ are skipped by default (they are third-party trees /
	// build artifacts whose crypto is the dependencies', and whose
	// .d.ts declarations and dist/ duplicates drown the repo's own
	// inventory) — but they are recorded with file counts, warned
	// about, and scannable with --include-all. Only VCS metadata
	// directories (.git/.hg/.svn) are skipped silently-ish.
	dir := t.TempDir()
	writeSeed(t, dir, "node_modules/evil/index.js", `const crypto = require("crypto");
crypto.createHash("md5");
`)
	writeSeed(t, dir, "vendor/evil/x.go", "package x\n\nimport \"crypto/md5\"\n")
	writeSeed(t, dir, "dist/bundle.js", `crypto.createHash("sha1");`)
	writeSeed(t, dir, ".git/hooks/x.js", `crypto.createHash("sha256");`)
	writeSeed(t, dir, "src/ok.js", `const crypto = require("crypto");
crypto.createHash("sha256");
`)
	fs := scanCode(t, dir)
	want := map[string]string{
		"vendor/evil/x.go": "MD5",
		"src/ok.js":        "SHA-256",
	}
	if len(fs) != len(want) {
		t.Fatalf("want %d findings (vendor scanned; node_modules/dist skipped), got %+v", len(want), fs)
	}
	for _, f := range fs {
		if want[f.File] != f.Algorithm {
			t.Fatalf("finding %s = %s, want %s", f.File, f.Algorithm, want[f.File])
		}
	}
	// Skipped dirs are recorded with file counts, never silent.
	_, _, skippedDirs, err := ScanDetailed(dir, false)
	if err != nil {
		t.Fatal(err)
	}
	byDir := map[string]int{}
	for _, d := range skippedDirs {
		byDir[d.Dir] = d.Files
	}
	for _, wantDir := range []string{"node_modules", "dist", ".git"} {
		if _, ok := byDir[wantDir]; !ok {
			t.Fatalf("skipped dirs = %v, want %s recorded", skippedDirs, wantDir)
		}
	}
	if byDir["node_modules"] != 1 || byDir["dist"] != 1 || byDir[".git"] != 1 {
		t.Fatalf("skipped dir file counts = %v, want 1 file each", byDir)
	}
	// --include-all scans them too.
	all, _, _, err := ScanDetailed(dir, true)
	if err != nil {
		t.Fatal(err)
	}
	if len(all) != 4 {
		t.Fatalf("--include-all findings = %d, want 4: %+v", len(all), all)
	}
}

func TestScanDedupsByID(t *testing.T) {
	dir := t.TempDir()
	writeSeed(t, dir, "a.go", `package x

import "crypto/sha256"

func f(b []byte) { _ = sha256.Sum256(b) }
`)
	fs, err := Scan(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(fs) != 1 {
		t.Fatalf("want 1 finding, got %+v", fs)
	}
	if fs[0].ID == "" || fs[0].Source != "code" {
		t.Fatalf("finding = %+v", fs[0])
	}
}

// Judge M2: the idiomatic Python forms the line scanner used to miss
// entirely — from-imports, module aliases, hashlib.new with a variable
// algorithm name, and getattr indirection. Uses the judge's repro file
// verbatim (minus the getattr(md5) bare call, which resolves through
// the hashNames map).
func TestPythonIdiomaticForms(t *testing.T) {
	dir := t.TempDir()
	writeSeed(t, dir, "a.py", `from hashlib import md5
import hashlib as h
algo = "md5"
h.md5(b"x")
md5(b"x")
hashlib.new(algo)
getattr(hashlib, "md5")(b"x")
from Crypto.Cipher import AES as A
A.new(b"k"*16, A.MODE_CBC)
`)
	fs := scanCode(t, dir)
	// Findings dedup by (algorithm, file): the four MD5 forms merge
	// into one MD5 finding whose evidence lists all four lines.
	var md5 *model.Finding
	aesFound := false
	for i := range fs {
		if fs[i].File != "a.py" {
			continue
		}
		if fs[i].Algorithm == "MD5" {
			md5 = &fs[i]
		}
		if fs[i].Algorithm == "AES-256-GCM" || strings.HasPrefix(fs[i].Algorithm, "UNKNOWN-aes") {
			aesFound = true
		}
	}
	if md5 == nil {
		t.Fatalf("want an MD5 finding, got %+v", fs)
	}
	for _, wantLine := range []string{"line 4:", "line 5:", "line 6:", "line 7:"} {
		if !strings.Contains(md5.Evidence, wantLine) {
			t.Fatalf("MD5 evidence = %q, want it to cover all four forms (lines 4-7)", md5.Evidence)
		}
	}
	if !aesFound {
		t.Fatalf("want an AES finding for aliased A.new(..., A.MODE_CBC), got %+v", fs)
	}
}

// Judge M2: hashlib.new with an unresolvable variable is not silently
// dropped — it is an UNKNOWN-hash finding, so the gate can deny it.
func TestPythonHashlibNewUnresolvable(t *testing.T) {
	dir := t.TempDir()
	writeSeed(t, dir, "a.py", "import hashlib\n\nhashlib.new(user_input)\n")
	fs := scanCode(t, dir)
	found := false
	for _, f := range fs {
		if f.Algorithm == "UNKNOWN-hash" {
			found = true
		}
	}
	if !found {
		t.Fatalf("want UNKNOWN-hash for hashlib.new(variable), got %+v", fs)
	}
}

// Judge M4: a non-standard RSA size is a canonical algorithm id, not
// UNKNOWN-rsa — 8192-bit and 3072-bit keys are RSA-8192 / RSA-3072.
func TestGoRSANonStandardSizes(t *testing.T) {
	dir := t.TempDir()
	writeSeed(t, dir, "a.go", `package a

import (
	"crypto/rand"
	"crypto/rsa"
)

func f() {
	rsa.GenerateKey(rand.Reader, 8192)
	rsa.GenerateKey(rand.Reader, 3072)
}
`)
	fs := scanCode(t, dir)
	algos := map[string]bool{}
	for _, f := range fs {
		algos[f.Algorithm] = true
	}
	if !algos["RSA-8192"] {
		t.Fatalf("want RSA-8192 finding, got %+v", fs)
	}
	if !algos["RSA-3072"] {
		t.Fatalf("want RSA-3072 finding, got %+v", fs)
	}
	for _, f := range fs {
		if f.Algorithm == "UNKNOWN-rsa" {
			t.Fatalf("UNKNOWN-rsa must not appear for a known size: %+v", fs)
		}
	}
}

// Judge m6: JS dynamic property access and a variable JWT algorithm.
func TestJSDynamicAccessAndVariableJWT(t *testing.T) {
	dir := t.TempDir()
	writeSeed(t, dir, "a.js", `const crypto = require("crypto");
crypto['createHash']('md5');
const jwt = require("jsonwebtoken");
const alg = "RS256";
jwt.sign({sub: "x"}, key, {algorithm: alg});
jwt.sign({sub: "y"}, key, {algorithm: otherAlg});
`)
	fs := scanCode(t, dir)
	algos := map[string]int{}
	for _, f := range fs {
		if f.File == "a.js" {
			algos[f.Algorithm]++
		}
	}
	if algos["MD5"] < 1 {
		t.Fatalf("want MD5 from crypto['createHash']('md5'), got %+v", fs)
	}
	if algos["RSA-2048"] < 1 {
		t.Fatalf("want RSA-2048 from jwt.sign with alg = \"RS256\", got %+v", fs)
	}
	if algos["UNKNOWN-jwt"] < 1 {
		t.Fatalf("want UNKNOWN-jwt for the unresolvable variable algorithm, got %+v", fs)
	}
	if algos["HMAC-SHA256"] > 0 {
		t.Fatalf("variable JWT algorithm must not default to HS256: %+v", fs)
	}
}

// Judge m4: a file over 5 MiB is recorded as skipped, not silently
// dropped — and its crypto is honestly not claimed.
func TestOversizedFileSkipped(t *testing.T) {
	dir := t.TempDir()
	big := make([]byte, 0, 6*1024*1024+100)
	big = append(big, []byte("package a\n\nimport (\n\t\"crypto/rand\"\n\t\"crypto/rsa\"\n)\n\nfunc f() {\n\trsa.GenerateKey(rand.Reader, 2048)\n}\n")...)
	for len(big) < 6*1024*1024 {
		big = append(big, []byte("// padding\n")...)
	}
	writeSeed(t, dir, "big.go", string(big))
	_, skipped, _, err := ScanDetailed(dir, false)
	if err != nil {
		t.Fatal(err)
	}
	if len(skipped) != 1 || skipped[0].File != "big.go" {
		t.Fatalf("skipped = %+v, want one entry for big.go", skipped)
	}
	if !strings.Contains(skipped[0].Reason, "too large") {
		t.Fatalf("skipped reason = %q, want it to name the size cap", skipped[0].Reason)
	}
}

// Judge r2 m2: Python dynamic hashlib loading — importlib and
// __import__ with a literal "hashlib" module name, plus a variable
// bound from a dynamic import.
func TestPythonDynamicHashlib(t *testing.T) {
	dir := t.TempDir()
	writeSeed(t, dir, "a.py", "import importlib\nimportlib.import_module(\"hashlib\").md5(b\"x\")\n__import__(\"hashlib\").sha1(b\"x\")\nh = importlib.import_module(\"hashlib\")\nh.sha256(b\"x\")\n")
	fs := scanCode(t, dir)
	algos := map[string]bool{}
	for _, f := range fs {
		if f.File == "a.py" {
			algos[f.Algorithm] = true
		}
	}
	for _, want := range []string{"MD5", "SHA-1", "SHA-256"} {
		if !algos[want] {
			t.Fatalf("want %s from dynamic hashlib loading, got %+v", want, fs)
		}
	}
}

// Judge r2 m2: JS template-literal algorithm names and concatenated
// computed property names.
func TestJSTemplateLiteralAndConcatAccess(t *testing.T) {
	dir := t.TempDir()
	writeSeed(t, dir, "a.js", "const crypto2 = require(\"crypto\");\ncrypto2.createHash(`md5`);\ncrypto2[\"create\"+\"Hash\"](\"sha256\");\n")
	fs := scanCode(t, dir)
	algos := map[string]bool{}
	for _, f := range fs {
		if f.File == "a.js" {
			algos[f.Algorithm] = true
		}
	}
	if !algos["MD5"] {
		t.Fatalf("want MD5 from createHash(`md5`), got %+v", fs)
	}
	if !algos["SHA-256"] {
		t.Fatalf("want SHA-256 from crypto[\"create\"+\"Hash\"], got %+v", fs)
	}
}

// Judge r2 m2: Go function-value alias — var Gen = rsa.GenerateKey;
// Gen(...) is the same crypto use, not an invisible call.
func TestGoFunctionValueAlias(t *testing.T) {
	dir := t.TempDir()
	writeSeed(t, dir, "a.go", "package a\n\nimport (\n\t\"crypto/rand\"\n\tr \"crypto/rsa\"\n)\n\nvar Gen = r.GenerateKey\n\nfunc f() {\n\t_, _ = Gen(rand.Reader, 2048)\n}\n")
	fs := scanCode(t, dir)
	if !hasAlgo(inFile(fs, "a.go"), "RSA-2048") {
		t.Fatalf("want RSA-2048 from aliased Gen(...) call, got %+v", fs)
	}
}
