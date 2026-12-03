// Command sign-feed is the maintainer's offline signing tool for
// signed registry feeds. It is NOT part of the pqc binary (there is
// deliberately no `sign` subcommand in the binary — signing is a
// manual maintainer step, and the private key must never be an input
// the shipped tool accepts).
//
// Usage:
//
//	go run scripts/sign-feed.go --key <privkey-file> --in registry.yaml --out registry.yaml.sig
//
// Key format (the one format this tool reads): the private-key file
// must contain the base64 encoding of the 64-byte Ed25519 private
// key (32-byte seed || 32-byte public key), one line, as written to
// ~/.pqc/signing.key when the maintainer keypair was generated. Raw
// (non-base64) key files are refused — one format, no guessing.
//
// The tool signs the exact feed bytes (no parsing, no canonicalisa-
// tion) and writes the base64 signature, one line, to --out. It
// prints the signing key's fingerprint to stdout so the maintainer
// can confirm the right key signed the feed. The private key is never
// printed, logged, or written anywhere else.
package main

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"flag"
	"fmt"
	"os"
	"strings"
)

func main() {
	keyFile := flag.String("key", "", "private-key file (base64 of the 64-byte Ed25519 private key, one line) — required")
	inFile := flag.String("in", "", "feed file to sign (registry YAML) — required")
	outFile := flag.String("out", "", "signature output file (base64, one line) — required")
	flag.Parse()
	if err := run(*keyFile, *inFile, *outFile); err != nil {
		fmt.Fprintln(os.Stderr, "sign-feed:", err)
		os.Exit(1)
	}
}

func run(keyFile, inFile, outFile string) error {
	if keyFile == "" || inFile == "" || outFile == "" {
		return fmt.Errorf("usage: go run scripts/sign-feed.go --key <privkey-file> --in registry.yaml --out registry.yaml.sig")
	}
	keyBytes, err := os.ReadFile(keyFile)
	if err != nil {
		return fmt.Errorf("read private key %s: %w", keyFile, err)
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(keyBytes)))
	if err != nil {
		return fmt.Errorf("private key %s is not valid base64 (want base64 of the 64-byte Ed25519 private key, one line): %v", keyFile, err)
	}
	if len(raw) != ed25519.PrivateKeySize {
		return fmt.Errorf("private key %s is %d bytes, want %d (base64 of the 64-byte Ed25519 private key: seed || public key)", keyFile, len(raw), ed25519.PrivateKeySize)
	}
	priv := ed25519.PrivateKey(raw)
	pub := priv.Public().(ed25519.PublicKey)

	feed, err := os.ReadFile(inFile)
	if err != nil {
		return fmt.Errorf("read feed %s: %w", inFile, err)
	}
	sig := ed25519.Sign(priv, feed)
	if err := os.WriteFile(outFile, []byte(base64.StdEncoding.EncodeToString(sig)+"\n"), 0o644); err != nil {
		return fmt.Errorf("write signature %s: %w", outFile, err)
	}
	sum := sha256.Sum256(pub)
	fmt.Printf("sign-feed: signed %s (%d bytes) with key fingerprint %s -> %s\n",
		inFile, len(feed), hex.EncodeToString(sum[:])[:16], outFile)
	return nil
}
