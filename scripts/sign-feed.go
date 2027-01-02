// Command sign-feed is the maintainer's offline signing tool for
// signed registry feeds. It is NOT part of the pqc binary (there is
// deliberately no `sign` subcommand in the binary — signing is a
// manual maintainer step, and private keys must never be inputs the
// shipped tool accepts).
//
// Usage (dual-sign, v1.4 — Ed25519 + ML-DSA-65):
//
//	go run scripts/sign-feed.go --key ~/.pqc/signing.key \
//	    --mldsa-key ~/.pqc/mldsa-signing.key \
//	    --in registry-2.1.0.yaml --out registry-2.1.0.yaml.sig
//
// Key generation (ML-DSA-65, refuses to overwrite):
//
//	go run scripts/sign-feed.go --gen-mldsa-key ~/.pqc/mldsa-signing.key \
//	    --mldsa-pub-out registry-mldsa.pub
//
// Key formats (the only formats this tool reads): the Ed25519 file
// holds base64 of the 64-byte private key (seed || public key), one
// line. The ML-DSA file holds base64 of the 32-byte seed, one line,
// mode 0600. Raw key files are refused — one format, no guessing.
//
// Transition: Ed25519 was deprecated Dec 30, 2026 and is disallowed
// for new signatures after 2027-12-31. Registry 2.1.0 is dual-signed
// and v1.4 verifiers require both halves under the maintainer keys;
// ML-DSA-65 becomes primary next cycle. The tool signs the exact
// feed bytes and writes labeled signature lines
// ("ed25519:<base64>", "mldsa65:<base64>"). Private keys are never
// printed, logged, or written anywhere else; only public-key
// fingerprints are printed.
package main

import (
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"flag"
	"fmt"
	"os"
	"strings"
)

func main() {
	keyFile := flag.String("key", "", "Ed25519 private-key file (base64 of the 64-byte private key, one line)")
	mldsaKeyFile := flag.String("mldsa-key", "", "ML-DSA-65 private-key file (base64 of the 32-byte seed, one line, 0600)")
	genMLDSA := flag.String("gen-mldsa-key", "", "generate a new ML-DSA-65 key at this path (0600, refuses to overwrite) and exit")
	mldsaPubOut := flag.String("mldsa-pub-out", "", "with --gen-mldsa-key: write the base64 public key here")
	inFile := flag.String("in", "", "feed file to sign (registry YAML)")
	outFile := flag.String("out", "", "signature output file")
	flag.Parse()
	var err error
	if *genMLDSA != "" {
		err = genKey(*genMLDSA, *mldsaPubOut)
	} else {
		err = run(*keyFile, *mldsaKeyFile, *inFile, *outFile)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "sign-feed:", err)
		os.Exit(1)
	}
}

func fingerprint(pub []byte) string {
	sum := sha256.Sum256(pub)
	return hex.EncodeToString(sum[:])
}

func genKey(keyPath, pubOut string) error {
	sk, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		return fmt.Errorf("generate ML-DSA-65 key: %w", err)
	}
	f, err := os.OpenFile(keyPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return fmt.Errorf("create ML-DSA key file %s (refusing to overwrite an existing key): %w", keyPath, err)
	}
	if _, err := f.WriteString(base64.StdEncoding.EncodeToString(sk.Bytes()) + "\n"); err != nil {
		f.Close()
		return fmt.Errorf("write ML-DSA key file: %w", err)
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.Chmod(keyPath, 0o600); err != nil {
		return err
	}
	pub := sk.PublicKey().Bytes()
	if pubOut != "" {
		if err := os.WriteFile(pubOut, []byte(base64.StdEncoding.EncodeToString(pub)+"\n"), 0o644); err != nil {
			return fmt.Errorf("write ML-DSA public key: %w", err)
		}
	}
	fmt.Printf("sign-feed: generated ML-DSA-65 key at %s (0600); public key %d bytes, sha256 fingerprint %s\n",
		keyPath, len(pub), fingerprint(pub))
	return nil
}

func loadEd25519(path string) (ed25519.PrivateKey, error) {
	keyBytes, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read private key %s: %w", path, err)
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(keyBytes)))
	if err != nil {
		return nil, fmt.Errorf("private key %s is not valid base64 (want base64 of the 64-byte Ed25519 private key, one line): %v", path, err)
	}
	if len(raw) != ed25519.PrivateKeySize {
		return nil, fmt.Errorf("private key %s is %d bytes, want %d", path, len(raw), ed25519.PrivateKeySize)
	}
	return ed25519.PrivateKey(raw), nil
}

func loadMLDSA(path string) (*mldsa.PrivateKey, error) {
	keyBytes, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read ML-DSA key %s: %w", path, err)
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(keyBytes)))
	if err != nil {
		return nil, fmt.Errorf("ML-DSA key %s is not valid base64 (want base64 of the 32-byte seed, one line): %v", path, err)
	}
	sk, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), raw)
	if err != nil {
		return nil, fmt.Errorf("ML-DSA key %s is invalid: %w", path, err)
	}
	return sk, nil
}

func run(keyFile, mldsaKeyFile, inFile, outFile string) error {
	if inFile == "" || outFile == "" || (keyFile == "" && mldsaKeyFile == "") {
		return fmt.Errorf("usage: go run scripts/sign-feed.go --key <ed25519-key> --mldsa-key <mldsa-key> --in registry.yaml --out registry.yaml.sig")
	}
	feed, err := os.ReadFile(inFile)
	if err != nil {
		return fmt.Errorf("read feed %s: %w", inFile, err)
	}
	var lines []string
	var fps []string
	if keyFile != "" {
		priv, err := loadEd25519(keyFile)
		if err != nil {
			return err
		}
		sig := ed25519.Sign(priv, feed)
		lines = append(lines, "ed25519:"+base64.StdEncoding.EncodeToString(sig))
		fps = append(fps, "ed25519 "+fingerprint(priv.Public().(ed25519.PublicKey))[:16])
	}
	if mldsaKeyFile != "" {
		sk, err := loadMLDSA(mldsaKeyFile)
		if err != nil {
			return err
		}
		sig, err := sk.Sign(nil, feed, nil)
		if err != nil {
			return fmt.Errorf("ML-DSA-65 sign: %w", err)
		}
		lines = append(lines, "mldsa65:"+base64.StdEncoding.EncodeToString(sig))
		fps = append(fps, "mldsa65 "+fingerprint(sk.PublicKey().Bytes()))
	}
	if err := os.WriteFile(outFile, []byte(strings.Join(lines, "\n")+"\n"), 0o644); err != nil {
		return fmt.Errorf("write signature %s: %w", outFile, err)
	}
	fmt.Printf("sign-feed: signed %s (%d bytes) with %s -> %s\n",
		inFile, len(feed), strings.Join(fps, ", "), outFile)
	return nil
}
