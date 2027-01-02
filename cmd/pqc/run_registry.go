package main

import (
	"encoding/base64"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"

	"github.com/tamtunnel/pqc-scan/internal/model"
	"github.com/tamtunnel/pqc-scan/internal/registry"
)

// runRegistry implements `pqc registry update` (v1.1 watch). Wired
// into main.go's switch (case "registry"). runRegistry receives
// args[1:] of the top-level command, i.e. everything after
// "registry".
//
//	pqc registry update <path-or-url> [--store dir] [--verify-key file] [--allow-feed-gap] [--scan file]
//
// A local path makes no network call. A URL (http/https) is fetched
// with the default HTTP client (which honours proxy env); the
// signature is fetched from the sibling URL (<url>.sig), and a fetch
// failure is loud with no fallback to any cached feed. A local path's
// signature is the sibling file (<path>.sig). The feed is verified
// (signature, version monotonicity, hash chain, strict parser,
// inventory removal, feed date) and only then installed into the
// store (default $HOME/.pqc). On success it prints the installed
// version and hash; on failure it prints the failed check to stderr,
// exits 1, and the old store is kept.
//
// Check 5 (inventory removal) needs an inventory to protect: pass
// --scan <scan.json> and the feed is refused when it removes any
// algorithm the scan's inventory uses. Without --scan, check 5 is
// skipped at install time — the update has no inventory to protect
// — and W-12 is the backstop: watch and rescore refuse a registry
// that no longer covers the stored inventory (m1, judge r7).
//
// Exit codes: 0 installed, 1 verification/install failure, 2 bad
// flags or usage.
func runRegistry(args []string) int {
	if len(args) == 0 || args[0] != "update" {
		fmt.Fprintf(stderr, "pqc registry: usage: pqc registry update <path-or-url> [--store dir] [--verify-key file] [--allow-feed-gap] [--scan file]\n")
		return 2
	}
	fs := newFlagSet("registry update")
	storeDir := fs.String("store", "", "store directory (default $HOME/.pqc)")
	verifyKeyFile := fs.String("verify-key", "", "base64 public-key file to verify against instead of the embedded maintainer key")
	allowGap := fs.Bool("allow-feed-gap", false, "accept a feed whose previous_hash does not match the last-applied feed (loud warning; the gap is recorded in feed-state.json)")
	scanFile := fs.String("scan", "", "scan.json whose inventory check 5 protects (refuse a feed that removes any algorithm the scan uses); without it check 5 is skipped and W-12 is the backstop")
	pos, err := parseFlags(fs, args[1:], map[string]bool{"store": true, "verify-key": true, "scan": true})
	if err != nil {
		fmt.Fprintf(stderr, "pqc registry update: %v\n", err)
		fmt.Fprintf(stderr, "pqc registry: usage: pqc registry update <path-or-url> [--store dir] [--verify-key file] [--allow-feed-gap] [--scan file]\n")
		return 2
	}
	if len(pos) != 1 {
		fmt.Fprintf(stderr, "pqc registry update: exactly one <path-or-url> is required\n")
		fmt.Fprintf(stderr, "pqc registry: usage: pqc registry update <path-or-url> [--store dir] [--verify-key file] [--allow-feed-gap] [--scan file]\n")
		return 2
	}
	src := pos[0]

	// Resolve the trusted key: --verify-key overrides the embedded
	// maintainer key wherever verification happens.
	key, err := resolveVerifyKey(*verifyKeyFile)
	if err != nil {
		fmt.Fprintf(stderr, "pqc registry update: %v\n", err)
		return 1
	}

	// Resolve the store directory.
	store := *storeDir
	if store == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			fmt.Fprintf(stderr, "pqc registry update: cannot determine $HOME for the default store: %v\n", err)
			return 1
		}
		store = filepath.Join(home, ".pqc")
	}

	// Resolve the feed + signature to local files. A URL is fetched
	// (feed and sibling .sig) into temp files; a local path is used
	// as-is, with its sibling .sig. No fallback to any cached feed.
	var feedPath, sigPath string
	var cleanup []string
	defer func() {
		for _, f := range cleanup {
			os.Remove(f)
		}
	}()
	if isFeedURL(src) {
		feedPath, sigPath, err = fetchFeedURL(src)
		if err != nil {
			fmt.Fprintf(stderr, "pqc registry update: %v\n", err)
			return 1
		}
		cleanup = append(cleanup, feedPath, sigPath)
	} else {
		feedPath = src
		sigPath = src + ".sig"
	}

	// Check 5's inventory (m1, judge r7): when --scan is given,
	// the feed is refused if it removes any algorithm the scan's
	// inventory uses. Without --scan there is no inventory to
	// protect at install time and check 5 is skipped; W-12 is
	// the backstop (watch/rescore refuse a registry that no
	// longer covers the stored inventory).
	var inventoryIDs map[string]bool
	if *scanFile != "" {
		stored, serr := loadStoredScan(*scanFile)
		if serr != nil {
			fmt.Fprintf(stderr, "pqc registry update: %v\n", serr)
			return 1
		}
		inventoryIDs = inventoryIDsOf(stored)
	}

	state, err := registry.InstallFeed(feedPath, sigPath, store, key, *allowGap, inventoryIDs)
	if err != nil {
		// The error names the failed check (or the missing .sig, or
		// the inconsistent store). The old store is kept.
		fmt.Fprintf(stderr, "pqc registry update: refused: %v\n", err)
		return 1
	}
	if state.MLDSAKeyFingerprint != "" {
		fmt.Fprintf(stdout, "pqc registry: installed version %s (sha256 %s, ed25519 key fingerprint %s, mldsa65 key fingerprint %s) in %s\n",
			state.Version, state.Hash, state.KeyFingerprint, state.MLDSAKeyFingerprint, store)
	} else {
		fmt.Fprintf(stdout, "pqc registry: installed version %s (sha256 %s, ed25519 key fingerprint %s) in %s\n",
			state.Version, state.Hash, state.KeyFingerprint, store)
	}
	if state.Gap {
		fmt.Fprintf(stdout, "pqc registry: note: installed with a hash-chain gap from version %s (--allow-feed-gap); recorded in feed-state.json\n", state.GapFrom)
	}
	return 0
}

// resolveVerifyKey returns the key to verify against: the base64
// public key in verifyKeyFile when given, else the embedded
// maintainer key.
func resolveVerifyKey(verifyKeyFile string) ([]byte, error) {
	if verifyKeyFile == "" {
		return registry.TrustedKey()
	}
	b, err := os.ReadFile(verifyKeyFile)
	if err != nil {
		return nil, fmt.Errorf("read --verify-key %s: %w", verifyKeyFile, err)
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(b)))
	if err != nil {
		return nil, fmt.Errorf("--verify-key %s is not valid base64: %v", verifyKeyFile, err)
	}
	if len(raw) != 32 {
		return nil, fmt.Errorf("--verify-key %s is %d bytes, want a 32-byte Ed25519 public key", verifyKeyFile, len(raw))
	}
	return raw, nil
}

// inventoryIDsOf returns the distinct algorithm IDs in a stored
// scan — the inventory check 5 guards against removing. It is
// the same inventory W-12 re-derives at watch/rescore time.
func inventoryIDsOf(stored model.ScanResult) map[string]bool {
	ids := make(map[string]bool, len(stored.Findings))
	for _, f := range stored.Findings {
		ids[f.Algorithm] = true
	}
	return ids
}

// isFeedURL reports whether src is an http/https URL (a local path
// makes no network call).
func isFeedURL(src string) bool {
	return strings.HasPrefix(src, "http://") || strings.HasPrefix(src, "https://")
}

// maxFeedBytes caps a fetched feed: a registry is small, and an
// unbounded read from a URL the user passed would let a hostile
// server stream forever.
const maxFeedBytes = 16 << 20 // 16 MiB

// fetchFeedURL downloads the feed at feedURL and its sibling
// signature at feedURL+".sig" into temp files, returning their paths.
// Any fetch failure is loud and there is no fallback to a cached
// feed: the caller exits 1 and the old store is kept.
func fetchFeedURL(feedURL string) (feedPath, sigPath string, err error) {
	if _, err := url.Parse(feedURL); err != nil {
		return "", "", fmt.Errorf("invalid feed URL %q: %w", feedURL, err)
	}
	feedBytes, err := fetchOne(feedURL)
	if err != nil {
		return "", "", err
	}
	sigBytes, err := fetchOne(feedURL + ".sig")
	if err != nil {
		return "", "", fmt.Errorf("fetch signature %s: %w", feedURL+".sig", err)
	}
	feedPath, err = writeTempFeed(feedBytes)
	if err != nil {
		return "", "", err
	}
	sigPath, err = writeTempFeed(sigBytes)
	if err != nil {
		os.Remove(feedPath)
		return "", "", err
	}
	return feedPath, sigPath, nil
}

// fetchOne GETs u with the default client (proxy env honoured) and
// returns the body. A non-200 status or a transport error is a loud
// failure, never a silent fallback.
func fetchOne(u string) ([]byte, error) {
	resp, err := http.Get(u)
	if err != nil {
		return nil, fmt.Errorf("fetch %s: %w (no fallback to any cached feed)", u, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("fetch %s: server returned %s (no fallback to any cached feed)", u, resp.Status)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, maxFeedBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", u, err)
	}
	if len(b) > maxFeedBytes {
		return nil, fmt.Errorf("fetch %s: feed exceeds %d bytes", u, maxFeedBytes)
	}
	return b, nil
}

// writeTempFeed writes b to a temp file (removed by the caller) and
// returns its path.
func writeTempFeed(b []byte) (string, error) {
	f, err := os.CreateTemp("", "pqc-feed-*")
	if err != nil {
		return "", fmt.Errorf("create temp file for fetched feed: %w", err)
	}
	if _, err := f.Write(b); err != nil {
		f.Close()
		os.Remove(f.Name())
		return "", fmt.Errorf("write temp file for fetched feed: %w", err)
	}
	if err := f.Close(); err != nil {
		os.Remove(f.Name())
		return "", fmt.Errorf("close temp file for fetched feed: %w", err)
	}
	return f.Name(), nil
}
