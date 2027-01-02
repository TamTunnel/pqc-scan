// Signed feed verification and store (v1.1 watch).
//
// A feed is the registry YAML itself (same v2 schema, same strict
// parser) plus a detached Ed25519 signature in a sibling .sig file
// (base64, one line) and a feed manifest block (see model.FeedManifest)
// forming a hash chain across releases. VerifyFeed runs the six
// checks from ASSESSMENT-watch-v1.1.md §4, in order; InstallFeed
// installs a verified feed into a store directory; LoadStore loads a
// store and proves the registry file still matches the recorded hash.
package registry

import (
	"bytes"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
)

// FeedState is the last-applied feed state, stored as feed-state.json
// in the store directory. Version/Hash/KeyFingerprint/Date describe
// the feed that is installed; KeyPublicKey is the base64 public key
// the feed verified under (the fingerprint alone is 16 hex chars —
// too weak a binding to verify against, so the full key is recorded
// and load-time verification checks byte equality against the trusted
// key); PreviousHash is the installed feed's manifest previous_hash
// ("" for a manifest-less feed), so the hash chain can be re-checked
// at load. LastError records the most recent verification failure
// ("" when the last update succeeded). Gap/GapFrom record a
// hash-chain gap accepted via --allow-feed-gap: Gap is true when the
// installed feed's previous_hash did not match the previously applied
// feed's hash (or the feed carried no manifest), GapFrom is the
// version jumped from. A failed install never changes
// Version/Hash/KeyFingerprint/Date — only LastError is updated, so
// the failure is visible in the store without changing what is
// trusted — and the registry and signature files are left untouched.
type FeedState struct {
	Version        string `json:"version"`
	Hash           string `json:"hash"`            // SHA-256 hex of the installed feed's exact bytes
	KeyFingerprint string `json:"key_fingerprint"` // KeyFingerprint of the key the feed verified under
	KeyPublicKey   string `json:"key_public_key,omitempty"`
	Date           string `json:"date"` // feed manifest date ("" for a manifest-less feed)
	PreviousHash   string `json:"previous_hash,omitempty"`
	LastError      string `json:"last_error"` // "" when the last update succeeded
	Gap            bool   `json:"gap,omitempty"`
	GapFrom        string `json:"gap_from,omitempty"`
	// ML-DSA-65 half of a dual-signed install (v1.4): fingerprint
	// and full public key, mirroring the Ed25519 binding. Empty
	// for pre-dual (Ed25519-only) installs.
	MLDSAKeyFingerprint string `json:"mldsa_key_fingerprint,omitempty"`
	MLDSAPublicKey      string `json:"mldsa_public_key,omitempty"`
}

// ErrFeedAlreadyApplied is returned by VerifyFeed when the feed's
// version equals the last-applied version and the bytes are identical:
// a no-op, reported as an error — not a silent success — so callers
// can distinguish "nothing to do" from a failed check. InstallFeed
// does not record it as a LastError: the store is already correct.
var ErrFeedAlreadyApplied = errors.New("feed is already applied")

// KeyFingerprint is the first 16 hex chars of SHA-256(pubkey bytes).
// It is recorded in feed-state.json so a silently-swapped key is
// visible, and printed whenever a feed verifies.
func KeyFingerprint(pub ed25519.PublicKey) string {
	return keyFingerprintBytes(pub)
}

func keyFingerprintBytes(pub []byte) string {
	sum := sha256.Sum256(pub)
	return hex.EncodeToString(sum[:])[:16]
}

// feedSignatures is a parsed .sig file. Legacy form (pre-v1.4): one
// base64 line, the Ed25519 signature. Dual form (v1.4): labeled
// lines "ed25519:<base64>" and "mldsa65:<base64>". Unknown labels
// and duplicates are refused — a signature file is trust input.
type feedSignatures struct {
	ed25519 []byte
	mldsa65 []byte
}

func parseFeedSignatures(sigBytes []byte) (feedSignatures, error) {
	var out feedSignatures
	for _, line := range strings.Split(string(sigBytes), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		label, b64 := "ed25519", line
		if i := strings.Index(line, ":"); i >= 0 {
			label, b64 = line[:i], strings.TrimSpace(line[i+1:])
		}
		raw, err := base64.StdEncoding.DecodeString(b64)
		if err != nil {
			return out, fmt.Errorf("check 1 (signature): %s signature is not valid base64: %v", label, err)
		}
		switch label {
		case "ed25519":
			if out.ed25519 != nil {
				return out, fmt.Errorf("check 1 (signature): duplicate ed25519 signature")
			}
			if len(raw) != ed25519.SignatureSize {
				return out, fmt.Errorf("check 1 (signature): Ed25519 signature is %d bytes, want %d", len(raw), ed25519.SignatureSize)
			}
			out.ed25519 = raw
		case "mldsa65":
			if out.mldsa65 != nil {
				return out, fmt.Errorf("check 1 (signature): duplicate mldsa65 signature")
			}
			if len(raw) != mldsa.MLDSA65SignatureSize {
				return out, fmt.Errorf("check 1 (signature): ML-DSA-65 signature is %d bytes, want %d", len(raw), mldsa.MLDSA65SignatureSize)
			}
			out.mldsa65 = raw
		default:
			return out, fmt.Errorf("check 1 (signature): unknown signature label %q (want ed25519 or mldsa65)", label)
		}
	}
	if out.ed25519 == nil && out.mldsa65 == nil {
		return out, fmt.Errorf("check 1 (signature): signature file is empty")
	}
	return out, nil
}

// verifySignatures runs check 1 over the exact feed bytes.
// requireBoth (maintainer-key verification of a >=2.1.0 feed)
// demands a valid Ed25519 AND a valid ML-DSA-65 signature: neither
// half alone is enough during the transition. Otherwise every
// signature present must verify, and a present ML-DSA signature
// with no ML-DSA key to verify it against is refused, never ignored.
func verifySignatures(feedBytes, sigBytes []byte, edKey ed25519.PublicKey, mldsaKey *mldsa.PublicKey, requireBoth bool) error {
	sigs, err := parseFeedSignatures(sigBytes)
	if err != nil {
		return err
	}
	if requireBoth && (sigs.ed25519 == nil || sigs.mldsa65 == nil) {
		return fmt.Errorf("check 1 (signature): this feed must be dual-signed (Ed25519 + ML-DSA-65) under the maintainer keys — ML-DSA-65 is primary next cycle and Ed25519 alone no longer suffices")
	}
	if sigs.ed25519 == nil && !requireBoth && mldsaKey == nil {
		return fmt.Errorf("check 1 (signature): no Ed25519 signature present")
	}
	if sigs.ed25519 != nil {
		if len(edKey) != ed25519.PublicKeySize {
			return fmt.Errorf("trusted key is not a valid Ed25519 public key (%d bytes, want %d)", len(edKey), ed25519.PublicKeySize)
		}
		if !ed25519.Verify(edKey, feedBytes, sigs.ed25519) {
			return fmt.Errorf("check 1 (signature): Ed25519 signature does not verify against the trusted key (fingerprint %s) — the feed was not signed by the trusted key, or it was tampered with after signing", KeyFingerprint(edKey))
		}
	}
	if sigs.mldsa65 != nil {
		if mldsaKey == nil {
			return fmt.Errorf("check 1 (signature): feed carries an ML-DSA-65 signature but no ML-DSA verifying key was supplied — refusing to ignore it")
		}
		if err := mldsa.Verify(mldsaKey, feedBytes, sigs.mldsa65, nil); err != nil {
			return fmt.Errorf("check 1 (signature): ML-DSA-65 signature does not verify against the trusted ML-DSA key (fingerprint %s) — the feed was not signed by the trusted key, or it was tampered with after signing", MLDSAKeyFingerprint(mldsaKey))
		}
	}
	return nil
}

// isMaintainerKey reports whether edKey is the embedded maintainer
// Ed25519 key (dual-sign requirements apply only there; a custom
// --verify-key feed follows the custom key's own policy).
func isMaintainerKey(edKey ed25519.PublicKey) bool {
	pin, err := TrustedKey()
	return err == nil && bytes.Equal(pin, edKey)
}

// maintainerMLDSAKey returns the pinned ML-DSA key when edKey is
// the maintainer key, else nil.
func maintainerMLDSAKey(edKey ed25519.PublicKey) *mldsa.PublicKey {
	if !isMaintainerKey(edKey) {
		return nil
	}
	pk, err := TrustedMLDSAKey()
	if err != nil {
		return nil
	}
	return pk
}

// sha256Hex returns the lowercase hex SHA-256 of b.
func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// CompareVersions compares dotted-numeric versions ("2.0.1" vs
// "2.0.2"): numeric segments compare numerically (2.0.10 > 2.0.9), a
// missing segment counts as 0, and a non-numeric segment compares
// lexically. Returns -1, 0 or 1. Exported: load-time rollback checks
// in rescore/watch and the alert-preservation rule compare versions
// with the same ordering install-time check 2 uses.
func CompareVersions(a, b string) int {
	as := strings.Split(a, ".")
	bs := strings.Split(b, ".")
	n := len(as)
	if len(bs) > n {
		n = len(bs)
	}
	for i := 0; i < n; i++ {
		var av, bv string
		if i < len(as) {
			av = as[i]
		}
		if i < len(bs) {
			bv = bs[i]
		}
		if av == bv {
			continue
		}
		ai, aerr := strconv.Atoi(av)
		bi, berr := strconv.Atoi(bv)
		if aerr == nil && berr == nil {
			if ai < bi {
				return -1
			}
			return 1
		}
		if av < bv {
			return -1
		}
		return 1
	}
	return 0
}

// VerifyFeed runs the six feed checks from ASSESSMENT-watch-v1.1.md §4
// against feedBytes, with sigBytes the contents of the sibling .sig
// file (base64, one line). trustedKey is the key the feed must verify
// under (the embedded maintainer key, or a --verify-key key). prev is
// the last-applied state (nil = no previous feed, i.e. a first
// install). inventoryIDs names the algorithms in the caller's
// inventory; a feed removing one of them is a hard error (an empty or
// nil map skips the check — the caller has no inventory to protect).
// allowGap bypasses ONLY check 3, loudly on stderr.
//
// Check order, and why it is not literally 1-2-3-4-5-6: the signature
// (1) is verified first, over the raw bytes, with no parsing. Checks
// 2, 3, 5 and 6 need parsed fields (version, manifest, algorithm
// set, date), so the feed is parsed next and a parse failure is
// reported as check 4 at that point — before any check that depends
// on the parse. Every failure names its check; a feed failing any
// check is refused and nothing is installed.
//
// The checks:
//  1. Ed25519 signature verifies over the exact feed bytes.
//  2. Feed version is strictly greater than prev.Version (rollback
//     protection). Equal version with different bytes is refused;
//     equal version with identical bytes returns
//     ErrFeedAlreadyApplied (a no-op error, not a silent success).
//  3. Feed.PreviousHash equals the SHA-256 hex of the previously
//     applied feed bytes (chain continuity). A feed with no manifest
//     cannot prove continuity once a state exists, so it fails this
//     check too. --allow-feed-gap bypasses this check only, warns
//     loudly on stderr, and the gap is recorded in the state by
//     InstallFeed.
//  4. The feed parses under the strict registry parser (unknown
//     fields, bad replacement candidates, and a confidence value
//     without confidence_source/confidence_date are all load errors).
//  5. No algorithm in inventoryIDs is removed by the feed.
//  6. Feed.Date is not in the future by more than 24h skew (parsed
//     as YYYY-MM-DD; an unparseable date is an error). A
//     manifest-less feed has no date to check, so this check is
//     skipped for it.
func VerifyFeed(feedBytes, sigBytes []byte, trustedKey ed25519.PublicKey, prev *FeedState, inventoryIDs map[string]bool, allowGap bool) error {
	return VerifyFeedDual(feedBytes, sigBytes, trustedKey, maintainerMLDSAKey(trustedKey), prev, inventoryIDs, allowGap)
}

// VerifyFeedDual is VerifyFeed with an explicit ML-DSA-65 verifying
// key. Under the maintainer keys a feed at registry >= 2.1.0 (or
// carrying min_binary_version) must be dual-signed: both halves
// valid. ML-DSA-65 becomes primary next cycle; this cycle neither
// half alone suffices.
func VerifyFeedDual(feedBytes, sigBytes []byte, trustedKey ed25519.PublicKey, mldsaKey *mldsa.PublicKey, prev *FeedState, inventoryIDs map[string]bool, allowGap bool) error {
	if len(trustedKey) != ed25519.PublicKeySize {
		return fmt.Errorf("trusted key is not a valid Ed25519 public key (%d bytes, want %d)", len(trustedKey), ed25519.PublicKeySize)
	}

	// Check 1 — signatures, over the exact feed bytes, before any
	// parsing. The dual requirement depends on the parsed version,
	// so check 1 runs in two passes: every signature present must
	// verify now; after parsing, a maintainer >=2.1.0 feed missing
	// either half is refused (still check 1).
	if err := verifySignatures(feedBytes, sigBytes, trustedKey, mldsaKey, false); err != nil {
		return err
	}

	// Check 4 — strict parse. This must come before checks 2, 3, 5
	// and 6, which all need parsed fields; the signature above is the
	// only check that needs no parsing.
	reg, err := LoadFromBytes(feedBytes)
	if err != nil {
		return fmt.Errorf("check 4 (strict parser): feed does not parse under the strict registry parser: %w", err)
	}
	if mldsaKey != nil && (CompareVersions(reg.Version, "2.1.0") >= 0 || reg.MinBinaryVersion != "") {
		if err := verifySignatures(feedBytes, sigBytes, trustedKey, mldsaKey, true); err != nil {
			return err
		}
	}

	// Check 2 — version monotonicity (rollback protection).
	if prev != nil {
		switch cmp := CompareVersions(reg.Version, prev.Version); {
		case cmp < 0:
			return fmt.Errorf("check 2 (rollback protection): feed version %s is older than last-applied version %s — refusing a rolled-back feed", reg.Version, prev.Version)
		case cmp == 0:
			if sha256Hex(feedBytes) == prev.Hash {
				return fmt.Errorf("check 2 (rollback protection): feed version %s is already applied (identical bytes); nothing to install: %w", reg.Version, ErrFeedAlreadyApplied)
			}
			return fmt.Errorf("check 2 (rollback protection): feed version %s equals the last-applied version but the content differs — same version, different content is a tampered feed", reg.Version)
		}
	}

	// Check 3 — hash-chain continuity.
	if prev != nil {
		gap := reg.Feed == nil || reg.Feed.PreviousHash != prev.Hash
		if gap {
			if !allowGap {
				if reg.Feed == nil {
					return fmt.Errorf("check 3 (hash chain): feed has no feed manifest, so chain continuity cannot be verified against last-applied version %s (hash %s)", prev.Version, prev.Hash)
				}
				return fmt.Errorf("check 3 (hash chain): feed previous_hash %s does not match the hash of the last-applied feed (version %s, hash %s) — the feed chain has a gap; re-run with --allow-feed-gap to accept it explicitly", reg.Feed.PreviousHash, prev.Version, prev.Hash)
			}
			fmt.Fprintf(os.Stderr, "pqc registry: WARNING: --allow-feed-gap: accepting feed version %s despite a hash-chain gap (last-applied version %s, hash %s); the gap is recorded in feed-state.json, not hidden\n", reg.Version, prev.Version, prev.Hash)
		}
	}

	// Check 5 — no inventory algorithm removed.
	if len(inventoryIDs) > 0 {
		have := make(map[string]bool, len(reg.Algorithms))
		for _, e := range reg.Algorithms {
			have[e.ID] = true
		}
		var missing []string
		for id := range inventoryIDs {
			if !have[id] {
				missing = append(missing, id)
			}
		}
		if len(missing) > 0 {
			sort.Strings(missing)
			return fmt.Errorf("check 5 (inventory removal): feed removes algorithm(s) present in the inventory: %s — a registry without them cannot score them; re-scan, or supply a registry that covers them", strings.Join(missing, ", "))
		}
	}

	// Check 6 — feed date is not (more than 24h) in the future.
	if reg.Feed != nil {
		d, err := time.Parse("2006-01-02", reg.Feed.Date)
		if err != nil {
			return fmt.Errorf("check 6 (feed date): feed date %q is not a valid YYYY-MM-DD date: %v", reg.Feed.Date, err)
		}
		if d.After(time.Now().Add(24 * time.Hour)) {
			return fmt.Errorf("check 6 (feed date): feed date %s is more than 24h in the future — a feed is not a time machine", reg.Feed.Date)
		}
	}

	return nil
}

// --- feed store ---
//
// Layout in storeDir:
//   registry.yaml      the installed feed bytes, verbatim
//   registry.yaml.sig  the detached signature (base64, one line)
//   feed-state.json    the FeedState of the installed feed
//
// InstallFeed replaces all three atomically (write temp + rename,
// state last — the state file is the commit point: a crash before it
// leaves LoadStore's hash check to catch the mismatch, never silent
// use). A failed install leaves the registry and signature files
// untouched and the state's trust fields (version, hash, key
// fingerprint, date) unchanged; only LastError is updated, so the
// failure is visible in the store.

// InstallFeed reads the feed at feedPath and its detached signature at
// sigPath, runs VerifyFeed against the store's current state, and only
// on success atomically installs the feed as the store's registry. It
// returns the new FeedState. key is the trusted key (embedded
// maintainer key, or a --verify-key key); allowGap bypasses only
// check 3; inventoryIDs is the caller's inventory for check 5
// (nil/empty skips it — `pqc registry update` has no inventory to
// protect; rescore/watch enforce removal against the stored scan).
//
// A store with a registry but no state (or vice versa) is
// inconsistent and the install is refused — the only fresh-install
// case is a store directory holding neither file. A registry whose
// hash does not match the recorded state is likewise refused: the
// store may have been tampered with or partially updated.
func InstallFeed(feedPath, sigPath string, storeDir string, key ed25519.PublicKey, allowGap bool, inventoryIDs map[string]bool) (*FeedState, error) {
	return InstallFeedDual(feedPath, sigPath, storeDir, key, maintainerMLDSAKey(key), allowGap, inventoryIDs)
}

// InstallFeedDual is InstallFeed with an explicit ML-DSA-65 key.
func InstallFeedDual(feedPath, sigPath string, storeDir string, key ed25519.PublicKey, mldsaKey *mldsa.PublicKey, allowGap bool, inventoryIDs map[string]bool) (*FeedState, error) {
	if len(key) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("trusted key is not a valid Ed25519 public key (%d bytes, want %d)", len(key), ed25519.PublicKeySize)
	}
	feedBytes, err := os.ReadFile(feedPath)
	if err != nil {
		return nil, fmt.Errorf("read feed %s: %w", feedPath, err)
	}
	sigBytes, err := os.ReadFile(sigPath)
	if err != nil {
		return nil, fmt.Errorf("read signature %s: %w (a feed with no .sig file is refused — see check 1)", sigPath, err)
	}

	regPath := filepath.Join(storeDir, "registry.yaml")
	sigStorePath := filepath.Join(storeDir, "registry.yaml.sig")
	statePath := filepath.Join(storeDir, "feed-state.json")

	prev, err := loadStoreStateForInstall(regPath, statePath)
	if err != nil {
		return nil, err
	}

	// VerifyFeed first (checks 1-6); recordFailure before returning
	// on a failed install, because a failed install must leave the
	// installed registry untouched but must not hide the failure.
	// The no-op case is not a failure: the store is already correct.
	if err := VerifyFeedDual(feedBytes, sigBytes, key, mldsaKey, prev, inventoryIDs, allowGap); err != nil {
		if prev != nil && !errors.Is(err, ErrFeedAlreadyApplied) {
			recordFailure(statePath, prev, err)
		}
		return nil, err
	}

	// Re-parse (already verified above; a failure here would be an
	// internal inconsistency, not a feed problem).
	reg, err := LoadFromBytes(feedBytes)
	if err != nil {
		return nil, fmt.Errorf("re-parse verified feed: %w", err)
	}
	newState := &FeedState{
		Version:        reg.Version,
		Hash:           sha256Hex(feedBytes),
		KeyFingerprint: KeyFingerprint(key),
		KeyPublicKey:   base64.StdEncoding.EncodeToString(key),
		LastError:      "",
	}
	if sigs, serr := parseFeedSignatures(sigBytes); serr == nil && sigs.mldsa65 != nil && mldsaKey != nil {
		newState.MLDSAKeyFingerprint = MLDSAKeyFingerprint(mldsaKey)
		newState.MLDSAPublicKey = base64.StdEncoding.EncodeToString(mldsaKey.Bytes())
	}
	if reg.Feed != nil {
		newState.Date = reg.Feed.Date
		newState.PreviousHash = reg.Feed.PreviousHash
	}
	if prev != nil && (reg.Feed == nil || reg.Feed.PreviousHash != prev.Hash) {
		// Could only have passed check 3 with --allow-feed-gap.
		newState.Gap = true
		newState.GapFrom = prev.Version
	}

	if err := os.MkdirAll(storeDir, 0o755); err != nil {
		return nil, fmt.Errorf("create store dir %s: %w", storeDir, err)
	}
	if err := writeAtomic(regPath, feedBytes, 0o644); err != nil {
		return nil, fmt.Errorf("install registry.yaml: %w", err)
	}
	// Canonical .sig form: the signature text as supplied.
	sigCanonical := strings.TrimSpace(string(sigBytes)) + "\n"
	if err := writeAtomic(sigStorePath, []byte(sigCanonical), 0o644); err != nil {
		return nil, fmt.Errorf("install registry.yaml.sig: %w", err)
	}
	// State last: the commit point.
	if err := writeFeedState(statePath, newState); err != nil {
		return nil, fmt.Errorf("install feed-state.json: %w", err)
	}
	return newState, nil
}

// loadStoreStateForInstall returns the store's current FeedState, or
// nil for a fresh store (neither file present). It refuses an
// inconsistent store: exactly one of registry/state present, a
// corrupt state file, or a registry whose hash does not match the
// recorded state.
func loadStoreStateForInstall(regPath, statePath string) (*FeedState, error) {
	_, regErr := os.Stat(regPath)
	_, stateErr := os.Stat(statePath)
	regExists := regErr == nil
	stateExists := stateErr == nil
	if regErr != nil && !os.IsNotExist(regErr) {
		return nil, fmt.Errorf("stat %s: %w", regPath, regErr)
	}
	if stateErr != nil && !os.IsNotExist(stateErr) {
		return nil, fmt.Errorf("stat %s: %w", statePath, stateErr)
	}
	if !regExists && !stateExists {
		return nil, nil
	}
	if regExists != stateExists {
		return nil, fmt.Errorf("store inconsistent: %s present but %s missing (or vice versa) — the store may have been tampered with or partially updated; delete the store directory and re-run `pqc registry update` to start fresh", regPath, statePath)
	}
	state, err := readFeedState(statePath)
	if err != nil {
		return nil, err
	}
	regBytes, err := os.ReadFile(regPath)
	if err != nil {
		return nil, fmt.Errorf("read installed registry %s: %w", regPath, err)
	}
	if state.Hash == "" || sha256Hex(regBytes) != state.Hash {
		return nil, fmt.Errorf("store inconsistent: installed registry %s hash %s does not match feed-state.json hash %s — the store may have been tampered with or partially updated; re-run `pqc registry update`", regPath, sha256Hex(regBytes), state.Hash)
	}
	return state, nil
}

// LoadStore loads the store's registry (strict parser) and
// re-verifies, at load time, exactly what install verifies — this is
// the single load path both `pqc rescore` and `pqc watch` use, before
// any output is produced. Trust is established at install and never
// re-checked was the v1.1 judge's root finding (M1–M3): a store is
// only bytes on disk, and bytes can be rewritten with a recomputed
// hash. So a load re-checks, in order:
//   - the registry file's SHA-256 against feed-state.json's hash
//     (a mismatch is a loud store-inconsistent error, never silent
//     use; a store with no registry installed is an error, not an
//     empty registry — there is no fallback to the embedded
//     registry);
//   - the recorded key fingerprint against the trusted key (a
//     mismatch is a possible silent key swap: loud error);
//   - the recorded public key itself (persisted at install):
//     byte-equality against the trusted key — the 16-hex fingerprint
//     alone is too weak a binding to verify against, and a store
//     installed by an older version without a recorded key is
//     refused (re-run `pqc registry update`);
//   - the detached signature in registry.yaml.sig against the
//     trusted key over the exact registry bytes (install check 1 at
//     load — a stale .sig, or a signature by any other key, is
//     refused);
//   - the state against the signed bytes: feed-state.json's version
//     and feed date must equal the signed registry's, and a recorded
//     gap must name the strictly older version it jumped from.
//     The state file is untrusted input — a cache of what install
//     recorded, not an authority — so any disagreement with the
//     signed bytes is a loud refusal, never a silent use. (A forged
//     version string in the state defeated the rollback checks in
//     both commands — judge r2 M1 — because the checks read the
//     state's copy of the version; they now read the signed one.)
//   - the hash chain: the feed manifest's previous_hash against the
//     recorded previous hash (install check 3 at load). The check
//     runs even for a gap store: the gap flag excuses only the
//     relationship to the predecessor feed (not available at load),
//     never the state disagreeing with the signed bytes, so a
//     forged gap cannot smuggle a chain-broken store past load.
//
// Version monotonicity against a last-seen version is NOT checked
// here — LoadStore has no anchor outside the store. Each caller
// checks it against its own anchor after LoadStore succeeds: watch
// against watch-state.json's recorded version, rescore against the
// stored scan's recorded registry version. A load failure refuses
// the store loudly and no caller may produce output from it.
func LoadStore(storeDir string, trustedKey ed25519.PublicKey) (reg *Registry, state *FeedState, err error) {
	return LoadStoreDual(storeDir, trustedKey, maintainerMLDSAKey(trustedKey))
}

// LoadStoreDual is LoadStore with an explicit ML-DSA-65 key: a
// dual-signed store re-verifies BOTH halves at load, and the
// recorded ML-DSA key must match the verifying key.
func LoadStoreDual(storeDir string, trustedKey ed25519.PublicKey, mldsaKey *mldsa.PublicKey) (reg *Registry, state *FeedState, err error) {
	if len(trustedKey) != ed25519.PublicKeySize {
		return nil, nil, fmt.Errorf("trusted key is not a valid Ed25519 public key (%d bytes, want %d)", len(trustedKey), ed25519.PublicKeySize)
	}
	regPath := filepath.Join(storeDir, "registry.yaml")
	sigPath := filepath.Join(storeDir, "registry.yaml.sig")
	statePath := filepath.Join(storeDir, "feed-state.json")
	regBytes, err := os.ReadFile(regPath)
	if err != nil {
		return nil, nil, fmt.Errorf("no registry installed in store %s: %w (run `pqc registry update` to install one)", storeDir, err)
	}
	state, err = readFeedState(statePath)
	if err != nil {
		return nil, nil, err
	}
	if state.Hash == "" {
		return nil, nil, fmt.Errorf("store inconsistent: feed-state.json in %s has no recorded hash — re-run `pqc registry update`", storeDir)
	}
	if got := sha256Hex(regBytes); got != state.Hash {
		return nil, nil, fmt.Errorf("store inconsistent: registry.yaml in %s has hash %s but feed-state.json records %s — the store may have been tampered with or partially updated; re-run `pqc registry update`", storeDir, got, state.Hash)
	}
	reg, err = LoadFromBytes(regBytes)
	if err != nil {
		return nil, nil, fmt.Errorf("installed registry in %s does not parse: %w", storeDir, err)
	}
	// Key-fingerprint binding (install check 1's key half, at load):
	// the verifying key must be the key the store was installed
	// under. A mismatch is a possible silent key swap.
	if state.KeyFingerprint != "" && state.KeyFingerprint != KeyFingerprint(trustedKey) {
		return nil, nil, fmt.Errorf("feed store key fingerprint mismatch (possible silent key swap): the verifying key (fingerprint %s) does not match the key_fingerprint recorded in the store (%s) — refusing to use the store", KeyFingerprint(trustedKey), state.KeyFingerprint)
	}
	// Persisted public key, byte-equal to the trusted key. The
	// fingerprint above is 16 hex chars of a hash — a binding, not
	// a key — and only the recorded key is enough to verify
	// against. A store without one predates key persistence.
	if state.KeyPublicKey == "" {
		return nil, nil, fmt.Errorf("feed store in %s has no recorded public key (installed by an older version) — re-run `pqc registry update` to re-install it", storeDir)
	}
	storedKey, err := base64.StdEncoding.DecodeString(strings.TrimSpace(state.KeyPublicKey))
	if err != nil || len(storedKey) != ed25519.PublicKeySize || !bytes.Equal(storedKey, []byte(trustedKey)) {
		return nil, nil, fmt.Errorf("feed store key mismatch (possible silent key swap): the public key recorded in the store does not match the verifying key (fingerprint %s) — refusing to use the store", KeyFingerprint(trustedKey))
	}
	// Signature re-verification (install check 1, at load): the
	// detached signature must verify against the trusted key over
	// the exact registry bytes. A stale .sig left behind after an
	// in-place edit, or a signature by any other key, fails here —
	// recomputing the hash in feed-state.json does not help.
	sigBytes, err := os.ReadFile(sigPath)
	if err != nil {
		return nil, nil, fmt.Errorf("no signature in store %s: %w — a feed with no .sig file is refused; re-run `pqc registry update`", storeDir, err)
	}
	requireBoth := mldsaKey != nil && (CompareVersions(reg.Version, "2.1.0") >= 0 || reg.MinBinaryVersion != "")
	if err := verifySignatures(regBytes, sigBytes, trustedKey, mldsaKey, requireBoth); err != nil {
		return nil, nil, fmt.Errorf("%v — the installed registry was tampered with after signing, or signed by a different key; re-run `pqc registry update`", err)
	}
	if state.MLDSAPublicKey != "" {
		if mldsaKey == nil || state.MLDSAPublicKey != base64.StdEncoding.EncodeToString(mldsaKey.Bytes()) ||
			(state.MLDSAKeyFingerprint != "" && state.MLDSAKeyFingerprint != MLDSAKeyFingerprint(mldsaKey)) {
			return nil, nil, fmt.Errorf("feed store ML-DSA key mismatch (possible silent key swap): the ML-DSA public key recorded in the store does not match the verifying key — refusing to use the store")
		}
	}
	// State binding (judge r2 M1/m1): feed-state.json is untrusted
	// input — a cache of what install recorded, not an authority.
	// Every field the tool acts on must agree with the signed
	// registry bytes, or the store is refused. The version in the
	// state is what the rollback checks used to read; editing one
	// string in the state ("2.0.1" -> "9.9.9", or stealthily to
	// "2.0.2") defeated them in both commands. The signed bytes
	// are the authority now: the state's version and feed date
	// must equal the signed registry's, never the other way round.
	if state.Version != reg.Version {
		return nil, nil, fmt.Errorf("store inconsistent: feed-state.json records version %q but the signed registry is version %q — the state file was edited; re-run `pqc registry update`", state.Version, reg.Version)
	}
	wantDate := ""
	if reg.Feed != nil {
		wantDate = reg.Feed.Date
	}
	if state.Date != wantDate {
		return nil, nil, fmt.Errorf("store inconsistent: feed-state.json records feed date %q but the signed registry carries %q — the state file was edited; re-run `pqc registry update`", state.Date, wantDate)
	}
	// Gap binding: the gap flag is a record of the install
	// decision, not a load-time trust input — it no longer skips
	// any check (see below). A forged gap must still be
	// structurally consistent with a genuine gap install: it
	// records the version it jumped from, which must be present
	// and strictly older than the installed version. A gap flag
	// with no origin, or from the installed version itself, is a
	// tampered state.
	if state.Gap {
		if state.GapFrom == "" || CompareVersions(state.GapFrom, reg.Version) >= 0 {
			return nil, nil, fmt.Errorf("store inconsistent: feed-state.json records a hash-chain gap from %q into version %q — a genuine gap records the strictly older version it jumped from; re-run `pqc registry update`", state.GapFrom, reg.Version)
		}
	}
	// Hash-chain consistency (install check 3, at load): the
	// manifest's previous_hash must match the previous hash
	// recorded at install. This is a state-vs-bytes consistency
	// check — InstallFeed always records PreviousHash from the
	// installed feed's own manifest, so a genuine store satisfies
	// it whether or not a gap was accepted. The gap flag excuses
	// only the relationship to the predecessor feed (not available
	// at load); it never excuses the state disagreeing with the
	// signed bytes, so the check runs even for a gap store — a
	// forged gap cannot smuggle a chain-broken store past load.
	wantPrev := state.PreviousHash
	gotPrev := ""
	if reg.Feed != nil {
		gotPrev = reg.Feed.PreviousHash
	}
	if gotPrev != wantPrev {
		return nil, nil, fmt.Errorf("check 3 (hash chain): installed registry's previous_hash %q does not match the hash recorded at install %q — the store may have been tampered with; re-run `pqc registry update`", gotPrev, wantPrev)
	}
	return reg, state, nil
}

// readFeedState reads and parses a feed-state.json file.
func readFeedState(path string) (*FeedState, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read feed state %s: %w (run `pqc registry update` to install a feed)", path, err)
	}
	var st FeedState
	if err := json.Unmarshal(b, &st); err != nil {
		return nil, fmt.Errorf("feed state %s is corrupt: %v — delete the store directory and re-run `pqc registry update` to start fresh", path, err)
	}
	return &st, nil
}

// writeFeedState writes state to path atomically (temp + rename).
func writeFeedState(path string, state *FeedState) error {
	b, err := json.MarshalIndent(state, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal feed state: %w", err)
	}
	return writeAtomic(path, append(b, '\n'), 0o644)
}

// recordFailure updates only LastError in the existing state file, so
// a failed install is visible in the store while the installed
// registry, its signature, and the state's trust fields stay exactly
// as they were. Best-effort and diagnostic only: a write failure here
// must not mask the verification error being returned.
func recordFailure(statePath string, prev *FeedState, verifyErr error) {
	updated := *prev
	updated.LastError = verifyErr.Error()
	_ = writeFeedState(statePath, &updated)
}

// writeAtomic writes data to path via a temp file in the same
// directory plus rename, so a reader never sees a half-written file.
func writeAtomic(path string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".tmp-*")
	if err != nil {
		return fmt.Errorf("create temp file in %s: %w", dir, err)
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return fmt.Errorf("write temp file %s: %w", tmpName, err)
	}
	if err := tmp.Chmod(perm); err != nil {
		tmp.Close()
		return fmt.Errorf("chmod temp file %s: %w", tmpName, err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close temp file %s: %w", tmpName, err)
	}
	if err := os.Rename(tmpName, path); err != nil {
		return fmt.Errorf("rename temp file %s to %s: %w", tmpName, path, err)
	}
	return nil
}
