package watch

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/tamtunnel/pqc-scan/internal/model"
	"github.com/tamtunnel/pqc-scan/internal/registry"
)

// State-file names inside the state directory.
const (
	StateFileName      = "watch-state.json"
	AlertsJSONFileName = "alerts.json"
	AlertsMDFileName   = "alerts.md"
	LastRegistryFile   = "last-registry.yaml"
	// Feed-store names (the feed builder's layout, under $HOME/.pqc
	// by default): registry.yaml + registry.yaml.sig + feed-state.json.
	// The store itself is owned by the feed builder: watch reads it
	// through registry.LoadStore (hash-verified) and
	// registry.FeedState, never through its own copies of those
	// types — there is exactly one FeedState in the tree.
	FeedStateFile     = "feed-state.json"
	StoreRegistryFile = "registry.yaml"
)

// StateStatus describes what LoadState found.
type StateStatus int

const (
	// StateMissing: no watch-state.json in the state directory.
	StateMissing StateStatus = iota
	// StateOK: the state file exists and parses.
	StateOK
	// StateCorrupt: the state file exists but cannot be read or
	// parsed. The caller treats this like a missing state (fail-safe
	// re-alert), never as "nothing moved".
	StateCorrupt
)

// LoadState reads watch-state.json from the state directory.
func LoadState(dir string) (*WatchState, StateStatus, error) {
	path := filepath.Join(dir, StateFileName)
	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, StateMissing, nil
		}
		return nil, StateCorrupt, fmt.Errorf("read state %s: %w", path, err)
	}
	var st WatchState
	if err := json.Unmarshal(data, &st); err != nil {
		return nil, StateCorrupt, fmt.Errorf("state %s is not valid JSON: %w", path, err)
	}
	if st.RegistryVersion == "" {
		return nil, StateCorrupt, fmt.Errorf("state %s has no registry_version", path)
	}
	if st.AlertHistory == nil {
		st.AlertHistory = []AlertHistoryEntry{}
	}
	return &st, StateOK, nil
}

// SaveState writes watch-state.json into the state directory.
func SaveState(dir string, st *WatchState) error {
	if st.AlertHistory == nil {
		st.AlertHistory = []AlertHistoryEntry{}
	}
	data, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal watch state: %w", err)
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return fmt.Errorf("create state dir: %w", err)
	}
	if err := os.WriteFile(filepath.Join(dir, StateFileName), data, 0o644); err != nil {
		return fmt.Errorf("write watch state: %w", err)
	}
	return nil
}

// SemanticHash returns the feed hash recorded in state: the SHA-256
// of the canonical JSON encoding of the parsed registry. It is a
// hash of semantics, not of file bytes — a reformatted YAML with
// identical semantics hashes identically, so a reformat produces no
// state change. (It is distinct from the feed store's hash, which is
// over the feed file's exact bytes and is verified by
// registry.LoadStore.)
func SemanticHash(reg *model.Registry) string {
	if reg == nil {
		return ""
	}
	data, err := json.Marshal(reg)
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// LoadLastRegistry reads last-registry.yaml (the copy of the registry
// the last watch run used) from the state directory. It returns
// (nil, false, nil) when no copy exists.
func LoadLastRegistry(dir string) (*registry.Registry, bool, error) {
	path := filepath.Join(dir, LastRegistryFile)
	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, false, nil
		}
		return nil, false, fmt.Errorf("read %s: %w", path, err)
	}
	reg, err := registry.LoadFromBytes(data)
	if err != nil {
		return nil, true, fmt.Errorf("last registry %s is corrupt: %w", path, err)
	}
	return reg, true, nil
}

// WriteLastRegistry copies the registry bytes the current run used
// into the state directory, for the next run's diff.
func WriteLastRegistry(dir string, data []byte) error {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return fmt.Errorf("create state dir: %w", err)
	}
	if err := os.WriteFile(filepath.Join(dir, LastRegistryFile), data, 0o644); err != nil {
		return fmt.Errorf("write last registry: %w", err)
	}
	return nil
}

// RemoveLastRegistry deletes the recorded-registry copy. It is used
// when the current run's registry is the embedded one, for which no
// source bytes exist: the recorded version in watch-state.json plus
// the embedded registry identify the old side, and a stale copy of a
// different registry must not survive to be mistaken for it.
func RemoveLastRegistry(dir string) error {
	err := os.Remove(filepath.Join(dir, LastRegistryFile))
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("remove last registry: %w", err)
	}
	return nil
}
