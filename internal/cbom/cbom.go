// Package cbom builds CycloneDX 1.7 CBOM (Cryptography Bill of Materials)
// JSON from a model.ScanResult, and structurally validates CBOM JSON.
//
// The output follows the Dec 1 validation fixture
// (hidden_files/validation/step4/cbom-fixture.json): JSON only — the
// CycloneDX CLI's XML output is broken, so XML is never emitted. The
// fields algorithmFamily/ellipticCurve are avoided (they need external
// subschemas); links use relatedCryptographicAssets (non-deprecated);
// certificateState is treated as advisory and omitted.
//
// Security: private key material is NEVER emitted. Finding evidence is
// included only after sanitising; anything that looks like a PEM block
// is replaced, and the finished JSON is scanned for key markers before
// it is returned.
package cbom

import (
	"crypto/rand"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/tamtunnel/pqc-scan/internal/model"
)

// property is a CycloneDX metadata property (name/value pair).
type property struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

// component is a CycloneDX component.
type component struct {
	BOMRef      string            `json:"bom-ref,omitempty"`
	Type        string            `json:"type"`
	Name        string            `json:"name"`
	Description string            `json:"description,omitempty"`
	CryptoProps *cryptoProperties `json:"cryptoProperties,omitempty"`
}

// cryptoProperties mirrors the CycloneDX 1.7 shape from the Dec 1
// fixture. Only the fields we emit are modelled.
type cryptoProperties struct {
	AssetType        string                 `json:"assetType"`
	OID              string                 `json:"oid,omitempty"`
	AlgorithmProps   *algorithmProperties   `json:"algorithmProperties,omitempty"`
	CertificateProps *certificateProperties `json:"certificateProperties,omitempty"`
}

type algorithmProperties struct {
	Primitive              string   `json:"primitive"`
	ParameterSetIdentifier string   `json:"parameterSetIdentifier,omitempty"`
	CryptoFunctions        []string `json:"cryptoFunctions,omitempty"`
}

type certificateProperties struct {
	CertificateFormat          string         `json:"certificateFormat,omitempty"`
	SubjectName                string         `json:"subjectName,omitempty"`
	RelatedCryptographicAssets []relatedAsset `json:"relatedCryptographicAssets,omitempty"`
}

type relatedAsset struct {
	Ref  string `json:"ref"`
	Type string `json:"type"`
}

type dependency struct {
	Ref       string   `json:"ref"`
	DependsOn []string `json:"dependsOn"`
}

type metadata struct {
	Timestamp  string     `json:"timestamp"`
	Component  component  `json:"component"`
	Properties []property `json:"properties,omitempty"`
}

type bom struct {
	Schema       string       `json:"$schema,omitempty"`
	BOMFormat    string       `json:"bomFormat"`
	SpecVersion  string       `json:"specVersion"`
	SerialNumber string       `json:"serialNumber"`
	Version      int          `json:"version"`
	Metadata     metadata     `json:"metadata"`
	Components   []component  `json:"components,omitempty"`
	Dependencies []dependency `json:"dependencies,omitempty"`
}

// primitiveFor derives the CycloneDX primitive from a finding's role and
// registry-derived family — never from the algorithm name, so a new
// algorithm needs no code change here.
//
//   - signature -> signature, hash -> hash, symmetric -> block-cipher,
//     random -> drbg, password-hash -> other
//   - key-establishment -> kem for lattice/code-based families, combiner
//     for hybrid, key-agree otherwise.
func primitiveFor(f model.Finding) string {
	switch f.Role {
	case "signature":
		return "signature"
	case "hash":
		return "hash"
	case "symmetric":
		return "block-cipher"
	case "random":
		return "drbg"
	case "password-hash":
		return "other"
	case "key-establishment":
		switch f.Family {
		case "structured-lattice", "unstructured-lattice", "code-based":
			return "kem"
		case "hybrid":
			return "combiner"
		default:
			return "key-agree"
		}
	default:
		return "unknown"
	}
}

// cryptoFunctionsFor derives the CycloneDX crypto functions from the role.
func cryptoFunctionsFor(f model.Finding) []string {
	switch f.Role {
	case "signature":
		return []string{"sign", "verify"}
	case "hash":
		return []string{"digest"}
	case "symmetric":
		return []string{"encrypt", "decrypt"}
	case "random":
		return []string{"generate"}
	case "password-hash":
		return []string{"keyderive"}
	case "key-establishment":
		if primitiveFor(f) == "kem" {
			return []string{"keygen", "encapsulate", "decapsulate"}
		}
		return []string{"keygen"}
	default:
		return []string{"other"}
	}
}

// sanitizeEvidence returns a short, safe rendering of finding evidence.
// Anything that looks like a PEM block (or mentions a private key) is
// replaced wholesale; the result is truncated. Callers must never copy
// Finding.Evidence into output without this.
func sanitizeEvidence(ev string) string {
	upper := strings.ToUpper(ev)
	if strings.Contains(ev, "-----BEGIN") || strings.Contains(upper, "PRIVATE KEY") {
		return "[evidence withheld: possible key material]"
	}
	ev = strings.TrimSpace(ev)
	if len(ev) > 200 {
		ev = ev[:200] + "…"
	}
	return ev
}

// slug turns an arbitrary string into a bom-ref-safe token.
func slug(s string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(s) {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9':
			b.WriteRune(r)
		case r == '-' || r == '_' || r == '.':
			b.WriteRune(r)
		default:
			b.WriteRune('-')
		}
	}
	out := strings.Trim(b.String(), "-")
	if out == "" {
		out = "unknown"
	}
	if len(out) > 80 {
		out = out[:80]
	}
	return out
}

func newUUID() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		// Fall back to a time-based value; uniqueness still holds for
		// practical purposes and the format stays a valid URN UUID.
		return fmt.Sprintf("urn:uuid:%d-0000-4000-8000-000000000000", time.Now().UnixNano())
	}
	b[6] = (b[6] & 0x0f) | 0x40 // version 4
	b[8] = (b[8] & 0x3f) | 0x80 // variant 10
	return fmt.Sprintf("urn:uuid:%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

// Build renders result as CycloneDX 1.7 JSON. It never includes private
// key material: evidence is sanitised, and the finished bytes are
// scanned for key markers before being returned.
func Build(result model.ScanResult) ([]byte, error) {
	rootName := filepath.Base(strings.TrimSuffix(result.Root, "/"))
	if rootName == "" || rootName == "." || rootName == "/" {
		rootName = "scanned-repository"
	}
	regVersion := result.RegistryVersion
	if regVersion == "" {
		regVersion = "unknown"
	}

	// One algorithm asset per distinct algorithm.
	algRef := map[string]string{}
	var algComponents []component
	for _, f := range result.Findings {
		if _, ok := algRef[f.Algorithm]; ok {
			continue
		}
		ref := "alg-" + slug(f.Algorithm)
		algRef[f.Algorithm] = ref
		algComponents = append(algComponents, component{
			BOMRef: ref,
			Type:   "cryptographic-asset",
			Name:   f.Algorithm,
			Description: fmt.Sprintf("Cryptographic algorithm %s (%s), observed in %s.",
				f.Algorithm, f.Role, rootName),
			CryptoProps: &cryptoProperties{
				AssetType: "algorithm",
				AlgorithmProps: &algorithmProperties{
					Primitive:              primitiveFor(f),
					ParameterSetIdentifier: f.Algorithm,
					CryptoFunctions:        cryptoFunctionsFor(f),
				},
			},
		})
	}

	var components []component
	var rootDeps []string
	var deps []dependency
	components = append(components, algComponents...)

	for i, f := range result.Findings {
		ref := fmt.Sprintf("finding-%d-%s", i+1, slug(f.ID))
		rootDeps = append(rootDeps, ref)
		desc := fmt.Sprintf("%s use (%s) at %s:%d, source %s, confidence %.2f",
			f.Algorithm, f.Role, f.File, f.Line, f.Source, f.Confidence)
		if f.Status != "" {
			desc += ", status " + f.Status
		}
		if f.Evidence != "" {
			desc += ". Evidence: " + sanitizeEvidence(f.Evidence)
		}
		c := component{
			BOMRef:      ref,
			Type:        "cryptographic-asset",
			Name:        f.Algorithm,
			Description: desc,
		}
		alg, ok := algRef[f.Algorithm]
		if f.Source == "cert" {
			subject := f.Host
			if subject == "" {
				subject = filepath.Base(f.File)
			}
			if subject == "" {
				subject = f.Algorithm
			}
			cp := &certificateProperties{
				CertificateFormat: "X.509",
				SubjectName:       subject,
			}
			if ok {
				cp.RelatedCryptographicAssets = []relatedAsset{{Ref: alg, Type: "algorithm"}}
			}
			c.CryptoProps = &cryptoProperties{
				AssetType:        "certificate",
				CertificateProps: cp,
			}
		} else {
			c.CryptoProps = &cryptoProperties{
				AssetType: "algorithm",
				AlgorithmProps: &algorithmProperties{
					Primitive:              primitiveFor(f),
					ParameterSetIdentifier: f.Algorithm,
					CryptoFunctions:        cryptoFunctionsFor(f),
				},
			}
		}
		components = append(components, c)
		depends := []string{}
		if ok {
			depends = []string{alg}
		}
		deps = append(deps, dependency{Ref: ref, DependsOn: depends})
	}

	for _, p := range result.Probes {
		// A probe with no negotiated group still gets a component
		// when it carries a chain verdict (verification-failure
		// hosts are exactly the population the chain check was
		// extended for); only verdict-less, group-less probes
		// (pre-v1.2 errors) are skipped.
		if p.HybridFirstGroup == "" && p.HybridOnlyGroup == "" && p.ChainStatus == "" {
			continue
		}
		ref := "probe-" + slug(p.Host)
		rootDeps = append(rootDeps, ref)
		group := p.HybridFirstGroup
		if group == "" {
			group = p.HybridOnlyGroup
		}
		name := group
		if name == "" {
			name = "TLS probe " + p.Host
		}
		desc := fmt.Sprintf("TLS probe of %s: hybrid-first negotiated %s, hybrid-only negotiated %s, classification %s",
			p.Host, p.HybridFirstGroup, p.HybridOnlyGroup, p.Classification)
		if p.TLSVersion != "" {
			desc += ", TLS " + p.TLSVersion
		}
		if p.CertSigAlg != "" {
			desc += ", certificate signature " + p.CertSigAlg
		}
		// CA-chain verdict (v1.2): a P-256 CA in the chain is a
		// dated Chrome break, recorded on the probe component so
		// CBOM consumers see it next to the negotiated group.
		switch p.ChainStatus {
		case "p256-ca":
			desc += ". CA chain: ECDSA P-256 CA " + sanitizeEvidence(strings.Join(p.P256CAs, ", "))
			if p.CADistrustAfter != "" {
				desc += " (Chrome rejects such chains from " + p.CADistrustAfter
				if p.ChainPresentedOnly {
					desc += " if the CA is in Chrome's root store"
				}
				desc += ")"
			}
			if p.ChainNote != "" {
				desc += "; " + sanitizeEvidence(p.ChainNote)
			}
		case "clean":
			desc += ". CA chain: clean (no ECDSA P-256 CA)"
			if p.ChainNote != "" {
				desc += " — " + sanitizeEvidence(p.ChainNote)
			}
		case "unverified":
			desc += ". CA chain: unverified"
			if p.ChainNote != "" {
				desc += " — " + sanitizeEvidence(p.ChainNote)
			}
		}
		if p.Error != "" {
			desc += ". Probe note: " + sanitizeEvidence(p.Error)
		}
		components = append(components, component{
			BOMRef:      ref,
			Type:        "cryptographic-asset",
			Name:        name,
			Description: desc,
			CryptoProps: &cryptoProperties{
				AssetType: "algorithm",
				AlgorithmProps: &algorithmProperties{
					Primitive:              "key-agree",
					ParameterSetIdentifier: group,
					CryptoFunctions:        []string{"keygen"},
				},
			},
		})
		depends := []string{}
		if alg, ok := algRef[group]; ok {
			depends = []string{alg}
		}
		deps = append(deps, dependency{Ref: ref, DependsOn: depends})
	}

	for _, ac := range algComponents {
		deps = append(deps, dependency{Ref: ac.BOMRef, DependsOn: []string{}})
	}
	deps = append([]dependency{{Ref: "root", DependsOn: rootDeps}}, deps...)

	out := bom{
		Schema:       "http://cyclonedx.org/schema/bom-1.7.schema.json",
		BOMFormat:    "CycloneDX",
		SpecVersion:  "1.7",
		SerialNumber: newUUID(),
		Version:      1,
		Metadata: metadata{
			Timestamp: time.Now().UTC().Format(time.RFC3339),
			Component: component{
				BOMRef: "root",
				Type:   "application",
				Name:   rootName,
				Description: fmt.Sprintf(
					"Cryptographic inventory of %s produced by pqc scan (read-only).",
					rootName),
			},
			Properties: []property{
				{Name: "pqc-scan.registry-version", Value: regVersion},
				{Name: "pqc-scan.tool", Value: "pqc 0.1.0"},
			},
		},
		Components:   components,
		Dependencies: deps,
	}

	data, err := json.MarshalIndent(out, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("cbom: marshal: %w", err)
	}
	// Defence in depth: no private key material may ever leave this
	// function, whatever a finding carried.
	upper := strings.ToUpper(string(data))
	if strings.Contains(upper, "PRIVATE KEY") || strings.Contains(string(data), "-----BEGIN") {
		return nil, fmt.Errorf("cbom: output would contain key material; refusing to emit")
	}
	return data, nil
}

// Validate checks the structural requirements of a CycloneDX 1.7 CBOM:
// bomFormat, specVersion 1.7, a serial number, a metadata component of
// type application, at least the metadata component present, and every
// cryptographic-asset component carrying an algorithm id
// (parameterSetIdentifier, or a certificate subject). If a `cyclonedx`
// CLI binary is on PATH it is also run and its output is included in
// any error; its absence is not an error.
func Validate(b []byte) error {
	var raw struct {
		BOMFormat    string `json:"bomFormat"`
		SpecVersion  string `json:"specVersion"`
		SerialNumber string `json:"serialNumber"`
		Version      int    `json:"version"`
		Metadata     *struct {
			Component *struct {
				BOMRef string `json:"bom-ref"`
				Type   string `json:"type"`
				Name   string `json:"name"`
			} `json:"component"`
		} `json:"metadata"`
		Components []struct {
			BOMRef      string `json:"bom-ref"`
			Type        string `json:"type"`
			Name        string `json:"name"`
			CryptoProps *struct {
				AssetType      string `json:"assetType"`
				AlgorithmProps *struct {
					ParameterSetIdentifier string `json:"parameterSetIdentifier"`
					Primitive              string `json:"primitive"`
				} `json:"algorithmProperties"`
				CertificateProps *struct {
					SubjectName string `json:"subjectName"`
				} `json:"certificateProperties"`
			} `json:"cryptoProperties"`
		} `json:"components"`
	}
	if err := json.Unmarshal(b, &raw); err != nil {
		return fmt.Errorf("cbom: invalid JSON: %w", err)
	}
	if raw.BOMFormat != "CycloneDX" {
		return fmt.Errorf("cbom: bomFormat must be CycloneDX, got %q", raw.BOMFormat)
	}
	if raw.SpecVersion != "1.7" {
		return fmt.Errorf("cbom: specVersion must be 1.7, got %q", raw.SpecVersion)
	}
	if raw.SerialNumber == "" {
		return fmt.Errorf("cbom: serialNumber is required")
	}
	if raw.Version < 1 {
		return fmt.Errorf("cbom: version must be >= 1")
	}
	if raw.Metadata == nil || raw.Metadata.Component == nil {
		return fmt.Errorf("cbom: metadata.component is required")
	}
	if raw.Metadata.Component.Type != "application" {
		return fmt.Errorf("cbom: metadata.component type must be application, got %q",
			raw.Metadata.Component.Type)
	}
	if raw.Metadata.Component.Name == "" {
		return fmt.Errorf("cbom: metadata.component name is required")
	}
	for _, c := range raw.Components {
		if c.Type != "cryptographic-asset" {
			continue
		}
		if c.CryptoProps == nil {
			return fmt.Errorf("cbom: component %q has no cryptoProperties", c.BOMRef)
		}
		switch c.CryptoProps.AssetType {
		case "algorithm":
			if c.CryptoProps.AlgorithmProps == nil ||
				c.CryptoProps.AlgorithmProps.ParameterSetIdentifier == "" {
				return fmt.Errorf("cbom: algorithm component %q has no algorithm id (parameterSetIdentifier)", c.BOMRef)
			}
			if c.CryptoProps.AlgorithmProps.Primitive == "" {
				return fmt.Errorf("cbom: algorithm component %q has no primitive", c.BOMRef)
			}
		case "certificate":
			if c.CryptoProps.CertificateProps == nil ||
				c.CryptoProps.CertificateProps.SubjectName == "" {
				return fmt.Errorf("cbom: certificate component %q has no subject", c.BOMRef)
			}
		case "related-crypto-material", "protocol":
			// Accepted; no id requirement in v0.1.
		default:
			return fmt.Errorf("cbom: component %q has unknown assetType %q", c.BOMRef, c.CryptoProps.AssetType)
		}
	}
	if err := validateWithCLI(b); err != nil {
		return err
	}
	return nil
}

// validateWithCLI runs the CycloneDX CLI validator when the binary is
// present. Absence is fine; a present CLI that rejects the BOM is an
// error whose message carries the CLI output.
func validateWithCLI(b []byte) error {
	cli, err := exec.LookPath("cyclonedx")
	if err != nil {
		return nil // CLI absent: structural validation above is enough.
	}
	f, err := os.CreateTemp("", "pqc-cbom-*.json")
	if err != nil {
		return nil // Cannot stage a temp file; do not block validation.
	}
	defer os.Remove(f.Name())
	if _, err := f.Write(b); err != nil {
		f.Close()
		return nil
	}
	f.Close()
	cmd := exec.Command(cli, "validate", "--input-file", f.Name())
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("cbom: cyclonedx CLI validation failed: %s: %w",
			strings.TrimSpace(string(out)), err)
	}
	return nil
}
