package probe

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/x509"
	"fmt"
	"sort"
	"strings"

	"github.com/tamtunnel/pqc-scan/internal/model"
)

// Chain status values recorded in ProbeResult.ChainStatus.
const (
	// ChainP256CA: a CA certificate above the leaf — on an
	// issuer-linked presented path, or on every verified path —
	// carries an ECDSA P-256 key. Chrome rejects such chains from
	// 2027-03-15 (Chrome Root Program announcement, 2026-12-03).
	ChainP256CA = "p256-ca"
	// ChainClean: a complete path to a root was seen and no CA
	// certificate on any linked/verified path uses P-256. A dirty
	// alternate path or stray P-256 cert, when seen, is named in
	// the note — clean is never silent about seen P-256 evidence.
	ChainClean = "clean"
	// ChainUnverified: the CA certificates above the leaf were not
	// fully seen (none presented, presented certs do not link to
	// a root, or no verified path is available). Never reported
	// as clean: P-256 roots exist in the Chrome Root Store, so an
	// unseen root is an unknown, not a pass.
	ChainUnverified = "unverified"
)

// maxChainEvidence caps the recorded CA certificates. A server can
// present a long chain; the evidence list is for naming offenders
// and recording CA key algorithms, not for mirroring the handshake.
// Retention priority: offender certs first, then one cert per
// distinct key algorithm among on-chain certs (a future distrust
// entry for another algorithm must still find evidence), then the
// remaining on-chain certs, then strays. Truncation is noted,
// never silent.
const maxChainEvidence = 16

// Bounds for enumerating issuer-linked presented paths. Cross-signed
// intermediates branch the walk; a hostile server could present
// many same-subject copies. Enumeration is capped, and hitting the
// cap fails closed: the verdict cannot be clean on partial
// enumeration.
const (
	maxLinkedPaths = 64
	maxLinkedSteps = 4096
)

// AnalyzeChain inspects the CA certificates above the leaf for
// ECDSA P-256 CA keys — the keys Chrome stops trusting on
// 2027-03-15. presented is the server's certificate list as sent
// (leaf first); verified is the set of verified paths to a trust
// anchor (leaf first, root last), either of which may be empty.
// presentedRootTrusted states whether a self-signed root at the top
// of a presented path may be treated as the trust anchor for a
// clean verdict: true only when the caller verified the handshake;
// false when the chain came from a handshake whose verification
// failed — the presented root is untrusted there, so the verdict
// caps at unverified unless an offender is seen.
//
// The leaf's own key is never an offender: Chrome's rule is about
// CA keys, and subscriber keys are explicitly unaffected. Only CA
// certificates count as offenders: presented/linked certs must
// carry the CA basic constraint; verified-path members above the
// leaf count regardless (a legacy trust anchor or intermediate may
// lack the extension yet is a CA by construction). A non-CA
// certificate in intermediate position cannot be a valid path
// member, so it cannot be the CA Chrome distrusts (it is still
// recorded as evidence).
//
// Presented certs are judged by issuer linkage, not position or
// presentation order: ALL issuer-linked paths from the leaf through
// the presented set are enumerated (signature-verified at each
// step), because cross-signed intermediates branch and Chrome's
// path builder is not bound by presentation order. A P-256 CA on
// any linked path flags. A presented P-256 CA on no linked path (a
// stray extra cert) cannot be on any path Chrome builds for this
// host, so it does not flag — it is recorded as evidence with
// OnChain=false and named in the note. Symmetrically, an unrelated
// self-signed cert at the tail does not make the chain "reach a
// root".
//
// Verdict rules, fail-closed:
//   - A P-256 CA on any issuer-linked presented path is a finding,
//     even if a clean alternate verified path exists: Chrome's
//     path building starts from what the server presents, and the
//     alternate path is noted, not assumed. An expired presented
//     intermediate counts the same way — it is what the server
//     sends, and its expiry is recorded in the evidence.
//   - With no presented offender, a finding requires every
//     verified path to contain a P-256 CA (e.g. the root itself).
//     One complete clean verified path is a clean verdict, with
//     any dirty alternate path named in the note.
//   - With no verified path, clean requires every maximal linked
//     presented path to terminate at a self-signed CA root
//     (signature verified), no P-256 CA on any of them,
//     presentedRootTrusted, and enumeration uncapped. Anything
//     less is unverified, never clean.
//
// Honest limits: the verdict covers the presented chain and the
// paths this machine verified against the system root store, not
// the Chrome Root Store. Cross-signed alternate paths Chrome might
// build differently, and locally trusted private PKIs (out of
// Chrome's scope), cannot be decided from here — the note says so
// when it matters.
func AnalyzeChain(presented []*x509.Certificate, verified [][]*x509.Certificate, presentedRootTrusted bool) (status string, offenders []string, chain []model.ChainCert, note string) {
	presentedCAs := caCertsOf(presented)
	paths, capped := linkedPaths(presented)

	// On-chain set: certs above the leaf on any linked presented
	// path or any verified path. Everything else presented is a
	// stray.
	onChain := map[string]bool{}
	for _, p := range paths {
		for _, c := range caCertsOf(p) {
			onChain[string(c.Raw)] = true
		}
	}
	for _, p := range verified {
		for _, c := range caCertsOf(p) {
			onChain[string(c.Raw)] = true
		}
	}

	var presentedOffenders []offender
	seenOffender := map[string]bool{}
	for _, p := range paths {
		for _, o := range p256CAOffenders(caCertsOf(p), nil) {
			if !seenOffender[string(o.cert.Raw)] {
				seenOffender[string(o.cert.Raw)] = true
				presentedOffenders = append(presentedOffenders, o)
			}
		}
	}
	var strayOffenders []offender
	for _, c := range presentedCAs {
		if c == nil || onChain[string(c.Raw)] {
			continue
		}
		if c.IsCA && isP256Key(c.PublicKey) {
			strayOffenders = append(strayOffenders, offender{cert: c})
		}
	}

	// Verified-path analysis: offenders per path, and whether any
	// path is complete and P-256-free. A verified path is complete
	// by construction (it ends at a trust anchor).
	verifiedPaths := 0
	cleanPath := false
	var verifiedOffenders []offender
	for _, path := range verified {
		if len(path) == 0 {
			continue
		}
		verifiedPaths++
		offs := p256CAOffenders(caCertsOf(path), pathRoot(path))
		if len(offs) == 0 {
			cleanPath = true
		}
		verifiedOffenders = append(verifiedOffenders, offs...)
	}

	// Offenders named on the verdict: presented-linked always;
	// verified-path offenders only when no clean path exists (with
	// a clean path they are an alternate Chrome may never build —
	// noted, not named as the finding).
	named := presentedOffenders
	if !cleanPath {
		for _, o := range verifiedOffenders {
			if !seenOffender[string(o.cert.Raw)] {
				seenOffender[string(o.cert.Raw)] = true
				named = append(named, o)
			}
		}
	}
	chain, truncated := chainEvidence(named, presentedCAs, verified, onChain)

	var notes []string
	switch {
	case len(presentedOffenders) > 0:
		status = ChainP256CA
		offenders = offenderNames(named)
		if cleanPath {
			notes = append(notes, "a clean alternate verified path exists, but the server presents a P-256 CA intermediate; Chrome path building may still use it")
		}
	case verifiedPaths > 0 && !cleanPath:
		// Every verified path goes through a P-256 CA (the root
		// itself, or an intermediate the server did not present).
		status = ChainP256CA
		offenders = offenderNames(named)
	case cleanPath && !capped:
		status = ChainClean
		if len(verifiedOffenders) > 0 {
			notes = append(notes, fmt.Sprintf("an alternate verified path goes through a P-256 CA (%s); a clean path also exists",
				strings.Join(offenderNames(verifiedOffenders), ", ")))
		}
	case len(presentedCAs) == 0:
		status = ChainUnverified
		notes = append(notes, "server presented no CA certificates; the chain above the leaf was not seen")
	case !anyLinkedCA(paths):
		status = ChainUnverified
		notes = append(notes, "presented certificates do not form a verified issuer chain above the leaf; the chain above the leaf was not seen")
	case presentedRootTrusted && !capped && allPathsTerminateAtRoot(paths):
		status = ChainClean
	default:
		status = ChainUnverified
		notes = append(notes, "presented chain does not reach a trusted root and no verified path is available; no trusted root CA key was seen")
	}
	if capped && status != ChainP256CA {
		notes = append(notes, "too many cross-signed presented paths to enumerate; verdict is fail-closed on partial enumeration")
	}
	if len(strayOffenders) > 0 {
		notes = append(notes, fmt.Sprintf("server also presented a P-256 CA certificate not on this host's chain (%s); recorded as evidence, not a finding",
			strings.Join(offenderNames(strayOffenders), ", ")))
	}
	if leaf := presentedLeaf(presented); leaf != nil && leaf.IsCA && isP256Key(leaf.PublicKey) &&
		bytes.Equal(leaf.RawSubject, leaf.RawIssuer) {
		notes = append(notes, "leaf is a self-signed P-256 CA certificate serving as the subscriber cert; subscriber keys are outside Chrome's CA distrust, but a CA key in leaf position is worth a look")
	}
	if truncated {
		notes = append(notes, fmt.Sprintf("chain evidence truncated at %d certificates", maxChainEvidence))
	}
	return status, offenders, chain, strings.Join(notes, "; ")
}

func presentedLeaf(presented []*x509.Certificate) *x509.Certificate {
	if len(presented) == 0 {
		return nil
	}
	return presented[0]
}

func anyLinkedCA(paths [][]*x509.Certificate) bool {
	for _, p := range paths {
		if len(p) > 1 {
			return true
		}
	}
	return false
}

// allPathsTerminateAtRoot reports whether every maximal linked path
// ends at a self-signed CA root (subject == issuer, self-signature
// verifies; CheckSignatureFrom requires IsCA).
func allPathsTerminateAtRoot(paths [][]*x509.Certificate) bool {
	if len(paths) == 0 {
		return false
	}
	for _, p := range paths {
		if len(p) < 2 {
			return false
		}
		top := p[len(p)-1]
		if !bytes.Equal(top.RawSubject, top.RawIssuer) || top.CheckSignatureFrom(top) != nil {
			return false
		}
	}
	return true
}

// linkedPaths enumerates all maximal issuer-linked paths from the
// leaf through the presented set: each step extends by a presented
// cert whose subject is the current cert's issuer and whose key
// verifies the current cert's signature (CheckSignatureFrom also
// requires the parent to be a CA). Cross-signed intermediates
// (same subject/key, different issuers) branch the walk — every
// branch is a path Chrome's builder could take, so presentation
// order must not decide the verdict. Enumeration is bounded
// (maxLinkedPaths/maxLinkedSteps); capped=true means the bound was
// hit and the caller must fail closed.
func linkedPaths(presented []*x509.Certificate) (paths [][]*x509.Certificate, capped bool) {
	leaf := presentedLeaf(presented)
	if leaf == nil {
		return nil, false
	}
	steps := 0
	var walk func(path []*x509.Certificate, inPath map[string]bool)
	walk = func(path []*x509.Certificate, inPath map[string]bool) {
		if capped {
			return
		}
		cur := path[len(path)-1]
		extended := false
		// Terminal only on a verified self-signature: subject ==
		// issuer alone also matches same-name rekey/rollover CAs
		// (intermediate whose issuer shares its subject name),
		// which must still extend upward.
		selfSigned := bytes.Equal(cur.RawSubject, cur.RawIssuer) &&
			cur.CheckSignatureFrom(cur) == nil
		if !selfSigned {
			for _, c := range presented[1:] {
				if c == nil || inPath[string(c.Raw)] {
					continue
				}
				if !bytes.Equal(c.RawSubject, cur.RawIssuer) {
					continue
				}
				steps++
				if steps > maxLinkedSteps {
					capped = true
					return
				}
				if cur.CheckSignatureFrom(c) != nil {
					continue
				}
				extended = true
				inPath[string(c.Raw)] = true
				walk(append(path, c), inPath)
				delete(inPath, string(c.Raw))
				if capped {
					return
				}
			}
		}
		if !extended {
			if len(paths) >= maxLinkedPaths {
				capped = true
				return
			}
			cp := append([]*x509.Certificate(nil), path...)
			paths = append(paths, cp)
		}
	}
	walk([]*x509.Certificate{leaf}, map[string]bool{string(leaf.Raw): true})
	return paths, capped
}

// caCertsOf returns the certificates above the leaf in a chain
// (leaf first). A nil or leaf-only chain yields none.
func caCertsOf(chain []*x509.Certificate) []*x509.Certificate {
	if len(chain) < 2 {
		return nil
	}
	return chain[1:]
}

// pathRoot returns a verified path's trust anchor, or nil for a
// leaf-only path (the leaf is its own anchor; subscriber-key rule
// applies, it is never an offender).
func pathRoot(path []*x509.Certificate) *x509.Certificate {
	if len(path) < 2 {
		return nil
	}
	return path[len(path)-1]
}

// offender is one P-256 CA certificate. Identity is the cert
// itself; display names derive from subject/issuer/serial so
// distinct CAs are never merged.
type offender struct {
	cert *x509.Certificate
}

// p256CAOffenders returns the CA certificates in certs whose public
// key is ECDSA P-256. When root is non-nil (a verified path), every
// cert above the leaf counts regardless of IsCA — verified-path
// members are CAs by construction, extension or not. Presented
// chains (root nil) require the CA basic constraint.
func p256CAOffenders(certs []*x509.Certificate, root *x509.Certificate) []offender {
	var out []offender
	for _, c := range certs {
		if c == nil || (root == nil && !c.IsCA) {
			continue
		}
		if isP256Key(c.PublicKey) {
			out = append(out, offender{cert: c})
		}
	}
	return out
}

// offenderNames renders offenders as display names: the sanitized
// subject, with the issuer appended when distinct offenders share a
// subject, and the serial appended when they share subject and
// issuer too. Sorted, deduplicated by certificate.
func offenderNames(offs []offender) []string {
	type entry struct{ subject, issuer, serial string }
	seen := map[string]bool{}
	var entries []entry
	subjectCount := map[string]int{}
	subjectIssuerCount := map[string]int{}
	for _, o := range offs {
		if seen[string(o.cert.Raw)] {
			continue
		}
		seen[string(o.cert.Raw)] = true
		e := entry{
			subject: model.SanitizeCertName(o.cert.Subject.String()),
			issuer:  model.SanitizeCertName(o.cert.Issuer.String()),
			serial:  o.cert.SerialNumber.String(),
		}
		entries = append(entries, e)
		subjectCount[e.subject]++
		subjectIssuerCount[e.subject+"\x00"+e.issuer]++
	}
	var names []string
	for _, e := range entries {
		switch {
		case subjectIssuerCount[e.subject+"\x00"+e.issuer] > 1:
			names = append(names, fmt.Sprintf("%s (issuer: %s, serial: %s)", e.subject, e.issuer, e.serial))
		case subjectCount[e.subject] > 1:
			names = append(names, fmt.Sprintf("%s (issuer: %s)", e.subject, e.issuer))
		default:
			names = append(names, e.subject)
		}
	}
	sort.Strings(names)
	return names
}

// chainEvidence builds the recorded CA certificate list with
// retention priority under the cap: offender certs, then one cert
// per distinct key algorithm among on-chain certs, then remaining
// on-chain certs, then strays. Deduplicated by raw certificate
// bytes; TrustAnchor/OnChain merge across sightings.
func chainEvidence(named []offender, presentedCAs []*x509.Certificate, verified [][]*x509.Certificate, onChain map[string]bool) ([]model.ChainCert, bool) {
	roots := map[string]bool{}
	for _, path := range verified {
		if r := pathRoot(path); r != nil {
			roots[string(r.Raw)] = true
		}
	}
	// Candidate pool: presented + verified CA certs, deduped,
	// presented order first.
	var pool []*x509.Certificate
	inPool := map[string]bool{}
	for _, c := range presentedCAs {
		if c != nil && !inPool[string(c.Raw)] {
			inPool[string(c.Raw)] = true
			pool = append(pool, c)
		}
	}
	for _, path := range verified {
		for _, c := range caCertsOf(path) {
			if c != nil && !inPool[string(c.Raw)] {
				inPool[string(c.Raw)] = true
				pool = append(pool, c)
			}
		}
	}

	index := map[string]int{}
	var out []model.ChainCert
	truncated := false
	add := func(c *x509.Certificate) {
		if c == nil {
			return
		}
		key := string(c.Raw)
		if _, ok := index[key]; ok {
			return
		}
		if len(out) >= maxChainEvidence {
			truncated = true
			return
		}
		cc := model.ChainCert{
			Subject:      model.SanitizeCertName(c.Subject.String()),
			Issuer:       model.SanitizeCertName(c.Issuer.String()),
			KeyAlgorithm: keyAlgorithm(c.PublicKey),
			IsCA:         c.IsCA,
			TrustAnchor:  roots[key],
			// A root is a root whether or not this machine
			// trusts it: subject == issuer with a verifying
			// self-signature. Verified directly, not via
			// CheckSignatureFrom, whose IsCA/KeyUsage
			// requirements would exclude BC-less true roots.
			// Same-name rekey intermediates fail the
			// signature check and do not count. Root-only
			// distrust dates (Windows) key off SelfSigned
			// alone — a locally-trusted intermediate is a
			// trust anchor, not a root.
			SelfSigned: bytes.Equal(c.RawSubject, c.RawIssuer) &&
				c.CheckSignature(c.SignatureAlgorithm, c.RawTBSCertificate, c.Signature) == nil,
			OnChain: onChain[key],
		}
		if !c.NotAfter.IsZero() {
			cc.NotAfter = c.NotAfter.UTC().Format("2006-01-02")
		}
		index[key] = len(out)
		out = append(out, cc)
	}
	// Root offenders first: under the evidence cap, dropping the
	// root would silently understate the stamped deadline from
	// the Windows root date to Chrome's later any-CA date.
	for _, o := range named {
		if bytes.Equal(o.cert.RawSubject, o.cert.RawIssuer) &&
			o.cert.CheckSignature(o.cert.SignatureAlgorithm, o.cert.RawTBSCertificate, o.cert.Signature) == nil {
			add(o.cert)
		}
	}
	for _, o := range named {
		add(o.cert)
	}
	seenAlg := map[string]bool{}
	for _, c := range pool {
		if !onChain[string(c.Raw)] {
			continue
		}
		alg := keyAlgorithm(c.PublicKey)
		if !seenAlg[alg] {
			seenAlg[alg] = true
			add(c)
		}
	}
	for _, c := range pool {
		if onChain[string(c.Raw)] {
			add(c)
		}
	}
	for _, c := range pool {
		add(c)
	}
	// Anything in the pool that did not fit is truncation, even if
	// the priority passes above never attempted it.
	if len(out) < len(pool) {
		truncated = true
	}
	return out, truncated
}

// isP256Key reports whether pub is an ECDSA P-256 public key —
// exactly the key Chrome's CA distrust names. Compared by curve
// parameters, not pointer identity, so a custom-curve copy of the
// P-256 parameters counts the same as the named curve (and agrees
// with keyAlgorithm's naming). Other curves (P-224, P-384, P-521)
// are not P-256 and do not offend.
func isP256Key(pub any) bool {
	k, ok := pub.(*ecdsa.PublicKey)
	if !ok {
		return false
	}
	if k.Curve == elliptic.P256() {
		return true
	}
	params := k.Curve.Params()
	want := elliptic.P256().Params()
	return params != nil && want != nil &&
		params.Name == want.Name && params.BitSize == want.BitSize &&
		params.P.Cmp(want.P) == 0 && params.N.Cmp(want.N) == 0
}

// keyAlgorithm names a certificate public key in the canonical
// registry ID shape (ECDSA-P256, RSA-2048, Ed25519) so watch can
// match chain evidence against registry distrust entries.
func keyAlgorithm(pub any) string {
	switch k := pub.(type) {
	case *ecdsa.PublicKey:
		if isP256Key(pub) {
			return "ECDSA-P256"
		}
		if params := k.Curve.Params(); params != nil && params.Name != "" {
			// Curve names carry a hyphen ("P-384"); canonical
			// registry IDs do not ("ECDSA-P384").
			return "ECDSA-" + strings.ReplaceAll(params.Name, "-", "")
		}
		return "ECDSA-unknown-curve"
	case *rsa.PublicKey:
		return fmt.Sprintf("RSA-%d", k.N.BitLen())
	case ed25519.PublicKey:
		return "Ed25519"
	default:
		return fmt.Sprintf("UNKNOWN (%T)", pub)
	}
}
