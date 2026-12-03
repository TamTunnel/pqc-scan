// Command pqc is the PQC scanner CLI: a read-only, offline, single
// static binary that inventories cryptography in a repository, probes
// TLS hosts for silent hybrid downgrades, and emits a CycloneDX 1.7
// CBOM, a Mosca-ranked migration plan, an agility score, and Markdown /
// static-HTML / one-page board reports.
//
// It does NOT change keys, certificates, code or traffic, and it does
// NOT claim any system is "quantum-safe" after migrating to ML-KEM.
//
// Subcommands:
//
//	pqc scan <root> [--out dir] [--personal] [--policy file] [--lifetime N] [--migration N] [--hosts h1,h2] [--registry file]
//	pqc probe <host...>
//	pqc check --baseline file [--policy file] [--registry file] <root>
//	pqc diff --baseline file [--registry file] <root>
//	pqc report --cbom file [--out dir]
//	pqc version
//
// Exit codes: scan 0 (always, unless an error occurs); check 1 if the
// policy fails; diff 0; any error 1; bad flags 2.
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/tamtunnel/pqc-scan/internal/cbom"
	"github.com/tamtunnel/pqc-scan/internal/model"
	"github.com/tamtunnel/pqc-scan/internal/plan"
	"github.com/tamtunnel/pqc-scan/internal/policy"
	"github.com/tamtunnel/pqc-scan/internal/probe"
	"github.com/tamtunnel/pqc-scan/internal/registry"
	"github.com/tamtunnel/pqc-scan/internal/report"
	"github.com/tamtunnel/pqc-scan/internal/scanner"
	"github.com/tamtunnel/pqc-scan/internal/score"
)

// Version is the CLI version (v0.1 thin slice).
const Version = "0.1.0"

var (
	stdout io.Writer = os.Stdout
	stderr io.Writer = os.Stderr
)

func main() {
	os.Exit(run(os.Args[1:]))
}

const usageText = `pqc — read-only post-quantum cryptography scanner (v0.1 thin slice)

Usage:
  pqc scan <root> [--out dir] [--personal] [--policy file] [--lifetime N] [--migration N] [--hosts h1,h2] [--registry file]
  pqc probe <host...>
  pqc check --baseline file [--policy file] [--registry file] <root>
  pqc diff --baseline file [--registry file] <root>
  pqc report --cbom file [--out dir]
  pqc version
  pqc help

--registry loads a registry YAML file instead of the embedded one
(same format as algorithms.yaml). Re-rank with a changed registry —
e.g. a family downgraded after a new weakness — with no code change;
the file's version is reported as RegistryVersion in scan.json.

Read-only: pqc finds and classifies cryptography. It does not change
keys, certificates, code or traffic. It does not claim any system is
"quantum-safe" after migrating to ML-KEM.

Offline by default; no telemetry. The only network use is pqc probe
against hosts you name explicitly.

scan    inventory a repository; writes scan.json, cbom.json, report.md,
        report.html and board.html into --out (default: current directory).
        --personal scans $HOME with the same scanners (no separate profile).
        --policy only warns on scan; enforcement is pqc check's job.
probe   probe TLS hosts (both-offerings test: hybrid-first and hybrid-only).
check   fail (exit 1) if any finding NEW versus the baseline violates
        the policy. Removing a finding never fails.
diff    show added / removed / changed findings versus a baseline.
report  regenerate cbom.json, report.md, report.html and board.html from
        a saved scan JSON file (model.ScanResult JSON).
version print the version.
`

func usage() {
	fmt.Fprint(stdout, usageText)
}

func run(args []string) int {
	if len(args) == 0 {
		usage()
		return 2
	}
	switch args[0] {
	case "scan":
		return runScan(args[1:])
	case "probe":
		return runProbe(args[1:])
	case "check":
		return runCheck(args[1:])
	case "diff":
		return runDiff(args[1:])
	case "report":
		return runReport(args[1:])
	case "version":
		fmt.Fprintf(stdout, "pqc version %s (read-only scanner; stdlib only)\n", Version)
		return 0
	case "help", "-h", "--help":
		usage()
		return 0
	default:
		fmt.Fprintf(stderr, "pqc: unknown subcommand %q\n", args[0])
		usage()
		return 2
	}
}

// splitFlags partitions args into flag tokens and positional tokens so
// flags work both before and after the positional argument, as the
// usage text shows (Go's flag package alone stops parsing at the first
// positional). valueFlags names the flags that consume the following
// token as their value (all other flags are boolean or use --flag=value).
// A "--" token ends flag parsing; everything after it is positional.
func splitFlags(args []string, valueFlags map[string]bool) (flags, positional []string) {
	endOfFlags := false
	for i := 0; i < len(args); i++ {
		a := args[i]
		if endOfFlags {
			positional = append(positional, a)
			continue
		}
		if a == "--" {
			endOfFlags = true
			continue
		}
		if strings.HasPrefix(a, "-") && a != "-" {
			flags = append(flags, a)
			name := strings.TrimLeft(a, "-")
			if eq := strings.Index(name, "="); eq >= 0 {
				continue // --flag=value is complete
			}
			if valueFlags[name] && i+1 < len(args) {
				i++
				flags = append(flags, args[i])
			}
			continue
		}
		positional = append(positional, a)
	}
	return flags, positional
}

func newFlagSet(name string) *flag.FlagSet {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	return fs
}

// parseFlags parses flags (wherever they appear) and returns the
// positionals.
func parseFlags(fs *flag.FlagSet, args []string, valueFlags map[string]bool) ([]string, error) {
	flags, positional := splitFlags(args, valueFlags)
	if err := fs.Parse(flags); err != nil {
		return nil, err
	}
	return append(positional, fs.Args()...), nil
}

// loadRegistry loads the embedded registry, or the registry file named
// by --registry when one is given.
func loadRegistry(path string) (*registry.Registry, error) {
	if path == "" {
		return registry.Load()
	}
	return registry.LoadFile(path)
}

// doScan runs the full scan pipeline for root and returns the result.
// registryFile is the --registry path ("" = embedded registry).
func doScan(root string, lifetimeY, migrationY int, hosts []string, registryFile string) (model.ScanResult, error) {
	reg, err := loadRegistry(registryFile)
	if err != nil {
		return model.ScanResult{}, fmt.Errorf("load registry: %w", err)
	}
	findings, err := scanAll(root)
	if err != nil {
		return model.ScanResult{}, err
	}
	// Fill the registry-derived fields the model contract promises:
	// scanners emit raw canonical IDs; Family/Status come from the
	// registry lookup here, so scan.json/CBOM/report all agree and the
	// quantum-vulnerable count in runScan is correct.
	for i := range findings {
		if e, ok := reg.Lookup(findings[i].Algorithm); ok {
			findings[i].Family = e.Family
			findings[i].Status = e.Status
		}
	}
	var probes []model.ProbeResult
	for _, h := range hosts {
		pr, err := probe.Probe(strings.TrimSpace(h))
		if err != nil {
			// A failed probe is recorded, not fatal: the scan of the
			// repository itself still stands.
			fmt.Fprintf(stderr, "pqc: probe %s failed: %v\n", h, err)
			probes = append(probes, model.ProbeResult{Host: h, Classification: "error", Error: err.Error()})
			continue
		}
		probes = append(probes, pr)
	}
	// registry.Load returns the package's own *Registry (which embeds
	// *model.Registry); score/plan take a *model.Registry, so pass
	// reg.Model(). This is the one place the two types meet.
	mosca := score.Mosca(findings, reg.Model(), lifetimeY, migrationY)
	agility := score.Agility(findings, probes, reg.Model())
	pl := plan.Build(findings, mosca, agility, reg.Model())
	return model.ScanResult{
		Root:            root,
		RegistryVersion: reg.Version,
		Findings:        findings,
		Probes:          probes,
		Mosca:           mosca,
		Agility:         agility,
		Plan:            pl,
	}, nil
}

// scanAll merges the code, certificate and manifest scanners,
// deduplicating by Finding.ID (first scanner wins on a collision).
func scanAll(root string) ([]model.Finding, error) {
	seen := map[string]bool{}
	var out []model.Finding
	for _, fn := range []func(string) ([]model.Finding, error){
		scanner.Scan, scanner.ScanCerts, scanner.ScanManifests,
	} {
		fs, err := fn(root)
		if err != nil {
			return nil, fmt.Errorf("scan %s: %w", root, err)
		}
		for _, f := range fs {
			if seen[f.ID] {
				continue
			}
			seen[f.ID] = true
			out = append(out, f)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, nil
}

// writeOutputs writes scan.json, cbom.json, report.md, report.html and
// board.html for result into outDir.
func writeOutputs(outDir string, result model.ScanResult) error {
	if err := os.MkdirAll(outDir, 0o755); err != nil {
		return fmt.Errorf("create output dir: %w", err)
	}
	scanJSON, err := json.MarshalIndent(result, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal scan result: %w", err)
	}
	if err := os.WriteFile(filepath.Join(outDir, "scan.json"), scanJSON, 0o644); err != nil {
		return fmt.Errorf("write scan.json: %w", err)
	}
	cb, err := cbom.Build(result)
	if err != nil {
		return fmt.Errorf("build CBOM: %w", err)
	}
	if err := cbom.Validate(cb); err != nil {
		return fmt.Errorf("validate CBOM: %w", err)
	}
	if err := os.WriteFile(filepath.Join(outDir, "cbom.json"), cb, 0o644); err != nil {
		return fmt.Errorf("write cbom.json: %w", err)
	}
	for name, content := range map[string]string{
		"report.md":   report.Markdown(result),
		"report.html": report.HTML(result),
		"board.html":  report.Board(result),
	} {
		if err := os.WriteFile(filepath.Join(outDir, name), []byte(content), 0o644); err != nil {
			return fmt.Errorf("write %s: %w", name, err)
		}
	}
	return nil
}

func runScan(args []string) int {
	fs := newFlagSet("scan")
	outDir := fs.String("out", ".", "output directory")
	personal := fs.Bool("personal", false, "scan $HOME with the same scanners")
	policyFile := fs.String("policy", "", "policy file (warn only on scan)")
	lifetime := fs.Int("lifetime", 10, "data lifetime in years for Mosca scoring")
	migration := fs.Int("migration", 3, "migration effort in years for Mosca scoring")
	hosts := fs.String("hosts", "", "comma-separated TLS hosts to probe")
	registryFile := fs.String("registry", "", "registry YAML file (default: embedded algorithms.yaml)")
	pos, err := parseFlags(fs, args, map[string]bool{"out": true, "policy": true, "lifetime": true, "migration": true, "hosts": true, "registry": true})
	if err != nil {
		fmt.Fprintf(stderr, "pqc scan: %v\n", err)
		usage()
		return 2
	}
	root := "."
	if len(pos) > 0 {
		root = pos[0]
	}
	if *personal {
		home, err := os.UserHomeDir()
		if err != nil {
			fmt.Fprintf(stderr, "pqc scan: cannot determine $HOME: %v\n", err)
			return 1
		}
		root = home
	}
	var hostList []string
	if *hosts != "" {
		hostList = strings.Split(*hosts, ",")
	}
	result, err := doScan(root, *lifetime, *migration, hostList, *registryFile)
	if err != nil {
		fmt.Fprintf(stderr, "pqc scan: %v\n", err)
		return 1
	}
	if err := writeOutputs(*outDir, result); err != nil {
		fmt.Fprintf(stderr, "pqc scan: %v\n", err)
		return 1
	}
	vuln := 0
	for _, f := range result.Findings {
		if f.Status == "quantum-vulnerable" {
			vuln++
		}
	}
	fmt.Fprintf(stdout, "pqc scan: %d findings (%d quantum-vulnerable), %d probes, agility %d/100; wrote scan.json, cbom.json, report.md, report.html, board.html to %s\n",
		len(result.Findings), vuln, len(result.Probes), result.Agility.Total, *outDir)
	if *policyFile != "" {
		pol, err := policy.LoadPolicy(*policyFile)
		if err != nil {
			fmt.Fprintf(stderr, "pqc scan: %v\n", err)
			return 1
		}
		failed, added := policy.Check(nil, result.Findings, pol)
		if failed {
			fmt.Fprintf(stdout, "pqc scan: policy warning: %d new finding(s) violate the policy (see pqc check for enforcement):\n", len(added))
			for _, f := range added {
				fmt.Fprintf(stdout, "  %s %s (%s:%d)\n", f.Algorithm, f.ID, f.File, f.Line)
			}
		}
	}
	return 0
}

func runProbe(args []string) int {
	fs := newFlagSet("probe")
	asJSON := fs.Bool("json", false, "print results as JSON")
	pos, err := parseFlags(fs, args, map[string]bool{})
	if err != nil {
		fmt.Fprintf(stderr, "pqc probe: %v\n", err)
		usage()
		return 2
	}
	if len(pos) == 0 {
		fmt.Fprintln(stderr, "pqc probe: at least one host is required")
		usage()
		return 2
	}
	var results []model.ProbeResult
	for _, h := range pos {
		pr, err := probe.Probe(h)
		if err != nil {
			fmt.Fprintf(stderr, "pqc probe: %s: %v\n", h, err)
			results = append(results, model.ProbeResult{Host: h, Classification: "error", Error: err.Error()})
			continue
		}
		results = append(results, pr)
	}
	if *asJSON {
		data, err := json.MarshalIndent(results, "", "  ")
		if err != nil {
			fmt.Fprintf(stderr, "pqc probe: %v\n", err)
			return 1
		}
		fmt.Fprintln(stdout, string(data))
		return 0
	}
	for _, pr := range results {
		fmt.Fprintf(stdout, "%s: hybrid-first=%s hybrid-only=%s tls=%s cert-sig=%s classification=%s\n",
			pr.Host, pr.HybridFirstGroup, pr.HybridOnlyGroup, pr.TLSVersion, pr.CertSigAlg, pr.Classification)
		if pr.Error != "" {
			fmt.Fprintf(stdout, "  error: %s\n", pr.Error)
		}
	}
	return 0
}

// scanRootForGate scans root for the check/diff subcommands.
// registryFile is the --registry path ("" = embedded registry).
func scanRootForGate(root string, registryFile string) (model.ScanResult, error) {
	return doScan(root, 10, 3, nil, registryFile)
}

func runCheck(args []string) int {
	fs := newFlagSet("check")
	baselineFile := fs.String("baseline", "", "baseline JSON file (required)")
	policyFile := fs.String("policy", "", "policy file (default policy if omitted)")
	registryFile := fs.String("registry", "", "registry YAML file (default: embedded algorithms.yaml)")
	pos, err := parseFlags(fs, args, map[string]bool{"baseline": true, "policy": true, "registry": true})
	if err != nil {
		fmt.Fprintf(stderr, "pqc check: %v\n", err)
		usage()
		return 2
	}
	if *baselineFile == "" {
		fmt.Fprintln(stderr, "pqc check: --baseline is required")
		usage()
		return 2
	}
	root := "."
	if len(pos) > 0 {
		root = pos[0]
	}
	baseline, err := policy.LoadBaseline(*baselineFile)
	if err != nil {
		fmt.Fprintf(stderr, "pqc check: %v\n", err)
		return 1
	}
	var pol *policy.Policy
	if *policyFile == "" {
		pol, err = policy.DefaultPolicy()
	} else {
		pol, err = policy.LoadPolicy(*policyFile)
	}
	if err != nil {
		fmt.Fprintf(stderr, "pqc check: %v\n", err)
		return 1
	}
	result, err := scanRootForGate(root, *registryFile)
	if err != nil {
		fmt.Fprintf(stderr, "pqc check: %v\n", err)
		return 1
	}
	failed, added := policy.Check(baseline, result.Findings, pol)
	if failed {
		fmt.Fprintf(stdout, "pqc check: FAILED — %d new finding(s) violate the policy:\n", len(added))
		for _, f := range added {
			fmt.Fprintf(stdout, "  %s %s (%s:%d)\n", f.Algorithm, f.ID, f.File, f.Line)
		}
		return 1
	}
	fmt.Fprintf(stdout, "pqc check: passed (%d added finding(s), none denied)\n", len(added))
	return 0
}

func runDiff(args []string) int {
	fs := newFlagSet("diff")
	baselineFile := fs.String("baseline", "", "baseline JSON file (required)")
	registryFile := fs.String("registry", "", "registry YAML file (default: embedded algorithms.yaml)")
	pos, err := parseFlags(fs, args, map[string]bool{"baseline": true, "registry": true})
	if err != nil {
		fmt.Fprintf(stderr, "pqc diff: %v\n", err)
		usage()
		return 2
	}
	if *baselineFile == "" {
		fmt.Fprintln(stderr, "pqc diff: --baseline is required")
		usage()
		return 2
	}
	root := "."
	if len(pos) > 0 {
		root = pos[0]
	}
	baseline, err := policy.LoadBaseline(*baselineFile)
	if err != nil {
		fmt.Fprintf(stderr, "pqc diff: %v\n", err)
		return 1
	}
	result, err := scanRootForGate(root, *registryFile)
	if err != nil {
		fmt.Fprintf(stderr, "pqc diff: %v\n", err)
		return 1
	}
	added, removed, changed := policy.Diff(baseline, result.Findings)
	fmt.Fprintf(stdout, "pqc diff: +%d added, -%d removed, ~%d changed\n", len(added), len(removed), len(changed))
	for _, f := range added {
		fmt.Fprintf(stdout, "+ %s %s (%s:%d)\n", f.Algorithm, f.ID, f.File, f.Line)
	}
	for _, f := range removed {
		fmt.Fprintf(stdout, "- %s %s (%s:%d)\n", f.Algorithm, f.ID, f.File, f.Line)
	}
	for _, f := range changed {
		fmt.Fprintf(stdout, "~ %s %s (%s:%d)\n", f.Algorithm, f.ID, f.File, f.Line)
	}
	return 0
}

func runReport(args []string) int {
	fs := newFlagSet("report")
	cbomFile := fs.String("cbom", "", "saved scan JSON file (model.ScanResult JSON; flag kept as --cbom for the CBOM workflow)")
	scanFile := fs.String("scan", "", "alias for --cbom: saved scan JSON file")
	outDir := fs.String("out", ".", "output directory")
	if _, err := parseFlags(fs, args, map[string]bool{"cbom": true, "scan": true, "out": true}); err != nil {
		fmt.Fprintf(stderr, "pqc report: %v\n", err)
		usage()
		return 2
	}
	in := *cbomFile
	if in == "" {
		in = *scanFile
	}
	if in == "" {
		fmt.Fprintln(stderr, "pqc report: --cbom <scan.json> is required")
		usage()
		return 2
	}
	data, err := os.ReadFile(in)
	if err != nil {
		fmt.Fprintf(stderr, "pqc report: read %s: %v\n", in, err)
		return 1
	}
	var result model.ScanResult
	if err := json.Unmarshal(data, &result); err != nil {
		fmt.Fprintf(stderr, "pqc report: %s is not a scan JSON file (model.ScanResult): %v\n", in, err)
		return 1
	}
	if err := writeOutputs(*outDir, result); err != nil {
		fmt.Fprintf(stderr, "pqc report: %v\n", err)
		return 1
	}
	fmt.Fprintf(stdout, "pqc report: regenerated cbom.json, report.md, report.html, board.html in %s\n", *outDir)
	return 0
}
