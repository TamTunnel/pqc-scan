# v1.4 demo — December 30, 2026 NIST schedule (2027-01-01)

Registry 2.1.0 encodes the December 30, 2026 accelerated schedule:
sub-384-bit curves deprecated now, disallowed for new use after
2027-12-31; RSA ≥2048 / P-384 / P-521 / Ed448 deprecated after
2028-12-31, disallowed after 2032-12-31; DSA disallowed now.
X25519/secp256k1 are category-covered, not named. The feed is
hash-chained to 2.0.3 and dual-signed Ed25519 + ML-DSA-65
(ML-DSA public fingerprint `b139a21c579d769f…`; ML-DSA primary
next cycle). Verbatim terminal output, trimmed only for length.

## 1. Install chain 2.0.3 → 2.1.0, tamper refused

```
$ pqc registry update registry-2.0.3.yaml --store /tmp/pqc-store-test
pqc registry: installed version 2.0.3 (sha256 8954dd62…, ed25519 key fingerprint ec5c297783e1f514)
$ pqc registry update registry-2.1.0.yaml --store /tmp/pqc-store-test
pqc registry: installed version 2.1.0 (sha256 b697c3dc…, ed25519 key fingerprint ec5c297783e1f514, mldsa65 key fingerprint b139a21c579d769f)
# feed-state.json records mldsa_key_fingerprint b139a21c579d769f
$ pqc registry update /tmp/reg-tamper.yaml --store /tmp/pqc-store-test2   # ML-DSA half flipped
pqc registry update: refused: check 1 (signature): ML-DSA-65 signature does not verify
against the trusted ML-DSA key (fingerprint b139a21c579d769f) — the feed was not
signed by the trusted key, or it was tampered with after signing
exit=1
```

## 2. Watch: status flip alerts once, with dates

Fixture repo with one Ed25519 signing use, scanned under registry
2.0.3, baseline established, then watch under 2.1.0:

```
$ pqc watch --scan scan.json --state state --registry registry-2.1.0.yaml
pqc watch: ALERT [Action] status-change Ed25519 (registry 2.1.0, feed date 2027-01-01):
coverage  -> named; deprecated_after 2030-12-31 -> 2026-12-30;
disallowed_after 2035-12-31 -> 2027-12-31; status quantum-vulnerable -> deprecated;
agility 40 -> 40 (Δ+0)
exit=1
```

Re-running without re-scanning does not re-alert; it refuses
loudly and asks for a re-scan under the active registry (the
recorded transition cannot be verified from signed material for a
scan still claiming 2.0.3). The CI cache fix (split restore/save,
unique key per run, save `if: always()`) makes the alert run's
state persist, so the alert fires once, not weekly.

## 3. Self-scan and dogfood

```
$ pqc scan . --out ./pqc-out
pqc scan: 63 findings (42 quantum-vulnerable/deprecated/disallowed;
sub-384 burn-down 26 to zero by 2027-12-31), 0 probes, agility 40/100
```

Our own four identity/receipt repos, same binary:

| Repo | Findings | Ed25519 (deprecated) | Sub-384 burn-down |
|---|---|---|---|
| AgentCred | 11 | 4 | 4 |
| Vouchard | 14 | 2 | 2 |
| AgentArb | 6 | 2 | 2 |
| Crewwatch | 9 | 3 | 3 |

Every Ed25519 finding scores urgent/high with a
days-to-disallowance countdown; none drops to medium.

## 4. Honest scope

NIST dates bind federal systems; private sector = guidance, not a
mandate (force via contracts, auditors, FIPS products, PCI DSS
12.3.3). Hybrid X25519MLKEM768 stays legitimate after classical
disallowance. RSA is not broken. Kill criteria: fewer than 10
external CI adopters and zero remediation requests by 2027-03-15
stops Phase 2. Canary controller not built.
