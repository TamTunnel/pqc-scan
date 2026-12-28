# v1.3 live demo — Windows P-256 root distrust date (2026-12-28)

Dogfood against two local TLS servers, roots trusted via
`SSL_CERT_FILE`, leaves deliberately P-256 in both shapes
(subscriber keys must not flag):

- `127.0.0.1:18443` — leaf (P-256) ← P-256 intermediate ← P-384
  root: the intermediate shape. Windows' February 23, 2027 date is
  roots-only, so this chain stamps only Chrome's March 15, 2027.
- `127.0.0.1:18444` — leaf (P-256) ← P-384 intermediate ← P-256
  root: the root shape. This chain stamps Windows' February 23,
  2027 and names Microsoft.

Registry 2.0.3 adds the root-only date to ECDSA-P256
(`ca_root_distrust_after: 2027-02-23`, Microsoft Trusted Root
Program announcement 2026-12-04) alongside the existing Chrome
any-CA date (`ca_distrust_after: 2027-03-15`). The signed feed
`registry-2.0.3.yaml` in this repo is hash-chained to 2.0.2
(`previous_hash` f7e34883…83c3f5) and signed with the maintainer
key via `scripts/sign-feed.go` (fingerprint `ec5c297783e1f514`).
No Apple, Firefox, or Edge dates are encoded. Verbatim terminal
output, trimmed only for length.

## 1. Probe stamps each shape with its own programme's date

```
$ pqc probe 127.0.0.1:18443 127.0.0.1:18444
127.0.0.1:18443: hybrid-first=X25519MLKEM768 hybrid-only=X25519MLKEM768 tls=1.3 cert-sig=ECDSA-SHA256 classification=hybrid
  ca-chain: p256-ca — CN=Dogfood P256 Intermediate,O=Dogfood (ECDSA P-256 CA; Chrome rejects such chains from 2027-03-15)
127.0.0.1:18444: hybrid-first=X25519MLKEM768 hybrid-only=X25519MLKEM768 tls=1.3 cert-sig=ECDSA-SHA384 classification=hybrid
  ca-chain: p256-ca — CN=Dogfood RootP256 Root,O=Dogfood (ECDSA P-256 CA; Windows removes trust in such P-256 roots from 2027-02-23)
```

The intermediate-only chain never stamps February 23; the root
chain stamps the earlier date and does not say "Chrome".

## 2. Install the signed 2.0.3 feed

```
$ pqc registry update ./registry-2.0.3.yaml --store /tmp/pqc-dogfood13/store
pqc registry: installed version 2.0.3 (sha256 8954dd628222df771802ea57cf11fc6ed2b899e91b786db70f4e41f8f4b6246e, key fingerprint ec5c297783e1f514) in /tmp/pqc-dogfood13/store
```

## 3. Scan under 2.0.2, watch under the 2.0.3 feed

Scan recorded under registry 2.0.2 (both hosts stamped
2027-03-15/Chrome — the root date did not exist yet), baseline
established against the signed 2.0.2 feed file, then watch against
the signed 2.0.3 store:

```
$ pqc watch --scan scan.json --state state --registry registry-2.0.2.yaml   # baseline
pqc watch: baseline established for registry 2.0.2 (feed date 2026-12-19): no prior state to compare; agility 40 (family 0, hybrid 25, fallback 20, swap 20, vendor 10)
$ pqc watch --scan scan.json --state state --store store   # signed feed 2.0.3
pqc watch: ALERT [Action] ca-root-distrust ECDSA-P256 (registry 2.0.3, feed date 2026-12-28): ca_root_distrust_after (none) -> 2027-02-23; probed host(s) chain through a ECDSA-P256 root CA: 127.0.0.1:18444 (CN=Dogfood RootP256 Root,O=Dogfood); Windows removes trust in such P-256 roots from 2027-02-23; agility 40 -> 40 (Δ+0)
pqc watch: checked registry 2.0.3 (feed date 2026-12-28): 1 alert(s) — see alerts.json in state
exit=1
```

Only the root-shape host is named; the intermediate-shape host
(18443) does not raise the root alert. Note the reachability
limit stated in the README: on the default embedded-registry path
the 2027-02-23 exposure surfaces at probe/scan/report time; the
watch alert fires when the date arrives via feed after chain
evidence was recorded, as here. Scans recorded before v1.3 lack
the `self_signed` chain-evidence flag, so a presented-only root in
an old scan may need a re-probe before the Windows date can stamp;
verified anchors in old scans are treated as roots (the only root
evidence they carry), while new evidence keys root-ness off the
certificate itself, so a locally-trusted intermediate never stamps
February 23.
