# v1.2 live demo — Chrome P-256 CA chain check (2026-12-19)

Dogfood against a local TLS server presenting leaf (P-256) ←
P-256 intermediate ← P-384 root, root trusted via `SSL_CERT_FILE`
(the leaf is deliberately P-256 too: subscriber keys must not
flag). Registry 2.0.2 adds the Chrome CA-distrust date to
ECDSA-P256 (`ca_distrust_after: 2027-03-15`, Chrome Root Program
announcement 2026-12-03); the signed feed `registry-2.0.2.yaml` in
this repo is hash-chained to 2.0.1 (`previous_hash` 9a4d4678…1889505)
and signed with the maintainer key via `scripts/sign-feed.go`
(fingerprint `ec5c297783e1f514`). Verbatim terminal output, trimmed
only for length.

## 1. Probe flags the P-256 intermediate by name, with the date

```
$ pqc probe 127.0.0.1:18443
127.0.0.1:18443: hybrid-first=X25519MLKEM768 hybrid-only=X25519MLKEM768 tls=1.3 cert-sig=ECDSA-SHA256 classification=hybrid
  ca-chain: p256-ca — CN=Dogfood P256 Intermediate,O=Dogfood (ECDSA P-256 CA; Chrome rejects such chains from 2027-03-15)
```

Hybrid key exchange, P-256 leaf, clean on every pre-v1.2 check —
and dated to break in Chrome. That is the gap this release closes.

## 2. Install the signed 2.0.2 feed

```
$ pqc registry update ./registry-2.0.2.yaml --store /tmp/pqc-dogfood/store
pqc registry: installed version 2.0.2 (sha256 f7e3488323469eb7d47815127b040cf69a6dfa574a344515fa361da72b83c3f5, key fingerprint ec5c297783e1f514) in /tmp/pqc-dogfood/store
```

## 3. Scan under the old registry, watch under the feed

Scan recorded under registry 2.0.1 (chain evidence present, no
distrust date yet), baseline established, then watch against the
signed 2.0.2 store:

```
$ pqc watch --scan scan.json --state state --registry registry-2.0.1.yaml   # baseline
pqc watch: baseline established for registry 2.0.1 (feed date 2026-12-03): no prior state to compare; agility 40 (family 0, hybrid 25, fallback 20, swap 20, vendor 10)
$ pqc watch --scan scan.json --state state --store store   # signed feed 2.0.2
pqc watch: ALERT [Action] ca-distrust ECDSA-P256 (registry 2.0.2, feed date 2026-12-19): ca_distrust_after (none) -> 2027-03-15; probed host(s) chain through a ECDSA-P256 CA: 127.0.0.1:18443 (CN=Dogfood P256 Intermediate,O=Dogfood); Chrome rejects such chains from 2027-03-15; agility 40 -> 40 (Δ+0)
pqc watch: checked registry 2.0.2 (feed date 2026-12-19): 1 alert(s) — see alerts.json in /tmp/pqc-dogfood/state
exit=1
```

Note the reachability limit stated in the README: on the default
embedded-registry path the 2027-03-15 exposure surfaces at
probe/scan/report time; the watch alert fires when a distrust date
arrives via feed after chain evidence was recorded, as here.
