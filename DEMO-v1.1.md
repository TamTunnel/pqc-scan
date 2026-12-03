# v1.1 live demo — simulated registry downgrade (2026-12-03)

Dogfood on the repo's own committed `baseline.json` (23 findings,
registry 2.0.1, agility 40). A v2.0.2 feed was built from the embedded
registry with ML-KEM-768 downgraded (`approved`/`high` →
`watch`/`medium`, source "CIRG updated assessment 2026-12-03") plus
the `feed:` manifest (`previous_version 2.0.1`, `previous_hash`
9a4d4678…1889505), signed with the real maintainer key via
`scripts/sign-feed.go` (fingerprint `ec5c297783e1f514`), and installed
into a scratch store. Verbatim terminal output, trimmed only for
length.

## 1. Install the signed feed

```
$ pqc registry update /tmp/demo-feed/registry-2.0.2.yaml --store /tmp/demo-store
pqc registry: installed version 2.0.2 (sha256 7ad1651b98c170ebb2bd70ee37faa36d76e5afb2bef1d53707613f100af3c06c, key fingerprint ec5c297783e1f514) in /tmp/demo-store
exit=0
```

## 2. Re-score the stored scan (no re-scan, no re-probe)

```
$ pqc rescore --scan baseline.json --store /tmp/demo-store --out /tmp/demo-rescore
pqc rescore: registry 2.0.2 (store:/tmp/demo-store/registry.yaml); agility 40 -> 40; 0 mosca change(s), 1 wave change(s), 1 registry change(s); wrote scan.json, cbom.json, report.md, report.html, board.html, rescore-diff.json to /tmp/demo-rescore
exit=0
```

`rescore-diff.json` records old 2.0.1 → new 2.0.2, agility 40 → 40,
0 Mosca changes, 1 wave change, and the ML-KEM-768 registry change
(confidence high → medium, status approved → watch, CIRG source,
2026-12-03) annotated with its affected findings and waves. The wave
change is wave 2: signature-migration actions flip from pure
ML-DSA-65/87 to composite/dual (ML-DSA + classical).

## 3. Watch alerts, with full provenance

```
$ pqc watch --scan baseline.json --state /tmp/demo-watch-state --store /tmp/demo-store
pqc watch: ALERT [Advisory] status-change ML-KEM-768 (registry 2.0.2, feed date 2026-12-03): confidence high -> medium; status approved -> watch; agility 40 -> 40 (Δ+0)
pqc watch: checked registry 2.0.2 (feed date 2026-12-03): 1 alert(s) — see alerts.json in /tmp/demo-watch-state
exit=1
```

`alerts.json` carries the alert with registry version, feed date,
source ("CIRG updated assessment 2026-12-03"), date, agility
before/after, and 4 `plan_moves` (the composite flips). The alert
fires on replacement weakening, not on an agility drop — agility did
not move on this inventory (V-1 nuance, recorded in
VALIDATION-v1.1.md).

## 4. De-dup: second run raises nothing new

```
$ pqc watch --scan baseline.json --state /tmp/demo-watch-state --store /tmp/demo-store
pqc watch: checked registry 2.0.2 (feed date 2026-12-03): no alerts
exit=0
```

## 5. Tampered feed refused, old registry kept

One byte flipped in a copy of the feed after signing:

```
$ pqc registry update /tmp/demo-feed/tampered.yaml --store /tmp/demo-store
pqc registry update: refused: check 1 (signature): Ed25519 signature does not verify against the trusted key (fingerprint ec5c297783e1f514) — the feed was not signed by the trusted key, or it was tampered with after signing
exit=1
```

The store still holds the good 2.0.2 (`feed-state.json` version
2.0.2, same hash); the failure is recorded in `last_error`.
