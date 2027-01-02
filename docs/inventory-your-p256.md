# Inventory your P-256 — checklist

The Dec 30, 2026 NIST schedule: sub-384 curves deprecated now,
disallowed for new use after 2027-12-31. Federal mandate;
private-sector guidance with teeth (contracts, auditors, PCI DSS
12.3.3). Hybrid X25519MLKEM768 stays legitimate.

1. **Code**: grep is not enough — P-256 hides behind
   `prime256v1`, `secp256r1`, `P-256`, JWK `crv`, and library
   defaults. Inventory by algorithm+role+location (CBOM).
2. **Certificates**: leaf P-256 is fine in Chrome; a P-256 **CA**
   above it breaks 2027-03-15 (Windows roots 2027-02-23). Check
   chains, not leaves. 90-day certs from P-256 CAs issued after
   2026-12-15 are already in the trap.
3. **SSH**: `authorized_keys`, `known_hosts`, `*.pub`, host keys —
   Ed25519 everywhere, all in the burn-down.
4. **Config**: nginx `ssl_ecdh_curve`, OpenSSL `Curves`/`Groups`,
   sshd `KexAlgorithms` — curve lists pin classical groups long
   after code migrates. Prepend the hybrid group; keep classical
   as fallback input, not standalone.
5. **Signatures**: Ed25519/ECDSA-P256 signing (tokens, receipts,
   update signing, did:key) needs a dual-signature or ML-DSA plan;
   verifying old signatures is legacy use, new signatures end.
6. **Count down**: one number — sub-384 findings to zero by
   2027-12-31 — reviewed monthly. PCI DSS 12.3.3 wants the
   inventory + viability monitoring anyway; keep the evidence.
7. **Gate it**: CI check so new sub-384 uses fail the PR, and a
   watch so the next schedule move alerts once, not never.

`pqc scan .` does 1–4 and 6–7 read-only; `pqc probe` does 2.

Demo: https://tamtunnel.github.io/pqc-scan/ ·
Repo: https://github.com/TamTunnel/pqc-scan
