# Deciding test for B1 (REVIEW-v0.1) — 2026-12-03

## Question

Why does the hybrid-only handshake fail against real hosts: Go's
ClientHello composition, the egress proxy, or server policy? And can
the hybrid+P-256 offering variant prove a live `downgrade`?

## Method

Non-Go client: OpenSSL 3.5.4, built from source in
`~/openssl35-build` (`openssl version` → `OpenSSL 3.5.4 30 Sep 2025`),
via the same egress proxy as the Go probe (`s_client -proxy
hatch-egress-proxy:3128` with proxy auth). Hosts: google.com,
cloudflare.com.

## Results

| Offered groups | google.com | cloudflare.com |
|---|---|---|
| `X25519MLKEM768` (hybrid-only) | TLS alert handshake_failure | TLS alert handshake_failure |
| `X25519MLKEM768:X25519` (hybrid-first) | OK, server picks **X25519** | OK, server picks **X25519** |
| `X25519MLKEM768:P-256:P-384` | OK, server picks **P-256** | OK, server picks **P-256** |
| `X25519MLKEM768:P-521` | TLS alert handshake_failure | TLS alert handshake_failure |
| `X25519MLKEM768:X448` | TLS alert handshake_failure | TLS alert handshake_failure |
| hybrid-only + ALPN h2 | TLS alert handshake_failure | TLS alert handshake_failure |
| hybrid-first + ALPN h2 / h2,http/1.1 | OK, server picks **X25519** | OK, server picks **X25519** |

The Go stdlib probe gives identical results on the same hosts
(hybrid-only → `remote error: tls: handshake failure`; hybrid-first
→ X25519; hybrid+P-256 → P-256).

## Conclusions

1. **Not Go, not the proxy.** A non-Go client fails identically, so
   the cause is **server policy**: the offer must contain a classical
   group the server supports (X25519 / P-256 / P-384). Offers with
   only the hybrid group, or hybrid plus an unsupported classical
   group (P-521, X448), are rejected. ALPN does not change it.
2. **Route (a) is not provable.** The hybrid+P-256 variant cannot
   distinguish "server supports hybrid, prefers classical" from
   "server has no hybrid support": both predict a P-256 pick.
   Classifying that pick as a proven `downgrade` would assert hybrid
   support the data does not prove. No third offer breaks the tie
   from the client side.
3. **Route (b) is the fix.** `downgrade-candidate` is the ceiling for
   hosts that reject hybrid-only offers. `downgrade` remains
   reachable — and is proven in tests — for any host whose
   hybrid-only handshake succeeds. See `Classify`'s doc comment,
   `TestProbeDowngradeCeiling`, and README residual risks.
4. **Sulat Dec 3, unresolved, not a contradiction for this probe.**
   Sulat's test offered hybrid-only and got hybrid; ours offers
   hybrid-only and gets handshake_failure from two independent
   clients. Sulat's hosts and client are unknown from the report, so
   neither result is disproven — the probe records both offerings
   precisely so the two tests are never conflated, and it classifies
   from what it observes on each host.
