# pqc-scan

A read-only scanner that answers one question about your code: **where
is your cryptography still the old kind, and how fast could you change
it if the replacement weakens?**

Live demo (sample scan + walkthrough video):
https://tamtunnel.github.io/pqc-scan/

Start here: [Inventory your P-256 — checklist](docs/inventory-your-p256.md)

## What changed on December 30, 2026 (v1.4)

NIST published an accelerated transition schedule on December 30,
2026, superseding the old IR 8547 dates (deprecated 2030,
disallowed 2035). The new per-class schedule, which registry 2.1.0
encodes and the scorer, planner, report and watch now consume
directly:

| Class | Status now | Disallowed for new use after |
|---|---|---|
| Sub-384-bit curves: P-224, P-256, Ed25519 (named); X25519, secp256k1 (category-covered, see below) | **deprecated now** | **2027-12-31** |
| RSA ≥2048, P-384, P-521, Ed448 | acceptable | deprecated after 2028-12-31, disallowed after 2032-12-31 |
| DSA signing; FIPS 186-parameter FFDH/MQV | **disallowed now** | — |
| Safe-prime FFDH ≥2048 (`ffdhe2048`–`ffdhe8192`, `diffie-hellman-group14/16/18`) | acceptable through 2028 (`DH-FFDHE`) | deprecated after 2028-12-31, disallowed after 2032-12-31 |
| RSA <2048 | disallowed | — |

Honest scope, because the dates are easy to oversell:

- **These dates bind federal systems** (FISMA / SP 800-131A; EO
  14412 sets federal high-value-asset deadlines of 2030-12-31 for
  PQC key establishment and 2031-12-31 for signatures). For the
  private sector this is **guidance, not a mandate** — force arrives
  via contracts, auditors, FIPS-validated products, PCI DSS 12.3.3
  (cryptographic inventory, mandatory since 2025-03-31) and vendor
  mandates. The tool says so in every affected finding.
- **X25519 and secp256k1 are category-covered, not named.** Neither
  appears by name in the primary December 30 documents; they fall
  under the category wording "prime-field elliptic curves other
  than P-384 or P-521". Findings for them say exactly that.
- **Hybrid stays legitimate.** A classical component may remain one
  input to an approved hybrid or dual signature after disallowance:
  X25519MLKEM768 does not become non-compliant in 2028, and OpenSSH's
  `sntrup761x25519-sha512@openssh.com` is reported as the PQ hybrid
  it is (`SNTRUP761X25519`), never as standalone deprecated X25519.
  Standalone new key establishment and new signatures are what end;
  verifying old signatures is legacy use.
- **Unknown means unknown.** An `UNKNOWN-rsa`/`UNKNOWN-ecdsa`/
  unidentified key carries no schedule date and no named/category
  coverage — its size or curve is unknown, so a 2027 disallowance
  would be invented. It is quantum-vulnerable and gated until
  identified; only X25519 and secp256k1 ever carry the prime-field
  category phrase (never DH, generic ECDH, X448 or `UNKNOWN-*`).
- **RSA is not broken**, and nothing here claims any system is
  "quantum-safe" after migrating.

What v1.4 does with the schedule: `deprecated`/`disallowed` are
first-class statuses everywhere (a sub-384 finding scores
**urgent/high with a days-to-disallowance countdown**, never
medium — flipping status must raise urgency, not drop it); every
report carries an estate **sub-384 burn-down count** (known
sub-384-curve findings that must reach zero by 2027-12-31; DSA,
RSA <2048 and `UNKNOWN-*` are counted as deprecated/disallowed,
not in the burn-down); the watch raises a
`schedule-change` alert when a deprecation/disallowance date is
newly stated or moves earlier; and the registry feed is now
**dual-signed Ed25519 + ML-DSA-65** (ML-DSA public fingerprint
`b139a21c579d769f…`), with ML-DSA becoming the primary signature
next cycle — Ed25519 itself is disallowed for new signatures after
2027-12-31, including ours. Pre-v1.4 binaries refuse the 2.1.0
feed loudly (unknown schema fields + `min_binary_version`) instead
of silently mis-scoring it. **Upgrading to v1.4 requires a
re-scan:** a pre-v1.4 `scan.json` (e.g. v1.3 under registry 2.0.3)
has no `scored_at`/schedule fields, so `pqc watch` cannot verify it
byte-for-byte and refuses with a re-scan message — that refusal
does not mean the scan file was edited. Re-run `pqc scan` once
under v1.4/registry 2.1.0, then watch verifies transitions from
the new baseline. New detection: secp256k1 as its own ID
(never P-256), P-224/sect283k1 constructors, Ed448/X448 including
Ed448 and secp256k1 certificates and keys (identified by algorithm
OID where Go's x509 cannot parse them), DSA certificates,
ML-DSA/SLH-DSA usage,
SSH public keys (`*.pub`, `authorized_keys`, `known_hosts`), and
config-file curve lists (nginx/Apache/OpenSSL/sshd_config/YAML/
Dockerfile directive lines). New outputs: a PCI DSS 12.3.3 / EO
CBOM **evidence export** (`evidence.json`/`evidence.md`, evidence
input — not an attestation) and a **migration proposer**
(`pqc propose`: dry-run diffs for mechanical config fixes, never
auto-applied).

Dogfood, because we should scan ourselves first: our own four
identity/receipt repos (AgentCred, Vouchard, AgentArb, Crewwatch)
all carry Ed25519 signature findings — 4, 2, 2 and 3 findings
respectively, every one of them in the sub-384 burn-down. That is
the December 30 schedule landing on the maintainer's own stack.

Kill criteria, stated up front: if by **2027-03-15** pqc-scan has
fewer than 10 external CI adopters and zero remediation requests,
Phase 2 (remediation automation beyond the proposer) stops. The
canary controller remains NOT-YET and is not built.

## The problem, in plain language

Almost everything that keeps secrets safe on the internet today — the
lock on a website, the signature on a software update, the key exchange
that starts an encrypted connection — relies on two kinds of maths:
RSA and elliptic curves. A sufficiently powerful quantum computer could
break both. That computer does not exist yet, and nobody can say when
it will. But an attacker can record your encrypted traffic *today* and
decrypt it *later* ("harvest now, decrypt later"), and can collect
signatures today to forge with later ("trust now, forge later"). So
data and signatures with a long life need to move to new,
quantum-resistant algorithms before the old ones stop being safe —
NIST has standardised them (ML-KEM for key exchange, ML-DSA for
signatures), and on December 30, 2026 NIST accelerated the
transition: sub-384-bit curves are deprecated now and disallowed
for new use after 2027-12-31 (see the table at the top).

On December 2, 2026, the US Office of the National Cyber Director,
NSA and CISA said in a joint statement that recent AI advances "do not
present an immediate and widespread threat" to current cryptography —
but that industry and government must "expeditiously upgrade our
digital infrastructure". The NSA separately told National Security
System owners to "immediately accelerate" the move. Eight large tech
companies — Amazon, Anthropic, Apple, Cloudflare, Google, Microsoft,
OpenAI, Oracle — jointly backed the US guidance to move to the NIST
post-quantum standards "as soon as possible". Cloudflare CEO Matthew
Prince went further: "Do not ignore this. Do not underestimate it.
Yes, we were briefed on something. Yes, it's a big deal. No, we can't
give you all the details yet. But it is urgent to move encrypted
systems to post-quantum (maybe more appropriately called post-AI)
standards" — and urged organisations to "assume anything that uses RSA
or Elliptic Curve cryptography" is affected. That last part is his
gloss, not a US Government statement: the joint statement names no
algorithm, and the NSA names none as broken. And the signatories do
not yet practise what they preach: on December 3, all eight still
proved their identity with classical signatures — ECDSA P-256 on four,
RSA-2048 on four, none with ML-DSA. At the same time, a November 30, 2026
research result showed the new lattice maths itself can, in principle,
be attacked — the attack needs vastly more computation than is
plausible today, but confidence in any single replacement is no longer
absolute. So the honest goal is not "migrate to ML-KEM and be done".
It is: **know what you have, migrate hybrid-first, and be able to swap
again quickly.**

## The solution

`pqc` is a single static binary you run on a repository or a laptop.
It is read-only: it finds cryptography, it never changes keys,
certificates, code or traffic. In minutes it produces:

- **A CBOM** (Cryptography Bill of Materials, CycloneDX 1.7 JSON) —
  a machine-readable inventory of every crypto use it found.
- **A Mosca-ranked migration plan** — which findings matter most,
  given how long your data must stay secret and how long migration
  takes, with a swap runbook (config change, probe command, rollback)
  per wave. KEX hybrid first, signatures second, diversification
  third, code signing last.
- **A crypto-agility score (0–100)** with five printed components —
  family concentration, hybrid coverage, fallback presence, swap path,
  vendor/HSM lock. A system fully migrated to ML-KEM but single-family,
  with no hybrid and no fallback, scores *worse* than a half-migrated
  system with hybrid + fallback. That inversion is the point.
- **A one-page board report** (`board.html`) — exposure in one
  sentence, the agility score, the top 5 findings, and the next wave.
  A reviewer who has never seen the repo should be able to state all
  three in 5 minutes.
- **A live TLS probe** (`pqc probe`) that runs two handshakes per host
  — hybrid-first and hybrid-only — and flags a host that negotiates
  hybrid when it is the only option but picks classical when both are
  offered. That is a *downgrade finding*, not a pass. In practice the
  probe's ceiling on real hosts is **downgrade-candidate**: every
  public host tested so far rejects a hybrid-only offer (server
  policy), so hybrid support cannot be verified and the probe says so
  instead of claiming a proven downgrade. A proven downgrade needs a
  successful hybrid-only handshake; see residual risks. The same
  handshake's certificate chain is checked too (v1.2): a CA
  certificate above the leaf whose key is ECDSA P-256 is flagged by
  name with its break date — Chrome rejects such chains from
  March 15, 2027, and Windows removes trust in P-256 *roots*
  earlier, from February 23, 2027 (see "The CA chain check" below).
- **CI gating** (`pqc check` / `pqc diff`) — fail a pull request that
  introduces a new quantum-vulnerable algorithm versus a baseline.
  The default deny list is public-key algorithms only (RSA-*,
  ECDSA-* including ECDSA-secp256k1, DH and DH-*, ECDH and ECDH-*,
  DSA, Ed25519, Ed448, X25519, X448, UNKNOWN-*): MD5, SHA-1 and other
  classically-weak hashes are reported in the inventory, not gated —
  they are classically broken, not quantum-vulnerable.

It never claims a system is "quantum-safe" after migration. ML-KEM is
the current approved replacement, not a final endpoint.

## The watch — continuous re-scoring (v1.1)

The registry is the single source of truth, and it changes: a new
weakness lowers confidence in a family, a replacement is demoted, a
status moves to `watch`. The watch re-scores what you already
inventoried against the new registry. It does **not** discover new
findings — if the repo adds new RSA code, only a fresh `scan` sees
it. Run `scan` first in CI, then `watch`, and never read "no alerts"
as "the repo is clean": it means only "the known inventory did not
get worse under the new registry".

Three commands, no daemon, no server, no SaaS. The schedule is yours
(a CI `schedule`, cron, a human re-running it after a feed update):

- **`pqc registry update <path-or-url>`** — verify a signed registry
  feed and install it as the active registry in the feed store
  (default `$HOME/.pqc`). A local path makes no network call; a URL
  is fetched only when the user passes one.
- **`pqc rescore --scan scan.json [--registry file] [--store dir] [--verify-key file]`** — re-run Mosca
  + agility + planner on the *stored* scan with the (new) registry,
  without re-scanning or re-probing; writes re-scored outputs plus
  `rescore-diff.json` into `rescore/` next to the input (the input is
  never overwritten). With no `--registry` it loads the store's active
  registry through the same load-time re-verification `watch` uses
  (signature, key binding, hash chain) against `--verify-key` or the
  embedded key, and refuses a store older than the registry version
  the stored scan was scored under. Days-to-disallowance countdowns
  stay anchored at the stored scan's `scored_at` (not the rescore
  day); the anchor is printed and recorded as `countdown_anchor`
  in `rescore-diff.json`.
- **`pqc watch --scan scan.json [--state dir]`** — one-shot check:
  re-score against the active registry, compare with the last
  recorded state, write an alert file if something material moved.
  Exit 1 on alert, 0 on "checked, nothing moved". The no-alert output
  always prints the agility numbers, so a sub-threshold move is
  visible even when it does not alert. Alerting is exit
  code + alert file + stdout only — no email, webhook, or
  issue creation in the thin slice.

**Registry feed trust model.** A feed is the registry YAML itself,
plus a `feed:` manifest block (`version`, `date`, `previous_version`,
`previous_hash`) and detached signatures in a sibling `.sig` file.
Since registry 2.1.0 the signature file carries two labeled lines,
`ed25519:<base64>` and `mldsa65:<base64>`, and **both must verify**
against the pinned maintainer keys (Ed25519 fingerprint
`ec5c297783e1f514`, ML-DSA-65 fingerprint `b139a21c579d769f…`;
full ML-DSA public key in `registry-mldsa.pub`). ML-DSA becomes
the primary signature next cycle. Legacy single-line Ed25519
signatures still verify for pre-2.1.0 feeds. `pqc registry update` verifies a feed before
installing it, and refuses it loudly — naming the failed check,
keeping the old registry — if any of six checks fails: (1) the
signature verifies against the trusted key over the exact feed
bytes; (2) the feed version is strictly greater than the last-applied
version (a rolled-back feed is refused; the same version with
different bytes is refused; the same version with identical bytes is
a no-op error, not a silent success); (3) `previous_hash` matches the
SHA-256 of the last-applied feed (chain continuity; `--allow-feed-gap`
bypasses only this check, warns loudly, and the gap is recorded in
`feed-state.json`); (4) the feed parses under the strict registry
parser (unknown fields, bad replacement candidates, and a confidence
value without `confidence_source`/`confidence_date` are load errors);
(5) no algorithm in the user's inventory is removed — when
`registry update --scan <scan.json>` names the inventory; without
`--scan` check 5 is skipped at install time and W-12 is the backstop
(watch/rescore refuse a registry that no longer covers the stored
inventory); (6) the feed date
is not more than 24h in the future. The store holds `registry.yaml`,
`registry.yaml.sig`, and `feed-state.json`; the state also records
the public key the feed verified under (the fingerprint alone is too
weak a binding to verify against) and the previous feed's hash.

Trust is established at install **and re-checked at load**: every
load of the store — by `rescore` and by `watch`, before any output is
produced — re-verifies exactly what install verifies: the registry
file's hash against the recorded state, the detached signature
against the trusted key over the exact registry bytes (a recomputed
hash in `feed-state.json` does not help — a stale `.sig` fails check
1), the recorded key fingerprint and the recorded public key itself
against the verifying key (a mismatch is a possible silent key swap:
loud refusal), and the hash chain (the check runs even for a gap
store — the gap flag excuses only the relationship to the
predecessor feed, never the state disagreeing with the signed
bytes). `feed-state.json` itself is treated as untrusted input: its
version, feed date, and previous hash must agree with the signed
registry bytes, and any disagreement is a loud refusal — and the
rollback checks compare the signed registry version, not the state's
copy of it. The watch state's recorded registry is bound the same
way, and the binding terminates in the signed feed chain — not in
another unauthenticated file. The recorded registry's own version
must agree with the state's (the two are written together, so a
disagreement is tampering), and when the active feed names the
recorded version as its predecessor, the recorded bytes must hash
(SHA-256 of the exact bytes) to the manifest's `previous_hash` —
a consistent forgery of `last-registry.yaml` AND `feed_hash` (both
attacker-controlled) still fails, because neither is bound to the
other; both are bound to the signed chain. The same principle
governs de-dup and the alert artifact: an alert counts as raised
only when it is recorded in BOTH the alert history in
`watch-state.json` and `alerts.json`. A history entry with no
matching alert in `alerts.json` is re-raised with a loud warning
(a forged history entry cannot suppress a real alert), and a
truncated or corrupt `alerts.json` that disagrees with the history
is re-derived and restored, never silently accepted. When the state
claims a transition the stored scan never saw (the state's version
is newer than the scan's), the run re-derives that transition from
signed material — the embedded registry, when it is the registry the
scan was scored under, else when it is the previous feed's registry
— and re-raises every alert it warranted that is not recorded in
both artifacts; a transition whose old registry is not available
from signed material is refused loudly (delete the state directory
to re-establish a baseline, or re-scan under the current registry).
The scan's claimed registry version is verified before it is used
as the "from" side of that transition: the stored findings are
re-scored under the trusted registries at the claimed version (the
active registry, the embedded registry, or a recorded registry
bound to the signed chain — never an unbound recorded registry,
which may itself be the forgery) and the stored plan (including
its own version stamp), Mosca, agility and findings must match
the re-score under at least one of them, using the scan's own
Mosca flags — a scan whose version was edited is refused loudly
instead of letting the run conclude there is no unchecked span.
A scan whose derived content is identical to a genuine scan under
its claimed version cannot be distinguished from one (the scan
file carries no signature or timestamp); the check binds the claim
to the strongest evidence the file itself holds.
The same verification runs as a cross-check when the recorded old
registry is not bound to the signed chain — a registry recorded
from an explicit `--registry` file, or one the active feed does not
name as its predecessor — and the active registry comes from the
signed store: an unbound recorded diff cannot be the sole basis
for "no alerts", so the transition is re-derived from signed
material and missing alerts are re-raised (or the run refuses when
the old side cannot be resolved). The transition starts at the
earlier of the stored scan's version and the state's recorded
version: when the scan was re-scored ahead of the state, resolving
at the scan's version alone would silently skip the state's span —
a forged recorded registry plus a scan ahead of the state once
exited 0 "no alerts" with a real weakening never raised. The
general rule: "no alerts" is
reported only when the full history from the scan's recorded
registry version to the current version has been checked against
signed material; anything that cannot be verified is disclosed
loudly, and the safe default is to re-alert (or refuse), never to
stay silent. A residual that can produce a silent "no alerts" is
a bug, not a residual. That rule is why an unverifiable prefix is
not a warning alone: when the scan predates the previous feed, only
the most recent step of the transition can be verified from signed
material, and the unchecked prefix step is raised as a first-class
**verification-gap** alert (exit 1, in `alerts.json`, severity
Action) — it repeats on every run until the user re-scans under the
current registry — deleting the state does not clear it: the next
run refuses loudly (no prior registry state to compare against)
until a baseline is re-established with `--registry` — and it
states whether the unchecked span has any alert currently on
record in the alert artifact — the lookup matches material registry
weakenings recorded anywhere in [step end, active version], because
an alert re-derived at a later version is recorded at the active
version, not at the step's end; the gap alert itself and
feed-verification failures do not count as on-record weakenings —
so the honest case (the weakening was already raised and still
stands in the artifact) is distinguishable from the forged case
(nothing currently stands for that step). A warning alone could not
do that: its text is identical in both cases, and an exit-code-only
pipeline never reads it. The 0-case wording states only what
currently stands — "0 alert(s) currently on record for that step" —
never a claim about the past: an alert genuinely raised and later
superseded out of the artifact by a strict version advance (e.g. a
weakening restored at the next version, recorded outside the step's
span) is no longer named on later runs, and saying it "was never
raised" would be false (the history still holds it). Alerts
recorded inside the unchecked span are different: they stand in
the artifact while the gap stands — the strict version advance
does not supersede them, because the suffix re-derivation cannot
re-decide a step it never verified — and they clear with the gap
when a re-scan fully verifies the transition. The honest
lagging-scan flow therefore exits 1 with the gap alert until
re-scanned — the verified suffix is still reported alongside it,
but a clean suffix never launders an unchecked prefix into a bare
"no alerts".
Residuals, stated plainly: (a) the `previous_hash` binding applies
whenever the active feed names the recorded version as its
predecessor, whatever the recorded source — an explicit `--registry`
file pointing at the feed file itself is the previous feed's bytes,
so it binds; when the recorded bytes do not hash to
`previous_hash`, the cross-check above remains the backstop
(re-deriving the transition from signed material and re-raising
what it warranted), and a mismatch refuses loudly only for a
feed-recorded source (when the active registry is itself an
explicit file or the embedded registry there is no signed anchor
to cross-check against, so the recorded diff stands on its own — a
documented limitation, not a silence path);
(b) when the scan predates the previous feed, only the most recent
step of the transition is verified from signed material — a
downgrade in the unverified prefix (between the scan's version and
the previous feed) cannot be checked, because only the previous
feed's hash, not its bytes, survives — so the run raises the
verification-gap alert above (exit 1, in `alerts.json`, persistent
until re-scan under the current registry — deleting the state does
not clear it; the next run refuses loudly until a baseline is
re-established with `--registry`), naming the unchecked prefix step
and whether any alert is on record for it, and the "no alerts"
output for the verified suffix is printed alongside it, never as a
bare "no alerts" for the whole transition (re-scan under the
current registry to fully verify);
(c) when the scan was re-scored past the recorded transition, the
old registry is no longer available from signed material, so a
history/`alerts.json` mismatch on that version warns loudly rather
than re-raising what cannot be recomputed.
(d) a state writer who forges BOTH `watch-state.json` (a history
entry claiming a weakening was raised) and `alerts.json` (a matching
phantom alert) defeats the gap alert's discrimination: the gap text
then claims the phantom "was already raised" on every run, and the
phantom survives re-scan clearing as a standing alert in an exit-0
run (it is recorded at the current version, so the re-scan's
stale-drop — which only drops alerts older than the recorded
version — does not touch it). This needs state write access, which
is outside the tamper-proof boundary (§7.4: the tool detects
tampering, it does not prevent a writer with filesystem access from
writing a consistent forgery); it manufactures no all-clear — the
gap still fires (exit 1) while it stands, and the phantom is a false
positive, not a hidden weakening — and it is detectable by
re-derivation (`rescore --old-registry` shows the weakening was
never in any signed registry). No bounded in-design fix exists: the
only unforgeable corroboration (this run's own decisions) cannot
cover prefix-step alerts, as the honest HQC flow proves — a
prefix-step alert's only witnesses are the history and the
artifact, both writable by the forger. A phantom planted in
`alerts.json` alone — no matching history entry — is refused by
the span-preservation bound instead: on the version-advancing
write, a prior alert inside the unchecked span stands only if
the history corroborates it. (A phantom planted directly in the
current version's file stands until the next version advance
(superseded on a version-advancing write, or dropped by the span
bound on a gap run) — repeat runs preserve the file as-is, and
re-scan clearing does not touch it, since the stale-drop only
drops alerts older than the recorded version — but is never named
by the gap text and manufactures no silence.)
A store whose files were edited, re-signed by another key, or rolled back
after install is refused loudly, never silently used — and version
monotonicity holds at load too: `watch` refuses a registry (store
or embedded fallback — a genuinely empty or absent store falls back
to the embedded registry, which is refused when it is older than the
anchor; a store reduced to only its `.sig` is a damaged store, not
an empty one, and is refused at load — "no registry installed" —
in both `watch` and `rescore`, never silently falling back to
embedded, which could mask a downgrade the store's registry once
held)
older than the version it last applied (anchored in
`watch-state.json`), and `rescore` refuses a registry older than
the registry version the stored scan was scored under. An honest
old scan against a manifest-less active registry is refused, not
gap-alerted — there is no verified suffix to scope a gap alert to,
so the transition is wholly unverifiable from signed material; a
genuine re-scan under that registry recovers (exit 0, state
advances). `--verify-key <file>` verifies against an
organisation's own key instead of the embedded maintainer key, in
all three commands; the key fingerprint used is recorded in the state
file. A run that fails verification, or that checks an older registry
than the one that raised alerts, never clears the alert record:
`alerts.json` is only overwritten with an empty set when the registry
version strictly advanced past the version it records — otherwise the
prior alerts are preserved and the run warns loudly; and when a run
derives new alerts while prior alerts stand for a version the checked
registry did not strictly advance past, the file holds the union of
the two (a new alert replaces the prior entry with the same dedup
key — its detail is current), sorted by dedup key — a repeating
alert, such as the verification-gap alert, never evicts an
already-raised alert from the artifact on a later run. One exception
to the strict-advance supersede: when the run raises a
verification-gap alert, prior alerts recorded inside the gap's
unchecked span stand in the artifact while the gap stands — the
suffix re-derivation cannot re-decide them — and they clear with
the gap when a re-scan fully verifies the transition. A corrupt
`alerts.json` is never silently rewritten: the run warns loudly and
re-derives the alert set from signed material, restoring the record
rather than leaving the corrupt file as the record — and the
feed-verification-failed alert is re-derived from the store's actual
verification outcome and the recorded history, not from the stored
`last_error` flag alone: clearing that flag warns loudly while the
alert stands, and re-raises the alert (citing the history record)
if the artifact no longer holds it.

**Key rotation (pinned key, rotation via release).** The maintainer
public key is pinned in the binary and published as `registry.pub`.
Rotation ships a new binary carrying the new key, plus a signed
rotation notice in the repo (signed by the old key, stating the new
key's fingerprint and the reason). There is no in-feed key rotation:
the embedded key is the only trusted key, so a feed signed by any
other key fails check 1 unless `--verify-key` names that key —
including a feed signed by a superseded key after a rotation notice.
Known gap, stated plainly: if the signing key is compromised, users
must upgrade the binary to get the new key, and a feed signed with
the compromised key before the rotation lands is indistinguishable
from a legitimate one — which is why the feed's date and version
monotonicity matter, and why monotonicity is enforced at load as well
as at install: neither `rescore` nor `watch` will use a registry
older than the version it last saw — store or embedded fallback —
so a compromised-key feed cannot be smuggled in by rolling the store
back after the rotation lands. The private key lives outside the repo
and outside CI; signing is a manual maintainer step
(`go run scripts/sign-feed.go --key <privkey-file> --in registry.yaml
--out registry.yaml.sig`).

**What alerts, and what never does.** Alert: a confidence drop or a
status demotion on an algorithm the inventory uses or the plan
recommends; a family-level weakening (every entry of a family moving
down — one event, not N); an agility drop of 5 points or more; a
replacement candidate the plan relies on being removed or demoted; a
CA-distrust date newly applying to a probed host's certificate chain
(v1.2, below — including the root-only Windows date, v1.3); a
verification gap (the recorded transition could not be fully
verified from signed material — the unchecked prefix step is
reported as a persistent Action alert until re-scan or state
deletion, stating whether any alert is on record for it).
Noise, never an alert: note-text edits, a new algorithm nothing uses,
a confidence *increase*, a status improvement. The diff is semantic,
not textual — a reformatted YAML with identical semantics produces
no alert. Alerts are de-duplicated once per (registry version,
affected set), and carry two severities: **Advisory** (confidence
drop or `watch` status, agility drop 5–14: "re-plan, no emergency")
and **Action** (status `degraded`/`deprecated`/`disallowed`, family
weakening, agility drop ≥ 15, CA distrust: "the plan's destination
just moved").
Every alert cites its registry version, source, date, and feed date
(for a CA-distrust alert the source is the distrust announcement,
not a confidence source). The "no alerts" output always prints
the registry version and date checked — never a bare "OK".

**The feed is only as fresh as the maintainer.** The maintainer
(TamTunnel) publishes a new feed when new evidence is assessed; no
fixed cadence is promised. The watch always prints the registry
version and date it checked against, so staleness is visible, not
hidden. A human maintainer reads the external world (NIST, CIRG,
papers, CVEs) and turns it into registry edits; the tool never
auto-ingests prose and never parses the news.

## The CA chain check — Chrome's P-256 CA distrust (v1.2) and the Windows P-256 root date (v1.3)

On December 3, 2026, the Chrome Root Program announced that from
**March 15, 2027** Chrome rejects any TLS certificate whose chain to
a Chrome Root Store root includes an ECDSA P-256 CA key — root,
intermediate, or cross-certificate. The leaf (subscriber) key is
explicitly unaffected: a P-256 leaf is fine, a P-256 CA above it is
not. There is no grandfathering, and the trap is already set:
90-day certificates issued from P-256 CAs on or after December 15,
2026 are still valid on March 15, 2027 — and break in Chrome that
day. By Chrome's own count, roughly 330 subordinate CAs and 3 roots
are affected. A host
can negotiate hybrid key exchange, present a P-256 leaf, probe
completely clean on every pre-v1.2 check — and still break.

One programme moves earlier, for roots only. On December 4, 2026,
the Microsoft Trusted Root Program announced that Windows removes
trust in ECDSA P-256 **root** certificates from **February 23,
2027**. Roots only is the whole scope: a P-256 intermediate under a
non-P-256 root does not break on Windows on February 23 — it still
breaks in Chrome on March 15 — while a chain whose root itself is
P-256 breaks on Windows three weeks before Chrome's date. So the
stamped date depends on where the offending CA sits: a P-256 root
stamps 2027-02-23 and names Windows/Microsoft, a P-256 intermediate
only stamps 2027-03-15 and names Chrome, and a chain with both
stamps the earliest. February 23 is never stamped for an
intermediate-only chain. (Other root programmes have their own
P-256 dates; this tool currently encodes Chrome's and Microsoft's
Windows root date only — no Apple, Firefox, or Edge coverage is
claimed.)

So the probe now walks the CA certificates above the leaf in the
same handshake and records a chain verdict per host. Presented
certificates are judged by issuer linkage (signature-verified,
leaf upward), not position: a stray presented P-256 CA that issues
nothing in the chain is recorded as evidence and noted, not
flagged — Chrome cannot build a path through it for this host. If
the handshake itself fails certificate verification (expired
intermediate, missing intermediates, private PKI), the presented
certificates from that same handshake still get a verdict; the
classification stays `error`, the verification failure stays in the
error field, and the verdict is labeled presented-only — it can
flag a presented P-256 CA, never claim clean, and the wording is
qualified ("if the CA is in Chrome's root store", or for a
presented root "if the root is in the Microsoft Trusted Root
Program"). No
second, unverified handshake is ever made; verification is always
full.

- **`p256-ca`** — a CA certificate on the issuer-linked presented
  chain, or on every verified path, uses an ECDSA P-256 key. The
  offending CA subject(s) are named, with the earliest applicable
  distrust date from the registry and the programme that owns it:
  `ca-chain: p256-ca — CN=WE1,O=Google Trust Services
  (ECDSA P-256 CA; Chrome rejects such chains from 2027-03-15)` for
  an intermediate, or `... (ECDSA P-256 CA; Windows removes trust
  in such P-256 roots from 2027-02-23)` when the offending CA is
  the root. A
  presented P-256 intermediate flags even when a clean alternate
  verified path exists (Chrome's path building starts from what the
  server presents; the alternate path is noted, not assumed). An
  expired-but-presented intermediate flags the same way, with its
  expiry recorded.
- **`clean`** — a complete path to a root was seen and no CA on it
  uses P-256. RSA, P-384, P-521 and Ed25519 CA keys are clean; so
  is a P-256 leaf under a clean chain. A dirty alternate verified
  path (cross-signed root), when one exists, is named in the note —
  clean is never silent about seen P-256 evidence.
- **`unverified`** — the chain above the leaf was not fully seen
  (the server presented no intermediates, the presented certs do
  not link to a root, or no verified path is available). Never
  reported as clean: P-256 roots exist in the Chrome Root Store,
  so an unseen root is an unknown, not a pass.

The verdict and the CA evidence (subject, issuer, key algorithm, CA
flag, expiry per certificate) are stored in `scan.json`, shown in
the report's probe table and exposure sentence, and recorded on the
CBOM probe component. The date itself is registry data, not a
constant in code: registry 2.1.0 (like 2.0.3 before it) gives ECDSA-P256 a
`ca_distrust_after: 2027-03-15` entry (any CA, Chrome) and a
`ca_root_distrust_after: 2027-02-23` entry (roots only, Microsoft),
each with its source and announcement date (a distrust date without
provenance is refused at load, like a sourceless confidence). The
signed feed `registry-2.1.0.yaml` in this repo carries the same
registry, hash-chained to 2.0.3 and dual-signed (Ed25519 +
ML-DSA-65). Note that a pre-v1.3 binary
refuses that feed at check 4 — its strict parser does not know the
`ca_root_distrust_*` fields — and keeps its old registry. That
refusal is the fail-safe working as designed; upgrade the binary to
use the feed. In `scan.json`, `ca_distrust_after` is the earliest
applicable date and `ca_distrust_program` names its owner;
`ca_root_distrust_after` repeats the Windows date when it applies.
Chain evidence gained a `self_signed` flag: root-ness comes from
the certificate itself (subject == issuer, self-signature
verifies), never from local trust — a P-256 intermediate installed
in the local store terminates the verified path as a trust anchor
but is not a root and stamps only Chrome's date. Scans recorded
before v1.3 lack `self_signed`; for those, a verified trust anchor
is treated as the root (the only root evidence they carry), which
can overstate a locally-trusted intermediate in an old scan — a
re-probe records `self_signed` and resolves it, and a
presented-only root in an old scan likewise needs a re-probe
before the Windows date can stamp. A pre-v1.3 binary also
misrenders a v1.3 scan's February 23 stamp as a Chrome rejection;
upgrade the binary before reporting on new scans.

`pqc watch` treats both distrust dates as alertable: when a
registry entry gains a `ca_distrust_after` date (or the date moves
earlier) and the stored scan's probed hosts chain through a CA using
that algorithm, watch raises an **Action** `ca-distrust` alert
naming the hosts, the CA subjects, and the date, citing the
distrust announcement as its source. The root-only date alerts the
same way as `ca-root-distrust`, but only for hosts chaining through
a *root* using that algorithm — an intermediate-only chain never
raises it — and the two dates arriving in one feed raise two
distinct alerts, so neither swallows the other. The fix is not a post-quantum migration
— it is re-issuing under a non-P-256 CA before the date — so no
migration finding is emitted for it, and the `pqc check`/`diff` CI
gates and the agility score do not cover chain distrust: a gated
pipeline can stay green while a probed host is dated to break, so
gate on probe/report/watch output if that matters to you. One
reachability limit to be plain about: for the 2027-03-15 and
2027-02-23 dates themselves, the evidence and each date arrive in
the same release — pre-v1.2 scans carry no chain evidence, v1.2
scans already carry registry 2.0.2, and v1.3 scans carry 2.0.3 — so
on the default embedded-registry path the
exposure surfaces at probe/scan/report time and watch stays silent;
the watch alert fires when a distrust date arrives via a feed
update *after* chain evidence was recorded (feed-store users, and
future distrust entries or date moves — evidence records every CA
key algorithm, so a future P-384 distrust would alert the same
way). Watch prints a re-probe hint when the stored scan predates
chain evidence. Note the scan-time flag itself is P-256-specific;
the registry dates and watch alerts are generic over algorithms,
but the programme names in the stamped wording are the two encoded
programmes (Chrome any-CA, Microsoft roots-only) — a future
programme or algorithm entry needs its wording added in code. Honest limits: the verdict covers the
presented chain and the paths this machine verified against the
system root store, not the Chrome Root Store, so cross-signed
paths Chrome might build differently and locally trusted private
PKIs (out of Chrome's scope) cannot be decided from here; and watch
is diff-driven — it alerts when the date enters the registry, not
on a countdown as the date approaches.

## Quick start

```sh
# Build (Go 1.27+ — crypto/mldsa for dual-sign verification; stdlib only, no third-party dependencies)
go build -o pqc ./cmd/pqc

# Scan a repository (writes scan.json, cbom.json, report.md, report.html, board.html)
./pqc scan /path/to/repo --out ./pqc-out

# Scan your own machine with the same scanners
./pqc scan --personal --out ./pqc-out

# Probe hosts (hybrid-first AND hybrid-only handshakes, plus the
# CA chain check: P-256 roots break on Windows 2027-02-23, P-256
# CA keys break in Chrome 2027-03-15)
./pqc probe example.com cloudflare.com

# CI: save a baseline once, then gate PRs
./pqc scan . --out ./pqc-out
cp ./pqc-out/scan.json baseline.json
./pqc check --baseline baseline.json .
./pqc diff --baseline baseline.json .

# Regenerate reports from a saved scan (--scan is primary;
# --cbom is a deprecated alias for the same flag)
./pqc report --scan ./pqc-out/scan.json --out ./pqc-out

# Watch: install a signed registry feed, re-score a stored scan, check for alerts
./pqc registry update registry-2.1.0.yaml
./pqc rescore --scan ./pqc-out/scan.json
./pqc watch --scan ./pqc-out/scan.json --state ./pqc-out
```

`pqc scan` always exits 0 unless an error occurs. `pqc check` exits 1
if the policy fails. `pqc diff` exits 0. Offline by default, no
telemetry; the only network use is `pqc probe` against hosts you name.

## Gate integrity — the deny list is authoritative

A scanner that can be talked out of its own findings manufactures
assurance. Two rules keep the gate honest:

- **The baseline is the committed baseline (M5).** In a git repo,
  `pqc check` fails if `baseline.json` differs from the committed
  HEAD or is untracked — a PR must not add crypto and whitelist it
  in the same change. In CI, gate against the base branch explicitly:
  `pqc check --baseline baseline.json --baseline-ref origin/main .`
  reads the baseline from that ref, ignoring the PR checkout
  entirely. `--allow-baseline-change` accepts a changed baseline
  (loudly, on stderr) for the deliberate case — a baseline update
  belongs in its own reviewed PR. Outside a git repo the baseline
  cannot be verified at all, so `pqc check` fails unless
  `--allow-baseline-change` is passed (do not rely on an unverified
  baseline in CI).
- **A registry edit cannot silently demote a denied algorithm
  (M6).** The deny list wins over registry status: a `--registry`
  file marking RSA-2048 `approved` still fails the check, reported
  as a status override. `--allow-status-override` accepts it
  (loudly, on stderr). The same rule applies to `UNKNOWN-*`
  findings: an RSA key of unrecognised size, an unparseable OpenSSH
  key, or an encrypted key the scanner cannot open is
  quantum-vulnerable and denied until it is identified — never
  silently clean.
- **Replacement candidates are validated at load (M7).** A
  `replacement_candidates` entry whose id is not in the registry, or
  whose declared family disagrees with the entry, is a hard load
  error — a typo can never become a plan step.
- **`pqc report` refuses a CBOM as input (M9).** `report --scan`
  takes a `scan.json`; passing a `cbom.json` fails with a clear
  error instead of silently regenerating empty reports and
  overwriting the inventory.

## Coverage — what the scan looks at, and what it skips

- `vendor/` is scanned: vendored crypto is compiled into the binary
  and is a genuine migration surface.
- `node_modules/` and `dist/` are skipped by default: they are
  third-party trees / build artifacts whose crypto is the
  dependencies' (type declarations and built copies of `src/` drown
  the repo's own inventory). They are **recorded, not silent**:
  `scan.json` lists them in `skipped_dirs` with file counts, the
  scan prints a stderr warning, and the reports note them. Use
  `pqc scan --include-all` to scan them too. Only VCS metadata
  (`.git`, `.hg`, `.svn`) is skipped without a count.
- Files over 5 MiB and unreadable files are recorded in
  `skipped_files` with a reason; a scan reporting 0 findings with
  non-empty skipped lists is not a clean bill of health. An empty
  scan writes `"findings": []`, never `null`, and empty skipped
  lists write `"skipped_files": []` / `"skipped_dirs": []`.
- Scan outputs default to `<root>/pqc-out` (never the scanned root
  itself, and never the caller's working directory when the root is
  elsewhere); `--out` overrides.
- **Keys are found by content, not just by name.** Extensionless
  files are sniffed for a PEM header, so a purpose-named key
  (`~/.ssh/mykey`, `~/.ssh/work_ed25519`) is found like
  `~/.ssh/id_rsa`. An extensionless file with no PEM header is
  recorded in `skipped_files`, never hidden as clean. JWK/JWKS
  files (`{"kty": "RSA", ...}`) are parsed too — the modulus is
  fingerprinted, never emitted, and a symmetric (`oct`) key's secret
  is never read. Symlinked directories are walked (with a loop
  guard); a symlink loop is recorded as skipped.
- **Python limits.** `from hashlib import md5`, aliased imports
  (`import hashlib as h`), `hashlib.new(<variable>)`,
  `getattr(hashlib, "md5")()`, `importlib.import_module("hashlib")`
  and `__import__("hashlib")` with a literal module name are
  resolved. A `getattr` whose algorithm name is itself a variable
  is reported as `UNKNOWN-hash` (0.5) rather than dropped; a
  variable JWT algorithm in JS is `UNKNOWN-jwt`. Not resolved:
  a dynamic import with a *variable* module name, a JS template
  literal with `${}` interpolation, a computed JS property name
  built from more than two concatenated literals, or a Go crypto
  function passed through a parameter, return value, or struct
  field (only direct `var Gen = rsa.GenerateKey` assignments are
  tracked as aliases). Line-level rules miss multi-line tokens.
- **One finding per algorithm+role per file.** Multiple uses of the
  same algorithm in one file merge into a single finding anchored
  to the first line, with every line cited in its evidence — that
  is the counting unit, not a bug. Per-line granularity is lost,
  and a line shift above the first line renumbers the finding in
  `diff` (see residual risks).
- **Agility is capped, not gameable (M8).** A quantum-vulnerable
  finding earns no fallback or diversity credit, and any repo
  carrying one caps at 40/100. The board report leads with Mosca
  risk first when any finding is high-risk. An empty inventory
  scores agility 0/100 ("not applicable") — there is no crypto to
  be agile about.

## Architecture

```
pqc (Go CLI, single static binary, stdlib only)
├── cmd/pqc — scan | probe | check | diff | report | registry | rescore | watch | evidence | propose | version
├── internal/scanner — code scanner (Go, Python, JS/TS), cert/key scanner,
│   manifest scanner, config-file and SSH public-key scanners
├── internal/probe — live TLS probe, both-offerings test (hybrid-first + hybrid-only),
│   CA chain check (ECDSA P-256 CA keys; Windows root distrust
│   2027-02-23, Chrome distrust 2027-03-15)
├── internal/registry — versioned algorithms registry (algorithms.yaml, v2 schema:
│   family, assumption, confidence + source + date, lifecycle status,
│   ordered replacement candidates, swap cost, CA-distrust dates). Scorer,
│   planner and policy read the registry; they never hardcode an algorithm name.
├── internal/watch — one-shot watch: semantic registry diff, alert decision,
│   signed-feed store verification, alert/state artifacts
├── internal/score — Mosca scorer (deadlines are the registry's
│   per-class Dec 30 dates, never a predicted quantum-computer
│   date) + agility scorer (pure function)
├── internal/plan — wave planner with a swap runbook per wave
├── internal/cbom — CycloneDX 1.7 CBOM (JSON only) + structural validation
├── internal/policy — policy file (deny list), baseline store, check/diff
├── internal/evidence — PCI DSS 12.3.3 / EO CBOM evidence export
├── internal/propose — migration proposer (dry-run diffs, never applies)
└── internal/report — Markdown, static HTML, one-page board report
```

Data flow: scan/probe → normalise → Mosca + agility → plan (with swap
runbook) → report (CBOM + board page) / check. The registry version is
recorded in every CBOM, and `diff` warns on mismatch.

## FAQs

**Is my code changed?** No. The scanner only reads files and, for
`probe`, makes TLS handshakes to hosts you name. It holds no
production credentials and writes only to the `--out` directory.
The scanner finds signature uses; it does not migrate them.

**Does it include my private keys in the CBOM?** No. Only
fingerprints and metadata are recorded. Evidence that looks like a PEM
block is stripped before output, and the finished CBOM is scanned for
key markers before it is written.

**What does "agility 42/100" mean?** It means the *system* would
struggle to swap algorithms quickly: probably one family carries most
of the crypto, few endpoints negotiate hybrid, or there is no fallback
and no documented rollback. Fix the lowest component first; the board
report prints all five with their meanings.

**Why does a fully ML-KEM-migrated repo score below 60 on agility?**
Because it is a single-family bet. If structured lattices weaken
further, that repo has no second family, no hybrid and no fallback.
Hybrid-first plus a diversification wave (e.g. SLH-DSA for a subset of
signatures, HQC watched as a KEX backup) scores higher.

**What if a host "supports hybrid"?** Check both handshakes. A host
that negotiates hybrid-only but picks classical when both are offered
is a downgrade finding. The Dec 1 validation found 8 of 8 hosts
picking classical when both are offered — but on every one the
hybrid-only handshake failed, so they are reported as
downgrade-candidates, not proven downgrades (see residual risks).
`pqc probe` records both negotiated groups.

**My certificate is P-256 — do I break in Chrome in March 2027?**
Only if a *CA* above your leaf uses a P-256 key. Chrome's distrust
(announced December 3, 2026, effective March 15, 2027) covers root,
intermediate and cross-certificate CA keys; subscriber keys are
unaffected. Windows moves earlier for roots only: a P-256 *root*
loses trust there on February 23, 2027, while a P-256 intermediate
under a non-P-256 root does not. `pqc probe your-host` answers it
directly: `ca-chain:
p256-ca` names the offending CA, `clean` means a complete P-256-free
path was seen, and `unverified` means the chain was not fully seen —
fix the server's presented chain (send the intermediates) and probe
again rather than assuming clean.

**RSA-2048 is broken now, right?** No. RSA-2048 is **not** broken: no
2048-bit key has been factored (largest public factor: RSA-896, Sept
2026), and neither the Dec 2 joint statement nor the NSA advisory
names RSA or elliptic-curve cryptography as broken. The statement says
recent advances "do not present an immediate and widespread threat".
Cloudflare CEO Matthew Prince has separately urged organisations to
"assume anything that uses RSA or Elliptic Curve cryptography" — that
is his gloss, not a US Government statement.

**What about the November 30 lattice papers?** Anthropic reported a
quasi-polynomial quantum algorithm for structured lattices (the maths
behind ML-KEM/ML-DSA). Anthropic itself says the results "do not have
practical, real-world consequences for today's security systems", and
the Cryptography Incident Review Group assessed the attack as needing
"vastly more computation than the best previously known attacks" —
"galactic" at deployed sizes. Both recommend continuing the transition
with hybrid setups and agile systems. That is what this tool measures.

**Which algorithms are covered?** The registry (`internal/registry/
algorithms.yaml`) is the source of truth: RSA, ECDSA (including
ECDSA-secp256k1 as its own ID), Ed25519, Ed448, DH, ECDH
(per-curve ECDH-P256/P384/P521), DSA, X25519, X448,
X25519MLKEM768, ML-KEM-512/768/1024, ML-DSA-44/65/87, SLH-DSA,
HQC-128/192/256, SHA-1/256/384/512, MD5, DES, 3DES,
AES-128/256-GCM, bcrypt, HMAC-SHA1/256, CSPRNG, PRNG-WEAK. A new
algorithm or confidence level is a registry edit plus a test. A
deprecation/disallowance **date** is also registry data — since
v1.4 the scorer, planner, report and watch consume the per-class
dates and statuses directly, so a schedule move needs no code
change; before v1.4 that claim was false for dates (they were dead
data, and flipping a status to `deprecated` would have *lowered*
severity — the trap v1.4 fixes and tests). A genuinely new
*status* or schema field still needs code, and old binaries refuse
such feeds loudly rather than mis-score them.

**Can I run it in CI?** Yes — that is the point. See `.github/
workflows/pqc.yml` for an example that builds the binary, runs
`pqc scan .` and gates with `pqc check` on pull requests. For the
watch, `.github/workflows/pqc-watch.yml` runs on a schedule: `scan`
first (the watch never discovers new findings), then `pqc watch`
against the stored scan with the state persisted across runs; on an
alert the job fails and `alerts.json` is uploaded as an artifact.

## Residual risks

- **Hyperion comparison still untested.** The Dec 1 validation could
  not run CBOMkit Hyperion (the sandbox routes JVM TCP through the
  egress proxy, which denies loopback). Until that run exists on a
  machine where JVM loopback works — or the residual risk is accepted
  in writing — the claim "deeper than the incumbents on Go/Python"
  rests on the CryptoAgility comparison only (57% recall, 12/21).
- **First 5 CI users not yet confirmed.** Distribution is the product;
  five named repos/teams running `pqc scan` in CI in week 1 is still
  an open pre-build condition.
- **RSA-2048 is NOT broken** — and this tool must never be marketed as
  if it were. See the FAQ above.
- **ML-KEM is not a final endpoint.** A future lattice result could
  lower confidence further; the registry is built to re-rank on a
  registry edit with no code change, but that path (registry-downgrade
  simulation) is a test, not a guarantee.
- **Signatures are the hardest part.** None of the eight Dec 2
  signatories' sites presented a PQC certificate in Dec 3 testing.
- **JS/TS `Math.random()` is flagged only in a security context.**
  A `Math.random()` call is reported as PRNG-WEAK only when the same
  line names a security use (token, session, secret, password, reset,
  auth, nonce, OTP, CSRF, API key, credential). Bare `Math.random()`
  — a test UID, a fake-email local-part, a UI shuffle — is not
  flagged, and a token built across lines, or named only in the
  enclosing function, is missed. Check token generation manually
  where it spans lines.
- **Go 1.27 is now the floor.** v1.4 dual-sign verification uses
  `crypto/mldsa` (FIPS 204), which landed in Go 1.27; `go.mod`
  says `go 1.27` and CI builds with 1.27. There is no vendored
  ML-DSA and no third-party dependency — stdlib only. SLH-DSA has
  no stdlib implementation, so SLH-DSA is detected and planned
  for, never verified or signed with.
- **December 30 residuals.** X25519/secp256k1 coverage rests on
  category wording, not a named listing — if NIST later names an
  exception, the registry changes and the watch alerts. Config
  scanning reads directive lines in nginx/Apache/OpenSSL/
  sshd_config/YAML/Dockerfile shapes, not every config dialect;
  SSH scanning covers public keys and host keys, not agent or
  certificate-authority policy. The evidence export is evidence
  input for PCI DSS 12.3.3 / EO inventory, not an attestation.
  The migration proposer emits dry-run diffs only and never
  applies them; signature migration is always a manual item.
- **Coverage limits.** The scanner cannot see inside unreadable
  firmware or HSM-bound keys; those are reported as unknown / manual
  review, never hidden as clean. False positives and negatives are
  possible; every finding carries its evidence and confidence so it
  can be checked.
- **TLS probe: hybrid-only handshakes fail against real hosts, and
  `downgrade-candidate` is the ceiling there.** Verified 2026-12-03
  with two independent clients, both through the same egress proxy:
  the minimal Go stdlib probe ran all ten hosts (google.com,
  cloudflare.com, github.com, amazon.com, apple.com, microsoft.com,
  wikipedia.org, nginx.org, openai.com, anthropic.com), and OpenSSL
  3.5.4 `s_client` ran google.com and cloudflare.com only — the
  earlier wording implied OpenSSL ran all ten; it did not. Offering
  only X25519MLKEM768 to all ten hosts returns a TLS
  handshake_failure alert, while both clients negotiate hybrid-first
  (server picks X25519) and hybrid+P-256+P-384 (server picks P-256)
  — and fail again on hybrid+P-521 and hybrid+X448. The cause is **server
  policy**, not Go's ClientHello and not the proxy: the offer must
  contain a classical group the server supports. A multi-group offer
  containing hybrid therefore cannot distinguish "supports hybrid,
  prefers classical" from "no hybrid support" (both predict a
  classical pick), so it must not upgrade a candidate to a proven
  downgrade. The probe reports these hosts as **downgrade-candidate**
  (they pick classical X25519 when both groups are offered, and
  hybrid support could not be verified). A proven "downgrade"
  requires a successful hybrid-only handshake; that path is tested
  locally (a hybrid server classifies `hybrid`, and the classifier
  table covers `downgrade`), so any host that does accept hybrid-only
  will be classified correctly. Full evidence:
  `internal/probe/DECIDING-TEST-2026-12-03.md`. Note the Sulat Dec 3
  result (hybrid-only succeeded on their test) is not reproduced by
  either client here; their hosts and client are unknown from the
  report, so neither result is disproven — the probe records both
  offerings so the two tests are never conflated. The probe honours
  HTTPS_PROXY via CONNECT, falling back to a direct dial if the proxy
  dial fails.
- **Line-based finding IDs make `diff` noisy on line shifts.**
  Finding IDs are `source|algorithm|file|line`, so deleting lines
  above a finding renumbers it into an added+removed pair. `check`
  still behaves correctly (removals never fail; only genuinely new
  denied algorithms fail), but expect churn in `diff` output after
  edits that move code.
- **TLS probe etiquette.** `probe` makes real handshakes. Probe only
  hosts you own or have permission to test, and note it in your
  runbook; a probe can be mistaken for scanning.

## License

Apache 2.0. See LICENSE.
