```
BIP: ?
Layer: Consensus (soft-fork)
Title: Schnorr Signatures for Decaf448: consensus layer
Authors: Dr Maxim Orlovsky <orlovsky@lnp-bp.org>
Status: Draft
Type: Standards Track
Created: 2026-12-13
License: CC-BY-4.0
```

# Abstract

This standard specifies the consensus-critical encoding and verification rules for 112-byte Schnorr signatures and 56-byte public keys over the prime-order elliptic curve group Decaf448 ([RFC-9496]), using [BIP-340]-style tagged SHA-256 hashing and strict canonical little-endian encodings. It matches the byte-level precision and security properties of [BIP-340] verification while upgrading elliptic-curve discrete logarithm security to the 224-bit class and eliminating both cofactor and coordinate-parity complexity. Non-consensus algorithms for key generation, signing, and wallet usage are defined separately in [BIP-Schnorr448Util].

# Motivation

[BIP-340] standardized 64-byte Schnorr signatures over `secp256k1`, bringing provable strong unforgeability (SUF-CMA), non-malleability, linearity, and probabilistic batch verification to Bitcoin. However, `secp256k1` offers approximately 128-bit classical discrete-logarithm security, and there is growing demand for a higher-margin elliptic curve primitive usable inside modular output types such as [BIP-P2ST] with [BIP-LeafScript].

Directly adopting Ed448 ([RFC-8032]) is poorly suited for consensus verification:
- `edwards448` has cofactor 4, causing subtle divergence between cofactored and cofactorless verification equations and complicating batch verification;
- Ed448's 57-byte point encoding includes unused padding bits and permits non-canonical representations unless separately constrained;
- Ed448 relies on SHAKE256 rather than Bitcoin's existing SHA-256 primitives.

Separating consensus verification from non-consensus key generation and signing (following the modular design of [BIP-P2ST]) keeps the security-critical validation rules minimal, unambiguous, and straightforward to audit and formally verify without coupling consensus to signing heuristics or RNG conventions.

This proposal pursues the following goals:
- specify signature verification completely at the byte level so no consensus split between verifiers is possible;
- preserve every algebraic benefit of [BIP-340] Schnorr verification (provable SUF-CMA security, non-malleability, linearity, and probabilistic batch verification);
- upgrade elliptic-curve discrete logarithm hardness to the ~223-bit classical security level of `edwards448` ([RFC-7748]);
- build strictly on the [RFC-9496] Decaf448 prime-order group with unique, canonical 56-byte encodings, eliminating cofactor pitfalls and implicit Y-coordinate parity rules.

# Design

This proposal defines exclusively the consensus verification layer:
- **Prime-order group (Decaf448)**: uses the [RFC-9496] `decaf448` group of prime order $\ell \approx 2^{446}$ constructed over the Goldilocks field $\mathbb{F}_p$ ($p = 2^{448} - 2^{224} - 1$), with unique canonical 56-byte group element encodings and 56-byte little-endian scalars [^1].
- **Key-prefixed `(R, s)` signature format**: signatures are 112-byte arrays `r || s_bytes` where `r` is the canonical 56-byte encoding of nonce commitment $R$ and `s_bytes` is the canonical 56-byte little-endian encoding of $s \in [0, \ell - 1]$, satisfying $s \cdot G = R + e \cdot P$ with key-prefixed challenge $e$ [^2].
- **Full canonical group elements without parity rules**: unlike [BIP-340]'s x-only `secp256k1` encoding, every Decaf448 element has a single canonical 56-byte encoding, removing implicit Y-coordinate lifting and parity ambiguity from verification [^3].
- **Tagged SHA-256 with 112-byte challenge expansion**: reuses [BIP-340] tagged SHA-256 (`SHA256(SHA256(tag) || SHA256(tag) || x)`) in counter mode with the single consensus tag `"decaf448/schnorr/challenge"`, expanding to 112 bytes before reduction modulo $\ell$ so modular-reduction bias is strictly negligible ($< 2^{-452}$) [^4].
- **Strict canonicality and non-identity rules**: verification rejects any non-canonical encoding of $P$, $R$, or $s$, and rejects the identity element $\mathcal{I}$ in both $P$ and $R$ [^5].
- **Prime-order batch verification**: prime-order group semantics guarantee that multi-scalar batch verification of a fixed batch with independent uniform nonzero random weights after the first agrees with individual verification up to negligible soundness error ($\le 1/(\ell-1) < 2^{-445}$) with zero cofactor disagreement [^6].

Non-consensus parts (secret key generation, public key derivation, default hedged signing, and application guidelines) are specified separately in [BIP-Schnorr448Util] [^7].

# Rationale

[^1]: [Choice of Decaf448 over Raw Edwards448 and Ed448](#choice-of-decaf448-over-raw-edwards448-and-ed448).

## Choice of Decaf448 over Raw Edwards448 and Ed448

Raw `edwards448` has cofactor 4, introducing small-order torsion points that create malleability vectors and cause cofactored vs. cofactorless verifiers (and batched vs. unbatched verifiers) to disagree on edge-case inputs. [RFC-9496] Decaf448 constructs a clean prime-order group quotient over `edwards448` with a unique canonical 56-byte representation (saving 1 byte over Ed448's 57-byte encoding). Generic classical discrete-logarithm work is $O(\sqrt{\ell}) \approx 2^{223}$ group operations (the "224-bit class" of [RFC-7748]).

[^2]: [Commitment-Response Formulation and Key Prefixing](#commitment-response-formulation-and-key-prefixing).

## Commitment-Response Formulation and Key Prefixing

As in [BIP-340], revealing the commitment $R$ rather than the challenge $e$ enables batch verification because no group operation sits inside the hash, and avoids short-hash collision fragility in multiparty signing protocols. Prefixing the public key `pk` to the challenge hash (`r || pk || m`) prevents related-key attacks under additive key tweaks (such as hierarchical key derivation and key aggregation) and ensures robustness in multi-user settings regardless of whether higher-level protocols commit to `pk` inside `m`.

[^3]: [Eliminating Implicit Y-Coordinate Parity Rules](#eliminating-implicit-y-coordinate-parity-rules).

## Eliminating Implicit Y-Coordinate Parity Rules

In [BIP-340], 32-byte x-only keys require verifiers to lift X coordinates to points with even Y coordinates, mapping $\pm P$ to the same byte string and imposing parity checks on both $P$ and $R$. Decaf448 natively assigns every distinct group element a single canonical 56-byte encoding with no extra sign byte, simplifying verification logic and eliminating parity-dependent edge cases.

[^4]: [Tagged SHA-256 and 112-Byte Challenge Scalar Expansion](#tagged-sha-256-and-112-byte-challenge-scalar-expansion).

## Tagged SHA-256 and 112-Byte Challenge Scalar Expansion

Reusing [BIP-340]'s tagged SHA-256 avoids introducing a new hash family into Bitcoin consensus and preserves the 64-byte precomputable SHA-256 midstate optimization. Because SHA-256 outputs 32 bytes while Decaf448 scalars are 446 bits wide, expanding four counter-mode tagged SHA-256 blocks and truncating to 112 bytes ($N = 2^{896}$) before reducing modulo $\ell$ yields a uniform challenge across $[0, \ell - 1]$ with total variation distance bounded by $\frac{r(\ell - r)}{N \ell} \le \frac{\ell}{4 N} < 2^{-452}$ (where $r = N \bmod \ell$). SHA-256 retains 128-bit generic collision resistance and 256-bit preimage resistance, matching Bitcoin's existing transaction and Merkle-tree hashing while upgrading elliptic-curve discrete logarithm hardness.

[^5]: [Strict Canonicality and Non-Identity Checks](#strict-canonicality-and-non-identity-checks).

## Strict Canonicality and Non-Identity Checks

Accepting the identity element $\mathcal{I}$ (`0x00` repeated 56 times) as a public key would allow trivial forgery for any message, since $s \cdot G = R + e \cdot \mathcal{I}$ reduces to $s \cdot G = R$ independent of any secret key. Rejecting $R = \mathcal{I}$ aligns verification with [BIP-340]'s non-infinite $R$ requirement and with non-zero nonce invariants across single-signer and multiparty protocols, ensuring a single strict rule across parsers and verifiers. Rejecting non-canonical field encodings ($\ge p$, odd LSB, or non-square per [RFC-9496] §5.3.1) and non-canonical scalars ($s \ge \ell$) guarantees non-malleability and exact byte-level consensus agreement.

[^6]: [Prime-Order Batch Verification](#prime-order-batch-verification).

## Prime-Order Batch Verification

Because every decodable Decaf448 element lies in the prime-order group of order $\ell$, random linear combinations of verification equations cannot hide torsion components. If all individual signatures pass `Verify`, `BatchVerify` always succeeds; if at least one signature is invalid, `BatchVerify` succeeds only with negligible probability ($\le 1/(\ell-1) < 2^{-445}$ for a fixed batch with independent uniform weights after the first in $[1, \ell - 1]$). With all other weights fixed, at most one of the $\ell-1$ choices for the weight of a nonzero error term can cancel the sum. If only the first equation fails, rejection is certain.

[^7]: [Separating Consensus Verification from Signing Utilities](#separating-consensus-verification-from-signing-utilities).

## Separating Consensus Verification from Signing Utilities

Consensus validation depends exclusively on the public key encoding, signature encoding, challenge derivation, and verification equation; it is completely independent of how keys are generated or how valid signatures are produced (single-signer hedged signing, deterministic signing, hardware signers, MuSig2, or threshold schemes). Isolating consensus verification in this BIP makes review, audit, and formal verification concise while allowing non-consensus utilities ([BIP-Schnorr448Util]) and signing protocols to evolve independently.

# Specification

## Group Parameters and Conventions

All elliptic-curve group operations are performed in the `decaf448` prime-order group defined in [RFC-9496] Section 5 over the 4-isogenous `edwards448` curve ([RFC-7748] Section 4.2):

- Field prime: $p = 2^{448} - 2^{224} - 1$
  (`0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF`).
- Edwards curve parameter: $d = -39081 \bmod p$
  (`0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF6756`),
  with internal curve equation $x^2 + y^2 = 1 + d x^2 y^2 \pmod p$.
- Prime group order: $\ell = 2^{446} - 13818066809895115352007386748515426880336692474882178609894547503885$
  (`0x3FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF7CCA23E9C44EDB49AED63690216CC2728DC58F552378C292AB5844F3`).
- Canonical generator $G$: the [RFC-9496] Section 5 generator (internally $2B$, where $B$ is the `edwards448` base point), with 56-byte canonical encoding:
  `6666666666666666666666666666666666666666666666666666666633333333333333333333333333333333333333333333333333333333`.
- Identity element $\mathcal{I}$: the neutral element of `decaf448`, whose canonical 56-byte encoding is 56 zero bytes (`0x00` repeated 56 times).

Lowercase variables denote integers or byte arrays; uppercase variables denote `decaf448` group elements. Primitive operations are defined as follows:

- `||`: byte array concatenation; `x[i:j]`: slice from byte index `i` (inclusive) to `j` (exclusive).
- `int_le(b)`: unsigned integer decoded from byte array `b` in little-endian byte order.
- `decode(b)`: canonical decoding of a 56-byte array to a `decaf448` group element as defined in [RFC-9496] Section 5.3.1; fails if `byte_size(b) != 56`, `int_le(b) >= p`, `int_le(b) mod 2 = 1`, or the square-root ratio check fails.
- `equals(P, Q)` (written $P = Q$) and `is_identity(P)` (`equals(P, I)`): group element equality as defined in [RFC-9496] Section 5.3.3.
- `+`, `-`, and `⋅`: `decaf448` group addition, subtraction, and scalar multiplication as defined in [RFC-9496] Section 5.
- `hash(tag, x)`: 32-byte tagged hash $\operatorname{SHA256}(\operatorname{SHA256}(\text{tag}) \parallel \operatorname{SHA256}(\text{tag}) \parallel x)$, where `tag` is the UTF-8 encoding of the domain string (as in [BIP-340]).
- `expandScalar(tag, x)`: uniform scalar in $[0, \ell - 1]$ computed as:
  $$\operatorname{int\_le}\!\left((\operatorname{hash}(\text{tag}, x \parallel \texttt{0x00}) \parallel \operatorname{hash}(\text{tag}, x \parallel \texttt{0x01}) \parallel \operatorname{hash}(\text{tag}, x \parallel \texttt{0x02}) \parallel \operatorname{hash}(\text{tag}, x \parallel \texttt{0x03}))[0:112]\right) \bmod \ell$$

This consensus specification uses a single UTF-8 domain-separation tag:

| Tag String | Expansion | Purpose |
| --- | --- | --- |
| `"decaf448/schnorr/challenge"` | `expandScalar` (112 B mod $\ell$) | Signature challenge scalar $e$ |

Because `r` and `pk` have fixed 56-byte lengths and the counter is a fixed 1-byte suffix, the challenge transcript `r (56 B) || pk (56 B) || m || counter (1 B)` is unambiguous for messages `m` of arbitrary length. Consensus script layers such as [BIP-LeafScript] always invoke `Verify` with 32-byte signature hashes.

## Verification

`Algorithm V` defines the normative consensus validity predicate `Verify(pk, m, sig)`.

Given a 56-byte public key `pk`, a message byte array `m`, and a 112-byte signature `sig`:
- Fail if `byte_size(pk) != 56` or `byte_size(sig) != 112`.
- Decode `P = decode(pk)`; fail if decoding fails or `is_identity(P)`.
- Decode `R = decode(sig[0:56])`; fail if decoding fails or `is_identity(R)`.
- Parse `s = int_le(sig[56:112])`; fail if `s >= l`.
- Compute `e = expandScalar("decaf448/schnorr/challenge", sig[0:56] || pk || m)`.
- Fail if `not equals(s ⋅ G, R + e ⋅ P)`.
- Return success.

In Donald Knuth’s pseudocode,
```
Algorithm V (Verification). Given byte arrays pk, m, and sig.

V1. [Check byte lengths.]
    If byte_size(pk) =/= 56 or byte_size(sig) =/= 112, return FAIL.

V2. [Decode and validate public key.]
    Set P <- decode(pk);
    If decode failed or is_identity(P), return FAIL.

V3. [Decode and validate signature components.]
    Set r <- sig[0:56],
    Set R <- decode(r);
    If decode failed or is_identity(R), return FAIL;
    Set s <- int_le(sig[56:112]);
    If s >= l, return FAIL.

V4. [Compute challenge.]
    Set e <- expandScalar("decaf448/schnorr/challenge", r || pk || m).

V5. [Check group equation.]
    If not equals(s * G, R + e * P), return FAIL;
    Return SUCCESS.
```

Because `encode(decode(r)) = r` for every canonical [RFC-9496] Section 5.3 encoding, checking `equals(s ⋅ G, R + e ⋅ P)` after canonically decoding `R != I` is mathematically identical to computing $R' = s \cdot G - e \cdot P$, verifying `not is_identity(R')`, and checking `encode(R') = r`. Decoding `R` first rejects malformed inputs before scalar multiplication and mirrors batch verification.

## Batch Verification

`Algorithm B` is an optional preliminary check for checking $u \ge 1$ signatures jointly. Consensus validity remains defined solely by `Algorithm V`. Every required signature MUST pass `Algorithm V` individually for consensus acceptance.

Given $u \ge 1$ tuples `(pk[i], m[i], sig[i])` for $i = 1, \dots, u$:
- Fix the entire ordered batch before sampling. Set $a_1 = 1$ and generate $a_2, \dots, a_u \in [1, \ell - 1]$ using fresh independent cryptographically secure randomness or the deterministic procedure below. Discard the weights if any input or its position changes.
- For each $i \in \{1, \dots, u\}$, strictly validate lengths, decode non-identity `P[i]` and `R[i]`, parse canonical `s[i] < l`, and compute `e[i]`.
- Check the combined equation $\left(\sum_{i=1}^u a_i s_i \bmod \ell\right) \cdot G = \sum_{i=1}^u a_i \cdot R_i + \sum_{i=1}^u (a_i e_i \bmod \ell) \cdot P_i$ using Decaf448 group equality.

For deterministic weights, use `hash("decaf448/schnorr/batch", CompactSize(u) || concat_i(pk[i] || CompactSize(byte_size(m[i])) || m[i] || sig[i]))` in tuple order as the ChaCha20 key ([RFC-8439], 12-byte zero nonce, initial counter zero). In either mode, read consecutive 56-byte draws, clear the top two bits of the last byte, decode little-endian and reject draws outside $[1, \ell-1]$. On stream exhaustion, before counter wraparound or on randomness failure, use Algorithm V directly.

In Donald Knuth’s pseudocode,
```
Algorithm B (Batch Verification). Given u >= 1 tuples (pk[i], m[i], sig[i]).

B1. [Check count and sample weights.]
    If u < 1, return FAIL;
    Set a[1] <- 1;
    For i <- 2, ..., u:
        Sample a[i] in [1, l - 1] by rejection sampling in the selected mode above.

B2. [Decode and validate every tuple.]
    For i <- 1, ..., u:
        If byte_size(pk[i]) =/= 56 or byte_size(sig[i]) =/= 112, return FAIL;
        Set P[i] <- decode(pk[i]);
        If decode failed or is_identity(P[i]), return FAIL;
        Set r[i] <- sig[i][0:56],
        Set R[i] <- decode(r[i]);
        If decode failed or is_identity(R[i]), return FAIL;
        Set s[i] <- int_le(sig[i][56:112]);
        If s[i] >= l, return FAIL;
        Set e[i] <- expandScalar("decaf448/schnorr/challenge", r[i] || pk[i] || m[i]).

B3. [Accumulate linear combination.]
    Set S_acc <- (sum_{i=1}^{u} a[i] * s[i]) mod l,
    Set LHS <- S_acc * G,
    Set RHS <- sum_{i=1}^{u} (a[i] * R[i] + ((a[i] * e[i]) mod l) * P[i]).

B4. [Check combined group equation.]
    If not equals(LHS, RHS), return FAIL;
    Return SUCCESS.
```

If every tuple passes `Algorithm V`, `Algorithm B` always returns `SUCCESS`. For independent uniform nonzero random weights after the first, if at least one tuple in a fixed batch fails `Algorithm V`, `Algorithm B` returns `SUCCESS` with probability at most $1/(\ell-1) < 2^{-445}$. Deterministic weights are fixed by a 256-bit seed. Their soundness depends on computational assumptions about the hash and ChaCha20 and must account for repeated trials. The statistical bound does not apply.

In case of any inconsistencies or ambivalence, the pseudocode description takes precedence over an informal specification.

# Test Vectors

The following valid `(pk, m, sig)` tuples MUST pass `Verify(pk, m, sig)` and `BatchVerify` (all values hexadecimal; corresponding secret keys and auxiliary inputs are provided in [BIP-Schnorr448Util]):

1. Canonical generator public key ($P = G$):
   - `pk`: `6666666666666666666666666666666666666666666666666666666633333333333333333333333333333333333333333333333333333333`
   - `m`: `0000000000000000000000000000000000000000000000000000000000000000`
   - `sig`: `e6f754bb37ff32c95428fe3eb5b18aba3c63cec1a9997c76b8cf3719c3c49611385e2cdc76760dbd02ae0187841ddba2b8faa1819c6c5960a49daa0a83e9382ade31e7d1ae3ed7e10c0854d9df5fd9bcb9056cfd0d30303d56e9ace610abd8c7f2c442d95acc5aad952e2595d68e5833`

2. Inverse generator public key ($P = -G$):
   - `pk`: `00000000000000000000000000000000000000000000000000000000fdffffffffffffffffffffffffffffffffffffffffffffffffffffff`
   - `m`: `000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f`
   - `sig`: `84f090700ecccac2083176f865cb5a06501b0128ebaa3ea71e67e3be856624abde580c1c30e4904225272b17c7c839b66b566026da75a6fb7c20b58f2b617154ed379ddd2a744c0d16f8ac52d88293cbb6c25de7cf2fda01c3e8435d63e99cda9cd21abae838b74fc3742813cd5c4826`

Consensus verifier implementations MUST additionally test rejection (both individually and inside batches) of: wrong byte lengths for `pk` or `sig`, identity `pk` (`00^56`), identity `R` (`00^56`), non-canonical field encodings ($\ge p$, odd LSB, and [RFC-9496] Appendix B.2 non-square encodings) in both `pk` and `R`, non-canonical scalars ($s = \ell$, $s = \ell + 1$, $s = 2^{446}$), negated $s$ ($-s \bmod \ell$), and single-bit modifications in `pk`, `m`, `r`, or `s`.

# Backward Compatibility

This document defines the consensus signature verification rules for Decaf448 Schnorr signatures to be activated via a soft-fork script standard such as [BIP-LeafScript] over SegWit version 2 ([BIP-P2ST]) outputs. By itself it introduces no consensus changes to legacy scripts, SegWit version 0 scripts, or SegWit version 1 Taproot/Tapscript ([BIP-341], [BIP-342]) rules, and introduces no changes to [BIP-141] transaction weight, block weight, or the SegWit witness discount.

# Reference Implementation

A reference implementation of verification for the 32-byte digest profile, including an independent Python conformance generator and test fixtures, is available in [schnorr448]. Full arbitrary-length and batch-verification reference code is WIP.

# Acknowledgements

Pandora Prime Inc, Switzerland, for a sabbatical given Maxim Orlovsky to dedicate the time for this work. The specification builds on the cryptographic design of [BIP-340] and [RFC-9496].

# Copyright and License

(C) 2026 LNP/BP Labs, Institute for Distributed and Cognitive Systems, Switzerland. All rights reserved.

This BIP is licensed under the CC-BY-4.0 license.

[BIP-141]: https://github.com/bitcoin/bips/blob/master/bip-0141.mediawiki
[BIP-340]: https://github.com/bitcoin/bips/blob/master/bip-0340.mediawiki
[BIP-341]: https://github.com/bitcoin/bips/blob/master/bip-0341.mediawiki
[BIP-342]: https://github.com/bitcoin/bips/blob/master/bip-0342.mediawiki
[BIP-P2ST]: ./bip-p2st.md
[BIP-LeafScript]: ./bip-leafscript.md
[BIP-Schnorr448Util]: ./bip-schnorr448util.md
[RFC-7748]: https://www.rfc-editor.org/rfc/rfc7748
[RFC-8032]: https://www.rfc-editor.org/rfc/rfc8032
[RFC-8439]: https://www.rfc-editor.org/rfc/rfc8439
[RFC-9496]: https://www.rfc-editor.org/rfc/rfc9496
[schnorr448]: https://github.com/BP-WG/schnorr448
