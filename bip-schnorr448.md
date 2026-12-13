```
BIP: ?
Title: Schnorr Signatures for Decaf448
Authors: Dr Maxim Orlovsky <orlovsky@lnp-bp.org>
Status: Draft
Type: Standards Track
Created: 2026-12-13
License: CC-BY-4.0
```

# Abstract

This standard specifies 112-byte Schnorr signatures and 56-byte public keys over the prime-order elliptic curve group Decaf448 ([RFC-9496]), using [BIP-340]-style tagged SHA-256 hashing and strict canonical little-endian encodings. It matches the byte-level precision and security properties of [BIP-340] while upgrading elliptic-curve discrete logarithm security to the 224-bit class and eliminating both cofactor and coordinate-parity complexity.

# Motivation

[BIP-340] standardized 64-byte Schnorr signatures over `secp256k1`, bringing provable strong unforgeability (SUF-CMA), non-malleability, linearity (for key aggregation, threshold signing, and adaptor signatures), and batch verification to Bitcoin. However, `secp256k1` offers approximately 128-bit classical discrete-logarithm security, and there is growing demand for a higher-margin elliptic curve option usable inside modular output types such as [BIP-P2ST].

Directly adopting Ed448 ([RFC-8032]) is poorly suited for consensus systems:
- `edwards448` has cofactor 4, causing subtle divergence between cofactored and cofactorless verification equations and complicating batch verification and multiparty protocols;
- Ed448's 57-byte point encoding includes unused padding bits and allows non-canonical representations unless separately constrained;
- Ed448 relies on SHAKE256 and key clamping rather than Bitcoin's existing SHA-256 primitives and clean additive scalar arithmetic.

This proposal pursues the following goals:
- preserve every algebraic and protocol benefit of [BIP-340] Schnorr signatures (provable SUF-CMA security, non-malleability, linearity, and exact batch verification);
- upgrade elliptic-curve discrete logarithm hardness to the ~223-bit classical security level of `edwards448` ([RFC-7748]);
- build strictly on the [RFC-9496] Decaf448 prime-order group with unique, canonical 56-byte point and scalar encodings, eliminating cofactor pitfalls and implicit Y-coordinate parity tracking;
- specify verification completely at the byte level so no consensus split between verifiers is possible.

# Design

This proposal defines:
- **Prime-order group (Decaf448)**: uses the [RFC-9496] `decaf448` group of prime order $\ell \approx 2^{446}$ constructed over the Goldilocks field $\mathbb{F}_p$ ($p = 2^{448} - 2^{224} - 1$), with unique canonical 56-byte group element encodings and 56-byte little-endian scalars [^1].
- **Key-prefixed `(R, s)` Schnorr signatures**: signatures are 112-byte arrays `r || s_bytes` where `r` is the canonical encoding of nonce commitment $R$ and `s_bytes` is the canonical little-endian encoding of $s \in [0, \ell - 1]$, satisfying $s \cdot G = R + e \cdot P$ with key-prefixed challenge $e$ [^2].
- **Full canonical group elements without parity negation**: unlike [BIP-340]'s x-only `secp256k1` encoding, every Decaf448 element already has a single canonical 56-byte encoding, so every public key corresponds to a single secret key $d \in [1, \ell - 1]$ with no sign-flipping during signing, derivation, or tweaking [^3].
- **Tagged SHA-256 with 112-byte scalar expansion**: reuses [BIP-340] tagged SHA-256 (`SHA256(SHA256(tag) || SHA256(tag) || x)`) in counter mode, expanding to 112 bytes before reduction modulo $\ell$ so reduction bias is strictly negligible ($< 2^{-452}$) [^4].
- **Hedged deterministic nonce derivation**: masks the secret key with 56 bytes expanded from 32-byte auxiliary randomness and binds the public key and message into the nonce hash, resisting both weak RNGs and fault/side-channel attacks [^5].
- **Strict canonicality and non-identity rules**: verification rejects any non-canonical encoding of $P$, $R$, or $s$, and rejects the identity element $\mathcal{I}$ in both $P$ and $R$ [^6].
- **Exact batch verification**: prime-order group semantics make randomized multi-scalar batch verification unconditionally free of cofactor disagreement [^7].

# Rationale

[^1]: Choice of Decaf448 over Raw `edwards448` / Ed448.

Raw `edwards448` has cofactor 4, introducing small-order torsion points that create malleability vectors and cause cofactored vs. cofactorless verifiers (and batched vs. unbatched verifiers) to disagree on edge-case inputs. [RFC-9496] Decaf448 constructs a clean prime-order group quotient over `edwards448` with a canonical 56-byte representation (saving 1 byte over Ed448's 57-byte encoding) and full support for homomorphic scalar addition without bit clamping. Generic classical discrete-logarithm work is $O(\sqrt{\ell}) \approx 2^{223}$ group operations (the "224-bit class" of [RFC-7748]).

[^2]: `(R, s)` Formulation and Key Prefixing.

As in [BIP-340], revealing the commitment $R$ rather than the challenge $e$ enables batch verification because no group operation sits inside the hash, and avoids short-hash collision fragility in multiparty signing protocols. Prefixing the public key `pk` to the challenge hash (`r || pk || m`) prevents related-key attacks under additive key tweaks (such as hierarchical key derivation and key aggregation) and ensures robustness in multi-user settings regardless of whether higher-level protocols commit to `pk` inside `m`.

[^3]: Eliminating Implicit Y-Coordinate Parity Tracking.

In [BIP-340], compact 32-byte x-only keys map $\pm P$ to the same byte string, requiring signers to conditionally negate secret keys and nonces and complicating tweaked-key protocols (such as [BIP-327] MuSig2 and [BIP-341] taproot tweaks). Decaf448 natively encodes every distinct group element canonically in 56 bytes with no extra sign byte, so $P = d \cdot G$ is a bijection between secret keys $d \in [1, \ell - 1]$ and non-identity public keys. Signing, additive tweaking, and multiparty protocols require zero parity bookkeeping.

[^4]: Tagged SHA-256 and 112-Byte Wide Scalar Expansion.

Reusing [BIP-340]'s tagged SHA-256 avoids introducing a new hash family into Bitcoin consensus and preserves the 64-byte precomputable SHA-256 midstate optimization. Because SHA-256 outputs 32 bytes while Decaf448 scalars are 446 bits wide, reducing a single 32-byte hash modulo $\ell$ would leave ~190 bits biased and enable lattice key-recovery attacks on nonces. Expanding four counter-mode tagged SHA-256 blocks and truncating to 112 bytes ($N = 2^{896}$) before reducing modulo $\ell$ bounds the total variation distance from uniform by $\frac{r(\ell - r)}{N \ell} \le \frac{\ell}{4 N} < 2^{-452}$ (where $r = N \bmod \ell$), eliminating modular-reduction bias far beyond the curve's security level. Note that SHA-256 retains 128-bit generic collision resistance and 256-bit preimage resistance, matching the rest of Bitcoin's transaction and Merkle-tree architecture while upgrading elliptic-curve discrete logarithm hardness.

[^5]: Hedged Deterministic Nonces and Self-Verification.

XORing the 56-byte little-endian secret key with a 56-byte tagged mask derived from 32-byte auxiliary randomness `a` mirrors [BIP-340]: it protects against broken RNGs (falling back safely to deterministic nonces when `a` is constant or zero) while defending against fault-injection and side-channel attacks when fresh randomness is supplied. Binding `pk` into the nonce transcript prevents secret-key leakage if a corrupted public key is supplied. Verifying the produced signature before returning prevents leaking the secret key through hardware or fault-induced computation errors (and may be omitted only if computation cost is prohibitive).

[^6]: Strict Canonicality and Non-Identity Checks.

Accepting the identity element $\mathcal{I}$ (`0x00` repeated 56 times) as a public key would allow trivial forgery for any message, since $s \cdot G = R + e \cdot \mathcal{I}$ reduces to $s \cdot G = R$ independent of any secret key. Rejecting $R = \mathcal{I}$ aligns verification with [BIP-340]'s non-infinite $R$ requirement, with `Sign`'s $k \neq 0$ invariant, and with MuSig2's non-identity commitment fallback, ensuring a single strict rule across parsers and verifiers. Rejecting non-canonical field encodings ($\ge p$, odd LSB, or non-square per [RFC-9496] §5.3.1) and non-canonical scalars ($s \ge \ell$) guarantees non-malleability and exact byte-level consensus agreement.

[^7]: Exact Prime-Order Batch Verification.

Because every decodable Decaf448 element lies in the prime-order group of order $\ell$, random linear combinations of verification equations cannot hide torsion components. If all individual signatures pass `Verify`, `BatchVerify` always succeeds; if at least one signature is invalid, `BatchVerify` succeeds only with negligible probability ($\le 1/\ell < 2^{-445}$ for uniform weights in $[1, \ell - 1]$).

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

- `||`: byte array concatenation; `x[i:j]`: slice from byte index `i` (inclusive) to `j` (exclusive); `XOR`: byte-wise exclusive-OR.
- `bytes_le(x)`: 56-byte little-endian unsigned encoding of integer $x \in [0, 2^{448} - 1]$.
- `int_le(b)`: unsigned integer decoded from byte array `b` in little-endian byte order.
- `encode(P)`: unique canonical 56-byte little-endian encoding of group element $P$ as defined in [RFC-9496] Section 5.3.2.
- `decode(b)`: canonical decoding of a 56-byte array to a `decaf448` group element as defined in [RFC-9496] Section 5.3.1; fails if `byte_size(b) != 56`, `int_le(b) >= p`, `int_le(b) mod 2 = 1`, or the square-root ratio check fails.
- `equals(P, Q)` (written $P = Q$) and `is_identity(P)` (`equals(P, I)`): group element equality as defined in [RFC-9496] Section 5.3.3.
- `+`, `-`, and `⋅`: `decaf448` group addition, subtraction, and scalar multiplication as defined in [RFC-9496] Section 5.
- `hash(tag, x)`: 32-byte tagged hash $\operatorname{SHA256}(\operatorname{SHA256}(\text{tag}) \parallel \operatorname{SHA256}(\text{tag}) \parallel x)$, where `tag` is the UTF-8 encoding of the domain string (as in [BIP-340]).
- `expand56(tag, x)`: 56-byte counter-mode expansion $(\operatorname{hash}(\text{tag}, x \parallel \texttt{0x00}) \parallel \operatorname{hash}(\text{tag}, x \parallel \texttt{0x01}))[0:56]$.
- `expandScalar(tag, x)`: uniform scalar in $[0, \ell - 1]$ computed as:
  $$\operatorname{int\_le}\!\left((\operatorname{hash}(\text{tag}, x \parallel \texttt{0x00}) \parallel \operatorname{hash}(\text{tag}, x \parallel \texttt{0x01}) \parallel \operatorname{hash}(\text{tag}, x \parallel \texttt{0x02}) \parallel \operatorname{hash}(\text{tag}, x \parallel \texttt{0x03}))[0:112]\right) \bmod \ell$$

This specification uses three distinct UTF-8 domain-separation tags:

| Tag String | Expansion | Purpose |
| --- | --- | --- |
| `"decaf448/schnorr/aux"` | `expand56` (56 B) | Auxiliary randomness mask XORed with secret key |
| `"decaf448/schnorr/nonce"` | `expandScalar` (112 B mod $\ell$) | Signing nonce scalar $k$ |
| `"decaf448/schnorr/challenge"` | `expandScalar` (112 B mod $\ell$) | Signature challenge scalar $e$ |

## Public Key Generation

Given a 56-byte little-endian secret key `sk` freshly generated uniformly in $[1, \ell - 1]$:
- Parse `d = int_le(sk)`; fail if `d = 0` or `d >= l`.
- Return `encode(d ⋅ G)` (a 56-byte canonical non-identity public key).

In Donald Knuth’s pseudocode,
```
Algorithm K (Public Key Generation). Given a 56-byte array sk.

K1. [Parse and validate secret scalar.]
    If byte_size(sk) =/= 56, return FAIL;
    Set d <- int_le(sk);
    If d = 0 or d >= l, return FAIL.

K2. [Compute canonical public key.]
    Set P <- d * G;
    Return encode(P).
```

## Default Signing

Given a 56-byte secret key `sk`, an arbitrary-length message byte array `m`, and a 32-byte auxiliary randomness array `a`:
- Validate `d = int_le(sk)` lies in $[1, \ell - 1]$ and compute `pk = encode(d ⋅ G)`.
- Mask `sk` with `expand56("decaf448/schnorr/aux", a)` to obtain `t`.
- Derive nonce scalar `k = expandScalar("decaf448/schnorr/nonce", t || pk || m)`; fail if `k = 0`.
- Compute `r = encode(k ⋅ G)` and challenge `e = expandScalar("decaf448/schnorr/challenge", r || pk || m)`.
- Compute `s = (k + e ⋅ d) mod l` and `sig = r || bytes_le(s)`.
- Self-verify with `Verify(pk, m, sig)`; abort if verification fails.
- Return `sig` (112 bytes).

In Donald Knuth’s pseudocode,
```
Algorithm S (Default Signing). Given a 56-byte array sk, a byte array m,
and a 32-byte array a.

S1. [Validate inputs and derive public key.]
    If byte_size(sk) =/= 56 or byte_size(a) =/= 32, return FAIL;
    Set d <- int_le(sk);
    If d = 0 or d >= l, return FAIL;
    Set P <- d * G,
    Set pk <- encode(P).

S2. [Mask secret key with auxiliary randomness.]
    Set mask <- expand56("decaf448/schnorr/aux", a),
    Set t <- sk XOR mask.

S3. [Derive nonce scalar.]
    Set k <- expandScalar("decaf448/schnorr/nonce", t || pk || m);
    If k = 0, return FAIL.

S4. [Compute nonce commitment and challenge.]
    Set R <- k * G,
    Set r <- encode(R),
    Set e <- expandScalar("decaf448/schnorr/challenge", r || pk || m).

S5. [Compute response scalar and assemble signature.]
    Set s <- (k + e * d) mod l,
    Set sig <- r || bytes_le(s).

S6. [Self-verify.]
    If Verify(pk, m, sig) = FAIL, return FAIL.

S7. [Return signature.]
    Return sig.
```

Auxiliary data `a` SHOULD be 32 bytes of fresh signing-time randomness. When randomness is unavailable, a non-repeating counter (padded with null bytes to 32 bytes) or 32 zero bytes (`0x00` repeated 32 times) MAY be used, yielding a purely deterministic signature. Alternative signing algorithms (including interactive multisignature or threshold protocols) MAY generate `k` by other means, provided `k` is uniformly unpredictable to attackers; deterministic nonce derivation MUST NOT be used in interactive multisignature protocols.

## Verification

Given a 56-byte public key `pk`, a message byte array `m`, and a 112-byte signature `sig`:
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

Because `encode(decode(r)) = r` for every canonical [RFC-9496] encoding, checking `equals(s ⋅ G, R + e ⋅ P)` after canonically decoding `R != I` is mathematically identical to computing $R' = s \cdot G - e \cdot P$, verifying `not is_identity(R')`, and checking `encode(R') = r`. Decoding `R` first rejects malformed inputs before scalar multiplication and mirrors batch verification.

## Batch Verification

Given $u \ge 1$ tuples `(pk[i], m[i], sig[i])` for $i = 1, \dots, u$:
- Generate $u - 1$ uniformly random scalars $a_2, \dots, a_u \in [1, \ell - 1]$ (setting $a_1 = 1$), using either fresh randomness or a CSPRNG seeded by a cryptographic hash of all inputs (length-prefixing each `m[i]` to avoid framing ambiguity). A safe choice is to seed ChaCha20 ([RFC-8439]) with a SHA-256 hash of all inputs and rejection-sample 56-byte little-endian integers (clearing the top two bits) until each lies in $[1, \ell - 1]$.
- For each $i \in \{1, \dots, u\}$, strictly validate lengths, decode non-identity `P[i]` and `R[i]`, parse canonical `s[i] < l`, and compute `e[i]`.
- Check the combined equation $\left(\sum_{i=1}^u a_i s_i \bmod \ell\right) \cdot G = \sum_{i=1}^u a_i \cdot R_i + \sum_{i=1}^u (a_i e_i \bmod \ell) \cdot P_i$ using Decaf448 group equality.

In Donald Knuth’s pseudocode,
```
Algorithm B (Batch Verification). Given u >= 1 tuples (pk[i], m[i], sig[i]).

B1. [Check count and sample weights.]
    If u < 1, return FAIL;
    Set a[1] <- 1;
    For i <- 2, ..., u:
        Generate random scalar a[i] in [1, l - 1] from CSPRNG seeded by all inputs.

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

In case of any inconsistencies or ambivalence, the pseudocode description takes precedence over an informal specification.

# Usage Considerations

## Messages of Arbitrary Size

Because `t`, `r`, and `pk` have fixed 56-byte lengths and the expansion counter is a fixed 1-byte suffix, the transcript framing `prefix (112 B) || m || counter (1 B)` is unambiguous for messages `m` of arbitrary length. For large messages, applications should pre-hash `m` (e.g., to a 32-byte tagged digest) so signing avoids multiple passes over large buffers; consensus scripts ([BIP-LeafScript]) always pass 32-byte signature hashes, and constrained environments may restrict `m` to 32 bytes.

## Domain Separation

Keys should ideally be dedicated to a single protocol context. When a key is shared across contexts, applications should partition the message space as recommended in [BIP-340]: either pre-hash messages with `hash(context_tag, msg)` (yielding 32 bytes) or prefix messages with a fixed 33-byte domain identifier.

## Applications

Because Decaf448 is a prime-order group with canonical point encodings and no coordinate-parity negation, higher-level Schnorr constructions — including `n`-of-`n` multisignatures (such as [BIP-327] MuSig2 adapted to 56-byte keys), `k`-of-`n` threshold signatures (such as FROST), adaptor signatures, blind signatures, and BIP-32-style additive key derivation — apply directly without parity tracking or cofactor clearing.

# Test Vectors

The following vectors test boundary secret scalars (`d = 1` and `d = l - 1`) under `Sign(sk, m, a)` and `Verify(pk, m, sig)` (all values hexadecimal):

1. Minimum scalar (`d = 1`):
   - `sk`: `0100000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000`
   - `m`: `0000000000000000000000000000000000000000000000000000000000000000`
   - `a`: `0000000000000000000000000000000000000000000000000000000000000000`
   - `pk`: `6666666666666666666666666666666666666666666666666666666633333333333333333333333333333333333333333333333333333333`
   - `sig`: `e6f754bb37ff32c95428fe3eb5b18aba3c63cec1a9997c76b8cf3719c3c49611385e2cdc76760dbd02ae0187841ddba2b8faa1819c6c5960a49daa0a83e9382ade31e7d1ae3ed7e10c0854d9df5fd9bcb9056cfd0d30303d56e9ace610abd8c7f2c442d95acc5aad952e2595d68e5833`

2. Maximum scalar (`d = l - 1`):
   - `sk`: `f24458ab92c27823558fc58d72c26c219036d6ae49db4ec4e923ca7cffffffffffffffffffffffffffffffffffffffffffffffffffffff3f`
   - `m`: `000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f`
   - `a`: `202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f`
   - `pk`: `00000000000000000000000000000000000000000000000000000000fdffffffffffffffffffffffffffffffffffffffffffffffffffffff`
   - `sig`: `84f090700ecccac2083176f865cb5a06501b0128ebaa3ea71e67e3be856624abde580c1c30e4904225272b17c7c839b66b566026da75a6fb7c20b58f2b617154ed379ddd2a744c0d16f8ac52d88293cbb6c25de7cf2fda01c3e8435d63e99cda9cd21abae838b74fc3742813cd5c4826`

Implementations MUST additionally test rejection of: identity `pk` (`00^56`), identity `R` (`00^56`), non-canonical field encodings ($\ge p$, odd LSB, and [RFC-9496] Appendix B.2 non-square encodings) in both `pk` and `R`, non-canonical scalars ($s = \ell$, $s = \ell + 1$, $s = 2^{446}$), negated $s$ ($-s \bmod \ell$), and single-bit modifications in `pk`, `m`, `r`, or `s`.

# Backward Compatibility

This document defines a standalone cryptographic signature scheme and introduces no consensus changes by itself. Consensus script integration is specified separately in [BIP-LeafScript].

# Reference Implementation

A reference implementation for the 32-byte digest profile, including an independent Python conformance generator and test fixtures, is available in [schnorr448]. Full arbitrary-length and batch-verification reference code is WIP.

# Acknowledgements

Pandora Prime Inc, Switzerland, for a sabbatical given Maxim Orlovsky to dedicate the time for this work. The specification builds on the cryptographic design of [BIP-340] and [RFC-9496].

# Copyright and License

(C) 2026 LNP/BP Labs, Institute for Distributed and Cognitive Systems, Switzerland. All rights reserved.

This BIP is licensed under the CC-BY-4.0 license.

[BIP-327]: https://github.com/bitcoin/bips/blob/master/bip-0327.mediawiki
[BIP-340]: https://github.com/bitcoin/bips/blob/master/bip-0340.mediawiki
[BIP-341]: https://github.com/bitcoin/bips/blob/master/bip-0341.mediawiki
[BIP-P2ST]: ./bip-p2st.md
[BIP-LeafScript]: ./bip-leafscript.md
[RFC-7748]: https://www.rfc-editor.org/rfc/rfc7748
[RFC-8032]: https://www.rfc-editor.org/rfc/rfc8032
[RFC-8439]: https://www.rfc-editor.org/rfc/rfc8439
[RFC-9496]: https://www.rfc-editor.org/rfc/rfc9496
[schnorr448]: https://github.com/BP-WG/schnorr448
