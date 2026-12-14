```
BIP: ?
Layer: Applications
Title: Schnorr Signatures for Decaf448: keys and signing
Authors: Dr Maxim Orlovsky <orlovsky@lnp-bp.org>
Status: Draft
Type: Standards Track
Created: 2026-12-13
License: CC-BY-4.0
```

# Abstract

This standard specifies the non-consensus algorithms and usage guidelines for generating secret keys, deriving canonical 56-byte public keys, and producing 112-byte hedged deterministic Schnorr signatures over the Decaf448 prime-order group ([RFC-9496]) that verify under [BIP-Schnorr448SF]. It matches the nonce-hedging and security design of [BIP-340] while eliminating coordinate-parity bookkeeping and cofactor handling across wallets, hardware signers, and multiparty protocols.

# Motivation

[BIP-Schnorr448SF] specifies exclusively the consensus-critical verification rules for Decaf448 Schnorr signatures so that consensus implementations remain minimal and straightforward to audit. Consensus nodes never generate keys or produce signatures, and any signing protocol whose outputs pass [BIP-Schnorr448SF] `Verify` is consensus-valid.

Wallets, hardware signers, and cryptographic libraries nevertheless benefit from a clean, interoperable, non-consensus standard for:
- generating uniform secret scalars in $[1, \ell - 1]$ without Ed448-style bit clamping;
- deriving canonical 56-byte public keys with a one-to-one mapping between secret and public keys;
- signing with hedged deterministic nonces that resist both broken RNGs and fault-injection or side-channel attacks;
- applying Decaf448 Schnorr signatures safely across arbitrary-length messages, multi-protocol contexts, and higher-level protocols (such as multisignatures, threshold signatures, and additive key derivation).

# Design

This proposal builds on the group parameters, tagged SHA-256 primitives, and verification rules of [BIP-Schnorr448SF], adding the non-consensus key and signing layer:
- **Bijective key pairs without parity negation**: every valid secret scalar $d \in [1, \ell - 1]$ corresponds to a unique canonical non-identity 56-byte public key $P = d \cdot G$, eliminating [BIP-340]'s conditional secret-key and nonce negation [^1].
- **Unbiased uniform secret key generation**: secret keys are 56-byte little-endian canonical encodings of $d \in [1, \ell - 1]$, sampled uniformly via CSPRNG rejection sampling (clearing the top two bits of 56 random bytes) or derived via 112-byte wide reduction modulo $\ell$ [^2].
- **Hedged deterministic nonce derivation**: masks the 56-byte secret key with `expand56("decaf448/schnorr/aux", a)` derived from 32-byte auxiliary randomness `a`, then derives the nonce scalar via `expandScalar("decaf448/schnorr/nonce", t || pk || m)` with negligible reduction bias ($< 2^{-452}$) [^3].
- **Self-verification and secret zeroization**: default signing verifies the produced signature with [BIP-Schnorr448SF] `Verify` before returning and recommends wiping secret intermediates from memory [^4].
- **Non-consensus flexibility**: alternative signing algorithms (including interactive multisignature and threshold protocols) remain fully compatible with [BIP-Schnorr448SF] verification provided nonces are uniformly unpredictable [^5].

# Rationale

[^1]: [Eliminating Secret-Key and Nonce Parity Negation](#eliminating-secret-key-and-nonce-parity-negation).

## Eliminating Secret-Key and Nonce Parity Negation

In [BIP-340], compact 32-byte x-only keys map $\pm P$ to the same byte string, requiring signers to conditionally negate secret keys and nonces and complicating tweaked-key protocols (such as [BIP-327] MuSig2 and [BIP-341] taproot tweaks). Decaf448 natively encodes every distinct group element canonically in 56 bytes with no extra sign byte, so $P = d \cdot G$ is a bijection between secret scalars $d \in [1, \ell - 1]$ and non-identity public keys. Signing, additive tweaking, and multiparty protocols require zero parity bookkeeping.

[^2]: [Uniform Secret Scalar Generation](#uniform-secret-scalar-generation).

## Uniform Secret Scalar Generation

Because $\ell = 2^{446} - \delta$ with $\delta < 2^{224}$, clearing the top two bits of 56 uniformly random bytes produces an integer uniformly distributed in $[0, 2^{446} - 1]$ that falls in $[1, \ell - 1]$ on the very first draw with probability $> 1 - 2^{-222}$ and zero modulo bias. Unlike Ed448 ([RFC-8032]), Decaf448 operates in a prime-order group and requires no bit clamping; clamping would reduce scalar entropy and break additive key derivation and tweaking. When deriving secret scalars deterministically from a seed or key-derivation state, reducing a uniform 112-byte expansion modulo $\ell$ keeps statistical distance below $2^{-452}$.

[^3]: [Hedged Deterministic Nonces and Wide Scalar Expansion](#hedged-deterministic-nonces-and-wide-scalar-expansion).

## Hedged Deterministic Nonces and Wide Scalar Expansion

XORing the 56-byte little-endian secret key with a 56-byte tagged mask derived from 32-byte auxiliary randomness `a` mirrors [BIP-340]: hashing `a` under a dedicated tag protects against randomness correlated with the secret key, while XORing avoids feeding the raw secret key into multiple hash passes. The design falls back safely to deterministic nonces when `a` is constant or zero, while defending against fault-injection and side-channel attacks when fresh randomness is supplied. Binding `pk` into the nonce transcript prevents secret-key leakage if a corrupted public key is supplied. Expanding four tagged SHA-256 blocks to 112 bytes before reducing modulo $\ell$ eliminates the ~190-bit bias that reducing a single 32-byte SHA-256 digest modulo $\ell$ would introduce (preventing lattice key-recovery attacks on nonces).

[^4]: [Self-Verification and Secret Zeroization](#self-verification-and-secret-zeroization).

## Self-Verification and Secret Zeroization

Verifying the produced signature via [BIP-Schnorr448SF] `Verify` before returning prevents hardware glitches or fault-injection attacks from outputting a corrupted signature that leaks the secret key (and may be omitted only when computation cost is prohibitive and inputs are trusted). Wiping transient secret buffers (`d`, `a`, `mask`, `t`, `k`, `e ⋅ d`) before returning reduces exposure to memory-disclosure bugs.

[^5]: [Non-Consensus Separation and Alternative Signers](#non-consensus-separation-and-alternative-signers).

## Non-Consensus Separation and Alternative Signers

Because [BIP-Schnorr448SF] constrains only verification, wallets and protocols are free to use any signing procedure that outputs valid `(r, s)` pairs — including hardware anti-exfil signing, interactive multisignatures, or threshold signing — without risking consensus incompatibility. Conversely, keeping default signing out of the consensus specification avoids bikeshedding over non-consensus signing choices during soft-fork review.

# Specification

## Additional Conventions and Tags

This specification inherits the `decaf448` group parameters ($p$, $d$, $\ell$, $G$, $\mathcal{I}$), operators (`||`, `x[i:j]`, `int_le`, `+`, `-`, `⋅`), `hash(tag, x)`, `expandScalar(tag, x)`, the challenge tag `"decaf448/schnorr/challenge"`, and `Verify` from [BIP-Schnorr448SF].

Additional primitive operations used for key generation and signing are:

- `XOR`: byte-wise exclusive-OR of equal-length byte arrays.
- `AND`: bitwise AND on a byte.
- `bytes_le(x)`: 56-byte little-endian unsigned encoding of integer $x \in [0, 2^{448} - 1]$.
- `encode(P)`: unique canonical 56-byte little-endian encoding of group element $P$ as defined in [RFC-9496] Section 5.3.2.
- `expand56(tag, x)`: 56-byte counter-mode expansion $(\operatorname{hash}(\text{tag}, x \parallel \texttt{0x00}) \parallel \operatorname{hash}(\text{tag}, x \parallel \texttt{0x01}))[0:56]$.

This specification defines two non-consensus UTF-8 domain-separation tags (alongside the consensus challenge tag from [BIP-Schnorr448SF]):

| Tag String | Expansion | Purpose |
| --- | --- | --- |
| `"decaf448/schnorr/aux"` | `expand56` (56 B) | Auxiliary randomness mask XORed with secret key |
| `"decaf448/schnorr/nonce"` | `expandScalar` (112 B mod $\ell$) | Signing nonce scalar $k$ |
| `"decaf448/schnorr/challenge"` | `expandScalar` (112 B mod $\ell$) | Signature challenge scalar $e$ ([BIP-Schnorr448SF]) |

## Secret Key Generation

A secret key `sk` is a 56-byte little-endian canonical encoding of a secret scalar $d \in [1, \ell - 1]$.

To generate a fresh random secret key from a CSPRNG:
- Draw a 56-byte array `b` uniformly at random from a CSPRNG.
- Clear the two most significant bits (`b[55] = b[55] AND 0x3F`).
- Parse `d = int_le(b)`; if `d = 0` or `d >= l`, repeat from the first step.
- Return `sk = b` (which equals `bytes_le(d)`).

In Donald Knuth’s pseudocode,
```
Algorithm G (Secret Key Generation). Using a cryptographically secure random
byte generator CSPRNG(n).

G1. [Sample candidate scalar.]
    Set b <- CSPRNG(56),
    Set b[55] <- b[55] AND 0x3F,
    Set d <- int_le(b).

G2. [Reject out-of-range values.]
    If d = 0 or d >= l, go to G1;
    Return b.
```

Implementations MUST NOT apply Ed448-style bit clamping to secret keys. Deterministic hierarchical key derivation schemes MAY alternatively derive secret scalars via uniform 112-byte expansion reduced modulo $\ell$, rejecting `d = 0`.

## Public Key Derivation

Given a 56-byte little-endian secret key `sk`:
- Fail if `byte_size(sk) != 56`.
- Parse `d = int_le(sk)`; fail if `d = 0` or `d >= l`.
- Return `encode(d ⋅ G)` (a 56-byte canonical non-identity public key).

In Donald Knuth’s pseudocode,
```
Algorithm K (Public Key Derivation). Given a 56-byte array sk.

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
- Validate `byte_size(sk) = 56`, `byte_size(a) = 32`, and `d = int_le(sk)` in $[1, \ell - 1]$, and compute `pk = encode(d ⋅ G)`.
- Mask `sk` with `expand56("decaf448/schnorr/aux", a)` to obtain `t`.
- Derive nonce scalar `k = expandScalar("decaf448/schnorr/nonce", t || pk || m)`; fail if `k = 0`.
- Compute `r = encode(k ⋅ G)` and challenge `e = expandScalar("decaf448/schnorr/challenge", r || pk || m)`.
- Compute `s = (k + e ⋅ d) mod l` and `sig = r || bytes_le(s)`.
- Self-verify with `Verify(pk, m, sig)` from [BIP-Schnorr448SF]; abort if verification fails.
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

Auxiliary data `a` SHOULD be 32 bytes of fresh signing-time randomness. When randomness is unavailable, a non-repeating counter (padded with null bytes to 32 bytes) or 32 zero bytes (`0x00` repeated 32 times) MAY be used; omitting `a` in APIs that make it optional is equivalent to passing 32 zero bytes, yielding a purely deterministic signature. Implementations SHOULD securely zeroize all secret temporaries (`d`, `a`, `mask`, `t`, `k`, and `e ⋅ d`) before returning on both success and error paths.

## Alternative Signing

Alternative signing algorithms MAY produce valid [BIP-Schnorr448SF] signatures by generating `k` through other means, subject to the following security rules:
- **Unpredictable nonces**: regardless of method, `k` MUST be uniformly unpredictable to attackers; reusing a nonce across two distinct challenges reveals the secret scalar $d$.
- **No cross-scheme key reuse**: secret keys used with deterministic nonces MUST NOT be reused across different signing schemes.
- **Interactive multisignatures and threshold protocols**: deterministic nonce derivation (including `Algorithm S`) MUST NOT be used in interactive multiparty signing protocols (such as MuSig2 or FROST), which require fresh per-session randomness to prevent key extraction via Wagner/ROS or rewinding attacks.
- **Precomputed public keys**: signers MAY supply a precomputed `pk` instead of recomputing `d ⋅ G` in `S1`, provided `pk` is guaranteed to match `d` (or self-verification `S6` is retained).
- **Nonce exfiltration protection**: as in [BIP-340], a secondary device may contribute verifiable randomness into `k` to defend against compromised signers attempting to exfiltrate `sk` through covert nonce channels.

In case of any inconsistencies or ambivalence, the pseudocode description takes precedence over an informal specification.

# Usage Considerations

## Messages of Arbitrary Size

Because `t`, `r`, and `pk` have fixed 56-byte lengths and the expansion counter is a fixed 1-byte suffix, the transcript framing `prefix (112 B) || m || counter (1 B)` is unambiguous for messages `m` of arbitrary length. For large messages, applications SHOULD pre-hash `m` (for example, to a 32-byte tagged digest) so signing avoids multiple passes over large buffers; consensus scripts ([BIP-LeafScript]) always pass 32-byte signature hashes, and constrained environments may restrict `m` to 32 bytes.

## Domain Separation

Keys SHOULD be dedicated to a single protocol context. When a key is shared across contexts, applications SHOULD partition the message space as recommended in [BIP-340]: either pre-hash messages with `hash(context_tag, msg)` (yielding 32 bytes) or prefix messages with a fixed 33-byte domain identifier.

## Applications

Because Decaf448 is a prime-order group with canonical 56-byte encodings and no coordinate-parity negation, higher-level Schnorr constructions — including `n`-of-`n` multisignatures (such as [BIP-327] MuSig2 adapted to 56-byte keys), `k`-of-`n` threshold signatures (such as FROST), adaptor signatures, blind signatures, and [BIP-32]-style additive key derivation — apply directly without parity tracking or cofactor clearing.

# Test Vectors

The following vectors test boundary secret scalars (`d = 1` and `d = l - 1`) under `Algorithm K` and `Algorithm S` (all values hexadecimal; the resulting `(pk, m, sig)` tuples match [BIP-Schnorr448SF]):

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

Implementations MUST additionally test that `Algorithm K` and `Algorithm S` reject invalid secret scalars ($d = 0$, $d = \ell$, $d = \ell + 1$, $d = 2^{446}$) and invalid input byte lengths (`byte_size(sk) != 56`, `byte_size(a) != 32`), and that every generated signature passes [BIP-Schnorr448SF] `Verify`.

# Backward Compatibility

This document defines a non-consensus application-layer specification and introduces no changes to Bitcoin consensus or peer-to-peer rules. Signatures produced by this standard are valid wherever [BIP-Schnorr448SF] verification is supported (such as [BIP-LeafScript] over [BIP-P2ST]).

# Reference Implementation

A reference implementation of key derivation and hedged deterministic signing for the 32-byte digest profile, including an independent Python conformance generator and test fixtures, is available in [schnorr448]. Full arbitrary-length reference code is WIP.

# Acknowledgements

Pandora Prime Inc, Switzerland, for a sabbatical given Maxim Orlovsky to dedicate the time for this work. The specification builds on the cryptographic design of [BIP-340] and [RFC-9496].

# Copyright and License

(C) 2026 LNP/BP Labs, Institute for Distributed and Cognitive Systems, Switzerland. All rights reserved.

This BIP is licensed under the CC-BY-4.0 license.

[BIP-32]: https://github.com/bitcoin/bips/blob/master/bip-0032.mediawiki
[BIP-327]: https://github.com/bitcoin/bips/blob/master/bip-0327.mediawiki
[BIP-340]: https://github.com/bitcoin/bips/blob/master/bip-0340.mediawiki
[BIP-341]: https://github.com/bitcoin/bips/blob/master/bip-0341.mediawiki
[BIP-P2ST]: ./bip-p2st.md
[BIP-LeafScript]: ./bip-leafscript.md
[BIP-Schnorr448SF]: ./bip-schnorr448sf.md
[RFC-8032]: https://www.rfc-editor.org/rfc/rfc8032
[RFC-9496]: https://www.rfc-editor.org/rfc/rfc9496
[schnorr448]: https://github.com/BP-WG/schnorr448
