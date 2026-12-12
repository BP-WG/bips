```
BIP: ?
Layer: Consensus (soft-fork)
Title: Pay-to-script tree (P2ST) outputs: consensus layer
Authors: Dr Maxim Orlovsky <orlovsky@lnp-bp.org>
         Giacomo Zucco <giacomozucco@planb.network>
Status: Draft
Type: Standards Track
Created: 2026-12-11
License: CC-BY-4.0
Replaces: 360
```

# Abstract

The standard proposes a new Bitcoin transaction sciptPubkey output format named P2ST (Pay to Script Tree); its spending conditions and verification rules, in a way which allows simple and modular introduction of new Bitcoin cryptographic primitives. Unlike predecessors and alternative proposals, it optimizes onchain impact, simplifies algorithmic and implementation complexity by removing unused Taproot functionality, fixes known Taproot issues, and is made in a modular way, isolating consensus topics and deferring specific cryptographic decisions to a separate standards.

# Motivation

Concerns regarding low security of 256-bit elliptical curves has become a recent folklore. While no proofs or evidences of reduced ECC security are publicly known (at the time of writing), there is a clear market demand and an emerging consensus for enhancing the security of Bitcoin cryptography at least in part which keeps advantages of P2TR addresses and at the same time avoids public key exposure at the script output level.

Existing proposal for P2MR outputs [BIP-360] is suboptimal: 
- it does not allow trivial addition of hash-based signature due to a kept 520 limit for witness stack elements;
- it does not address known Taproot bug in unlimited witness element size if an `OP_SUCCESSx` opcode is used in a witness script, making output anyone-can-spend;
- it keeps unnecessary annex and leaf version byte, increasing algorithmic complexity of the verification and making formal verification more challenging.

Our proposal pursues the following goals:
- protect potentially sensitive public key information from ahead-of-spent unnecessary exposure in blockchain by hiding them behind hashes, but keeping other P2TR benefits;
- fix known Taproot issues and simplify (where possible) its non-utilized design complexity;
- reduce (where possible, and not at cost of security) the size of data required for an unchain spending.

# Design

This proposal defines:
- A new scriptPubkey format in transaction output using SegWit version 2, activating new set of rules for the witness verification.
- New witness structure for spending the output:
  - removing support for annex [^1];
  - restoring pre-Taproot script size limit, removing Taproot bug on the check of witness element size, and adjusting the witness element max size to fit the hash-based signatures [^2];
  - replacing control block witness element with a simple Merkle path proof;
  - getting rid of unnecessary leaf version byte [^3].

By default, the proposal assumes use of [BIP-342]-defined script validation rules, which also includes [BIP-340] Schnorr signatures and x-only Secp256k1 public keys. These rules may be optionally extended by additional opcodes, including new cryptographic primitives, defined in other or future BIP(s) [^4].

Non-consensus parts used for working with P2ST outputs (address format, BIP32 derivation etc) should be defined in a dedicated separate BIP(s) [^5].

# Rationale

[^1]: Removal of Annex.

Annex, introduced in Taproot soft fork [BIP-341] is the last optional element in witness stack participating (unlike the rest of witness stack) in signed transaction data. It never had a defined consensus role; transactions having annex are not relayed since they do not match standardness rules. At the same time annex adds unnecessary validation complexity and imposes rules on first bytes of last stack element, which does not compose easily with additional signing schemes, such as SHRINCS. Removing annex does not invalidates or disrupts any of existing wallet or other software functionality and allows to reduce complexity of validation rules and their implementation; as well as improve composability with new and future signature schemes.

[^2]: Restoring Script Size Limits.

Taproot had removed previously-existing restrictions (10000 bytes) on witness script length and a maximal witness element size (520 bytes) if witness script contains any of `OP_SUCCESSx` opcodes. The removal of restrictions never had a known use case for financial transactions, nor it can’t be used for hash-based signatures, since presence of `OP_SUCCESSx` makes the output anyone-can-spend.

The proposal restores 10000 bytes witness script limit, plus unconditionally increases the size of witness stack elements to the same limit (10000 bytes per element), since hash-based signatures and keys may significantly exceed 520 bytes, but are still under 10000 bytes in the worst-case scenario [BIP-SHRINCS].

[^3]: Removing Leaf Version.

Leaf version byte, a part of Taproot Control Block, was introduced in [BIP-341] to allow future upgrades for TapScript [BIP-342]. It have never been used for this purpose. While in Taproot it was bitwise combined with a binary flag indicating X-only output public key parity, in P2ST it will occupy a dedicated byte serving no other purpose.

The main argument against a dedicated leaf version byte is the fact that the same upgrade functionality and optionality can be achieved without it. Tapscript [BIP-342] defines a set of `OP_SUCCESSx` opcodes, which may be repurposed to indicate a future script versions and switch Bitcoin script execution modes, when needed -- saving a byte of onchain data before that time.

Removing leaf version also allows to remove unnecessary algorithmic and code complexity and logical branches, simplifying audit and formal verification.

[^4]: Deferring Script Validation Rules

We would like to make the process of a soft fork to be modular and configurable, which should avoid bike-shedding and structure the discourse in some algorithmic way. Splitting details of new cryptography and op-codes from overall output and input structure helps to achieve this goals, and makes this proposal composable with different approaches to it, no matter which one would be chosen at the end of the days.

[^5]: Deferring Non-Consensus Specs to a Dedicated BIP

Separating consensus- and non-consensus changes into independent BIPs allows to make security-crucial consensus part easy to read, review and formally verify; avoiding unnecessary clutter and bikeshedding over non-critical parameters.

# Specification

## Definitions

_Fail_: put zero to the top of the witness stack.
_Terminate_: complete script execution and apply general post-execution consensus rules as for other output types.

Other terms have the same meaning as in [BIP-141] and [BIP-341].

## ScriptPubKey estruture

The `scriptPubkey` for a P2ST output is:
```
OP_2 OP_PUSHBYTES_32 <STHash>
```
where:
- `OP_2` indicates SegWit version 2 and corresponds to byte value `0x52`;
- `<STHash>` is the 32-byte Merkle root of the tagged script tree

## Script Validation Algorithm

The following algorithm defines script validation rules, applied to a transaction input spending previous P2ST output:

- Fail and terminate if witness stack has less than 2 elements, or the size of any of its elements is greater than 10000;
- Name the top witness stack element `script` and remove it from the stack;
- Name the next top witness stack element `merkle_path` and remove it from the stack;
- Let `l` be a byte length of `merkle_path`;
- If `l` is not a multiplicative of 32; fail and terminate;
- Split `merkle_path` into 32-byte long element vector `M`;
- Let $k = \mathtt{hash}_{ScriptLeaf}(\mathtt{concat}(\mathtt{compact\_size}(script), script))$; also call it the _scriptleaf hash_.
- For m in M,
  - If $k < m$, set $k = \mathtt{hash}_{ScriptBranch}(\mathtt{concat}(k, m))$
  - Else set $k = \mathtt{hash}_{ScriptBranch}(\mathtt{concat}(m, k))$
- If $k \neq STHash$, fail and terminate;
- Execute script, according to [BIP-342]-defined script validation rules and other additional standards selected for a soft-fork activation [^4].

In Donald Knuth’s pseudocode,
```
Given a witness stack W of length n.

S1. [Bounds checks.] 
    If n < 2, return FAIL;
    For w in W, If byte_size(w) > 10000, return FAIL;

S2. [Initialization.] 
    Set S <- pop(W),
    Set MP <- pop(W),
    Set l <- byte_size(MP).

S3. [Split Merkle Path.] 
    If l % 32 =/= 0, return FAIL;
    Set M <- split(MP, 32).

S4. [Initialize first hash.]
    Set j <- 1,
    Set k[j] <- hash("ScriptLeaf", compactSize(S), S).

S5. [Compute the hashes through the Merkle Tree.] 
    While X <- pop(M),
        Set j <- j + 1,
        Set k[j] = hash("ScriptBranch", lexOrder(k[j-1], X)).

S6. [Compare root hash commitment.]
    If k[j] != STHash, return FAIL

[Process to script execution].
```

In case of any inconsistencies or ambivalence, the pseudocode description takes precedence over an informal specification.

# Backward Compatibility

This proposal is a soft fork, containing set of spending rules applied to the previously anyone-can-spend SegWit v2 outputs.

# Reference Implementation

WIP

# Acknowledgements

Pandora Prime Inc, Switzerland, for a sabbatical given Maxim Orlovsky to dedicate the time for this work.

# Copyright, License and AI policy

(C) 2026 LNP/BP Labs, Institute for Distributed and Cognitive Systems, Switzerland. All rights reserved.

The BIP is licensed under CC-BY-4.0 license.

No LLM (so-called “AI” or “SI”) assistants were used in preparing or working on this document, including proofreading. This guarantees that the statements in this document are all chosen for a purpose and not in a stochastic manner, are fully understood by an human and do not contain embedded hidden backdoors or “watermarks” introduced by an agent, an LLM or a company which had trained the model.


[BIP-141]: https://github.com/bitcoin/bips/blob/master/bip-0141.mediawiki
[BIP-340]: https://github.com/bitcoin/bips/blob/master/bip-0340.mediawiki
[BIP-341]: https://github.com/bitcoin/bips/blob/master/bip-0341.mediawiki
[BIP-342]: https://github.com/bitcoin/bips/blob/master/bip-0342.mediawiki
[BIP-360]: https://github.com/bitcoin/bips/blob/master/bip-0360.mediawiki
[BIP-SCHRINCS]: https://github.com/SHRINCS/bips/blob/7bfbd444c4dd8b3899413509b4c0fec5a5c3a1de/bip-XXXX.md#overview
