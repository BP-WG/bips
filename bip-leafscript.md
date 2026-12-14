```
BIP: ?
Layer: Consensus (soft-fork)
Title: LeafScript: P2ST script validation rules
Authors: Dr Maxim Orlovsky <orlovsky@lnp-bp.org>
Status: Draft
Type: Standards Track
Created: 2026-12-13
License: CC-BY-4.0
Requires: 340, 341, 342
```

# Abstract

This standard specifies **LeafScript**, the default script validation system for Pay-to-Script-Tree ([BIP-P2ST]) SegWit version 2 outputs. LeafScript adapts [BIP-342] Tapscript execution rules to P2ST's simplified witness layout and redefines three contiguous `OP_SUCCESSx` opcodes — `OP_SUCCESS232` (`0xE8`), `OP_SUCCESS233` (`0xE9`), and `OP_SUCCESS234` (`0xEA`) — as `OP_CHECK448SIG`, `OP_CHECK448SIGVERIFY`, and `OP_CHECK448SIGADD` to verify [BIP-Schnorr448SF] Decaf448 Schnorr signatures alongside [BIP-340] `secp256k1` signatures.

# Motivation

[BIP-P2ST] intentionally decouples SegWit version 2 output commitment and Merkle-tree verification from leaf script semantics so that scripting rules and cryptographic primitives can be reviewed and composed modularly.

Directly reusing [BIP-342] Tapscript inside [BIP-P2ST] leaves two gaps:
- P2ST removes the Taproot annex and leaf version byte, replaces `tapleaf_hash` with `scriptleaf_hash`, and unconditionally restores pre-Taproot size limits (10,000 bytes for witness scripts and 520 bytes for witness stack elements) before script decoding;
- Tapscript only defines signature verification opcodes for 256-bit `secp256k1` ([BIP-340]), providing no consensus mechanism to verify higher-security 448-bit Decaf448 Schnorr signatures ([BIP-Schnorr448SF]).

LeafScript resolves both gaps cleanly:
- aligns [BIP-342] script validation, resource limits, and signature hashing with [BIP-P2ST];
- introduces native, batch-verifiable Decaf448 signature checking (`OP_CHECK448SIG`, `OP_CHECK448SIGVERIFY`, `OP_CHECK448SIGADD`) using conflict-free `OP_SUCCESSx` slots;
- retains [BIP-340] verification for 32-byte keys and leaves clean upgrade space for future cryptographic primitives.

# Design

LeafScript applies exclusively to valid [BIP-P2ST] (SegWit version 2, 32-byte witness program) inputs after Merkle root verification succeeds. It builds directly on [BIP-342] Tapscript with the following rules:

- **Inherited Tapscript semantics**: retains [BIP-342] opcode behavior, including disabled `OP_CHECKMULTISIG` and `OP_CHECKMULTISIGVERIFY`, consensus-enforced `MINIMALIF`, `OP_CHECKLOCKTIMEVERIFY` ([BIP-65]), `OP_CHECKSEQUENCEVERIFY` ([BIP-112]), `OP_CODESEPARATOR`, and [BIP-340] signature opcodes (`OP_CHECKSIG`, `OP_CHECKSIGVERIFY`, `OP_CHECKSIGADD`).
- **P2ST witness and limit alignment**:
  - enforces a 10,000-byte maximum script size and retains the pre-Taproot 520-byte maximum stack element size (unconditionally enforced before `OP_SUCCESSx` decoding by [BIP-P2ST]), while keeping the 1,000-element stack + altstack limit;
  - omits Taproot annex and leaf version handling [^1].
- **Redefined Decaf448 signature opcodes**:
  - `OP_SUCCESS232` (`0xE8`) $\rightarrow$ `OP_CHECK448SIG`
  - `OP_SUCCESS233` (`0xE9`) $\rightarrow$ `OP_CHECK448SIGVERIFY`
  - `OP_SUCCESS234` (`0xEA`) $\rightarrow$ `OP_CHECK448SIGADD` [^2]

  These opcodes mirror [BIP-342]'s `OP_CHECKSIG*` semantics for 56-byte public keys and 112- or 113-byte signatures as specified in [BIP-Schnorr448SF], preserving batch verifiability and unknown public key types for future soft forks [^3].
- **Common signature message**: reuses [BIP-341] `SigMsg(hash_type, 1)` with `annex_present = 0` and a 37-byte extension `scriptleaf_hash || key_version || codesep_pos`, setting `key_version = 0x00` for [BIP-340] opcodes and `key_version = 0x01` for [BIP-Schnorr448SF] opcodes [^4].
- **Sigops budget**: retains [BIP-342]'s per-input execution budget (`50 + serialized_witness_size`), deducting `50` per non-empty [BIP-340] signature check and `100` per non-empty [BIP-Schnorr448SF] signature check, without altering [BIP-141] transaction weight, block weight, or the SegWit witness discount [^5].

# Rationale

[^1]: Alignment with P2ST Witness Layout and Pre-Taproot Limits.

Because [BIP-P2ST] enforces the 10,000-byte witness script limit and the 520-byte witness stack element limit *before* entering script decoding, remaining `OP_SUCCESSx` opcodes cannot bypass these limits (fixing Taproot's unbounded-element `OP_SUCCESSx` bug). Retaining the pre-Taproot 520-byte stack element limit throughout LeafScript execution avoids oversized data-push elements and preserves [BIP-342]'s hashing-opcode CPU cost bound, while comfortably fitting [BIP-340] (32-byte keys, 64/65-byte signatures) and [BIP-Schnorr448SF] (56-byte keys, 112/113-byte signatures). Removing the annex and leaf version eliminates unused validation branches and matches P2ST's commitment structure.

[^2]: Choice of Opcodes `0xE8`, `0xE9`, and `0xEA`.

Redefining `OP_SUCCESS232` (`0xE8`), `OP_SUCCESS233` (`0xE9`), and `OP_SUCCESS234` (`0xEA`) was chosen for the following reasons:
- All three are contiguous [BIP-342] `OP_SUCCESSx` instructions (`232`, `233`, `234`).
- None corresponds to a historically disabled Satoshi-era opcode (which occupy `0x7E`–`0x99`).
- They are outside the ranges occupied by the major covenant and other BIP proposals (such as `0xBB`–`0xBD` for `OP_VAULT`, `OP_CHECKCONTRACTVERIFY`, and `OP_TXHASH`, and `0xCB`–`0xCE` for `OP_INTERNALKEY`, `OP_CHECKSIGFROMSTACK`, `OP_PAIRCOMMIT`, and `OP_TEMPLATEHASH`).
- They do not conflict with existing Elements/Liquid opcode assignments either, which extend up to `0xE4`.
- They leave room (`0xEB`–`0xFE`, 20 contiguous slots) for additional signature algorithms and related cryptographic primitives.

Including `OP_CHECK448SIGADD` alongside `OP_CHECK448SIG` and `OP_CHECK448SIGVERIFY` provides compact, batch-verifiable $k$-of-$n$ threshold policies identical to [BIP-342]'s `OP_CHECKSIGADD` replacement for `OP_CHECKMULTISIG`.

[^3]: Dedicated Opcodes and Unknown Public Key Types.

Using dedicated opcodes rather than overloading `OP_CHECKSIG*` with 56-byte unknown keys makes the signature algorithm explicit at parse time, keeps disassembly and static analysis unambiguous, and cleanly separates sigops costs and future key-type namespaces. Keeping non-empty public keys of lengths other than 32 and 56 bytes as *unknown public key types* in `OP_CHECK448SIG*` preserves [BIP-342]'s soft-fork upgrade path (for example, to introduce tagged Decaf448 keys for new sighash modes). As in Tapscript, non-consensus relay policy should discourage unknown public key types by default. Each family rejects the other's assigned key length to prevent a mismatched key from silently skipping signature verification.

[^4]: Reusing `SigMsg` and `hash_TapSighash` with `scriptleaf_hash` and `key_version`.

Reusing [BIP-341]'s `SigMsg` and `hash_TapSighash` (epoch `0x00`) preserves transaction-wide sub-hash caching (`sha_prevouts`, `sha_amounts`, `sha_scriptpubkeys`, `sha_sequences`, `sha_outputs`) across P2TR and P2ST inputs and avoids unnecessary tag proliferation. Cross-output replay between P2TR and P2ST is impossible because `SigMsg` unconditionally commits to the spent `scriptPubKey` (`OP_2` vs. `OP_1`, both 35 bytes when serialized in `CTxOut`) and the extension commits to `scriptleaf_hash` (tagged `"ScriptLeaf"`) rather than `tapleaf_hash` (tagged `"TapLeaf"`). Setting `key_version = 0x01` for `OP_CHECK448SIG*` provides additional domain separation from `key_version = 0x00` [BIP-340] checks. Cache `sha_single_output` by output index for repeated `SIGHASH_SINGLE` checks within the same transaction and spent-output context.

[^5]: Sigops Budget Cost of `100` for Decaf448 and Unchanged Transaction Weight.

Decaf448 operates over a 448-bit prime field and 446-bit scalars, with a different verification cost from `secp256k1`. Charging `100` budget units (twice [BIP-342]'s `50`) approximately halves the maximum number of checks at a fixed budget while remaining strictly below a single Schnorr448 signature's serialized witness size (`113` or `114` bytes including its `CompactSize` prefix). Thus, regular single-key, threshold, and key-reusing witnesses fit the budget when each non-empty check has a separately supplied standard signature. Reusing one signature for multiple checks can exhaust the budget. Crucially, as in [BIP-342], this per-input sigops budget is solely a script-validation pass/fail bound: LeafScript sigops do not count toward the [BIP-141] block-wide 80,000 sigop limit and do not alter [BIP-141] transaction weight, block weight, or the 4:1 SegWit witness discount. Before finalizing the charge, benchmark individual, mixed, batched and failing checks on representative hardware, reporting check counts and CPU time separately.

# Specification

## Definitions

- *Fail*: abort script execution and reject the transaction input.
- *Succeed*: terminate script validation and accept the transaction input.
- *LeafScript*: the witness script `S`, initial witness stack `W`, scriptleaf hash `scriptleaf_hash` ($k_1 = \mathtt{hash}_{\text{ScriptLeaf}}(\mathtt{compactSize}(\mathtt{len}(S)) \parallel S)$), and total serialized input witness byte length `w_len` (including the witness item count and per-item `CompactSize` prefixes) produced by [BIP-P2ST] validation.
- `Verify340`: `Verify` as specified in [BIP-340].
- `Verify448`: Algorithm V of [BIP-Schnorr448SF]. Batch success alone is insufficient.

Other terms have the same meaning as in [BIP-141], [BIP-341], [BIP-342], and [BIP-P2ST].

## Opcode Assignments

LeafScript redefines three [BIP-342] `OP_SUCCESSx` opcodes:

| Byte | Decimal | BIP-342 Opcode | LeafScript Opcode | Stack Input (bottom → top) | Stack Output |
| --- | --- | --- | --- | --- | --- |
| `0xE8` | 232 | `OP_SUCCESS232` | `OP_CHECK448SIG` | `sig`, `pk` | `""` or `0x01` |
| `0xE9` | 233 | `OP_SUCCESS233` | `OP_CHECK448SIGVERIFY` | `sig`, `pk` | *(none)* |
| `0xEA` | 234 | `OP_SUCCESS234` | `OP_CHECK448SIGADD` | `sig`, `n`, `pk` | `CScriptNum(n)` or `CScriptNum(n + 1)` |

The remaining `OP_SUCCESSx` opcode numbers in LeafScript are:
`80, 98, 126–129, 131–134, 137–138, 141–142, 149–153, 187–231, 235–254`.

## Resource Limits

L1 success skips the execution limits below. The script, path and initial argument size checks in [BIP-P2ST] and the initial stack count check in L1 always apply.

- **Script size**: at most `10000` bytes (enforced by [BIP-P2ST] prior to LeafScript decoding).
- **Stack element size**: at most `520` bytes for every element in the initial stack (enforced unconditionally by [BIP-P2ST] prior to LeafScript decoding), in push opcodes (including in unexecuted branches), and on the stack or altstack after every executed opcode.
- **Stack + altstack count**: at most `1000` combined elements initially and after every executed opcode.
- **Non-push opcode count**: no separate limit (implicitly bounded by the 10,000-byte script size limit).
- **Sigops budget**: initialized to `B = 50 + w_len`; each executed `OP_CHECKSIG`, `OP_CHECKSIGVERIFY`, or `OP_CHECKSIGADD` with a non-empty signature decrements `B` by `50`; each executed `OP_CHECK448SIG`, `OP_CHECK448SIGVERIFY`, or `OP_CHECK448SIGADD` with a non-empty signature decrements `B` by `100`; if `B < 0`, validation fails immediately. LeafScript sigops do not count toward the [BIP-141] block-wide 80,000 sigop limit and do not modify [BIP-141] transaction or block weight calculations.

## Signature Message

For a valid `hash_type` in `{0x00, 0x01, 0x02, 0x03, 0x81, 0x82, 0x83}` (failing if `hash_type` is undefined or if `hash_type & 3 = 0x03` without a corresponding output), a 1-byte `key_version`, and a 4-byte little-endian `codesep_pos`, the 32-byte signature message is:

$$\operatorname{LeafSigMsg}(\text{hash\_type}, \text{key\_version}, \text{codesep\_pos}) = \mathtt{hash}_{\text{TapSighash}}\!\left(\texttt{0x00} \parallel \operatorname{SigMsg}(\text{hash\_type}, 1) \parallel \text{ext}\right)$$

where:
- `SigMsg(hash_type, 1)` is defined as in [BIP-341] with `annex_present = 0` (so `spend_type = 0x02` and `sha_annex` is never included);
- `ext = scriptleaf_hash (32) || key_version (1) || codesep_pos (4)`;
- `key_version` is `0x00` for `OP_CHECKSIG`, `OP_CHECKSIGVERIFY`, and `OP_CHECKSIGADD`, and `0x01` for `OP_CHECK448SIG`, `OP_CHECK448SIGVERIFY`, and `OP_CHECK448SIGADD`;
- `codesep_pos` is initialized to `0xFFFFFFFF` and updated to the little-endian opcode index of each executed `OP_CODESEPARATOR` (0-indexed over all decoded opcodes, counting each push opcode as 1 and including opcodes in unexecuted branches, as in [BIP-342]).

## LeafScript Validation and Signature Opcode Algorithms

Validation of a LeafScript `S` with initial stack `W`, scriptleaf hash `scriptleaf_hash`, and serialized witness length `w_len` proceeds as follows:
- Fail if `W` contains more than `1000` elements.
- Decode `S` sequentially into opcodes `O[0..m-1]`. If any opcode belongs to the remaining `OP_SUCCESSx` set, succeed immediately (even if later bytes in `S` would fail to decode). Otherwise, if any push opcode extends past the end of `S`, fail.
- Initialize sigops budget `B = 50 + w_len`, `codesep_pos = 0xFFFFFFFF`, and empty `altstack`.
- Execute `O[0..m-1]` under [BIP-342] rules (with `MINIMALIF`, disabled `OP_CHECKMULTISIG`/`OP_CHECKMULTISIGVERIFY`, push opcodes limited to `520` bytes even in unexecuted branches, `OP_CHECKSIG*` using `LeafSigMsg` with `key_version = 0x00`, and `OP_CHECK448SIG*` evaluated by Algorithm C below). After each executed opcode, fail if total elements across `W` and `altstack` exceed `1000` or any element exceeds `520` bytes.
- After execution completes, fail if any conditional block remains unclosed or if `W` does not contain exactly one element evaluating to true under `CastToBool()`. Otherwise succeed.

In Donald Knuth’s pseudocode,
```
Algorithm L (LeafScript Validation). Given script S, initial stack W,
scriptleaf_hash, serialized witness byte length w_len and transaction_context (having already
passed BIP-P2ST Merkle, 10000-byte script, and 520-byte witness element
bounds checks).

L1. [Check initial stack count, decode and check OP_SUCCESSx.]
    If len(W) > 1000, return FAIL;
    Scan S sequentially, decoding opcodes O[0], O[1], ...:
        If the decoded opcode is in {80, 98, 126..129, 131..134, 137..138,
            141..142, 149..153, 187..231, 235..254}, return SUCCESS immediately;
        If a push opcode extends beyond byte_size(S), return FAIL.
    Let m be the total number of decoded opcodes.

L2. [Initialize execution state.]
    Set B <- 50 + w_len,
    Set codesep_pos <- 0xFFFFFFFF,
    Set alt <- empty stack,
    Set i <- 0.

L3. [Execute next opcode.]
    If i = m, go to L5;
    Set op <- O[i];
    If op is a push opcode with payload > 520 bytes, return FAIL;
    If op is inside an unexecuted conditional branch:
        Handle conditional nesting and unexecuted-branch rules per BIP-342;
        Set i <- i + 1 and go to L3.
    Dispatch op:
        - If op in {OP_CHECKMULTISIG, OP_CHECKMULTISIGVERIFY}:
            return FAIL.
        - If op = OP_CODESEPARATOR:
            Set codesep_pos <- le32(i).
        - If op in {OP_CHECKSIG, OP_CHECKSIGVERIFY, OP_CHECKSIGADD}:
            Execute Algorithm C with (pk_len = 32, sig_len = 64, cost = 50,
            key_version = 0x00, Verify = Verify340);
            If Algorithm C returns FAIL, return FAIL.
        - If op in {OP_CHECK448SIG, OP_CHECK448SIGVERIFY, OP_CHECK448SIGADD}:
            Execute Algorithm C with (pk_len = 56, sig_len = 112, cost = 100,
            key_version = 0x01, Verify = Verify448);
            If Algorithm C returns FAIL, return FAIL.
        - Otherwise:
            Execute op on (W, alt) per BIP-342 rules (including MINIMALIF);
            If execution fails, return FAIL.

L4. [Enforce post-opcode resource limits.]
    If len(W) + len(alt) > 1000, return FAIL;
    For each newly introduced or changed element x in W or alt:
        If byte_size(x) > 520, return FAIL;
    Set i <- i + 1 and go to L3.

L5. [Final stack check.]
    If conditional stack is non-empty, return FAIL;
    If len(W) =/= 1 or CastToBool(W[0]) = FALSE, return FAIL;
    Return SUCCESS.
```

```
Algorithm C (Signature Opcode Evaluation). Given L's stack W and budget B by reference,
opcode op, codesep_pos, scriptleaf_hash, transaction_context, and parameters (pk_len, sig_len, cost,
key_version, Verify).

C1. [Pop stack operands.]
    If op in {OP_CHECKSIG, OP_CHECKSIGVERIFY, OP_CHECK448SIG, OP_CHECK448SIGVERIFY}:
        If len(W) < 2, return FAIL;
        Set pk <- pop(W),
        Set sig <- pop(W).
    Else (op in {OP_CHECKSIGADD, OP_CHECK448SIGADD}):
        If len(W) < 3, return FAIL;
        Set pk <- pop(W),
        Set n_bytes <- pop(W),
        Set sig <- pop(W);
        If byte_size(n_bytes) > 4, return FAIL;
        Set n <- decodeCScriptNum(n_bytes).

C2. [Reject empty and mismatched public keys.]
    If byte_size(pk) = 0, return FAIL;
    If byte_size(pk) in {32, 56} and byte_size(pk) =/= pk_len, return FAIL.

C3. [Handle empty signature.]
    If byte_size(sig) = 0:
        If op in {OP_CHECKSIGVERIFY, OP_CHECK448SIGVERIFY}, return FAIL;
        If op in {OP_CHECKSIG, OP_CHECK448SIG}, push(W, empty) and return CONTINUE;
        If op in {OP_CHECKSIGADD, OP_CHECK448SIGADD},
            push(W, encodeCScriptNum(n)) and return CONTINUE.

C4. [Charge sigops budget.]
    Set B <- B - cost;
    If B < 0, return FAIL.

C5. [Verify known public key type.]
    If byte_size(pk) = pk_len:
        If byte_size(sig) = sig_len:
            Set ht <- 0x00,
            Set raw <- sig.
        Else if byte_size(sig) = sig_len + 1:
            Set ht <- sig[sig_len],
            Set raw <- sig[0:sig_len];
            If ht = 0x00, return FAIL.
        Else:
            return FAIL.
        Compute msg <- LeafSigMsg(ht, key_version, codesep_pos);
        If LeafSigMsg fails, return FAIL;
        If Verify(pk, msg, raw) = FAIL, return FAIL.
    (Otherwise, pk is an unknown public key type; skip cryptographic check.)

C6. [Push success result.]
    If op in {OP_CHECKSIGVERIFY, OP_CHECK448SIGVERIFY}, return CONTINUE;
    If op in {OP_CHECKSIG, OP_CHECK448SIG}, push(W, 0x01) and return CONTINUE;
    If op in {OP_CHECKSIGADD, OP_CHECK448SIGADD},
        push(W, encodeCScriptNum(n + 1)) and return CONTINUE.
```

In case of any inconsistencies or ambivalence, the pseudocode description takes precedence over an informal specification.

Wallets and signers MUST check every intended payment leaf before funding, including the script language, opcodes, key lengths, canonical key encodings and algorithm for each key. Reject unassigned key types and decoded `OP_SUCCESSx` instructions even in skipped branches. Enforce the type and authorization of dynamically supplied keys in the script. Under [BIP-342], `0xE8`–`0xEA` still cause unconditional success.

# Examples

- Single-key Decaf448 script:
  ```
  <56-byte pk> OP_CHECK448SIG
  ```
- Batch-verifiable $k$-of-$n$ Decaf448 threshold script (with witness `<sig_n> ... <sig_1>`, where omitted signatures are empty vectors):
  ```
  <pk_1> OP_CHECK448SIG <pk_2> OP_CHECK448SIGADD ... <pk_n> OP_CHECK448SIGADD <k> OP_NUMEQUAL
  ```
- Hybrid `secp256k1` + Decaf448 script:
  ```
  <32-byte pk340> OP_CHECKSIGVERIFY <56-byte pk448> OP_CHECK448SIG
  ```

# Backward Compatibility

This proposal is a soft fork scoped strictly to SegWit version 2 ([BIP-P2ST]) outputs, which are unencumbered (anyone-can-spend) under prior consensus rules. It does not alter legacy scripts, SegWit version 0 scripts, or SegWit version 1 Taproot/Tapscript ([BIP-341], [BIP-342]) consensus validation, and leaves [BIP-141] transaction weight, block weight, and the SegWit witness discount completely unchanged.

# Reference Implementation

WIP (see [schnorr448] for the underlying Decaf448 Schnorr verification primitive).

# Acknowledgements

Pandora Prime Inc, Switzerland, for a sabbatical given Maxim Orlovsky to dedicate the time for this work. LeafScript builds directly on the design of [BIP-342] Tapscript and [BIP-P2ST].

# Copyright and License

(C) 2026 LNP/BP Labs, Institute for Distributed and Cognitive Systems, Switzerland. All rights reserved.

This BIP is licensed under the CC-BY-4.0 license.

[BIP-65]: https://github.com/bitcoin/bips/blob/master/bip-0065.mediawiki
[BIP-112]: https://github.com/bitcoin/bips/blob/master/bip-0112.mediawiki
[BIP-141]: https://github.com/bitcoin/bips/blob/master/bip-0141.mediawiki
[BIP-340]: https://github.com/bitcoin/bips/blob/master/bip-0340.mediawiki
[BIP-341]: https://github.com/bitcoin/bips/blob/master/bip-0341.mediawiki
[BIP-342]: https://github.com/bitcoin/bips/blob/master/bip-0342.mediawiki
[BIP-P2ST]: ./bip-p2st.md
[BIP-Schnorr448SF]: ./bip-schnorr448sf.md
[schnorr448]: https://github.com/BP-WG/schnorr448
