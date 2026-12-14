```
BIP: ?
Layer: Consensus (soft-fork)
Title: Golditree: bundled soft-fork activation for hardening Bitcoin security
Authors: Dr Maxim Orlovsky <orlovsky@lnp-bp.org>
Status: Draft
Type: Standards Track
Created: 2026-12-13
License: CC-BY-4.0
Requires: 8, 54
```

# Abstract

This standard specifies **Golditree**, a bundled miner-activated soft-fork (MASF) deployment that atomically activates four consensus specifications on Bitcoin: [BIP-54] (Consensus Cleanup), [BIP-P2ST] (SegWit version 2 Pay-to-Script-Tree outputs), [BIP-LeafScript] (P2ST script validation and Decaf448 signature opcodes), and [BIP-Schnorr448SF] (canonical Decaf448 Schnorr signature verification). Deployment uses [BIP-8] height-based version bits (`name = "golditree"`, `bit = 3`, `lockinontimeout = false`), locking in once at least 95% of blocks (`1,916 / 2,016`) signal within any retarget period across a 6-month signalling window (`13` retarget periods, `26,208` blocks), followed by a minimum 26,208-block (approximately 6-month) `LOCKED_IN` grace period (`minimum_activation_height = timeoutheight + 26,208`) before all rules become `ACTIVE` simultaneously.

# Motivation

Deploying a Bitcoin consensus soft fork carries high fixed overhead in review, testing, pool integration, and node upgrades. Activating closely related cryptographic upgrades and overdue consensus hardening separately multiplies coordination cost and exposes the network to intermediate half-upgraded states.

The four specifications bundled under **Golditree** — named after the **Goldi**locks prime field of Decaf448 and Pay-to-Script-**Tree** — form a cohesive, low-complexity upgrade:
- [BIP-P2ST], [BIP-LeafScript], and [BIP-Schnorr448SF] constitute a single vertical stack: SegWit version 2 Merkleized script trees that hide public keys behind hashes until spend, unconditionally restore pre-Taproot size limits (`10,000`-byte witness scripts and `520`-byte witness stack elements), remove Taproot's unused annex and leaf version byte, and add native 224-bit-class Decaf448 Schnorr verification alongside [BIP-340]. None of the three is useful on its own without the others.
- [BIP-54] (Consensus Cleanup) eliminates four long-standing base-layer vulnerabilities — timewarp and Murch–Zawy timestamp manipulation, worst-case legacy/P2SH block validation time, 64-byte Merkle-tree leaf/node ambiguity, and duplicate coinbase transactions requiring [BIP-30] beyond block `1,983,702` — with zero functional conflict against SegWit version 2.

This proposal pursues the following goals:
- activate all four consensus specifications atomically in a single deployment;
- require overwhelming miner readiness ($\ge 95\%$) within a focused 6-month signalling window that expires cleanly without mandatory-signalling chain-split risk;
- anchor all state transitions to deterministic block heights rather than manipulable block timestamps;
- guarantee at least 26,208 blocks (approximately 6 months) of post-lock-in preparation time at a fixed, predictable activation height so full nodes, wallets, exchanges, and mining pools can upgrade safely.

# Design

Golditree specifies the deployment and atomic enforcement of four consensus standards without modifying any of their individual validation rules:

- **Atomic 4-BIP consensus bundle**: binds [BIP-54], [BIP-P2ST], [BIP-LeafScript], and [BIP-Schnorr448SF] to a single deployment state machine; non-consensus companion standards ([BIP-Schnorr448Util] and [BIP-P2STAddr]) remain outside consensus scope [^1].
- **[BIP-8] height-based deployment with `lockinontimeout = false`**: aligns public-chain transitions on exact `2,016`-block difficulty-retarget boundaries and transitions cleanly to `FAILED` without a `MUST_SIGNAL` phase if lock-in is not achieved [^2].
- **95% threshold over a 6-month signalling window**: requires `threshold = 1916` signalling blocks per `2,016`-block retarget period ($\ge 95\%$) within `13` retarget periods (`26,208` blocks $\approx 182$ days) [^3].
- **Guaranteed 26,208-block (approximate 6 month) minimum `LOCKED_IN` grace period**: sets `minimum_activation_height = startheight + 52416` (`timeoutheight + 26,208`), providing `13` to `25` retarget periods ($\approx 6$ to $11.5$ months) in `LOCKED_IN` and a single deterministic activation height [^4].
- **Conflict-free `nVersion` bit `3`**: signals on version bit `3` (`0x00000008`) with top bits `001`, avoiding all prior mainnet deployments and [BIP-320] general-purpose bits [^5].
- **Mandatory `"!golditree"` `getblocktemplate` rule**: prefixes the GBT rule identifier with `'!'` per [BIP-9] because [BIP-54] constrains coinbase transaction construction [^6].

# Rationale

[^1]: [Bundling P2ST, LeafScript, Schnorr448SF, and BIP-54](#bundling-p2st-leafscript-schnorr448sf-and-bip-54).

## Bundling P2ST, LeafScript, Schnorr448SF, and BIP-54

[BIP-P2ST], [BIP-LeafScript], and [BIP-Schnorr448SF] were deliberately authored as modular specifications so each layer (output commitment and Merkle proof, script execution and opcode dispatch, elliptic-curve verification) can be audited and formally verified independently. At deployment time, however, they must activate atomically: a P2ST output requires a defined default leaf scripting language ([BIP-LeafScript]), and LeafScript's `OP_CHECK448SIG*` opcodes require [BIP-Schnorr448SF].

Pairing [BIP-54] into the same activation amortizes soft-fork deployment cost while closing four well-understood consensus defects before [BIP-30] re-activation becomes an operational concern. Because [BIP-54] governs block-level timestamps, coinbase uniqueness, 64-byte base transactions, and legacy/P2SH sigops, whereas [BIP-P2ST]/[BIP-LeafScript]/[BIP-Schnorr448SF] govern native SegWit version 2 spending, their rule sets compose cleanly with zero ambiguity. Non-consensus standards ([BIP-Schnorr448Util] for key generation/signing and [BIP-P2STAddr] for Baid64 `bc:` addresses) are excluded from the consensus bundle so wallets and signers can adopt or refine them independently.

[^2]: [Height-Based BIP-8 Boundaries without Mandatory Signalling](#height-based-bip-8-boundaries-without-mandatory-signalling).

## Height-Based BIP-8 Boundaries without Mandatory Signalling

Using [BIP-8] block heights aligned to exact multiples of `2,016` makes every state transition deterministic, determined by chain height and ancestor signalling, and immune to block timestamp variance or manipulation — directly consistent with [BIP-54]'s timewarp and Murch–Zawy timestamp hardening.

Setting `lockinontimeout = false` (a pure miner-activated soft fork with no `MUST_SIGNAL` phase) ensures that if the signalling threshold is not met, the deployment expires cleanly to `FAILED` without imposing mandatory signalling (a hazard demonstrated by forced-signalling proposals such as [BIP-110]). If an initial attempt times out, the community can diagnose objections and schedule a clean redeployment after a fallow period.

[^3]: [95% Threshold and 6-Month Signalling Window](#95-threshold-and-6-month-signalling-window).

## 95% Threshold and 6-Month Signalling Window

Requiring `1,916` of `2,016` blocks ($\lceil 0.95 \times 2016 \rceil$, i.e. $\approx 95.04\%$) matches [BIP-9]'s conservative bar for permanent consensus changes: it measures signalled mining pool readiness, preserves compatibility with existing unknown-soft-fork warning thresholds, and minimizes the chance of non-upgraded miners building invalid blocks upon activation (especially critical because [BIP-54] restricts coinbase transactions).

Sizing the signalling window to `13` retarget periods (`26,208` blocks $\approx 182$ days, exactly half of [BIP-8]'s 26-period / 1-year benchmark) strikes a pragmatic balance: it is twice as long as Taproot's 3-month Speedy Trial — giving mining pools ample time to update proprietary coinbase-generation software — without leaving a stalled deployment lingering for a full year.

[^4]: [Guaranteed 26,208-Block Minimum `LOCKED_IN` Grace Period](#guaranteed-26208-block-minimum-locked_in-grace-period).

## Guaranteed 26,208-Block Minimum `LOCKED_IN` Grace Period

Setting `minimum_activation_height = timeoutheight + 26,208` (`startheight + 52,416`, i.e., `26` retarget periods after `startheight`) achieves two properties using strictly unmodified [BIP-8]:
- Even if lock-in occurs on the final signalling period (`Period 13`, transitioning to `LOCKED_IN` at `timeoutheight`), the `LOCKED_IN` state lasts for `13` full retarget periods (`26,208` blocks $\approx 6$ months) before enforcement begins. If lock-in occurs earlier, `LOCKED_IN` lasts up to `25` retarget periods ($\approx 11.5$ months).
- Regardless of which retarget period locks in, activation occurs at a single, known block height (`minimum_activation_height`), allowing exchanges, hardware signers, wallet developers, node operators, and mining pools to coordinate a fixed upgrade deadline (and avoiding any custom `lockin_height` extension to [BIP-8]).

[^5]: [Selection of `nVersion` Bit `3`](#selection-of-nversion-bit-3).

## Selection of `nVersion` Bit `3`

On Bitcoin mainnet, `nVersion` bit `0` was used by CSV ([BIP-68]/[BIP-112]/[BIP-113]), bit `1` by SegWit ([BIP-141]), bit `2` by Taproot ([BIP-341]), and bit `4` by [BIP-91] and [BIP-110]; bits `13`–`28` are reserved for general-purpose version rolling (ASICBoost) under [BIP-320]. Bit `3` (`0x00000008`) is the next sequential clean bit within the unreserved `0`–`12` range and has never been deployed on mainnet (having appeared only in the unactivated draft [BIP-117]).

[^6]: [Mandatory `"!golditree"` Prefix in `getblocktemplate`](#mandatory-golditree-prefix-in-getblocktemplate).

## Mandatory `"!golditree"` Prefix in `getblocktemplate`

[BIP-9] allows a soft fork altering block-header or coinbase construction to prefix its `getblocktemplate` deployment identifier with `'!'` (as done for `"!bip34"` and `"!segwit"`). Because [BIP-54] enforces `coinbase.nLockTime = height - 1` and `coinbase.nSequence != 0xFFFFFFFF` (as well as difficulty-boundary timestamp constraints), advertising `"!golditree"` in `rules` and `vbavailable` prevents older GBT clients that ignore unknown unprefixed rules from constructing invalid coinbase transactions once Golditree activates. Golditree requires the prefix. An unaware client MUST refuse the template as soon as `!golditree` appears in `vbavailable` at `STARTED`.

# Specification

## Bundled Consensus Specifications

When Golditree reaches the `ACTIVE` state at block height $H_{\text{act}}$, all four consensus specifications below MUST be enforced simultaneously for every block at height $N \ge H_{\text{act}}$ (inclusive):

| Specification | Consensus Scope | Rules Enforced When `ACTIVE` |
| --- | --- | --- |
| [BIP-54] | Block & transaction | Difficulty-boundary timestamps ($N \bmod 2016 = 0$ and $N \bmod 2016 = 2015$); max `2,500` legacy/P2SH sigops per non-coinbase tx; reject transactions with witness-stripped serialized size `= 64` bytes; coinbase `nLockTime = N - 1` and `nSequence != 0xFFFFFFFF` |
| [BIP-P2ST] | SegWit v2 outputs | Native `OP_2 OP_PUSHBYTES_32 <STHash>` (`0x52 0x20 <32-byte>`) spending rules: witness length $\ge 2$, `script <= 10,000` bytes, remaining witness stack elements `<= 520` bytes unconditionally before script decoding, `merkle_path <= 2,048` bytes (`64` levels) and multiple of `32`, tagged `ScriptLeaf`/`ScriptBranch` Merkle root verification |
| [BIP-LeafScript] | P2ST leaf scripts | Default script validation for valid [BIP-P2ST] inputs: [BIP-342] Tapscript semantics without annex or leaf version, `1,000`-element stack+altstack limit, `520`-byte push limit unless L1 succeeds early, `LeafSigMsg`, per-input sigops budget `50 + w_len` (`50` per non-empty `OP_CHECKSIG*` check, `100` per non-empty `OP_CHECK448SIG*` check), and `OP_SUCCESS232`–`OP_SUCCESS234` (`0xE8`–`0xEA`) redefined as `OP_CHECK448SIG`, `OP_CHECK448SIGVERIFY`, and `OP_CHECK448SIGADD` |
| [BIP-Schnorr448SF] | Signature verification | Canonical 56-byte Decaf448 public key and 112-byte Schnorr signature verification (`Verify`) invoked by `OP_CHECK448SIG`, `OP_CHECK448SIGVERIFY`, and `OP_CHECK448SIGADD` |

Golditree adds no rules and leaves independently active rules in force while the deployment state is `DEFINED`, `STARTED`, `LOCKED_IN`, or `FAILED`. Once assigned BIP numbers, [BIP-P2ST], [BIP-LeafScript], and [BIP-Schnorr448SF] will be added to the `Requires` preamble header alongside `8` and `54`.

## Deployment Parameters

In signalling mode Golditree uses [BIP-8] with `lockinontimeout = false`. Let $W$ denote the signalling retarget window (`2016` on Mainnet, Testnet4, and Signet; `144` on Regtest). The 144-block Regtest window and `ALWAYS_ACTIVE` mode are test-chain extensions. Testnet5 is outside this deployment.

| Parameter | Mainnet | Testnet4 ([BIP-94]) | Signet ([BIP-325]) | Regtest |
| --- | --- | --- | --- | --- |
| `name` | `"golditree"` | `"golditree"` | `"golditree"` | `"golditree"` |
| GBT rule name | `"!golditree"` | `"!golditree"` | `"!golditree"` | `"!golditree"` |
| `bit` | `3` (`0x00000008`) | `3` (`0x00000008`) | `3` (`0x00000008`) | `3` (`0x00000008`) |
| Retarget window $W$ | `2,016` blocks | `2,016` blocks | `2,016` blocks | `144` blocks |
| `threshold` | `1,916` ($\ge 95\%$) | `1,512` ($75\%$) | `1,512` ($75\%$) | `108` ($75\%$) or `ALWAYS_ACTIVE` |
| `startheight` | $H_{\text{start}}$ (`TBD`, multiple of `2,016`, $\ge 2,016$) | $H_{\text{start,t4}}$ (`TBD`, multiple of `2,016`, $\ge 2,016$) | TBD | Configurable / `ALWAYS_ACTIVE` |
| `timeoutheight` | $H_{\text{start}} + 26\,208$ (`13` periods, $\approx 6$ months) | $H_{\text{start,t4}} + 26\,208$ (`13` periods) | TBD | Configurable |
| `minimum_activation_height` | $H_{\text{start}} + 52\,416$ (`timeoutheight + 26,208`) | `0` (activates `1` period after lock-in) | TBD | `0` |
| `lockinontimeout` | `false` | `false` | `false` | `false` |

Parameter selection requirements before moving this BIP from `Draft` to `Complete`:
- The provisional native v2/32 assignment conflicts with [BIP-360] and [BIP-460]. Coordinate exclusive use independently of bit `3` before scheduling. If another deployment uses v2/32, change the P2ST allocation, wallet encodings and vectors together.
- Each public chain requires one agreed future schedule. In signalling mode require a start of at least $W$, timeout at least $2W$ after start, and all three heights aligned to $W$. Only fresh test chains (Regtest or private Signet) may select `ALWAYS_ACTIVE` at creation, with `DEFINED` at genesis and `ACTIVE` from height 1.
- $H_{\text{start}}$ MUST be an exact multiple of `2,016` ($\ge 2,016$), chosen approximately one month ($\approx 2$ retarget periods) after coordinated reference software release, with no overlapping deployment on bit `3`.
- On Mainnet, `timeoutheight` MUST equal $H_{\text{start}} + 26\,208$ (`13` retarget periods) and `minimum_activation_height` MUST equal $H_{\text{start}} + 52\,416$ (`26` retarget periods), guaranteeing `13` signalling periods (`26,208` blocks) and at least `13` `LOCKED_IN` periods (`26,208` blocks, up to `25` periods on Period 1 lock-in).
- On Testnet4 ([BIP-94]), the existing 600-second timewarp rule ($T_N \ge T_{N-1} - 600$) is strictly tighter than [BIP-54]'s 7,200-second rule and remains in effect; all other [BIP-54] rules and the P2ST/LeafScript/Schnorr448SF stack activate per the Testnet4 parameters above.

## Signalling Format and State Machine

Block header `nVersion` is interpreted as a 32-bit little-endian integer. A block $b$ signals readiness for Golditree if and only if its top three bits are `001` and bit `3` is `1`:

$$(b.\texttt{nVersion} \mathbin{\&} \texttt{0xE0000000}) = \texttt{0x20000000} \quad \land \quad (b.\texttt{nVersion} \mathbin{\&} \texttt{0x00000008}) \neq 0$$

Blocks whose top three bits are not `001` are treated as non-signalling. General-purpose version-rolling bits `13`–`28` ([BIP-320]) have no effect on Golditree signalling.

In signalling mode the deployment state is constant across every retarget period of $W$ blocks (`floor(h / W)`) and depends exclusively on ancestors prior to the current retarget period (never on a block's own `nVersion`):
- The genesis block (`h = 0`) and all blocks prior to `startheight` are in state `DEFINED`.
- At `h = startheight`, the state transitions from `DEFINED` to `STARTED`.
- At each retarget boundary `h` following a `STARTED` period, count the signalling blocks in the preceding $W$ blocks (`[h - W, h - 1]`):
  - If `count >= threshold`, transition to `LOCKED_IN` (checked *before* timeout, so the final signalling period `[timeoutheight - W, timeoutheight - 1]` can lock in at `h = timeoutheight`).
  - Else if `h >= timeoutheight`, transition to `FAILED`.
  - Otherwise remain `STARTED`.
- At each retarget boundary `h` following a `LOCKED_IN` period, transition to `ACTIVE` if `h >= minimum_activation_height`, else remain `LOCKED_IN`.
- `ACTIVE` and `FAILED` are terminal states. Because `lockinontimeout = false`, [BIP-8]'s `MUST_SIGNAL` state is never entered.

In Donald Knuth’s pseudocode,

```
Algorithm A (Golditree Deployment State). Given a block B at height h and mode
(ALWAYS_ACTIVE or signalling). In signalling mode also given
retarget window W (2016 on mainnet), bit = 3, threshold (1916 on mainnet),
startheight, timeoutheight, and minimum_activation_height (all multiples
of W, with startheight >= W and, on mainnet, timeoutheight = startheight + 13 * W and
minimum_activation_height = timeoutheight + 13 * W).

A1. [Genesis and period alignment.]
    If h = 0, return DEFINED;
    If mode = ALWAYS_ACTIVE, return ACTIVE;
    If h mod W =/= 0, return State(parent(B)).

A2. [Fetch prior period state.]
    Set P <- ancestor(B, h - W),
    Set prev <- State(P);
    If prev in {ACTIVE, FAILED}, return prev.

A3. [DEFINED -> STARTED transition.]
    If prev = DEFINED:
        If h >= startheight, return STARTED;
        Return DEFINED.

A4. [STARTED -> LOCKED_IN or FAILED transition.]
    If prev = STARTED:
        Set count <- 0,
        Set X <- B;
        Repeat W times:
            Set X <- parent(X);
            If (X.nVersion AND 0xE0000000) = 0x20000000
               and (X.nVersion AND (1 << bit)) =/= 0,
                Set count <- count + 1;
        If count >= threshold, return LOCKED_IN;
        If h >= timeoutheight, return FAILED;
        Return STARTED.

A5. [LOCKED_IN -> ACTIVE transition.]
    (Here prev = LOCKED_IN.)
    If h >= minimum_activation_height, return ACTIVE;
    Return LOCKED_IN.
```

Implementations MAY cache `State` per retarget boundary indexed by `parent(B)` and MUST recompute across chain reorganizations.

## Atomic Enforcement Algorithm and Rule Interactions

For every block $B$ at height $N \ge 1$ that passes all pre-Golditree Bitcoin consensus rules:

```
Algorithm G (Golditree Block Validation). Given a candidate block B at
height N >= 1 (having already passed pre-Golditree Bitcoin consensus rules).

G1. [Check activation state.]
    If State(B) =/= ACTIVE, return ACCEPT.

G2. [Enforce BIP-54 difficulty-boundary timestamp rules.]
    If N mod 2016 = 0 and timestamp(B) < timestamp(parent(B)) - 7200,
        return FAIL;
    If N mod 2016 = 2015 and timestamp(B) < timestamp(ancestor(B, N - 2015)),
        return FAIL.

G3. [Enforce BIP-54 coinbase uniqueness rules.]
    Let CB be the coinbase transaction of B;
    If CB.nLockTime =/= N - 1, return FAIL;
    If the sole input of CB has nSequence = 0xFFFFFFFF, return FAIL.

G4. [Enforce BIP-54 transaction size and legacy sigop limits.]
    For each transaction T in B:
        If base_serialized_size(T) = 64, return FAIL;
        If T is not CB:
            Compute legacy_sigops(T) across every input's scriptSig,
                spent scriptPubKey, and P2SH redeemScript per BIP-54;
            If legacy_sigops(T) > 2500, return FAIL.

G5. [Enforce BIP-P2ST, BIP-LeafScript, and BIP-Schnorr448SF on SegWit v2 inputs.]
    For each non-coinbase transaction T in B and each input I of T:
        Let spk be the scriptPubKey of the UTXO spent by I;
        If spk matches OP_2 OP_PUSHBYTES_32 <STHash> (34 bytes):
            Validate I's original witness per BIP-P2ST, passing STHash, T,
                I's index and all spent outputs in input order;
            If BIP-P2ST fails (including its single call to BIP-LeafScript), return FAIL.

G6. [Accept block.]
    Return ACCEPT.
```

In case of any inconsistencies or ambivalence, the pseudocode description takes precedence over an informal specification, and the normative consensus details of each component specification remain governed by [BIP-54], [BIP-P2ST], [BIP-LeafScript], and [BIP-Schnorr448SF].

The following cross-specification interactions are normatively clarified:
- **Activation boundary alignment**: On the public chains, because $H_{\text{act}} \bmod 2016 = 0$, [BIP-54]'s timewarp rule ($T_N \ge T_{N-1} - 7200$) applies starting on the very first `ACTIVE` block $N = H_{\text{act}}$ (comparing against the final `LOCKED_IN` block $H_{\text{act}} - 1$), and its Murch–Zawy rule applies cleanly at $N = H_{\text{act}} + 2015$ against $T_{H_{\text{act}}}$. G2 uses 2,016-block boundaries even when $W = 144$ or `ALWAYS_ACTIVE` applies. A comparison may refer to a pre-activation ancestor.
- **No UTXO creation-height exemption for P2ST**: Mirroring [BIP-141] and [BIP-341], any `OP_2 OP_PUSHBYTES_32 <STHash>` UTXO spent in an `ACTIVE` block is validated under [BIP-P2ST] and [BIP-LeafScript] regardless of the height at which it was created.
- **Unassigned SegWit v2 lengths and P2SH wrapping**: Native SegWit v2 witness programs whose length is not `32` bytes (`2`–`31` or `33`–`40` bytes) remain subject to existing [BIP-141] rules (including rejection of false-valued programs) and are reserved for future soft forks (matching [BIP-341] for SegWit v1). [BIP-141] requires an empty native `scriptSig` or exactly the redeem-script push for P2SH-wrapped programs. Wrapped v2 programs remain unassigned and receive no P2ST protection.
- **Independent sigop accounting and unchanged weight**: [BIP-54]'s `2,500`-sigop cap counts only legacy and P2SH `scriptSig`/`scriptPubKey`/`redeemScript` sigops and never counts [BIP-LeafScript] sigops. Conversely, [BIP-LeafScript]'s `50 + w_len` per-input budget is purely a script pass/fail bound that does not count toward [BIP-54]'s `2,500`-sigop cap or [BIP-141]'s `80,000` block-wide sigop limit. Golditree makes **no changes** to [BIP-141] transaction weight, block weight, or the 4:1 SegWit witness discount.
- **64-byte base transaction ban and P2ST**: [BIP-54]'s ban on `64`-byte witness-stripped transactions applies uniformly to all transactions in an `ACTIVE` block. A standard 1-input, 1-output P2ST transaction has a base size of `94` bytes (well above `64`), whereas a pathological 1-input P2ST spend paying exclusively to a single 4-byte `scriptPubKey` (such as a 4-byte `OP_RETURN` output) serializes to `64` base bytes and is rejected under `G4`.
- **[BIP-30] retirement**: For all blocks at height $N \ge H_{\text{act}}$, [BIP-54]'s coinbase `nLockTime`/`nSequence` enforcement guarantees coinbase uniqueness without [BIP-30] UTXO-set lookups.

## GetBlockTemplate and Signalling Behavior

Following [BIP-9] and [BIP-22]:
- Servers advertise `"!golditree"` in `vbavailable` (mapped to bit `3`) while `STARTED` or `LOCKED_IN`, and in `rules` while `ACTIVE`.
- Bit `3` MUST NOT be included in `vbrequired`, as `lockinontimeout = false`.
- Miners supporting Golditree set bit `3` (with top bits `001`) during `STARTED`, and SHOULD continue signalling bit `3` during `LOCKED_IN` to expose upgrade uptake (without consensus effect).
- Unknown-upgrade warning logic follows [BIP-8]/[BIP-9] using the [BIP-320] mask `0xE0001FFF` so bits `13`–`28` do not trigger false warnings.

## Policy and Relay Recommendations (Non-Consensus)

- **Before `ACTIVE`**: Nodes SHOULD continue treating SegWit v2 spends as non-standard and reject transactions violating [BIP-54] (`64`-byte base transactions and `> 2,500` legacy sigops) from the mempool. Wallets MUST NOT generate or fund P2ST outputs before activation on the selected chain. Recheck activation after reorganizations. Wallets MUST NOT wrap P2ST in P2SH.
- **After `ACTIVE`**: Nodes SHOULD make [BIP-P2ST] outputs and [BIP-LeafScript] spends standard for relay, while continuing to discourage remaining `OP_SUCCESSx` opcodes and unknown public key types in `OP_CHECKSIG*` and `OP_CHECK448SIG*` as non-standard (matching [BIP-342]). Wallets and payment software are encouraged to pair Golditree with [BIP-P2STAddr] (`bc:` Baid64 addresses) and [BIP-Schnorr448Util] (Decaf448 key generation and hedged signing).

# State-Machine Test Vectors

All mainnet vectors below instantiate `Algorithm A` with illustrative base height `startheight = 1008000` (`500 × 2016`), `W = 2016`, `bit = 3`, `threshold = 1916`, `timeoutheight = 1034208` (`513 × 2016`), `minimum_activation_height = 1060416` (`526 × 2016`), and `lockinontimeout = false`.

1. **Early lock-in (Period 1)**:
   - Blocks `0..1007999`: `DEFINED`.
   - Period 1 (`1008000..1010015`): `STARTED`; exactly `1,916` blocks signal `0x20000008` and `100` blocks signal `0x20000000`.
   - Height `1010016` (`501 × 2016`): transitions to `LOCKED_IN` and remains `LOCKED_IN` through `1060415` (`25` retarget periods, `50,400` blocks $\approx 11.5$ months).
   - Height `1060416` (`526 × 2016`): transitions to `ACTIVE` and remains `ACTIVE` permanently.

2. **Final-period lock-in (Period 13 at `timeoutheight`)**:
   - Periods 1–12 (`1008000..1032191`): `STARTED`; each period has `<= 1,915` signalling blocks.
   - Period 13 (`1032192..1034207`): `STARTED`; exactly `1,916` blocks signal `0x20000008`.
   - Height `1034208` (`timeoutheight`): `count >= 1916` takes precedence over `h >= timeoutheight` $\rightarrow$ transitions to `LOCKED_IN` and remains `LOCKED_IN` through `1060415` (exactly `13` retarget periods, `26,208` blocks $\approx 6$ months).
   - Height `1060416` (`minimum_activation_height`): transitions to `ACTIVE`.

3. **One-short expiration (`FAILED`)**:
   - Periods 1–12 (`1008000..1032191`): `STARTED`; each period has `< 1,916` signalling blocks.
   - Period 13 (`1032192..1034207`): `STARTED`; exactly `1,915` blocks signal `0x20000008` (one short of `1,916`).
   - Height `1034208` (`timeoutheight`): transitions to `FAILED` (no `MUST_SIGNAL` phase) and remains `FAILED` permanently even if subsequent periods have `2,016 / 2,016` signalling blocks.

4. **`nVersion` bit-masking cases** (evaluated during a `STARTED` period):
   - `0x20000008` (`001` top bits, bit `3` set): **counts** as a signal.
   - `0x3FFF8008` (`001` top bits, [BIP-320] ASICBoost bits `15`–`28` set, bit `3` set): **counts** as a signal.
   - `0x20000004` (`001` top bits, bit `2` set, bit `3` clear): does **not** count.
   - `0x00000008` (`000` top bits, bit `3` set) and `0x40000008` (`010` top bits, bit `3` set): do **not** count.

5. **Testnet4 immediate activation (`minimum_activation_height = 0`, `threshold = 1512`)**:
   - With `startheight = 201600` (`100 × 2016`) and `timeoutheight = 227808` (`113 × 2016`): `1,512` signalling blocks in Period 1 (`201600..203615`) transition to `LOCKED_IN` at `203616`, remain `LOCKED_IN` for `1` retarget period (`203616..205631`), and transition to `ACTIVE` at `205632` (`201600 + 4032`).

# Backward Compatibility

Golditree is a strictly backward-compatible soft fork: every block valid under Golditree is valid under pre-Golditree Bitcoin consensus rules. Non-upgraded nodes will continue operating without modification, though they will treat SegWit version 2 outputs as anyone-can-spend and will not enforce [BIP-54]'s new restrictions; node operators are strongly encouraged to upgrade during the mainnet `26,208`-block minimum `LOCKED_IN` grace period.

Golditree introduces no changes to [BIP-141] transaction weight, block weight, or the SegWit witness discount.

# Miner Forward Compatibility

Modern Bitcoin Core releases already avoid generating block templates violating [BIP-54]'s timestamp constraints (`29.0+`), `2,500`-sigop limit (`30.0+`), and `64`-byte base transaction ban (`0.16.1+`). Mining pool operators MUST additionally ensure that their coinbase-construction software sets `nLockTime = height - 1` and `nSequence != 0xFFFFFFFF` from the first `ACTIVE` block, and that GBT consumers understand `"!golditree"` before `STARTED` (before height 1 for `ALWAYS_ACTIVE`). The mainnet `26,208`-block minimum `LOCKED_IN` period is sized specifically to give pools and ASIC firmware ample upgrade lead time.

# Reference Implementation

WIP

# Acknowledgements

Pandora Prime Inc, Switzerland, for a sabbatical given Maxim Orlovsky to dedicate time for designing the Golditree soft-fork and its components. Giacomo Zucco and Denis Roio (Jaromil) for their advice and comments on the design of Golditree.

# Copyright and License

(C) 2026 LNP/BP Labs, Institute for Distributed and Cognitive Systems, Switzerland. All rights reserved.

The BIP is licensed under the CC-BY-4.0 license.

[BIP-8]: https://github.com/bitcoin/bips/blob/master/bip-0008.mediawiki
[BIP-9]: https://github.com/bitcoin/bips/blob/master/bip-0009.mediawiki
[BIP-22]: https://github.com/bitcoin/bips/blob/master/bip-0022.mediawiki
[BIP-30]: https://github.com/bitcoin/bips/blob/master/bip-0030.mediawiki
[BIP-54]: https://github.com/bitcoin/bips/blob/master/bip-0054.md
[BIP-68]: https://github.com/bitcoin/bips/blob/master/bip-0068.mediawiki
[BIP-91]: https://github.com/bitcoin/bips/blob/master/bip-0091.mediawiki
[BIP-94]: https://github.com/bitcoin/bips/blob/master/bip-0094.mediawiki
[BIP-110]: https://github.com/bitcoin/bips/blob/master/bip-0110.mediawiki
[BIP-112]: https://github.com/bitcoin/bips/blob/master/bip-0112.mediawiki
[BIP-113]: https://github.com/bitcoin/bips/blob/master/bip-0113.mediawiki
[BIP-117]: https://github.com/bitcoin/bips/blob/master/bip-0117.mediawiki
[BIP-141]: https://github.com/bitcoin/bips/blob/master/bip-0141.mediawiki
[BIP-320]: https://github.com/bitcoin/bips/blob/master/bip-0320.mediawiki
[BIP-325]: https://github.com/bitcoin/bips/blob/master/bip-0325.mediawiki
[BIP-340]: https://github.com/bitcoin/bips/blob/master/bip-0340.mediawiki
[BIP-341]: https://github.com/bitcoin/bips/blob/master/bip-0341.mediawiki
[BIP-342]: https://github.com/bitcoin/bips/blob/master/bip-0342.mediawiki
[BIP-360]: ./bip-0360.mediawiki
[BIP-460]: ./bip-0460.mediawiki
[BIP-P2ST]: ./bip-p2st.md
[BIP-LeafScript]: ./bip-leafscript.md
[BIP-Schnorr448SF]: ./bip-schnorr448sf.md
[BIP-Schnorr448Util]: ./bip-schnorr448util.md
[BIP-P2STAddr]: ./bip-p2staddr.md
