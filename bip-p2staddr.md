```
BIP: ?
Layer: Applications
Title: Baid64 address format for P2ST and v2+ outputs
Authors: Dr Maxim Orlovsky <orlovsky@lnp-bp.org>
Status: Draft
Type: Standards Track
Created: 2026-12-13
License: CC-BY-4.0
```

# Abstract

This standard specifies a [Baid64]-based address format for Pay-to-Script-Tree ([BIP-P2ST], SegWit version 2) and future native SegWit version 2–16 outputs, replacing [BIP-350] Bech32m. Each address is a compact, valid [RFC-3986] URI combining a human-readable identifier (`bc:` on mainnet, `bc+test:`, `bc+signet:`, and `bc+regtest:` on standard test networks, or any extensible `bc+<name>:` scheme up to 16 bytes), an unpadded URI- and shell-safe Base64 encoding (`A-Z`, `a-z`, `0-9`, `_`, `~`) of the witness version, witness program, and a 32-bit HRI-keyed SHA-256 checksum, formatted in canonical hyphen-separated visual chunks (`8-7-7-7-7-7-7` for P2ST).

# Motivation

[BIP-173] (Bech32) and [BIP-350] (Bech32m) replaced Base58Check with a single-case 32-character alphabet and a 30-bit BCH checksum. While Bech32m resolved Bech32's insertion bug, its underlying design rests on assumptions that do not match real-world Bitcoin usage:

- **Voice-dictation fallacy**: Bech32 discarded mixed case to make addresses easier to read aloud over the phone or type manually, accepting a +20% length penalty over Base64. In practice, nobody dictates 62-character cryptographic addresses by voice; addresses are transmitted digitally (copy-paste, QR codes, hyperlinks, messaging) and verified *visually* on screens.
- **Illusory QR alphanumeric savings**: Bech32's restriction to single-case Base32 in pursuit of QR alphanumeric mode yields no practical QR size advantage once its +20% character-length expansion, URI prefix wrapping, and real-world payment query parameters are accounted for.
- **Unchunked walls of characters**: A 62-character unbroken lowercase string (`bc1z...`) is hostile to human visual verification. Users routinely inspect only the first and last few characters, leaving them vulnerable to address-poisoning and clipboard-hijacking attacks.
- **Redundant URI wrapping**: Bare Bech32m addresses are not valid URIs and must be wrapped in `bitcoin:` for clickable links and [BIP-21]/[BIP-321] payment requests (`bitcoin:bc1z...`, 70 characters), duplicating network and protocol prefixes.

This proposal pursues the following goals:

- shorten encoded address payloads by using an unpadded, URI- and shell-safe 64-character alphabet (6 bits per character instead of 5);
- bake mandatory hyphen-separated visual chunking into the canonical address format so humans can reliably verify every segment of an address across devices;
- make every P2ST address natively a compact [RFC-3986] URI (`bc:...`) that avoids redundant prefix wrapping and embeds cleanly in [BIP-321] payment requests without percent-encoding;
- protect the HRI, witness version, and witness program with a uniform 32-bit SHA-256 checksum that has no algebraic error-pattern weaknesses.

# Design

This proposal adapts [Baid64] ([rust-baid64]) as the native address format for [BIP-P2ST] (SegWit v2) and future SegWit v3–v16 outputs:

- **Unpadded URI- and shell-safe Base64 alphabet**: uses the 64-character alphabet `A-Z`, `a-z`, `0-9`, `_`, `~` — replacing [RFC-4648] Base64 (`+`, `/`) and `base64url` (`-`) symbols and omitting `=` padding — reducing a 32-byte witness program + version + checksum to 50 characters [^1] [^2].
- **Canonical visual chunking**: formats the encoded data into hyphen-separated chunks of 8 characters followed by 7-character chunks (`-`), dividing every 50-character P2ST body into seven chunks (`8-7-7-7-7-7-7`) [^3].
- **QR byte-mode encoding**: encodes addresses verbatim in QR byte mode without uppercase mangling, matching the QR code versions of uppercase Bech32m URIs at standard error-correction levels [^4].
- **Compact `bc:` and extensible `bc+<name>:` URI schemes**: uses `bc:` on mainnet (59 characters total), standard test-network schemes `bc+test:`, `bc+signet:`, and `bc+regtest:`, and permits any arbitrary `bc+<name>:` extension (up to 16 bytes) so every standalone address is natively a valid, future-proof [RFC-3986] URI [^5].
- **Embedded 32-bit HRI-keyed SHA-256 checksum**: appends `SHA256(SHA256(hri) || payload)[0:4]` directly to the binary payload before Base64 encoding (omitting `rust-baid64`'s optional `#mnemonic` suffix), providing uniform $2^{-32}$ error detection across all error classes [^6].
- **Versioned witness payload (SegWit v2–v16)**: encodes `version (1 byte) || program`, restricting `version` to `2..=16` (`0x02` with a 32-byte `STHash` for [BIP-P2ST], and `0x03..=0x10` with 2–40-version programs for future soft forks) while leaving v0 (Bech32) and v1 (Bech32m) unchanged [^7].

# Rationale

[^1]: [Full Base64 Alphabet Instead of Voice-Restricted Base32](#full-base64-alphabet-instead-of-voice-restricted-base32).

## Full Base64 Alphabet Instead of Voice-Restricted Base32

[BIP-173] justified restricting addresses to a 32-character single-case alphabet primarily on the grounds of reading addresses aloud over voice channels and QR alphanumeric-mode packing. In practice, nobody dictates 62-character Bitcoin addresses over the phone or by voice: addresses move over digital channels (clipboard, QR scan, NFC, chat, hyperlinks) and are checked visually by eye — most critically when comparing a desktop or mobile wallet against a hardware signer display.

Restricting the character set from 64 to 32 symbols inflated payload length by +20% (5 bits per symbol instead of 6), expanding a 32-byte witness program from 50 Base64 characters (including version byte and 4-byte checksum) to 62 Bech32m characters (70 once wrapped in `bitcoin:`). That extra length causes additional line wraps on small hardware screens while stripping away the mixed-case visual landmarks that help human eyes anchor onto character groups. Base64 encodes 6 bits per symbol with trivial bit-shift arithmetic (avoiding Base58's arbitrary-precision division) and keeps a canonical chunked mainnet P2ST URI (`bc:` + 56 chunked characters = 59 characters) 3 characters shorter than even a bare unchunked Bech32m address (`bc1z...` = 62 characters) and 11 characters shorter than a [BIP-21]/[BIP-321] Bech32m URI (`bitcoin:bc1z...` = 70 characters).

[^2]: [Base64 Character Substitution for URI, Shell, and Chunking Compatibility](#base64-character-substitution-for-uri-shell-and-chunking-compatibility).

## Base64 Character Substitution for URI, Shell, and Chunking Compatibility

Standard [RFC-4648] Section 4 Base64 (`+`, `/`, `=`) and Section 5 `base64url` (`-`, `_`, `=`) both collide with URI syntax, POSIX/Bash shells, or visual chunking:

- **`+` and `/` (standard Base64)**: both are reserved characters in [RFC-3986] (`+` is decoded as a space in `application/x-www-form-urlencoded` query strings and serves as our structured HRI extension delimiter in `bc+<name>:`; `/` is both the URI path separator and the Unix filesystem separator).
- **`-` (`base64url` index 62)**: replaced in the data alphabet and reserved exclusively as the visual chunk separator. Keeping `-` outside the alphabet guarantees unambiguous chunk boundaries and trivial delimiter stripping on decode; it also avoids the Bash/POSIX CLI hazard where an unquoted token beginning with `-` is parsed as an option flag (`-x` / `--opt`).
- **`=` (Base64 padding)**: eliminated completely (unpadded encoding, with unused trailing bits required to be zero). In [RFC-3986], `=` is a reserved `sub-delim` (the URI query `key=value` separator) that requires percent-encoding (`%3D`) or risks parser ambiguity inside query values; in Bash/POSIX shells, unquoted `=` denotes variable assignment (`VAR=val`) and conflicts with `--flag=value` CLI arguments; and for P2ST's 37-byte checksummed payload, `==` padding would inflate 50 characters (`8-7-7-7-7-7-7`) to 52, breaking even chunking while adding zero information.

[RFC-3986] Section 2.3 defines only four non-alphanumeric `unreserved` characters: `-`, `.`, `_`, and `~`. With `-` dedicated to chunking and `.` avoided because it conflicts with sentence-ending punctuation in plain-text URL auto-linkers, file extensions, hidden dotfiles, and relative path segments (`.`/`..`), `_` (index 62) and `~` (index 63) are the unique remaining pair. Every character in a Baid64 address (`A-Z`, `a-z`, `0-9`, `_`, `~`, `-`, `:`, plus `+` and optional `.` inside `bc+<name>:` HRI extensions — where `.` is always followed by `:<body>` and never appears at word boundaries) passes through URI paths, queries, and fragments without percent-encoding and is safe unquoted in Bash/POSIX shells: none triggers word splitting, globbing, quoting, redirection, or variable expansion. In particular, POSIX/Bash tilde expansion (`~`) applies only at the start of a word (or immediately after `=` or `:` in a variable assignment), whereas every valid address begins with `<hri>:` followed by a witness version byte `0x02..=0x10` whose first Base64 symbol is strictly in `A`–`E` (never `~`).

[^3]: [Mandatory Visual Chunking for Human Verification](#mandatory-visual-chunking-for-human-verification).

## Mandatory Visual Chunking for Human Verification

Long, unbroken alphanumeric strings of 40–70 pseudorandom characters cannot be reliably scanned by the human eye: working memory naturally holds small groups of roughly 4–8 symbols, and without delimiters the eye easily loses its place in the middle of the string. Consequently, users habitually verify only the first and last few characters of an address — the exact weakness exploited by vanity address-poisoning attacks and clipboard-hijacking malware that preserve prefix and suffix characters while substituting interior bytes.

As Peter Todd has emphasized in Bitcoin address-security discussions, chunking opaque identifiers with explicit separators — the same ergonomic practice universal in telephone numbers, payment card numbers, IBANs, and cryptographic fingerprints — is crucial for practical human verification. Hyphen-separated chunks allow a user to compare an entire address segment by segment across screens (including the middle chunks) and immediately spot character insertions or deletions from shifted chunk boundaries.

Embedding canonical chunking (`CHUNK_FIRST = 8`, `CHUNK_LEN = 7` from [rust-baid64]) directly in the address specification rather than leaving spacing to optional wallet UI styling guarantees that every wallet, hardware device, block explorer, and printed invoice displays identical chunk boundaries. For P2ST's 50-character Base64 string, `8 + 6 × 7 = 50` produces seven complete, even chunks (`8-7-7-7-7-7-7`) with no ragged trailing stub. Decoders still accept unchunked strings (no hyphens) so systems that strip punctuation remain interoperable.

[^4]: [QR Byte Mode vs. Bech32 Alphanumeric Mode](#qr-byte-mode-vs-bech32-alphanumeric-mode).

## QR Byte Mode vs. Bech32 Alphanumeric Mode

[BIP-173] cited QR alphanumeric mode (5.5 bits/char versus byte mode's 8 bits/char, i.e., $8 / 5.5 \approx 1.45\times$ per character) as a primary reason to forbid mixed case. In practice, Bech32 delivers no meaningful QR space saving over Baid64 in QR byte mode:

- **+20% Base32 length penalty cancels most of the per-character gain**: Base32 carries 5 payload bits per character versus Base64's 6 bits ($6 / 5 = +20\%$ more characters for the same binary payload). Combining character expansion with QR bit density yields $5.5 / 5 = 1.10$ QR bits per payload bit for Base32 alphanumeric mode versus $8 / 6 = 1.33$ for Base64 byte mode — a much smaller ratio than the headline 45% figure before URI prefixes are even included.
- **Discrete [ISO-18004] QR version steps erase the remaining gap**: as shown in the table below, at standard error-correction levels **M** (V4, 33×33) and **Q** (V5, 37×37), a canonical chunked `bc:` address in QR byte mode produces the **exact same QR code version** as an uppercase `BITCOIN:BC1Z...` URI in alphanumeric mode (and the unchunked 53-byte form matches at all four error-correction levels L, M, Q, and H).
- **Real-world payment URIs already break alphanumeric mode**: wallets that omit uppercasing encode lowercase `bitcoin:bc1z...` in byte mode (requiring V5-M, V6-Q, V8-H — larger than chunked `bc:`). More importantly, any [BIP-21]/[BIP-321] payment URI carrying query parameters (`?amount=0.25&label=Alice`) contains `?`, `=`, `&`, and mixed-case text that do not exist in QR alphanumeric mode, forcing byte mode or segment-switching overhead; in single-segment byte mode, `bc:...?amount=0.25&label=Alice` (83 bytes, V5-M) is a full QR version **smaller** than `bitcoin:bc1z...?amount=0.25&label=Alice` (94 bytes, V6-M).
- **Single canonical representation**: QR byte mode encodes Baid64 addresses verbatim without Bech32's uppercase-for-QR / lowercase-for-display duality.

Exact [ISO-18004] Table 7 QR symbol versions for a 32-byte witness program (Version $V$ has $(4V + 17) \times (4V + 17)$ modules):

| Encoding (32-byte witness program) | Length | QR Mode | EC-L | EC-M | EC-Q | EC-H |
| --- | --- | --- | --- | --- | --- | --- |
| `BC1Z...` (Bech32m bare, uppercase) | 62 | Alphanumeric | V3 (29×29) | V4 (33×33) | V4 (33×33) | V5 (37×37) |
| `BITCOIN:BC1Z...` (Bech32m URI, uppercase) | 70 | Alphanumeric | V3 (29×29) | V4 (33×33) | V5 (37×37) | V6 (41×41) |
| `bitcoin:bc1z...` (Bech32m URI, lowercase) | 70 | Byte | V4 (33×33) | V5 (37×37) | V6 (41×41) | V8 (49×49) |
| `bc:...` (Baid64 P2ST, canonical chunked) | 59 | Byte | V4 (33×33) | V4 (33×33) | V5 (37×37) | V7 (45×45) |
| `bc:...` (Baid64 P2ST, unchunked) | 53 | Byte | V3 (29×29) | V4 (33×33) | V5 (37×37) | V6 (41×41) |

[^5]: [Compact `bc:` and Extensible Structured URI Schemes](#compact-bc-and-extensible-structured-uri-schemes).

## Compact `bc:` and Extensible Structured URI Schemes

Legacy Base58 and Bech32/Bech32m addresses are bare identifiers rather than URIs, requiring an external `bitcoin:` wrapper for clickable links and payment requests (`bitcoin:bc1z...`, 70 characters). Using `bc:` as the mainnet Baid64 HRI keeps [BIP-173]'s established two-letter `bc` Bitcoin prefix while replacing its ad-hoc `1` separator with `:` — the standard [RFC-3986] URI scheme delimiter. Every standalone mainnet address (`bc:...`) is natively a compact [RFC-3986] URI that directly accepts [BIP-321] query parameters (`?amount=...&label=...&message=...`) without prefix duplication.

[RFC-3986] Section 3.1 defines URI schemes as `ALPHA *( ALPHA / DIGIT / "+" / "-" / "." )`, making `+` a standard structured-scheme delimiter (as in `svn+ssh:` or `coap+tcp:`). This specification standardizes `bc+test:`, `bc+signet:`, and `bc+regtest:` for Bitcoin's standard test networks (cleanly separating [BIP-325] Signet from Testnet, avoiding Bech32's overloaded `tb` prefix) while permitting any arbitrary non-empty extension name after `+` (`bc+<name>:`, up to Baid64's `HRI_MAX_LEN = 16` byte limit) using [RFC-3986] scheme characters. Keeping the `+` suffix open-ended ensures future test networks (such as new testnet generations or custom signets), private networks, sidechains, or Bitcoin-anchored protocol extensions can define visibly namespaced `bc+<name>:` schemes without revising the address format or encoder/decoder grammar. Every HRI is cryptographically bound into the 32-bit checksum so swapping prefixes across networks or extensions always fails validation, while wallets enforce an explicit expected-HRI match for their active context. Following [RFC-3986] Section 3.1 and [BIP-321], schemes are encoded in canonical lowercase and matched case-insensitively on decode (while the Base64 body remains strictly case-sensitive).

[^6]: [32-Bit HRI-Keyed SHA-256 Embedded Checksum](#32-bit-hri-keyed-sha-256-embedded-checksum).

## 32-Bit HRI-Keyed SHA-256 Embedded Checksum

Computing the 4-byte checksum as `SHA256(SHA256(hri) || payload)[0:4]` reuses Bitcoin's existing SHA-256 primitive, binds the canonical lowercase HRI to the payload, and achieves a uniform $2^{-32}$ ($\approx 2.33 \times 10^{-10}$, stronger than Bech32m's $2^{-30}$) undetected-error probability across *all* error classes — substitutions, transpositions, insertions, deletions, and truncations — without algebraic edge cases such as Bech32's `'q'`-insertion vulnerability.

This specification uses the embedded 32-bit checksum (`sha[0:4]`, matching [rust-baid64] `v0.5.0+`) and omits `rust-baid64`'s optional `#word-word-word` mnemonic fragment so the BIP remains completely self-contained without depending on an external non-BIP wordlist.

[^7]: [Versioned Witness Payload and Scope](#versioned-witness-payload-and-scope).

## Versioned Witness Payload and Scope

Prefixing the 32-byte `STHash` with a 1-byte witness version (`0x02` for [BIP-P2ST]) allows future SegWit versions (`0x03`–`0x10`, with 2-to-40-byte witness programs per [BIP-141]) to adopt the same `bc:` Baid64 address standard without ambiguity or HRI proliferation, while yielding an exact 50-character (`8-7-7-7-7-7-7`) encoding for P2ST. Witness versions `0` and `1` are explicitly disallowed so that legacy SegWit v0 ([BIP-173] Bech32) and Taproot v1 ([BIP-350] Bech32m) retain a single canonical address format without ecosystem fragmentation.

# Specification

## Alphabet and Parameters

Baid64 uses an unpadded 64-character URL-safe Base64 alphabet (`ALPHABET`), indexed `0` through `63`:

| | +0 | +1 | +2 | +3 | +4 | +5 | +6 | +7 |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| **0** | `A` | `B` | `C` | `D` | `E` | `F` | `G` | `H` |
| **8** | `I` | `J` | `K` | `L` | `M` | `N` | `O` | `P` |
| **16** | `Q` | `R` | `S` | `T` | `U` | `V` | `W` | `X` |
| **24** | `Y` | `Z` | `a` | `b` | `c` | `d` | `e` | `f` |
| **32** | `g` | `h` | `i` | `j` | `k` | `l` | `m` | `n` |
| **40** | `o` | `p` | `q` | `r` | `s` | `t` | `u` | `v` |
| **48** | `w` | `x` | `y` | `z` | `0` | `1` | `2` | `3` |
| **56** | `4` | `5` | `6` | `7` | `8` | `9` | `_` | `~` |

Encoding parameters:

- **Chunking**: `CHUNK_FIRST = 8`, `CHUNK_LEN = 7`, separator `'-'` (`0x2D`, not in `ALPHABET`).
- **Padding**: none (`'='` is forbidden). Trailing unused bits in the final Base64 character MUST be `0`.
- **Checksum**: 4 bytes appended to the binary payload before Base64 encoding (`SHA256(SHA256(ascii(hri)) || payload)[0:4]`).
- **Human-Readable Identifiers (HRIs)**: every canonical HRI is either `"bc"` (mainnet) or `"bc+" || ext` with total length `4..=16` ASCII bytes (matching Baid64's `HRI_MAX_LEN = 16`), where `ext` is any arbitrary non-empty extension name of 1–13 characters starting with a lowercase ASCII letter or digit (`a-z`, `0-9`) followed by zero or more lowercase [RFC-3986] scheme characters (`a-z`, `0-9`, `+`, `-`, `.`). Standard Bitcoin network HRIs are:

| Network / Context | Canonical HRI | Prefix |
| --- | --- | --- |
| Mainnet | `bc` | `bc:` |
| Testnet (Testnet3 / Testnet4) | `bc+test` | `bc+test:` |
| Signet ([BIP-325]) | `bc+signet` | `bc+signet:` |
| Regtest | `bc+regtest` | `bc+regtest:` |
| Future / custom extensions | `bc+<name>` | `bc+<name>:` |

Encoders and decoders MUST support any syntactically valid `bc+<name>` HRI conforming to the grammar below; wallets MUST verify that the decoded HRI matches the active network or expected extension context and reject mismatched or unrecognized HRIs before constructing an output.

- **Payload and Lengths**:
  - `payload = [v] || prog`, where `v` is a 1-byte witness version in `2..=16` (`0x02..=0x10`) and `prog` is the witness program.
  - For `v = 2` ([BIP-P2ST]), `prog` MUST be exactly 32 bytes (`<STHash>`), giving a 33-byte payload, 37-byte checksummed data, 50 raw Base64 characters, 56-character chunked body (`8-7-7-7-7-7-7`), and 59-character mainnet address. Notice that every `v = 2` address begins with `<hri>:A` followed by a character in `g..v`.
  - For `v in 3..=16`, `prog` MUST be between 2 and 40 bytes inclusive ([BIP-141]), giving 7–45 checksummed bytes and 10–60 raw Base64 characters.
  - The corresponding `scriptPubKey` is `[0x50 + v, byte_size(prog)] || prog` (for P2ST: `0x52 0x20 <STHash>`, i.e., `OP_2 OP_PUSHBYTES_32 <STHash>`).

## Grammar

In [RFC-5234] ABNF (using Core Rules `ALPHA` and `DIGIT`; quoted strings and `ALPHA` are case-insensitive, matching `hri`, whereas `b64char` is strictly case-sensitive):

```abnf
p2st-addr   = hri ":" body
hri         = "bc" [ "+" hri-ext ]
hri-ext     = ( ALPHA / DIGIT ) *12( ALPHA / DIGIT / "+" / "-" / "." )
              ; total hri length is 2 ("bc") or 4..16 bytes (HRI_MAX_LEN = 16)
body        = chunked / unchunked
chunked     = 8b64char *( "-" 7b64char ) "-" 1*7b64char
              ; for P2ST (v2, 32-byte STHash): 8b64char 6( "-" 7b64char )
unchunked   = 10*60b64char
              ; for P2ST (v2, 32-byte STHash): 50b64char
b64char     = %x41-5A / %x61-7A / %x30-39 / "_" / "~"
```

Encoders MUST always produce the lowercase `hri` and the `chunked` form of `body`. Decoders MUST accept `hri` case-insensitively and MUST accept both `chunked` and `unchunked` forms of `body`.

## Encoding

Given a valid canonical lowercase HRI `hri` (`"bc"` or `"bc+<name>"` up to 16 ASCII bytes), a witness version `v` in `2..=16`, and a witness program `prog` (exactly 32 bytes when `v = 2`, otherwise 2–40 bytes):

- Concatenate `payload = [v] || prog`.
- Compute `key = SHA256(ascii(hri))` and `ck = SHA256(key || payload)[0:4]`, and set `data = payload || ck`.
- Encode `data` using big-endian 6-bit Base64 grouping over `ALPHABET` without `=` padding (zero-filling any unused low bits of the final 6-bit group).
- Chunk the resulting string `raw` into its first 8 characters followed by 7-character chunks separated by `'-'`.
- Prepend `hri || ":"` and return the resulting address string.

In Donald Knuth’s pseudocode,
```
Algorithm E (Baid64 Address Encoding). Given canonical lowercase HRI string hri,
integer witness version v, and witness program byte array prog.

E1. [Validate inputs.]
    If hri does not match regex /^bc(\+[a-z0-9][a-z0-9+.-]{0,12})?$/,
        return FAIL;
    If v < 2 or v > 16, return FAIL;
    Set n <- byte_size(prog);
    If n < 2 or n > 40, return FAIL;
    If v = 2 and n =/= 32, return FAIL.

E2. [Assemble payload and compute 32-bit HRI-keyed checksum.]
    Set payload <- [v] || prog,
    Set key <- SHA256(ascii(hri)),
    Set ck <- SHA256(key || payload)[0:4],
    Set data <- payload || ck,
    Set L <- byte_size(data).

E3. [Encode unpadded Baid64.]
    Set raw <- empty string, i <- 0;
    While i + 3 <= L:
        Set (b0, b1, b2) <- (data[i], data[i+1], data[i+2]),
        Append ALPHABET[b0 >> 2],
               ALPHABET[((b0 AND 0x03) << 4) OR (b1 >> 4)],
               ALPHABET[((b1 AND 0x0F) << 2) OR (b2 >> 6)],
               ALPHABET[b2 AND 0x3F] to raw,
        Set i <- i + 3.
    If L - i = 1:
        Set b0 <- data[i],
        Append ALPHABET[b0 >> 2],
               ALPHABET[(b0 AND 0x03) << 4] to raw.
    Else if L - i = 2:
        Set (b0, b1) <- (data[i], data[i+1]),
        Append ALPHABET[b0 >> 2],
               ALPHABET[((b0 AND 0x03) << 4) OR (b1 >> 4)],
               ALPHABET[(b1 AND 0x0F) << 2] to raw.

E4. [Apply canonical chunking (8, then 7).]
    Set m <- char_len(raw),
    Set body <- raw[0:8], pos <- 8;
    While pos < m:
        Set end <- min(pos + 7, m),
        Set body <- body || "-" || raw[pos:end],
        Set pos <- end.

E5. [Prepend HRI scheme.]
    Return hri || ":" || body.
```

## Decoding

Given a candidate address string `addr`:

- Fail if any character lies outside printable non-whitespace US-ASCII (`0x21..0x7E`) or if `':'` does not appear exactly once.
- Split at `':'` into `(hri_raw, body)`, convert ASCII uppercase letters in `hri_raw` to lowercase to obtain `hri`, and fail unless `hri` is `"bc"` or `"bc+"` followed by 1–13 lowercase [RFC-3986] scheme characters starting with an ASCII letter or digit (total length $\le 16$).
- If `'-'` appears in `body`, verify exact canonical chunking (first chunk 8 characters, all interior chunks 7 characters, last chunk 1–7 characters) and remove all `'-'`; otherwise keep `body` verbatim as `raw`.
- Decode `raw` canonically under unpadded `ALPHABET` (failing on invalid length `m < 10`, `m > 60`, or `m mod 4 = 1`, any character outside `ALPHABET`, or non-zero trailing padding bits).
- Split the decoded `data` into `payload` and the trailing 4-byte checksum `ck`; fail if `ck != SHA256(SHA256(ascii(hri)) || payload)[0:4]`.
- Extract `v = payload[0]` and `prog = payload[1:]`; fail if `v` is outside `2..=16`, `byte_size(prog)` is outside `2..=40`, or `v = 2` with `byte_size(prog) != 32`.
- Return `(hri, v, prog, [0x50 + v, byte_size(prog)] || prog)`.

In Donald Knuth’s pseudocode,
```
Algorithm D (Baid64 Address Decoding). Given string addr.

D1. [Split and validate HRI.]
    If any character of addr is outside US-ASCII 0x21..0x7E, return FAIL;
    If ":" does not occur exactly once in addr, return FAIL;
    Split addr at ":" into (hri_raw, body);
    Set hri <- ascii_lowercase(hri_raw);
    If hri does not match regex /^bc(\+[a-z0-9][a-z0-9+.-]{0,12})?$/,
        return FAIL.

D2. [Validate chunking and strip hyphens.]
    If "-" does not occur in body:
        Set raw <- body.
    Else:
        Split body on "-" into k substrings C[0], C[1], ..., C[k - 1];
        If k < 2 or char_len(C[0]) =/= 8, return FAIL;
        For j <- 1, ..., k - 2:
            If char_len(C[j]) =/= 7, return FAIL;
        If char_len(C[k - 1]) < 1 or char_len(C[k - 1]) > 7, return FAIL;
        Set raw <- C[0] || C[1] || ... || C[k - 1].

D3. [Decode canonical unpadded Baid64.]
    Set m <- char_len(raw);
    If m < 10 or m > 60 or m mod 4 = 1, return FAIL;
    For i <- 0, ..., m - 1:
        If raw[i] not in ALPHABET, return FAIL;
        Set u[i] <- index of raw[i] in ALPHABET.
    Set data <- empty byte array, i <- 0;
    While i + 4 <= m:
        Append (u[i] << 2) OR (u[i+1] >> 4),
               ((u[i+1] AND 0x0F) << 4) OR (u[i+2] >> 2),
               ((u[i+2] AND 0x03) << 6) OR u[i+3] to data,
        Set i <- i + 4.
    If m - i = 2:
        If (u[i+1] AND 0x0F) =/= 0, return FAIL;
        Append (u[i] << 2) OR (u[i+1] >> 4) to data.
    Else if m - i = 3:
        If (u[i+2] AND 0x03) =/= 0, return FAIL;
        Append (u[i] << 2) OR (u[i+1] >> 4),
               ((u[i+1] AND 0x0F) << 4) OR (u[i+2] >> 2) to data.

D4. [Verify byte length and 32-bit HRI-keyed checksum.]
    Set L <- byte_size(data);
    If L < 7 or L > 45, return FAIL;
    Set payload <- data[0 : L - 4],
    Set ck <- data[L - 4 : L],
    Set key <- SHA256(ascii(hri)),
    Set expected <- SHA256(key || payload)[0:4];
    If ck =/= expected, return FAIL.

D5. [Validate witness version and program, construct scriptPubKey.]
    Set v <- payload[0],
    Set prog <- payload[1 : L - 4],
    Set n <- byte_size(prog);
    If v < 2 or v > 16, return FAIL;
    If n < 2 or n > 40, return FAIL;
    If v = 2 and n =/= 32, return FAIL;
    Set scriptPubKey <- [0x50 + v, n] || prog;
    Return (hri, v, prog, scriptPubKey).
```

Wallets MUST additionally verify that the returned `hri` matches the active Bitcoin network or expected extension context before constructing an output.

In case of any inconsistencies or ambivalence, the pseudocode description takes precedence over an informal specification.

## URI and QR Code Usage

- **Direct payment URI**: Every valid mainnet P2ST address is directly a valid [RFC-3986] URI. Payment query parameters per [BIP-321] append directly without wrapping in `bitcoin:`:
  ```
  bc:Ak7IPFu_-z9bU_83-XQd~94h-~hNNa6e-DPSOKZK-A5SA_Rp-Gf9CrpA?amount=0.25&label=Alice
  ```
  Graphical wallets implementing this BIP SHOULD register as operating-system URI handlers for the `bc:` scheme alongside `bitcoin:`. When parsing a payment URI, wallets MUST separate the optional `?query` component per [BIP-321] before passing `<hri>:<body>` to `Algorithm D`, and MUST reject unexpected `#fragment` suffixes on bare addresses.
- **Multi-format [BIP-321] fallback URI**: Recipients offering a legacy or Bech32m fallback inside a [BIP-321] `bitcoin:` URI for older senders MAY include a P2ST address in a `p2st` query parameter (e.g., `bitcoin:<fallback>?p2st=bc:Ak7IPFu_-...`) or omit the fallback (`bitcoin:?p2st=bc:Ak7IPFu_-...`). Because `:` and all Baid64 characters (plus `-`) are permitted unescaped in [RFC-3986] `query` components, no percent-encoding is required.
- **QR codes (byte mode and case preservation)**: Because `body` is case-sensitive Base64, QR encoders MUST encode Baid64 addresses in QR **byte mode** preserving exact case and MUST NOT uppercase `body` (uppercasing `body` corrupts the address and fails checksum validation).

# Test Vectors

## Valid Addresses

All addresses below MUST decode via `Algorithm D` to the listed `scriptPubKey` (hexadecimal), and re-encoding `(hri, v, prog)` via `Algorithm E` MUST reproduce the canonical chunked address:

1. Mainnet P2ST, all-zero `STHash`:
   - Address: `bc:AgAAAAAA-AAAAAAA-AAAAAAA-AAAAAAA-AAAAAAA-AAAAAAA-AASXnfQ`
   - `scriptPubKey`: `52200000000000000000000000000000000000000000000000000000000000000000`

2. Mainnet P2ST, all-`0xFF` `STHash` (exercises `~`):
   - Address: `bc:Av~~~~~~-~~~~~~~-~~~~~~~-~~~~~~~-~~~~~~~-~~~~~~~-~naDLcw`
   - `scriptPubKey`: `5220ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff`

3. Mainnet P2ST, single-leaf Decaf448 script `<G> OP_CHECK448SIG` (`38 6666...3333 e8`, exercises both `_` and `~`):
   - Address: `bc:Ak7IPFu_-z9bU_83-XQd~94h-~hNNa6e-DPSOKZK-A5SA_Rp-Gf9CrpA`
   - `scriptPubKey`: `52204ec83c5bbecfd6d4fbcdd741dffde21fe134d6ba7833d238a64a039480f91a46`

4. Mainnet P2ST, single-leaf BIP-340 script `<G_x> OP_CHECKSIG` (`20 79be667e...16f81798 ac`):
   - Address: `bc:AlZQPO01-uY0G7RO-DHf0mWX-eWmvHLX-vdTQvHz-iMRSdQ6-RslUA4A`
   - `scriptPubKey`: `522056503ced35b98d06ed13831dfd265977969af1cb5ef75342f1f388c452750e91`

5. Testnet P2ST, sequential `STHash` (`0x00..0x1F`):
   - Address: `bc+test:AgABAgME-BQYHCAk-KCwwNDg-8QERITF-BUWFxgZ-GhscHR4-fCRZVbw`
   - `scriptPubKey`: `5220000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f`

6. Signet P2ST, sequential `STHash` (`0x00..0x1F`, distinct checksum from Testnet):
   - Address: `bc+signet:AgABAgME-BQYHCAk-KCwwNDg-8QERITF-BUWFxgZ-GhscHR4-fu9VFHg`
   - `scriptPubKey`: `5220000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f`

7. Regtest P2ST, sequential `STHash` (`0x00..0x1F`, distinct checksum from Testnet and Signet):
   - Address: `bc+regtest:AgABAgME-BQYHCAk-KCwwNDg-8QERITF-BUWFxgZ-GhscHR4-fJ1raQQ`
   - `scriptPubKey`: `5220000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f`

8. Custom extension P2ST, maximum 16-byte HRI (`bc+l2+custom-1.0`, exercising arbitrary `+` extension, `-`, `.`, digits, and `HRI_MAX_LEN = 16`, distinct checksum from vectors 5–7):
   - Address: `bc+l2+custom-1.0:AgABAgME-BQYHCAk-KCwwNDg-8QERITF-BUWFxgZ-GhscHR4-fvcEoXg`
   - `scriptPubKey`: `5220000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f`

9. Mainnet future SegWit v3, minimum 2-byte program (`751e`):
   - Address: `bc:A3UeCskJ-Zw`
   - `scriptPubKey`: `5302751e`

10. Mainnet future SegWit v16, maximum 40-byte program:
    - Address: `bc:EHUedugZ-kZbUVJQ-cRdGzoy-PxQzvWd-R526BmR-ltRUlBx-F0bOjI~-FDO9YYQ-GCV`
    - `scriptPubKey`: `6028751e76e8199196d454941c45d1b3a323f1433bd6751e76e8199196d454941c45d1b3a323f1433bd6`

11. Accepted non-canonical decoder inputs (encoders MUST emit the canonical lowercase, chunked forms):
    - Unchunked body (decodes to vector 3): `bc:Ak7IPFu_z9bU_83XQd~94h~hNNa6eDPSOKZKA5SA_RpGf9CrpA`
    - Uppercase HRI scheme (decodes to vector 3): `BC:Ak7IPFu_-z9bU_83-XQd~94h-~hNNa6e-DPSOKZK-A5SA_Rp-Gf9CrpA`
    - Mixed-case extension HRI (decodes to vector 5 with `hri = "bc+test"`): `Bc+Test:AgABAgME-BQYHCAk-KCwwNDg-8QERITF-BUWFxgZ-GhscHR4-fCRZVbw`

## Invalid Addresses

All strings below MUST be rejected (`FAIL`) by `Algorithm D`:

- `AgAAAAAA-AAAAAAA-AAAAAAA-AAAAAAA-AAAAAAA-AAAAAAA-AASXnfQ`: missing HRI prefix
- `bitcoin:AgAAAAAA-AAAAAAA-AAAAAAA-AAAAAAA-AAAAAAA-AAAAAAA-AHUtGUg`: unrecognized HRI prefix (`bitcoin`)
- `bctest:AgAAAAAA-AAAAAAA-AAAAAAA-AAAAAAA-AAAAAAA-AAAAAAA-AQUECTQ`: missing `'+'` delimiter after `bc`
- `bc+:AgAAAAAA-AAAAAAA-AAAAAAA-AAAAAAA-AAAAAAA-AAAAAAA-ALjSVFw`: empty HRI extension name after `'+'`
- `bc++test:AgAAAAAA-AAAAAAA-AAAAAAA-AAAAAAA-AAAAAAA-AAAAAAA-A6yBLEA`: HRI extension starts with non-alphanumeric `'+'`
- `bc+custom_net:AgAAAAAA-AAAAAAA-AAAAAAA-AAAAAAA-AAAAAAA-AAAAAAA-AvastgQ`: non-RFC-3986 character `'_'` in HRI extension
- `bc+12345678901234:AgAAAAAA-AAAAAAA-AAAAAAA-AAAAAAA-AAAAAAA-AAAAAAA-Aaj0moQ`: HRI exceeds `HRI_MAX_LEN = 16` (17 bytes)
- `bc:AgABAgME-BQYHCAk-KCwwNDg-8QERITF-BUWFxgZ-GhscHR4-fCRZVbw`: HRI swapped from `bc+test` (checksum mismatch)
- `bc:bc:AgAAAAAA-AAAAAAA-AAAAAAA-AAAAAAA-AAAAAAA-AAAAAAA-AASXnfQ`: duplicate HRI prefix
- `bc:AgAAAAAA-AAAAAAA-AAAAAAA-AAAAAAA-AAAAAAA-AAAAAAA-AASXnAQ`: corrupted checksum character
- `bc:AgAAAAAA-AAAAAAA-AAAAAAA-AAAAAAA-AAAAAAA-AAAAAAA-AASXnfQ#alpha-bravo-charlie`: unexpected `#fragment` / mnemonic suffix
- `bc:AgAAAAAA-AAAAAAA-AAAAAAA-AAAAAAA-AAAAAAA-AAAAAAA-AASXnfR`: non-zero trailing Base64 padding bits (`'R'` vs `'Q'`)
- `bc:AgAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAASXnfQ==`: forbidden Base64 `'='` padding
- `bc:Ak7IPFu+-z9bU_83-XQd~94h-~hNNa6e-DPSOKZK-A5SA_Rp-Gf9CrpA`: standard Base64 `'+'` instead of `'_'`
- `bc:Ak7IPFu_-z9bU_83-XQd/94h-~hNNa6e-DPSOKZK-A5SA_Rp-Gf9CrpA`: standard Base64 `'/'` instead of `'~'`
- `BC:AK7IPFU_-Z9BU_83-XQD~94H-~HNNA6E-DPSOKZK-A5SA_RP-GF9CRPA`: uppercased Base64 body
- `bc:Ak7IPFu_-z9bU_83X-Qd~94h~h-NNa6eDPS-OKZKA5SA-_RpGf9Cr-pA`: non-canonical chunk sizes (8-char chunks)
- `bc:AgAAAAAA--AAAAAAA-AAAAAAA-AAAAAAA-AAAAAAA-AAAAAAA-AASXnfQ`: consecutive hyphens
- `bc:AAAAAAAA-AAAAAAA-AAAAAAA-AAAAAAB-gRBdQ`: disallowed witness version 0
- `bc:AQAAAAAA-AAAAAAA-AAAAAAA-AAAAAAA-AAAAAAA-AAAAAAA-AUVpzdQ`: disallowed witness version 1
- `bc:EQAAAAAA-AAAAAAA-AAAAAAA-AAAAAAA-AAAAAAA-AAAAAAA-AD0Ce8A`: out-of-range witness version 17
- `bc:AgAAAAAA-AAAAAAA-AAAAAAA-AAAAAAU-EMgeQ`: invalid 20-byte program length for witness version 2
- `bc:A3W0XcXW`: program too short (1 byte for witness version 3)
- `bc:AwAAAAAA-AAAAAAA-AAAAAAA-AAAAAAA-AAAAAAA-AAAAAAA-AAAAAAA-AAAAAA0-bZJOg`: program too long (41 bytes for witness version 3)

# Backward Compatibility

This proposal is an application-layer specification and introduces no changes to Bitcoin consensus rules, [BIP-141] transaction or block weight, legacy Base58Check addresses, SegWit v0 [BIP-173] Bech32 addresses, or SegWit v1 [BIP-350] Bech32m addresses.

Wallets supporting [BIP-P2ST] MUST use this Baid64 format for SegWit version 2 outputs rather than Bech32m (`bc1z...`). Legacy wallets that do not yet recognize Baid64 addresses will safely reject them as invalid instead of misinterpreting them or burning funds, and recipients may optionally provide a legacy fallback via [BIP-321] query parameters during migration.

# Reference Implementation

The core Baid64 encoding primitive (alphabet, unpadded Base64, 32-bit HRI-keyed SHA-256 checksum, and `8-7-...` chunking) is implemented in [rust-baid64] (`v0.5.0+`). Full P2ST address reference implementation is WIP.

# Acknowledgements

Pandora Prime Inc, Switzerland, for sponsoring the work. Thanks to Peter Todd for articulating the importance of visual address chunking for human verification. The specification builds on [rust-baid64], [BIP-173], [BIP-321], [BIP-350], and [BIP-P2ST].

# Copyright and License

(C) 2026 LNP/BP Labs, Institute for Distributed and Cognitive Systems, Switzerland. All rights reserved.

This BIP is licensed under the CC-BY-4.0 license.

[Baid64]: https://github.com/UBIDECO/rust-baid64
[rust-baid64]: https://github.com/UBIDECO/rust-baid64
[BIP-21]: https://github.com/bitcoin/bips/blob/master/bip-0021.mediawiki
[BIP-141]: https://github.com/bitcoin/bips/blob/master/bip-0141.mediawiki
[BIP-173]: https://github.com/bitcoin/bips/blob/master/bip-0173.mediawiki
[BIP-321]: https://github.com/bitcoin/bips/blob/master/bip-0321.mediawiki
[BIP-325]: https://github.com/bitcoin/bips/blob/master/bip-0325.mediawiki
[BIP-350]: https://github.com/bitcoin/bips/blob/master/bip-0350.mediawiki
[BIP-P2ST]: ./bip-p2st.md
[ISO-18004]: https://www.iso.org/standard/62021.html
[RFC-3986]: https://www.rfc-editor.org/rfc/rfc3986
[RFC-4648]: https://www.rfc-editor.org/rfc/rfc4648
[RFC-5234]: https://www.rfc-editor.org/rfc/rfc5234
