# `zz` Wire Format Specification (`v0.2` Magic / `zz v0.1.0`)

This document specifies the two binary container formats produced and consumed by `zz`:

1. **Framed Stream Format (`ZFRM\x00\x02`)** — produced by `zz.Compress`, `zz.NewWriter`, and `zz s`; consumed by `zz.Decompress`, `zz.NewReader`, and `zz d`.
2. **Multi-File Archive Format (`ZARC\x00\x02`)** — produced by `zz.PackFiles`, `zz.PackDir`, and `zz c`; consumed by `zz.ListArchive`, `zz.UnpackFiles`, `zz.UnpackBytes`, `zz.UnpackDir`, `zz.OpenArchive`, and `zz x` / `zz l` / `zz t`.

Both formats are strictly **architecture-independent**: any compliant encoder produces bit-identical output across little-endian and big-endian CPUs, 32-bit and 64-bit word sizes, pure-Go vs. SIMD builds, and arbitrary worker goroutine counts.

---

## 1. Primitive Encodings & Checksums

- **Fixed-width integers (`uint16`, `uint32`, `uint64`):** Little-endian two's complement.
- **Unsigned variable-length integers (`uvarint`):** Standard unsigned LEB128 encoding (`encoding/binary.PutUvarint`, 1 to 10 bytes, 7 payload bits per byte, MSB `0x80` continuation bit). Any `uvarint` exceeding 64 bits MUST be rejected with `ErrCorrupt`.
- **Timestamps (`ModTime`):** Signed UTC Unix seconds mapped to unsigned `uint64` via ZigZag encoding (`(sec << 1) ^ (sec >> 63)`), stored as `uvarint`. Pre-1970 negative timestamps round-trip losslessly.
- **Checksums (`CRC-32C`):** 32-bit Castagnoli CRC (`polynomial 0x1EDC6F41`, reversed `0x82F63B78`, matching `hash/crc32.Castagnoli`), serialized as 4-byte little-endian `uint32`.

---

## 2. Framed Stream Format (`ZFRM\x00\x02`)

A stream consists of one or more concatenated **frames**. Concatenating two valid `ZFRM\x00\x02` streams produces a valid multistream whose decoded output is the concatenation of their respective outputs.

### 2.1 Frame Layout

```text
+------------------------+-----------------------+-------------------+-----+--------------------+
| Magic: "ZFRM\x00\x02"  | frameFlags (uvarint)  | Block 0           | ... | EOF Trailer (5 B)  |
| (6 bytes)              | (currently 0)         |                   |     | 0x00 + streamCRC32 |
+------------------------+-----------------------+-------------------+-----+--------------------+
```

- **`Magic` (6 bytes):** ASCII `"ZFRM"` followed by `0x00, 0x02` (`4A 46 52 4D 00 02` — `5A 46 52 4D 00 02`).
- **`frameFlags` (`uvarint`):** Reserved frame-level feature flags; `0` in `v0.1.0`. Decoders MUST reject any frame with unknown bits set (`ErrCorrupt`).
- **`Blocks` (0 or more):** Sequence of independently decodable compressed blocks (§2.2).
- **`EOF Trailer` (5 bytes):** A single `uvarint` `0` (`0x00`, signifying `rawLen == 0`), immediately followed by the 4-byte little-endian `CRC-32C` over all uncompressed bytes emitted in this frame.

### 2.2 Frame Block Layout

Each non-terminal block begins with `rawLen` (`uvarint`), constrained to `1 <= rawLen <= 16,777,216` (`16 MiB`):

1. **`rawLen` (`uvarint`):** Uncompressed byte length of this block (`1..16777216`).
2. **`flags` (`uint8`):**
   - Bits `0..2` (`flags & 0x07`) — **Primary Codec**:
     - `0` (`codecStored`): Uncompressed raw bytes (`compLen == rawLen`).
     - `1` (`codecQuick`): Fast 2-way LZ77 + 4-stream 11-bit canonical table Huffman (`rawLen <= 1 MiB`, or `midLen <= 1 MiB` when `flagWordDict` is set).
     - `2` (`codecLZ`): Context-mixed 16-lane 4-state rANS + LZ77.
     - `3` (`codecTextBWT`): SA-IS Burrows-Wheeler Transform (20-byte header) + 3-state adaptive rANS run coder (`bwtLen < 16 MiB`).
   - Bit `3` (`0x08`, `flagExeSpans`): Executable machine-code branch filter spans follow.
   - Bit `4` (`0x10`, `flagDelta`): Fixed-stride ZigZag delta stride byte follows.
   - Bit `5` (`0x20`, `flagWordDict`): Per-block `WordDict` dictionary and intermediate length follow.
   - Bit `6` (`0x40`, `flagLZP`): Order-4 LZP intermediate length follows (valid only when `codec == codecTextBWT`).
   - Bit `7` (`0x80`): Reserved; MUST be `0`.
3. **`compLen` (`uvarint`, omitted when `codec == codecStored`):** Byte length of `payload`. Must satisfy `0 < compLen < rawLen`.
4. **`blockCRC32` (`uint32` LE, 4 bytes):** `CRC-32C` of the fully reconstructed `rawLen` output bytes of this block.
5. **Optional `exeSpans` (present iff `flagExeSpans` set):**
   - `numSpans` (`uvarint`, `1..4096`), followed by `numSpans` tuples of `(arch uint8, offset uvarint, size uvarint)` where `arch` is `1` (x86-64 `E8`/`E9` relative `CALL`/`JMP`) or `2` (ARM64 4-byte aligned `B`/`BL`/`ADRP`). Spans MUST be non-overlapping, sorted, and within `rawLen` (ARM64 spans 4-byte aligned).
6. **Optional `deltaStride` (present iff `flagDelta` set):** `uint8` stride in `{1, 2, 3, 4, 8, 16}`.
7. **Optional `WordDict` (present iff `flagWordDict` set):**
   - `dictLen` (`uvarint`, `1 <= dictLen < rawLen`, `<= 1 MiB`), `dictBytes` (`dictLen` bytes), and `midLen` (`uvarint`, `1 <= midLen < rawLen`).
8. **Optional `lzpLen` (present iff `flagLZP` set):**
   - `lzpLen` (`uvarint`), satisfying `1 <= lzpLen < upper` (where `upper` is `midLen` if `flagWordDict` is set, else `rawLen`) and `lzpLen < 16 MiB`.
9. **`payload` (`compLen` bytes, or `rawLen` bytes if `codecStored`):** Compressed bitstream for the selected codec.

**Inverse Decode Order:** `Codec Decode -> (optional LZP Inverse) -> (optional WordDict Inverse) -> (optional Delta Inverse) -> (optional EXE Inverse) -> Verify blockCRC32`.

---

## 3. Multi-File Archive Format (`ZARC\x00\x02`)

A `ZARC\x00\x02` archive places a verified, compressed **header index** up front (allowing `zz.ListArchive` / `zz l` to inspect all metadata without reading payload blocks), followed by contiguous compressed block payloads over a deduplicated virtual stream.

### 3.1 Outer Header (19 bytes) & Layout

```text
Offset  Size   Field
0       6      Magic: "ZARC\x00\x02" (5A 41 52 43 00 02)
6       1      idxFlag: 0 = Raw index, 1 = LZ-compressed index, 2 = Quick-compressed index
7       4      rawIdxLen (uint32 LE, <= 64 MiB)
11      4      compIdxLen (uint32 LE, <= 64 MiB)
15      4      idxCRC (uint32 LE): CRC-32C of bytes [19 : 19+compIdxLen]
19      var    Compressed index bytes (compIdxLen bytes)
19+C    var    Concatenated block payloads (sum of all block payloadLen values)
```

### 3.2 Decompressed Index Layout

Decoding the `compIdxLen` index slice produces `rawIdxLen` bytes containing:

1. **`archFlags` (`uvarint`):** Reserved archive feature flags (`0` in `v0.1.0`; unknown bits rejected).
2. **`streamLen` (`uvarint`):** Total byte length of the post-dedup reconstructed virtual stream (`<= 4 GiB - 1`).
3. **`liveLen` (`uvarint`):** Total byte length of the deduplicated `live` stream (`liveLen <= streamLen`), equal to the sum of all block `rawLen` values.
4. **Shared `WordDict`:** `dictLen` (`uvarint`, `0..4 MiB`) followed by `dictLen` raw dictionary bytes shared across archive text blocks.
5. **FastCDC Copy Table:** `nCopies` (`uvarint`, `<= streamLen / 1024`), followed by `nCopies` triples:
   - `liveBefore` (`uvarint`): Literal bytes copied from `live` before this duplicate extent.
   - `srcOffset` (`uvarint`): Earlier offset in `stream` (`srcOffset + length <= currentStreamPos`).
   - `length` (`uvarint`): Duplicate byte length (`>= 1024`).
6. **Entry Table:** `nFiles` (`uvarint`, `<= 1,048,576`), followed by `nFiles` entry descriptors:
   - `pathLen` (`uvarint`, `1..4096`) + UTF-8 canonical forward-slash relative `path` (maximum depth `128`, maximum component `255` bytes; no `..`, leading/trailing `/`, NUL/control bytes, `:`, `\`, trailing space/dot, Windows device names, or file/directory prefix conflicts).
   - `mode` (`uvarint`): POSIX permission bits (`mode & 0777`).
   - `entryFlags` (`uint8`):
     - `0x01` (`entryFlagCracked`): Reconstructed from a `.zip` recipe rather than a contiguous `stream` slice.
     - `0x02` (`entryFlagExe`): File was pre-filtered with file-wide `exeSpans` prior to stream assembly.
     - `0x04` (`entryFlagModTime`): ZigZag UTC Unix seconds `uvarint` follows `crc32`.
     - `0x08` (`entryFlagDir`): Entry is a directory (`streamOff == 0`, `size == 0`, `crc32 == CRC32C("")`).
     - Bits `4..7`: Reserved; MUST be `0`.
   - `streamOff` (`uvarint`) and `size` (`uvarint`).
   - `crc32` (`uint32` LE): `CRC-32C` of the final restored file bytes.
   - Optional `modTime` (`uvarint`, ZigZag Unix seconds) if `entryFlagModTime` set.
   - Optional `exeSpans` (`numSpans` + `(arch, offset, size)` tuples) if `entryFlagExe` set.
7. **`.zip` Reconstruction Recipes:** `nRecipes` (`uvarint`, MUST equal the count of entries with `entryFlagCracked`), each containing:
   - `fileIdx`, `origSize`, `skelLiveOff`, `skelSize`, `notesLiveOff`, `notesSize`, `rawStreamOff`, `rawTotalSize` (`uvarint`s).
   - `nMembers` (`uvarint`, `1..65536`), followed by contiguous non-overlapping member records `(compOffset, compSize, rawOffset, rawSize, noteOffset, noteSize)`.
   - All non-empty regular file slices and recipe `skeleton`, `notes`, and `raw` slices in `stream` MUST be pairwise disjoint.
8. **Archive Block Table:** `nBlocks` (`uvarint`, `<= 1,048,576`), each containing:
   - `flags` (`uint8`): Bits `0..3` lane (`0=Stored`, `1=TextBWT`, `2=TextLZ`, `3=Exe`, `4=GenericLZ`, `5=Quick`), bit `4` `usedDict`, bit `5` `usedLZP`, bit `6` `hasSpans`, bit `7` `hasDelta`.
   - `rawLen`, `midLen`, `lzpLen`, `payloadLen` (`uvarint`s) + `blockCRC32` (`uint32` LE).
   - Optional `exeSpans` (if `hasSpans`) and `deltaStride` (`uint8`, if `hasDelta`).

---

## 4. Sub-Codec Bitstream Summary

- **`internal/quick` (`codecQuick` / `laneQuick`):** Columnar LZ77 + 4-way interleaved 11-bit canonical Huffman (`MaxCodeLen = 11`, MSB-first bitstreams) over 5 streams: `literals`, `token` (`litlen:4 | (matchlen-4):3 | repflag:1`), `litlenOverflow`, `matchlenOverflow`, and `offsetClass` + raw extra offset bits.
- **`internal/lz` (`codecLZ` / `laneGenericLZ` / `laneExe` / `laneTextLZ`) + `internal/cdf`:** 16-symbol adaptive `Cdf16` cumulative probability models (`1/32768` fixed-point scale, floor `16`) combined via 2-way or 3-way online Expectation-Maximization weight mixing and coded by a 4-state interleaved 32-bit rANS coder (`RansLow = 1 << 16`, segmented at 64 KiB literal boundaries so 24-bit segment headers never overflow). Supports 3 repeat-offset slots and cross-block `FarIndex` anchors in `ZARC`.
- **`internal/text` + `internal/runs` (`codecTextBWT` / `laneTextBWT`):**
  - `WordDict`: Up to 4,480 frequency-ranked `[A-Za-z]{3,24}` tokens assigned 1-byte (`0x80..0xDF`) and 2-byte (`0xE0..0xFE`) codes, escaping existing `>= 0x80` bytes behind `0xFF`.
  - `LZP`: Order-4 hash context prediction replacing ≥4-byte context matches with escape `0xF5` + length.
  - `BWT`: Induced-sorting SA-IS Burrows-Wheeler Transform (`N < 16 MiB`) with a 20-byte header (`primaryIdx uint32 LE` + 4 checkpoint ranks `uint32 LE` enabling 4-way parallel inverse LF-mapping).
  - `runs`: Zero-run/symbol transform + 3-state interleaved 32-bit rANS over adaptive nibble `Cdf16` contexts.
- **`internal/deflate` (`WithZipOpen`):** Parses standard RFC-1951 DEFLATE blocks (`BTYPE` 0, 1, 2), extracts uncompressed member payloads + container `Skeleton`, and records compact `Notes` (block headers, canonical code lengths, and hash-chain hop-rank residuals where rank `0` elides greedy matches) so `ReconstructZip` replays the exact original DEFLATE bitstream bit-for-bit and verifies the outer `CRC-32C`.
