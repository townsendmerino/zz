# `zz` Wire Format Specification (`ZFRM\x00\x02` & `ZARC\x00\x02`)

This document specifies the two binary container formats produced and consumed by `zz`:

1. **Framed Stream Format (`ZFRM\x00\x02`)** — produced by `zz.Compress`, `zz.CompressTo`, `zz.NewWriter`, and `zz s`; consumed by `zz.Decompress`, `zz.NewReader`, and `zz d`.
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

- **`Magic` (6 bytes):** ASCII `"ZFRM"` followed by `0x00, 0x02` (`5A 46 52 4D 00 02`).
- **`frameFlags` (`uvarint`):** Reserved frame-level feature flags; `0` in `v1.0`. Decoders MUST reject any frame with unknown bits set (`ErrCorrupt`).
- **`Blocks` (0 or more):** Sequence of independently decodable compressed blocks (§2.2).
- **`EOF Trailer` (5 bytes):** A single `uvarint` `0` (`0x00`, signifying `rawLen == 0`), immediately followed by the 4-byte little-endian `CRC-32C` over all uncompressed bytes emitted in this frame.

### 2.2 Frame Block Layout

Each non-terminal block begins with `rawLen` (`uvarint`), constrained to `1 <= rawLen <= 16,777,216` (`16 MiB`):

1. **`rawLen` (`uvarint`):** Uncompressed byte length of this block (`1..16777216`).
2. **`flags` (`uint8`):**
   - Bits `0..2` (`flags & 0x07`) — **Primary Codec**:
     - `0` (`codecStored`): Uncompressed raw bytes (`compLen == rawLen`; bits `3..7` MUST all be `0`).
     - `1` (`codecQuick`): Fast 2-way LZ77 + 4-stream 11-bit canonical table Huffman (`rawLen <= 2 MiB`, or `midLen <= 2 MiB` when `flagWordDict` is set).
     - `2` (`codecLZ`): Context-mixed 16-lane 4-state rANS + LZ77.
     - `3` (`codecTextBWT`): SA-IS Burrows-Wheeler Transform (20-byte header) + 3-state adaptive rANS run coder (`bwtLen < 16 MiB`).
     - `4` (`codecStaticANS`): Block-static 4-state/4-alignment 11-bit tANS + LZ77 (allows `flagExeSpans` OR `flagDelta`, never both; `flagWordDict` and `flagLZP` MUST be `0`).
     - `5..7`: Reserved; MUST be rejected with `ErrCorrupt`.
   - Bit `3` (`0x08`, `flagExeSpans`): Executable machine-code filter spans follow.
   - Bit `4` (`0x10`, `flagDelta`): Structured or spatial `deltaSpec` header follows.
   - Bit `5` (`0x20`, `flagWordDict`): Per-block `WordDict` dictionary and intermediate length follow.
   - Bit `6` (`0x40`, `flagLZP`): Order-6 (48-bit) LZP intermediate length follows (valid only when `codec == codecTextBWT`; rejected on all other codecs).
   - Bit `7` (`0x80`): Reserved; MUST be `0`.
   - Decoders MUST reject mutually exclusive or unused pre-filter combinations (`codecStored` with any pre-filter flag; `flagLZP` on non-`codecTextBWT`; `flagWordDict` combined with `flagExeSpans` or `flagDelta`; `flagExeSpans` combined with `flagDelta`).
3. **`compLen` (`uvarint`, omitted when `codec == codecStored`):** Byte length of `payload`. Must satisfy `0 < compLen < rawLen`.
4. **`blockCRC32` (`uint32` LE, 4 bytes):** `CRC-32C` of the fully reconstructed `rawLen` output bytes of this block.
5. **Optional `exeSpans` (present iff `flagExeSpans` set):**
   - `numSpans` (`uvarint`, `1..4096`), followed by `numSpans` tuples of `(arch uint8, offset uvarint, size uvarint)` where `arch` is:
     - `1` (`ArchARM64`): 4-byte aligned ARM64 `B`/`BL`/`ADRP` PC-relative target conversion (`wWords = min(spanLen >> 2, 16M)`, `totalPages = min(((bufLen + 4095) >> 12) + 16384, 512K)`).
     - `2` (`ArchX86`): 32-bit x86 `E8`/`E9` relative `CALL`/`JMP` target conversion (`wBytes = min(spanLen, 16 MiB)`).
     - `3` (`ArchX86_64`): 64-bit x86-64 zero-expansion `256 KiB` sub-windowed instruction/operand stream splitter (`wBytes64 = min(bufLen + 16 MiB, 1 GiB)`), partitioning each `<= 256 KiB` sub-window `[subStart, subEnd)` in-place into `[codeSkeleton | branchAbs32 | ripDataAbs32 | dispImm32]` where parsed relative `CALL`/`JMP`/`0F 80..8F Jcc`, `[RIP + disp32]` (`ModRM & 0xC7 == 0x05` and `FF 15/25`), and 32-bit `[reg + disp32]` / `[rsp/r12 + disp32]` / `imm32` operands are stripped from the skeleton and appended as 4-byte little-endian streams in instruction walk order.
   - Each span MUST satisfy `size >= 64`, `offset + size <= rawLen`, sorted non-overlapping order (`offset >= prevEnd`), and 4-byte alignment (`(offset & 3) == 0 && (size & 3) == 0`) when `arch == 1`.
6. **Optional `deltaSpec` (present iff `flagDelta` set):** 1 to 9 canonical header bytes identified by leading byte `b0`:
   - `b0 in {1, 2, 3, 4, 8}` (`KindByteDelta`, 1 byte): Fixed-stride byte-wise ZigZag delta (`stride = b0`).
   - `b0 in 0x41..0x7F` (`KindShuffle`, `1 + ceil(stride/8)` bytes): Fixed-stride byte-plane transpose (`stride = (b0 - 0x40) + 1` in `2..64`), followed by `ceil(stride/8)` little-endian mask bytes whose bits `0..stride-1` enable per-plane ZigZag byte delta (unused high bits `>= stride` MUST be `0`).
   - `b0 == 0x82` (`KindWord16Delta`, 1 byte): 1D little-endian `uint16` ZigZag delta followed by 2-plane (`lo`, `hi`) byte transpose over `rawLen &^ 1` bytes (trailing odd byte untouched).
   - `b0 == 0x91` (`Kind2D8`, 3 bytes) or `b0 == 0x92` (`Kind2D16`, 3 bytes): 2D MED (LOCO-I median edge detector) spatial predictor with little-endian `uint16` row pixel width `W` (`16 <= W <= 16384`; `Kind2D16` operates on `uint16` pixels of `2*W` byte rows and byte-transposes the 16-bit ZigZag residuals).
   - `b0 in 0xA0..0xAE` (`KindCol32`, 3 bytes): 4-byte little-endian `uint32` column transpose with `K = (b0 - 0xA0) + 2` columns (`K in 2..16`, row stride `4*K` in `8..64` bytes), followed by a 2-byte little-endian `uint16` `colMask` (`(colMask >> K) == 0`) enabling per-column 32-bit ZigZag delta (`zigzag32(cur - prev)`).
   - Any other `b0` or out-of-range `W` / mask bits MUST be rejected with `ErrCorrupt`.
7. **Optional `WordDict` (present iff `flagWordDict` set):**
   - `dictLen` (`uvarint`, `1 <= dictLen < rawLen`, `<= 1 MiB`), valid `WordDict` `dictBytes` (`dictLen` bytes), and `midLen` (`uvarint`, `1 <= midLen < rawLen`).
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
6       1      idxFlag: 0 = Raw index, 1 = LZ-compressed index, 2 = Quick-compressed index (rawIdxLen <= 2 MiB)
7       4      rawIdxLen (uint32 LE, <= 64 MiB)
11      4      compIdxLen (uint32 LE, <= 64 MiB)
15      4      idxCRC (uint32 LE): CRC-32C of bytes [19 : 19+compIdxLen]
19      var    Compressed index bytes (compIdxLen bytes)
19+C    var    Archive payloads: concatenated block payloads when archFlags == 0 (§3.2), or nSegments segment payloads when archFlags == 1 (§3.3); no trailing bytes
```

### 3.2 Decompressed Index Layout

Decoding the `compIdxLen` index slice produces `rawIdxLen` bytes containing:

1. **`archFlags` (`uvarint`):** Archive layout flags (`0` = single-solid archive index below; `1` = `archFlagSegmented` 64-bit multi-segment archive index §3.3; unknown bits rejected with `ErrCorrupt`).
2. **`streamLen` (`uvarint`):** Total byte length of the post-dedup reconstructed virtual stream (`<= 4 GiB - 1`).
3. **`liveLen` (`uvarint`):** Total byte length of the deduplicated `live` stream (`liveLen <= streamLen`), equal to the sum of all block `rawLen` values.
4. **Shared `WordDict`:** `dictLen` (`uvarint`, `0..4 MiB`, `<= streamLen`) followed by `dictLen` raw dictionary bytes shared across archive text blocks.
5. **FastCDC Copy Table:** `nCopies` (`uvarint`, `<= streamLen / 1024`), followed by `nCopies` triples:
   - `liveBefore` (`uvarint`): Literal bytes copied from `live` before this duplicate extent.
   - `srcOffset` (`uvarint`): Earlier offset in `stream` (`srcOffset + length <= currentStreamPos`).
   - `length` (`uvarint`): Duplicate byte length (`>= 1024`).
   - When `nCopies > 0`, the remaining literal tail `liveLen - sum(liveBefore)` MUST equal `streamLen - currentStreamPos`.
6. **Entry Table:** `nFiles` (`uvarint`, `<= 1,048,576`), followed by `nFiles` entry descriptors:
   - `pathLen` (`uvarint`, `1..4096`) + UTF-8 canonical forward-slash relative `path` (maximum depth `128`, maximum component `255` bytes; no `..`, leading/trailing `/`, NUL/control bytes, `:`, `\`, trailing space/dot, Windows device names, or file/directory prefix conflicts).
   - `mode` (`uvarint`): POSIX permission and special bits (`0..07777`: permission bits `00777` plus optional `04000` setuid, `02000` setgid, and `01000` sticky; `0` represents an explicit `0000` mode).
   - `entryFlags` (`uint8`):
     - `0x01` (`entryFlagCracked`): Reconstructed from a `.zip` recipe rather than a contiguous `stream` slice.
     - `0x02` (`entryFlagExe`): File was pre-filtered with file-wide `exeSpans` prior to stream assembly (incompatible with `entryFlagCracked` and `entryFlagDir`).
     - `0x04` (`entryFlagModTime`): ZigZag UTC Unix seconds `uvarint` follows `crc32`.
     - `0x08` (`entryFlagDir`): Entry is a directory (`streamOff == 0`, `size == 0`, `crc32 == CRC32C("")`, neither `entryFlagCracked` nor `entryFlagExe`).
     - Bits `4..7`: Reserved; MUST be `0`.
   - `streamOff` (`uvarint`) and `size` (`uvarint`).
   - `crc32` (`uint32` LE): `CRC-32C` of the final restored file bytes.
   - Optional `modTime` (`uvarint`, ZigZag Unix seconds) if `entryFlagModTime` set.
   - Optional `exeSpans` (`numSpans` + `(arch, offset, size)` tuples validated against `size` per §2.2.5) if `entryFlagExe` set.
7. **`.zip` Reconstruction Recipes:** `nRecipes` (`uvarint`, MUST equal the count of entries with `entryFlagCracked`, at most one recipe per entry), each containing:
   - `fileIdx`, `origSize` (`== entry.size`), `skelStreamOff`, `skelSize`, `notesStreamOff`, `notesSize`, `rawStreamOff`, `rawTotalSize` (`uvarint`s; all three `(offset, size)` slices lie within `[0, streamLen]`).
   - `nMembers` (`uvarint`, `1..262,144`), followed by monotonically ordered, non-overlapping member records `(compOffset, compSize, rawOffset, rawSize, noteOffset, noteSize)` whose raw and note sizes sum exactly to `rawTotalSize` and `notesSize`.
   - All non-empty regular file slices and recipe `skeleton`, `notes`, and `raw` slices in `stream` MUST be pairwise disjoint.
8. **Archive Block Table:** `nBlocks` (`uvarint`, `<= 1,048,576`), each containing:
   - `flags` (`uint8`):
     - Bits `0..3` (`flags & 0x0F`) — **Lane**:
       - `0` (`laneStored`): Raw uncompressed block (`payloadLen == rawLen`; bits `4..7` MUST be `0`).
       - `1` (`laneTextBWT`): SA-IS BWT + 3-state rANS runs (allows `usedDict` and/or `usedLZP`; `hasSpans` and `hasDelta` MUST be `0`).
       - `2` (`laneTextLZ`): Self-contained LZ + rANS (allows `usedDict` OR `hasDelta`, never both; `usedLZP` and `hasSpans` MUST be `0`).
       - `3` (`laneExe`): Block-local EXE filter + LZ + rANS (`hasSpans` MUST be `1`; `usedDict`, `usedLZP`, and `hasDelta` MUST be `0`).
       - `4` (`laneGenericLZ`): Cross-block window + `FarIndex` LZ + rANS (bits `4..7` MUST be `0`).
       - `5` (`laneQuick`): Table-Huffman LZ (`rawLen <= 2 MiB` or `midLen <= 2 MiB`; allows at most one of `usedDict`, `hasSpans`, or `hasDelta`; `usedLZP` MUST be `0`).
       - `6` (`laneStaticANS`): Block-static 4-state/4-alignment 11-bit tANS + full-window/`FarIndex` LZ (allows at most one of `hasSpans` or `hasDelta`; `usedDict` and `usedLZP` MUST be `0`).
       - `7..15`: Reserved; MUST be rejected with `ErrCorrupt`.
     - Bit `4` (`0x10`): `usedDict` (requires shared `WordDict` present and `1 <= midLen < rawLen`).
     - Bit `5` (`0x20`): `usedLZP` (`laneTextBWT` only).
     - Bit `6` (`0x40`): `hasSpans`.
     - Bit `7` (`0x80`): `hasDelta`.
   - `rawLen`, `midLen`, `lzpLen`, `payloadLen` (`uvarint`s, `1 <= rawLen <= 16 MiB`, `1 <= payloadLen <= rawLen`) + `blockCRC32` (`uint32` LE):
     - When `usedLZP` is set (`laneTextBWT` only): if `usedDict` is false then `midLen == rawLen`; `1 <= lzpLen < midLen` and `lzpLen < 16 MiB`.
     - When `lane == laneTextBWT` and `usedLZP` is false: `lzpLen == (midLen if usedDict else rawLen) < 16 MiB`, and `midLen == 0` if `usedDict` is false.
     - On all other lanes: `lzpLen == 0`, and `midLen == 0` unless `usedDict` is set.
   - Optional `exeSpans` (if `hasSpans`, validated per §2.2.5) and `deltaSpec` (if `hasDelta`, encoded and validated per §2.2.6).

### 3.3 Segmented 64-Bit Multi-Segment Layout (`archFlags == 1`)

When `PackDir` archives inputs exceeding the single-solid threshold (`min(256 MiB, maxMemory / 2)`) or containing multi-GiB files, it sets `archFlags = 1` (`archFlagSegmented`). The outer 19-byte `ZARC\x00\x02` header is unchanged so `ListArchive` / `zz l` still inspects all entries from the front index alone without reading payload bytes:

1. **Front Index (`archFlags == 1`):**
   - `archFlags = 1` (`uvarint`), `nSegments` (`uvarint`, `0..1,048,576`), `nFiles` (`uvarint`, `0..1,048,576`; `nSegments <= nFiles`).
   - `nFiles` entry descriptors: `pathLen uvarint + path`, `mode uvarint` (`0..07777`), `entryFlags uint8` (`0x04 = entryFlagModTime`, `0x08 = entryFlagDir`, `0x10 = entryFlagClone`; reserved bits `&^ 0x1C` MUST be `0`), `size uvarint` (`0..2^63-1`), `crc32 uint32 LE`, optional `modTime uvarint` (ZigZag UTC Unix seconds), and:
     - For directories (`entryFlagDir`) and `0`-byte regular files (`size == 0`): `entryFlagClone` MUST be `0`, `crc32` MUST equal `CRC32C("")`, and no `canonIdx` or `(segIdx, segOrd)` follows.
     - For non-empty regular files (`size > 0`) with `entryFlagClone` set: `canonIdx uvarint` (`< i`) MUST reference an earlier non-directory, non-clone entry (`(canon.entryFlags & 0x18) == 0`, forbidding chained clones) with identical `size > 0` and `crc32` (`0` payload bytes).
     - For non-empty unique regular files (`size > 0`, `entryFlagClone == 0`): `(segIdx uvarint, segOrd uvarint)` bijectively assigns every non-empty unique file to a distinct slot in its target segment.
   - `nSegments` segment descriptors: `{segKind uint8 (1 = segKindSolid, 2 = segKindStream), segFileCount uvarint (>= 1; == 1 for segKindStream), segRawBytes uvarint (> 0, equal to the exact sum of assigned entry sizes)}`; `sum(segFileCount)` MUST equal the count of non-empty unique regular files, with zero unconsumed bytes remaining in the Front Index.
2. **Concatenated Segment Payloads (`nSegments` segments immediately following the Front Index, with no trailing bytes after segment `nSegments - 1`):**
   - **`segKindSolid (1)` (`segRawBytes <= 64 MiB` by default):** `{segByteLen uvarint (> 0), innerZARC[segByteLen]}` — a self-contained single-solid `ZARC\x00\x02` (`archFlags == 0`) sub-archive packing `segFileCount` globally content-sorted files whose unpacked `(Path, Size, CRC32)` match each `(segIdx, segOrd)` entry (retaining FastCDC dedup, `WordDict`, `FarIndex`, EXE/Delta filters, and optional `-z` `.zip` recipes), skippable in `O(1)` via `segByteLen` during filtered extraction.
   - **`segKindStream (2)` (large/multi-GiB single file):** Sequence of length-prefixed compressed `ZFRM\x00\x02` chunks `{chunkCompLen uvarint (> 0), ZFRMFrame[chunkCompLen]}` (`64 MiB` raw windows by default, clamped to `maxMemory / 4`; every chunk MUST decode to `>= 1` byte and their cumulative length and `CRC-32C` MUST equal `size` and `crc32`) terminated by `chunkCompLen = 0` (`0x00`), enabling constant-memory multi-core compression, verification, extraction, and fast `O(chunks)` seek-skipping of `> 4 GiB` files.

---

## 4. Sub-Codec Bitstream Summary

- **`internal/quick` (`codecQuick` / `laneQuick`):** Columnar 2-way 4-byte hash LZ77 (3 repeat offsets, `MaxBlock = 2 MiB`, `256 KiB` segments) + 4-way interleaved 11-bit canonical table Huffman (`huffMaxBits = 11`, LSB-first 64-bit bitstreams) over 5 symbol streams: `literals`, `tokens` (`litlen`, `matchlen`, `repflag`), `litRests`, `lenRests`, and `distCls` (`84` classes) + raw extra offset bits.
- **`internal/lz` (`codecLZ` / `laneGenericLZ` / `laneExe` / `laneTextLZ`) + `internal/cdf`:** 16-symbol adaptive `Cdf16` cumulative probability models (`1/32768` fixed-point scale, floor `16`) combined via 2-way or 3-way online Expectation-Maximization weight mixing and coded by a 4-state interleaved 32-bit rANS coder (`RansLow = 1 << 16`, segmented at 64 KiB literal boundaries so 24-bit segment headers never overflow). Supports 4 repeat-offset slots and cross-block `FarIndex` anchors in `ZARC`.
- **`internal/lz` (`codecStaticANS` / `laneStaticANS`):** Full 32-bit window + `FarIndex` + 4-entry repeat-offset LZ77 (`minMatch = 3`) segmented into `256 KiB` static entropy windows and coded via 4-state interleaved 11-bit (`2048`-state) tANS / Finite State Entropy over 5 symbol streams (`tokens`, `litRests`, `lenRests`, `literals` or 4 `(pos & 3)` alignment-locked literal lanes, and `distCls`) + packed extra offset/length bits.
- **`internal/text` + `internal/runs` (`codecTextBWT` / `laneTextBWT`):**
  - `WordDict`: Scans `[A-Za-z_][A-Za-z0-9_]*` identifier/prose tokens and assigns top-scoring tokens (plus implied trailing-space variants) to dynamically selected unused 1-byte and 2-byte prefix codes, reserving the rarest byte as a 2-byte literal escape when all 256 byte values occur in the sample.
  - `LZP`: Order-6 (48-bit preceding context) 64K-entry hash table prediction replacing context-predicted repeats (`>= minLen`, multiple of 8, `>= 32`) with a dynamically chosen rarest-byte escape + encoded length.
  - `BWT`: Induced-sorting SA-IS Burrows-Wheeler Transform (`N < 16 MiB`) with a 20-byte header (`primaryIdx uint32 LE` + 4 checkpoint ranks `uint32 LE` enabling 4-way parallel inverse LF-mapping).
  - `runs`: Zero-run/symbol transform + 3-state interleaved 32-bit rANS over adaptive nibble `Cdf16` contexts.
- **`internal/deflate` (`WithZipOpen`):** Parses standard RFC-1951 DEFLATE blocks (`BTYPE` 0, 1, 2), extracts uncompressed member payloads + container `Skeleton`, and records compact `Notes` (block headers, canonical code lengths, and hash-chain hop-rank residuals where rank `0` elides greedy matches) so `ReconstructZip` replays the exact original DEFLATE bitstream bit-for-bit and verifies the outer `CRC-32C`.
