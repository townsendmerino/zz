# Changelog

All notable changes to `zz` are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [v1.0.0-rc.10] - 2026-12-30

Buffer-reuse, zero-`stream` archive verification/extraction, `wildcopy` short-offset decode, and level-aware CLI GC pacing release candidate (**100% wire-identical** to `v1.0.0-rc.9` and **100% backward-compatible decoder** for all `v0.1.0`–`v1.0.0-rc.9` `ZFRM\x00\x02` streams and `ZARC\x00\x02` single-solid & segmented archives).

### Improved
- **Zero-`stream` Archive Extraction/Verification & Segment Scratch Reuse (`archive.go`, `archive_segmented.go`, `stream.go`, `zz.go`):**
  - Replaced `io.ReadAll` geometric reallocations in `loadDirFiles` with parallel per-worker `2 MiB` small-file bump slabs + exact-size large-file buffers, compacted FastCDC `deduplicateStream` spans forward in-place without allocating a second `live` buffer, and eliminated losing candidate heap allocations during `-2`/`-3` block racing (`ws.bestBuf`).
  - Added `virtualStreamMap` (`resolveDirect` + bounded `materializeInto`) for `UnpackDir` and `VerifyArchive` so deduplicated single-solid and segmented archives slice `live` directly without allocating or single-thread copying a full second `stream` buffer (`+55%–62%` faster `zz t` and `-66` to `-115 MiB` lower Peak RSS on `GOROOT/src`), and reused `packScratch` / `unpackScratch` (`64 MiB` segment slabs with upfront capacity hints) across segmented archive loops (`+32%–35%` faster Linux `x86-bins` unpack to `1,071 MB/s`, `+44%–52%` faster verify to `1,472 MB/s`, and `15×` fewer GC cycles: `63 -> 4`).
- **Zero-`memmove` Short-Offset `wildcopy`, Sequence Frame Splitting, & Level-Aware CLI GC Pacing (`internal/quick`, `internal/lz`, `cmd/zz`):**
  - Replaced `runtime.memmove` loops on overlapping short match distances (`dist = 1..7`, including `dist = 4` `rep` matches and `8 <= dist < matLen`) with 64-bit pattern expansion (`dist = 1, 2, 4`), 2-store periodic seeding (`dist = 3, 5..7`), and unrolled 16-byte `loadU64LE`/`storeU64LE` copies; outlined `executeQuickSegment` (halving its stack frame from `576 B` to `288 B`) and added a `< 1 KiB` 1-bank histogram fast path.
  - Replaced legacy `SetGCPercent(50)` in `cmd/zz` with `SetMemoryLimit` + level-aware GC pacing (`SetGCPercent(300)` on `-1` encode bursts, `75` otherwise), cutting short-burst `-1` pack GC cycles from `38–42` down to `4–6`.

## [v1.0.0-rc.9] - 2026-12-30

Pre-`1.0` pure-Go throughput, `StaticANS` binary codec (`codecStaticANS = 4` / `laneStaticANS = 6`), wire-compatible `--fast-effort=2`, and segmented archive memory/throughput release candidate (**100% backward-compatible decoder** for all `v0.1.0`–`v1.0.0-rc.8` `ZFRM\x00\x02` streams and `ZARC\x00\x02` single-solid & segmented archives).

### Added & Improved
- **Hot-Loop Bounds-Check Elimination & Exact 64-Bit Reciprocal rANS Normalization (`internal/quick`, `internal/lz`, `internal/text`, `internal/cdf`):**
  - Replaced hardware integer division (`UDIV`/`DIVL`) in `cdf.Collector.Flush` with an exhaustively verified 32,769-entry 64-bit reciprocal table (`bits.Mul64(uint64(y)<<1, rcpTable[freq])`), eliminated slice bounds checks (`runtime.panicIndex`) and closure funcval indirection across `quick`, `lz`, `sais`, and `bwt` hot loops, and added endian/alignment-safe word helpers (`+29%–41%` single-core `-1`/`-2` compression throughput on Apple M1 Pro with **100% bit-identical** default `-1`/`-2`/`-3` wire output).
- **Wire-Compatible `zz.WithFastEffort(2)` / `--fast-effort 2` (`internal/quick`, `zz.go`, `stream.go`, `archive.go`, `cmd/zz`):**
  - Added a deeper `LevelFast` (`-1`) matchfinder (`2 MiB` default block size, `64K` 4-way 4-byte + `32K` 2-way 8-byte hash tables, `rep[0..2]` at `ml >= 3`, and 1-step lazy lookahead) emitting standard `codecQuick` (`1`) / `laneQuick` (`2`) bitstreams (`9%–15%` smaller `-1` archives and streams while remaining 100% decodable by existing `v1.0.0-rc.*` binaries).
- **`StaticANS` 4-State/4-Alignment tANS Binary Backend (`codecStaticANS = 4`, `laneStaticANS = 6`, `internal/lz/static_ans.go`, `zz.go`, `cmd/zz`, `docs/FORMAT.md`):**
  - Added `zz.WithStaticANS(true)` / `--static-ans` using a division-free 4-state interleaved 11-bit (`2048`-state) tANS / Finite State Entropy coder with automatic `(pos & 3)` 4-lane alignment-locked literal tables over full 32-bit cross-block window + `FarIndex` + `DeferredCopy` + `rep[0..3]` (`minMatch = 3`) LZ77 sequences (`2.2×` faster binary encode and `3.3×` faster binary decode than `-2` on ARM64 binaries; `+40%–49%` faster pack and `+24%` faster unpack on Linux `x86-64` ELF executables).
- **Segmented Archive Scaling & Peak-RAM Reduction (`archive_segmented.go`, `docs/FORMAT.md`):**
  - Scaled `segKindStream` large-file multi-core `ZFRM` chunk batches to `64 MiB` (clamped deterministically to `maxMemory / 4`), skipped redundant Step-1 `SHA-256` hashing on files whose byte size is unique in the tree (preserving full `CRC-32C` and concurrent size-change verification), and enabled in-place executable pre-filtering on freshly read solid-segment buffers (`+15%–19%` faster segmented `-1` / `--fast-effort=2` pack and `-88` to `-156 MiB` lower Peak RSS across `-1`/`-2`/`-3` on `294 MB` Linux `x86-64` ELF archives).

## [v1.0.0-rc.8] - 2026-12-30

Compression ratio and throughput release candidate adding structured column/2D spatial delta filters, a 64-bit `x86-64` instruction/operand stream splitter, and batched `os.Root` small-file I/O (**100% backward-compatible decoder** for all `v0.1.0`–`v1.0.0-rc.7` `ZFRM\x00\x02` streams and `ZARC\x00\x02` single-solid & segmented archives).

### Added & Improved
- **Structured Column & 2D MED Spatial Delta Pre-Filters (`internal/delta`, `zz.go`, `stream.go`, `archive.go`, `docs/FORMAT.md`):**
  - Extended `deltaSpec` while keeping legacy `{1, 2, 3, 4, 8}` 1-byte `KindByteDelta` wire codes bit-for-bit compatible: added `KindCol32` (`0xA0..0xAE`, 4-byte `uint32` column transpose + per-column 32-bit ZigZag delta for `8..64 B` scientific/numeric record tables), `Kind2D8` / `Kind2D16` (`0x91`/`0x92`, LOCO-I MED 2D spatial predictor with active-gradient row-width probing for 8/16-bit rasters), `KindWord16Delta` (`0x82`), and `KindShuffle` (`0x41..0x7F`).
  - Added `>= 64 KiB` binary-file block-boundary snapping in solid archives and a `64 KiB` aligned Quick/LZ1 trial gate that competes against cross-block `FarIndex` windows (saving `-1.68 MB` at `-1`, `-0.56 MB` at `-2` — beating `7z -mx=9` on Silesia at `25.5×` speed — and `-1.44 MB` at `-3` with zero container/dedup regressions).
- **64-Bit `x86-64` Instruction & Displacement Stream Splitter (`ArchX86_64 = 3`, `internal/exe`, `docs/FORMAT.md`):**
  - Added a `256 KiB` L2-resident sub-windowed zero-expansion bijective splitter for 64-bit `x86-64` binaries (`EM_X86_64`, `IMAGE_FILE_MACHINE_AMD64`, `CPU_TYPE_X86_64`), separating instruction skeletons from PC-relative `CALL`/`JMP`/`0F 8x Jcc` targets, `[RIP + disp32]` / `FF 15/25` data targets, and 32-bit `[reg + disp32]` / `[rsp + disp32]` / `imm32` operands while keeping `ArchARM64 = 1` and 32-bit `i386` `ArchX86 = 2` untouched (`-5.97` to `-6.43 MB` on `294 MB` of Linux `x86-64` ELF binaries across `-1`/`-2`/`-3`).
  - Accelerated forward and inverse filtering via an exhaustively verified `x86LeadByte[256]` run-skipping lookup table, single-walk Pass-2 tag replay, and multi-subwindow parallelism on `>= 1 MiB` spans.
- **Small-File `os.Root` Handle Batching & `LevelDefault` (`-2`) Throughput (`archive.go`, `archive_segmented.go`, `internal/lz/optimal.go`):**
  - Added per-worker cached subdirectory `*os.Root` cursors (`rootDirCursor`) with 32-file path-sorted batching, open-fd `fchmod`, and a fresh-ASCII empty-destination direct write path (`zz x` on `12,064` Go stdlib source files speeds up **3.5× on Linux** to `808 MB/s` and **5.1×–6.5× on macOS APFS** while preserving rollback tracking and `.zz-new-*` atomic staging on non-empty or Unicode trees).
  - Made `FarIndex` construction lazy (`sync.Once`) and refactored `findSequencesGuided` (`-2`) to an L2/L3-resident `2 MiB` 8-way `bucket4` with 1-step lazy lookahead and 2/4-byte-aligned match skipping (**+10%–29% faster `-2` compression** and up to `-239 MiB` lower `-2` Peak RSS).

## [v1.0.0-rc.7] - 2026-12-29

December 2026 correctness review remediation release candidate hardening crash-safe atomic extraction, `WithZipOpen` (`-z`) memory-cap backoff, layout-independent `PackFiles` ordering, directory `umask` / mode `0000` / special-bit fidelity, and non-portable path handling (**100% wire-compatible** with all `v0.1.0`–`v1.0.0-rc.6` `ZFRM\x00\x02` streams and `ZARC\x00\x02` single-solid & segmented archives).

### Fixed & Hardened
- **Crash-Safe Atomic Extraction Staging & `SIGHUP` Handling (`archive.go`, `archive_segmented.go`, `cmd/zz`):**
  - Replaced upfront `.zz-old-*` destination file moves during `UnpackDir` / `ExtractDir` / `zz x` with `.zz-new-*` staging and atomic publish on `commit()` so every replaced file stays reachable under its own name with either old or new contents even under `SIGKILL`, and added `SIGHUP` rollback handling in `cmd/zz`.
- **`WithZipOpen` (`-z`) Memory-Cap Backoff & In-Place Streamed Segment Decode (`archive.go`, `archive_segmented.go`):**
  - Enforced full unpack-memory validation across single-solid and segmented layouts when `-z` / `WithZipOpen(true)` is enabled—automatically routing to segmented mode or progressively backing off `.zip`/`.jar` inflation instead of failing packs under tight `--max-memory` caps—and decoded streamed segments directly into preallocated buffers in `UnpackBytes`, `UnpackFiles`, and `OpenArchive`.
- **Layout-Independent `PackFiles` Entry Order & Directory Mode Fidelity (`archive.go`, `archive_segmented.go`):**
  - Preserved caller entry order in `PackFiles` segmented archives so `UnpackFiles` and `UnpackBytes` return entries in identical order regardless of archive layout, and explicitly applied `Chmod` to newly created directories on Unix so `umask` never strips group/world bits (`0775`, `0777`).
- **Mode `0000` Preservation, Root Special Bits (`07000`), & Non-Portable Path Policy (`archive.go`, `zz.go`, `cmd/zz`, `docs/FORMAT.md`):**
  - Preserved explicit `0000` file and directory permissions without replacing them with `0644`/`0755` defaults, carried `setuid`/`setgid`/`sticky` bits (`07000`) and restored them when running as root, and skipped non-portable paths during directory walks with warnings by default while adding `WithWarningHandler`, `WithStrictPaths` / `--strict-paths`, and `ErrInvalidPath`.

## [v1.0.0-rc.6] - 2026-12-28

Final Anthropic Claude Sonnet pre-`1.0` hardening release candidate (**100% wire-compatible** with all `v0.1.0`–`v1.0.0-rc.5` `ZFRM\x00\x02` streams and `ZARC\x00\x02` single-solid & segmented archives).

### Fixed & Hardened
- **Zero-Allocation ELF/PE/Mach-O Section-Header Parsing (`internal/exe/exe.go`):**
  - Replaced stdlib `debug/elf`, `debug/pe`, and `debug/macho` calls with direct bounds-checked raw header parsing, eliminating multi-`GiB` memory-limit bypasses from crafted ELF `SHF_COMPRESSED` `.shstrtab` zlib bombs and shared PE relocation tables while preserving bit-identical code spans on valid binaries.
- **Sticky/Setgid Directory Preservation & Private `0700` Safety (`archive.go`, `archive_segmented.go`):**
  - Preserved `ModeSetuid | ModeSetgid | ModeSticky` across both successful unpacks and failed-unpack rollbacks, avoided widening pre-existing `0700` implicit parent directories during extraction, preserved original on-disk case spelling (`README` vs `readme`) during `.zz-old` rollback on case-insensitive disks, and bounded implicit ancestor directory counts under `WithMaxMemory`.
- **Pack/Unpack `WithMaxMemory` Symmetry (`archive.go`, `archive_segmented.go`):**
  - Added automatic 64-bit segmented routing to `PackFiles` when inputs exceed `singleSolidCutoff`, dropped FastCDC copies or `.zip` cracking when they would exceed the reader's unpack budget, and scaled sub-`256 KiB` segmented budgets so any archive packed under `WithMaxMemory(M)` unpacks cleanly under `WithMaxMemory(M)`.
- **`.zip` Cracker, `fs.ReadDirFile`, & CLI Polish (`internal/deflate/replay.go`, `archive.go`, `cmd/zz`):**
  - Advanced `prevEnd` before `CrackDeflateCtx` and wired context cancellation through `TryOpenZipCtx` (making crafted overlapping central-directory `.zip` entries `O(1)`), fixed `memDir.ReadDir(math.MaxInt)` integer overflow after partial reads, avoided `mmap` on mutable raw compression inputs in `cmd/zz`, added `tmp.Sync()` before atomic rename, and made writerless FIFO opens interruptible on `SIGINT`/`SIGTERM`.

## [v1.0.0-rc.5] - 2026-12-28

Transactional extraction rollback, full-precision 128-bit log2 entropy/optimal-pricing tables, and multi-million-execution adversarial verification release candidate (**100% backward-compatible decoder** for all `v0.1.0`–`v1.0.0-rc.4` `ZFRM\x00\x02` streams and `ZARC\x00\x02` single-solid & segmented archives).

### Fixed & Hardened
- **Transactional Non-Destructive Unpack Rollback (`archive.go`, `archive_segmented.go`, `cmd/zz`):**
  - Replaced destructive pre-removal of destination files during `UnpackDir` / `ExtractDir` / `zz x` with transactional `.zz.aside.*` staging and full rollback on corrupt, truncated, out-of-space (`ENOSPC`), or interrupted archives: newly created partial files and directories are removed first (freeing disk blocks under `ENOSPC`), pre-existing files are restored atomically from set-asides, and modified directory permissions/mtimes are restored on failure.
  - Hardened `cmd/zz` against archive-inside-input self-inclusion (including symlinked paths), `SIGINT`/`SIGTERM`-interruptible stdin/pipe reads, and `os.SameFile` Unicode `NFC`/`NFD` and case-alias collision detection.
- **Exact 128-Bit Fixed-Point `log2` Tables in Entropy Gate & Optimal LZ Pricer (`internal/delta/delta.go`, `internal/lz/optimal.go`):**
  - Replaced `64`-bit `(m * m) >> 32` squaring in `log2FracQ16` (`internal/delta`) and `log2FracQ4` (`internal/lz`) with overflow-free 128-bit `bits.Mul64(m, m)` and fixed `ulog2Q16` counts `>= 2^17`, fixing medium-entropy (`~7.3–7.9 bits/byte`) `-1` delta/entropy gating (`1 MiB` 160-symbol data now compresses to `~92%` instead of storing raw) and sharpening `-2`/`-3` binary LZ token pricing while keeping decoding 100% unchanged.
- **Memory & Filter Accounting Bounds (`archive.go`, `archive_segmented.go`, `zz.go`):**
  - Guarded multi-`GiB` segmented `WithMaxOutput` and memory arithmetic against 32-bit/64-bit overflow and tightened `WithPathFilter` ancestor/prefix normalization.
- **Comprehensive Pre-`1.0` Verification & Chaos Soak (`std_compression_test.go`, `fs_fault_soak_test.go`, `cold_audit_regression_test.go`, `break_it_test.go`):**
  - Added standard compression torture suites (`> 4 GiB` streaming, AVX2 pure-VEX `objdump` verification, bit-flip/truncation detection, multi-frame `OneByteReader` concatenation), stateful filesystem fault-injection soak tests, concurrent hot-directory source-mutation `-race` tests, hostile filename / CLI `--` tests, deceptive `.zip` (`-z`) fallback tests, `8 MiB ± 1 B` `mmap` boundary tests, and `50,000,000+` `GOEXPERIMENT=simd` fuzz executions.

## [v1.0.0-rc.4] - 2026-12-27

Multi-`10 GiB` / `> 4 GiB`-file 64-bit segmented archive streaming and AMD64 AVX2 VEX-codegen release candidate (**100% backward-compatible** with all `v0.1.0`–`v1.0.0-rc.3` `ZFRM\x00\x02` frames and `ZARC\x00\x02` `archFlags == 0` single-solid archives).

### Added
- **64-Bit Segmented Multi-File Archiving (`ZARC\x00\x02` `archFlagSegmented`, `archive_segmented.go`, `archive.go`, `cmd/zz`, `docs/FORMAT.md`):**
  - Lifts the `4 GiB` (`uint32`) and whole-archive-in-RAM limits when `PackDir` / `zz c` archives trees exceeding `min(256 MiB, maxMemory / 2)` or containing multi-GiB files (`> 4 GiB` `.safetensors`, VM images, database snapshots), while keeping smaller archives on the exact single-solid `archFlags == 0` layout.
  - **`0`-Byte Whole-File Duplicate Sharing (`entryFlagClone`):** Parallel `128 KiB`-buffered directory pre-scan (`maxDiskIOWorkers = 8`) identifies identical files via `SHA-256-128 + CRC-32C + uint64 Size` and records them as `0`-byte metadata clones referencing an earlier canonical entry (collapsing duplicate worktrees and build artifacts without re-reading or re-compressing payload bytes).
  - **Bounded `64 MiB` Content-Sorted Solid Segments & `16 MiB`-Chunked Large-File Streams:** Groups unique files `<= 64 MiB` globally by content class into self-contained `64 MiB` `segKindSolid` `ZARC` sub-archives (preserving cross-file FastCDC dedup, `WordDict`, `FarIndex`, EXE/Delta pre-filters, and `-z` `.zip` DEFLATE decomposition) while streaming `> 64 MiB` / `> 4 GiB` single files through `16 MiB`-batched `segKindStream` `ZFRM` chunks in constant memory.
  - **Bounded-RAM `zz.VerifyArchive`, `zz.WithPathFilter`, & `zz.WithMaxOutput` (`zz.go`, `archive_segmented.go`, `cmd/zz`):**
    - `zz.VerifyArchive` (`zz t`) verifies all front-index, solid-segment, streamed-chunk, and per-file `CRC-32C` checksums of multi-`10 GiB` archives in bounded RAM (`~343–464 MiB` Peak RSS on a `24.32 GB` archive).
    - `zz.WithPathFilter` (`zz x <archive> <out> <paths...>`) seek-skips unneeded solid and streamed segments in `O(segments)` (returning `zz.ErrNoMatch` if no entries match), automatically redirecting excluded canonical donors when a matching clone is requested.
    - `zz.WithMaxOutput` bounds total cumulative bytes written to disk by `UnpackDir` independently of the in-memory `WithMaxMemory` working-set cap.

### Fixed & Improved
- **14.2× Faster AMD64 AVX2 `Cdf16` Decode + Adapt (`internal/cdf/simd_amd64.go`):**
  - Eliminated Go 1.27 `archsimd`'s legacy non-VEX SSE2 `MOVQ` emission inside variable `Int16x16.ShiftAllRight(rate)` (which triggered ~70-cycle hardware AVX-SSE transition stalls while `YMM` upper bits were live), replacing variable shifts with branchless pure-VEX `VPMULHW` + immediate `VPSRAW $1` tables, register-only `VPSHUFB` (`PermuteOrZero`) symbol-pair extraction, and full inlining (`BenchmarkMix3DecodeAdaptWarm3` on `AMD Ryzen 9 5900XT` jumps **14.2×** from `5.74 MB/s` to **`81.49 MB/s`** per core while remaining 100% bit-identical to scalar and ARM64 NEON).
- **Empty-Destination Fast Path & Disk Reader Pacing (`archive.go`, `archive_segmented.go`):**
  - Added an `O(1)` empty-destination precheck in `writeDirFiles` that skips `O(N)` per-entry `Lstat` syscalls on fresh extraction directories (`234,031` fewer syscalls on `223k`-file unpacks) and capped concurrent filesystem reader/cloner goroutines at `maxDiskIOWorkers = 8` to prevent seek thrashing on high-core-count machines.

## [v1.0.0-rc.3] - 2026-12-27

Final pre-`1.0.0` audit, memory, and edge-case hardening release candidate (**100% wire-compatible** with `v1.0.0-rc.1` / `rc.2` `ZFRM\x00\x02` and `ZARC\x00\x02`).

### Fixed & Hardened
- **Lower `-2` (`LevelDefault`) Peak RSS & Bounded Pool Retention (`internal/lz`, `zz.go`, `stream.go`, `archive.go`, `cmd/zz`):**
  - Fixed an off-by-window (`2 MiB + 256 KiB` cross-block warmup) threshold in `lz.Workspace` that previously pre-allocated `32 MiB`/worker `-3` ring-bucket tables at `-2` (`zz c -2` Peak RSS drops another **62 MiB** from `456.1 MiB` to **`393.9 MiB`**, now beating `7zz -mx=5`'s `397.9 MiB` while packing **7.8× faster**).
  - Capped pooled `[]uint32` worker arenas at `10 MiB`, trimmed `Reader` compressed-block buffers on `Close`/`Reset`, switched `CompressTo` to a bounded `O(workers)` sliding ring buffer with streaming `CRC-32C`, streamed `UnpackFiles(io.Reader)` block payloads after index verification, and unmapped CLI input archives prior to disk extraction.
- **Pre-`1.0.0` Security & Filesystem Edge-Case Hardening (`archive.go`, `zz.go`, `stream.go`, `internal/{cdf,deflate,exe,text}`, `cmd/zz`):**
  - Enforced concurrent unpack memory ceilings (`liveLen + streamLen` on FastCDC copy expansion and `streamLen + sum(origSize)` on `.zip` recipe reconstruction) and empty-frame concatenation metadata limits under `WithMaxMemory`.
  - Preserved pre-existing implicit ancestor directory permissions (e.g. `0500`) during `ExtractDir` without widening group/world bits, added APFS/NTFS case-insensitive preflight checks across file-vs-directory prefixes and explicit directories, and distinguished local filesystem conflicts (`fs.ErrExist` / `fs.ErrInvalid`) from corrupt archive data (`zz.ErrCorrupt`).
  - Added malformed `WordDict` (`nPref=255, nTwo=0`) bounds validation, overflow-safe `RansReader.Init` & unsigned ARM64/x86 `exe` span clamps, strict unused codec/lane flag rejection, strict-alignment `uint16` loads on non-x86/arm64 targets, `Reader.Close` `io.ErrClosedPipe` semantics, `0600`-safe atomic CLI temp files, Windows read-only atomic overwrite handling, clustered CLI short flags (`-3zq`, `-j4`), and symlink-aware `zz c` self-inclusion checks.
  - Synchronized [`docs/FORMAT.md`](docs/FORMAT.md) (`ArchARM64=1`/`ArchX86=2`, `deltaStride` `{1,2,3,4,8}`, `codecQuick <= 2 MiB`, `nMembers <= 262,144`, order-6 LZP, LSB-first Huffman, dynamic `WordDict`) and hardened CI/Release workflows (`GOARCH=386` test execution and gated release permissions).

## [v1.0.0-rc.2] - 2026-12-27

100% wire-compatible memory footprint and streaming throughput release candidate (`ZFRM\x00\x02` and `ZARC\x00\x02` bit-identical to `v1.0.0-rc.1`).

### Added
- **Zero-copy parallel stream encoder (`zz.CompressTo`):** Streams compressed blocks directly from an in-memory or read-only `mmap` slice to an `io.Writer` with bounded in-flight concurrency and zero batch-barrier tail stalls (**19%–35% faster `zz s`** on files `>= 8 MiB`).

### Changed & Improved
- **17%–32% Lower Peak RSS Across Packing, Unpacking, & Streaming:**
  - **Shared `[]uint32` BWT/LZ worker arena & scratch pooling (`zz.go`, `internal/text`, `internal/runs`, `internal/lz`):** Unified per-worker SA-IS suffix/LF arrays and LZ hash/ring-bucket tables onto a single shared `[]uint32` backing arena, added `runs.EncodeScratch` and `lz.EncodeWindowScratch` (with exact-fit `bytes.Clone` retention), and added `text.BWTDecodeParts` to eliminate all per-block `8 MiB` BWT encode/decode scratch allocations and intermediate header-prepend copies.
  - **LZ dead-buffer removal & lazy 1-bit decode taint (`internal/lz`):** Removed write-only encoder taint tracking, bypassed `pass1` context buffering on self-contained blocks, and replaced eager `[]bool` cross-block decode taint arrays with a lazy `[]uint64` bitset (`8×` smaller when triggered, `0 B` on self-contained blocks).
  - **Archive phase lifetime trimming & direct `io.Writer` streaming (`archive.go`):** Filtered `PackDir`-owned executables in-place, released intermediate corpus buffers (`files`, `preFiltered`, `stream`, `live`, `farIdx`) immediately at phase boundaries, streamed serialized archive blocks directly to `io.Writer`, ran `exe.FilterInverse` in-place on verified disjoint `stream` extents during `Unpack`, and pooled `Reader` compressed-block buffers.

## [v1.0.0-rc.1] - 2026-12-26

First `1.0` Release Candidate freezing the proposed `v1` Go library API (`package zz`) and wire formats (`ZFRM\x00\x02` streams and `ZARC\x00\x02` multi-file archives) for a 1-week community review window ahead of `v1.0.0`.

### Highlights
- **Candidate `v1.0` Stability Freeze:** Freezes exported `package zz` APIs (`Compress`, `Decompress`, `MaxCompressedLen`, `SIMDEnabled`, `NewWriter`, `NewReader`, `PackFiles`, `PackDir`, `ListArchive`, `UnpackFiles`, `UnpackBytes`, `UnpackDir`, `ExtractDir`, `OpenArchive`, and functional `Option`s) and both `ZFRM\x00\x02` / `ZARC\x00\x02` specifications ([`docs/FORMAT.md`](docs/FORMAT.md)) for final pre-`1.0` testing.
- **Release Engineering & Documentation:** Configured GoReleaser `skip_upload: auto` so pre-releases publish prebuilt `GOEXPERIMENT=simd` binaries on GitHub Releases while keeping Homebrew and Scoop pinned to the latest stable tag (`v0.2.0`) until `v1.0.0`; added the [docs/pareto.svg](docs/pareto.svg) Ratio vs. Throughput Pareto frontier chart to `README.md`.

## [v0.2.0] - 2026-12-26

100% wire-compatible compression ratio and throughput upgrade (`ZFRM\x00\x02` and `ZARC\x00\x02` unchanged).

### Changed & Improved
- **Compression Ratio (`archive.go`, `zz.go`, `internal/lz`):**
  - **Byte-granular bidirectional FastCDC:** 1-byte rolling gear-hash chunking with 8-probe lookup and backward + forward duplicate span extension (`-1.57 MB` on `zz -1` ARM64 toolchain binaries; `3.4% -> 10.1%` dedup on `GOROOT/src`).
  - **Solid archive ordering & binary MinHash clustering:** Directory-local `_test` stem pairing for source trees and deterministic 64-slot integer MinHash nearest-neighbor clustering for native executables.
  - **Stratified CSR `FarIndex` & optimal LZ parsing (`internal/lz/optimal.go`):** Alignment-invariant Bresenham-stratified CSR `FarIndex` (up to `192 MiB`), `256–512 KiB` cross-block sliding warmup, pure-integer Q4 symbol pricing, price-guided `rep[0]` lookahead at `-2`, and chunked forward-DP optimal parsing (`optLimit=2048`) with `gap 1..8` `rep[0]` bridging and `8 MiB` blocks at `-3` — beating `7zz -mx=5 -mmt=on` on `GOROOT/src` (`22.10 MB` vs `22.43 MB`) and beating `flanglet/kanzi-go -l 6` in-memory (`11.90%` vs `12.32%`).
  - **Adaptive `WordDict` gating:** Restricted `WordDict` token substitution to `<256 KiB` text blocks where dictionary pre-coding beats direct BWT+LZP+rANS (`-355 KB` and faster encode on `32 MB` Go source at `-2`).
- **Throughput, Allocations, & SIMD (`internal/cdf`, `internal/lz`, `internal/quick`, `internal/runs`, `internal/text`, `internal/exe`, `internal/delta`):**
  - **Branchless `RansReader` & fused `cdf` leaf kernels:** Integer-offset `RansReader.refill` (zero Go GC pointer write barriers), 4-step lazy scalar binary search (**+69% portable `-2` binary decode**), and fused ARM64 NEON & AMD64 AVX2 decode+adapt kernels (**+28–30% SIMD `-2` decode**).
  - **Hardware `IndexByte` taint scanning & zero-copy segments:** Assembly `bytes.IndexByte` untainted-range detection in `lz.DecodeWindowBudget` (**+42% SIMD / +83% portable cross-block window decode**) and zero-copy segment slicing across `quick`, `lz`, and `runs`.
  - **Branchless 64-bit 4-way `quick` Huffman & arena `WordDict`:** **+26–36% faster `-1` decode** (`3.22 GB/s` on 8 cores), single-`uint32` packed `BWTDecode` LF table, 8-byte SWAR `delta`/`exe` loops, and open-addressed arena `WordDict` cutting per-block dictionary heap allocations from **242,404 to 37** (and `3,169 to 31` on decode).
  - **Cache-line ring-bucket LZ matcher, 7-bit XOR hash tags, & `LevelBest` LZ gates:** Replaced linked-list `chain4` pointer chasing with contiguous 16/32-slot ring buckets + 7-bit XOR hash tags (rejecting 99.2% of hash collisions without memory fetches), 64-bit SWAR `tryGapRep0` zero-triplet detection, parallel 8-partition `BuildFarIndexEffort`, 4×/8× unrolled FastCDC, and zero-loss `EstimateWindowBytes` `-3` text/EXE gating (**2.1×–2.7× faster `-2` and `-3` compression**).

## [v0.1.1] - 2026-12-26

### Fixed
- **Archive `DeferredCopy` budget scaling (`archive.go`):** Sized cross-block LZ `DeferredCopy` memory accounting from remaining `WithMaxMemory` headroom (`maxMemory - liveLen`) and released deferred copy slices prior to deduplicated stream expansion, eliminating a false-positive `ErrLimitExceeded` when unpacking large (`70+ MB`) multi-binary or multi-file archives compressed at `-2`/`-3`.

### Added
- **Peer Benchmark Suite (`bench/` & `README.md`):** Added an isolated `bench/` sub-module (preserving zero external dependencies in the root `go.mod`) and comprehensive peer benchmark tables comparing `zz` against pure-Go libraries (`klauspost/compress` `zstd`/`s2`, `klauspost/pgzip`, `minio/minlz`, `pierrec/lz4/v4`, `flanglet/kanzi-go/v2`, `andybalholm/brotli`, `stdlib` `compress/gzip`) and standard CLI utilities (`7zz`, `zstd`, `lz4`, `gzip`, `brotli`, `bzip2`, `xz`).

## [v0.1.0] - 2026-12-26

Initial tagged public release of `zz` — a zero-dependency, pure-Go (`CGO_ENABLED=0`) content-aware multi-lane compression library and archiver.

### Added
- **Multi-Lane Compression Engine (`package zz`):**
  - `LevelFast` (`-1`): 2-way 4-byte hash LZ77 with 3 repeat offsets and 4-stream interleaved 11-bit canonical table Huffman (`internal/quick`), paired with automatic executable and delta pre-filtering.
  - `LevelDefault` (`-2`) & `LevelBest` (`-3`):
    - **Binary & structured lane (`internal/lz`, `internal/cdf`):** Hash-chain + lazy lookahead LZ77, cross-block 8-byte `FarIndex` anchors, stride-aware `Cdf16` online EM context mixing, and 4-state 32-bit rANS entropy coding.
    - **Text & source lane (`internal/text`, `internal/runs`):** Frequency-ranked `WordDict` preprocessing, order-4 `LZP`, induced-sorting SA-IS Burrows-Wheeler Transform (`N < 16 MiB`) with 4-way parallel LF-mapping checkpoints, and 3-state adaptive rANS run coding.
    - **Bijective pre-filters (`internal/exe`, `internal/delta`):** ARM64 (`B`/`BL`/`ADRP`) and x86-64 (`E8`/`E9`) machine-code branch target conversion and fixed-stride (`1, 2, 3, 4, 8, 16`) ZigZag delta filtering.
    - **Multi-file archive transforms (`archive.go`, `internal/deflate`):** Deterministic 2 MiB-sharded gear-hash FastCDC deduplication and optional `WithZipOpen` (`-z`) lossless RFC-1951 `.zip`/`.jar`/`.whl` DEFLATE decomposition via hop-rank replay.
  - **Optional Go 1.26+ Hardware SIMD:** `GOEXPERIMENT=simd` enables ARM64 NEON and runtime-detected AMD64 AVX2 acceleration while maintaining bit-identical output across all CPU architectures and worker counts.
- **Library API:**
  - Buffer API: `Compress`, `Decompress` (with concatenated multistream support and progressive header-bomb protection), `MaxCompressedLen`, `SIMDEnabled`.
  - Streaming API: `NewWriter` (`Write`, `Flush`, `Close`, `Reset`) and `NewReader` (`Read`, `Close`, `Reset`, `Multistream`).
  - Archive & `io/fs.FS` API: `PackFiles`, `PackDir`, `ListArchive` (index-only), `UnpackFiles`, `UnpackBytes`, `UnpackDir`, `ExtractDir`, and `OpenArchive` (`io/fs.FS`, `io/fs.ReadFileFS`, `io/fs.StatFS`, `net/http.FS` with HTTP `Range` and `Last-Modified` support), preserving file & directory permissions, UTC modification timestamps, and empty directories.
  - Options: `WithLevel`, `WithWorkers`, `WithBlockSize`, `WithZipOpen`, `WithMaxMemory`, `WithContext`.
- **Command-Line Tool (`cmd/zz`):**
  - Archive commands (`zz c`, `zz x` with selective path filters, `zz l` index-only listing, `zz t` integrity check) and stream commands (`zz s`, `zz d`), plus `zz version` / `--version`, `zz help` / `--help`, `--max-memory`, `-z` / `--open-zips`, `-j`, and `-q` / `--quiet`.
  - Automatic read-only `mmap` fast path for regular local files `>= 8 MiB` within `--max-memory` (kept strictly in `cmd/zz` so `package zz` remains `SIGBUS`-free).
- **Security & Wire Specification:**
  - Dual-model adversarial security audit remediations covering `WithMaxMemory` intermediate/metadata budgets, 32-bit overflow safety, pure-integer Q16 cross-ISA entropy determinism, `os.OpenRoot` extraction and directory-scan confinement, `O_CREATE|O_EXCL` case/Unicode collision detection, and fuzzing suites (`FuzzDecompress`, `FuzzOpenArchive`).
  - Full wire format specification in [`docs/FORMAT.md`](docs/FORMAT.md) and threat model in [`SECURITY.md`](SECURITY.md).
