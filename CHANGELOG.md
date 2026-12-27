# Changelog

All notable changes to `zz` are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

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
