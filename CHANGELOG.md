# Changelog

All notable changes to `zz` are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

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
