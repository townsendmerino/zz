# `zz` — Content-Aware Multi-Lane Compression & Archiving in Pure Go

[![Go Reference](https://pkg.go.dev/badge/github.com/townsendmerino/zz.svg)](https://pkg.go.dev/github.com/townsendmerino/zz)
[![CI](https://github.com/townsendmerino/zz/actions/workflows/ci.yml/badge.svg)](https://github.com/townsendmerino/zz/actions/workflows/ci.yml)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)

`zz` is a zero-dependency, pure-Go (`CGO_ENABLED=0`) lossless compression library and multi-file archiver. Instead of treating every file as an undifferentiated byte stream, `zz` classifies blocks and archive entries on the fly and routes them across specialized pre-filters and entropy coders—combining high-speed table-Huffman LZ77, division-free 4-state/4-alignment static tANS (`StaticANS`), context-mixed 16-lane rANS LZ, SA-IS Burrows-Wheeler + LZP + word-dictionary text modeling, bijective ARM64 branch & 64-bit `x86-64` instruction/displacement stream-splitting filters, structured fixed-stride column/byte-transpose & 2D MED spatial delta filters, gear-hash FastCDC deduplication, and bit-exact `.zip` DEFLATE container decomposition.

## Table of Contents

- [Introduction](#zz--content-aware-multi-lane-compression--archiving-in-pure-go)
- [Highlights](#highlights)
- [Installation](#installation)
  - [Go Library](#go-library)
  - [CLI (`zz`)](#cli-zz)
  - [TinyGo & WebAssembly](#tinygo--webassembly)
- [Compression Levels & Algorithm Routing](#compression-levels--algorithm-routing)
- [Go Library Usage](#go-library-usage)
  - [1. In-Memory Buffers (`Compress` / `Decompress`)](#1-in-memory-buffers-compress--decompress)
  - [2. Streaming `io.Writer` / `io.Reader`](#2-streaming-iowriter--ioreader)
  - [3. Multi-File Archives, Index Inspection, & `io/fs.FS`](#3-multi-file-archives-index-inspection--iofsfs)
  - [Configuration Options](#configuration-options)
- [CLI Reference (`cmd/zz`)](#cli-reference-cmdzz)
  - [Common CLI Examples](#common-cli-examples)
- [Benchmarks](#benchmarks-apple-m1-pro-8-cores)
  - [1. Multi-Dataset Overview (Disk-to-Disk)](#1-multi-dataset-overview-disk-to-disk)
  - [2. Pure-Go Library Peers (In-Memory API)](#2-pure-go-library-peers-in-memory-api-8-cores-goexperimentsimd)
  - [3. Standard CLI Compression Utilities (Disk-to-Disk)](#3-standard-cli-compression-utilities-disk-to-disk-8-cores)
  - [4. Memory Footprint (Peak RSS)](#4-memory-footprint-peak-rss-8-cores)
  - [5. Real-World Cross-OS Scale Test (24.32 GB ML Workspace)](#5-real-world-cross-os-scale-test-2432-gb-ml-workspace)
- [Documentation](#documentation)
- [License](#license)

## Highlights

- **Zero external dependencies:** Pure Go standard library only (`CGO_ENABLED=0`). Compiles out of the box across macOS, Linux, Windows, BSD, 32-bit/big-endian targets (`arm64`, `amd64`, `386`, `s390x`, `riscv64`), and **TinyGo** (`wasm`, `wasip1`, Linux) with zero overhead on standard Go.
- **Deterministic across platforms & worker counts:** Pure-integer entropy estimation, fixed-point probability mixing, and 2 MiB-sharded FastCDC chunking produce **bit-identical** compressed streams and archives regardless of CPU architecture (`arm64` vs. `amd64`), SIMD acceleration, or `-j` thread count.
- **Optional Go 1.27+ hardware SIMD:** Building with `GOEXPERIMENT=simd` activates ARM64 NEON or runtime-detected AMD64 AVX2 vector acceleration for 16-lane CDF updates and online EM probability mixing while preserving bit-exact wire compatibility.
- **Three clean Go APIs:**
  1. **Single-buffer:** `zz.Compress`, `zz.CompressTo`, `zz.Decompress`, `zz.MaxCompressedLen`
  2. **Streaming I/O:** `zz.NewWriter` (`io.WriteCloser`) and `zz.NewReader` (`io.ReadCloser`) with `Multistream` concatenation support
  3. **Multi-file archives & `io/fs.FS`:** `zz.PackDir`, `zz.PackFiles`, `zz.ListArchive` (index-only), `zz.VerifyArchive` (bounded-RAM integrity check), `zz.UnpackDir`, `zz.UnpackFiles`, `zz.UnpackBytes`, `zz.ExtractDir`, and `zz.OpenArchive` (implements `io/fs.FS`, `io/fs.ReadFileFS`, `io/fs.StatFS`, and `net/http.FS` with HTTP `Range` and `Last-Modified` support) — scaling seamlessly to multi-`10 GiB` workspaces and `> 4 GiB` single files in bounded memory
- **Defense-in-depth security:** End-to-end hardware Castagnoli CRC-32C verification on every block, index, file, and frame; progressive decompression against header bombs; strict `zz.WithMaxMemory` budgets; `SIGBUS`-free library I/O; and kernel-confined `os.Root` directory traversal on both packing and extraction.

---

## Installation

### Go Library

```bash
go get github.com/townsendmerino/zz@latest
```

### CLI (`zz`)

**Homebrew (macOS & Linux):**
```bash
brew install --cask townsendmerino/tap/zz
```

**Scoop (Windows):**
```powershell
scoop bucket add townsendmerino https://github.com/townsendmerino/scoop-bucket
scoop install zz
```

**From source (`go install`):**
```bash
# Standard portable build:
go install github.com/townsendmerino/zz/cmd/zz@latest

# With Go 1.27+ hardware SIMD acceleration (ARM64 NEON / AMD64 AVX2):
GOEXPERIMENT=simd go install github.com/townsendmerino/zz/cmd/zz@latest
```

### TinyGo & WebAssembly

`zz` supports **TinyGo 0.42+** (with Go 1.27+) for WebAssembly (`wasm`, `wasip1`) and Linux targets via compile-time build tags with zero performance impact on standard Go builds:

```bash
# Build a Go app importing github.com/townsendmerino/zz for browser WebAssembly:
tinygo build -target=wasm -no-debug -opt=2 -o app.wasm ./your/app

# Build the CLI for WASI (stream s/d and archive l/t commands):
tinygo build -target=wasip1 -no-debug -opt=2 -o zz.wasm ./cmd/zz

# Native Linux binary with TinyGo:
tinygo build -opt=2 -o zz ./cmd/zz
```

- **Supported APIs:** All buffer, streaming, and in-memory/stream archive APIs (`Compress`, `CompressTo`, `Decompress`, `NewWriter`, `NewReader`, `PackFiles`, `UnpackFiles`, `UnpackBytes`, `ListArchive`, `VerifyArchive`, and `OpenArchive` / `io/fs.FS`) produce bit-identical output to standard Go.
- **Disk directory APIs:** `PackDir`, `ExtractDir`, and `UnpackDir` return `errors.ErrUnsupported` under TinyGo because TinyGo's `os` package does not implement kernel-confined `os.Root`.
- **Tips:** Pass `zz.WithWorkers(1)` under TinyGo (TinyGo's cooperative scheduler runs on a single thread, so extra workers only allocate extra workspaces) and use `-opt=2` for speed or `-opt=z` for smallest `.wasm` size. Note that `zz`'s block sizes (`>= 64 KiB`) and lookup tables target WASM/WASI and hosted OS environments rather than bare-metal microcontrollers.

---

## Compression Levels & Algorithm Routing

| Level / Flag | Default Block | Active Transforms & Entropy Coders | Best For |
|---|---|---|---|
| `LevelFast` (`-1`) | `1 MiB` (`2 MiB` at `--fast-effort 2`) | Bijective ARM64/x86/x86-64 executable filter or structured column/2D/stride ZigZag delta + 2-way 4-byte hash LZ77 (`--fast-effort 2`: 4-way 4B + 2-way 8B + `rep[0..2]` 1-step lazy LZ77, 100% `-1` wire-compatible) + 4-stream interleaved 11-bit canonical table Huffman | Real-time caching, CI artifacts, fast disk backups (up to **4.8 GB/s** encode / **6.7 GB/s** decode per core in memory) |
| `LevelDefault` (`-2`) | `2 MiB` | **Text:** Shared `WordDict` + order-6 `LZP` + SA-IS `BWT` + 3-state adaptive rANS runs (with automatic mid-block LZ racing)<br>**Binaries/Structured:** ARM64/x86/x86-64 stream-splitting or verified column/2D/stride delta filter + L2-resident 8-way lazy LZ77 + cross-block 8-byte `FarIndex` + stride-aware `Cdf16` context mixing + 4-state 32-bit rANS (or `--static-ans`: division-free 4-state/4-alignment 11-bit static tANS at `2.2×–3.3×` binary speed) | Default general-purpose archiving, source trees, SDK distributions, mixed executable + asset bundles |
| `LevelBest` (`-3`) | `8 MiB` | Forward-DP optimal LZ parsing (`optLimit=2048`) with `rep[0]` gap-bridging, stratified CSR `FarIndex`, 512 KiB cross-block sliding warmup, and full BWT/LZP vs. LZ racing | Cold storage, release tarballs, maximum ratio while remaining faster than LZMA2/`7zz` |
| `WithZipOpen` (`-z`) | *(modifier)* | Losslessly cracks nested `.zip`/`.jar`/`.whl`/`.nupkg` RFC-1951 DEFLATE entries into raw payloads + compact hop-rank replay notes so content deduplicates across `.zip` boundaries, then reconstructs **bit-exact** `.zip` bytes on unpack | Go module caches, Java `.jar`/Maven trees, Python wheelhouse bundles |

In multi-file archives (`ZARC\x00\x02`), files are grouped by content affinity (source code -> markup/config -> native binaries -> cracked `.zip` payloads -> general binary) and passed through parallel 2 MiB-sharded gear-hash **FastCDC** deduplication before block compression. Workspaces exceeding `256 MiB` (or `maxMemory / 2`) or containing multi-GiB files automatically use 64-bit segmented `ZARC\x00\x02` (`archFlagSegmented`): whole-file duplicates across worktrees or builds collapse to **`0` payload bytes** (`entryFlagClone`), unique files pack into globally content-sorted `64 MiB` solid sub-archives, and `> 64 MiB` / `> 4 GiB` files stream in `64 MiB` (clamped to `maxMemory / 4`) multi-core `ZFRM` windows with seek-accelerated selective extraction. Incompressible high-entropy chunks automatically bypass compression into zero-expansion stored blocks.

---

## Go Library Usage

### 1. In-Memory Buffers (`Compress` / `Decompress`)

```go
package main

import (
	"fmt"
	"log"

	"github.com/townsendmerino/zz"
)

func main() {
	src := []byte("repeat me repeat me repeat me...")

	comp, err := zz.Compress(nil, src, zz.WithLevel(zz.LevelFast))
	if err != nil {
		log.Fatal(err)
	}

	// Decompress seamlessly handles single or back-to-back concatenated frames.
	plain, err := zz.Decompress(nil, comp, zz.WithMaxMemory(64<<20))
	if err != nil {
		log.Fatal(err)
	}
	fmt.Printf("raw=%d compressed=%d restored=%d\n", len(src), len(comp), len(plain))
}
```

### 2. Streaming `io.Writer` / `io.Reader`

Streams written by `zz.NewWriter` use the exact same `ZFRM\x00\x02` wire format as `zz.Compress` and decode in bounded `O(blockSize)` memory:

```go
w, err := zz.NewWriter(dstWriter, zz.WithLevel(zz.LevelDefault), zz.WithWorkers(4))
if err != nil {
	return err
}
if _, err := io.Copy(w, srcReader); err != nil {
	return err
}
if err := w.Close(); err != nil { // flushes final batch and writes 32-bit stream CRC-32C
	return err
}

r, err := zz.NewReader(srcStream, zz.WithMaxMemory(16<<20))
if err != nil {
	return err
}
defer r.Close()

// Optional: stop after a single frame without reading past its trailer on an io.ByteReader:
// r.Multistream(false)

plain, err := io.ReadAll(r)
```

Both `Writer.Reset(dst)` and `Reader.Reset(src)` reuse internal buffers across streams.

### 3. Multi-File Archives, Index Inspection, & `io/fs.FS`

```go
// Pack a directory tree (preserves file & directory permissions, UTC timestamps, and empty dirs):
if err := zz.PackDir(archiveOut, "./my-project",
	zz.WithLevel(zz.LevelDefault),
	zz.WithZipOpen(true),
	zz.WithContext(ctx),
); err != nil {
	log.Fatal(err)
}

// Inspect archive contents by reading ONLY the header + index (zero payload blocks read):
entries, err := zz.ListArchive(archiveFile)
if err != nil {
	log.Fatal(err)
}
for _, e := range entries {
	fmt.Printf("%v %10d %s\n", e.Mode, e.Size, e.Path)
}

// Verify all block, recipe, and per-file CRC-32C checksums in bounded memory:
files, totalBytes, err := zz.VerifyArchive(archiveReader, zz.WithMaxMemory(1<<30))
if err != nil {
	log.Fatal(err)
}

// Extract safely to disk (kernel-confined via os.OpenRoot; optional WithPathFilter seek-skips unneeded segments):
if err := zz.UnpackDir(archiveReader, "./restored",
	zz.WithMaxMemory(1<<30),
	zz.WithPathFilter("cmd", "docs/README.md"),
); err != nil {
	log.Fatal(err)
}

// Or mount directly in memory as an io/fs.FS (supports fs.WalkDir, html/template, and net/http.FS):
arch, err := zz.OpenArchive(archiveBytes)
if err != nil {
	log.Fatal(err)
}
http.Handle("/assets/", http.StripPrefix("/assets/", http.FileServer(http.FS(arch))))
```

### Configuration Options

- `zz.WithLevel(zz.LevelFast | zz.LevelDefault | zz.LevelBest)` — select compression level (default `LevelDefault`).
- `zz.WithFastEffort(1 | 2)` — select `LevelFast` (`-1`) matchfinder effort (`2` enables `2 MiB` blocks and a deeper 4-way 4B + 2-way 8B + 1-step lazy matchfinder cutting `-1` output size by `9%–15%` with zero wire-format change).
- `zz.WithStaticANS(true)` — use the fast division-free 4-state/4-alignment 11-bit static tANS binary backend (`codecStaticANS` / `laneStaticANS`) instead of context-mixed 16-lane adaptive rANS at `LevelDefault` (`-2`), trading `~1–3` percentage points on binaries for `2.2×` faster binary encode and `3.3×` faster binary decode.
- `zz.WithWorkers(n)` — cap concurrent worker goroutines (`<= 0` uses `runtime.NumCPU()`, clamped to `1024`).
- `zz.WithBlockSize(bytes)` — override uncompressed frame/archive block size (clamped to `[64 KiB, 16 MiB]`).
- `zz.WithZipOpen(true)` — enable lossless `.zip`/`.jar`/`.whl` DEFLATE decomposition in `PackFiles`/`PackDir`.
- `zz.WithMaxMemory(bytes)` — enforce a strict memory ceiling on uncompressed in-memory output, metadata tables, and block/segment working sets (default `1 GiB` in `package zz`, `2 GiB` in `cmd/zz`); returns `zz.ErrLimitExceeded` when exceeded.
- `zz.WithMaxOutput(bytes)` — cap cumulative bytes extracted to disk by `zz.UnpackDir` (defaults to `128 × WithMaxMemory` when unset or `<= 0`).
- `zz.WithPathFilter(paths...)` — restrict `zz.UnpackDir` to matching forward-slash file or directory prefixes, seek-skipping unrelated segments in segmented archives (returns `zz.ErrNoMatch` if no entries match).
- `zz.WithStrictPaths(true)` — return `zz.ErrInvalidPath` during `zz.PackDir` if an entry violates `zz`'s portable path rules instead of skipping it with a warning.
- `zz.WithWarningHandler(fn)` — receive non-fatal warning messages emitted during directory scanning (such as skipped non-portable filenames).
- `zz.WithContext(ctx)` — cancel in-flight compression, decompression, directory walking, verification, or extraction cleanly.

> **Permissions & extraction guarantees:** `zz.PackDir` and `zz.UnpackDir` preserve full POSIX permissions (`0000`–`0777`) regardless of the active process `umask`, and carry `setuid`, `setgid`, and `sticky` bits (`07000`), restoring those three special bits when extracting as `root` (`euid == 0`). When extracting into a non-empty directory, disk extraction stages outputs to sibling temporary files and publishes them atomically after checksum verification (while fresh empty ASCII destinations write directly via cached directory `os.Root` handles with full rollback tracking), so interrupted or failed runs never leave existing destination files missing or truncated.

---

## CLI Reference (`cmd/zz`)

```text
Archive commands:
  zz c [flags] <archive.zz> <input_path>         Create archive from file or directory
  zz x [flags] <archive.zz> <out_dir> [path...]  Extract archive (or selected paths) into directory
  zz l [flags] <archive.zz>                      List archive contents (reads index only)
  zz t [flags] <archive.zz>                      Verify archive integrity and CRC-32C checksums

Stream commands:
  zz s | compress   [flags] [input|-] [output|-]  Compress single stream
  zz d | decompress [flags] [input|-] [output|-]  Decompress single or concatenated stream

Other commands:
  zz version                                     Print version, toolchain, and SIMD status
  zz help                                        Show help text

Flags:
  -1, -2, -3              Compression level: Fast (-1), Default (-2), Best (-3)
  --fast-effort <1|2>     Matchfinder effort at -1 (2 = deeper 100% v1.0 wire-compatible quick)
  --static-ans            Use fast block-static 4-state/4-alignment tANS binary backend at -2
  -z, --open-zips         Losslessly decompose .zip/.jar/.whl DEFLATE entries for dedup
  --strict-paths          Fail instead of skipping non-portable relative paths during directory walks
  -j <N>                  Maximum worker goroutines (default: NumCPU)
  --max-memory <size>     Memory safety cap, e.g. 512M, 2G, 4G (default: 2G)
  -q, --quiet             Suppress timing and summary messages on stderr
  -V, --version           Print version information and exit
  -h, --help              Show help and exit
```

### Common CLI Examples

```bash
# Pack a source or binary directory at default level (-2):
zz c release.zz ./dist

# Pack a directory containing .zip/.whl/.jar files with lossless DEFLATE dedup:
zz c -3 -z modcache.zz "$GOMODCACHE/cache/download"

# List archive entries without reading payload blocks:
zz l release.zz

# Verify all block, stream, and per-file CRC-32C checksums:
zz t release.zz

# Extract the entire archive or only specific subtrees/files:
zz x release.zz ./out
zz x release.zz ./out bin/app docs/README.md

# Pipeline stream compression & concatenated stream decompression:
tar -cf - ./logs | zz s -1 - logs.tar.zz
zz d logs.tar.zz - | tar -xf -
```

> **Note on `mmap` I/O:** For regular files `>= 8 MiB` (within `--max-memory`), the `zz` CLI automatically uses a read-only `mmap` (`MAP_PRIVATE` on Unix, `FILE_MAP_READ` on Windows) fast path to eliminate userspace read copies on large archives and streams, falling back transparently to buffered reads on special files, pipes, or network mounts. The importable Go library `package zz` never `mmap`s files so long-running Go servers remain completely immune to `SIGBUS` faults from external file truncation.

---

## Benchmarks (Apple M1 Pro, 8 Cores)

![zz Pareto Frontier: Compression Ratio vs. Throughput](docs/pareto.svg)

All benchmarks below are reproducible from the isolated [`bench/`](bench/main.go) sub-module (`cd bench && GOEXPERIMENT=simd go run .`), keeping `zz`'s root [`go.mod`](go.mod) completely zero-dependency.

### 1. Multi-Dataset Overview (Disk-to-Disk)

| Dataset | `zz -1` (Fast) | `zz -2` (Default) | `zz -3` (Best) | `7zz -mx=5 -mmt=on` | `zstd -3 -T0` | `zstd -19 -T0` |
|---|---|---|---|---|---|---|
| **ARM64 Binaries** (71.72 MB, 7 files) | **22.23 MB** (31.0%)<br>`0.46s` / `0.06s` | **13.74 MB (19.2%)**<br>`0.86s` / `0.30s` | **12.67 MB (17.7%)**<br>`4.01s` / `0.28s` | 12.50 MB (17.4%)<br>`10.95s` / `0.53s` | 26.11 MB (36.4%)<br>`0.09s` / `0.14s` | 19.26 MB (26.9%)<br>`9.76s` / `0.14s` |
| **Go Stdlib `src`** (132.59 MB, 12,064 files) | **31.89 MB** (24.05%)<br>`0.74s` / `1.23s` | **23.47 MB (17.70%)**<br>`1.66s` / `1.60s` | **22.08 MB (16.65%)**<br>`9.05s` / `1.62s` | 22.43 MB (16.92%)<br>`21.43s` / `2.21s` | 30.93 MB (23.3%)<br>`6.16s` / `6.03s` | 24.24 MB (18.3%)<br>`16.28s` / `5.90s` |
| **Single `go-src.tar`** (170.00 MB, 1 file) | **35.12 MB** (20.7%)<br>`0.17s` / `0.10s` | **24.68 MB** (14.5%)<br>`1.47s` / `0.63s` | **22.94 MB (13.50%)**<br>`9.57s` / `0.81s` | 22.75 MB (13.38%)<br>`23.10s` / `0.88s` | 30.13 MB (17.7%)<br>`0.10s` / `0.18s` | 23.56 MB (13.86%)<br>`11.25s` / `0.14s` |
| **`GOMODCACHE` `.zip`s** (36.58 MB, 163 files) | **32.88 MB** (89.9%)<br>`0.10s` / `0.04s` | **22.26 MB (60.9%)** (`-z`)<br>`1.92s` / `0.65s` | **21.20 MB (58.0%)** (`-z`)<br>`8.32s` / `0.81s` | 31.10 MB (85.0%)<br>`4.12s` / `0.38s` | 31.76 MB (86.8%)<br>`0.12s` / `0.13s` | 31.14 MB (85.1%)<br>`5.29s` / `0.19s` |

*(Times shown are `pack / unpack` wall-clock seconds including disk I/O; single-stream baselines for directory datasets include `tar`.)*

### 2. Pure-Go Library Peers (In-Memory API, 8 Cores, `GOEXPERIMENT=simd`)

In-memory buffer/stream throughput (median of timed runs after warmup, full round-trip verified, multi-core concurrency enabled on every peer that supports it):

#### Workload A: Go Stdlib Source Corpus (32.00 MB)

| Go Library & Mode | Compressed | Ratio | Compress | Decompress |
|---|---:|---:|---:|---:|
| **`zz` `LevelFast` (`-1`)** | **5.69 MB** | **17.77%** | **1,628 MB/s** | **3,735 MB/s** |
| **`zz` `LevelFast` (`-1`, `WithFastEffort(2)`)** | **4.85 MB** | **15.14%** | **674 MB/s** | **3,639 MB/s** |
| **`zz` `LevelDefault` (`-2`, `WithStaticANS`)** | **4.00 MB** | **12.51%** | **149 MB/s** | **364 MB/s** |
| **`zz` `LevelDefault` (`-2`)** | **3.98 MB** | **12.43%** | **144 MB/s** | **349 MB/s** |
| **`zz` `LevelBest` (`-3`)** | **3.80 MB** | **11.88%** | **15 MB/s** | **181 MB/s** |
| `klauspost/compress/zstd` (Fastest) | 5.54 MB | 17.32% | 636 MB/s | 1,846 MB/s |
| `klauspost/compress/zstd` (Default) | 5.15 MB | 16.09% | 560 MB/s | 1,948 MB/s |
| `klauspost/compress/zstd` (Best) | 4.37 MB | 13.66% | 75 MB/s | 2,131 MB/s |
| `minio/minlz` (Fastest) | 7.12 MB | 22.25% | 3,000 MB/s | 9,567 MB/s |
| `minio/minlz` (Smallest) | 5.44 MB | 17.01% | 271 MB/s | 9,415 MB/s |
| `klauspost/compress/s2` (Default) | 7.74 MB | 24.19% | 3,452 MB/s | 1,656 MB/s |
| `pierrec/lz4/v4` (Fast) | 7.99 MB | 24.95% | 2,683 MB/s | 5,474 MB/s |
| `klauspost/pgzip` (Default) | 5.45 MB | 17.03% | 1,014 MB/s | 1,069 MB/s |
| `stdlib` `compress/gzip` (Default, 1T) | 5.33 MB | 16.67% | 182 MB/s | 415 MB/s |
| `andybalholm/brotli` (Default `q=6`, 1T) | 4.34 MB | 13.56% | 49 MB/s | 473 MB/s |
| `flanglet/kanzi-go/v2` (`-l 3` LZX+Huff) | 5.00 MB | 15.61% | 488 MB/s | 1,125 MB/s |
| `flanglet/kanzi-go/v2` (`-l 6` BWT+FPAQ) | 3.94 MB | 12.32% | 83 MB/s | 145 MB/s |

#### Workload B: ARM64 Native Toolchain Binaries (32.00 MB)

| Go Library & Mode | Compressed | Ratio | Compress | Decompress |
|---|---:|---:|---:|---:|
| **`zz` `LevelFast` (`-1`)** | **10.26 MB** | **32.07%** | **808 MB/s** | **2,533 MB/s** |
| **`zz` `LevelFast` (`-1`, `WithFastEffort(2)`)** | **9.33 MB** | **29.14%** | **354 MB/s** | **2,235 MB/s** |
| **`zz` `LevelDefault` (`-2`, `WithStaticANS`)** | **8.92 MB** | **27.87%** | **245 MB/s** | **1,509 MB/s** |
| **`zz` `LevelDefault` (`-2`)** | **7.80 MB** | **24.38%** | **113 MB/s** | **455 MB/s** |
| **`zz` `LevelBest` (`-3`)** | **7.13 MB** | **22.28%** | **14 MB/s** | **292 MB/s** |
| `klauspost/compress/zstd` (Fastest) | 11.52 MB | 35.99% | 549 MB/s | 1,259 MB/s |
| `klauspost/compress/zstd` (Default) | 10.90 MB | 34.08% | 397 MB/s | 1,304 MB/s |
| `klauspost/compress/zstd` (Best) | 9.46 MB | 29.57% | 30 MB/s | 1,203 MB/s |
| `minio/minlz` (Fastest) | 14.50 MB | 45.32% | 2,225 MB/s | 7,025 MB/s |
| `minio/minlz` (Smallest) | 11.86 MB | 37.06% | 159 MB/s | 5,993 MB/s |
| `klauspost/compress/s2` (Default) | 15.51 MB | 48.47% | 2,437 MB/s | 1,499 MB/s |
| `pierrec/lz4/v4` (Fast) | 15.15 MB | 47.33% | 1,972 MB/s | 5,396 MB/s |
| `klauspost/pgzip` (Default) | 11.13 MB | 34.78% | 530 MB/s | 580 MB/s |
| `stdlib` `compress/gzip` (Default, 1T) | 11.05 MB | 34.52% | 99 MB/s | 211 MB/s |
| `andybalholm/brotli` (Default `q=6`, 1T) | 9.10 MB | 28.44% | 24 MB/s | 210 MB/s |
| `flanglet/kanzi-go/v2` (`-l 3` LZX+Huff) | 10.31 MB | 32.23% | 574 MB/s | 1,626 MB/s |
| `flanglet/kanzi-go/v2` (`-l 6` BWT+FPAQ) | 9.51 MB | 29.71% | 74 MB/s | 98 MB/s |

### 3. Standard CLI Compression Utilities (Disk-to-Disk, 8 Cores)

End-to-end wall-clock archiving and extraction on macOS APFS (`zz` and `7zz` archive directories natively; stream compressors run piped with `tar`):

#### Directory A: ARM64 Toolchain Binaries (71.72 MB, 7 files)

| CLI Utility | Archive Size | Ratio | Pack (s) | Pack MB/s | Unpack (s) | Unpack MB/s |
|---|---:|---:|---:|---:|---:|---:|
| **`zz -1` (Fast)** | **22.23 MB** | **31.00%** | **0.46s** | **155 MB/s** | **0.06s** | **1,303 MB/s** |
| **`zz -1 --fast-effort=2`** | **20.32 MB** | **28.33%** | **0.24s** | **300 MB/s** | **0.07s** | **1,093 MB/s** |
| **`zz -2 --static-ans`** | **15.58 MB** | **21.72%** | **0.51s** | **141 MB/s** | **0.31s** | **235 MB/s** |
| **`zz -2` (Default)** | **13.74 MB** | **19.16%** | **0.77s** | **93 MB/s** | **0.29s** | **246 MB/s** |
| **`zz -3` (Best)** | **12.67 MB** | **17.67%** | **4.00s** | **18 MB/s** | **0.25s** | **286 MB/s** |
| `7zz -mx=5 -mmt=on` (7-Zip 26.06) | 12.50 MB | 17.43% | 10.95s | 7 MB/s | 0.53s | 135 MB/s |
| `7zz -mx=9 -mmt=on` (7-Zip Ultra) | 12.08 MB | 16.85% | 13.16s | 5 MB/s | 0.53s | 137 MB/s |
| `tar + lz4 -1` | 38.25 MB | 53.33% | 0.10s | 747 MB/s | 0.09s | 809 MB/s |
| `tar + lz4 -9` | 31.37 MB | 43.74% | 0.35s | 208 MB/s | 0.12s | 595 MB/s |
| `tar + zstd -1 -T0` | 28.20 MB | 39.32% | 0.08s | 895 MB/s | 0.12s | 620 MB/s |
| `tar + zstd -3 -T0` | 26.11 MB | 36.40% | 0.09s | 766 MB/s | 0.14s | 526 MB/s |
| `tar + zstd -19 -T0` | 19.26 MB | 26.85% | 9.76s | 7 MB/s | 0.14s | 508 MB/s |
| `tar + gzip -6` | 25.78 MB | 35.94% | 2.56s | 28 MB/s | 0.17s | 428 MB/s |
| `tar + brotli -q 6` | 22.58 MB | 31.48% | 1.60s | 45 MB/s | 0.32s | 222 MB/s |
| `tar + bzip2 -9` | 24.84 MB | 34.63% | 3.90s | 18 MB/s | 1.58s | 45 MB/s |
| `tar + xz -6 -T0` | 16.88 MB | 23.53% | 7.63s | 9 MB/s | 0.40s | 180 MB/s |

#### Directory B: Go Stdlib Source Tree (`GOROOT/src`, 132.59 MB, 12,064 files)

| CLI Utility | Archive Size | Ratio | Pack (s) | Pack MB/s | Unpack (s) | Unpack MB/s |
|---|---:|---:|---:|---:|---:|---:|
| **`zz -1` (Fast)** | **31.89 MB** | **24.05%** | **0.74s** | **179 MB/s** | **1.23s** | **108 MB/s** |
| **`zz -1 --fast-effort=2`** | **28.00 MB** | **21.12%** | **0.94s** | **142 MB/s** | **1.32s** | **101 MB/s** |
| **`zz -2 --static-ans`** | **24.14 MB** | **18.21%** | **1.63s** | **81 MB/s** | **1.55s** | **86 MB/s** |
| **`zz -2` (Default)** | **23.47 MB** | **17.70%** | **1.62s** | **82 MB/s** | **1.57s** | **84 MB/s** |
| **`zz -3` (Best)** | **22.08 MB** | **16.65%** | **8.93s** | **15 MB/s** | **1.62s** | **82 MB/s** |
| `7zz -mx=5 -mmt=on` (7-Zip 26.06) | 22.43 MB | 16.92% | 21.43s | 6 MB/s | 2.21s | 60 MB/s |
| `7zz -mx=9 -mmt=on` (7-Zip Ultra) | 21.56 MB | 16.26% | 31.81s | 4 MB/s | 2.21s | 60 MB/s |
| `tar + lz4 -1` | 52.14 MB | 39.33% | 7.50s | 18 MB/s | 5.85s | 23 MB/s |
| `tar + lz4 -9` | 40.37 MB | 30.45% | 6.51s | 20 MB/s | 5.99s | 22 MB/s |
| `tar + zstd -1 -T0` | 34.80 MB | 26.25% | 6.15s | 22 MB/s | 5.73s | 23 MB/s |
| `tar + zstd -3 -T0` | 30.93 MB | 23.33% | 6.16s | 22 MB/s | 6.03s | 22 MB/s |
| `tar + zstd -19 -T0` | 24.24 MB | 18.28% | 16.28s | 8 MB/s | 5.90s | 22 MB/s |
| `tar + gzip -6` | 34.43 MB | 25.97% | 7.28s | 18 MB/s | 5.81s | 23 MB/s |
| `tar + brotli -q 6` | 26.91 MB | 20.29% | 7.57s | 18 MB/s | 6.01s | 22 MB/s |
| `tar + bzip2 -9` | 28.17 MB | 21.25% | 14.22s | 9 MB/s | 7.05s | 19 MB/s |
| `tar + xz -6 -T0` | 23.43 MB | 17.67% | 9.89s | 13 MB/s | 5.83s | 23 MB/s |

### 4. Memory Footprint (Peak RSS, 8 Cores)

Measured via `/usr/bin/time -l` (`maximum resident set size`) on a **107.55 MiB** mixed corpus (`GOROOT/src/{net,crypto,cmd}` + `go` and `gofmt` ARM64 binaries, 8 worker threads; `zz --max-memory` enforces a configurable hard cap):

| CLI Utility & Mode | Compressed (% of tar) | Compress Time | Compress Peak RSS | Decompress Time | Decompress Peak RSS |
|---|---:|---:|---:|---:|---:|
| **`zz c -1`** (multi-file archive) | 21.95 MiB (20.41%) | **0.72s** | **313.2 MiB** | 1.62s | 210.1 MiB |
| **`zz c -2`** (multi-file archive) | **15.83 MiB (14.71%)** | **1.68s** | **393.9 MiB** | 1.85s | 373.8 MiB |
| **`zz c -3`** (multi-file archive) | **15.02 MiB (13.96%)** | **6.54s** | **802.6 MiB** | 1.91s | 422.0 MiB |
| **`zz s -1`** (single stream) | 24.02 MiB (22.33%) | **0.10s** | **147.9 MiB** | 0.32s | **34.5 MiB** |
| **`zz s -2`** (single stream) | 17.70 MiB (16.46%) | **0.85s** | **317.3 MiB** | 1.47s | **57.0 MiB** |
| **`zz s -3`** (single stream) | 16.50 MiB (15.34%) | **4.09s** | **589.4 MiB** | 1.49s | **145.7 MiB** |
| `7zz -mx=1` (archive) | 18.51 MiB (17.21%) | 0.85s | 57.5 MiB | 0.89s | 20.4 MiB |
| `7zz -mx=5` (archive) | 15.05 MiB (13.99%) | 13.09s | 397.9 MiB | 1.31s | 110.3 MiB |
| `7zz -mx=9` (archive) | 14.78 MiB (13.74%) | 16.16s | 790.4 MiB | 1.30s | 108.3 MiB |
| `zstd -3 -T0` (stream) | 22.10 MiB (20.55%) | 0.08s | 119.7 MiB | 0.16s | 7.8 MiB |
| `zstd -19 -T0` (stream) | 17.29 MiB (16.08%) | 9.74s | 455.0 MiB | 0.12s | 13.8 MiB |
| `xz -6 -T0` (stream) | 16.21 MiB (15.07%) | 5.78s | 590.6 MiB | 0.27s | 166.1 MiB |
| `xz -9 -T0` (stream) | 15.44 MiB (14.35%) | 25.03s | 797.9 MiB | 0.80s | 188.8 MiB |

### 5. Real-World Cross-OS Scale Test (`24.32 GB` ML Workspace)

End-to-end cross-OS archiving, verification, and round-trip extraction of a full **`24.32 GB`** (`24,315,360,488` B) [`goinfer`](https://github.com/townsendmerino/goinfer) development workspace (**`223,005` regular files, `11,026` directories**, including `.git` packfiles, multiple local worktrees, `.whl`/`.zip` artifacts, and **`3 × 4.25 GB` `model.safetensors` weights**) across **macOS Apple M1 Pro (`darwin/arm64` NEON, 8 cores, APFS)** and **Nobara Linux (`linux/amd64` AVX2, AMD Ryzen 9 5900XT 16C/32T, ext4 SSD)** — verified bit-for-bit via full-tree `SHA-256`:

#### Linux SSD Head-to-Head (`24.32 GB`, `223,005` Files — AMD Ryzen 9 5900XT, 16C/32T)

| Archiver & Mode | Archive Size | Ratio | Pack Time | Pack Speed | Pack Peak RSS | Unpack Time (`223k` files) | Unpack Speed |
|---|---:|---:|---:|---:|---:|---:|---:|
| **`zz c -1 -z` (Fast + `.zip` dedup)** | **`8.10 GB`** | **`33.32%`** | **`21.4s`** | **`1,134 MB/s`** | **`541.8 MiB`** | **`51.4s`** (`364.8 MiB` RSS) | **`473 MB/s`** |
| **`zz c -2 -z` (Default + `.zip` dedup)** | **`7.58 GB`** | **`31.18%`** | *(multi-lane rANS/BWT)* | — | bounded `64 MiB` segs | verified `100%` `CRC-32C` | — |
| `tar + zstd -3 -T0` | `17.23 GB` (`2.13×` larger) | `70.84%` | `21.5s` | `1,130 MB/s` | `303.5 MiB` | `103.1s` (`2.01×` slower) | `236 MB/s` |
| `7z a -mx=1 -mmt=on` | `16.67 GB` (`2.06×` larger) | `68.56%` | `162.7s` (`7.59×` slower) | `149 MB/s` | `428.5 MiB` | — | — |

#### Cross-OS Round-Trip Highlights (`macOS ARM64 NEON ↔ Linux AMD64 AVX2`)

- **Bounded-RAM `24.32 GB` Packing on 8-Core Laptop (`macOS M1 Pro`):** `zz c -1` packed all `223,005` files (including `> 4 GiB` `.safetensors` weights) to **`8.11 GB` (`33.34%`)** in **`61.6s` (`395 MB/s`)** at **`509.5 MiB` Peak RSS**; `zz l` listed all `234,031` archive entries from the front index in **`735 ms`** (`0` payload bytes read).
- **`1.90 GB/s` Integrity Verification & Bit-Exact Cross-OS Extraction:** `zz t` on Linux verified every block and per-file `CRC-32C` of the macOS-built archive in **`12.8s` (`1,904 MB/s`, `343.1 MiB` Peak RSS)**, and `zz x` restored all `223,005` files in **`51.4s`** with a **`100%` full-tree `SHA-256` match** against macOS.
- **Reverse `Linux (-2 -z, 7.58 GB) → macOS` Verification & Seek-Skipped Subtree Extraction:** `zz t` on macOS verified the Linux-built `-2 -z` archive in **`56.7s` (`429 MB/s`, `463.7 MiB` Peak RSS)**, and `zz x archive.zz ./out decoder cmd internal` seek-skipped `~20 GB` of unselected segments to extract `4.36 GB` (including `4.25 GB` `model.safetensors`) in **`34.8s`** (`478.4 MiB` Peak RSS, `100%` `SHA-256` match).

---

## Documentation

- **Engineering Deep Dive:** [`docs/DEEP_DIVE.md`](docs/DEEP_DIVE.md) (*Go `archsimd` 16-lane rANS, cache-line XOR-tagged LZ buckets, and bit-exact `.zip` cracking*)
- **Wire Format Specification:** [`docs/FORMAT.md`](docs/FORMAT.md) (`ZFRM\x00\x02` streams & `ZARC\x00\x02` multi-file archives)
- **Stability Guarantees & Roadmap:** [`docs/ROADMAP.md`](docs/ROADMAP.md) (`v1.0` invariants, candidate `v1.x` lanes, and non-goals)
- **Security Policy & Threat Model:** [`SECURITY.md`](SECURITY.md)
- **Release Notes:** [`CHANGELOG.md`](CHANGELOG.md)
- **API Reference:** [`pkg.go.dev/github.com/townsendmerino/zz`](https://pkg.go.dev/github.com/townsendmerino/zz)

## License

Licensed under the [Apache License, Version 2.0](LICENSE) (`Apache-2.0`). See [NOTICE](NOTICE) and [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) for third-party attributions and algorithmic acknowledgments.
