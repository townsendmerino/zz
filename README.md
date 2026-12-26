# `zz` — Content-Aware Multi-Lane Compression & Archiving in Pure Go

[![Go Reference](https://pkg.go.dev/badge/github.com/townsendmerino/zz.svg)](https://pkg.go.dev/github.com/townsendmerino/zz)
[![CI](https://github.com/townsendmerino/zz/actions/workflows/ci.yml/badge.svg)](https://github.com/townsendmerino/zz/actions/workflows/ci.yml)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)

`zz` is a zero-dependency, pure-Go (`CGO_ENABLED=0`) lossless compression library and multi-file archiver. Instead of treating every file as an undifferentiated byte stream, `zz` classifies blocks and archive entries on the fly and routes them across specialized pre-filters and entropy coders—combining high-speed table-Huffman LZ77, context-mixed 16-lane rANS LZ, SA-IS Burrows-Wheeler + LZP + word-dictionary text modeling, bijective ARM64 & x86-64 machine-code branch filters, fixed-stride ZigZag delta filtering, gear-hash FastCDC deduplication, and bit-exact `.zip` DEFLATE container decomposition.

## Table of Contents

- [Introduction](#zz--content-aware-multi-lane-compression--archiving-in-pure-go)
- [Highlights](#highlights)
- [Installation](#installation)
  - [Go Library](#go-library)
  - [CLI (`zz`)](#cli-zz)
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
- [Documentation](#documentation)
- [License](#license)

## Highlights

- **Zero external dependencies:** Pure Go standard library only (`CGO_ENABLED=0`). Compiles out of the box across macOS, Linux, Windows, BSD, and 32-bit or big-endian targets (`arm64`, `amd64`, `386`, `s390x`, `riscv64`).
- **Deterministic across platforms & worker counts:** Pure-integer entropy estimation, fixed-point probability mixing, and 2 MiB-sharded FastCDC chunking produce **bit-identical** compressed streams and archives regardless of CPU architecture (`arm64` vs. `amd64`), SIMD acceleration, or `-j` thread count.
- **Optional Go 1.26+ hardware SIMD:** Building with `GOEXPERIMENT=simd` activates ARM64 NEON or runtime-detected AMD64 AVX2 vector acceleration for 16-lane CDF updates and online EM probability mixing while preserving bit-exact wire compatibility.
- **Three clean Go APIs:**
  1. **Single-buffer:** `zz.Compress`, `zz.Decompress`, `zz.MaxCompressedLen`
  2. **Streaming I/O:** `zz.NewWriter` (`io.WriteCloser`) and `zz.NewReader` (`io.ReadCloser`) with `Multistream` concatenation support
  3. **Multi-file archives & `io/fs.FS`:** `zz.PackDir`, `zz.PackFiles`, `zz.ListArchive` (index-only), `zz.UnpackDir`, `zz.UnpackFiles`, `zz.UnpackBytes`, `zz.ExtractDir`, and `zz.OpenArchive` (implements `io/fs.FS`, `io/fs.ReadFileFS`, `io/fs.StatFS`, and `net/http.FS` with HTTP `Range` and `Last-Modified` support)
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

# With Go 1.26+ hardware SIMD acceleration (ARM64 NEON / AMD64 AVX2):
GOEXPERIMENT=simd go install github.com/townsendmerino/zz/cmd/zz@latest
```

---

## Compression Levels & Algorithm Routing

| Level / Flag | Default Block | Active Transforms & Entropy Coders | Best For |
|---|---|---|---|
| `LevelFast` (`-1`) | `1 MiB` | Bijective ARM64/x86-64 branch filter or stride ZigZag delta + 2-way 4-byte hash LZ77 (3 repeat offsets) + 4-stream interleaved 11-bit canonical table Huffman | Real-time caching, CI artifacts, fast disk backups (up to **3.0 GB/s** encode / **6.7 GB/s** decode per core in memory) |
| `LevelDefault` (`-2`) | `2 MiB` | **Text:** Shared `WordDict` + order-4 `LZP` + SA-IS `BWT` + 3-state adaptive rANS runs (with automatic mid-block LZ racing)<br>**Binaries/Structured:** ARM64/x86-64 or stride delta filter + hash-chain lazy LZ77 + cross-block 8-byte `FarIndex` + stride-aware `Cdf16` context mixing + 4-state 32-bit rANS | Default general-purpose archiving, source trees, SDK distributions, mixed executable + asset bundles |
| `LevelBest` (`-3`) | `4 MiB` | Deep 64-step LZ match chains, 2-step lazy lookahead, cross-block `FarIndex`, and full per-block BWT vs. LZ racing | Cold storage, release tarballs, maximum ratio without multi-second PAQ-class latency |
| `WithZipOpen` (`-z`) | *(modifier)* | Losslessly cracks nested `.zip`/`.jar`/`.whl`/`.nupkg` RFC-1951 DEFLATE entries into raw payloads + compact hop-rank replay notes so content deduplicates across `.zip` boundaries, then reconstructs **bit-exact** `.zip` bytes on unpack | Go module caches, Java `.jar`/Maven trees, Python wheelhouse bundles |

In multi-file archives (`ZARC\x00\x02`), files are grouped by content affinity (source code -> markup/config -> native binaries -> cracked `.zip` payloads -> general binary) and passed through parallel 2 MiB-sharded gear-hash **FastCDC** deduplication before block compression. Incompressible high-entropy chunks automatically bypass compression into zero-expansion stored blocks.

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

// Extract safely to disk (kernel-confined via os.OpenRoot):
if err := zz.UnpackDir(archiveReader, "./restored", zz.WithMaxMemory(1<<30)); err != nil {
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
- `zz.WithWorkers(n)` — cap concurrent worker goroutines (`<= 0` uses `runtime.NumCPU()`, clamped to `1024`).
- `zz.WithBlockSize(bytes)` — override uncompressed frame/archive block size (clamped to `[64 KiB, 16 MiB]`).
- `zz.WithZipOpen(true)` — enable lossless `.zip`/`.jar`/`.whl` DEFLATE decomposition in `PackFiles`/`PackDir`.
- `zz.WithMaxMemory(bytes)` — enforce a strict memory ceiling on uncompressed output, metadata tables, and block sizes (default `1 GiB` in `package zz`, `2 GiB` in `cmd/zz`); returns `zz.ErrLimitExceeded` when exceeded.
- `zz.WithContext(ctx)` — cancel in-flight compression, decompression, directory walking, or extraction cleanly.

---

## CLI Reference (`cmd/zz`)

```text
Archive commands:
  zz c [flags] <archive.zz> <input_path>         Create archive from file or directory
  zz x [flags] <archive.zz> <out_dir> [path...]  Extract archive (or selected paths) into directory
  zz l [flags] <archive.zz>                      List archive contents (reads index only)
  zz t [flags] <archive.zz>                      Verify archive integrity and CRC-32C checksums

Stream commands:
  zz s [flags] [input|-] [output|-]              Compress single stream
  zz d [flags] [input|-] [output|-]              Decompress single or concatenated stream

Other commands:
  zz version                                     Print version, toolchain, and SIMD status
  zz help                                        Show help text

Flags:
  -1, -2, -3              Compression level: Fast (-1), Default (-2), Best (-3)
  -z, --open-zips         Losslessly decompose .zip/.jar/.whl DEFLATE entries for dedup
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

All benchmarks below are reproducible from the isolated [`bench/`](bench/main.go) sub-module (`cd bench && GOEXPERIMENT=simd go run .`), keeping `zz`'s root [`go.mod`](go.mod) completely zero-dependency.

### 1. Multi-Dataset Overview (Disk-to-Disk)

| Dataset | `zz -1` (Fast) | `zz -2` (Default) | `zz -3` (Best) | `kanzi-go -l 3` | `kanzi-go -l 6` | `zstd -3 -T0` | `zstd -19 -T0` |
|---|---|---|---|---|---|---|---|
| **ARM64 Binaries** (71.50 MB, 7 files) | **23.75 MB** (33.2%)<br>`0.46s` / `0.06s` | **13.95 MB (19.5%)**<br>`1.45s` / `0.38s` | **13.79 MB (19.2%)**<br>`3.12s` / `0.40s` | 26.02 MB (36.4%)<br>`0.64s` / `0.55s` | 23.67 MB (33.1%)<br>`1.16s` / `0.81s` | 26.11 MB (36.4%)<br>`0.09s` / `0.15s` | 19.26 MB (26.9%)<br>`9.24s` / `0.12s` |
| **Go Stdlib `src`** (132.59 MB, 12,064 files) | **32.59 MB** (24.6%)<br>`1.14s` / `2.26s` | **23.98 MB (18.1%)**<br>`2.81s` / `2.74s` | **23.33 MB (17.6%)**<br>`6.38s` / `2.70s` | 29.67 MB (22.5%)<br>`1.50s` / `2.41s` | 24.86 MB (18.8%)<br>`2.36s` / `2.72s` | 30.93 MB (23.3%)<br>`6.20s` / `5.80s` | 24.24 MB (18.3%)<br>`16.02s` / `5.75s` |
| **Single `go-src.tar`** (142.03 MB, 1 file) | **34.13 MB** (24.0%)<br>`0.31s` / `0.19s` | **24.94 MB** (17.56%)<br>`1.51s` / `0.61s` | **24.13 MB** (16.99%)<br>`4.43s` / `0.50s` | 29.67 MB (20.9%)<br>`0.34s` / `0.26s` | 24.86 MB (17.51%)<br>`1.24s` / `0.78s` | 30.13 MB (21.2%)<br>`0.09s` / `0.18s` | 23.56 MB (16.59%)<br>`11.25s` / `0.12s` |
| **`GOMODCACHE` `.zip`s** (36.56 MB, 180 files) | **33.27 MB** (91.0%)<br>`0.11s` / `0.06s` | **23.58 MB (64.5%)** (`-z`)<br>`2.46s` / `0.76s` | **23.03 MB (63.0%)** (`-z`)<br>`5.80s` / `0.77s` | 31.72 MB (86.8%)<br>`0.29s` / `0.27s` | 32.12 MB (87.8%)<br>`1.21s` / `0.74s` | 31.65 MB (86.6%)<br>`0.11s` / `0.26s` | 31.14 MB (85.2%)<br>`5.29s` / `0.19s` |

*(Times shown are `pack / unpack` wall-clock seconds including disk I/O; single-stream baselines for directory datasets include `tar`.)*

### 2. Pure-Go Library Peers (In-Memory API, 8 Cores, `GOEXPERIMENT=simd`)

In-memory buffer/stream throughput (median of timed runs after warmup, full round-trip verified, multi-core concurrency enabled on every peer that supports it):

#### Workload A: Go Stdlib Source Corpus (32.00 MB)

| Go Library & Mode | Compressed | Ratio | Compress | Decompress |
|---|---:|---:|---:|---:|
| **`zz` `LevelFast` (`-1`)** | **5.69 MB** | **17.77%** | **1,312 MB/s** | **2,932 MB/s** |
| **`zz` `LevelDefault` (`-2`)** | **4.33 MB** | **13.52%** | **116 MB/s** | **359 MB/s** |
| **`zz` `LevelBest` (`-3`)** | **4.16 MB** | **12.99%** | **41 MB/s** | **298 MB/s** |
| `klauspost/compress/zstd` (Fastest) | 5.54 MB | 17.32% | 621 MB/s | 1,872 MB/s |
| `klauspost/compress/zstd` (Default) | 5.15 MB | 16.09% | 548 MB/s | 1,967 MB/s |
| `klauspost/compress/zstd` (Best) | 4.37 MB | 13.66% | 66 MB/s | 2,097 MB/s |
| `minio/minlz` (Fastest) | 7.12 MB | 22.25% | 2,859 MB/s | 9,377 MB/s |
| `minio/minlz` (Smallest) | 5.44 MB | 17.01% | 272 MB/s | 9,980 MB/s |
| `klauspost/compress/s2` (Default) | 7.74 MB | 24.19% | 3,409 MB/s | 1,681 MB/s |
| `pierrec/lz4/v4` (Fast) | 7.99 MB | 24.95% | 2,885 MB/s | 5,532 MB/s |
| `klauspost/pgzip` (Default) | 5.45 MB | 17.03% | 1,145 MB/s | 1,084 MB/s |
| `stdlib` `compress/gzip` (Default, 1T) | 5.33 MB | 16.67% | 188 MB/s | 420 MB/s |
| `andybalholm/brotli` (Default `q=6`, 1T) | 4.34 MB | 13.56% | 57 MB/s | 512 MB/s |
| `flanglet/kanzi-go/v2` (`-l 3` LZX+Huff) | 5.00 MB | 15.61% | 531 MB/s | 1,341 MB/s |
| `flanglet/kanzi-go/v2` (`-l 6` BWT+FPAQ) | 3.94 MB | 12.32% | 93 MB/s | 157 MB/s |

#### Workload B: ARM64 Native Toolchain Binaries (32.00 MB)

| Go Library & Mode | Compressed | Ratio | Compress | Decompress |
|---|---:|---:|---:|---:|
| **`zz` `LevelFast` (`-1`)** | **10.21 MB** | **31.92%** | **753 MB/s** | **1,955 MB/s** |
| **`zz` `LevelDefault` (`-2`)** | **7.87 MB** | **24.59%** | **57 MB/s** | **366 MB/s** |
| **`zz` `LevelBest` (`-3`)** | **7.72 MB** | **24.13%** | **20 MB/s** | **340 MB/s** |
| `klauspost/compress/zstd` (Fastest) | 11.52 MB | 35.99% | 535 MB/s | 1,277 MB/s |
| `klauspost/compress/zstd` (Default) | 10.90 MB | 34.08% | 396 MB/s | 1,326 MB/s |
| `klauspost/compress/zstd` (Best) | 9.46 MB | 29.57% | 35 MB/s | 1,235 MB/s |
| `minio/minlz` (Fastest) | 14.50 MB | 45.32% | 3,060 MB/s | 8,812 MB/s |
| `minio/minlz` (Smallest) | 11.86 MB | 37.06% | 208 MB/s | 7,405 MB/s |
| `klauspost/compress/s2` (Default) | 15.51 MB | 48.47% | 3,064 MB/s | 1,526 MB/s |
| `pierrec/lz4/v4` (Fast) | 15.15 MB | 47.33% | 2,535 MB/s | 5,491 MB/s |
| `klauspost/pgzip` (Default) | 11.13 MB | 34.78% | 691 MB/s | 592 MB/s |
| `stdlib` `compress/gzip` (Default, 1T) | 11.05 MB | 34.52% | 107 MB/s | 226 MB/s |
| `andybalholm/brotli` (Default `q=6`, 1T) | 9.10 MB | 28.44% | 26 MB/s | 213 MB/s |
| `flanglet/kanzi-go/v2` (`-l 3` LZX+Huff) | 10.31 MB | 32.23% | 530 MB/s | 1,940 MB/s |
| `flanglet/kanzi-go/v2` (`-l 6` BWT+FPAQ) | 9.51 MB | 29.71% | 78 MB/s | 104 MB/s |

### 3. Standard CLI Compression Utilities (Disk-to-Disk, 8 Cores)

End-to-end wall-clock archiving and extraction on macOS APFS (`zz` and `7zz` archive directories natively; stream compressors run piped with `tar`):

#### Directory A: ARM64 Toolchain Binaries (71.72 MB, 7 files)

| CLI Utility | Archive Size | Ratio | Pack (s) | Pack MB/s | Unpack (s) | Unpack MB/s |
|---|---:|---:|---:|---:|---:|---:|
| **`zz -1` (Fast)** | **23.80 MB** | **33.19%** | **0.46s** | **154 MB/s** | **0.06s** | **1,116 MB/s** |
| **`zz -2` (Default)** | **13.95 MB** | **19.45%** | **1.45s** | **49 MB/s** | **0.38s** | **188 MB/s** |
| **`zz -3` (Best)** | **13.79 MB** | **19.23%** | **3.12s** | **23 MB/s** | **0.40s** | **179 MB/s** |
| `7zz -mx=5 -mmt=on` (7-Zip 26.06) | 12.50 MB | 17.43% | 10.35s | 7 MB/s | 0.52s | 139 MB/s |
| `7zz -mx=9 -mmt=on` (7-Zip Ultra) | 12.08 MB | 16.85% | 12.49s | 6 MB/s | 0.50s | 144 MB/s |
| `tar + lz4 -1` | 38.25 MB | 53.33% | 0.09s | 799 MB/s | 0.13s | 553 MB/s |
| `tar + lz4 -9` | 31.37 MB | 43.74% | 0.33s | 218 MB/s | 0.12s | 577 MB/s |
| `tar + zstd -1 -T0` | 28.20 MB | 39.32% | 0.07s | 1,068 MB/s | 0.14s | 512 MB/s |
| `tar + zstd -3 -T0` | 26.11 MB | 36.40% | 0.09s | 788 MB/s | 0.15s | 488 MB/s |
| `tar + zstd -19 -T0` | 19.26 MB | 26.85% | 9.24s | 8 MB/s | 0.12s | 623 MB/s |
| `tar + gzip -6` | 25.78 MB | 35.94% | 2.48s | 29 MB/s | 0.18s | 410 MB/s |
| `tar + brotli -q 6` | 22.58 MB | 31.48% | 1.52s | 47 MB/s | 0.29s | 249 MB/s |
| `tar + bzip2 -9` | 24.84 MB | 34.63% | 3.81s | 19 MB/s | 1.52s | 47 MB/s |
| `tar + xz -6 -T0` | 16.87 MB | 23.53% | 7.41s | 10 MB/s | 0.41s | 176 MB/s |

#### Directory B: Go Stdlib Source Tree (`GOROOT/src`, 132.59 MB, 12,064 files)

| CLI Utility | Archive Size | Ratio | Pack (s) | Pack MB/s | Unpack (s) | Unpack MB/s |
|---|---:|---:|---:|---:|---:|---:|
| **`zz -1` (Fast)** | **32.59 MB** | **24.58%** | **1.14s** | **116 MB/s** | **2.26s** | **59 MB/s** |
| **`zz -2` (Default)** | **23.98 MB** | **18.09%** | **2.81s** | **47 MB/s** | **2.74s** | **48 MB/s** |
| **`zz -3` (Best)** | **23.33 MB** | **17.60%** | **6.38s** | **21 MB/s** | **2.70s** | **49 MB/s** |
| `7zz -mx=5 -mmt=on` (7-Zip 26.06) | 22.43 MB | 16.92% | 21.32s | 6 MB/s | 2.17s | 61 MB/s |
| `7zz -mx=9 -mmt=on` (7-Zip Ultra) | 21.56 MB | 16.26% | 28.36s | 5 MB/s | 2.22s | 60 MB/s |
| `tar + lz4 -1` | 52.14 MB | 39.32% | 7.04s | 19 MB/s | 5.66s | 23 MB/s |
| `tar + lz4 -9` | 40.37 MB | 30.45% | 6.39s | 21 MB/s | 5.80s | 23 MB/s |
| `tar + zstd -1 -T0` | 34.80 MB | 26.25% | 6.32s | 21 MB/s | 5.77s | 23 MB/s |
| `tar + zstd -3 -T0` | 30.93 MB | 23.33% | 6.20s | 21 MB/s | 5.80s | 23 MB/s |
| `tar + zstd -19 -T0` | 24.24 MB | 18.28% | 16.02s | 8 MB/s | 5.75s | 23 MB/s |
| `tar + gzip -6` | 34.43 MB | 25.97% | 7.44s | 18 MB/s | 5.86s | 23 MB/s |
| `tar + brotli -q 6` | 26.91 MB | 20.30% | 7.56s | 18 MB/s | 6.19s | 21 MB/s |
| `tar + bzip2 -9` | 28.17 MB | 21.25% | 14.44s | 9 MB/s | 7.25s | 18 MB/s |
| `tar + xz -6 -T0` | 23.43 MB | 17.67% | 9.55s | 14 MB/s | 6.20s | 21 MB/s |

---

## Documentation

- **Wire Format Specification:** [`docs/FORMAT.md`](docs/FORMAT.md) (`ZFRM\x00\x02` streams & `ZARC\x00\x02` multi-file archives)
- **Security Policy & Threat Model:** [`SECURITY.md`](SECURITY.md)
- **Release Notes:** [`CHANGELOG.md`](CHANGELOG.md)
- **API Reference:** [`pkg.go.dev/github.com/townsendmerino/zz`](https://pkg.go.dev/github.com/townsendmerino/zz)

## License

Licensed under the [Apache License, Version 2.0](LICENSE) (`Apache-2.0`). See [NOTICE](NOTICE) and [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) for third-party attributions and algorithmic acknowledgments.
