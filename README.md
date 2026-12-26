# `zz` — Content-Aware Multi-Lane Compression & Archiving in Pure Go

[![Go Reference](https://pkg.go.dev/badge/github.com/townsendmerino/zz.svg)](https://pkg.go.dev/github.com/townsendmerino/zz)
[![CI](https://github.com/townsendmerino/zz/actions/workflows/ci.yml/badge.svg)](https://github.com/townsendmerino/zz/actions/workflows/ci.yml)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)

`zz` is a zero-dependency, pure-Go (`CGO_ENABLED=0`) lossless compression library and multi-file archiver. Instead of treating every file as an undifferentiated byte stream, `zz` classifies blocks and archive entries on the fly and routes them across specialized pre-filters and entropy coders—combining high-speed table-Huffman LZ77, context-mixed 16-lane rANS LZ, SA-IS Burrows-Wheeler + LZP + word-dictionary text modeling, bijective ARM64 & x86-64 machine-code branch filters, fixed-stride ZigZag delta filtering, gear-hash FastCDC deduplication, and bit-exact `.zip` DEFLATE container decomposition.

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
go get github.com/townsendmerino/zz@v0.1.0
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

## Benchmarks (Apple M1 Pro, 8 Cores, Disk-to-Disk)

| Dataset | `zz -1` (Fast) | `zz -2` (Default) | `zz -3` (Best) | `kanzi-go -l 3` | `kanzi-go -l 6` | `zstd -3 -T0` | `zstd -19 -T0` |
|---|---|---|---|---|---|---|---|
| **ARM64 Binaries** (71.50 MB, 7 files) | **23.75 MB** (33.2%)<br>`0.46s` / `0.13s` | **13.89 MB (19.4%)**<br>`1.55s` / `0.28s` | **13.74 MB (19.2%)**<br>`3.09s` / `0.23s` | 26.02 MB (36.4%)<br>`0.64s` / `0.55s` | 23.67 MB (33.1%)<br>`1.16s` / `0.81s` | 25.92 MB (36.3%)<br>`0.08s` / `0.28s` | 19.18 MB (26.8%)<br>`9.28s` / `0.18s` |
| **Go Stdlib `src`** (132.17 MB, 12,017 files) | **32.22 MB** (24.4%)<br>`0.67s` / `1.64s` | **23.80 MB (18.0%)**<br>`2.38s` / `2.04s` | **23.19 MB (17.55%)**<br>`6.26s` / `2.02s` | 29.67 MB (22.5%)<br>`1.50s` / `2.41s` | 24.86 MB (18.8%)<br>`2.36s` / `2.72s` | 30.13 MB (22.8%)<br>`0.74s` / `2.00s` | 23.56 MB (17.82%)<br>`11.50s` / `2.01s` |
| **Single `go-src.tar`** (142.03 MB, 1 file) | **34.13 MB** (24.0%)<br>`0.31s` / `0.19s` | **24.94 MB** (17.56%)<br>`1.51s` / `0.61s` | **24.13 MB** (16.99%)<br>`4.43s` / `0.50s` | 29.67 MB (20.9%)<br>`0.34s` / `0.26s` | 24.86 MB (17.51%)<br>`1.24s` / `0.78s` | 30.13 MB (21.2%)<br>`0.09s` / `0.18s` | 23.56 MB (16.59%)<br>`11.25s` / `0.12s` |
| **`GOMODCACHE` `.zip`s** (36.56 MB, 180 files) | **33.27 MB** (91.0%)<br>`0.11s` / `0.06s` | **23.58 MB (64.5%)** (`-z`)<br>`2.46s` / `0.76s` | **23.03 MB (63.0%)** (`-z`)<br>`5.80s` / `0.77s` | 31.72 MB (86.8%)<br>`0.29s` / `0.27s` | 32.12 MB (87.8%)<br>`1.21s` / `0.74s` | 31.65 MB (86.6%)<br>`0.11s` / `0.26s` | 31.14 MB (85.2%)<br>`5.29s` / `0.19s` |

*(Times shown are `pack / unpack` wall-clock seconds including disk I/O; single-stream baselines for directory datasets include `tar`.)*

---

## Documentation

- **Wire Format Specification:** [`docs/FORMAT.md`](docs/FORMAT.md) (`ZFRM\x00\x02` streams & `ZARC\x00\x02` multi-file archives)
- **Security Policy & Threat Model:** [`SECURITY.md`](SECURITY.md)
- **Release Notes:** [`CHANGELOG.md`](CHANGELOG.md)
- **API Reference:** [`pkg.go.dev/github.com/townsendmerino/zz`](https://pkg.go.dev/github.com/townsendmerino/zz)

## License

Licensed under the [Apache License, Version 2.0](LICENSE) (`Apache-2.0`). See [NOTICE](NOTICE) and [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) for third-party attributions and algorithmic acknowledgments.
