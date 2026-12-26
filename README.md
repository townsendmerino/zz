# `zz` — Content-Aware Multi-Lane Compression & Archiving in Pure Go

`zz` is a zero-dependency, pure-Go (`CGO_ENABLED=0`) lossless compression library and multi-file archiver. It routes data automatically across specialized transforms and codecs—combining high-speed table-Huffman LZ77, context-mixed 16-lane rANS LZ, SA-IS Burrows-Wheeler + LZP + word-dictionary text modeling, bijective ARM64 & x86-64 machine-code filters, fixed-stride ZigZag delta filtering, FastCDC deduplication, and bit-exact `.zip` DEFLATE container cracking.

- **Zero dependencies:** Pure Go standard library only; works out of the box with `go get` and `go build` on every OS and architecture (`arm64`, `amd64`, `386`, `s390x`, `riscv64`).
- **Optional Go 1.27+ hardware SIMD:** Building with `GOEXPERIMENT=simd` automatically activates ARM64 NEON or runtime-detected AMD64 AVX2 vector acceleration while producing **100% bit-identical** compressed streams and archives.
- **Three clean Go interfaces:** Single-buffer (`zz.Compress` / `zz.Decompress`), streaming I/O (`zz.NewWriter` / `zz.NewReader`), and multi-file archives (`zz.PackDir` / `zz.UnpackDir` / `zz.OpenArchive` implementing `io/fs.FS`, `io/fs.ReadFileFS`, `io/fs.StatFS`, and `net/http.FS` with HTTP `Range` support).
- **End-to-end integrity & hardening:** Hardware-accelerated CRC-32C (`crc32.Castagnoli`) verification on every block, index, file, and stream, paired with kernel-confined `os.Root` directory extraction and configurable memory limits (`zz.WithMaxMemory`).

---

## Installation

### Library

```bash
go get github.com/townsendmerino/zz
```

### CLI (`zz`)

```bash
# Standard portable build:
go install github.com/townsendmerino/zz/cmd/zz@latest

# Optional Go 1.27+ hardware SIMD build (ARM64 NEON / AMD64 AVX2):
GOEXPERIMENT=simd go install github.com/townsendmerino/zz/cmd/zz@latest
```

---

## Go Library Usage

### 1. Buffer Compression (`Compress` / `Decompress`)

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

	plain, err := zz.Decompress(nil, comp)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Printf("raw=%d compressed=%d restored=%d\n", len(src), len(comp), len(plain))
}
```

### 2. Streaming `io.Writer` / `io.Reader`

Streams written by `zz.NewWriter` share the exact same self-framing format as `zz.Compress`, so they interoperate in either direction:

```go
w, err := zz.NewWriter(dstWriter, zz.WithLevel(zz.LevelDefault), zz.WithWorkers(4))
if err != nil {
	return err
}
if _, err := io.Copy(w, srcReader); err != nil {
	return err
}
if err := w.Close(); err != nil {
	return err
}

r, err := zz.NewReader(compressedReader)
if err != nil {
	return err
}
defer r.Close()
plain, err := io.ReadAll(r)
```

### 3. Multi-File Archives & `io/fs.FS`

```go
// Pack a directory tree (parallel FastCDC dedup + content-sorted lanes + optional .zip cracking):
if err := zz.PackDir(archiveFile, "./my-dir", zz.WithLevel(zz.LevelDefault), zz.WithZipOpen(true)); err != nil {
	log.Fatal(err)
}

// Extract safely to disk (kernel-confined via os.OpenRoot):
if err := zz.UnpackDir(archiveReader, "./out-dir"); err != nil {
	log.Fatal(err)
}

// Or mount directly in memory as a standard io/fs.FS (works with fs.WalkDir, http.FS, html/template):
arch, err := zz.OpenArchive(archiveBytes)
if err != nil {
	log.Fatal(err)
}
data, err := fs.ReadFile(arch, "cmd/app/main.go")
```

---

## CLI Usage

```text
Archive commands:
  zz c [-1|-2|-3] [-z] [-j N] <archive.zz> <input_path>   Create archive from file or directory
  zz x [-j N] <archive.zz> <output_dir>                   Extract archive into directory
  zz l <archive.zz>                                       List archive contents
  zz t [-j N] <archive.zz>                                Test archive integrity & checksums

Stream commands:
  zz s [-1|-2|-3] [-j N] [input|-] [output|-]             Compress stream
  zz d [-j N] [input|-] [output|-]                        Decompress stream
```

Flags:
- `-1` (`LevelFast`): High-speed 2-way LZ77 + 4-way 11-bit table Huffman + EXE/Delta pre-filters (up to **3.0 GB/s** compress and **6.7 GB/s** decompress per core on in-memory buffers).
- `-2` (`LevelDefault`): Balanced multi-lane compression (shared `WordDict` + LZP + SA-IS BWT + 3-state rANS runs on text; bijective ARM64/x86-64 filter + context-mixed 4-state rANS LZ + cross-block `FarIndex` on binaries).
- `-3` (`LevelBest`): Deeper match chains, 2-step lazy lookahead, and full BWT vs. cross-block LZ racing.
- `-z` (`--open-zips`): Losslessly cracks `.zip`/`.jar`/`.whl` DEFLATE members for global deduplication and recompression, reconstructing 100% bit-exact original `.zip` containers on extraction.

---

## Benchmarks (Apple M1 Pro, 8 Cores, Disk-to-Disk)

| Dataset | `zz -1` (Fast) | `zz -2` (Default) | `zz -3` (Best) | `kanzi-go -l 3` | `kanzi-go -l 6` | `zstd -3 -T0` | `zstd -19 -T0` |
|---|---|---|---|---|---|---|---|
| **ARM64 Binaries** (71.50 MB, 7 files) | **23.75 MB** (33.2%)<br>`0.46s` / `0.13s` | **13.89 MB (19.4%)**<br>`1.55s` / `0.28s` | **13.74 MB (19.2%)**<br>`3.09s` / `0.23s` | 26.02 MB (36.4%)<br>`0.64s` / `0.55s` | 23.67 MB (33.1%)<br>`1.16s` / `0.81s` | 25.92 MB (36.3%)<br>`0.08s` / `0.28s` | 19.18 MB (26.8%)<br>`9.28s` / `0.18s` |
| **Go Stdlib `src`** (132.17 MB, 12,017 files) | **32.22 MB** (24.4%)<br>`0.67s` / `1.64s` | **23.80 MB (18.0%)**<br>`2.38s` / `2.04s` | **23.19 MB (17.55%)**<br>`6.26s` / `2.02s` | 29.67 MB (22.5%)<br>`1.50s` / `2.41s` | 24.86 MB (18.8%)<br>`2.36s` / `2.72s` | 30.13 MB (22.8%)<br>`0.74s` / `2.00s` | 23.56 MB (17.82%)<br>`11.50s` / `2.01s` |
| **Single `go-src.tar`** (142.03 MB, 1 file) | **34.13 MB** (24.0%)<br>`0.31s` / `0.19s` | **24.94 MB** (17.56%)<br>`1.51s` / `0.61s` | **24.13 MB** (16.99%)<br>`4.43s` / `0.50s` | 29.67 MB (20.9%)<br>`0.34s` / `0.26s` | 24.86 MB (17.51%)<br>`1.24s` / `0.78s` | 30.13 MB (21.2%)<br>`0.09s` / `0.18s` | 23.56 MB (16.59%)<br>`11.25s` / `0.12s` |
| **`GOMODCACHE` `.zip`s** (36.56 MB, 180 files) | **33.27 MB** (91.0%)<br>`0.11s` / `0.06s` | **23.58 MB (64.5%)** (`-z`)<br>`2.46s` / `0.76s` | **23.03 MB (63.0%)** (`-z`)<br>`5.80s` / `0.77s` | 31.72 MB (86.8%)<br>`0.29s` / `0.27s` | 32.12 MB (87.8%)<br>`1.21s` / `0.74s` | 31.65 MB (86.6%)<br>`0.11s` / `0.26s` | 31.14 MB (85.2%)<br>`5.29s` / `0.19s` |

*(Times shown are `pack / unpack` wall-clock seconds including disk I/O; directory baselines include `tar`.)*

---

## License

Licensed under the [Apache License, Version 2.0](LICENSE) (`Apache-2.0`). See [NOTICE](NOTICE) and [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) for third-party attributions.

