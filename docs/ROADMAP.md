# `zz` Stability Guarantees & `v1.x` Roadmap

`zz` `v1.0` establishes a stable wire format, a zero-dependency pure-Go library API, and deterministic multi-lane compression across text, structured data, executables, and `.zip` containers. This document outlines **what `v1.0` locks down permanently**, **additive `v1.x` capabilities under exploration**, and **explicit non-goals**.

---

## 1. `v1.0` Stability & Compatibility Guarantees

Every `v1.x` release upholds five invariants:

1. **Backward-Compatible Wire Formats (`ZFRM\x00\x02` & `ZARC\x00\x02`):**
   All valid streams and archives produced by `v1.0` will continue to decode bit-for-bit across `v1.x`, enforced in CI by pinned golden fixtures ([`golden_test.go`](../golden_test.go)). Reserved format extension points (`frameFlags`, primary codec IDs `5..7`, archive lane ID `7`, and block `flags` bit `0x80` in [`docs/FORMAT.md`](FORMAT.md)) fail closed with `zz.ErrCorrupt` on older decoders rather than silently misdecoding.
2. **Go `1.x` Package API Compatibility:**
   Exported types, functions, and options in `package zz` follow semantic versioning compatibility across all `v1.x` releases.
3. **Zero External Dependencies & `CGO_ENABLED=0`:**
   The root [`go.mod`](../go.mod) depends solely on the Go standard library and compiles cleanly out of the box across macOS, Linux, Windows, BSD, and 32-bit or big-endian targets (`arm64`, `amd64`, `386`, `s390x`, `riscv64`).
4. **Bit-Identical Cross-ISA & Concurrency Determinism:**
   All pre-filters, entropy estimators, fixed-point probability mixers, and 2 MiB-sharded FastCDC chunkers operate strictly over integer arithmetic, producing identical compressed bytes regardless of CPU architecture, `GOEXPERIMENT=simd`, or `-j` worker count.
5. **Defense-in-Depth Security:**
   Progressive decompression bounded by `zz.WithMaxMemory`, end-to-end hardware Castagnoli `CRC-32C` verification on every block, index, file, and stream, `SIGBUS`-free library I/O, and kernel-confined `os.OpenRoot` filesystem traversal ([`SECURITY.md`](../SECURITY.md)).

---

## 2. Candidate Built-In Content Lanes (`v1.1+`)

Universal portability is a core strength of `.zz`: any standard `zz` CLI binary or `zz.Decompress` call should be able to unpack standard `.zz` files without hunting down external codec packages. New general-purpose content lanes are therefore planned as **built-in, pure-Go lanes** using the reserved primary codec slots (`5..7`) and pre-filter flags in [`docs/FORMAT.md`](FORMAT.md):

- **IEEE-754 Numeric, Columnar & Time-Series Lane:**
  Bit-exact integer/XOR pre-filtering (`Gorilla` / `Chimp`-style leading/trailing-zero XOR coding paired with monotonic delta-of-delta) for `float32`/`float64` arrays and 64-bit timestamp columns common in telemetry, scientific datasets, financial ticks, and columnar buffers—operating strictly on raw IEEE-754 integer bit patterns so cross-ISA determinism holds without floating-point drift (complementing `v1.0`'s fixed-stride `KindCol32` and `KindShuffle` filters).
- **Multi-Channel Raster & PCM Audio Pre-Filters:**
  Channel decorrelation (`YCoCg-R` / `Sub+Paeth`) for multi-channel RGBA/RGB uncompressed textures (`.bmp`, `.tga`, raw UI/game asset bundles) and 16/24-bit multi-channel PCM audio delta coding (building on `v1.0`'s 8/16-bit LOCO-I MED `Kind2D8`/`Kind2D16` predictors).
- **`riscv64` Machine-Code Branch Filter:**
  Extending `exeSpans` (`arch=4`) with bijective RISC-V PC-relative branch/jump (`JAL` / `AUIPC`) target conversion alongside the existing `arm64` (`arch=1`), 32-bit `x86` (`arch=2`), and 64-bit `x86-64` (`arch=3`) filters in [`internal/exe`](../internal/exe/exe.go).

---

## 3. Library & Archiver Ergonomics (`v1.x`)

All items below are strictly additive to `package zz` and `cmd/zz`:

- **Pre-Trained Small-Payload Dictionaries (`zz.WithDictionary`):**
  Corpus-trained and built-in preset dictionaries (seeding `WordDict`, LZ prefix windows, and initial `Cdf16` priors) for sub-4 KiB payloads—such as RPC messages, JSON/Protobuf records, and key-value store entries—where individual buffers are too small to amortize per-block adaptation.
- **Incremental Archive Sync & Delta Updates (`zz sync`):**
  Reusing `ZARC`'s deterministic 2 MiB-sharded gear-hash FastCDC chunk digests to update or append to existing `.zz` archives while re-encoding only modified chunks.
- **Seekable Single-Stream Random Access (`zz.OpenStream`):**
  An optional frame-trailer block seek table (signaled via `frameFlags`) enabling `io.ReadSeeker` and `io.ReaderAt` over standalone `ZFRM` streams—complementing `zz.OpenArchive`'s existing `O(1)` index-only `io/fs.FS` and `net/http.FS` random file access.
- **Opt-In In-Process Custom Go Codecs (`zz.WithCustomCodec`):**
  For closed-loop Go databases and storage engines where the same Go service controls both writer and reader and requires a domain-specific pre-filter or coder. Scoped strictly per call via `Option` (never global `init()` registries), gated by reserved block flag bit `0x80`, and automatically sandboxed inside `zz`'s outer `WithMaxMemory` budgets and post-decode `CRC-32C` verification.
- **`simd/archsimd` Graduation & Wider Vector Paths:**
  Tracking Go's `GOEXPERIMENT=simd` stabilization into the standard library without experimental build flags, alongside wider AVX-512 (`Int16x32` dual-CDF mixing) and vectorized histogram/match kernels.

---

## 4. Explicit Non-Goals

To keep `zz` fast, auditable, portable, and dependency-free, the following are intentional non-goals:

- **No `cgo` or third-party dependencies in root `go.mod`:** Foreign C bindings and external dependency trees complicate cross-compilation, supply-chain auditing, and reproducible builds.
- **No dynamic runtime plugins (`.so`, WASM guests, or external filter commands):** Allowing archive headers to load shared objects or invoke external processes introduces severe security risks and breaks static cross-platform portability.
- **No floating-point probability or transform math:** Any calculation whose rounding could vary across CPU architectures, FMA units, or compiler versions is excluded by design.
- **No custom archive encryption layer:** Cryptography belongs in dedicated, audited tools rather than ad-hoc archiver password schemes. For encrypted streams or archives, compose `zz.NewWriter` / `zz.NewReader` (or `cmd/zz` pipes) directly with [`age`](https://age-encryption.org) or Go's standard `crypto/cipher` AEAD primitives.

---

## Feedback & Prioritization

Prioritization across `v1.x` is driven by real-world corpora and production Go workloads. If you have a dataset, benchmark, or use case where one of the items above would unlock a major gain, open an issue or discussion on [`github.com/townsendmerino/zz`](https://github.com/townsendmerino/zz).
