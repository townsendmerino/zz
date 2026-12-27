# Three Tricks Inside `zz`: Go's `archsimd` rANS, Cache-Line XOR-Tagged LZ, and Bit-Exact `.zip` Cracking

> How a zero-dependency, pure-Go (`CGO_ENABLED=0`) compressor matches 7-Zip's compression ratios at 2.5× the speed, mounts compressed archives directly as `io/fs.FS`, and shrinks Go module caches to 58% while restoring bit-exact `.zip` SHA-256s.

Most general-purpose compressors force every input byte through a single pipeline. That design is clean, universal—and leaves a lot of performance on the table when archiving real software trees containing native ARM64/x86 binaries, Go/TypeScript source code, JSON/columnar data, and nested `.zip`, `.jar`, or `.whl` artifacts.

While building **[`zz`](../README.md)**—a zero-dependency, `CGO_ENABLED=0` compression library and deduplicating archiver in pure Go—the goal was to push both axes of the ratio/throughput Pareto curve without dropping into C or hand-rolled Plan 9 assembly:

- At `-1` (`LevelFast`), compress native ARM64 binaries to **31.9%** at **836 MB/s** and decompress at **2,331 MB/s** in memory (or **3,224 MB/s** on Go source), simultaneously smaller and faster than pure-Go `zstd`.
- At `-2` and `-3`, match `7zz -mx=5` ratios (**16.7%–17.7%** on `GOROOT/src` and toolchain binaries) while packing **2.4–2.7× faster**, and mount `.zz` archives directly in Go servers via `io/fs.FS` and `net/http.FS`.
- Guarantee **100% bit-identical output** across `arm64`, `amd64`, `386`, and big-endian `s390x` regardless of SIMD support or `-j` thread count.

![zz Pareto Frontier: Compression Ratio vs. Throughput](pareto.svg)

Under the hood, `zz` routes blocks across specialized pre-filters (bijective ARM64 `BL`/`B` and x86-64 `E8`/`E9` branch target filters in [`internal/exe`](../internal/exe/exe.go), auto-detected fixed-stride ZigZag deltas in [`internal/delta`](../internal/delta/delta.go)), a linear-time SA-IS Burrows-Wheeler + order-4 LZP + arena word-dictionary text lane in [`internal/text`](../internal/text), and a multi-stage LZ77 + entropy-coding lane:

```mermaid
flowchart LR
    In["Input Stream / Directory"] --> CDC["2 MiB-Sharded FastCDC + Zip Cracker (-z)"]
    CDC --> Cls["Integer Entropy & Content Classifier"]
    Cls -->|"High Entropy"| St["Zero-Expansion Stored Block"]
    Cls -->|"Fast (-1)"| Qk["Branch/Delta Filter + 2-Way LZ + 4x Table Huffman"]
    Cls -->|"Text (-2 / -3)"| Tx["Arena WordDict + Order-4 LZP + SA-IS BWT + rANS"]
    Cls -->|"Binary / Structured (-2 / -3)"| Lz["Branch/Delta + Ring-Bucket / DP-Optimal LZ + 16-Lane SIMD rANS"]
```

Here are the three engineering tricks inside `zz` that bought the biggest wins in pure Go.

---

## Trick 1: 16-Lane Context-Mixed rANS Using Go's `simd/archsimd` (With Zero Float Drift)

At `-2` and `-3`, `zz`'s binary and structured-data lane ([`internal/lz`](../internal/lz/lz.go) + [`internal/cdf`](../internal/cdf/cdf.go)) models literals and LZ match tokens using **context-mixed Asymmetric Numeral Systems (4-state 32-bit rANS)**. For every literal byte, `zz` blends predictions from up to three contexts:
1. The expected byte from the most recent repeat match offset (`rep[0]`),
2. The immediately preceding byte (`order-1`), and
3. The stride-correlated byte (`pos - stride`, auto-detected across strides `2..32` for structs, tables, and instruction words).

Updating and mixing 256-symbol cumulative distribution functions (CDFs) per byte in pure Go would normally crawl at single-digit MB/s. The fix is to factor every byte into two 4-bit nibbles:

```go
// internal/cdf/cdf.go
type Cdf16 struct {
	C [16]uint16 // 15-bit cumulative probabilities (ProbOne = 32768)
}

type CdfByte struct {
	High Cdf16
	Low  [16]Cdf16
}
```

Sixteen `uint16` lanes occupy **32 bytes**—which happens to fit **one 256-bit AVX2 register** (`archsimd.Int16x16`) on x86-64 or **two 128-bit NEON registers** (`archsimd.Int16x8`) on ARM64.

With Go's experimental `GOEXPERIMENT=simd` (`simd/archsimd` package), updating an adaptive 16-symbol CDF after observing symbol `s` compiles straight down to vector instructions in pure Go—no `.s` assembly files, no `cgo`, and full Go compiler register allocation. On AMD64 ([`internal/cdf/simd_amd64.go`](../internal/cdf/simd_amd64.go), guarded by runtime `archsimd.X86.AVX2()`):

```go
func adaptVecAVX2(m *Cdf16, st archsimd.Int16x16, rate uint64) {
	p := (*[16]int16)(unsafe.Pointer(&m.C[0]))
	v := archsimd.LoadInt16x16Array(p)
	v.Add(st.Sub(v).ShiftAllRight(rate)).StoreArray(p)
}
```

On ARM64 ([`internal/cdf/simd_arm64.go`](../internal/cdf/simd_arm64.go)), NEON lacks an immediate variable-shift instruction, instead shifting right when fed negative lane counts via `SSHL`. Precomputing an 8-row `negShiftTable` turns variable warm-up adaptation into two vector ops per half-CDF.

Even rANS **symbol decoding**—finding which of the 16 cumulative probability intervals contains the 15-bit rANS slot `v`—avoids scalar binary search on AVX2 by comparing all 16 thresholds in parallel and counting trailing zeros on the sign-bit mask:

```go
gt := res.AsInt16x16().Greater(archsimd.BroadcastInt16x16(int16(v))).ToInt16x16().AsInt8x32()
gtMask32 := gt.Less(archsimd.BroadcastInt8x32(0)).ToBits()
s = uint32((bits.TrailingZeros64(uint64(gtMask32)|(uint64(1)<<32)) >> 1) - 1)
```

> [!IMPORTANT]
> **Cross-ISA Determinism:** Every CDF adaptation, online EM weight update (`Weights.Learn2` / `Learn3`), and mixture blend (`MulHigh` on AVX2, `MulWidenLo` + `ConcatOdd` on NEON) is defined over exact 15/16-bit integer fixed-point arithmetic—zero floating-point operations exist anywhere in `zz`. Building without `GOEXPERIMENT=simd` falls back to `AdaptScalar` ([`internal/cdf/simd_generic.go`](../internal/cdf/simd_generic.go)) and produces **the exact same SHA-256 compressed bytes** on `arm64`, `amd64`, `386`, and `s390x`.

---

## Trick 2: Cache-Line Ring Buckets With Single-Instruction XOR Tag Filtering

In high-ratio LZ encoders ([`internal/lz/optimal.go`](../internal/lz/optimal.go)), match finding dominates CPU time. Traditional `zlib`- and `zstd`-style hash chains (`pos = chain[pos & mask]`) suffer from two painful bottlenecks on modern CPUs:
1. **Pointer-chasing cache misses:** Every hop jumps to an older position in `chain[]`, stalling on L2/L3 latency before you even touch the input buffer.
2. **False-positive buffer loads:** Even if a hash bucket holds a valid index, dereferencing `stream[cand]` to check for a match incurs *another* random cache miss across an 8 MiB window whenever two unrelated 4-byte sequences collide in the same hash bucket.

`zz` replaces pointer chains in its `-2` and `-3` optimal parser with **flat, cache-line-sized ring buckets** (`16 × uint32` = `64 B` = 1 cache line at `-2`; `32 × uint32` = `128 B` = 2 adjacent cache lines at `-3`). Every candidate for a hash bucket sits contiguously in L1 once fetched, and a single `_ = bkt[31]` hint lets the Go compiler prove every loop access bounds-check-free.

Better yet, each `uint32` slot packs **two fields**:
- **Bits `0..24` (`25` bits):** `rel1 = (pos - base) + 1`, a 1-based relative offset covering up to 32 MiB (`0` means empty).
- **Bits `25..31` (`7` bits):** `tag4`, an independent 7-bit hash fingerprint of the 4-byte sequence (`tag4 = hash_hi & 0xFE000000`).

When scanning a bucket at position `p` (where `rel1m1 = uint32(p - base)`), `zz` validates **non-emptiness**, **7-bit fingerprint equality**, and **causality (`cand < p`)**—while simultaneously extracting the 0-based offset `x`—in a single unsigned subtraction and compare:

```go
// internal/lz/optimal.go
if x := (bkt[i] ^ tag4) - 1; x < rel1m1 {
	cand := base + int(x)
	if s[cand+bestLen] == tailByte && binary.LittleEndian.Uint32(s[cand:]) == u4 {
		ml := 4 + matchLenStream(s, cand+4, p+4, mEnd)
		// ...
	}
}
```

Why does `(bkt[i] ^ tag4) - 1 < rel1m1` cover every edge case without extra branches?
- **Tag mismatch:** `bkt[i] ^ tag4` leaves at least one bit set in bits `25..31`. Because any populated slot has `rel1 >= 1` in its low 25 bits, subtracting `1` **cannot borrow** out of bits `25..31`. Thus `x >= (1 << 25)`, which is guaranteed `>= rel1m1`.
- **Empty slot (`bkt[i] == 0`):** If `tag4 != 0`, `(0 ^ tag4) - 1` still has high bits `>= (1 << 25)` (even when borrowing `1` from bit 25, `(1<<25) - 1 == 0x01FFFFFF >= rel1m1`). If `tag4 == 0`, `0 - 1` wraps in unsigned arithmetic to `0xFFFFFFFF >= rel1m1`.
- **Tag match:** `bkt[i] ^ tag4` zeroes the top 7 bits, leaving `cand_rel1`. Subtracting `1` yields `x = cand - base`, and `x < rel1m1` checks `cand < p`.

Over **99.2%** of hash collisions die in registers without ever touching `s[cand]`, and survivors still pass a 1-byte `s[cand+bestLen] == tailByte` guard before loading the 4-byte word. Beyond the local block window, `zz` pairs these ring buckets with a parallel **Bresenham-stratified CSR `FarIndex`** ([`internal/lz/lz.go`](../internal/lz/lz.go)) indexing 8-byte anchors across up to 192 MiB of earlier archive blocks, plus `rep[0]` literal-gap bridging inside the forward-DP parser.

---

## Trick 3: Cracking `.zip` / `.jar` / `.whl` Containers With Hop-Rank Replay Notes

Try compressing a Go module download cache (`$GOMODCACHE/cache/download`), a Maven `.jar` repository, or a Python wheelhouse with `7zz -mx=5` or `zstd -19`. On 163 real `GOMODCACHE` `.zip` files (`36.58 MB`), both `7zz` and `zstd -19` hit a wall at **31.1 MB (85.0%)**.

The reason is straightforward: 20 point-releases of the same dependency share 95% identical source code, *except* every `.zip` file already ran DEFLATE independently on each entry. Pre-compressed DEFLATE bitstreams look like pseudorandom noise to FastCDC chunkers and outer LZ matchers.

If you simply unzip everything before archiving and re-zip on extraction, you break cryptographic verification: Go's `go.sum`, Maven checksums, and wheel signatures verify the **exact SHA-256 of the outer `.zip` file**. And RFC 1951 DEFLATE is famously non-canonical—`zlib -6`, Go's `compress/flate`, Info-ZIP, and `libdeflate` all emit different dynamic Huffman trees, different lazy-match decisions, arbitrary padding bits before stored blocks, and even two legal encodings for match length `258` (symbol `285` with `0` extra bits vs. symbol `284` with `5` extra bits = `31`).

When invoked with `-z` (`zz.WithZipOpen(true)`), `zz`'s [`internal/deflate/replay.go`](../internal/deflate/replay.go) cracks each `.zip` entry into **raw uncompressed bytes** (which immediately deduplicate across `.zip` boundaries via FastCDC and compress with BWT/rANS) plus a tiny **replay-notes sidecar** that guarantees bit-exact RFC 1951 reconstruction:

1. **Preserve framing quirks verbatim:** Block headers (dynamic Huffman code-length trees), non-zero byte-alignment padding bits (`padBits`, `tailPad`), and `use284` length-258 flags are recorded at exact bit offsets.
2. **Predict matches with a lightweight reference encoder:** As `CrackDeflate` walks the original token stream, it runs a deterministic 32 KiB lazy-LZ77 predictor (`lzPredictor`, auto-selecting `minMatch=3` vs. `4`). Whenever the original encoder made the same literal or `(length, distance)` choice—which happens on the vast majority of tokens—`zz` simply increments `okRun++`. Hundreds of tokens collapse into a single `uvarint`.
3. **Encode distance divergences as hash-chain hop ranks:** When the original encoder picked a *different* valid match distance `tkDist`, encoding `tkDist` directly would cost up to 15 bits. Instead, `zz` walks the predictor's own hash chain at `rawPos` (`pred.findHop(raw, rawPos, tkDist)`). Almost every alternative match chosen by another DEFLATE implementation sits within **1 to 15 hops** down the same hash chain—collapsing a 15-bit distance into a 4-bit hop rank.
4. **Verify before trusting:** Before accepting a cracked entry, `CrackDeflate` runs `ReplayDeflate` in memory and checks `bytes.Equal(rebuilt, comp)` (and aborts cracking if `notes` ever exceeds 55% of `comp`, storing the original bytes untouched).

On that same 36.58 MB `GOMODCACHE` `.zip` corpus, `zz c -3 -z` drops the archive from 31.1 MB (`7zz`) down to **21.20 MB (58.0%)**—and `zz x` restores every `.zip` with a **bit-identical SHA-256**.

---

## Serving Archives Directly From Memory (`io/fs.FS` & `os.OpenRoot`)

Because `zz` was designed Go-first rather than ported from a C CLI, two runtime details shaped the library API ([`archive.go`](../archive.go)):

- **Zero-extraction `net/http.FS` & `io/fs.FS`:** `zz.OpenArchive(bytes)` parses only the validated archive footer/index and implements `io/fs.FS`, `io/fs.ReadFileFS`, and `io/fs.StatFS`, letting Go binaries embed or serve compressed asset bundles (complete with `http.FileServer` `Range` requests) without unpacking to disk.
- **`SIGBUS` isolation & `os.OpenRoot` confinement:** `package zz` never `mmap`s files, keeping long-running Go servers immune to fatal `SIGBUS` crashes if an external process truncates an archive; the [`cmd/zz`](../cmd/zz/main.go) CLI enables a read-only `>= 8 MiB` `mmap` fast path for local regular files. On disk extraction and packing, directory trees are confined at the kernel level using Go's `os.OpenRoot` alongside progressive decompression budgets (`zz.WithMaxMemory`) and end-to-end hardware Castagnoli CRC-32C verification.

---

## Reproduce Locally in 60 Seconds

`zz` is Apache-2.0 licensed with zero external dependencies in its root [`go.mod`](../go.mod). All peer benchmarks against `klauspost/compress` (`zstd`, `s2`, `pgzip`), `minio/minlz`, `andybalholm/brotli`, `flanglet/kanzi-go`, and system CLIs (`7zz`, `zstd`, `lz4`, `xz`, `brotli`, `gzip`) live in an isolated [`bench/`](../bench/main.go) sub-module that tests directly against your local `GOROOT`—no external test corpora to download:

```sh
# Install the CLI (with optional Go 1.27+ hardware SIMD):
GOEXPERIMENT=simd go install github.com/townsendmerino/zz/cmd/zz@latest

# Or run the full peer benchmark suite on your machine:
git clone https://github.com/townsendmerino/zz.git
cd zz/bench
GOEXPERIMENT=simd go run .
```

### Further Reading
- **Overview, API & Full Benchmark Tables:** [`README.md`](../README.md)
- **Wire Format Specification (`ZFRM\x00\x02` & `ZARC\x00\x02`):** [`docs/FORMAT.md`](FORMAT.md)
- **Stability Guarantees & Roadmap:** [`docs/ROADMAP.md`](ROADMAP.md)
- **Security Policy & Threat Model:** [`SECURITY.md`](../SECURITY.md)
- **Go Package Reference:** [`pkg.go.dev/github.com/townsendmerino/zz`](https://pkg.go.dev/github.com/townsendmerino/zz)
