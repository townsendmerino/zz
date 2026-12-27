# Security Policy & Threat Model

`zz` is designed to safely compress, inspect, decompress, and extract **untrusted** inputs in both multi-tenant Go servers (`package zz`) and command-line workflows (`cmd/zz`).

---

## Built-In Defenses Against Untrusted Input

### 1. Memory & Amplification Governance (`WithMaxMemory` / `--max-memory`)
- **Strict budget enforcement:** Every decoding entry point (`Decompress`, `NewReader`, `ListArchive`, `UnpackFiles`, `UnpackBytes`, `UnpackDir`, `OpenArchive`) enforces a configurable memory cap (`1 GiB` default in `package zz`, `2 GiB` default via `--max-memory` in `cmd/zz`). Inputs exceeding the budget fail early with `zz.ErrLimitExceeded`.
- **Progressive header-bomb protection:** `zz.Decompress` caps eager output preallocation to `max(4 MiB, 64 * len(src))`. If a small input declares a large uncompressed output, `Decompress` switches automatically to bounded batch decoding so a crafted 30-byte header bomb fails on block 0 without allocating gigabytes of RAM.
- **Metadata & intermediate transform accounting:** Archive index sizes, copy tables (`minCDCCopyLen = 1024`), entry descriptors, per-block headers, cross-block LZ `DeferredCopy` queues, and intermediate `WordDict`/`LZP`/`BWT` transform lengths are strictly bounded (`0 < compLen < rawLen`, `midLen < rawLen`, `lzpLen < upper`) and charged against the active memory budget before allocation.
- **Disjoint `.zip` & file extents:** Archive index validation enforces pairwise-disjoint stream extents across regular files and `.zip` reconstruction recipes, preventing CPU or memory amplification via overlapping member references.
- **Bounded pool retention:** Internal `sync.Pool` workspaces automatically trim byte buffers exceeding `8 MiB` (and shared `[]uint32` BWT/LZ arenas exceeding `10 MiB`) upon release so occasional large blocks never permanently pin high-water heap allocations.

### 2. Filesystem Confinement & Path Safety
- **Kernel-confined `os.Root` traversal:** Both `zz.PackDir` and `zz.UnpackDir` / `zz.ExtractDir` operate exclusively through Go's kernel-confined `os.OpenRoot` descriptor handles (`openat` / `RESOLVE_BENEATH` semantics), blocking TOCTOU symlink swaps from escaping the root or destination directory.
- **Portable canonical path sanitization:** Archive paths must be relative, canonical forward-slash UTF-8 (`<= 4096` bytes, `<= 128` components, `<= 255` bytes per component) free of `..`, control characters, `\`, `:`, trailing dots or spaces, Windows reserved device stems (`CON`, `PRN`, `AUX`, `NUL`, `COM1`–`COM9`, `LPT1`–`LPT9`, including superscript variants), and file-vs-directory prefix collisions.
- **Race-free extraction & permission fidelity:**
  - `PackDir` opens only regular files and directories, skipping symlinks, FIFOs, sockets, and device nodes without blocking.
  - `ExtractDir` / `UnpackDir` pre-removes pre-existing regular target files serially and creates extracted files concurrently with `O_CREAT | O_EXCL`, preventing silent file loss or race conditions on case-insensitive (macOS APFS, Windows NTFS) or Unicode-normalizing filesystems.
  - Non-empty restricted directories (e.g., `0700` or `0555`) retain their exact permissions after child extraction completes.
  - `cmd/zz` respects the process `umask` on newly created output files and preserves existing permissions when atomically overwriting an existing file.

### 3. `SIGBUS` Isolation Between Library and CLI
- **`package zz` never calls `mmap`:** Long-running Go processes importing `github.com/townsendmerino/zz` use standard buffered file I/O exclusively and cannot be crashed with an unrecoverable `SIGBUS` fault by concurrent external file truncation.
- **`cmd/zz` read-only `mmap` fast path:** Only the standalone `cmd/zz` binary uses read-only `mmap` (`PROT_READ, MAP_PRIVATE` on Unix; `PAGE_READONLY, FILE_MAP_READ` on Windows) for regular local files `>= 8 MiB` within `--max-memory`.

### 4. End-to-End Integrity Verification
- Every frame block, complete stream frame, archive header index, archive block, reconstructed `.zip` container, and extracted file carries a hardware-accelerated **Castagnoli CRC-32C** checksum verified prior to returning data to callers.

---

## Recommendations for Production Services

When accepting untrusted `.zz` payloads over HTTP or RPC:

1. **Bound compressed upload size** at the transport layer (e.g., `http.MaxBytesReader`) before buffering request bodies.
2. **Set an explicit `zz.WithMaxMemory` budget** sized to your per-request concurrency budget (for example, `zz.WithMaxMemory(64 << 20)` for 64 MiB max unpacked size) and pass the request context via `zz.WithContext(r.Context())`.
3. **Prefer `zz.NewReader`** when streaming large single-file payloads so peak RAM remains `O(blockSize)` (`<= 16 MiB`).

---

## Reporting a Vulnerability

Please **do not** open a public GitHub issue for suspected security vulnerabilities (including memory-limit bypasses, panics on malformed inputs, or path traversal bugs).

Instead, report vulnerabilities privately via **[GitHub Private Vulnerability Reporting](https://github.com/townsendmerino/zz/security/advisories/new)** on this repository. Include a minimal reproduction test or hex input and the `zz` version or commit SHA. We aim to acknowledge reports within 48 hours and ship a tested fix and advisory promptly.
