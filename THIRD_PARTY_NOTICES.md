# Third-Party Notices & Acknowledgments

## Go Standard Library (`internal/text/sais.go`)

`internal/text/sais.go` adapts the pure-Go 32-bit induced-sorting suffix array
implementation (`index/suffixarray/sais.go` and 32-bit helpers from `sais2.go`)
from the Go standard library to operate on reusable workspace slices without
reflection or `unsafe` casts. It is governed by the Go Authors' BSD 3-Clause
License:

```text
Copyright 2019 The Go Authors. All rights reserved.

Redistribution and use in source and binary forms, with or without
modification, are permitted provided that the following conditions are
met:

   * Redistributions of source code must retain the above copyright
notice, this list of conditions and the following disclaimer.
   * Redistributions in binary form must reproduce the above
copyright notice, this list of conditions and the following disclaimer
in the documentation and/or other materials provided with the
distribution.
   * Neither the name of Google Inc. nor the names of its
contributors may be used to endorse or promote products derived from
this software without specific prior written permission.

THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS
"AS IS" AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT
LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR
A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT
OWNER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL,
SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT
LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE,
DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY
THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
(INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE
OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
```

## Algorithmic & Research Acknowledgments

`zz` is a clean-room pure-Go implementation drawing algorithmic inspiration from:

- **Furl** (`github.com/rockenrooster/Furl`, MIT License) — multi-lane content-aware
  archiving, 16-lane `Cdf16` interleaved rANS probability mixing, and columnar fast
  Huffman block design.
- **MinLZ & klauspost/compress** (`github.com/minio/minlz`, `github.com/klauspost/compress`) —
  multi-offset 64-bit load hashing, step-skipping LZ77 match search, and idiomatic Go
  buffer/stream interfaces.
- **Kanzi** (`github.com/flanglet/kanzi-go`) — x86-64/ARM64 executable jump filtering and
  fixed-stride ZigZag delta pre-filtering concepts.
- **go-rankflate** (`github.com/W-Floyd/go-rankflate`, MIT License) — lazy-lookahead
  caching and hash-chain hop-rank residual coding for bit-exact RFC-1951 DEFLATE replay.
