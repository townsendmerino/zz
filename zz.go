// Package zz implements content-aware, multi-lane lossless compression and
// multi-file archiving in pure Go with zero external dependencies.
//
// Algorithms routed automatically by content type and compression level:
//   - LevelFast (-1): 2-way associative 4-byte hash LZ77 with 3 repeat offsets
//     and 4-stream interleaved 11-bit canonical table-Huffman (internal/quick).
//   - LevelDefault (-2) & LevelBest (-3) binary/structured lane: hash-chain +
//     lazy lookahead LZ77, cross-block 8-byte FarIndex anchors, stride-aware
//     context mixing, and 4-state 32-bit rANS (internal/lz, internal/cdf).
//   - Text/source lane: frequency-ranked WordDict token preprocessing, order-6
//     LZP, SA-IS Burrows-Wheeler Transform (Nong-Zhang-Chan 2009) with 4-way
//     LF checkpoints, and 3-state adaptive rANS run coding (internal/text, internal/runs).
//   - Pre-filters & archive transforms: bijective ARM64 (B/BL/ADRP), 32-bit x86
//     (E8/E9), and 64-bit x86-64 (skeleton/branch/RIP-data/disp32 stream-splitting)
//     executable filters (internal/exe); structured fixed-stride byte/uint16/uint32-column
//     transpose & 2D MED spatial delta filters (internal/delta); gear-hash FastCDC
//     deduplication; and lossless RFC-1951 .zip DEFLATE decomposition via hop-rank
//     replay (internal/deflate).
//   - Integrity: hardware-accelerated Castagnoli CRC-32C on every block, file,
//     archive index, and stream frame.
//
// Building with GOEXPERIMENT=simd on Go 1.27+ enables ARM64 NEON or runtime-detected
// AMD64 AVX2 acceleration while producing bit-identical streams across all platforms.
package zz

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"hash/crc32"
	"io/fs"
	"math"
	"runtime"
	"slices"
	"sync"
	"unsafe"

	"github.com/townsendmerino/zz/internal/cdf"
	"github.com/townsendmerino/zz/internal/delta"
	"github.com/townsendmerino/zz/internal/exe"
	"github.com/townsendmerino/zz/internal/lz"
	"github.com/townsendmerino/zz/internal/quick"
	"github.com/townsendmerino/zz/internal/runs"
	"github.com/townsendmerino/zz/internal/text"
)

// Compression levels.
const (
	LevelFast    = 1 // High-speed LZ77 + 4-way 11-bit table Huffman + EXE/Delta pre-filters
	LevelDefault = 2 // Balanced multi-lane (WordDict/LZP/BWT/rANS, EXE/Delta, context-mixed LZ)
	LevelBest    = 3 // Maximum compression (deep LZ chains + BWT/LZ racing + FarIndex)
)

var (
	// ErrCorrupt reports malformed, truncated, or invalid compressed data.
	ErrCorrupt = errors.New("zz: corrupt or invalid compressed data")
	// ErrChecksum reports a CRC-32C verification failure.
	ErrChecksum = errors.New("zz: checksum mismatch")
	// ErrLimitExceeded reports input or decoded output exceeding the configured memory cap.
	ErrLimitExceeded = errors.New("zz: size or memory limit exceeded")
	// ErrNoMatch reports that no archive entries matched the requested WithPathFilter prefixes.
	ErrNoMatch = errors.New("zz: no archive entries matched filter")
	// ErrInvalidPath reports a caller-supplied or strict-walk path that violates zz's archive path rules.
	ErrInvalidPath = fmt.Errorf("%w: zz: invalid or non-portable archive path", fs.ErrInvalid)
)

const (
	frameMagic      = "ZFRM\x00\x02"
	knownFrameFlags = uint64(0)

	minBlockSize           = 64 << 10
	maxBlockSize           = 16 << 20
	defaultLimit           = 1 << 30
	maxPoolRetain          = 8 << 20
	maxU32ArenaRetainBytes = 20 << 20

	codecStored    uint8 = 0
	codecQuick     uint8 = 1
	codecLZ        uint8 = 2
	codecTextBWT   uint8 = 3
	codecStaticANS uint8 = 4

	flagExeSpans uint8 = 1 << 3
	flagDelta    uint8 = 1 << 4
	flagWordDict uint8 = 1 << 5
	flagLZP      uint8 = 1 << 6
)

var crcTable = crc32.MakeTable(crc32.Castagnoli)

func checksum32(data []byte) uint32 {
	return crc32.Checksum(data, crcTable)
}

type config struct {
	level        int
	fastEffort   int
	staticANS    bool
	workers      int
	blockSize    int
	openZips     bool
	strictPaths  bool
	warnFn       func(string)
	zipBudgetCap int64 // optional internal cap (>0) on retained cracked-zip bytes inside a solid pack
	maxMemory    int64
	maxOutput    int64
	pathFilters  []string
	ctx          context.Context
}

func (c *config) effectiveMaxOutput() uint64 {
	if c.maxOutput > 0 {
		return uint64(c.maxOutput)
	}
	if uint64(c.maxMemory) > math.MaxUint64/128 {
		return math.MaxUint64
	}
	return uint64(c.maxMemory) * 128
}

func defaultConfig() config {
	return config{
		level:      LevelDefault,
		fastEffort: 1,
		workers:    runtime.NumCPU(),
		maxMemory:  defaultLimit,
	}
}

func (c *config) ctxErr() error {
	if c.ctx == nil {
		return nil
	}
	return c.ctx.Err()
}

func (c *config) warnf(format string, args ...any) {
	if c.warnFn != nil {
		c.warnFn(fmt.Sprintf(format, args...))
	}
}

func (c *config) effectiveBlockSize() int {
	if c.blockSize > 0 {
		return min(maxBlockSize, max(minBlockSize, c.blockSize))
	}
	switch {
	case c.level <= LevelFast:
		if c.fastEffort >= 2 {
			return 2 << 20
		}
		return 1 << 20
	case c.level == LevelDefault:
		return 2 << 20
	default:
		return 8 << 20
	}
}

func applyOptions(opts []Option) config {
	cfg := defaultConfig()
	for _, fn := range opts {
		if fn != nil {
			fn(&cfg)
		}
	}
	if cfg.level < LevelFast {
		cfg.level = LevelFast
	} else if cfg.level > LevelBest {
		cfg.level = LevelBest
	}
	if cfg.fastEffort < 1 {
		cfg.fastEffort = 1
	} else if cfg.fastEffort > 2 {
		cfg.fastEffort = 2
	}
	if cfg.workers <= 0 {
		cfg.workers = runtime.NumCPU()
	}
	if cfg.workers > 1024 {
		cfg.workers = 1024
	}
	if cfg.maxMemory <= 0 {
		cfg.maxMemory = defaultLimit
	}
	return cfg
}

// Option configures compression, decompression, or archive operations.
type Option func(*config)

// WithLevel sets the compression level ([LevelFast], [LevelDefault], or [LevelBest]).
func WithLevel(level int) Option {
	return func(c *config) { c.level = level }
}

// WithFastEffort sets the matchfinder effort (1 or 2) used at [LevelFast] (-1).
// Effort 1 is the default high-speed 2-way matchfinder; effort 2 runs a deeper 4-way + 8-byte +
// 1-step lazy matchfinder while emitting 100% v1.0 wire-compatible quick Huffman blocks.
func WithFastEffort(effort int) Option {
	return func(c *config) { c.fastEffort = effort }
}

// WithStaticANS enables the block-static 4-state/4-alignment tANS entropy backend
// (codecStaticANS / laneStaticANS) for binary, executable, and structured LZ blocks at
// [LevelDefault] (-2), trading ~1-2% binary ratio for 2.5x-5x faster pack and unpack throughput.
func WithStaticANS(enable bool) Option {
	return func(c *config) { c.staticANS = enable }
}

// WithWorkers sets the maximum concurrent worker goroutines (<= 0 uses [runtime.NumCPU]).
func WithWorkers(n int) Option {
	return func(c *config) { c.workers = n }
}

// WithBlockSize sets the uncompressed frame block size (clamped to [64 KiB, 16 MiB]).
func WithBlockSize(bytes int) Option {
	return func(c *config) { c.blockSize = bytes }
}

// WithZipOpen enables lossless RFC-1951 DEFLATE cracking and bit-exact .zip/.jar/.whl
// container reconstruction in multi-file archives.
func WithZipOpen(enable bool) Option {
	return func(c *config) { c.openZips = enable }
}

// WithMaxMemory sets the maximum uncompressed bytes permitted for in-memory operations
// ([Decompress], [ListArchive], [PackFiles], [PackDir], [UnpackFiles], [UnpackBytes],
// [UnpackDir], [OpenArchive]) and the maximum single-block size permitted in streaming
// [Reader] (default 1 GiB). In [Decompress], WithMaxMemory bounds the cumulative decoded
// output buffer and parsed block/frame metadata table, while per-worker codec scratch
// workspaces are pooled separately according to block size (64 KiB–16 MiB). Frame
// compression entry points ([Compress], [CompressTo], [NewWriter]) size workspaces
// strictly by block size and worker count.
func WithMaxMemory(bytes int64) Option {
	return func(c *config) { c.maxMemory = bytes }
}

// WithContext binds a [context.Context] for cancellation across multi-block compression,
// decompression, directory scanning, and archive packing or extraction.
func WithContext(ctx context.Context) Option {
	return func(c *config) { c.ctx = ctx }
}

// WithMaxOutput bounds the total cumulative bytes extracted to disk by [UnpackDir]
// (defaults to 128 * [WithMaxMemory] when unset or <= 0).
func WithMaxOutput(bytes int64) Option {
	return func(c *config) { c.maxOutput = bytes }
}

// WithPathFilter restricts [UnpackDir] to extracting only archive entries matching at least
// one forward-slash path or directory prefix (returning [ErrNoMatch] if none match).
func WithPathFilter(paths ...string) Option {
	return func(c *config) {
		if len(paths) == 0 {
			c.pathFilters = nil
			return
		}
		c.pathFilters = slices.Clone(paths)
	}
}

// WithStrictPaths makes [PackDir] fail with [ErrInvalidPath] when encountering a filename
// outside zz's portable archive path rules instead of skipping it with a warning.
func WithStrictPaths(enable bool) Option {
	return func(c *config) { c.strictPaths = enable }
}

// WithWarningHandler registers an optional callback for non-fatal warnings emitted during
// directory scanning (such as skipped non-portable filenames).
func WithWarningHandler(fn func(string)) Option {
	return func(c *config) { c.warnFn = fn }
}

// SIMDEnabled reports whether hardware SIMD acceleration (ARM64 NEON or AMD64 AVX2) is active.
func SIMDEnabled() bool {
	return cdf.SIMDEnabled()
}

// MaxCompressedLen returns a strict upper bound on the byte length written by [Compress]
// for an input of n bytes. Incompressible blocks fall back to raw storage.
func MaxCompressedLen(n int) int {
	if n < 0 {
		return 0
	}
	blocks := uint64(n)/uint64(minBlockSize) + 2
	overhead := uint64(len(frameMagic)) + 2 + blocks*16 + 16
	if uint64(n) > uint64(math.MaxInt)-overhead {
		return math.MaxInt
	}
	return n + int(overhead)
}

func slicesOverlap(dst, src []byte) bool {
	if cap(dst) == 0 || len(src) == 0 {
		return false
	}
	dFull := dst[:cap(dst)]
	dStart := uintptr(unsafe.Pointer(unsafe.SliceData(dFull)))
	dEnd := dStart + uintptr(len(dFull))
	sStart := uintptr(unsafe.Pointer(unsafe.SliceData(src)))
	sEnd := sStart + uintptr(len(src))
	return dStart < sEnd && sStart < dEnd
}

type laneWorkspace struct {
	fastEffort int
	staticANS  bool
	quickWS    quick.Workspace
	lzWS       lz.Workspace
	runWS      runs.Workspace
	bwtWS      text.BWTWorkspace
	lzpWS      text.LZPWorkspace
	u32Arena   []uint32
	filtBuf    []byte
	auxBuf     []byte
	bestBuf    []byte
}

var laneWSPool = sync.Pool{
	New: func() any { return &laneWorkspace{} },
}

func acquireLaneWS() *laneWorkspace {
	ws := laneWSPool.Get().(*laneWorkspace)
	ws.fastEffort = 1
	ws.staticANS = false
	ws.lzWS.SharedU32 = &ws.u32Arena
	ws.bwtWS.SharedU32 = &ws.u32Arena
	return ws
}

func releaseLaneWS(ws *laneWorkspace) {
	if ws == nil {
		return
	}
	ws.quickWS.Trim(maxPoolRetain)
	ws.lzWS.Trim(maxPoolRetain)
	ws.runWS.Trim(maxPoolRetain)
	ws.bwtWS.Trim(maxPoolRetain)
	if cap(ws.u32Arena)*4 > maxU32ArenaRetainBytes {
		ws.u32Arena = nil
	}
	if cap(ws.filtBuf) > maxPoolRetain {
		ws.filtBuf = nil
	}
	if cap(ws.auxBuf) > maxPoolRetain {
		ws.auxBuf = nil
	}
	if cap(ws.bestBuf) > maxPoolRetain {
		ws.bestBuf = nil
	}
	laneWSPool.Put(ws)
}

type encodedFrameBlock struct {
	rawLen    uint32
	crc32     uint32
	codec     uint8
	exeSpans  []exe.CodeSpan
	deltaSpec delta.Spec
	dictBytes []byte
	midLen    uint32
	lzpLen    uint32
	payload   []byte
}

func (eb *encodedFrameBlock) metadataOverhead() int {
	ov := 16
	if len(eb.exeSpans) > 0 {
		ov += 5 + len(eb.exeSpans)*11
	}
	ov += eb.deltaSpec.WireLen()
	if len(eb.dictBytes) > 0 {
		ov += 10 + len(eb.dictBytes)
	}
	if eb.lzpLen > 0 {
		ov += 5
	}
	return ov
}

var textByteClass = func() [256]uint64 {
	var t [256]uint64
	for b := range 256 {
		switch {
		case b == 0:
			t[b] = 1
		case (b >= 32 && b < 127) || b == '\n' || b == '\r' || b == '\t' || b >= 128:
			t[b] = 1 << 20
		default:
			t[b] = 1 << 40
		}
	}
	return t
}()

func isLikelyText(sample []byte) bool {
	if len(sample) == 0 {
		return false
	}
	var acc uint64
	var total int
	checkSlice := func(s []byte) {
		n := len(s)
		total += n
		i := 0
		for ; i+4 <= n; i += 4 {
			u := binary.LittleEndian.Uint32(s[i:])
			acc += textByteClass[byte(u)] + textByteClass[byte(u>>8)] + textByteClass[byte(u>>16)] + textByteClass[byte(u>>24)]
		}
		for ; i < n; i++ {
			acc += textByteClass[s[i]]
		}
	}
	if len(sample) <= 32768 {
		checkSlice(sample)
	} else {
		const win = 8192
		checkSlice(sample[:win])
		checkSlice(sample[len(sample)/3 : len(sample)/3+win])
		checkSlice(sample[2*len(sample)/3 : 2*len(sample)/3+win])
		checkSlice(sample[len(sample)-win:])
	}
	nul := int(acc & ((1 << 20) - 1))
	printable := int((acc >> 20) & ((1 << 20) - 1))
	weird := int(acc >> 40)
	if nul == 0 && printable*100 >= total*94 {
		return true
	}
	if weird*200 <= total && (printable+nul)*100 >= total*98 && printable*100 >= total*60 {
		return true
	}
	return weird*100 <= total && printable*100 >= total*82
}

const maxEntropyFastQ16 = 521011 // 7.95 * 65536

const (
	probeWinBytes   = 32768
	probeMinBlock   = 256 * 1024
	probeTotalBytes = probeWinBytes * 3
)

func probeWindowOffsets(n int) [3]int {
	q := n / 6
	return [3]int{q - probeWinBytes/2, n/2 - probeWinBytes/2, n - q - probeWinBytes/2}
}

func sampleThreeWindows(src []byte, dst []byte) []byte {
	offs := probeWindowOffsets(len(src))
	dst = dst[:0]
	for _, off := range offs {
		dst = append(dst, src[off:off+probeWinBytes]...)
	}
	return dst
}

func selectVerifiedDeltaSpec(chunk []byte, level int, ws *laneWorkspace) (delta.Spec, []byte) {
	return selectVerifiedArchiveDeltaSpec(chunk, 0, len(chunk), nil, level, ws)
}

func selectVerifiedArchiveDeltaSpec(live []byte, liveStart, liveEnd int, getFar func() *lz.FarIndex, level int, ws *laneWorkspace) (delta.Spec, []byte) {
	chunk := live[liveStart:liveEnd]
	pri, sec := delta.DetectCandidates(chunk)
	if pri.IsZero() {
		return delta.Spec{}, chunk
	}
	hasCrossWindow := level >= LevelDefault && getFar != nil && (liveStart > 0 || liveEnd < len(live))
	// Legacy 1-byte KindByteDelta already has a well-calibrated 1st-order entropy gate
	// and preserves byte order; verify when non-legacy transforms compete or cross-block FarIndex exists.
	if pri.Kind == delta.KindByteDelta && sec.IsZero() && !hasCrossWindow {
		ws.filtBuf = delta.EncodeSpec(chunk, ws.filtBuf[:0], pri)
		return pri, ws.filtBuf
	}
	const trialMax = 65536
	measure := func(s []byte) int {
		if level == LevelFast {
			c := quick.EncodeScratch(s, &ws.quickWS)
			if len(c) == 0 || len(c) >= len(s) {
				return len(s)
			}
			return len(c)
		}
		c := lz.EncodeScratch(s, &ws.lzWS, 1)
		if len(c) == 0 || len(c) >= len(s) {
			return len(s)
		}
		return len(c)
	}
	align := max(pri.AlignUnit(), sec.AlignUnit())
	if align < 1 {
		align = 1
	}
	tLen := min(len(chunk), trialMax)
	if tLen > align*4 {
		tLen = (tLen / align) * align
	}
	tOff := (len(chunk) - tLen) / 2
	if align > 1 {
		tOff = (tOff / align) * align
	}
	rawSample := chunk[tOff : tOff+tLen]
	rawCost := measure(rawSample)
	if hasCrossWindow {
		if wc := lz.EncodeWindowScratch(live, liveStart+tOff, liveStart+tOff+tLen, getFar(), &ws.lzWS, 1); len(wc) > 0 && len(wc) < rawCost {
			rawCost = len(wc)
		}
	}

	bestSpec := delta.Spec{}
	bestCost := (rawCost * 98) / 100 // require >= 2% actual compressed win
	for _, cand := range [2]delta.Spec{pri, sec} {
		if cand.IsZero() {
			continue
		}
		if cand.Kind == delta.KindByteDelta && bestSpec.IsZero() {
			ws.auxBuf = delta.EncodeSpec(rawSample, ws.auxBuf[:0], cand)
			c := measure(ws.auxBuf)
			if c < bestCost {
				bestCost = c
				bestSpec = cand
			}
			continue
		}
		ws.auxBuf = delta.EncodeSpec(rawSample, ws.auxBuf[:0], cand)
		c := measure(ws.auxBuf)
		if c < bestCost {
			bestCost = c
			bestSpec = cand
		}
	}
	if bestSpec.IsZero() {
		return delta.Spec{}, chunk
	}
	ws.filtBuf = delta.EncodeSpec(chunk, ws.filtBuf[:0], bestSpec)
	return bestSpec, ws.filtBuf
}

func encodeStandaloneBlock(chunk []byte, level int, ws *laneWorkspace, scratchOnly bool) encodedFrameBlock {
	var eb encodedFrameBlock
	eb.rawLen = uint32(len(chunk))
	eb.crc32 = checksum32(chunk)
	storeRaw := func() encodedFrameBlock {
		var raw encodedFrameBlock
		raw.rawLen = eb.rawLen
		raw.crc32 = eb.crc32
		raw.codec = codecStored
		if scratchOnly {
			raw.payload = chunk
		} else {
			raw.payload = append([]byte(nil), chunk...)
		}
		return raw
	}
	commitIfSmaller := func() encodedFrameBlock {
		if len(eb.payload)+eb.metadataOverhead() >= len(chunk) {
			return storeRaw()
		}
		return eb
	}

	if len(chunk) < 32 {
		return storeRaw()
	}

	isTxt := isLikelyText(chunk)

	if level == LevelFast {
		if len(chunk) <= quick.MaxBlock {
			work := chunk
			var spans []exe.CodeSpan
			var dSpec delta.Spec
			if !isTxt {
				spans = exe.DetectSpans(chunk)
				if len(spans) > 0 {
					ws.filtBuf = append(ws.filtBuf[:0], chunk...)
					exe.FilterForward(ws.filtBuf, spans)
					work = ws.filtBuf
				} else if ds, filt := selectVerifiedDeltaSpec(chunk, LevelFast, ws); !ds.IsZero() {
					work = filt
					dSpec = ds
				}
			}
			if delta.EffectiveSampleEntropyQ16(work, dSpec) <= maxEntropyFastQ16 {
				var comp []byte
				if scratchOnly {
					comp = quick.EncodeScratchEffort(work, &ws.quickWS, ws.fastEffort)
				} else {
					comp = quick.EncodeEffort(work, &ws.quickWS, ws.fastEffort)
				}
				if len(comp) > 0 {
					eb.codec = codecQuick
					eb.exeSpans = spans
					eb.deltaSpec = dSpec
					eb.payload = comp
					return commitIfSmaller()
				}
			}
			return storeRaw()
		}
	}

	if !isTxt {
		spans := exe.DetectSpans(chunk)
		if len(spans) > 0 {
			ws.filtBuf = append(ws.filtBuf[:0], chunk...)
			exe.FilterForward(ws.filtBuf, spans)
			if ws.staticANS && level == LevelDefault {
				var comp []byte
				if scratchOnly {
					comp = lz.EncodeStaticScratch(ws.filtBuf, &ws.lzWS, level)
				} else {
					comp = lz.EncodeStatic(ws.filtBuf, &ws.lzWS, level)
				}
				if len(comp) > 0 {
					eb.codec = codecStaticANS
					eb.exeSpans = spans
					eb.payload = comp
					return commitIfSmaller()
				}
			} else {
				var comp []byte
				if scratchOnly {
					comp = lz.EncodeScratch(ws.filtBuf, &ws.lzWS, level)
				} else {
					comp = lz.Encode(ws.filtBuf, &ws.lzWS, level)
				}
				if len(comp) > 0 {
					eb.codec = codecLZ
					eb.exeSpans = spans
					eb.payload = comp
					return commitIfSmaller()
				}
			}
		}
	}

	if isTxt && level >= LevelDefault {
		work := chunk
		var dictBytes []byte
		if len(chunk) >= 2048 && len(chunk) < 256*1024 {
			if wd, db := text.BuildWordDict(chunk); wd != nil {
				enc := wd.Encode(chunk, nil)
				if len(enc)+len(db)+32 < len(chunk) {
					work = enc
					dictBytes = db
				}
			}
		}

		tryBWT := true
		tryLZ := (level >= LevelBest)
		if level == LevelDefault && len(work) >= 96*1024 {
			mid := len(work) / 2
			tSlice := work[mid-32768 : mid+32768]
			tbwt := text.BWTEncode(tSlice, ws.auxBuf[:0], &ws.bwtWS)
			ws.auxBuf = tbwt
			trun := runs.EncodeScratch(tbwt[20:], &ws.runWS)
			tlz := lz.EncodeScratch(tSlice, &ws.lzWS, 1)
			if len(tlz)*100 < len(trun)*96 {
				tryBWT = false
				tryLZ = true
			}
		}

		var bestPayload []byte
		var bestCodec uint8
		var bestDict []byte
		var bestMidLen, bestLzpLen uint32

		runBWT := func(in []byte, dict []byte, midL uint32, useLZP bool) {
			bwtIn := in
			usedL := false
			if useLZP {
				if lzpOut, ok := text.LZPEncode(in, 48, ws.filtBuf[:0], &ws.lzpWS); ok {
					ws.filtBuf = lzpOut
					bwtIn = lzpOut
					usedL = true
				} else {
					return
				}
			}
			if len(bwtIn) >= (1 << 24) {
				return
			}
			bwtOut := text.BWTEncode(bwtIn, ws.auxBuf[:0], &ws.bwtWS)
			ws.auxBuf = bwtOut
			runComp := runs.EncodeScratch(bwtOut[20:], &ws.runWS)
			candLen := 20 + len(runComp)
			if candLen+len(dict)+16 < len(chunk) &&
				(bestPayload == nil || candLen+len(dict) < len(bestPayload)+len(bestDict)) {
				ws.bestBuf = append(append(ws.bestBuf[:0], bwtOut[:20]...), runComp...)
				bestPayload = ws.bestBuf
				bestCodec = codecTextBWT
				bestDict = dict
				bestMidLen = midL
				if usedL {
					bestLzpLen = uint32(len(bwtIn))
				} else {
					bestLzpLen = 0
				}
			}
		}

		if tryBWT && len(work) < (1<<24) {
			runBWT(work, dictBytes, uint32(len(work)), true)
			if bestPayload == nil || level >= LevelBest {
				runBWT(work, dictBytes, uint32(len(work)), false)
			}
		}

		if tryLZ && level >= LevelBest && bestPayload != nil && len(chunk) >= probeMinBlock {
			bwtTotal := uint64(len(bestPayload) + len(bestDict))
			ws.filtBuf = sampleThreeWindows(chunk, ws.filtBuf[:0])
			lz1 := lz.EncodeScratch(ws.filtBuf, &ws.lzWS, 1)
			est1 := uint64(len(lz1)) * uint64(len(chunk))
			bwtScaled := bwtTotal * uint64(probeTotalBytes)
			if est1*100 > bwtScaled*120 {
				tryLZ = false
			} else if est1*100 > bwtScaled*105 {
				lz2 := lz.EncodeScratch(ws.filtBuf, &ws.lzWS, 2)
				if uint64(len(lz2))*uint64(len(chunk))*100 > bwtScaled*106 {
					tryLZ = false
				}
			}
		}

		if tryLZ {
			var lzComp []byte
			lzCod := codecLZ
			if ws.staticANS && level == LevelDefault {
				lzComp = lz.EncodeStaticScratch(chunk, &ws.lzWS, level)
				lzCod = codecStaticANS
			} else {
				lzComp = lz.EncodeScratch(chunk, &ws.lzWS, level)
			}
			if len(lzComp) > 0 && (bestPayload == nil || len(lzComp) < len(bestPayload)+len(bestDict)) {
				bestPayload = lzComp
				bestCodec = lzCod
				bestDict = nil
				bestMidLen = 0
				bestLzpLen = 0
			}
		}

		if bestPayload != nil {
			eb.codec = bestCodec
			eb.dictBytes = bestDict
			eb.midLen = bestMidLen
			eb.lzpLen = bestLzpLen
			if scratchOnly {
				eb.payload = bestPayload
			} else {
				eb.payload = bytes.Clone(bestPayload)
			}
			return commitIfSmaller()
		}
	}

	work := chunk
	var dSpec delta.Spec
	if !isTxt {
		dSpec, work = selectVerifiedDeltaSpec(chunk, level, ws)
	}
	if delta.EffectiveSampleEntropyQ16(work, dSpec) > maxEntropyFastQ16 {
		return storeRaw()
	}

	if ws.staticANS && level == LevelDefault {
		var lzComp []byte
		if scratchOnly {
			lzComp = lz.EncodeStaticScratch(work, &ws.lzWS, level)
		} else {
			lzComp = lz.EncodeStatic(work, &ws.lzWS, level)
		}
		if len(lzComp) > 0 {
			eb.codec = codecStaticANS
			eb.deltaSpec = dSpec
			eb.payload = lzComp
			return commitIfSmaller()
		}
	} else {
		var lzComp []byte
		if scratchOnly {
			lzComp = lz.EncodeScratch(work, &ws.lzWS, level)
		} else {
			lzComp = lz.Encode(work, &ws.lzWS, level)
		}
		if len(lzComp) > 0 {
			eb.codec = codecLZ
			eb.deltaSpec = dSpec
			eb.payload = lzComp
			return commitIfSmaller()
		}
	}

	return storeRaw()
}

func appendUvar64(dst []byte, v uint64) []byte {
	var tmp [10]byte
	n := binary.PutUvarint(tmp[:], v)
	return append(dst, tmp[:n]...)
}

func serializeFrameBlock(dst []byte, eb *encodedFrameBlock) []byte {
	dst = appendUvar64(dst, uint64(eb.rawLen))
	flags := eb.codec & 0x07
	if len(eb.exeSpans) > 0 {
		flags |= flagExeSpans
	}
	if !eb.deltaSpec.IsZero() {
		flags |= flagDelta
	}
	if len(eb.dictBytes) > 0 {
		flags |= flagWordDict
	}
	if eb.lzpLen > 0 {
		flags |= flagLZP
	}
	dst = append(dst, flags)
	if eb.codec != codecStored {
		dst = appendUvar64(dst, uint64(len(eb.payload)))
	}
	var crcBuf [4]byte
	binary.LittleEndian.PutUint32(crcBuf[:], eb.crc32)
	dst = append(dst, crcBuf[:]...)

	if len(eb.exeSpans) > 0 {
		dst = appendUvar64(dst, uint64(len(eb.exeSpans)))
		for _, sp := range eb.exeSpans {
			dst = append(dst, sp.Arch)
			dst = appendUvar64(dst, uint64(sp.Offset))
			dst = appendUvar64(dst, uint64(sp.Size))
		}
	}
	if !eb.deltaSpec.IsZero() {
		dst = eb.deltaSpec.AppendWire(dst)
	}
	if len(eb.dictBytes) > 0 {
		dst = appendUvar64(dst, uint64(len(eb.dictBytes)))
		dst = append(dst, eb.dictBytes...)
		dst = appendUvar64(dst, uint64(eb.midLen))
	}
	if eb.lzpLen > 0 {
		dst = appendUvar64(dst, uint64(eb.lzpLen))
	}
	dst = append(dst, eb.payload...)
	return dst
}

type parsedFrameBlock struct {
	rawLen    uint32
	crc32     uint32
	codec     uint8
	exeSpans  []exe.CodeSpan
	deltaSpec delta.Spec
	dictBytes []byte
	midLen    uint32
	lzpLen    uint32
	payload   []byte
}

func decodeStandaloneBlock(pb *parsedFrameBlock, dst []byte, ws *laneWorkspace) ([]byte, error) {
	rawLen := int(pb.rawLen)
	if cap(dst) < rawLen {
		dst = make([]byte, rawLen)
	} else {
		dst = dst[:rawLen:rawLen]
	}

	switch pb.codec {
	case codecStored:
		if len(pb.payload) != rawLen {
			return nil, ErrCorrupt
		}
		copy(dst, pb.payload)

	case codecQuick:
		if len(pb.dictBytes) > 0 {
			qLen := int(pb.midLen)
			if qLen <= 0 || qLen > quick.MaxBlock {
				return nil, ErrCorrupt
			}
			dec, ok := quick.Decode(pb.payload, qLen, ws.filtBuf[:0], &ws.quickWS)
			if !ok || len(dec) != qLen {
				return nil, ErrCorrupt
			}
			ws.filtBuf = dec
			wd, okD := text.ParseWordDict(pb.dictBytes)
			if !okD {
				return nil, ErrCorrupt
			}
			rest, okR := wd.Decode(dec, dst[:0:rawLen], rawLen)
			if !okR || len(rest) != rawLen {
				return nil, ErrCorrupt
			}
			dst = rest
		} else {
			dec, ok := quick.Decode(pb.payload, rawLen, dst, &ws.quickWS)
			if !ok || len(dec) != rawLen {
				return nil, ErrCorrupt
			}
			dst = dec
		}

	case codecLZ:
		dec, ok := lz.Decode(pb.payload, rawLen, dst, &ws.lzWS)
		if !ok || len(dec) != rawLen {
			return nil, ErrCorrupt
		}
		dst = dec

	case codecStaticANS:
		dec, ok := lz.DecodeStatic(pb.payload, rawLen, dst, &ws.lzWS)
		if !ok || len(dec) != rawLen {
			return nil, ErrCorrupt
		}
		dst = dec

	case codecTextBWT:
		if len(pb.payload) < 20 {
			return nil, ErrCorrupt
		}
		hasDict := len(pb.dictBytes) > 0
		hasLZP := pb.lzpLen > 0
		midLen := rawLen
		if hasDict {
			midLen = int(pb.midLen)
		}
		bwtDataLen := midLen
		if hasLZP {
			bwtDataLen = int(pb.lzpLen)
		}
		if bwtDataLen <= 0 || bwtDataLen >= (1<<24) || midLen <= 0 || midLen > maxBlockSize*2 {
			return nil, ErrCorrupt
		}
		decRuns, ok := runs.Decode(pb.payload[20:], bwtDataLen, ws.filtBuf[:0], &ws.runWS)
		if !ok {
			return nil, ErrCorrupt
		}
		ws.filtBuf = decRuns
		if !hasLZP && !hasDict {
			if bwtDataLen != rawLen {
				return nil, ErrCorrupt
			}
			afterBWT, ok := text.BWTDecodeParts(pb.payload[:20], decRuns, dst[:0:rawLen], &ws.bwtWS)
			if !ok || len(afterBWT) != rawLen {
				return nil, ErrCorrupt
			}
			dst = afterBWT
		} else {
			afterBWT, ok := text.BWTDecodeParts(pb.payload[:20], decRuns, ws.auxBuf[:0], &ws.bwtWS)
			if !ok {
				return nil, ErrCorrupt
			}
			ws.auxBuf = afterBWT
			work := afterBWT
			if hasLZP {
				if !hasDict {
					if midLen != rawLen {
						return nil, ErrCorrupt
					}
					outL, okL := text.LZPDecode(afterBWT, rawLen, dst[:0:rawLen], &ws.lzpWS)
					if !okL || len(outL) != rawLen {
						return nil, ErrCorrupt
					}
					dst = outL
				} else {
					var okL bool
					work, okL = text.LZPDecode(afterBWT, midLen, ws.filtBuf[:0], &ws.lzpWS)
					if !okL || len(work) != midLen {
						return nil, ErrCorrupt
					}
					ws.filtBuf = work
				}
			}
			if hasDict {
				wd, okD := text.ParseWordDict(pb.dictBytes)
				if !okD {
					return nil, ErrCorrupt
				}
				rest, okR := wd.Decode(work, dst[:0:rawLen], rawLen)
				if !okR || len(rest) != rawLen {
					return nil, ErrCorrupt
				}
				dst = rest
			}
		}

	default:
		return nil, ErrCorrupt
	}

	if !pb.deltaSpec.IsZero() {
		if !delta.DecodeSpecInPlace(dst, pb.deltaSpec, &ws.auxBuf) {
			return nil, ErrCorrupt
		}
	}
	if len(pb.exeSpans) > 0 {
		exe.FilterInverse(dst, pb.exeSpans)
	}

	if checksum32(dst) != pb.crc32 {
		return nil, ErrChecksum
	}
	return dst, nil
}

// Compress appends the compressed form of src to dst and returns the extended slice.
// Output uses the same self-framing format as [Writer] and can be decoded by either
// [Decompress] or [NewReader].
func Compress(dst, src []byte, opts ...Option) ([]byte, error) {
	cfg := applyOptions(opts)
	if err := cfg.ctxErr(); err != nil {
		return nil, err
	}
	if slicesOverlap(dst, src) {
		if len(src) < len(dst) || cap(dst)-len(dst) >= MaxCompressedLen(len(src)) {
			src = bytes.Clone(src)
		} else {
			dst = slices.Clone(dst)
		}
	}
	bSize := cfg.effectiveBlockSize()

	dst = append(dst, frameMagic...)
	dst = append(dst, 0)
	if len(src) == 0 {
		var tr [5]byte
		tr[0] = 0
		binary.LittleEndian.PutUint32(tr[1:5], checksum32(nil))
		return append(dst, tr[:]...), nil
	}

	if len(src) <= bSize {
		ws := acquireLaneWS()
		ws.fastEffort = cfg.fastEffort
		ws.staticANS = cfg.staticANS
		eb := encodeStandaloneBlock(src, cfg.level, ws, true)
		dst = serializeFrameBlock(dst, &eb)
		releaseLaneWS(ws)

		var tr [5]byte
		tr[0] = 0
		binary.LittleEndian.PutUint32(tr[1:5], eb.crc32)
		return append(dst, tr[:]...), nil
	}

	nBlocks := (len(src) + bSize - 1) / bSize
	blocks := make([]encodedFrameBlock, nBlocks)
	jobCh := make(chan int, nBlocks)
	for i := range nBlocks {
		jobCh <- i
	}
	close(jobCh)

	var ctxErr error
	var errOnce sync.Once
	nW := min(cfg.workers, nBlocks)
	var wg sync.WaitGroup
	wg.Add(nW)
	for range nW {
		go func() {
			defer wg.Done()
			ws := acquireLaneWS()
			ws.fastEffort = cfg.fastEffort
			ws.staticANS = cfg.staticANS
			defer releaseLaneWS(ws)
			for idx := range jobCh {
				if err := cfg.ctxErr(); err != nil {
					errOnce.Do(func() { ctxErr = err })
					return
				}
				s := idx * bSize
				e := min(len(src), s+bSize)
				blocks[idx] = encodeStandaloneBlock(src[s:e], cfg.level, ws, false)
			}
		}()
	}
	wg.Wait()
	if ctxErr != nil {
		return nil, ctxErr
	}

	for i := range blocks {
		dst = serializeFrameBlock(dst, &blocks[i])
	}
	var tr [5]byte
	tr[0] = 0
	binary.LittleEndian.PutUint32(tr[1:5], checksum32(src))
	return append(dst, tr[:]...), nil
}

func readUvarFromBytes(r *bytes.Reader) (uint64, bool) {
	v, err := binary.ReadUvarint(r)
	return v, err == nil
}

func validateParsedBlockBounds(pb *parsedFrameBlock) bool {
	switch pb.codec {
	case codecQuick:
		qLen := pb.rawLen
		if len(pb.dictBytes) > 0 {
			qLen = pb.midLen
		}
		return qLen > 0 && qLen <= quick.MaxBlock
	case codecTextBWT:
		midLen := pb.rawLen
		if len(pb.dictBytes) > 0 {
			midLen = pb.midLen
		}
		bwtLen := midLen
		if pb.lzpLen > 0 {
			bwtLen = pb.lzpLen
		}
		return midLen > 0 && midLen <= maxBlockSize*2 && bwtLen > 0 && bwtLen < (1<<24)
	default:
		return true
	}
}

func parseNextFrameBlock(r *bytes.Reader, src []byte) (pb parsedFrameBlock, isEOF bool, streamCRC uint32, err error) {
	rawLenU, ok := readUvarFromBytes(r)
	if !ok {
		return pb, false, 0, ErrCorrupt
	}
	if rawLenU == 0 {
		var tr [4]byte
		if r.Len() < 4 {
			return pb, false, 0, ErrCorrupt
		}
		_, _ = r.Read(tr[:])
		return pb, true, binary.LittleEndian.Uint32(tr[:]), nil
	}
	if rawLenU > maxBlockSize {
		return pb, false, 0, ErrCorrupt
	}
	pb.rawLen = uint32(rawLenU)

	flags, errB := r.ReadByte()
	if errB != nil || (flags&0x80) != 0 {
		return pb, false, 0, ErrCorrupt
	}
	pb.codec = flags & 0x07
	if pb.codec > codecStaticANS {
		return pb, false, 0, ErrCorrupt
	}
	if pb.codec == codecStored && flags != codecStored {
		return pb, false, 0, ErrCorrupt
	}
	if (flags&flagWordDict) != 0 && pb.codec != codecTextBWT && pb.codec != codecQuick {
		return pb, false, 0, ErrCorrupt
	}
	if (flags&(flagExeSpans|flagDelta)) != 0 && (pb.codec == codecTextBWT || (flags&flagWordDict) != 0) {
		return pb, false, 0, ErrCorrupt
	}
	if (flags&flagExeSpans) != 0 && (flags&flagDelta) != 0 {
		return pb, false, 0, ErrCorrupt
	}

	compLenU := rawLenU
	if pb.codec != codecStored {
		compLenU, ok = readUvarFromBytes(r)
		if !ok || compLenU == 0 || compLenU >= rawLenU {
			return pb, false, 0, ErrCorrupt
		}
	}
	if r.Len() < 4 {
		return pb, false, 0, ErrCorrupt
	}
	var crcBuf [4]byte
	_, _ = r.Read(crcBuf[:])
	pb.crc32 = binary.LittleEndian.Uint32(crcBuf[:])

	if (flags & flagExeSpans) != 0 {
		ns, okS := readUvarFromBytes(r)
		if !okS || ns == 0 || ns > exe.MaxSpans || ns > uint64(r.Len()/3+1) {
			return pb, false, 0, ErrCorrupt
		}
		pb.exeSpans = make([]exe.CodeSpan, int(ns))
		for k := range pb.exeSpans {
			arch, errA := r.ReadByte()
			off, okO := readUvarFromBytes(r)
			sz, okSz := readUvarFromBytes(r)
			if errA != nil || !okO || !okSz || off > rawLenU || sz > rawLenU-off {
				return pb, false, 0, ErrCorrupt
			}
			pb.exeSpans[k] = exe.CodeSpan{Offset: uint32(off), Size: uint32(sz), Arch: arch}
		}
		if !exe.ValidateSpans(pb.exeSpans, rawLenU) {
			return pb, false, 0, ErrCorrupt
		}
	}
	if (flags & flagDelta) != 0 {
		ds, validD, errD := delta.ReadWire(r)
		if errD != nil || !validD {
			return pb, false, 0, ErrCorrupt
		}
		pb.deltaSpec = ds
	}
	if (flags & flagWordDict) != 0 {
		dLen, okD := readUvarFromBytes(r)
		if !okD || dLen == 0 || dLen >= rawLenU || dLen > 1<<20 || uint64(r.Len()) < dLen {
			return pb, false, 0, ErrCorrupt
		}
		curOff := len(src) - r.Len()
		pb.dictBytes = src[curOff : curOff+int(dLen)]
		_, _ = r.Seek(int64(dLen), 1)

		mLen, okM := readUvarFromBytes(r)
		if !okM || mLen == 0 || mLen >= rawLenU {
			return pb, false, 0, ErrCorrupt
		}
		pb.midLen = uint32(mLen)
	}
	if (flags & flagLZP) != 0 {
		if pb.codec != codecTextBWT {
			return pb, false, 0, ErrCorrupt
		}
		upper := rawLenU
		if (flags & flagWordDict) != 0 {
			upper = uint64(pb.midLen)
		}
		lLen, okL := readUvarFromBytes(r)
		if !okL || lLen == 0 || lLen >= upper || lLen >= (1<<24) {
			return pb, false, 0, ErrCorrupt
		}
		pb.lzpLen = uint32(lLen)
	}

	if !validateParsedBlockBounds(&pb) || uint64(r.Len()) < compLenU {
		return pb, false, 0, ErrCorrupt
	}
	curOff := len(src) - r.Len()
	pb.payload = src[curOff : curOff+int(compLenU)]
	_, _ = r.Seek(int64(compLenU), 1)
	return pb, false, 0, nil
}

type parsedFrame struct {
	startIdx  int
	endIdx    int
	outOffset int
	outLen    int
	streamCRC uint32
}

// Decompress appends the decompressed form of src to dst and returns the extended slice.
// Back-to-back concatenated frames in src are decoded seamlessly, and multi-block inputs
// are decoded concurrently across configured workers.
func Decompress(dst, src []byte, opts ...Option) ([]byte, error) {
	cfg := applyOptions(opts)
	if err := cfg.ctxErr(); err != nil {
		return nil, err
	}
	if len(src) < len(frameMagic)+6 {
		return nil, ErrCorrupt
	}
	if slicesOverlap(dst, src) {
		src = bytes.Clone(src)
	}

	r := bytes.NewReader(src)
	var blocks []parsedFrameBlock
	var frames []parsedFrame
	maxAdd := uint64(0)
	if len(dst) < math.MaxInt-1024 {
		maxAdd = uint64(math.MaxInt - 1024 - len(dst))
	}

	var totalOut uint64

	for r.Len() > 0 {
		if r.Len() < len(frameMagic)+6 {
			return nil, ErrCorrupt
		}
		var hdr [len(frameMagic)]byte
		_, _ = r.Read(hdr[:])
		if string(hdr[:]) != frameMagic {
			return nil, ErrCorrupt
		}
		fFlags, okF := readUvarFromBytes(r)
		if !okF || (fFlags&^knownFrameFlags) != 0 {
			return nil, ErrCorrupt
		}

		fStartIdx := len(blocks)
		fOutOff := int(totalOut)
		var fOut uint64
		var wantCRC uint32
		gotEOF := false

		for r.Len() > 0 {
			pb, isEOF, sCRC, err := parseNextFrameBlock(r, src)
			if err != nil {
				return nil, err
			}
			if isEOF {
				wantCRC = sCRC
				gotEOF = true
				break
			}
			fOut += uint64(pb.rawLen)
			totalOut += uint64(pb.rawLen)
			var metaOverhead uint64
			if items := len(blocks) + len(frames); items >= 8 {
				metaOverhead = uint64(items-7) * 128
			}
			if totalOut > uint64(cfg.maxMemory) || totalOut > maxAdd || metaOverhead > uint64(cfg.maxMemory)-totalOut {
				return nil, fmt.Errorf("%w: %d > %d", ErrLimitExceeded, totalOut+metaOverhead, cfg.maxMemory)
			}
			blocks = append(blocks, pb)
		}
		if !gotEOF {
			return nil, ErrCorrupt
		}
		var frameOverhead uint64
		if items := len(blocks) + len(frames); items >= 8 {
			frameOverhead = uint64(items-7) * 128
		}
		if frameOverhead > uint64(cfg.maxMemory)-totalOut {
			return nil, fmt.Errorf("%w: %d > %d", ErrLimitExceeded, totalOut+frameOverhead, cfg.maxMemory)
		}
		frames = append(frames, parsedFrame{
			startIdx:  fStartIdx,
			endIdx:    len(blocks),
			outOffset: fOutOff,
			outLen:    int(fOut),
			streamCRC: wantCRC,
		})
	}

	if len(blocks) == 0 {
		emptyCRC := checksum32(nil)
		for _, fr := range frames {
			if fr.streamCRC != emptyCRC {
				return nil, ErrChecksum
			}
		}
		return dst, nil
	}

	eagerPreallocCap := uint64(4 << 20)
	if uint64(len(src)) <= math.MaxUint64/64 {
		if scaled := uint64(len(src)) * 64; scaled > eagerPreallocCap {
			eagerPreallocCap = scaled
		}
	} else {
		eagerPreallocCap = math.MaxUint64
	}

	// Progressive batch path when declared uncompressed size is disproportionately larger than src,
	// preventing crafted small payloads from pre-allocating gigabytes before block 0 fails decode.
	if totalOut > eagerPreallocCap {
		return decompressProgressive(dst, blocks, frames, &cfg)
	}

	baseLen := len(dst)
	outBytes := int(totalOut)
	dst = slices.Grow(dst, outBytes)
	needLen := baseLen + outBytes
	dst = dst[:needLen]
	outSlice := dst[baseLen:needLen:needLen]

	if len(blocks) == 1 && len(frames) == 1 {
		ws := acquireLaneWS()
		_, err := decodeStandaloneBlock(&blocks[0], outSlice, ws)
		releaseLaneWS(ws)
		if err != nil {
			return nil, err
		}
		if blocks[0].crc32 != frames[0].streamCRC {
			return nil, ErrChecksum
		}
		return dst, nil
	}

	offsets := make([]int, len(blocks))
	off := 0
	for i := range blocks {
		offsets[i] = off
		off += int(blocks[i].rawLen)
	}

	jobCh := make(chan int, len(blocks))
	for i := range blocks {
		jobCh <- i
	}
	close(jobCh)

	var decErr error
	var errOnce sync.Once
	nW := min(cfg.workers, len(blocks))
	var wg sync.WaitGroup
	wg.Add(nW)
	for range nW {
		go func() {
			defer wg.Done()
			ws := acquireLaneWS()
			ws.fastEffort = cfg.fastEffort
			ws.staticANS = cfg.staticANS
			defer releaseLaneWS(ws)
			for idx := range jobCh {
				if err := cfg.ctxErr(); err != nil {
					errOnce.Do(func() { decErr = err })
					return
				}
				s := offsets[idx]
				e := s + int(blocks[idx].rawLen)
				if _, err := decodeStandaloneBlock(&blocks[idx], outSlice[s:e:e], ws); err != nil {
					errOnce.Do(func() { decErr = err })
					return
				}
			}
		}()
	}
	wg.Wait()
	if decErr != nil {
		return nil, decErr
	}

	for _, fr := range frames {
		fSlice := outSlice[fr.outOffset : fr.outOffset+fr.outLen]
		if checksum32(fSlice) != fr.streamCRC {
			return nil, ErrChecksum
		}
	}
	return dst, nil
}

func decompressProgressive(dst []byte, blocks []parsedFrameBlock, frames []parsedFrame, cfg *config) ([]byte, error) {
	baseLen := len(dst)
	batchSize := max(1, min(cfg.workers, 8))
	decoded := make([][]byte, batchSize)

	for start := 0; start < len(blocks); start += batchSize {
		if err := cfg.ctxErr(); err != nil {
			return nil, err
		}
		count := min(batchSize, len(blocks)-start)
		if count == 1 {
			ws := acquireLaneWS()
			b, err := decodeStandaloneBlock(&blocks[start], nil, ws)
			releaseLaneWS(ws)
			if err != nil {
				return nil, err
			}
			dst = append(dst, b...)
			continue
		}

		var decErr error
		var errOnce sync.Once
		var wg sync.WaitGroup
		wg.Add(count)
		for k := range count {
			go func(slot int) {
				defer wg.Done()
				if err := cfg.ctxErr(); err != nil {
					errOnce.Do(func() { decErr = err })
					return
				}
				ws := acquireLaneWS()
				b, err := decodeStandaloneBlock(&blocks[start+slot], nil, ws)
				releaseLaneWS(ws)
				if err != nil {
					errOnce.Do(func() { decErr = err })
					return
				}
				decoded[slot] = b
			}(k)
		}
		wg.Wait()
		if decErr != nil {
			return nil, decErr
		}
		for k := range count {
			dst = append(dst, decoded[k]...)
			decoded[k] = nil
		}
	}

	outSlice := dst[baseLen:]
	for _, fr := range frames {
		fSlice := outSlice[fr.outOffset : fr.outOffset+fr.outLen]
		if checksum32(fSlice) != fr.streamCRC {
			return nil, ErrChecksum
		}
	}
	return dst, nil
}
