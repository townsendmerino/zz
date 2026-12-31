package zz

import (
	"bufio"
	"bytes"
	"cmp"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math"
	"math/bits"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/townsendmerino/zz/internal/deflate"
	"github.com/townsendmerino/zz/internal/delta"
	"github.com/townsendmerino/zz/internal/exe"
	"github.com/townsendmerino/zz/internal/lz"
	"github.com/townsendmerino/zz/internal/quick"
	"github.com/townsendmerino/zz/internal/runs"
	"github.com/townsendmerino/zz/internal/text"
)

const (
	archiveMagic      = "ZARC\x00\x02"
	knownArchiveFlags = uint64(0)
	maxIndexBytes     = 64 << 20
	maxFilesCount     = 1 << 20
	maxPathLen        = 4096
	maxPathDepth      = 128
	maxComponentLen   = 255
	cdcShardSize      = 2 << 20
	maxEntropyArchQ16 = 520356 // 7.94 * 65536
	minCDCCopyLen     = 1024

	entryFlagCracked byte = 1 << 0
	entryFlagExe     byte = 1 << 1
	entryFlagModTime byte = 1 << 2
	entryFlagDir     byte = 1 << 3
	knownEntryFlags  byte = entryFlagCracked | entryFlagExe | entryFlagModTime | entryFlagDir

	dirSpecialMask  fs.FileMode = fs.ModeSetuid | fs.ModeSetgid | fs.ModeSticky
	dirModeKeepMask fs.FileMode = fs.ModePerm | dirSpecialMask

	// modeExplicitZero marks an internal scanned File.Mode whose permission bits were explicitly 0000,
	// distinguishing it from an omitted File.Mode == 0 in a caller-constructed File literal.
	modeExplicitZero fs.FileMode = 1 << 15

	laneStored    uint8 = 0
	laneTextBWT   uint8 = 1
	laneTextLZ    uint8 = 2
	laneExe       uint8 = 3
	laneGenericLZ uint8 = 4
	laneQuick     uint8 = 5
	laneStaticANS uint8 = 6
)

// File represents a file or directory in a multi-file archive.
type File struct {
	Path    string      // Forward-slash relative path inside the archive
	Data    []byte      // Uncompressed file contents (must be empty when Mode.IsDir())
	Mode    fs.FileMode // Permission bits and optional fs.ModeDir (0 defaults to 0644)
	ModTime time.Time   // Optional modification timestamp (UTC Unix seconds preserved)
}

// ArchiveEntry describes a single entry read from an archive's header index by [ListArchive].
type ArchiveEntry struct {
	Path    string
	Size    int64
	Mode    fs.FileMode
	ModTime time.Time
	CRC32   uint32
}

type copyExtent struct {
	liveBefore uint32
	srcOffset  uint64
	length     uint32
}

type zipRecipe struct {
	fileIdx      uint32
	origSize     uint32
	skelLiveOff  uint64
	skelSize     uint32
	notesLiveOff uint64
	notesSize    uint32
	rawStreamOff uint64
	rawTotalSize uint32
	members      []deflate.MemberRecord
}

type archBlockMeta struct {
	lane       uint8
	usedDict   bool
	usedLZP    bool
	deltaSpec  delta.Spec
	rawLen     uint32
	midLen     uint32
	lzpLen     uint32
	payloadLen uint32
	crc        uint32
	spans      []exe.CodeSpan
	payload    []byte
}

// Gear-hash FastCDC content-defined chunking (Xia et al., USENIX ATC 2016)
// partitioned into deterministic 2 MiB shards so archives are bit-identical across worker counts.
var gearTable = func() [256]uint64 {
	var t [256]uint64
	x := uint64(0x9E3779B97F4A7C15)
	for i := range 256 {
		x ^= x >> 12
		x ^= x << 25
		x ^= x >> 27
		t[i] = x * 0x2545F4914F6CDD1D
	}
	return t
}()

func fastChunkHash(b []byte) uint64 {
	h := uint64(len(b)) * 0x9E3779B97F4A7C15
	n := len(b)
	step := max(8, (n/16)&^7)
	for i := 0; i+8 <= n; i += step {
		v := binary.LittleEndian.Uint64(b[i:])
		h ^= v
		h = bits.RotateLeft64(h, 27)*0x3C79AC492BA7B653 + 0x1C69B3F74AC4AE35
	}
	h ^= binary.LittleEndian.Uint64(b[n-8:])
	h ^= h >> 33
	h *= 0xFF51AFD7ED558CCD
	h ^= h >> 33
	return h
}

type cdcChunk struct {
	off  int
	len  int
	hash uint64
}

func scanCDCShard(stream []byte, start, end int) []cdcChunk {
	const (
		minChunk  = 256
		maxChunk  = 1024
		cutThresh = uint64(1) << 56
	)
	gt := &gearTable
	out := make([]cdcChunk, 0, (end-start)/512+4)
	pos := start
	for pos < end {
		rem := end - pos
		var cut int
		if rem <= minChunk {
			cut = end
		} else {
			limit := min(end, pos+maxChunk)
			var h uint64
			ws := stream[pos+minChunk-64 : pos+minChunk]
			_ = ws[63]
			for k := 0; k < 64; k += 8 {
				u := binary.LittleEndian.Uint64(ws[k:])
				h = (h << 1) + gt[byte(u)]
				h = (h << 1) + gt[byte(u>>8)]
				h = (h << 1) + gt[byte(u>>16)]
				h = (h << 1) + gt[byte(u>>24)]
				h = (h << 1) + gt[byte(u>>32)]
				h = (h << 1) + gt[byte(u>>40)]
				h = (h << 1) + gt[byte(u>>48)]
				h = (h << 1) + gt[byte(u>>56)]
			}
			cut = limit
			base := pos + minChunk
			scan := stream[base:limit]
			sLen := len(scan)
			i := 0
			for ; i+4 <= sLen; i += 4 {
				u := binary.LittleEndian.Uint32(scan[i:])
				h0 := (h << 1) + gt[byte(u)]
				h1 := (h0 << 1) + gt[byte(u>>8)]
				h2 := (h1 << 1) + gt[byte(u>>16)]
				h3 := (h2 << 1) + gt[byte(u>>24)]
				if ((h0>>56)*(h1>>56))*((h2>>56)*(h3>>56)) == 0 {
					if h0 < cutThresh {
						cut = base + i + 1
					} else if h1 < cutThresh {
						cut = base + i + 2
					} else if h2 < cutThresh {
						cut = base + i + 3
					} else {
						cut = base + i + 4
					}
					goto gotCut
				}
				h = h3
			}
			for ; i < sLen; i++ {
				h = (h << 1) + gt[scan[i]]
				if h < cutThresh {
					cut = base + i + 1
					break
				}
			}
		gotCut:
		}
		cLen := cut - pos
		var ch uint64
		if cLen >= minChunk {
			ch = fastChunkHash(stream[pos:cut])
		}
		out = append(out, cdcChunk{off: pos, len: cLen, hash: ch})
		pos = cut
	}
	return out
}

func deduplicateStream(stream []byte, workers int, maxMem uint64, ownStream bool) (live []byte, copies []copyExtent) {
	n := len(stream)
	if n < 8192 {
		return stream, nil
	}
	const minChunk = 256

	numShards := (n + cdcShardSize - 1) / cdcShardSize
	shardChunks := make([][]cdcChunk, numShards)
	if numShards == 1 || workers <= 1 {
		for s := range numShards {
			a := s * cdcShardSize
			b := min(n, a+cdcShardSize)
			shardChunks[s] = scanCDCShard(stream, a, b)
		}
	} else {
		ch := make(chan int, numShards)
		for s := range numShards {
			ch <- s
		}
		close(ch)
		nW := min(workers, numShards)
		var wg sync.WaitGroup
		wg.Add(nW)
		for range nW {
			go func() {
				defer wg.Done()
				for s := range ch {
					a := s * cdcShardSize
					b := min(n, a+cdcShardSize)
					shardChunks[s] = scanCDCShard(stream, a, b)
				}
			}()
		}
		wg.Wait()
	}

	var totalChunks int
	for _, sc := range shardChunks {
		totalChunks += len(sc)
	}

	type chunkSlot struct {
		hash uint64
		off  uint64
		len  uint32
		used bool
	}
	tBits := max(10, bits.Len(uint(totalChunks*2)))
	tSize := 1 << tBits
	tMask := uint64(tSize - 1)
	table := make([]chunkSlot, tSize)

	type liveSpan struct {
		start int
		end   int
	}
	spans := make([]liveSpan, 0, 64)
	curLiveStart := 0
	var savedBytes int

	for _, sc := range shardChunks {
		for _, ck := range sc {
			if ck.off < curLiveStart || ck.len < minChunk {
				continue
			}
			idx := ck.hash & tMask
			bestLen := 0
			bestDst := 0
			bestSrc := 0
			emptySlot := -1
			for probe := range 8 {
				slotIdx := int((idx + uint64(probe)) & tMask)
				sl := &table[slotIdx]
				if !sl.used {
					emptySlot = slotIdx
					break
				}
				if sl.hash != ck.hash || int(sl.len) != ck.len {
					continue
				}
				pOff := int(sl.off)
				if !bytes.Equal(stream[pOff:pOff+ck.len], stream[ck.off:ck.off+ck.len]) {
					continue
				}
				maxDist := ck.off - pOff
				fwd := ck.len
				maxFwd := min(n-ck.off, maxDist)
				for fwd+8 <= maxFwd {
					diff := binary.LittleEndian.Uint64(stream[pOff+fwd:]) ^ binary.LittleEndian.Uint64(stream[ck.off+fwd:])
					if diff != 0 {
						fwd += bits.TrailingZeros64(diff) >> 3
						goto doneFwd
					}
					fwd += 8
				}
				for fwd < maxFwd && stream[pOff+fwd] == stream[ck.off+fwd] {
					fwd++
				}
			doneFwd:
				maxBack := min(ck.off-curLiveStart, min(pOff, maxDist-fwd))
				back := 0
				for back+8 <= maxBack {
					diff := binary.LittleEndian.Uint64(stream[pOff-back-8:]) ^ binary.LittleEndian.Uint64(stream[ck.off-back-8:])
					if diff != 0 {
						back += bits.LeadingZeros64(diff) >> 3
						goto doneBack
					}
					back += 8
				}
				for back < maxBack && stream[pOff-back-1] == stream[ck.off-back-1] {
					back++
				}
			doneBack:
				tot := back + fwd
				if tot >= minCDCCopyLen && tot > bestLen {
					bestLen = tot
					bestDst = ck.off - back
					bestSrc = pOff - back
					if bestLen >= 16384 {
						break
					}
				}
			}

			if bestLen >= minCDCCopyLen {
				if bestDst+bestLen < n && bestLen >= minCDCCopyLen+4 {
					bestLen &= ^3
				}
				if bestDst > curLiveStart {
					spans = append(spans, liveSpan{start: curLiveStart, end: bestDst})
				}
				copies = append(copies, copyExtent{
					liveBefore: uint32(bestDst - curLiveStart),
					srcOffset:  uint64(bestSrc),
					length:     uint32(bestLen),
				})
				savedBytes += bestLen
				curLiveStart = bestDst + bestLen
				continue
			}

			if emptySlot >= 0 {
				table[emptySlot] = chunkSlot{hash: ck.hash, off: uint64(ck.off), len: uint32(ck.len), used: true}
			} else {
				table[(idx+7)&tMask] = chunkSlot{hash: ck.hash, off: uint64(ck.off), len: uint32(ck.len), used: true}
			}
		}
	}

	if len(copies) == 0 || savedBytes < max(4096, n/200) {
		return stream, nil
	}
	liveLen := n - savedBytes
	if satAddU64(uint64(liveLen), uint64(n)) > maxMem {
		return stream, nil
	}
	if curLiveStart < n {
		spans = append(spans, liveSpan{start: curLiveStart, end: n})
	}
	if ownStream {
		writePos := 0
		for _, sp := range spans {
			spLen := sp.end - sp.start
			if sp.start != writePos {
				copy(stream[writePos:writePos+spLen], stream[sp.start:sp.end])
			}
			writePos += spLen
		}
		return stream[:writePos], copies
	}
	live = make([]byte, 0, liveLen)
	for _, sp := range spans {
		live = append(live, stream[sp.start:sp.end]...)
	}
	return live, copies
}

func isWindowsReservedName(comp string) bool {
	stem := comp
	if dot := strings.IndexByte(stem, '.'); dot >= 0 {
		stem = stem[:dot]
	}
	stem = strings.TrimRight(stem, " ")
	switch len(stem) {
	case 3:
		if strings.EqualFold(stem, "CON") || strings.EqualFold(stem, "PRN") ||
			strings.EqualFold(stem, "AUX") || strings.EqualFold(stem, "NUL") {
			return true
		}
	case 4:
		p3 := stem[:3]
		d := stem[3]
		if (strings.EqualFold(p3, "COM") || strings.EqualFold(p3, "LPT")) && d >= '1' && d <= '9' {
			return true
		}
	case 5:
		p3 := stem[:3]
		suf := stem[3:]
		if (strings.EqualFold(p3, "COM") || strings.EqualFold(p3, "LPT")) &&
			(suf == "\u00b9" || suf == "\u00b2" || suf == "\u00b3") {
			return true
		}
	}
	return false
}

var isEffectiveRoot = func() bool {
	return runtime.GOOS != "windows" && os.Geteuid() == 0
}

func scannedDiskMode(m fs.FileMode, isDir bool) fs.FileMode {
	keep := m & dirModeKeepMask
	if keep == 0 {
		keep = modeExplicitZero
	}
	if isDir {
		keep |= fs.ModeDir
	}
	return keep
}

func encodePosixWireMode(m fs.FileMode, isDir bool) uint32 {
	keep := m & dirModeKeepMask
	if keep == 0 && (m&modeExplicitZero) == 0 {
		if isDir {
			return 0o755
		}
		return 0o644
	}
	out := uint32(m.Perm())
	if (m & fs.ModeSetuid) != 0 {
		out |= 0o4000
	}
	if (m & fs.ModeSetgid) != 0 {
		out |= 0o2000
	}
	if (m & fs.ModeSticky) != 0 {
		out |= 0o1000
	}
	return out
}

func decodePosixWireMode(raw uint64, isDir bool) fs.FileMode {
	m := fs.FileMode(raw) & 0o777
	if (raw & 0o4000) != 0 {
		m |= fs.ModeSetuid
	}
	if (raw & 0o2000) != 0 {
		m |= fs.ModeSetgid
	}
	if (raw & 0o1000) != 0 {
		m |= fs.ModeSticky
	}
	if isDir {
		m |= fs.ModeDir
	}
	return m
}

func applyExtractFileMode(m fs.FileMode, fromArchive bool) fs.FileMode {
	keep := m & dirModeKeepMask
	if keep == 0 && !fromArchive && (m&modeExplicitZero) == 0 {
		return 0o644
	}
	out := m.Perm()
	if isEffectiveRoot() {
		out |= m & dirSpecialMask
	}
	return out
}

func applyExtractDirMode(m fs.FileMode, fromArchive bool) fs.FileMode {
	keep := m & dirModeKeepMask
	if keep == 0 && !fromArchive && (m&modeExplicitZero) == 0 {
		return 0o755
	}
	out := m.Perm()
	if isEffectiveRoot() {
		out |= m & dirSpecialMask
	}
	return out
}

func sanitizeRelPathWithBaseErr(p string, baseErr error) (string, error) {
	if p == "" || len(p) > maxPathLen || !utf8.ValidString(p) {
		return "", fmt.Errorf("%w: invalid path %q", baseErr, p)
	}
	for i := 0; i < len(p); i++ {
		c := p[i]
		if c < 0x20 || c == 0x7f || c == '\\' || c == ':' {
			return "", fmt.Errorf("%w: unsafe character in path %q", baseErr, p)
		}
	}
	if strings.HasPrefix(p, "/") || strings.HasSuffix(p, "/") {
		return "", fmt.Errorf("%w: invalid path %q", baseErr, p)
	}
	clean := path.Clean(p)
	if clean != p || clean == "." || !fs.ValidPath(clean) {
		return "", fmt.Errorf("%w: path traversal or non-canonical path rejected: %q", baseErr, p)
	}
	depth := 0
	start := 0
	for i := 0; i <= len(clean); i++ {
		if i == len(clean) || clean[i] == '/' {
			comp := clean[start:i]
			depth++
			if len(comp) == 0 || len(comp) > maxComponentLen || depth > maxPathDepth {
				return "", fmt.Errorf("%w: path depth or component length exceeded: %q", baseErr, p)
			}
			last := comp[len(comp)-1]
			if last == ' ' || last == '.' || isWindowsReservedName(comp) {
				return "", fmt.Errorf("%w: non-portable path component %q in %q", baseErr, comp, p)
			}
			start = i + 1
		}
	}
	if _, err := filepath.Localize(clean); err != nil {
		return "", fmt.Errorf("%w: non-localizable path %q: %v", baseErr, p, err)
	}
	return clean, nil
}

func sanitizeRelPath(p string) (string, error) {
	return sanitizeRelPathWithBaseErr(p, ErrCorrupt)
}

func sanitizeCallerRelPath(p string) (string, error) {
	return sanitizeRelPathWithBaseErr(p, ErrInvalidPath)
}

type pathKind struct {
	path  string
	isDir bool
}

// compareSlashFirst orders '/' below every other byte so "a" immediately precedes "a/b"
// even when siblings like "a.txt" or "a-" are present.
func compareSlashFirst(a, b string) int {
	n := min(len(a), len(b))
	for i := 0; i < n; i++ {
		ca, cb := a[i], b[i]
		if ca == cb {
			continue
		}
		if ca == '/' {
			return -1
		}
		if cb == '/' {
			return 1
		}
		if ca < cb {
			return -1
		}
		return 1
	}
	return cmp.Compare(len(a), len(b))
}

func validateEntryPaths(paths []string, isDir []bool) error {
	if len(paths) <= 1 {
		return nil
	}
	items := make([]pathKind, len(paths))
	for i := range paths {
		items[i] = pathKind{path: paths[i], isDir: isDir[i]}
	}
	slices.SortFunc(items, func(a, b pathKind) int {
		return compareSlashFirst(a.path, b.path)
	})
	for i := 1; i < len(items); i++ {
		if items[i-1].path == items[i].path {
			return fmt.Errorf("%w: duplicate archive path %q", ErrCorrupt, items[i].path)
		}
	}
	var stack []pathKind
	for _, it := range items {
		for len(stack) > 0 {
			top := stack[len(stack)-1]
			if len(it.path) > len(top.path) && it.path[len(top.path)] == '/' && strings.HasPrefix(it.path, top.path) {
				if !top.isDir {
					return fmt.Errorf("%w: conflicting file and directory path %q vs %q", ErrCorrupt, top.path, it.path)
				}
				break
			}
			stack = stack[:len(stack)-1]
		}
		stack = append(stack, it)
	}
	return nil
}

func encodeUnixSeconds(t time.Time) uint64 {
	sec := t.Unix()
	return uint64(sec<<1) ^ uint64(sec>>63)
}

func decodeUnixSeconds(v uint64) time.Time {
	sec := int64(v>>1) ^ -int64(v&1)
	return time.Unix(sec, 0).UTC()
}

func fileCategoryOrder(p string) int {
	ext := strings.ToLower(filepath.Ext(p))
	switch ext {
	case ".go", ".rs", ".c", ".h", ".cc", ".cpp", ".py", ".js", ".ts", ".java", ".rb", ".sh":
		return 1
	case ".md", ".txt", ".html", ".xml", ".css", ".svg", ".json", ".yaml", ".yml", ".toml":
		return 2
	case "", ".exe", ".dll", ".so", ".dylib", ".a", ".o":
		return 3
	case ".zip", ".jar", ".whl", ".nupkg":
		return 4
	default:
		return 5
	}
}

func putUvar(buf *bytes.Buffer, v uint64) {
	var tmp [10]byte
	n := binary.PutUvarint(tmp[:], v)
	buf.Write(tmp[:n])
}

func getUvar(r *bytes.Reader) (uint64, bool) {
	v, err := binary.ReadUvarint(r)
	return v, err == nil
}

func satAddU64(a, b uint64) uint64 {
	if a > math.MaxUint64-b {
		return math.MaxUint64
	}
	return a + b
}

func effectiveIndexCap(maxMem int64) uint64 {
	return min(uint64(maxIndexBytes), satAddU64(uint64(maxMem), 256<<10))
}

func maxSafeAllocUint64() uint64 {
	const cap32 = uint64(math.MaxUint32)
	maxInt := uint64(math.MaxInt - 1024)
	return min(cap32, maxInt)
}

var errNeedsSegmented = errors.New("zz: archive exceeds single-solid unpack memory budget")

// PackFiles compresses a slice of [File] entries into a content-aware multi-file archive written to w.
func PackFiles(w io.Writer, files []File, opts ...Option) error {
	cfg := applyOptions(opts)
	if err := cfg.ctxErr(); err != nil {
		return err
	}
	cutoff := singleSolidCutoff(cfg)
	safeMax := maxSafeAllocUint64()
	var rawSum uint64
	var maxSingle int64
	for i := range files {
		if !files[i].Mode.IsDir() {
			sz := len(files[i].Data)
			rawSum = satAddU64(rawSum, uint64(sz))
			if int64(sz) > maxSingle {
				maxSingle = int64(sz)
			}
		}
	}
	if cutoff >= 4096 && (rawSum > uint64(cutoff) || maxSingle > cutoff || rawSum > safeMax) {
		return packFilesSegmented(w, files, cfg)
	}
	err := packArchiveToWriter(w, files, cfg, false)
	if errors.Is(err, errNeedsSegmented) {
		return packFilesSegmented(w, files, cfg)
	}
	return err
}

// UnpackBytes verifies and decompresses an in-memory multi-file archive without copying the input slice.
func UnpackBytes(archive []byte, opts ...Option) ([]File, error) {
	cfg := applyOptions(opts)
	if err := cfg.ctxErr(); err != nil {
		return nil, err
	}
	if okSeg, files, err := tryUnpackSegmentedBytes(archive, cfg); okSeg {
		return files, err
	}
	return unpackArchiveBytes(archive, cfg)
}

// UnpackFiles reads and verifies a multi-file archive from r and returns its restored [File] entries.
func UnpackFiles(r io.Reader, opts ...Option) ([]File, error) {
	cfg := applyOptions(opts)
	if err := cfg.ctxErr(); err != nil {
		return nil, err
	}
	rawIndex, err := readArchiveFrontIndex(r, cfg)
	if err != nil {
		return nil, err
	}
	if peekArchFlags(rawIndex) == archFlagSegmented {
		return unpackSegmentedFilesFromReader(rawIndex, r, cfg)
	}
	return unpackClassicFilesAfterIndex(rawIndex, r, cfg)
}

func readArchiveFrontIndex(r io.Reader, cfg config) ([]byte, error) {
	var hdr [19]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
			return nil, ErrCorrupt
		}
		return nil, err
	}
	if string(hdr[:6]) != archiveMagic {
		return nil, ErrCorrupt
	}
	idxFlag := hdr[6]
	rawIdxLenU := uint64(binary.LittleEndian.Uint32(hdr[7:11]))
	compIdxLenU := uint64(binary.LittleEndian.Uint32(hdr[11:15]))
	wantIdxCRC := binary.LittleEndian.Uint32(hdr[15:19])
	if rawIdxLenU > maxIndexBytes || compIdxLenU > maxIndexBytes {
		return nil, ErrCorrupt
	}
	idxCap := effectiveIndexCap(cfg.maxMemory)
	if rawIdxLenU > idxCap || compIdxLenU > idxCap {
		return nil, ErrLimitExceeded
	}
	compIdx, err := readSliceBounded(r, int(compIdxLenU))
	if err != nil {
		if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
			return nil, ErrCorrupt
		}
		return nil, err
	}
	if checksum32(compIdx) != wantIdxCRC {
		return nil, ErrChecksum
	}
	return decodeIndexPayload(idxFlag, compIdx, int(rawIdxLenU))
}

type packScratch struct {
	fileSlab      []byte
	streamBuf     []byte
	slabCapHint   int
	streamCapHint int
}

type unpackScratch struct {
	compBuf     []byte
	liveBuf     []byte
	streamBuf   []byte
	liveCapHint int
}

func unpackClassicFilesAfterIndex(rawIndex []byte, r io.Reader, cfg config) ([]File, error) {
	return unpackClassicFilesAfterIndexMode(rawIndex, r, cfg, nil, false)
}

func unpackClassicFilesAfterIndexMode(rawIndex []byte, r io.Reader, cfg config, sc *unpackScratch, readOnlyFiles bool) ([]File, error) {
	parsed, err := parseArchiveIndex(rawIndex, cfg, nil)
	rawIndex = nil
	if err != nil {
		return nil, err
	}

	safeMax := maxSafeAllocUint64()
	var totalPayloadsU uint64
	for i := range parsed.jobs {
		totalPayloadsU = satAddU64(totalPayloadsU, uint64(parsed.jobs[i].meta.payloadLen))
	}
	if totalPayloadsU > safeMax || satAddU64(totalPayloadsU, uint64(parsed.liveLen)) > satAddU64(uint64(cfg.maxMemory), 64<<10) {
		return nil, ErrLimitExceeded
	}
	if totalPayloadsU > 0 {
		var compDst []byte
		if sc != nil {
			compDst = sc.compBuf[:0]
		}
		payloadSlab, err := readSliceBoundedInto(compDst, r, int(totalPayloadsU))
		if err != nil {
			if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
				return nil, ErrCorrupt
			}
			return nil, err
		}
		if sc != nil {
			sc.compBuf = payloadSlab[:0]
		}
		off := 0
		for i := range parsed.jobs {
			pl := int(parsed.jobs[i].meta.payloadLen)
			parsed.jobs[i].meta.payload = payloadSlab[off : off+pl]
			off += pl
		}
	}
	var trail [1]byte
	n, err := r.Read(trail[:])
	if n > 0 {
		return nil, ErrCorrupt
	}
	if err != nil && !errors.Is(err, io.EOF) {
		return nil, err
	}
	return unpackArchiveParsedWithScratch(parsed, cfg, sc, readOnlyFiles)
}

// ListArchive reads and verifies only the archive header and entry index from r without
// reading or decompressing payload data blocks.
func ListArchive(r io.Reader, opts ...Option) ([]ArchiveEntry, error) {
	cfg := applyOptions(opts)
	if err := cfg.ctxErr(); err != nil {
		return nil, err
	}
	rawIndex, err := readArchiveFrontIndex(r, cfg)
	if err != nil {
		return nil, err
	}
	if peekArchFlags(rawIndex) == archFlagSegmented {
		return listSegmentedArchive(rawIndex, cfg)
	}
	parsed, err := parseArchiveIndex(rawIndex, cfg, nil)
	if err != nil {
		return nil, err
	}
	out := make([]ArchiveEntry, len(parsed.entries))
	for i, e := range parsed.entries {
		out[i] = ArchiveEntry{
			Path:    e.path,
			Size:    int64(e.size),
			Mode:    e.mode,
			ModTime: e.modTime,
			CRC32:   e.crc,
		}
	}
	return out, nil
}

// PackDir scans root (a single regular file or directory tree), preserves file and directory
// permissions, modification timestamps, and empty subdirectories, groups files by content
// similarity, and writes a compressed archive to w. Inputs exceeding the single-solid memory
// threshold or containing multi-GiB files automatically stream in bounded-memory 64 MiB solid
// segments with 0-byte whole-file duplicate deduplication. Symlinks and special files inside
// directories are skipped; all directory reads are confined to root via [os.Root].
func PackDir(w io.Writer, root string, opts ...Option) error {
	cfg := applyOptions(opts)
	if err := cfg.ctxErr(); err != nil {
		return err
	}
	return packDirAuto(w, root, cfg)
}

// ExtractDir writes verified [File] entries safely under destDir using kernel-confined [os.Root]
// handles so no path or symlink can escape destDir.
func ExtractDir(destDir string, files []File, opts ...Option) error {
	cfg := applyOptions(opts)
	return writeDirFilesInternal(destDir, files, &cfg, false)
}

// UnpackDir reads and verifies a multi-file archive from r and extracts all directories and files
// (or those matching [WithPathFilter]) safely under destDir using kernel-confined [os.Root] handles.
func UnpackDir(r io.Reader, destDir string, opts ...Option) error {
	cfg := applyOptions(opts)
	if err := cfg.ctxErr(); err != nil {
		return err
	}
	rawIndex, err := readArchiveFrontIndex(r, cfg)
	if err != nil {
		return err
	}
	if peekArchFlags(rawIndex) == archFlagSegmented {
		return unpackSegmentedToDir(rawIndex, r, destDir, cfg)
	}
	files, err := unpackClassicFilesAfterIndexMode(rawIndex, r, cfg, nil, true)
	if err != nil {
		return err
	}
	if len(cfg.pathFilters) > 0 {
		selected := files[:0]
		for _, fl := range files {
			if matchesArchiveFilter(fl.Path, cfg.pathFilters) {
				selected = append(selected, fl)
			}
		}
		if len(selected) == 0 {
			return ErrNoMatch
		}
		files = selected
	}
	if maxOut := cfg.effectiveMaxOutput(); maxOut < math.MaxUint64 {
		var tot uint64
		for _, fl := range files {
			if uint64(len(fl.Data)) > maxOut-tot {
				return ErrLimitExceeded
			}
			tot += uint64(len(fl.Data))
		}
	}
	return writeDirFilesInternal(destDir, files, &cfg, true)
}

// rootDirCursor caches at most one open child *os.Root handle per worker goroutine so
// path-grouped operations execute 1-hop openat/utimensat/mkdirat syscalls while preserving
// full kernel-enforced os.Root confinement and O(workers) file-descriptor bounds.
type rootDirCursor struct {
	top    *os.Root
	curDir string
	cur    *os.Root
}

func (rc *rootDirCursor) close() {
	if rc.cur != nil && rc.cur != rc.top {
		_ = rc.cur.Close()
	}
	rc.cur = nil
	rc.curDir = ""
}

func (rc *rootDirCursor) split(relLocal string) (*os.Root, string, error) {
	dir := filepath.Dir(relLocal)
	base := filepath.Base(relLocal)
	if dir == "." || dir == "" {
		return rc.top, base, nil
	}
	if dir == rc.curDir && rc.cur != nil {
		return rc.cur, base, nil
	}
	rc.close()
	sub, err := rc.top.OpenRoot(dir)
	if err != nil {
		return nil, "", err
	}
	rc.curDir = dir
	rc.cur = sub
	return sub, base, nil
}

func writeBufferWithCursor(cur *rootDirCursor, topRoot *os.Root, relLocal string, data []byte, applyMode fs.FileMode, modTime time.Time, onCreated func()) error {
	parRoot, baseName, err := cur.split(relLocal)
	if err != nil {
		return err
	}
	outF, err := parRoot.OpenFile(baseName, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	if onCreated != nil {
		onCreated()
	}
	var wErr error
	if len(data) > 0 {
		_, wErr = outF.Write(data)
	}
	var fchmodErr error
	usedFchmod := false
	if wErr == nil && runtime.GOOS != "windows" && (applyMode&0o200) != 0 {
		fchmodErr = outF.Chmod(applyMode)
		usedFchmod = true
	}
	cErr := outF.Close()
	if wErr != nil || fchmodErr != nil || cErr != nil {
		_ = removeFileInRoot(topRoot, relLocal)
		if wErr != nil {
			return wErr
		}
		if fchmodErr != nil {
			return fchmodErr
		}
		return cErr
	}
	if !modTime.IsZero() {
		if tErr := parRoot.Chtimes(baseName, modTime, modTime); tErr != nil {
			return tErr
		}
	}
	if runtime.GOOS != "windows" && !usedFchmod {
		if mErr := parRoot.Chmod(baseName, applyMode); mErr != nil {
			return mErr
		}
	}
	return nil
}

func readRegularCappedWithInfo(f *os.File, fi fs.FileInfo, budget *atomic.Int64, safeMax uint64) ([]byte, error) {
	rem := budget.Load()
	if rem < 0 || fi.Size() > rem || uint64(fi.Size()) > safeMax {
		return nil, ErrLimitExceeded
	}
	readLim := min(uint64(rem), safeMax)
	lr := io.LimitReader(f, int64(readLim)+1)
	b, err := io.ReadAll(lr)
	if err != nil {
		return nil, err
	}
	if uint64(len(b)) > readLim || budget.Add(-int64(len(b))) < 0 {
		return nil, ErrLimitExceeded
	}
	return b, nil
}

func readRegularCapped(f *os.File, budget *atomic.Int64, safeMax uint64) ([]byte, fs.FileInfo, error) {
	fi, err := f.Stat()
	if err != nil {
		return nil, nil, err
	}
	if !fi.Mode().IsRegular() {
		return nil, nil, fmt.Errorf("%w: non-regular file %q", fs.ErrInvalid, fi.Name())
	}
	b, err := readRegularCappedWithInfo(f, fi, budget, safeMax)
	if err != nil {
		return nil, nil, err
	}
	return b, fi, nil
}

func loadDirFiles(root string, cfg *config) ([]File, error) {
	origBase := filepath.Base(filepath.Clean(root))
	resolved, err := filepath.EvalSymlinks(root)
	if err == nil {
		root = resolved
	}
	info, err := os.Lstat(root)
	if err != nil {
		return nil, err
	}
	safeMax := maxSafeAllocUint64()
	if !info.IsDir() {
		f, err := os.Open(root)
		if err != nil {
			return nil, err
		}
		defer f.Close()
		var budget atomic.Int64
		budget.Store(cfg.maxMemory)
		b, fi, err := readRegularCapped(f, &budget, safeMax)
		if err != nil {
			return nil, err
		}
		if origBase == "." || origBase == string(filepath.Separator) || origBase == "" {
			origBase = filepath.Base(root)
		}
		return []File{{
			Path:    origBase,
			Data:    b,
			Mode:    scannedDiskMode(fi.Mode(), false),
			ModTime: fi.ModTime().UTC().Truncate(time.Second),
		}}, nil
	}

	osRoot, err := os.OpenRoot(root)
	if err != nil {
		return nil, err
	}
	defer osRoot.Close()

	type pathItem struct {
		rel     string
		mode    fs.FileMode
		modTime time.Time
		size    int64
	}
	var fileItems []pathItem
	var dirEntries []File
	var walkTotal int64

	err = fs.WalkDir(osRoot.FS(), ".", func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if err := cfg.ctxErr(); err != nil {
			return err
		}
		if p == "." {
			return nil
		}
		if _, sErr := sanitizeCallerRelPath(p); sErr != nil {
			if cfg.strictPaths {
				return sErr
			}
			cfg.warnf("zz: skipping non-portable path %q", p)
			if d.IsDir() {
				return fs.SkipDir
			}
			return nil
		}
		if len(fileItems)+len(dirEntries) >= maxFilesCount {
			return ErrLimitExceeded
		}
		if d.IsDir() {
			fi, err := d.Info()
			if err != nil {
				return err
			}
			dirEntries = append(dirEntries, File{
				Path:    p,
				Mode:    scannedDiskMode(fi.Mode(), true),
				ModTime: fi.ModTime().UTC().Truncate(time.Second),
			})
			return nil
		}
		if d.Type().IsRegular() {
			fi, err := d.Info()
			if err != nil {
				return err
			}
			if uint64(fi.Size()) > safeMax || fi.Size() > cfg.maxMemory-walkTotal {
				return ErrLimitExceeded
			}
			walkTotal += fi.Size()
			fileItems = append(fileItems, pathItem{
				rel:     p,
				mode:    scannedDiskMode(fi.Mode(), false),
				modTime: fi.ModTime().UTC().Truncate(time.Second),
				size:    fi.Size(),
			})
		}
		return nil
	})
	if err != nil {
		return nil, err
	}

	slices.SortFunc(fileItems, func(a, b pathItem) int {
		return cmp.Compare(a.rel, b.rel)
	})

	files := make([]File, len(fileItems), len(fileItems)+len(dirEntries))
	if len(fileItems) > 0 {
		const workerSlabBytes = 2 << 20
		const workerSlabMaxFile = 256 << 10
		maxPageBytes := int(min(int64(workerSlabBytes), max(int64(4096), walkTotal)))

		var budget atomic.Int64
		budget.Store(cfg.maxMemory - walkTotal)

		nW := min(min(cfg.workers, maxDiskIOWorkers), len(fileItems))
		var nextBatch atomic.Int64
		const readBatch = 32

		var readErr error
		var errOnce sync.Once
		var wg sync.WaitGroup
		wg.Add(nW)
		for range nW {
			go func() {
				defer wg.Done()
				cur := rootDirCursor{top: osRoot}
				defer cur.close()
				var workerPage []byte
				for {
					end := int(nextBatch.Add(readBatch))
					start := end - readBatch
					if start >= len(fileItems) {
						return
					}
					if end > len(fileItems) {
						end = len(fileItems)
					}
					for idx := start; idx < end; idx++ {
						if err := cfg.ctxErr(); err != nil {
							errOnce.Do(func() { readErr = err })
							return
						}
						it := fileItems[idx]
						parRoot, baseName, sErr := cur.split(filepath.FromSlash(it.rel))
						if sErr != nil {
							errOnce.Do(func() { readErr = sErr })
							return
						}
						f, err := parRoot.Open(baseName)
						if err != nil {
							errOnce.Do(func() { readErr = err })
							return
						}
						fi, stErr := f.Stat()
						if stErr != nil || !fi.Mode().IsRegular() {
							_ = f.Close()
							errOnce.Do(func() {
								if stErr != nil {
									readErr = stErr
								} else {
									readErr = fmt.Errorf("%w: non-regular file %q", fs.ErrInvalid, it.rel)
								}
							})
							return
						}
						var b []byte
						if fi.Size() == it.size {
							sz := int(it.size)
							var dst []byte
							if sz > workerSlabMaxFile {
								dst = make([]byte, sz)
							} else if sz > 0 {
								if len(workerPage) < sz {
									workerPage = make([]byte, max(sz, maxPageBytes))
								}
								dst = workerPage[:sz:sz]
								workerPage = workerPage[sz:]
							}
							nRead, rErr := io.ReadFull(f, dst)
							if rErr == nil {
								var extra [1]byte
								nExtra, eErr := f.Read(extra[:])
								if nExtra == 0 && (eErr == nil || errors.Is(eErr, io.EOF)) {
									_ = f.Close()
									b = dst
								} else if eErr != nil && !errors.Is(eErr, io.EOF) {
									_ = f.Close()
									errOnce.Do(func() { readErr = eErr })
									return
								} else {
									rem := budget.Load()
									if rem < 1 || uint64(it.size)+1 > safeMax {
										_ = f.Close()
										errOnce.Do(func() { readErr = ErrLimitExceeded })
										return
									}
									maxExtra := min(uint64(rem), safeMax-uint64(it.size))
									tail, tErr := io.ReadAll(io.LimitReader(f, int64(maxExtra)))
									_ = f.Close()
									if tErr != nil {
										errOnce.Do(func() { readErr = tErr })
										return
									}
									extraTotal := 1 + len(tail)
									if uint64(extraTotal) > maxExtra || budget.Add(-int64(extraTotal)) < 0 {
										errOnce.Do(func() { readErr = ErrLimitExceeded })
										return
									}
									grown := make([]byte, int(it.size)+extraTotal)
									copy(grown, dst)
									grown[int(it.size)] = extra[0]
									copy(grown[int(it.size)+1:], tail)
									b = grown
								}
							} else if errors.Is(rErr, io.EOF) || errors.Is(rErr, io.ErrUnexpectedEOF) {
								_ = f.Close()
								budget.Add(it.size - int64(nRead))
								b = dst[:nRead:nRead]
							} else {
								_ = f.Close()
								errOnce.Do(func() { readErr = rErr })
								return
							}
						} else {
							budget.Add(it.size)
							var cErr error
							b, cErr = readRegularCappedWithInfo(f, fi, &budget, safeMax)
							_ = f.Close()
							if cErr != nil {
								errOnce.Do(func() { readErr = cErr })
								return
							}
						}
						files[idx] = File{
							Path:    it.rel,
							Data:    b,
							Mode:    scannedDiskMode(fi.Mode(), false),
							ModTime: fi.ModTime().UTC().Truncate(time.Second),
						}
					}
				}
			}()
		}
		wg.Wait()
		if readErr != nil {
			return nil, readErr
		}
	}
	files = append(files, dirEntries...)
	return files, nil
}

func isRootCaseInsensitive(root *os.Root) (bool, error) {
	var rnd [8]byte
	for range 8 {
		_, _ = rand.Read(rnd[:])
		hexPart := hex.EncodeToString(rnd[:])
		lowerName := ".zz-ci-probe-" + hexPart
		upperName := ".ZZ-CI-PROBE-" + strings.ToUpper(hexPart)
		f, err := root.OpenFile(lowerName, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
		if err != nil {
			if os.IsExist(err) {
				continue
			}
			return false, err
		}
		_ = f.Close()
		_, stErr := root.Lstat(upperName)
		_ = root.Remove(lowerName)
		return stErr == nil, nil
	}
	return false, nil
}

func foldPathCase(s string) string {
	hasNonASCII := false
	for i := range len(s) {
		if s[i] >= utf8.RuneSelf {
			hasNonASCII = true
			break
		}
	}
	if !hasNonASCII {
		return strings.ToLower(s)
	}
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		if r < utf8.RuneSelf {
			if r >= 'A' && r <= 'Z' {
				r += 'a' - 'A'
			}
			b.WriteByte(byte(r))
			continue
		}
		canon := r
		for f := unicode.SimpleFold(r); f != r && f != 0; f = unicode.SimpleFold(f) {
			if f < canon {
				canon = f
			}
		}
		b.WriteRune(canon)
	}
	return b.String()
}

// setAsideFiles coordinates transactional disk extraction inside an os.Root: all extracted regular
// files are written to sibling .zz-new-<token>-<n> temporary files first without moving or deleting
// any pre-existing files at their target paths. Only after every block, segment, and clone has passed
// CRC verification does commit() atomically publish the staged files into place, ensuring that even
// an uncatchable SIGKILL mid-extraction leaves every destination path holding either its complete
// old content or its complete new content.
type setAsideFiles struct {
	root           *os.Root
	token          string
	items          []setAsideFile
	existingTarget map[string]existingFileMeta
	claimedByPar   map[string][]os.FileInfo
	createdDirs    []string
	createdDirInfo []os.FileInfo
	existingDirs   []savedDirMeta
	dirsByParent   map[string][]os.FileInfo
	parentEntries  map[string][]fs.DirEntry
	mu             sync.Mutex
	stagedSeq      atomic.Int64
	stagedFiles    []stagedNewFile
	createdFiles   []string
}

type existingFileMeta struct {
	origOnDisk string
	origPerm   fs.FileMode
}

type stagedNewFile struct {
	tmpRel   string
	finalRel string
}

type setAsideFile struct {
	orig      string
	kept      string
	origPerm  fs.FileMode
	chmodUsed bool
}

type savedDirMeta struct {
	rel      string
	mode     fs.FileMode
	modTime  time.Time
	chmodded bool
}

func newSetAsideFiles(root *os.Root) *setAsideFiles {
	var rnd [8]byte
	_, _ = rand.Read(rnd[:])
	return &setAsideFiles{
		root:           root,
		token:          hex.EncodeToString(rnd[:]),
		existingTarget: make(map[string]existingFileMeta),
		claimedByPar:   make(map[string][]os.FileInfo),
		dirsByParent:   make(map[string][]os.FileInfo),
		parentEntries:  make(map[string][]fs.DirEntry),
	}
}

func (sa *setAsideFiles) resolveOnDiskRelPath(relLocal string, fi os.FileInfo) string {
	par := filepath.Dir(relLocal)
	base := filepath.Base(relLocal)
	ents, ok := sa.parentEntries[par]
	if !ok {
		if df, err := sa.root.Open(par); err == nil {
			ents, _ = df.ReadDir(-1)
			_ = df.Close()
		}
		sa.parentEntries[par] = ents
	}
	for _, de := range ents {
		if de.Name() == base {
			return relLocal
		}
	}
	foldBase := foldPathCase(base)
	for _, de := range ents {
		cand := de.Name()
		if par != "." {
			cand = filepath.Join(par, cand)
		}
		if foldPathCase(de.Name()) == foldBase {
			if cfi, err := sa.root.Lstat(cand); err == nil && os.SameFile(fi, cfi) {
				return cand
			}
		}
	}
	for _, de := range ents {
		cand := de.Name()
		if par != "." {
			cand = filepath.Join(par, cand)
		}
		if cfi, err := sa.root.Lstat(cand); err == nil && os.SameFile(fi, cfi) {
			return cand
		}
	}
	return relLocal
}

func (sa *setAsideFiles) prepareDirFast(cur *rootDirCursor, d string, targetPerm fs.FileMode, destWasEmpty, recordDirInfo bool) (fs.FileMode, bool, error) {
	if !destWasEmpty || recordDirInfo {
		return sa.prepareDir(d, targetPerm, destWasEmpty)
	}
	workMode := (targetPerm & fs.ModePerm) | 0700
	parRoot, baseName, err := cur.split(d)
	if err != nil {
		return 0, false, err
	}
	if err := parRoot.Mkdir(baseName, workMode); err != nil {
		if os.IsExist(err) {
			return 0, false, fmt.Errorf("%w: colliding destination directory %q: %v", ErrCorrupt, d, err)
		}
		return 0, false, err
	}
	sa.createdDirs = append(sa.createdDirs, d)
	return 0, false, nil
}

func (sa *setAsideFiles) prepareDir(d string, targetPerm fs.FileMode, destWasEmpty bool) (fs.FileMode, bool, error) {
	par := filepath.Dir(d)
	if !destWasEmpty {
		if fi, err := sa.root.Lstat(d); err == nil {
			if (fi.Mode() & os.ModeSymlink) != 0 {
				return 0, false, fmt.Errorf("%w: refusing to traverse symlink directory %q", fs.ErrInvalid, d)
			}
			if !fi.IsDir() {
				return 0, false, fmt.Errorf("%w: destination path %q exists and is not a directory", fs.ErrExist, d)
			}
			for _, prev := range sa.dirsByParent[par] {
				if os.SameFile(fi, prev) {
					return 0, false, fmt.Errorf("%w: colliding destination directory %q", ErrCorrupt, d)
				}
			}
			curMode := fi.Mode() & dirModeKeepMask
			workMode := curMode | 0700
			chmodded := curMode != workMode
			if chmodded {
				if err := sa.root.Chmod(d, workMode); err != nil {
					return 0, false, err
				}
			}
			sa.dirsByParent[par] = append(sa.dirsByParent[par], fi)
			sa.existingDirs = append(sa.existingDirs, savedDirMeta{
				rel:      d,
				mode:     curMode,
				modTime:  fi.ModTime(),
				chmodded: chmodded,
			})
			return curMode, true, nil
		} else if !os.IsNotExist(err) {
			return 0, false, err
		}
	}
	workMode := (targetPerm & fs.ModePerm) | 0700
	if err := sa.root.Mkdir(d, workMode); err != nil {
		if os.IsExist(err) {
			return 0, false, fmt.Errorf("%w: colliding destination directory %q: %v", ErrCorrupt, d, err)
		}
		return 0, false, err
	}
	sa.createdDirs = append(sa.createdDirs, d)
	if fi, err := sa.root.Lstat(d); err == nil {
		sa.dirsByParent[par] = append(sa.dirsByParent[par], fi)
		sa.createdDirInfo = append(sa.createdDirInfo, fi)
	}
	return 0, false, nil
}

// setAsideIfExisting inspects a target file path before extraction without moving any existing file
// away from its path, rejecting intra-archive directory/file or case/Unicode collisions (ErrCorrupt)
// and pre-existing non-regular entries (fs.ErrExist).
func (sa *setAsideFiles) setAsideIfExisting(relLocal string) error {
	fi, err := sa.root.Lstat(relLocal)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	if !fi.Mode().IsRegular() {
		if fi.IsDir() {
			for _, cfi := range sa.createdDirInfo {
				if os.SameFile(fi, cfi) {
					return fmt.Errorf("%w: colliding destination path %q", ErrCorrupt, relLocal)
				}
			}
		}
		return fmt.Errorf("%w: refusing to overwrite non-regular file %q", fs.ErrExist, relLocal)
	}
	par := filepath.Dir(relLocal)
	for _, prev := range sa.claimedByPar[par] {
		if os.SameFile(fi, prev) {
			return fmt.Errorf("%w: colliding destination path %q", ErrCorrupt, relLocal)
		}
	}
	sa.claimedByPar[par] = append(sa.claimedByPar[par], fi)
	origOnDisk := sa.resolveOnDiskRelPath(relLocal, fi)
	sa.existingTarget[relLocal] = existingFileMeta{
		origOnDisk: origOnDisk,
		origPerm:   fi.Mode().Perm(),
	}
	return nil
}

func (sa *setAsideFiles) nextStagedPath(relLocal string) string {
	seq := sa.stagedSeq.Add(1) - 1
	name := ".zz-new-" + sa.token + "-" + strconv.FormatInt(seq, 10)
	dir := filepath.Dir(relLocal)
	if dir == "." || dir == "" {
		return name
	}
	return filepath.Join(dir, name)
}

func (sa *setAsideFiles) recordStagedFile(tmpRel, finalRel string) {
	sa.mu.Lock()
	sa.stagedFiles = append(sa.stagedFiles, stagedNewFile{tmpRel: tmpRel, finalRel: finalRel})
	sa.mu.Unlock()
}

func (sa *setAsideFiles) recordCreatedFile(relLocal string) {
	sa.mu.Lock()
	sa.createdFiles = append(sa.createdFiles, relLocal)
	sa.mu.Unlock()
}

// restore rolls back a failed extraction: removing staged temporary files and any newly published
// files, restoring any backed-up originals, removing newly created directories, and restoring
// pre-existing directory metadata.
func (sa *setAsideFiles) restore() {
	sa.mu.Lock()
	staged := sa.stagedFiles
	sa.stagedFiles = nil
	created := sa.createdFiles
	sa.createdFiles = nil
	sa.mu.Unlock()

	for i := len(staged) - 1; i >= 0; i-- {
		_ = removeFileInRoot(sa.root, staged[i].tmpRel)
	}
	for i := len(created) - 1; i >= 0; i-- {
		_ = removeFileInRoot(sa.root, created[i])
	}
	for i := len(sa.items) - 1; i >= 0; i-- {
		it := sa.items[i]
		if err := sa.root.Rename(it.kept, it.orig); err != nil {
			_ = removeFileInRoot(sa.root, it.orig)
			_ = sa.root.Rename(it.kept, it.orig)
		}
		if it.chmodUsed {
			_ = sa.root.Chmod(it.orig, it.origPerm)
		}
	}
	sa.items = nil

	for i := len(sa.createdDirs) - 1; i >= 0; i-- {
		_ = sa.root.Remove(sa.createdDirs[i])
	}
	sa.createdDirs = nil

	for i := len(sa.existingDirs) - 1; i >= 0; i-- {
		ed := sa.existingDirs[i]
		if ed.chmodded {
			_ = sa.root.Chmod(ed.rel, ed.mode)
		}
		if !ed.modTime.IsZero() {
			_ = sa.root.Chtimes(ed.rel, ed.modTime, ed.modTime)
		}
	}
	sa.existingDirs = nil
}

func maxAllowedExtractDirs(maxMem int64) int {
	capByMem := uint64(maxMem)/256 + 64
	return int(min(uint64(maxFilesCount), capByMem))
}

func finalizeDirMetadata(root *os.Root, dirList []string, dirs map[string]fs.FileMode, explicitDir map[string]bool, dirTimes map[string]time.Time, preExistingMode map[string]fs.FileMode) error {
	var firstMetaErr error
	cur := rootDirCursor{top: root}
	defer cur.close()
	for i := len(dirList) - 1; i >= 0; i-- {
		d := dirList[i]
		parRoot, baseName, sErr := cur.split(d)
		if sErr != nil {
			if firstMetaErr == nil {
				firstMetaErr = sErr
			}
			continue
		}
		if mt, ok := dirTimes[d]; ok {
			if err := parRoot.Chtimes(baseName, mt, mt); err != nil && firstMetaErr == nil {
				firstMetaErr = err
			}
		}
		if origMode, existed := preExistingMode[d]; existed {
			workMode := origMode | 0700
			if !explicitDir[d] {
				if origMode != workMode {
					if err := parRoot.Chmod(baseName, origMode); err != nil && firstMetaErr == nil {
						firstMetaErr = err
					}
				}
			} else {
				targetMode := (origMode & dirSpecialMask) | (dirs[d] & dirModeKeepMask)
				if targetMode != workMode {
					if err := parRoot.Chmod(baseName, targetMode); err != nil && firstMetaErr == nil {
						firstMetaErr = err
					}
				}
			}
		} else {
			targetMode := dirs[d] & dirModeKeepMask
			if runtime.GOOS != "windows" {
				if err := parRoot.Chmod(baseName, targetMode); err != nil && firstMetaErr == nil {
					firstMetaErr = err
				}
			}
		}
	}
	return firstMetaErr
}

// commit atomically publishes all staged .zz-new-* files to their final destination paths once
// every target file has been extracted and verified, then disarms restore.
func (sa *setAsideFiles) commit() error {
	sa.mu.Lock()
	staged := sa.stagedFiles
	sa.mu.Unlock()

	// Pass 1: publish brand-new files first so any intra-archive Unicode normalization collision
	// fails cleanly with ErrCorrupt before touching a single pre-existing file.
	cur := rootDirCursor{top: sa.root}
	defer cur.close()
	for idx := range staged {
		sf := &staged[idx]
		if _, existed := sa.existingTarget[sf.finalRel]; existed {
			continue
		}
		parRoot, finalBase, sErr := cur.split(sf.finalRel)
		if sErr != nil {
			return sErr
		}
		tmpBase := filepath.Base(sf.tmpRel)
		if lErr := parRoot.Link(tmpBase, finalBase); lErr == nil {
			sa.recordCreatedFile(sf.finalRel)
			if rErr := parRoot.Remove(tmpBase); rErr != nil {
				_ = removeFileInRoot(sa.root, sf.tmpRel)
			}
			continue
		} else if os.IsExist(lErr) {
			return fmt.Errorf("%w: colliding destination path %q: %v", ErrCorrupt, filepath.ToSlash(sf.finalRel), lErr)
		}
		if _, stErr := parRoot.Lstat(finalBase); stErr == nil {
			return fmt.Errorf("%w: colliding destination path %q", ErrCorrupt, filepath.ToSlash(sf.finalRel))
		}
		if rErr := parRoot.Rename(tmpBase, finalBase); rErr != nil {
			return rErr
		}
		sa.recordCreatedFile(sf.finalRel)
	}

	// Pass 2: atomically replace pre-existing regular files via Rename (keeping a hardlink backup
	// during the swap pass so originals never leave their paths and remain restorable on mid-swap error).
	for idx := range staged {
		sf := &staged[idx]
		ex, existed := sa.existingTarget[sf.finalRel]
		if !existed {
			continue
		}
		kept := filepath.Join(filepath.Dir(ex.origOnDisk), ".zz-old-"+sa.token+"-"+strconv.Itoa(len(sa.items)))
		linkedBackup := false
		if sa.root.Link(ex.origOnDisk, kept) == nil {
			linkedBackup = true
			sa.items = append(sa.items, setAsideFile{
				orig:     ex.origOnDisk,
				kept:     kept,
				origPerm: ex.origPerm,
			})
		}
		rErr := sa.root.Rename(sf.tmpRel, sf.finalRel)
		if rErr != nil && runtime.GOOS == "windows" {
			_ = sa.root.Chmod(ex.origOnDisk, 0600)
			if linkedBackup {
				sa.items[len(sa.items)-1].chmodUsed = true
			}
			rErr = sa.root.Rename(sf.tmpRel, sf.finalRel)
		}
		if rErr != nil {
			return rErr
		}
		if ex.origOnDisk != sf.finalRel {
			// On case-sensitive filesystems origOnDisk == finalRel; on case-insensitive ones Rename
			// updates or replaces the entry, and if an extra link remained under old spelling remove it.
			if fiNew, err1 := sa.root.Lstat(sf.finalRel); err1 == nil {
				if fiOld, err2 := sa.root.Lstat(ex.origOnDisk); err2 == nil && !os.SameFile(fiNew, fiOld) {
					_ = removeFileInRoot(sa.root, ex.origOnDisk)
				}
			}
		}
		_ = linkedBackup
	}

	for _, it := range sa.items {
		_ = removeFileInRoot(sa.root, it.kept)
	}
	sa.items = nil
	sa.mu.Lock()
	sa.stagedFiles = nil
	sa.createdFiles = nil
	sa.mu.Unlock()
	sa.createdDirs = nil
	sa.existingDirs = nil
	return nil
}

func removeFileInRoot(root *os.Root, relLocal string) error {
	err := root.Remove(relLocal)
	if err != nil && runtime.GOOS == "windows" {
		_ = root.Chmod(relLocal, 0600)
		err = root.Remove(relLocal)
	}
	return err
}

func writeDirFilesInternal(destDir string, files []File, cfg *config, fromArchive bool) error {
	if err := cfg.ctxErr(); err != nil {
		return err
	}

	dirs := make(map[string]fs.FileMode, len(files)/4+1)
	explicitDir := make(map[string]bool)
	dirTimes := make(map[string]time.Time)
	cleanPaths := make([]string, len(files))
	foldedPaths := make([]string, len(files))
	isDirFlags := make([]bool, len(files))
	hasNonASCII := false

	addAncestors := func(slashDir string) {
		for cur := slashDir; cur != "." && cur != "/"; cur = path.Dir(cur) {
			loc := filepath.FromSlash(cur)
			if _, exists := dirs[loc]; !exists {
				dirs[loc] = 0755
			}
		}
	}

	for i, f := range files {
		var cp string
		var err error
		if fromArchive {
			cp, err = sanitizeRelPath(f.Path)
		} else {
			cp, err = sanitizeCallerRelPath(f.Path)
		}
		if err != nil {
			return err
		}
		if !hasNonASCII {
			for k := range len(cp) {
				if cp[k] >= utf8.RuneSelf {
					hasNonASCII = true
					break
				}
			}
		}
		if f.Mode.IsDir() && len(f.Data) != 0 {
			return fmt.Errorf("%w: directory entry %q cannot carry file data", ErrCorrupt, cp)
		}
		cleanPaths[i] = cp
		foldedPaths[i] = foldPathCase(cp)
		isDirFlags[i] = f.Mode.IsDir()
		if f.Mode.IsDir() {
			addAncestors(path.Dir(cp))
			loc := filepath.FromSlash(cp)
			dirs[loc] = applyExtractDirMode(f.Mode, fromArchive)
			explicitDir[loc] = true
			if !f.ModTime.IsZero() {
				dirTimes[loc] = f.ModTime
			}
		} else {
			addAncestors(path.Dir(cp))
		}
	}
	if err := validateEntryPaths(cleanPaths, isDirFlags); err != nil {
		return err
	}
	hasCaseCollision := validateEntryPaths(foldedPaths, isDirFlags) != nil

	if err := os.MkdirAll(destDir, 0755); err != nil {
		return err
	}
	destWasEmpty := false
	if topEnts, rErr := os.ReadDir(destDir); rErr == nil && len(topEnts) == 0 {
		destWasEmpty = true
	}
	root, err := os.OpenRoot(destDir)
	if err != nil {
		return err
	}
	defer root.Close()

	if hasCaseCollision {
		ci, err := isRootCaseInsensitive(root)
		if err != nil {
			return err
		}
		if ci {
			return fmt.Errorf("%w: archive contains case-colliding paths on case-insensitive destination %q", ErrCorrupt, destDir)
		}
	}

	dirCap := maxAllowedExtractDirs(cfg.maxMemory)
	if len(dirs) > dirCap {
		return ErrLimitExceeded
	}
	dirList := make([]string, 0, len(dirs))
	for d := range dirs {
		dirList = append(dirList, d)
	}
	slices.Sort(dirList)

	replaced := newSetAsideFiles(root)
	defer replaced.restore()

	preExistingMode := make(map[string]fs.FileMode)
	needDirInfo := !destWasEmpty || hasNonASCII || hasCaseCollision
	{
		dirCur := rootDirCursor{top: root}
		for _, d := range dirList {
			if err := cfg.ctxErr(); err != nil {
				dirCur.close()
				return err
			}
			origMode, existed, err := replaced.prepareDirFast(&dirCur, d, dirs[d], destWasEmpty, needDirInfo)
			if err != nil {
				dirCur.close()
				return err
			}
			if existed {
				preExistingMode[d] = origMode
			}
		}
		dirCur.close()
	}

	var regIndices []int
	for i, f := range files {
		if !f.Mode.IsDir() {
			regIndices = append(regIndices, i)
		}
	}
	slices.SortFunc(regIndices, func(a, b int) int {
		return cmp.Compare(cleanPaths[a], cleanPaths[b])
	})

	if !destWasEmpty || (hasNonASCII && len(dirList) > 0) {
		// Serial pre-pass moves pre-existing regular files aside and catches NFC/NFD dir-vs-file
		// collisions before parallel O_CREATE|O_EXCL workers run; originals stay until commit().
		for _, i := range regIndices {
			if err := cfg.ctxErr(); err != nil {
				return err
			}
			relLocal := filepath.FromSlash(cleanPaths[i])
			if err := replaced.setAsideIfExisting(relLocal); err != nil {
				return err
			}
		}
	}

	// When destDir started completely empty, all paths are pure ASCII (no NFC/NFD folding ambiguity),
	// case-collision safety was verified above, and all file contents are already CRC-verified in RAM,
	// write directly to target filenames using 1-hop cached directory os.Root handles (still tracking
	// createdFiles for rollback on mid-write I/O error or context cancellation).
	directEmpty := destWasEmpty && !hasNonASCII

	if len(regIndices) > 0 {
		var nextBatch atomic.Int64
		const writeBatch = 32

		var writeErr error
		var errOnce sync.Once
		var wg sync.WaitGroup
		nW := min(min(cfg.workers, maxDiskIOWorkers), len(regIndices))
		wg.Add(nW)
		for range nW {
			go func() {
				defer wg.Done()
				cur := rootDirCursor{top: root}
				defer cur.close()
				for {
					end := int(nextBatch.Add(writeBatch))
					start := end - writeBatch
					if start >= len(regIndices) {
						return
					}
					if end > len(regIndices) {
						end = len(regIndices)
					}
					for pos := start; pos < end; pos++ {
						if err := cfg.ctxErr(); err != nil {
							errOnce.Do(func() { writeErr = err })
							return
						}
						i := regIndices[pos]
						relLocal := filepath.FromSlash(cleanPaths[i])
						applyMode := applyExtractFileMode(files[i].Mode, fromArchive)
						if directEmpty {
							wErr := writeBufferWithCursor(&cur, root, relLocal, files[i].Data, applyMode, files[i].ModTime, func() {
								replaced.recordCreatedFile(relLocal)
							})
							if wErr != nil {
								errOnce.Do(func() { writeErr = wErr })
								return
							}
						} else {
							tmpLocal := replaced.nextStagedPath(relLocal)
							wErr := writeBufferWithCursor(&cur, root, tmpLocal, files[i].Data, applyMode, files[i].ModTime, func() {
								replaced.recordStagedFile(tmpLocal, relLocal)
							})
							if wErr != nil {
								errOnce.Do(func() { writeErr = wErr })
								return
							}
						}
					}
				}
			}()
		}
		wg.Wait()
		if writeErr != nil {
			return writeErr
		}
	}

	if err := replaced.commit(); err != nil {
		return err
	}
	return finalizeDirMetadata(root, dirList, dirs, explicitDir, dirTimes, preExistingMode)
}

func packArchiveToWriter(w io.Writer, files []File, cfg config, ownFiles bool) error {
	return packArchiveToWriterWithScratch(w, files, cfg, ownFiles, nil)
}

func packArchiveToWriterWithScratch(w io.Writer, files []File, cfg config, ownFiles bool, ps *packScratch) error {
	if len(files) > maxFilesCount {
		return fmt.Errorf("%w: too many files (%d > %d)", ErrLimitExceeded, len(files), maxFilesCount)
	}
	safeMax := maxSafeAllocUint64()
	cleanRel := make([]string, len(files))
	isDirFlags := make([]bool, len(files))
	var rawInputSum int64
	for i, f := range files {
		cp, err := sanitizeCallerRelPath(f.Path)
		if err != nil {
			return err
		}
		cleanRel[i] = cp
		isDirFlags[i] = f.Mode.IsDir()
		if f.Mode.IsDir() && len(f.Data) != 0 {
			return fmt.Errorf("%w: directory entry %q cannot carry file data", ErrCorrupt, cp)
		}
		if uint64(len(f.Data)) > safeMax || int64(len(f.Data)) > cfg.maxMemory-rawInputSum {
			return fmt.Errorf("%w: input exceeds memory or 4 GiB file limit", ErrLimitExceeded)
		}
		rawInputSum += int64(len(f.Data))
	}
	if err := validateEntryPaths(cleanRel, isDirFlags); err != nil {
		return err
	}

	type crackedItem struct {
		oz *deflate.OpenedZip
		ok bool
	}
	cracked := make([]crackedItem, len(files))
	if cfg.openZips && len(files) > 0 {
		remBudget := min(cfg.maxMemory, int64(safeMax)) - rawInputSum
		if cfg.zipBudgetCap > 0 && remBudget > cfg.zipBudgetCap {
			remBudget = cfg.zipBudgetCap
		}
		type zipPlan struct {
			idx    int
			rawCap int64
		}
		var plans []zipPlan
		var maxPeakTransient int64
		var retainedSum int64
		for i, f := range files {
			if f.Mode.IsDir() || len(f.Data) < 128 || binary.LittleEndian.Uint32(f.Data[:4]) != 0x04034b50 {
				continue
			}
			avail := remBudget - retainedSum
			if avail <= int64(len(f.Data)) {
				continue
			}
			rawCap, peak := deflate.EstimateZipRawBytes(f.Data, avail)
			if rawCap <= 0 {
				continue
			}
			// Ensure retained RawData + concurrent worker transient tokenEv slices fit within remBudget.
			transient := peak - rawCap
			if retainedSum+rawCap+transient > remBudget {
				continue
			}
			retainedSum += rawCap
			if transient > maxPeakTransient {
				maxPeakTransient = transient
			}
			plans = append(plans, zipPlan{idx: i, rawCap: rawCap})
		}

		if len(plans) > 0 {
			wCnt := min(cfg.workers, len(plans))
			if maxPeakTransient > 0 && retainedSum+int64(wCnt)*maxPeakTransient > remBudget {
				availForWorkers := max(int64(0), remBudget-retainedSum)
				wCnt = max(1, min(wCnt, int(availForWorkers/maxPeakTransient)))
			}
			ch := make(chan zipPlan, len(plans))
			for _, pl := range plans {
				ch <- pl
			}
			close(ch)
			var wg sync.WaitGroup
			wg.Add(wCnt)
			cancelZip := func() bool { return cfg.ctxErr() != nil }
			for range wCnt {
				go func() {
					defer wg.Done()
					for pl := range ch {
						if cancelZip() {
							return
						}
						if oz, ok := deflate.TryOpenZipCtx(files[pl.idx].Data, pl.rawCap, cancelZip); ok {
							cracked[pl.idx] = crackedItem{oz: oz, ok: true}
						}
					}
				}()
			}
			wg.Wait()
			if err := cfg.ctxErr(); err != nil {
				return err
			}
			// Guarantee unpackArchiveParsed's streamLen + sum(crackedOrigSize) <= cfg.maxMemory check!
			unpackZipPeak := rawInputSum
			for i := range files {
				if cracked[i].ok {
					oz := cracked[i].oz
					added := int64(len(oz.RawData)) + int64(len(oz.Skeleton)) + int64(len(oz.Notes))
					if unpackZipPeak+added > cfg.maxMemory {
						cracked[i] = crackedItem{}
						continue
					}
					unpackZipPeak += added
				}
			}
		}
	}

	type fileEntry struct {
		path      string
		mode      uint32
		isDir     bool
		isText    bool
		modTime   time.Time
		isCracked bool
		streamOff uint64
		size      uint32
		crc       uint32
		exeSpans  []exe.CodeSpan
	}
	entries := make([]fileEntry, len(files))
	preFiltered := make([][]byte, len(files))
	if len(files) > 0 {
		var fwg sync.WaitGroup
		fCh := make(chan int, len(files))
		for i := range files {
			fCh <- i
		}
		close(fCh)
		wCnt := min(cfg.workers, len(files))
		fwg.Add(wCnt)
		for range wCnt {
			go func() {
				defer fwg.Done()
				for i := range fCh {
					isDir := files[i].Mode.IsDir()
					entries[i].isDir = isDir
					if !files[i].ModTime.IsZero() {
						entries[i].modTime = files[i].ModTime.UTC().Truncate(time.Second)
					}
					entries[i].mode = encodePosixWireMode(files[i].Mode, isDir)
					if isDir {
						entries[i].crc = checksum32(nil)
						continue
					}
					entries[i].crc = checksum32(files[i].Data)
					if !cracked[i].ok && len(files[i].Data) >= 64 {
						m32 := binary.LittleEndian.Uint32(files[i].Data[:4])
						m16 := binary.LittleEndian.Uint16(files[i].Data[:2])
						if m32 == 0xFEEDFACF || m32 == 0xFEEDFACE || m32 == 0x464C457F || m16 == 0x5A4D {
							spans := exe.DetectSpans(files[i].Data)
							if len(spans) > 0 {
								if ownFiles {
									exe.FilterForward(files[i].Data, spans)
									preFiltered[i] = files[i].Data
								} else {
									cp := append([]byte(nil), files[i].Data...)
									exe.FilterForward(cp, spans)
									preFiltered[i] = cp
								}
								entries[i].exeSpans = spans
							}
						}
					}
					if !cracked[i].ok && len(entries[i].exeSpans) == 0 {
						entries[i].isText = isLikelyText(files[i].Data)
					}
				}
			}()
		}
		fwg.Wait()
	}

	var totalVirtual int64
	for i, f := range files {
		if f.Mode.IsDir() {
			continue
		}
		if cracked[i].ok {
			oz := cracked[i].oz
			totalVirtual += int64(len(oz.RawData)) + int64(len(oz.Skeleton)) + int64(len(oz.Notes))
		} else {
			totalVirtual += int64(len(f.Data))
		}
	}
	if totalVirtual > cfg.maxMemory || uint64(totalVirtual) > safeMax {
		if !ownFiles && cfg.maxMemory >= 8192 {
			return errNeedsSegmented
		}
		return fmt.Errorf("%w: expanded stream (%d bytes) exceeds maxMemory", ErrLimitExceeded, totalVirtual)
	}

	var textOrder, exeOrder, binOrder []int
	for i, f := range files {
		if f.Mode.IsDir() {
			entries[i].path = cleanRel[i]
			continue
		}
		if cracked[i].ok {
			continue
		}
		if len(entries[i].exeSpans) > 0 {
			exeOrder = append(exeOrder, i)
		} else if entries[i].isText {
			textOrder = append(textOrder, i)
		} else {
			binOrder = append(binOrder, i)
		}
	}

	if len(textOrder) > 1 {
		type textKey struct {
			cat  int
			ext  string
			dir  string
			stem string
			rel  string
		}
		keys := make([]textKey, len(files))
		for _, i := range textOrder {
			rel := cleanRel[i]
			base := strings.ToLower(path.Base(rel))
			ext := path.Ext(base)
			stem := strings.TrimSuffix(strings.TrimSuffix(base, ext), "_test")
			d := path.Dir(rel)
			if d == "." {
				d = ""
			}
			keys[i] = textKey{cat: fileCategoryOrder(rel), ext: ext, dir: strings.ToLower(d), stem: stem, rel: rel}
		}
		slices.SortFunc(textOrder, func(a, b int) int {
			ka, kb := keys[a], keys[b]
			if ka.cat != kb.cat {
				return cmp.Compare(ka.cat, kb.cat)
			}
			if ka.ext != kb.ext {
				return cmp.Compare(ka.ext, kb.ext)
			}
			if ka.dir != kb.dir {
				return cmp.Compare(ka.dir, kb.dir)
			}
			if ka.stem != kb.stem {
				return cmp.Compare(ka.stem, kb.stem)
			}
			return cmp.Compare(ka.rel, kb.rel)
		})
	}
	if len(exeOrder) > 1 {
		slices.SortFunc(exeOrder, func(a, b int) int {
			ea := strings.ToLower(path.Ext(cleanRel[a]))
			eb := strings.ToLower(path.Ext(cleanRel[b]))
			if ea != eb {
				return cmp.Compare(ea, eb)
			}
			if c := cmp.Compare(len(files[b].Data), len(files[a].Data)); c != 0 {
				return c
			}
			return cmp.Compare(cleanRel[a], cleanRel[b])
		})
		if len(exeOrder) >= 3 && len(exeOrder) <= 256 {
			// Greedy nearest-neighbor clustering on deterministic 64-slot MinHash sketches
			// keeps executables sharing common libraries/runtime packages adjacent.
			const sigN = 64
			sigs := make([][sigN]uint64, len(exeOrder))
			for idx, fi := range exeOrder {
				data := files[fi].Data
				if preFiltered[fi] != nil {
					data = preFiltered[fi]
				}
				for s := range sigN {
					sigs[idx][s] = math.MaxUint64
				}
				if len(data) >= 8 {
					step := max(4, ((len(data)-8)/4096)&^3)
					for off := 0; off+8 <= len(data); off += step {
						v := binary.LittleEndian.Uint64(data[off:])
						h := v * 0xBF58476D1CE4E5B9
						h ^= h >> 31
						h *= 0x94D049BB133111EB
						h ^= h >> 31
						slot := h & (sigN - 1)
						if h < sigs[idx][slot] {
							sigs[idx][slot] = h
						}
					}
				}
			}
			used := make([]bool, len(exeOrder))
			ordered := make([]int, 0, len(exeOrder))
			cur := 0
			used[0] = true
			ordered = append(ordered, exeOrder[0])
			for len(ordered) < len(exeOrder) {
				bestJ := -1
				bestSim := -1
				for j := range exeOrder {
					if used[j] {
						continue
					}
					sim := 0
					for s := range sigN {
						if sigs[cur][s] != math.MaxUint64 && sigs[cur][s] == sigs[j][s] {
							sim++
						}
					}
					if sim > bestSim {
						bestSim = sim
						bestJ = j
					}
				}
				used[bestJ] = true
				ordered = append(ordered, exeOrder[bestJ])
				cur = bestJ
			}
			exeOrder = ordered
		}
	}
	if len(binOrder) > 1 {
		slices.SortFunc(binOrder, func(a, b int) int {
			ea := strings.ToLower(path.Ext(cleanRel[a]))
			eb := strings.ToLower(path.Ext(cleanRel[b]))
			if ea != eb {
				return cmp.Compare(ea, eb)
			}
			ba := strings.ToLower(path.Base(cleanRel[a]))
			bb := strings.ToLower(path.Base(cleanRel[b]))
			if ba != bb {
				return cmp.Compare(ba, bb)
			}
			if c := cmp.Compare(len(files[b].Data), len(files[a].Data)); c != 0 {
				return c
			}
			return cmp.Compare(cleanRel[a], cleanRel[b])
		})
	}

	var stream []byte
	ownStream := false
	multiFileStream := false
	var exeStreamStart, exeStreamEnd int
	var binStreamCuts []int
	var recipes []zipRecipe

	if len(files) == 1 && !files[0].Mode.IsDir() && !cracked[0].ok {
		if preFiltered[0] != nil {
			stream = preFiltered[0]
			preFiltered[0] = nil
			ownStream = true
		} else {
			stream = files[0].Data
			ownStream = ownFiles
		}
		if ownFiles {
			files[0].Data = nil
		}
		entries[0].path = cleanRel[0]
		entries[0].isCracked = false
		entries[0].streamOff = 0
		entries[0].size = uint32(len(stream))
		if len(entries[0].exeSpans) > 0 {
			exeStreamStart = 0
			exeStreamEnd = len(stream)
		}
	} else {
		ownStream = true
		multiFileStream = true
		if ps != nil && cap(ps.streamBuf) >= int(totalVirtual) {
			stream = ps.streamBuf[:0]
		} else {
			allocCap := int(totalVirtual)
			if ps != nil && ps.streamCapHint > allocCap {
				allocCap = ps.streamCapHint
			}
			stream = make([]byte, 0, allocCap)
		}
		appendEntry := func(i int) {
			data := files[i].Data
			if preFiltered[i] != nil {
				data = preFiltered[i]
				preFiltered[i] = nil
			}
			if ownFiles {
				files[i].Data = nil
			}
			entries[i].path = cleanRel[i]
			entries[i].isCracked = false
			entries[i].streamOff = uint64(len(stream))
			entries[i].size = uint32(len(data))
			stream = append(stream, data...)
		}

		for _, i := range textOrder {
			appendEntry(i)
		}
		exeStreamStart = len(stream)
		for _, i := range exeOrder {
			appendEntry(i)
		}
		exeStreamEnd = len(stream)
		for _, i := range binOrder {
			sz := len(files[i].Data)
			if sz >= minBlockSize {
				binStreamCuts = append(binStreamCuts, len(stream), len(stream)+sz)
			}
			appendEntry(i)
		}

		for i := range files {
			if cracked[i].ok {
				if ownFiles {
					files[i].Data = nil
				}
				oz := cracked[i].oz
				rawOff := uint64(len(stream))
				stream = append(stream, oz.RawData...)
				oz.RawData = nil
				entries[i].path = cleanRel[i]
				entries[i].isCracked = true
				entries[i].streamOff = rawOff
				entries[i].size = oz.OrigSize
				recipes = append(recipes, zipRecipe{
					fileIdx:      uint32(i),
					origSize:     oz.OrigSize,
					rawStreamOff: rawOff,
					rawTotalSize: uint32(int(uint64(len(stream)) - rawOff)),
					members:      oz.Members,
				})
			}
		}
		recIdx := 0
		for i := range files {
			if cracked[i].ok {
				oz := cracked[i].oz
				recipes[recIdx].skelLiveOff = uint64(len(stream))
				recipes[recIdx].skelSize = uint32(len(oz.Skeleton))
				stream = append(stream, oz.Skeleton...)

				recipes[recIdx].notesLiveOff = uint64(len(stream))
				recipes[recIdx].notesSize = uint32(len(oz.Notes))
				stream = append(stream, oz.Notes...)
				cracked[i] = crackedItem{}
				recIdx++
			}
		}
	}
	preFiltered = nil
	cracked = nil
	cleanRel = nil
	isDirFlags = nil

	streamLen := len(stream)
	if ps != nil && multiFileStream && cap(stream) > cap(ps.streamBuf) {
		ps.streamBuf = stream[:0]
	}
	var live []byte
	var copies []copyExtent
	if len(files) == 1 && cfg.level == LevelFast {
		live = stream
	} else {
		live, copies = deduplicateStream(stream, cfg.workers, uint64(cfg.maxMemory), ownStream)
	}
	stream = nil

	streamToLiveApprox := func(sPos int) int {
		if len(copies) == 0 {
			return sPos
		}
		var sCur, lCur int
		for _, c := range copies {
			lb := int(c.liveBefore)
			if sPos <= sCur+lb {
				return lCur + (sPos - sCur)
			}
			sCur += lb
			lCur += lb
			cLen := int(c.length)
			if sPos <= sCur+cLen {
				return lCur
			}
			sCur += cLen
		}
		return lCur + (sPos - sCur)
	}
	exeLiveStart := streamToLiveApprox(exeStreamStart)
	exeLiveEnd := streamToLiveApprox(exeStreamEnd)
	var binLiveCuts []int
	if len(binStreamCuts) > 0 {
		binLiveCuts = make([]int, 0, len(binStreamCuts))
		for _, sc := range binStreamCuts {
			lc := streamToLiveApprox(sc)
			if lc > 0 && lc < len(live) {
				binLiveCuts = append(binLiveCuts, lc)
			}
		}
		slices.Sort(binLiveCuts)
		binLiveCuts = slices.Compact(binLiveCuts)
	}

	blockSize := cfg.effectiveBlockSize()
	if cfg.level == LevelFast && blockSize > quick.MaxBlock {
		blockSize = quick.MaxBlock
	}

	type rawBlock struct {
		idx            int
		liveStart      int
		liveEnd        int
		data           []byte
		isText         bool
		alreadyExeFilt bool
	}
	var rawBlocks []rawBlock
	nTextBlocks := 0
	cutCursor := 0
	for off := 0; off < len(live); {
		end := min(len(live), off+blockSize)
		if off < exeLiveStart && end > exeLiveStart {
			end = exeLiveStart
		} else if off < exeLiveEnd && end > exeLiveEnd {
			end = exeLiveEnd
		}
		for cutCursor < len(binLiveCuts) && binLiveCuts[cutCursor] <= off {
			cutCursor++
		}
		if cutCursor < len(binLiveCuts) && binLiveCuts[cutCursor] < end {
			end = binLiveCuts[cutCursor]
		}
		chunk := live[off:end]
		inPreExe := (off >= exeLiveStart && end <= exeLiveEnd && exeLiveEnd > exeLiveStart)
		txt := !inPreExe && isLikelyText(chunk)
		if txt {
			nTextBlocks++
		}
		rawBlocks = append(rawBlocks, rawBlock{
			idx:            len(rawBlocks),
			liveStart:      off,
			liveEnd:        end,
			data:           chunk,
			isText:         txt,
			alreadyExeFilt: inPreExe,
		})
		off = end
	}

	var textSample []byte
	hasSmallText := false
	for _, rb := range rawBlocks {
		if rb.isText && len(rb.data) < 256*1024 {
			hasSmallText = true
			break
		}
	}
	if cfg.level >= LevelDefault && hasSmallText && nTextBlocks > 0 {
		const maxSample = 4 * 1024 * 1024
		perBlock := min(256*1024, max(4096, maxSample/nTextBlocks))
		for _, rb := range rawBlocks {
			if !rb.isText || len(textSample) >= maxSample {
				continue
			}
			take := min(len(rb.data), min(perBlock, maxSample-len(textSample)))
			start := (len(rb.data) - take) / 2
			textSample = append(textSample, rb.data[start:start+take]...)
		}
	}

	var sharedDict *text.WordDict
	var sharedDictBytes []byte
	if cfg.level >= LevelDefault && len(textSample) >= 1024 {
		sharedDict, sharedDictBytes = text.BuildWordDict(textSample)
	}
	textSample = nil

	var farIdx *lz.FarIndex
	var farOnce sync.Once
	getFarIdx := func() *lz.FarIndex {
		if cfg.level < LevelDefault {
			return nil
		}
		farOnce.Do(func() {
			farIdx = lz.BuildFarIndexEffort(live, cfg.workers, cfg.level)
		})
		return farIdx
	}

	metas := make([]archBlockMeta, len(rawBlocks))
	if len(rawBlocks) > 0 {
		jobOrder := make([]int, len(rawBlocks))
		for i := range jobOrder {
			jobOrder[i] = i
		}
		slices.SortFunc(jobOrder, func(a, b int) int {
			ra, rb := rawBlocks[a], rawBlocks[b]
			if ra.isText != rb.isText {
				if !ra.isText {
					return -1
				}
				return 1
			}
			if c := cmp.Compare(len(rb.data), len(ra.data)); c != 0 {
				return c
			}
			return cmp.Compare(a, b)
		})
		jobCh := make(chan rawBlock, len(rawBlocks))
		for _, idx := range jobOrder {
			jobCh <- rawBlocks[idx]
		}
		close(jobCh)

		var ctxErr error
		var errOnce sync.Once
		effort := cfg.level
		var wg sync.WaitGroup
		nWorkers := min(cfg.workers, len(rawBlocks))
		wg.Add(nWorkers)
		for range nWorkers {
			go func() {
				defer wg.Done()
				ws := acquireLaneWS()
				ws.fastEffort = cfg.fastEffort
				ws.staticANS = cfg.staticANS
				defer releaseLaneWS(ws)

				for rb := range jobCh {
					if err := cfg.ctxErr(); err != nil {
						errOnce.Do(func() { ctxErr = err })
						return
					}
					chunk := rb.data
					var bm archBlockMeta
					bm.rawLen = uint32(len(chunk))
					bm.crc = checksum32(chunk)

					if effort == LevelFast {
						work := chunk
						var spans []exe.CodeSpan
						var ds delta.Spec
						if !rb.alreadyExeFilt && !rb.isText {
							spans = exe.DetectSpans(chunk)
							if len(spans) > 0 {
								ws.filtBuf = append(ws.filtBuf[:0], chunk...)
								exe.FilterForward(ws.filtBuf, spans)
								work = ws.filtBuf
							} else if d, filt := selectVerifiedDeltaSpec(chunk, LevelFast, ws); !d.IsZero() {
								work = filt
								ds = d
							}
						}
						if delta.EffectiveSampleEntropyQ16(work, ds) <= maxEntropyArchQ16 {
							comp := quick.EncodeEffort(work, &ws.quickWS, ws.fastEffort)
							if len(comp) > 0 && len(comp) < len(chunk) {
								bm.lane = laneQuick
								bm.spans = spans
								bm.deltaSpec = ds
								bm.payload = comp
								metas[rb.idx] = bm
								continue
							}
						}
						bm.lane = laneStored
						bm.payload = bytes.Clone(chunk)
						metas[rb.idx] = bm
						continue
					}

					if !rb.alreadyExeFilt && !rb.isText {
						spans := exe.DetectSpans(chunk)
						if len(spans) > 0 {
							var spanBytes int
							for _, sp := range spans {
								spanBytes += int(sp.Size)
							}
							var bestPayload []byte
							var bestLane uint8
							var bestSpans []exe.CodeSpan
							if spanBytes*3 >= len(chunk) {
								ws.filtBuf = append(ws.filtBuf[:0], chunk...)
								exe.FilterForward(ws.filtBuf, spans)
								if ws.staticANS && effort == LevelDefault {
									comp := lz.EncodeStaticScratch(ws.filtBuf, &ws.lzWS, effort)
									if len(comp) > 0 && len(comp) < len(chunk) {
										ws.bestBuf = append(ws.bestBuf[:0], comp...)
										bestPayload = ws.bestBuf
										bestLane = laneStaticANS
										bestSpans = spans
									}
								} else {
									comp := lz.EncodeScratch(ws.filtBuf, &ws.lzWS, effort)
									if len(comp) > 0 && len(comp) < len(chunk) {
										ws.bestBuf = append(ws.bestBuf[:0], comp...)
										bestPayload = ws.bestBuf
										bestLane = laneExe
										bestSpans = spans
									}
								}
							}
							if effort >= LevelBest || bestPayload == nil {
								var lzComp []byte
								candLane := laneGenericLZ
								if ws.staticANS && effort == LevelDefault {
									lzComp = lz.EncodeStaticWindowScratch(live, rb.liveStart, rb.liveEnd, getFarIdx(), &ws.lzWS, effort)
									candLane = laneStaticANS
								} else {
									lzComp = lz.EncodeWindowScratch(live, rb.liveStart, rb.liveEnd, getFarIdx(), &ws.lzWS, effort)
								}
								if len(lzComp) > 0 && len(lzComp) < len(chunk) &&
									(bestPayload == nil || len(lzComp) <= len(bestPayload)+len(bestSpans)*8) {
									bestPayload = lzComp
									bestLane = candLane
									bestSpans = nil
								}
							}
							if bestPayload != nil {
								bm.lane = bestLane
								bm.spans = bestSpans
								bm.payload = bytes.Clone(bestPayload)
								metas[rb.idx] = bm
								continue
							}
						}
					}

					if rb.isText && effort >= LevelDefault {
						work := chunk
						usedD := false
						if sharedDict != nil && len(chunk) < 256*1024 {
							enc := sharedDict.Encode(chunk, nil)
							if len(enc) < len(chunk) {
								work = enc
								usedD = true
							}
						}

						tryBWT := true
						tryStreamLZ := (effort >= LevelBest)
						if effort == LevelDefault && len(work) >= 96*1024 {
							mid := len(work) / 2
							tSlice := work[mid-32768 : mid+32768]
							tbwt := text.BWTEncode(tSlice, ws.auxBuf[:0], &ws.bwtWS)
							ws.auxBuf = tbwt
							trun := runs.EncodeScratch(tbwt[20:], &ws.runWS)
							cMid := len(chunk) / 2
							tlz := lz.EncodeWindowScratch(live, rb.liveStart+cMid-32768, rb.liveStart+cMid+32768, nil, &ws.lzWS, 1)
							if uint64(len(tlz))*uint64(len(chunk))*100 < uint64(len(trun))*uint64(len(work))*86 {
								tryBWT = false
								tryStreamLZ = true
							}
						}

						var bestPayload []byte
						var bestLane uint8
						var bestUsedDict, bestUsedLZP bool
						var bestMidLen, bestLzpLen uint32

						runArchBWT := func(in []byte, useD, useLZP bool) {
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
							if candLen < len(chunk) && (bestPayload == nil || candLen < len(bestPayload)) {
								ws.bestBuf = append(append(ws.bestBuf[:0], bwtOut[:20]...), runComp...)
								bestPayload = ws.bestBuf
								bestLane = laneTextBWT
								bestUsedDict = useD
								bestUsedLZP = usedL
								if useD || usedL {
									bestMidLen = uint32(len(in))
								} else {
									bestMidLen = 0
								}
								bestLzpLen = uint32(len(bwtIn))
							}
						}

						if tryBWT && len(work) < (1<<24) {
							runArchBWT(work, usedD, true)
							if bestPayload == nil || effort >= LevelBest {
								runArchBWT(work, usedD, false)
							}
						}

						if tryStreamLZ && effort >= LevelBest && bestPayload != nil && len(chunk) >= probeMinBlock {
							estBytes := lz.EstimateWindowBytes(live, rb.liveStart, rb.liveEnd, getFarIdx(), &ws.lzWS)
							if estBytes*100 > len(bestPayload)*129 {
								tryStreamLZ = false
							}
						}

						if tryStreamLZ {
							var lzComp []byte
							candLane := laneGenericLZ
							if ws.staticANS && effort == LevelDefault {
								lzComp = lz.EncodeStaticWindowScratch(live, rb.liveStart, rb.liveEnd, getFarIdx(), &ws.lzWS, effort)
								candLane = laneStaticANS
							} else {
								lzComp = lz.EncodeWindowScratch(live, rb.liveStart, rb.liveEnd, getFarIdx(), &ws.lzWS, effort)
							}
							if len(lzComp) > 0 && len(lzComp) < len(chunk) && (bestPayload == nil || len(lzComp) < len(bestPayload)) {
								bestPayload = lzComp
								bestLane = candLane
								bestUsedDict = false
								bestUsedLZP = false
								bestMidLen = 0
								bestLzpLen = 0
							}
						}

						if bestPayload != nil {
							bm.lane = bestLane
							bm.usedDict = bestUsedDict
							bm.usedLZP = bestUsedLZP
							bm.midLen = bestMidLen
							bm.lzpLen = bestLzpLen
							bm.payload = bytes.Clone(bestPayload)
							metas[rb.idx] = bm
							continue
						}
					}

					if !rb.alreadyExeFilt && !rb.isText {
						if ds, filt := selectVerifiedArchiveDeltaSpec(live, rb.liveStart, rb.liveEnd, getFarIdx, effort, ws); !ds.IsZero() {
							var lzComp []byte
							dLane := laneTextLZ
							if ws.staticANS && effort == LevelDefault {
								lzComp = lz.EncodeStaticScratch(filt, &ws.lzWS, effort)
								dLane = laneStaticANS
							} else {
								lzComp = lz.EncodeScratch(filt, &ws.lzWS, effort)
							}
							if len(lzComp) > 0 && len(lzComp) < len(chunk) {
								if effort >= LevelBest && len(rawBlocks) > 1 {
									ws.bestBuf = append(ws.bestBuf[:0], lzComp...)
									winComp := lz.EncodeWindowScratch(live, rb.liveStart, rb.liveEnd, getFarIdx(), &ws.lzWS, effort)
									if len(winComp) > 0 && len(winComp) <= len(ws.bestBuf)+ds.WireLen() {
										bm.lane = laneGenericLZ
										bm.payload = bytes.Clone(winComp)
										metas[rb.idx] = bm
										continue
									}
									bm.lane = dLane
									bm.deltaSpec = ds
									bm.payload = bytes.Clone(ws.bestBuf)
									metas[rb.idx] = bm
									continue
								}
								bm.lane = dLane
								bm.deltaSpec = ds
								bm.payload = bytes.Clone(lzComp)
								metas[rb.idx] = bm
								continue
							}
						}
					}

					if delta.SampleEntropyQ16(chunk) > maxEntropyArchQ16 {
						bm.lane = laneStored
						bm.payload = bytes.Clone(chunk)
						metas[rb.idx] = bm
						continue
					}

					var lzComp []byte
					genLane := laneGenericLZ
					if ws.staticANS && effort == LevelDefault {
						lzComp = lz.EncodeStaticWindow(live, rb.liveStart, rb.liveEnd, getFarIdx(), &ws.lzWS, effort)
						genLane = laneStaticANS
					} else {
						lzComp = lz.EncodeWindow(live, rb.liveStart, rb.liveEnd, getFarIdx(), &ws.lzWS, effort)
					}
					if len(lzComp) > 0 && len(lzComp) < len(chunk) {
						bm.lane = genLane
						bm.payload = lzComp
					} else {
						bm.lane = laneStored
						bm.payload = bytes.Clone(chunk)
					}
					metas[rb.idx] = bm
				}
			}()
		}
		wg.Wait()
		if ctxErr != nil {
			return ctxErr
		}
	}
	liveLen := len(live)
	live = nil
	farIdx = nil
	sharedDict = nil
	rawBlocks = nil

	anyUsedDict := false
	for _, bm := range metas {
		if bm.usedDict {
			anyUsedDict = true
			break
		}
	}
	if !anyUsedDict {
		sharedDictBytes = nil
	}

	var idxBuf bytes.Buffer
	putUvar(&idxBuf, 0)
	putUvar(&idxBuf, uint64(streamLen))
	putUvar(&idxBuf, uint64(liveLen))

	putUvar(&idxBuf, uint64(len(sharedDictBytes)))
	idxBuf.Write(sharedDictBytes)

	putUvar(&idxBuf, uint64(len(copies)))
	for _, c := range copies {
		putUvar(&idxBuf, uint64(c.liveBefore))
		putUvar(&idxBuf, c.srcOffset)
		putUvar(&idxBuf, uint64(c.length))
	}

	putUvar(&idxBuf, uint64(len(entries)))
	for _, e := range entries {
		putUvar(&idxBuf, uint64(len(e.path)))
		idxBuf.WriteString(e.path)
		putUvar(&idxBuf, uint64(e.mode))
		var eFlags byte
		if e.isCracked {
			eFlags |= entryFlagCracked
		}
		if len(e.exeSpans) > 0 {
			eFlags |= entryFlagExe
		}
		if !e.modTime.IsZero() {
			eFlags |= entryFlagModTime
		}
		if e.isDir {
			eFlags |= entryFlagDir
		}
		idxBuf.WriteByte(eFlags)
		putUvar(&idxBuf, e.streamOff)
		putUvar(&idxBuf, uint64(e.size))
		var crcBytes [4]byte
		binary.LittleEndian.PutUint32(crcBytes[:], e.crc)
		idxBuf.Write(crcBytes[:])
		if !e.modTime.IsZero() {
			putUvar(&idxBuf, encodeUnixSeconds(e.modTime))
		}
		if len(e.exeSpans) > 0 {
			putUvar(&idxBuf, uint64(len(e.exeSpans)))
			for _, sp := range e.exeSpans {
				idxBuf.WriteByte(sp.Arch)
				putUvar(&idxBuf, uint64(sp.Offset))
				putUvar(&idxBuf, uint64(sp.Size))
			}
		}
	}

	putUvar(&idxBuf, uint64(len(recipes)))
	for _, rc := range recipes {
		putUvar(&idxBuf, uint64(rc.fileIdx))
		putUvar(&idxBuf, uint64(rc.origSize))
		putUvar(&idxBuf, rc.skelLiveOff)
		putUvar(&idxBuf, uint64(rc.skelSize))
		putUvar(&idxBuf, rc.notesLiveOff)
		putUvar(&idxBuf, uint64(rc.notesSize))
		putUvar(&idxBuf, rc.rawStreamOff)
		putUvar(&idxBuf, uint64(rc.rawTotalSize))
		putUvar(&idxBuf, uint64(len(rc.members)))
		for _, m := range rc.members {
			putUvar(&idxBuf, uint64(m.CompOffset))
			putUvar(&idxBuf, uint64(m.CompSize))
			putUvar(&idxBuf, uint64(m.RawOffset))
			putUvar(&idxBuf, uint64(m.RawSize))
			putUvar(&idxBuf, uint64(m.NoteOffset))
			putUvar(&idxBuf, uint64(m.NoteSize))
		}
	}

	putUvar(&idxBuf, uint64(len(metas)))
	for _, bm := range metas {
		flags := bm.lane & 0x0F
		if bm.usedDict {
			flags |= 1 << 4
		}
		if bm.usedLZP {
			flags |= 1 << 5
		}
		if len(bm.spans) > 0 {
			flags |= 1 << 6
		}
		if !bm.deltaSpec.IsZero() {
			flags |= 1 << 7
		}
		idxBuf.WriteByte(flags)
		putUvar(&idxBuf, uint64(bm.rawLen))
		putUvar(&idxBuf, uint64(bm.midLen))
		putUvar(&idxBuf, uint64(bm.lzpLen))
		putUvar(&idxBuf, uint64(len(bm.payload)))
		var bcrc [4]byte
		binary.LittleEndian.PutUint32(bcrc[:], bm.crc)
		idxBuf.Write(bcrc[:])
		if len(bm.spans) > 0 {
			putUvar(&idxBuf, uint64(len(bm.spans)))
			for _, sp := range bm.spans {
				idxBuf.WriteByte(sp.Arch)
				putUvar(&idxBuf, uint64(sp.Offset))
				putUvar(&idxBuf, uint64(sp.Size))
			}
		}
		if !bm.deltaSpec.IsZero() {
			var dWire [12]byte
			idxBuf.Write(bm.deltaSpec.AppendWire(dWire[:0]))
		}
	}

	rawIndex := idxBuf.Bytes()
	if len(rawIndex) > maxIndexBytes {
		return fmt.Errorf("%w: archive index (%d bytes) exceeds %d", ErrLimitExceeded, len(rawIndex), maxIndexBytes)
	}
	idxCap := effectiveIndexCap(cfg.maxMemory)
	if uint64(len(rawIndex)) > idxCap {
		if !ownFiles && len(recipes) > 0 && cfg.maxMemory >= 8192 {
			return errNeedsSegmented
		}
		return ErrLimitExceeded
	}
	idxStored := rawIndex
	idxFlag := byte(0)
	if cfg.level == LevelFast && len(rawIndex) <= quick.MaxBlock {
		qws := quick.AcquireWorkspace()
		qComp := quick.Encode(rawIndex, qws)
		quick.ReleaseWorkspace(qws)
		if len(qComp) > 0 && len(qComp) < len(rawIndex) {
			idxStored = qComp
			idxFlag = 2
		}
	} else {
		lws := lz.AcquireWorkspace()
		lComp := lz.Encode(rawIndex, lws, cfg.level)
		lz.ReleaseWorkspace(lws)
		if len(lComp) > 0 && len(lComp) < len(rawIndex) {
			idxStored = lComp
			idxFlag = 1
		}
	}
	if uint64(len(idxStored)) > idxCap {
		if !ownFiles && len(recipes) > 0 && cfg.maxMemory >= 8192 {
			return errNeedsSegmented
		}
		return ErrLimitExceeded
	}
	var totalPayloadsU uint64
	for i := range metas {
		totalPayloadsU = satAddU64(totalPayloadsU, uint64(len(metas[i].payload)))
	}
	var crackedOrigU uint64
	for i := range recipes {
		crackedOrigU = satAddU64(crackedOrigU, uint64(recipes[i].origSize))
	}
	exceedsUnpackBudget := totalPayloadsU > safeMax ||
		satAddU64(totalPayloadsU, uint64(liveLen)) > satAddU64(uint64(cfg.maxMemory), 64<<10) ||
		(len(copies) > 0 && satAddU64(uint64(liveLen), uint64(streamLen)) > uint64(cfg.maxMemory)) ||
		(len(recipes) > 0 && satAddU64(uint64(streamLen), crackedOrigU) > uint64(cfg.maxMemory))
	if exceedsUnpackBudget {
		if !ownFiles && cfg.maxMemory >= 8192 {
			return errNeedsSegmented
		}
		return ErrLimitExceeded
	}
	idxCRC := checksum32(idxStored)

	var hdr [19]byte
	copy(hdr[0:6], archiveMagic)
	hdr[6] = idxFlag
	binary.LittleEndian.PutUint32(hdr[7:11], uint32(len(rawIndex)))
	binary.LittleEndian.PutUint32(hdr[11:15], uint32(len(idxStored)))
	binary.LittleEndian.PutUint32(hdr[15:19], idxCRC)

	bw := bufio.NewWriterSize(w, 64<<10)
	if _, err := bw.Write(hdr[:]); err != nil {
		return err
	}
	if _, err := bw.Write(idxStored); err != nil {
		return err
	}
	idxStored = nil
	rawIndex = nil
	idxBuf.Reset()

	for i := range metas {
		if _, err := bw.Write(metas[i].payload); err != nil {
			return err
		}
		metas[i].payload = nil
	}
	return bw.Flush()
}

type parsedArchiveEntry struct {
	path      string
	mode      fs.FileMode
	modTime   time.Time
	isDir     bool
	isCracked bool
	streamOff uint64
	size      uint32
	crc       uint32
	exeSpans  []exe.CodeSpan
}

type parsedArchiveJob struct {
	idx     int
	meta    archBlockMeta
	liveOff int
}

type parsedArchiveIndex struct {
	streamLen  int
	liveLen    int
	sharedDict *text.WordDict
	copies     []copyExtent
	entries    []parsedArchiveEntry
	recipes    []zipRecipe
	jobs       []parsedArchiveJob
}

func decodeIndexPayload(idxFlag byte, idxSlice []byte, rawIdxLen int) ([]byte, error) {
	switch idxFlag {
	case 0:
		if len(idxSlice) != rawIdxLen {
			return nil, ErrCorrupt
		}
		return idxSlice, nil
	case 1:
		lws := lz.AcquireWorkspace()
		rawIndex, ok := lz.Decode(idxSlice, rawIdxLen, nil, lws)
		lz.ReleaseWorkspace(lws)
		if !ok {
			return nil, ErrCorrupt
		}
		return rawIndex, nil
	case 2:
		if rawIdxLen > quick.MaxBlock {
			return nil, ErrCorrupt
		}
		qws := quick.AcquireWorkspace()
		rawIndex, ok := quick.Decode(idxSlice, rawIdxLen, nil, qws)
		quick.ReleaseWorkspace(qws)
		if !ok {
			return nil, ErrCorrupt
		}
		return rawIndex, nil
	default:
		return nil, ErrCorrupt
	}
}

func parseArchiveIndex(rawIndex []byte, cfg config, fullArchive []byte) (*parsedArchiveIndex, error) {
	maxMemU := uint64(cfg.maxMemory)
	safeMax := maxSafeAllocUint64()
	metaBudget := satAddU64(maxMemU, 256<<10)
	var metaUsed uint64
	chargeMeta := func(bytes uint64) error {
		if bytes > metaBudget-metaUsed {
			return ErrLimitExceeded
		}
		metaUsed += bytes
		return nil
	}

	ir := bytes.NewReader(rawIndex)
	archFlags, ok0 := getUvar(ir)
	streamLenU, ok1 := getUvar(ir)
	liveLenU, ok2 := getUvar(ir)
	dictLenU, ok3 := getUvar(ir)
	if !ok0 || !ok1 || !ok2 || !ok3 || (archFlags&^knownArchiveFlags) != 0 {
		return nil, ErrCorrupt
	}
	if streamLenU > maxMemU || streamLenU > safeMax {
		return nil, ErrLimitExceeded
	}
	if liveLenU > streamLenU || dictLenU > 4<<20 || dictLenU > uint64(ir.Len()) || dictLenU > streamLenU {
		return nil, ErrCorrupt
	}
	streamLen := int(streamLenU)
	liveLen := int(liveLenU)

	var sharedDict *text.WordDict
	if dictLenU > 0 {
		if err := chargeMeta(dictLenU * 2); err != nil {
			return nil, err
		}
		dictBytes := make([]byte, int(dictLenU))
		if _, err := io.ReadFull(ir, dictBytes); err != nil {
			return nil, ErrCorrupt
		}
		var ok bool
		sharedDict, ok = text.ParseWordDict(dictBytes)
		if !ok {
			return nil, ErrCorrupt
		}
	}

	nCopiesU, ok := getUvar(ir)
	if !ok || nCopiesU > streamLenU/minCDCCopyLen || nCopiesU > uint64(ir.Len()/3+1) {
		return nil, ErrCorrupt
	}
	if err := chargeMeta(nCopiesU * 24); err != nil {
		return nil, err
	}
	copies := make([]copyExtent, int(nCopiesU))
	var liveUsedU, streamBuiltU uint64
	for i := range copies {
		lb, ok1 := getUvar(ir)
		so, ok2 := getUvar(ir)
		ln, ok3 := getUvar(ir)
		if !ok1 || !ok2 || !ok3 || ln < minCDCCopyLen ||
			lb > uint64(liveLen)-liveUsedU || lb > streamLenU-streamBuiltU {
			return nil, ErrCorrupt
		}
		liveUsedU += lb
		streamBuiltU += lb
		if so > streamBuiltU || ln > streamBuiltU-so || ln > streamLenU-streamBuiltU {
			return nil, ErrCorrupt
		}
		streamBuiltU += ln
		copies[i] = copyExtent{liveBefore: uint32(lb), srcOffset: so, length: uint32(ln)}
	}
	if nCopiesU > 0 && uint64(liveLen)-liveUsedU != streamLenU-streamBuiltU {
		return nil, ErrCorrupt
	}

	nFilesU, ok := getUvar(ir)
	if !ok || nFilesU > maxFilesCount || nFilesU > uint64(ir.Len()/8+1) {
		return nil, ErrCorrupt
	}
	if err := chargeMeta(nFilesU * 144); err != nil {
		return nil, err
	}
	entries := make([]parsedArchiveEntry, int(nFilesU))
	entryPaths := make([]string, int(nFilesU))
	entryIsDir := make([]bool, int(nFilesU))
	var totalExtractedU uint64
	crackedCount := 0

	type streamInterval struct {
		start uint64
		end   uint64
	}
	var usedIntervals []streamInterval

	for i := range entries {
		pl, ok := getUvar(ir)
		if !ok || pl == 0 || pl > maxPathLen || pl > uint64(ir.Len()) {
			return nil, ErrCorrupt
		}
		if err := chargeMeta(pl); err != nil {
			return nil, err
		}
		pb := make([]byte, int(pl))
		if _, err := io.ReadFull(ir, pb); err != nil {
			return nil, ErrCorrupt
		}
		cleanPath, err := sanitizeRelPath(string(pb))
		if err != nil {
			return nil, err
		}
		entryPaths[i] = cleanPath

		modeU, okM := getUvar(ir)
		ef, errF := ir.ReadByte()
		so, ok1 := getUvar(ir)
		sz, ok2 := getUvar(ir)
		var crcBytes [4]byte
		_, errCRC := io.ReadFull(ir, crcBytes[:])
		if !okM || errF != nil || !ok1 || !ok2 || errCRC != nil || (ef&^knownEntryFlags) != 0 {
			return nil, ErrCorrupt
		}
		if sz > safeMax || sz > maxMemU || totalExtractedU > maxMemU-sz || totalExtractedU > safeMax-sz {
			return nil, ErrLimitExceeded
		}
		totalExtractedU += sz

		var modTime time.Time
		if (ef & entryFlagModTime) != 0 {
			mtU, okT := getUvar(ir)
			if !okT {
				return nil, ErrCorrupt
			}
			modTime = decodeUnixSeconds(mtU)
		}

		isDir := (ef & entryFlagDir) != 0
		isCracked := (ef & entryFlagCracked) != 0
		hasExe := (ef & entryFlagExe) != 0
		entryIsDir[i] = isDir

		crc := binary.LittleEndian.Uint32(crcBytes[:])
		if isDir {
			if isCracked || hasExe || so != 0 || sz != 0 || crc != checksum32(nil) {
				return nil, ErrCorrupt
			}
		} else if isCracked {
			crackedCount++
		} else {
			if so > streamLenU || sz > streamLenU-so {
				return nil, ErrCorrupt
			}
			if sz > 0 {
				usedIntervals = append(usedIntervals, streamInterval{start: so, end: so + sz})
			}
		}

		var spans []exe.CodeSpan
		if hasExe {
			if isCracked {
				return nil, ErrCorrupt
			}
			ns, okS := getUvar(ir)
			if !okS || ns == 0 || ns > exe.MaxSpans || ns > uint64(ir.Len()/3+1) {
				return nil, ErrCorrupt
			}
			if err := chargeMeta(ns * 12); err != nil {
				return nil, err
			}
			spans = make([]exe.CodeSpan, int(ns))
			for k := range spans {
				arch, errA := ir.ReadByte()
				o, okO := getUvar(ir)
				s, okSz := getUvar(ir)
				if errA != nil || !okO || !okSz || o > sz || s > sz-o {
					return nil, ErrCorrupt
				}
				spans[k] = exe.CodeSpan{Offset: uint32(o), Size: uint32(s), Arch: arch}
			}
			if !exe.ValidateSpans(spans, sz) {
				return nil, ErrCorrupt
			}
		}

		mode := decodePosixWireMode(modeU, isDir)

		entries[i] = parsedArchiveEntry{
			path:      cleanPath,
			mode:      mode,
			modTime:   modTime,
			isDir:     isDir,
			isCracked: isCracked,
			streamOff: so,
			size:      uint32(sz),
			crc:       crc,
			exeSpans:  spans,
		}
	}
	if err := validateEntryPaths(entryPaths, entryIsDir); err != nil {
		return nil, err
	}

	nRecU, ok := getUvar(ir)
	if !ok || nRecU != uint64(crackedCount) {
		return nil, ErrCorrupt
	}
	if err := chargeMeta(nRecU * 80); err != nil {
		return nil, err
	}
	recipes := make([]zipRecipe, int(nRecU))
	seenRecipeFile := make([]bool, len(entries))
	for i := range recipes {
		fi, ok1 := getUvar(ir)
		osSz, ok2 := getUvar(ir)
		slOff, ok3 := getUvar(ir)
		slSz, ok4 := getUvar(ir)
		ntOff, ok5 := getUvar(ir)
		ntSz, ok6 := getUvar(ir)
		rwOff, ok7 := getUvar(ir)
		rwSz, ok8 := getUvar(ir)
		nmU, ok9 := getUvar(ir)
		if !ok1 || !ok2 || !ok3 || !ok4 || !ok5 || !ok6 || !ok7 || !ok8 || !ok9 {
			return nil, ErrCorrupt
		}
		if fi >= uint64(len(entries)) || !entries[fi].isCracked || seenRecipeFile[fi] {
			return nil, ErrCorrupt
		}
		seenRecipeFile[fi] = true
		if osSz != uint64(entries[fi].size) ||
			slOff > streamLenU || slSz > streamLenU-slOff ||
			ntOff > streamLenU || ntSz > streamLenU-ntOff ||
			rwOff > streamLenU || rwSz > streamLenU-rwOff ||
			nmU == 0 || nmU > deflate.MaxZipMembers || nmU > uint64(ir.Len()/6+1) {
			return nil, ErrCorrupt
		}
		if err := chargeMeta(nmU * 24); err != nil {
			return nil, err
		}
		if slSz > 0 {
			usedIntervals = append(usedIntervals, streamInterval{start: slOff, end: slOff + slSz})
		}
		if ntSz > 0 {
			usedIntervals = append(usedIntervals, streamInterval{start: ntOff, end: ntOff + ntSz})
		}
		if rwSz > 0 {
			usedIntervals = append(usedIntervals, streamInterval{start: rwOff, end: rwOff + rwSz})
		}

		mems := make([]deflate.MemberRecord, int(nmU))
		var prevCompEnd, wantRawOff, wantNoteOff uint64
		for k := range mems {
			co, okA := getUvar(ir)
			cs, okB := getUvar(ir)
			ro, okC := getUvar(ir)
			rs, okD := getUvar(ir)
			no, okE := getUvar(ir)
			ns, okF := getUvar(ir)
			if !okA || !okB || !okC || !okD || !okE || !okF ||
				co < prevCompEnd || co > osSz || cs > osSz-co ||
				ro != wantRawOff || rs > rwSz-ro ||
				no != wantNoteOff || ns > ntSz-no {
				return nil, ErrCorrupt
			}
			prevCompEnd = co + cs
			wantRawOff += rs
			wantNoteOff += ns
			mems[k] = deflate.MemberRecord{
				CompOffset: uint32(co), CompSize: uint32(cs),
				RawOffset: uint32(ro), RawSize: uint32(rs),
				NoteOffset: uint32(no), NoteSize: uint32(ns),
			}
		}
		if wantRawOff != rwSz || wantNoteOff != ntSz {
			return nil, ErrCorrupt
		}
		recipes[i] = zipRecipe{
			fileIdx: uint32(fi), origSize: uint32(osSz),
			skelLiveOff: slOff, skelSize: uint32(slSz),
			notesLiveOff: ntOff, notesSize: uint32(ntSz),
			rawStreamOff: rwOff, rawTotalSize: uint32(rwSz),
			members: mems,
		}
	}

	if len(usedIntervals) > 1 {
		slices.SortFunc(usedIntervals, func(a, b streamInterval) int {
			return cmp.Compare(a.start, b.start)
		})
		for i := 1; i < len(usedIntervals); i++ {
			if usedIntervals[i].start < usedIntervals[i-1].end {
				return nil, ErrCorrupt
			}
		}
	}

	nBlocksU, ok := getUvar(ir)
	if !ok || nBlocksU > uint64(ir.Len()/5+1) || nBlocksU > 1<<20 {
		return nil, ErrCorrupt
	}
	if err := chargeMeta(nBlocksU * 176); err != nil {
		return nil, err
	}
	jobs := make([]parsedArchiveJob, int(nBlocksU))
	pCursor := 0
	if fullArchive != nil {
		compIdxLen := int(binary.LittleEndian.Uint32(fullArchive[11:15]))
		pCursor = 19 + compIdxLen
	}
	liveCursor := 0
	for i := range jobs {
		flags, err := ir.ReadByte()
		if err != nil {
			return nil, ErrCorrupt
		}
		rl, ok1 := getUvar(ir)
		ml, ok2 := getUvar(ir)
		ll, ok3 := getUvar(ir)
		pl, ok4 := getUvar(ir)
		var bcrc [4]byte
		_, errBCRC := io.ReadFull(ir, bcrc[:])
		if !ok1 || !ok2 || !ok3 || !ok4 || errBCRC != nil {
			return nil, ErrCorrupt
		}
		if rl == 0 || rl > maxBlockSize || rl > uint64(liveLen-liveCursor) ||
			pl == 0 || pl > rl || ml > rl || ll > rl {
			return nil, ErrCorrupt
		}
		if fullArchive != nil && pl > uint64(len(fullArchive)-pCursor) {
			return nil, ErrCorrupt
		}
		var bm archBlockMeta
		bm.lane = flags & 0x0F
		bm.usedDict = (flags & (1 << 4)) != 0
		bm.usedLZP = (flags & (1 << 5)) != 0
		hasSpans := (flags & (1 << 6)) != 0
		hasDelta := (flags & (1 << 7)) != 0
		if bm.lane > laneStaticANS {
			return nil, ErrCorrupt
		}
		switch bm.lane {
		case laneStored:
			if pl != rl || bm.usedDict || bm.usedLZP || hasSpans || hasDelta {
				return nil, ErrCorrupt
			}
		case laneGenericLZ:
			if bm.usedDict || bm.usedLZP || hasSpans || hasDelta {
				return nil, ErrCorrupt
			}
		case laneExe:
			if bm.usedDict || bm.usedLZP || !hasSpans || hasDelta {
				return nil, ErrCorrupt
			}
		case laneTextBWT:
			if hasSpans || hasDelta {
				return nil, ErrCorrupt
			}
		case laneTextLZ:
			if bm.usedLZP || hasSpans || (bm.usedDict && hasDelta) {
				return nil, ErrCorrupt
			}
		case laneQuick:
			if bm.usedLZP || (bm.usedDict && (hasSpans || hasDelta)) || (hasSpans && hasDelta) {
				return nil, ErrCorrupt
			}
			if (!bm.usedDict && rl > quick.MaxBlock) || (bm.usedDict && ml > quick.MaxBlock) {
				return nil, ErrCorrupt
			}
		case laneStaticANS:
			if bm.usedDict || bm.usedLZP || (hasSpans && hasDelta) {
				return nil, ErrCorrupt
			}
		}
		if bm.usedDict && (sharedDict == nil || ml == 0 || ml >= rl) {
			return nil, ErrCorrupt
		}
		if bm.usedLZP {
			upper := rl
			if bm.usedDict {
				upper = ml
			} else if ml != rl {
				return nil, ErrCorrupt
			}
			if bm.lane != laneTextBWT || ll == 0 || ll >= upper || ll >= (1<<24) {
				return nil, ErrCorrupt
			}
		} else if bm.lane == laneTextBWT {
			wantL := rl
			if bm.usedDict {
				wantL = ml
			}
			if ll != wantL || ll >= (1<<24) {
				return nil, ErrCorrupt
			}
		} else if ll != 0 || (!bm.usedDict && ml != 0) {
			return nil, ErrCorrupt
		}

		bm.rawLen = uint32(rl)
		bm.midLen = uint32(ml)
		bm.lzpLen = uint32(ll)
		bm.payloadLen = uint32(pl)
		bm.crc = binary.LittleEndian.Uint32(bcrc[:])
		if hasSpans {
			ns, okS := getUvar(ir)
			if !okS || ns == 0 || ns > exe.MaxSpans || ns > uint64(ir.Len()/3+1) {
				return nil, ErrCorrupt
			}
			if err := chargeMeta(ns * 12); err != nil {
				return nil, err
			}
			bm.spans = make([]exe.CodeSpan, int(ns))
			for k := range bm.spans {
				arch, errA := ir.ReadByte()
				so, okO := getUvar(ir)
				ss, okSz := getUvar(ir)
				if errA != nil || !okO || !okSz || so > rl || ss > rl-so {
					return nil, ErrCorrupt
				}
				bm.spans[k] = exe.CodeSpan{Offset: uint32(so), Size: uint32(ss), Arch: arch}
			}
			if !exe.ValidateSpans(bm.spans, rl) {
				return nil, ErrCorrupt
			}
		}
		if hasDelta {
			ds, validD, errD := delta.ReadWire(ir)
			if errD != nil || !validD {
				return nil, ErrCorrupt
			}
			bm.deltaSpec = ds
		}
		if fullArchive != nil {
			pEnd := pCursor + int(pl)
			bm.payload = fullArchive[pCursor:pEnd]
			pCursor = pEnd
		}

		jobs[i] = parsedArchiveJob{idx: i, meta: bm, liveOff: liveCursor}
		liveCursor += int(bm.rawLen)
	}
	if ir.Len() != 0 || liveCursor != liveLen {
		return nil, ErrCorrupt
	}
	if fullArchive != nil && pCursor != len(fullArchive) {
		return nil, ErrCorrupt
	}

	return &parsedArchiveIndex{
		streamLen:  streamLen,
		liveLen:    liveLen,
		sharedDict: sharedDict,
		copies:     copies,
		entries:    entries,
		recipes:    recipes,
		jobs:       jobs,
	}, nil
}

func archiveFitsUnpackMemory(archive []byte, maxMem int64) bool {
	if maxMem < 4096 || len(archive) < 19 || string(archive[:6]) != archiveMagic {
		return false
	}
	idxFlag := archive[6]
	rawIdxLenU := uint64(binary.LittleEndian.Uint32(archive[7:11]))
	compIdxLenU := uint64(binary.LittleEndian.Uint32(archive[11:15]))
	if rawIdxLenU > maxIndexBytes || compIdxLenU > maxIndexBytes || compIdxLenU > uint64(len(archive)-19) {
		return false
	}
	idxCap := effectiveIndexCap(maxMem)
	if rawIdxLenU > idxCap || compIdxLenU > idxCap {
		return false
	}
	idxSlice := archive[19 : 19+int(compIdxLenU)]
	rawIndex, err := decodeIndexPayload(idxFlag, idxSlice, int(rawIdxLenU))
	if err != nil {
		return false
	}
	testCfg := config{maxMemory: maxMem}
	parsed, err := parseArchiveIndex(rawIndex, testCfg, archive)
	if err != nil {
		return false
	}
	safeMax := maxSafeAllocUint64()
	var totalPayloadsU uint64
	for i := range parsed.jobs {
		totalPayloadsU = satAddU64(totalPayloadsU, uint64(parsed.jobs[i].meta.payloadLen))
	}
	if totalPayloadsU > safeMax || satAddU64(totalPayloadsU, uint64(parsed.liveLen)) > satAddU64(uint64(maxMem), 64<<10) {
		return false
	}
	maxMemU := uint64(maxMem)
	if len(parsed.copies) > 0 && satAddU64(uint64(parsed.liveLen), uint64(parsed.streamLen)) > maxMemU {
		return false
	}
	if len(parsed.recipes) > 0 {
		var crackedOrigU uint64
		for _, rc := range parsed.recipes {
			crackedOrigU = satAddU64(crackedOrigU, uint64(rc.origSize))
		}
		if satAddU64(uint64(parsed.streamLen), crackedOrigU) > maxMemU {
			return false
		}
	}
	return true
}

type virtualStreamSeg struct {
	vStart int
	vEnd   int
	srcOff int
	isCopy bool
}

type streamCopyReq struct {
	dstOff int
	vStart int
	length int
}

type virtualStreamMap struct {
	live      []byte
	streamLen int
	segs      []virtualStreamSeg
}

func buildVirtualStreamMap(live []byte, streamLen int, copies []copyExtent) (*virtualStreamMap, error) {
	segs := make([]virtualStreamSeg, 0, 2*len(copies)+1)
	livePos := 0
	vPos := 0
	for _, c := range copies {
		lb := int(c.liveBefore)
		cLen := int(c.length)
		if lb > len(live)-livePos || lb > streamLen-vPos {
			return nil, ErrCorrupt
		}
		if lb > 0 {
			segs = append(segs, virtualStreamSeg{vStart: vPos, vEnd: vPos + lb, srcOff: livePos, isCopy: false})
		}
		livePos += lb
		vPos += lb

		sOff := int(c.srcOffset)
		if sOff < 0 || cLen > vPos-sOff || cLen > streamLen-vPos {
			return nil, ErrCorrupt
		}
		if cLen > 0 {
			segs = append(segs, virtualStreamSeg{vStart: vPos, vEnd: vPos + cLen, srcOff: sOff, isCopy: true})
		}
		vPos += cLen
	}
	remLive := len(live) - livePos
	if remLive != streamLen-vPos {
		return nil, ErrCorrupt
	}
	if remLive > 0 {
		segs = append(segs, virtualStreamSeg{vStart: vPos, vEnd: vPos + remLive, srcOff: livePos, isCopy: false})
	}
	return &virtualStreamMap{live: live, streamLen: streamLen, segs: segs}, nil
}

func (vm *virtualStreamMap) findSeg(vOff int) int {
	lo, hi := 0, len(vm.segs)
	for lo < hi {
		mid := int(uint(lo+hi) >> 1)
		if vm.segs[mid].vEnd <= vOff {
			lo = mid + 1
		} else {
			hi = mid
		}
	}
	return lo
}

// resolveDirect returns a zero-copy subslice of vm.live when virtual range [vStart, vEnd) maps
// completely inside a single live extent (following up to 8 whole-range copyExtent redirects).
func (vm *virtualStreamMap) resolveDirect(vStart, vEnd int) ([]byte, bool) {
	length := vEnd - vStart
	if length == 0 {
		return nil, true
	}
	curStart := vStart
	for range 8 {
		curEnd := curStart + length
		k := vm.findSeg(curStart)
		if k >= len(vm.segs) {
			return nil, false
		}
		seg := vm.segs[k]
		if curEnd > seg.vEnd {
			return nil, false
		}
		inOff := curStart - seg.vStart
		if !seg.isCopy {
			off := seg.srcOff + inOff
			return vm.live[off : off+length : off+length], true
		}
		curStart = seg.srcOff + inOff
	}
	return nil, false
}

func (vm *virtualStreamMap) materializeInto(dst []byte, vStart, vEnd int, stack *[]streamCopyReq, hopBudget *atomic.Int64) bool {
	length := vEnd - vStart
	if length == 0 {
		return true
	}
	reqs := append((*stack)[:0], streamCopyReq{dstOff: 0, vStart: vStart, length: length})
	for len(reqs) > 0 {
		req := reqs[len(reqs)-1]
		reqs = reqs[:len(reqs)-1]
		k := vm.findSeg(req.vStart)
		for req.length > 0 {
			if k >= len(vm.segs) {
				*stack = reqs[:0]
				return false
			}
			seg := vm.segs[k]
			inOff := req.vStart - seg.vStart
			take := min(req.length, seg.vEnd-req.vStart)
			if !seg.isCopy {
				srcPos := seg.srcOff + inOff
				copy(dst[req.dstOff:req.dstOff+take], vm.live[srcPos:srcPos+take])
			} else {
				if hopBudget.Add(-int64(take)) < 0 {
					*stack = reqs[:0]
					return false
				}
				reqs = append(reqs, streamCopyReq{
					dstOff: req.dstOff,
					vStart: seg.srcOff + inOff,
					length: take,
				})
			}
			req.dstOff += take
			req.vStart += take
			req.length -= take
			k++
		}
	}
	*stack = reqs[:0]
	return true
}

func unpackArchiveBytes(archive []byte, cfg config) ([]File, error) {
	return unpackArchiveBytesMode(archive, cfg, nil, false)
}

func unpackArchiveBytesMode(archive []byte, cfg config, sc *unpackScratch, readOnlyFiles bool) ([]File, error) {
	if len(archive) < 19 || string(archive[:6]) != archiveMagic {
		return nil, ErrCorrupt
	}
	idxFlag := archive[6]
	rawIdxLenU := uint64(binary.LittleEndian.Uint32(archive[7:11]))
	compIdxLenU := uint64(binary.LittleEndian.Uint32(archive[11:15]))
	wantIdxCRC := binary.LittleEndian.Uint32(archive[15:19])

	if rawIdxLenU > maxIndexBytes || compIdxLenU > maxIndexBytes || compIdxLenU > uint64(len(archive)-19) {
		return nil, ErrCorrupt
	}
	idxCap := effectiveIndexCap(cfg.maxMemory)
	if rawIdxLenU > idxCap || compIdxLenU > idxCap {
		return nil, ErrLimitExceeded
	}
	idxSlice := archive[19 : 19+int(compIdxLenU)]
	if checksum32(idxSlice) != wantIdxCRC {
		return nil, ErrChecksum
	}
	rawIndex, err := decodeIndexPayload(idxFlag, idxSlice, int(rawIdxLenU))
	if err != nil {
		return nil, err
	}
	parsed, err := parseArchiveIndex(rawIndex, cfg, archive)
	if err != nil {
		return nil, err
	}
	return unpackArchiveParsedWithScratch(parsed, cfg, sc, readOnlyFiles)
}

func unpackArchiveParsed(parsed *parsedArchiveIndex, cfg config) ([]File, error) {
	return unpackArchiveParsedWithScratch(parsed, cfg, nil, false)
}

func unpackArchiveParsedWithScratch(parsed *parsedArchiveIndex, cfg config, sc *unpackScratch, readOnlyFiles bool) ([]File, error) {
	liveLen := parsed.liveLen
	streamLen := parsed.streamLen
	sharedDict := parsed.sharedDict
	copies := parsed.copies
	entries := parsed.entries
	recipes := parsed.recipes
	jobs := parsed.jobs

	maxMemU := uint64(cfg.maxMemory)
	if len(copies) > 0 && satAddU64(uint64(liveLen), uint64(streamLen)) > maxMemU {
		return nil, ErrLimitExceeded
	}
	if len(recipes) > 0 {
		var crackedOrigU uint64
		for _, rc := range recipes {
			crackedOrigU = satAddU64(crackedOrigU, uint64(rc.origSize))
		}
		if satAddU64(uint64(streamLen), crackedOrigU) > maxMemU {
			return nil, ErrLimitExceeded
		}
	}

	var live []byte
	if sc != nil && cap(sc.liveBuf) >= liveLen {
		live = sc.liveBuf[:liveLen]
	} else {
		allocCap := liveLen
		if sc != nil && sc.liveCapHint > allocCap {
			allocCap = sc.liveCapHint
		}
		live = make([]byte, liveLen, allocCap)
		if sc != nil {
			sc.liveBuf = live
		}
	}
	deferredPerBlock := make([][]lz.DeferredCopy, len(jobs))
	var defBudget atomic.Int64
	availForDef := max(int64(256<<10), cfg.maxMemory-int64(liveLen))
	defBudget.Store(availForDef)

	if len(jobs) > 0 {
		jobCh := make(chan parsedArchiveJob, len(jobs))
		for _, jb := range jobs {
			jobCh <- jb
		}
		close(jobCh)

		var decErr error
		var errOnce sync.Once
		var wg sync.WaitGroup
		nW := min(cfg.workers, len(jobs))
		wg.Add(nW)
		for range nW {
			go func() {
				defer wg.Done()
				ws := acquireLaneWS()
				ws.fastEffort = cfg.fastEffort
				ws.staticANS = cfg.staticANS
				defer releaseLaneWS(ws)

				for jb := range jobCh {
					if err := cfg.ctxErr(); err != nil {
						errOnce.Do(func() { decErr = err })
						return
					}
					bm := jb.meta
					rawL := int(bm.rawLen)
					target := live[jb.liveOff : jb.liveOff+rawL : jb.liveOff+rawL]
					hasDef := false
					switch bm.lane {
					case laneStored:
						if len(bm.payload) != rawL {
							errOnce.Do(func() { decErr = ErrCorrupt })
							return
						}
						copy(target, bm.payload)

					case laneQuick:
						if bm.usedDict {
							if sharedDict == nil || bm.midLen == 0 || int(bm.midLen) > quick.MaxBlock {
								errOnce.Do(func() { decErr = ErrCorrupt })
								return
							}
							dec, ok := quick.Decode(bm.payload, int(bm.midLen), ws.filtBuf[:0], &ws.quickWS)
							if !ok {
								errOnce.Do(func() { decErr = ErrCorrupt })
								return
							}
							ws.filtBuf = dec
							rest, okD := sharedDict.Decode(dec, target[:0:rawL], rawL)
							if !okD || len(rest) != rawL {
								errOnce.Do(func() { decErr = ErrCorrupt })
								return
							}
							copy(target, rest)
						} else {
							dec, ok := quick.Decode(bm.payload, rawL, target, &ws.quickWS)
							if !ok {
								errOnce.Do(func() { decErr = ErrCorrupt })
								return
							}
							if !bm.deltaSpec.IsZero() && !delta.DecodeSpecInPlace(dec, bm.deltaSpec, &ws.auxBuf) {
								errOnce.Do(func() { decErr = ErrCorrupt })
								return
							}
							if len(bm.spans) > 0 {
								exe.FilterInverse(dec, bm.spans)
							}
							copy(target, dec)
						}

					case laneExe:
						dec, ok := lz.Decode(bm.payload, rawL, target, &ws.lzWS)
						if !ok {
							errOnce.Do(func() { decErr = ErrCorrupt })
							return
						}
						exe.FilterInverse(dec, bm.spans)
						copy(target, dec)

					case laneGenericLZ:
						dec, def, ok, limEx := lz.DecodeWindowBudget(bm.payload, jb.liveOff, rawL, target, &ws.lzWS, &defBudget)
						if limEx {
							errOnce.Do(func() { decErr = ErrLimitExceeded })
							return
						}
						if !ok {
							errOnce.Do(func() { decErr = ErrCorrupt })
							return
						}
						copy(target, dec)
						deferredPerBlock[jb.idx] = def
						hasDef = len(def) > 0

					case laneStaticANS:
						if len(bm.spans) > 0 {
							dec, ok := lz.DecodeStatic(bm.payload, rawL, target, &ws.lzWS)
							if !ok {
								errOnce.Do(func() { decErr = ErrCorrupt })
								return
							}
							exe.FilterInverse(dec, bm.spans)
							copy(target, dec)
						} else if !bm.deltaSpec.IsZero() {
							dec, ok := lz.DecodeStatic(bm.payload, rawL, target, &ws.lzWS)
							if !ok {
								errOnce.Do(func() { decErr = ErrCorrupt })
								return
							}
							if !delta.DecodeSpecInPlace(dec, bm.deltaSpec, &ws.auxBuf) {
								errOnce.Do(func() { decErr = ErrCorrupt })
								return
							}
							copy(target, dec)
						} else {
							dec, def, ok, limEx := lz.DecodeStaticWindowBudget(bm.payload, jb.liveOff, rawL, target, &ws.lzWS, &defBudget)
							if limEx {
								errOnce.Do(func() { decErr = ErrLimitExceeded })
								return
							}
							if !ok {
								errOnce.Do(func() { decErr = ErrCorrupt })
								return
							}
							copy(target, dec)
							deferredPerBlock[jb.idx] = def
							hasDef = len(def) > 0
						}

					case laneTextLZ:
						if bm.usedDict {
							midLen := int(bm.midLen)
							if sharedDict == nil || midLen <= 0 || midLen >= rawL {
								errOnce.Do(func() { decErr = ErrCorrupt })
								return
							}
							dec, ok := lz.Decode(bm.payload, midLen, ws.filtBuf[:0], &ws.lzWS)
							if !ok {
								errOnce.Do(func() { decErr = ErrCorrupt })
								return
							}
							ws.filtBuf = dec
							rest, ok := sharedDict.Decode(dec, target[:0:rawL], rawL)
							if !ok || len(rest) != rawL {
								errOnce.Do(func() { decErr = ErrCorrupt })
								return
							}
							copy(target, rest)
						} else {
							dec, ok := lz.Decode(bm.payload, rawL, target, &ws.lzWS)
							if !ok {
								errOnce.Do(func() { decErr = ErrCorrupt })
								return
							}
							if !bm.deltaSpec.IsZero() && !delta.DecodeSpecInPlace(dec, bm.deltaSpec, &ws.auxBuf) {
								errOnce.Do(func() { decErr = ErrCorrupt })
								return
							}
							copy(target, dec)
						}

					case laneTextBWT:
						if len(bm.payload) < 20 {
							errOnce.Do(func() { decErr = ErrCorrupt })
							return
						}
						bwtDataLen := int(bm.lzpLen)
						if bwtDataLen <= 0 || bwtDataLen >= (1<<24) {
							errOnce.Do(func() { decErr = ErrCorrupt })
							return
						}
						decRuns, ok := runs.Decode(bm.payload[20:], bwtDataLen, ws.filtBuf[:0], &ws.runWS)
						if !ok {
							errOnce.Do(func() { decErr = ErrCorrupt })
							return
						}
						ws.filtBuf = decRuns
						if !bm.usedLZP && !bm.usedDict {
							if bwtDataLen != rawL {
								errOnce.Do(func() { decErr = ErrCorrupt })
								return
							}
							afterBWT, ok := text.BWTDecodeParts(bm.payload[:20], decRuns, target[:0:rawL], &ws.bwtWS)
							if !ok || len(afterBWT) != rawL {
								errOnce.Do(func() { decErr = ErrCorrupt })
								return
							}
						} else {
							afterBWT, ok := text.BWTDecodeParts(bm.payload[:20], decRuns, ws.auxBuf[:0], &ws.bwtWS)
							if !ok {
								errOnce.Do(func() { decErr = ErrCorrupt })
								return
							}
							ws.auxBuf = afterBWT
							work := afterBWT
							if bm.usedLZP {
								if bm.midLen == 0 || int(bm.midLen) > rawL {
									errOnce.Do(func() { decErr = ErrCorrupt })
									return
								}
								if !bm.usedDict {
									if int(bm.midLen) != rawL {
										errOnce.Do(func() { decErr = ErrCorrupt })
										return
									}
									outL, okL := text.LZPDecode(afterBWT, rawL, target[:0:rawL], &ws.lzpWS)
									if !okL || len(outL) != rawL {
										errOnce.Do(func() { decErr = ErrCorrupt })
										return
									}
								} else {
									var okL bool
									work, okL = text.LZPDecode(afterBWT, int(bm.midLen), ws.filtBuf[:0], &ws.lzpWS)
									if !okL || len(work) != int(bm.midLen) {
										errOnce.Do(func() { decErr = ErrCorrupt })
										return
									}
									ws.filtBuf = work
								}
							}
							if bm.usedDict {
								if sharedDict == nil {
									errOnce.Do(func() { decErr = ErrCorrupt })
									return
								}
								rest, okD := sharedDict.Decode(work, target[:0:rawL], rawL)
								if !okD || len(rest) != rawL {
									errOnce.Do(func() { decErr = ErrCorrupt })
									return
								}
							}
						}
					default:
						errOnce.Do(func() { decErr = ErrCorrupt })
						return
					}

					if !hasDef && checksum32(target) != bm.crc {
						errOnce.Do(func() { decErr = ErrChecksum })
						return
					}
				}
			}()
		}
		wg.Wait()
		for i := range jobs {
			jobs[i].meta.payload = nil
		}
		if decErr != nil {
			return nil, decErr
		}
	}

	var defBlockIdxs []int
	for bIdx, defs := range deferredPerBlock {
		if len(defs) == 0 {
			continue
		}
		for _, c := range defs {
			cSrc, cDst, cLen := int(c.Src), int(c.Dst), int(c.Len)
			if cSrc < 0 || cLen <= 0 || cSrc >= cDst || cLen > len(live)-cDst {
				return nil, ErrCorrupt
			}
			dist := cDst - cSrc
			if dist >= cLen {
				copy(live[cDst:cDst+cLen], live[cSrc:cSrc+cLen])
			} else {
				copied := copy(live[cDst:cDst+cLen], live[cSrc:cDst])
				for copied < cLen {
					copied += copy(live[cDst+copied:cDst+cLen], live[cDst:cDst+copied])
				}
			}
		}
		defBlockIdxs = append(defBlockIdxs, bIdx)
	}
	deferredPerBlock = nil
	if len(defBlockIdxs) == 1 || cfg.workers <= 1 {
		for _, bIdx := range defBlockIdxs {
			jb := jobs[bIdx]
			target := live[jb.liveOff : jb.liveOff+int(jb.meta.rawLen)]
			if checksum32(target) != jb.meta.crc {
				return nil, ErrChecksum
			}
		}
	} else if len(defBlockIdxs) > 1 {
		var crcBad atomic.Bool
		var cwg sync.WaitGroup
		nCW := min(cfg.workers, len(defBlockIdxs))
		var nextIdx atomic.Int32
		cwg.Add(nCW)
		for range nCW {
			go func() {
				defer cwg.Done()
				for {
					k := int(nextIdx.Add(1) - 1)
					if k >= len(defBlockIdxs) || crcBad.Load() {
						return
					}
					jb := jobs[defBlockIdxs[k]]
					target := live[jb.liveOff : jb.liveOff+int(jb.meta.rawLen)]
					if checksum32(target) != jb.meta.crc {
						crcBad.Store(true)
						return
					}
				}
			}()
		}
		cwg.Wait()
		if crcBad.Load() {
			return nil, ErrChecksum
		}
	}

	// Fast zero-stream read-only path for UnpackDir and VerifyArchive when FastCDC copies are present
	// and no .zip recipes require stream-level offsets: non-straddling files slice live directly with
	// 0 allocation and 0 single-thread stream copy, while straddling/EXE entries materialize in parallel.
	if readOnlyFiles && len(copies) > 0 && len(recipes) == 0 {
		vm, err := buildVirtualStreamMap(live, streamLen, copies)
		if err != nil {
			return nil, err
		}
		directData := make([][]byte, len(entries))
		straddleOff := make([]int, len(entries))
		totalStraddle := 0
		for i, e := range entries {
			straddleOff[i] = -1
			if e.isDir || e.isCracked || e.size == 0 {
				continue
			}
			s := int(e.streamOff)
			end := s + int(e.size)
			if len(e.exeSpans) == 0 {
				if sl, ok := vm.resolveDirect(s, end); ok {
					directData[i] = sl
					continue
				}
			}
			straddleOff[i] = totalStraddle
			totalStraddle += int(e.size)
		}

		if totalStraddle <= streamLen*3/4 {
			var straddleSlab []byte
			if totalStraddle > 0 {
				if sc != nil && cap(sc.streamBuf) >= totalStraddle {
					straddleSlab = sc.streamBuf[:totalStraddle]
				} else {
					straddleSlab = make([]byte, totalStraddle)
					if sc != nil {
						sc.streamBuf = straddleSlab[:0]
					}
				}
			}

			outFiles := make([]File, len(entries))
			for i, e := range entries {
				if e.isDir {
					outFiles[i] = File{Path: e.path, Mode: e.mode, ModTime: e.modTime}
				}
			}

			var hopBudget atomic.Int64
			hopBudget.Store(int64(streamLen)*4 + (1 << 20))
			var budgetExceeded atomic.Bool

			var fwg sync.WaitGroup
			var nextF atomic.Int64
			const crcBatch = 32
			var fErr error
			var fOnce sync.Once
			wCnt := min(cfg.workers, max(1, len(entries)))
			fwg.Add(wCnt)
			for range wCnt {
				go func() {
					defer fwg.Done()
					var stack []streamCopyReq
					for {
						bEnd := int(nextF.Add(crcBatch))
						bStart := bEnd - crcBatch
						if bStart >= len(entries) || budgetExceeded.Load() {
							return
						}
						if bEnd > len(entries) {
							bEnd = len(entries)
						}
						for i := bStart; i < bEnd; i++ {
							e := entries[i]
							if e.isDir || e.isCracked {
								continue
							}
							var data []byte
							if e.size > 0 {
								if so := straddleOff[i]; so >= 0 {
									dst := straddleSlab[so : so+int(e.size) : so+int(e.size)]
									s := int(e.streamOff)
									if !vm.materializeInto(dst, s, s+int(e.size), &stack, &hopBudget) {
										budgetExceeded.Store(true)
										return
									}
									if len(e.exeSpans) > 0 {
										exe.FilterInverse(dst, e.exeSpans)
									}
									data = dst
								} else {
									data = directData[i]
								}
							}
							if checksum32(data) != e.crc {
								fOnce.Do(func() { fErr = ErrChecksum })
								return
							}
							outFiles[i] = File{Path: e.path, Data: data, Mode: e.mode, ModTime: e.modTime}
						}
					}
				}()
			}
			fwg.Wait()
			if !budgetExceeded.Load() {
				if fErr != nil {
					return nil, fErr
				}
				return outFiles, nil
			}
		}
	}

	var stream []byte
	if len(copies) == 0 {
		if len(live) != streamLen {
			return nil, ErrCorrupt
		}
		stream = live
	} else {
		if sc != nil && cap(sc.streamBuf) >= streamLen {
			stream = sc.streamBuf[:0]
		} else {
			stream = make([]byte, 0, streamLen)
		}
		livePos := 0
		for _, c := range copies {
			lb := int(c.liveBefore)
			cLen := int(c.length)
			if lb > len(live)-livePos || lb > streamLen-len(stream) {
				return nil, ErrCorrupt
			}
			stream = append(stream, live[livePos:livePos+lb]...)
			livePos += lb

			sOff := int(c.srcOffset)
			if sOff < 0 || cLen > len(stream)-sOff || cLen > streamLen-len(stream) {
				return nil, ErrCorrupt
			}
			stream = append(stream, stream[sOff:sOff+cLen]...)
		}
		remLive := len(live) - livePos
		if remLive != streamLen-len(stream) {
			return nil, ErrCorrupt
		}
		stream = append(stream, live[livePos:]...)
		if sc != nil {
			sc.streamBuf = stream[:0]
		}
		live = nil
	}

	outFiles := make([]File, len(entries))
	for i, e := range entries {
		if e.isDir {
			outFiles[i] = File{Path: e.path, Mode: e.mode, ModTime: e.modTime}
		}
	}

	{
		var fwg sync.WaitGroup
		fCh := make(chan int, len(entries))
		regCount := 0
		for i, e := range entries {
			if !e.isDir && !e.isCracked {
				fCh <- i
				regCount++
			}
		}
		close(fCh)
		if regCount > 0 {
			var fErr error
			var fOnce sync.Once
			wCnt := min(cfg.workers, regCount)
			fwg.Add(wCnt)
			for range wCnt {
				go func() {
					defer fwg.Done()
					for i := range fCh {
						e := entries[i]
						s := int(e.streamOff)
						end := s + int(e.size)
						var data []byte
						if len(e.exeSpans) > 0 {
							data = stream[s:end:end]
							exe.FilterInverse(data, e.exeSpans)
						} else if end > s {
							data = stream[s:end:end]
						}
						if checksum32(data) != e.crc {
							fOnce.Do(func() { fErr = ErrChecksum })
							return
						}
						outFiles[i] = File{Path: e.path, Data: data, Mode: e.mode, ModTime: e.modTime}
					}
				}()
			}
			fwg.Wait()
			if fErr != nil {
				return nil, fErr
			}
		}
	}

	if len(recipes) > 0 {
		recCh := make(chan zipRecipe, len(recipes))
		for _, rc := range recipes {
			recCh <- rc
		}
		close(recCh)

		cancelFn := func() bool { return cfg.ctxErr() != nil }
		var recErr error
		var recOnce sync.Once
		var rwg sync.WaitGroup
		rw := min(cfg.workers, len(recipes))
		rwg.Add(rw)
		for range rw {
			go func() {
				defer rwg.Done()
				for rc := range recCh {
					if err := cfg.ctxErr(); err != nil {
						recOnce.Do(func() { recErr = err })
						return
					}
					oz := &deflate.OpenedZip{
						Skeleton: stream[rc.skelLiveOff : rc.skelLiveOff+uint64(rc.skelSize)],
						Notes:    stream[rc.notesLiveOff : rc.notesLiveOff+uint64(rc.notesSize)],
						RawData:  stream[rc.rawStreamOff : rc.rawStreamOff+uint64(rc.rawTotalSize)],
						Members:  rc.members,
						OrigSize: rc.origSize,
					}
					e := entries[rc.fileIdx]
					zb, ok := deflate.ReconstructZip(oz, cancelFn)
					if !ok {
						if err := cfg.ctxErr(); err != nil {
							recOnce.Do(func() { recErr = err })
						} else {
							recOnce.Do(func() { recErr = ErrChecksum })
						}
						return
					}
					if checksum32(zb) != e.crc {
						recOnce.Do(func() { recErr = ErrChecksum })
						return
					}
					outFiles[rc.fileIdx] = File{Path: e.path, Data: zb[:len(zb):len(zb)], Mode: e.mode, ModTime: e.modTime}
				}
			}()
		}
		rwg.Wait()
		if recErr != nil {
			return nil, recErr
		}
	}

	return outFiles, nil
}

// Archive provides read-only random access to an unpacked zz archive and implements
// [io/fs.FS], [io/fs.ReadFileFS], and [io/fs.StatFS] (with [io.ReadSeeker] and
// [io.ReaderAt] on opened files for full [net/http.FS] support).
// Archive is safe for concurrent use by multiple goroutines.
type Archive struct {
	files    []File
	byPath   map[string]int
	dirInfos map[string]*memFileInfo
	dirItems map[string][]fs.DirEntry
}

// OpenArchive decompresses and verifies an archive in memory and indexes its directory tree
// for standard library [io/fs.FS] access.
func OpenArchive(data []byte, opts ...Option) (*Archive, error) {
	cfg := applyOptions(opts)
	if err := cfg.ctxErr(); err != nil {
		return nil, err
	}
	var files []File
	var err error
	if okSeg, segFiles, segErr := tryUnpackSegmentedBytes(data, cfg); okSeg {
		files, err = segFiles, segErr
	} else {
		files, err = unpackArchiveBytes(data, cfg)
	}
	if err != nil {
		return nil, err
	}
	a := &Archive{
		files:    files,
		byPath:   make(map[string]int, len(files)),
		dirInfos: make(map[string]*memFileInfo),
		dirItems: make(map[string][]fs.DirEntry),
	}
	seenChild := make(map[string]map[string]bool)
	addDirChild := func(parent, childName string, entry fs.DirEntry) bool {
		m := seenChild[parent]
		if m == nil {
			m = make(map[string]bool)
			seenChild[parent] = m
		}
		if m[childName] {
			return false
		}
		m[childName] = true
		a.dirItems[parent] = append(a.dirItems[parent], entry)
		return true
	}
	a.dirItems["."] = nil
	a.dirInfos["."] = &memFileInfo{name: ".", mode: fs.ModeDir | 0755}

	for _, f := range files {
		if f.Mode.IsDir() {
			a.dirInfos[f.Path] = &memFileInfo{
				name:    path.Base(f.Path),
				mode:    fs.ModeDir | (f.Mode & dirModeKeepMask),
				modTime: f.ModTime,
			}
			if _, exists := a.dirItems[f.Path]; !exists {
				a.dirItems[f.Path] = nil
			}
		}
	}

	ensureAncestors := func(childPath string, childEntry fs.DirEntry) {
		parent := path.Dir(childPath)
		if !addDirChild(parent, childEntry.Name(), childEntry) {
			return
		}
		for parent != "." && parent != "/" {
			dirName := path.Base(parent)
			grand := path.Dir(parent)
			if _, exists := a.dirItems[parent]; !exists {
				a.dirItems[parent] = nil
			}
			di := a.dirInfos[parent]
			if di == nil {
				di = &memFileInfo{name: dirName, mode: fs.ModeDir | 0755}
				a.dirInfos[parent] = di
			}
			if !addDirChild(grand, dirName, fs.FileInfoToDirEntry(di)) {
				break
			}
			parent = grand
		}
	}

	for i, f := range files {
		if f.Mode.IsDir() {
			ensureAncestors(f.Path, fs.FileInfoToDirEntry(a.dirInfos[f.Path]))
			continue
		}
		a.byPath[f.Path] = i
		fi := &memFileInfo{
			name:    path.Base(f.Path),
			size:    int64(len(f.Data)),
			mode:    f.Mode & dirModeKeepMask,
			modTime: f.ModTime,
		}
		ensureAncestors(f.Path, fs.FileInfoToDirEntry(fi))
	}
	for dir := range a.dirItems {
		slices.SortFunc(a.dirItems[dir], func(x, y fs.DirEntry) int {
			return cmp.Compare(x.Name(), y.Name())
		})
	}
	return a, nil
}

// Files returns an independent copy of all [File] descriptors and their contents.
func (a *Archive) Files() []File {
	out := make([]File, len(a.files))
	for i, f := range a.files {
		out[i] = File{
			Path:    f.Path,
			Data:    slices.Clone(f.Data),
			Mode:    f.Mode,
			ModTime: f.ModTime,
		}
	}
	return out
}

// Stat implements [io/fs.StatFS].
func (a *Archive) Stat(name string) (fs.FileInfo, error) {
	if !fs.ValidPath(name) {
		return nil, &fs.PathError{Op: "stat", Path: name, Err: fs.ErrInvalid}
	}
	if idx, ok := a.byPath[name]; ok {
		f := a.files[idx]
		return &memFileInfo{name: path.Base(name), size: int64(len(f.Data)), mode: f.Mode & dirModeKeepMask, modTime: f.ModTime}, nil
	}
	if di, ok := a.dirInfos[name]; ok {
		return di, nil
	}
	return nil, &fs.PathError{Op: "stat", Path: name, Err: fs.ErrNotExist}
}

// ReadFile implements [io/fs.ReadFileFS].
func (a *Archive) ReadFile(name string) ([]byte, error) {
	if !fs.ValidPath(name) {
		return nil, &fs.PathError{Op: "read", Path: name, Err: fs.ErrInvalid}
	}
	if idx, ok := a.byPath[name]; ok {
		if len(a.files[idx].Data) == 0 {
			return []byte{}, nil
		}
		return slices.Clone(a.files[idx].Data), nil
	}
	if _, ok := a.dirInfos[name]; ok {
		return nil, &fs.PathError{Op: "read", Path: name, Err: fs.ErrInvalid}
	}
	return nil, &fs.PathError{Op: "read", Path: name, Err: fs.ErrNotExist}
}

// Open implements [io/fs.FS]. Opened regular files also implement [io.Seeker] and [io.ReaderAt].
func (a *Archive) Open(name string) (fs.File, error) {
	if !fs.ValidPath(name) {
		return nil, &fs.PathError{Op: "open", Path: name, Err: fs.ErrInvalid}
	}
	if idx, ok := a.byPath[name]; ok {
		f := a.files[idx]
		info := &memFileInfo{name: path.Base(name), size: int64(len(f.Data)), mode: f.Mode & dirModeKeepMask, modTime: f.ModTime}
		return &memFile{Reader: bytes.NewReader(f.Data), info: info}, nil
	}
	if entries, ok := a.dirItems[name]; ok {
		info := a.dirInfos[name]
		if info == nil {
			dName := path.Base(name)
			if name == "." {
				dName = "."
			}
			info = &memFileInfo{name: dName, mode: fs.ModeDir | 0755}
		}
		return &memDir{entries: entries, info: info}, nil
	}
	return nil, &fs.PathError{Op: "open", Path: name, Err: fs.ErrNotExist}
}

type memFileInfo struct {
	name    string
	size    int64
	mode    fs.FileMode
	modTime time.Time
}

func (m *memFileInfo) Name() string       { return m.name }
func (m *memFileInfo) Size() int64        { return m.size }
func (m *memFileInfo) Mode() fs.FileMode  { return m.mode }
func (m *memFileInfo) ModTime() time.Time { return m.modTime }
func (m *memFileInfo) IsDir() bool        { return m.mode.IsDir() }
func (m *memFileInfo) Sys() any           { return nil }

type memFile struct {
	*bytes.Reader
	info *memFileInfo
}

func (f *memFile) Stat() (fs.FileInfo, error) { return f.info, nil }
func (f *memFile) Close() error               { return nil }

type memDir struct {
	entries []fs.DirEntry
	pos     int
	info    *memFileInfo
}

func (d *memDir) Stat() (fs.FileInfo, error) { return d.info, nil }
func (d *memDir) Read([]byte) (int, error) {
	return 0, &fs.PathError{Op: "read", Path: d.info.name, Err: fs.ErrInvalid}
}
func (d *memDir) Close() error { return nil }
func (d *memDir) ReadDir(n int) ([]fs.DirEntry, error) {
	if d.pos >= len(d.entries) {
		if n <= 0 {
			return nil, nil
		}
		return nil, io.EOF
	}
	if n <= 0 || n >= len(d.entries)-d.pos {
		out := slices.Clone(d.entries[d.pos:])
		d.pos = len(d.entries)
		return out, nil
	}
	out := slices.Clone(d.entries[d.pos : d.pos+n])
	d.pos += n
	return out, nil
}
