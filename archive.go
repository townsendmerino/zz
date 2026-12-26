package zz

import (
	"bytes"
	"cmp"
	"encoding/binary"
	"fmt"
	"io"
	"io/fs"
	"math"
	"math/bits"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"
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
	archiveMagic  = "ZARC\x00\x02"
	maxIndexBytes = 64 << 20
	maxFilesCount = 1 << 20
	maxPathLen    = 32768
	cdcShardSize  = 2 << 20 // Fixed 2 MiB shard ensures deterministic archives across worker counts!

	laneStored    uint8 = 0
	laneTextBWT   uint8 = 1
	laneTextLZ    uint8 = 2
	laneExe       uint8 = 3
	laneGenericLZ uint8 = 4
	laneQuick     uint8 = 5
)

// File represents a single file in a multi-file archive.
type File struct {
	Path string      // Forward-slash relative path inside the archive
	Data []byte      // Uncompressed file contents
	Mode fs.FileMode // File permission bits (0 defaults to 0644)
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
	lane        uint8
	usedDict    bool
	usedLZP     bool
	deltaStride uint8
	rawLen      uint32
	midLen      uint32
	lzpLen      uint32
	crc         uint32
	spans       []exe.CodeSpan
	payload     []byte
}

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
		minChunk = 1024
		avgMask  = (1 << 9) - 1
		maxChunk = 8192
	)
	out := make([]cdcChunk, 0, (end-start)/2500+4)
	pos := start
	for pos < end {
		rem := end - pos
		var cut int
		if rem <= minChunk {
			cut = end
		} else {
			limit := min(end, pos+maxChunk)
			var h uint64
			i := (pos + minChunk + 3) &^ 3
			cut = limit
			for ; i+4 <= limit; i += 4 {
				h = (h << 4) + gearTable[stream[i]] + gearTable[stream[i+1]] + gearTable[stream[i+2]] + gearTable[stream[i+3]]
				if (h & avgMask) == 0 {
					cut = i
					break
				}
			}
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

func deduplicateStream(stream []byte, workers int) (live []byte, copies []copyExtent) {
	n := len(stream)
	if n < 8192 {
		return stream, nil
	}
	const minChunk = 1024

	// Fixed-size 2 MiB shards make FastCDC cutpoints 100% deterministic across worker counts!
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
	var liveSinceLast uint32
	var savedBytes int
	skipUntil := 0

	for _, sc := range shardChunks {
		for _, ck := range sc {
			if ck.off < skipUntil {
				if ck.off+ck.len <= skipUntil {
					continue
				}
				tailLen := (ck.off + ck.len) - skipUntil
				liveSinceLast += uint32(tailLen)
				continue
			}
			if ck.len >= minChunk {
				idx := ck.hash & tMask
				matched := false
				for probe := range 4 {
					sl := &table[(idx+uint64(probe))&tMask]
					if !sl.used {
						*sl = chunkSlot{hash: ck.hash, off: uint64(ck.off), len: uint32(ck.len), used: true}
						break
					}
					if sl.hash == ck.hash && int(sl.len) == ck.len &&
						bytes.Equal(stream[sl.off:sl.off+uint64(sl.len)], stream[ck.off:ck.off+ck.len]) {
						ext := ck.len
						maxExt := n - ck.off
						pOff := int(sl.off)
						for ext+8 <= maxExt && pOff+ext+8 <= ck.off &&
							binary.LittleEndian.Uint64(stream[pOff+ext:]) == binary.LittleEndian.Uint64(stream[ck.off+ext:]) {
							ext += 8
						}
						if ck.off+ext < n {
							ext &= ^3
						}
						if ck.off > curLiveStart {
							spans = append(spans, liveSpan{start: curLiveStart, end: ck.off})
						}
						copies = append(copies, copyExtent{
							liveBefore: liveSinceLast,
							srcOffset:  sl.off,
							length:     uint32(ext),
						})
						liveSinceLast = 0
						savedBytes += ext
						skipUntil = ck.off + ext
						curLiveStart = skipUntil
						matched = true
						break
					}
				}
				if matched {
					continue
				}
			}
			liveSinceLast += uint32(ck.len)
		}
	}

	if len(copies) == 0 || savedBytes < max(4096, n/200) {
		return stream, nil
	}
	if curLiveStart < n {
		spans = append(spans, liveSpan{start: curLiveStart, end: n})
	}
	live = make([]byte, 0, n-savedBytes)
	for _, sp := range spans {
		live = append(live, stream[sp.start:sp.end]...)
	}
	return live, copies
}

// sanitizeRelPath validates that p is a clean, valid UTF-8, fs.ValidPath-compliant relative path
// without backslashes, control characters, traversal segments, drive prefixes, or excessive length.
func sanitizeRelPath(p string) (string, error) {
	if p == "" || len(p) > maxPathLen || !utf8.ValidString(p) {
		return "", fmt.Errorf("%w: invalid path %q", ErrCorrupt, p)
	}
	for i := 0; i < len(p); i++ {
		c := p[i]
		if c < 0x20 || c == 0x7f || c == '\\' {
			return "", fmt.Errorf("%w: unsafe character in path %q", ErrCorrupt, p)
		}
	}
	if strings.HasPrefix(p, "/") || strings.HasSuffix(p, "/") {
		return "", fmt.Errorf("%w: invalid path %q", ErrCorrupt, p)
	}
	clean := path.Clean(p)
	if clean == "." || !fs.ValidPath(clean) {
		return "", fmt.Errorf("%w: path traversal or non-canonical path rejected: %q", ErrCorrupt, p)
	}
	// Reject Windows drive letters, alternate data streams (a:b), and reserved device names on all platforms
	if strings.ContainsRune(clean, ':') {
		return "", fmt.Errorf("%w: colon not permitted in archive path %q", ErrCorrupt, p)
	}
	if _, err := filepath.Localize(clean); err != nil {
		return "", fmt.Errorf("%w: non-localizable path %q: %v", ErrCorrupt, p, err)
	}
	return clean, nil
}

// validatePathSet rejects duplicate paths and file-vs-directory prefix collisions (e.g. "a" and "a/b").
func validatePathSet(paths []string) error {
	if len(paths) <= 1 {
		return nil
	}
	sorted := slices.Clone(paths)
	slices.Sort(sorted)
	for i := 1; i < len(sorted); i++ {
		prev, cur := sorted[i-1], sorted[i]
		if prev == cur {
			return fmt.Errorf("%w: duplicate archive path %q", ErrCorrupt, cur)
		}
		if len(cur) > len(prev) && cur[len(prev)] == '/' && strings.HasPrefix(cur, prev) {
			return fmt.Errorf("%w: conflicting file and directory path %q vs %q", ErrCorrupt, prev, cur)
		}
	}
	return nil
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

func saturatedLimit(maxMem int64) int64 {
	const extra = int64(maxIndexBytes + 4096)
	if maxMem > math.MaxInt64-extra {
		return math.MaxInt64
	}
	return maxMem + extra
}

// PackFiles compresses a slice of [File] entries into a content-aware multi-file archive written to w.
func PackFiles(w io.Writer, files []File, opts ...Option) error {
	data, err := packArchiveBytes(files, applyOptions(opts))
	if err != nil {
		return err
	}
	_, err = w.Write(data)
	return err
}

// UnpackFiles reads and verifies a multi-file archive from r and returns its restored [File] entries.
func UnpackFiles(r io.Reader, opts ...Option) ([]File, error) {
	cfg := applyOptions(opts)
	lim := saturatedLimit(cfg.maxMemory)
	lr := io.LimitReader(r, lim)
	data, err := io.ReadAll(lr)
	if err != nil {
		return nil, err
	}
	return unpackArchiveBytes(data, cfg)
}

// PackDir scans root (a single regular file or directory tree of regular files), groups files by
// content similarity, and writes a compressed archive to w. Symlinks inside directories are skipped
// so archives never follow untrusted links outside root.
func PackDir(w io.Writer, root string, opts ...Option) error {
	cfg := applyOptions(opts)
	files, err := loadDirFiles(root, cfg.workers, cfg.maxMemory)
	if err != nil {
		return err
	}
	data, err := packArchiveBytes(files, cfg)
	if err != nil {
		return err
	}
	_, err = w.Write(data)
	return err
}

// UnpackDir reads and verifies a multi-file archive from r and writes all files safely under destDir
// using kernel-confined [os.Root] operations so no path or symlink can escape destDir.
func UnpackDir(r io.Reader, destDir string, opts ...Option) error {
	cfg := applyOptions(opts)
	files, err := UnpackFiles(r, opts...)
	if err != nil {
		return err
	}
	return writeDirFiles(destDir, files, cfg.workers)
}

func loadDirFiles(root string, workers int, maxBytes int64) ([]File, error) {
	resolved, err := filepath.EvalSymlinks(root)
	if err == nil {
		root = resolved
	}
	info, err := os.Stat(root)
	if err != nil {
		return nil, err
	}
	if !info.IsDir() {
		if info.Size() > maxBytes || uint64(info.Size()) > math.MaxUint32 {
			return nil, ErrLimitExceeded
		}
		b, err := os.ReadFile(root)
		if err != nil {
			return nil, err
		}
		return []File{{Path: filepath.Base(root), Data: b, Mode: info.Mode().Perm()}}, nil
	}

	type pathItem struct {
		rel  string
		mode fs.FileMode
		size int64
	}
	var items []pathItem
	var totalSize int64
	err = filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.Type().IsRegular() {
			// Skip temporary .zz-tmp-* files if an archive is being created inside root
			if strings.HasPrefix(d.Name(), ".zz-tmp-") {
				return nil
			}
			rel, err := filepath.Rel(root, p)
			if err != nil {
				return err
			}
			fi, err := d.Info()
			if err != nil {
				return err
			}
			if uint64(fi.Size()) > math.MaxUint32 || fi.Size() > maxBytes-totalSize {
				return ErrLimitExceeded
			}
			totalSize += fi.Size()
			items = append(items, pathItem{rel: filepath.ToSlash(rel), mode: fi.Mode().Perm(), size: fi.Size()})
		}
		return nil
	})
	if err != nil {
		return nil, err
	}

	slices.SortFunc(items, func(a, b pathItem) int {
		ca, cb := fileCategoryOrder(a.rel), fileCategoryOrder(b.rel)
		if ca != cb {
			return cmp.Compare(ca, cb)
		}
		ea, eb := strings.ToLower(filepath.Ext(a.rel)), strings.ToLower(filepath.Ext(b.rel))
		if ea != eb {
			return cmp.Compare(ea, eb)
		}
		return cmp.Compare(a.rel, b.rel)
	})

	files := make([]File, len(items))
	nW := min(workers*2, max(1, len(items)))
	idxCh := make(chan int, len(items))
	for i := range items {
		idxCh <- i
	}
	close(idxCh)

	var readErr error
	var errOnce sync.Once
	var wg sync.WaitGroup
	wg.Add(nW)
	for range nW {
		go func() {
			defer wg.Done()
			for idx := range idxCh {
				full := filepath.Join(root, filepath.FromSlash(items[idx].rel))
				b, err := os.ReadFile(full)
				if err != nil {
					errOnce.Do(func() { readErr = err })
					return
				}
				files[idx] = File{Path: items[idx].rel, Data: b, Mode: items[idx].mode}
			}
		}()
	}
	wg.Wait()
	if readErr != nil {
		return nil, readErr
	}
	return files, nil
}

func writeDirFiles(destDir string, files []File, workers int) error {
	if err := os.MkdirAll(destDir, 0755); err != nil {
		return err
	}
	// Kernel-level symlink-confined root handle (fixes C6 race-free across all path depths!)
	root, err := os.OpenRoot(destDir)
	if err != nil {
		return err
	}
	defer root.Close()

	dirs := make(map[string]struct{}, len(files)/4+1)
	cleanPaths := make([]string, len(files))
	for i, f := range files {
		cp, err := sanitizeRelPath(f.Path)
		if err != nil {
			return err
		}
		cleanPaths[i] = cp
		d := filepath.Dir(filepath.FromSlash(cp))
		if d != "." {
			dirs[d] = struct{}{}
		}
	}
	if err := validatePathSet(cleanPaths); err != nil {
		return err
	}

	dirList := make([]string, 0, len(dirs))
	for d := range dirs {
		dirList = append(dirList, d)
	}
	slices.Sort(dirList)
	for _, d := range dirList {
		if fi, err := root.Lstat(d); err == nil && (fi.Mode()&os.ModeSymlink) != 0 {
			return fmt.Errorf("%w: refusing to traverse symlink directory %q", ErrCorrupt, d)
		}
		if err := root.MkdirAll(d, 0755); err != nil {
			return err
		}
	}

	ch := make(chan int, len(files))
	for i := range files {
		ch <- i
	}
	close(ch)

	var writeErr error
	var errOnce sync.Once
	var wg sync.WaitGroup
	nW := min(workers*2, max(1, len(files)))
	wg.Add(nW)
	for range nW {
		go func() {
			defer wg.Done()
			for i := range ch {
				relLocal := filepath.FromSlash(cleanPaths[i])
				if fi, err := root.Lstat(relLocal); err == nil && (fi.Mode()&os.ModeSymlink) != 0 {
					errOnce.Do(func() { writeErr = fmt.Errorf("%w: refusing to overwrite symlink %q", ErrCorrupt, relLocal) })
					return
				}
				perm := files[i].Mode.Perm()
				if perm == 0 {
					perm = 0644
				}
				if err := root.WriteFile(relLocal, files[i].Data, perm); err != nil {
					errOnce.Do(func() { writeErr = err })
					return
				}
			}
		}()
	}
	wg.Wait()
	return writeErr
}

func packArchiveBytes(files []File, cfg config) ([]byte, error) {
	if len(files) > maxFilesCount {
		return nil, fmt.Errorf("%w: too many files (%d > %d)", ErrLimitExceeded, len(files), maxFilesCount)
	}
	cleanRel := make([]string, len(files))
	var rawInputSum int64
	for i, f := range files {
		cp, err := sanitizeRelPath(f.Path)
		if err != nil {
			return nil, err
		}
		cleanRel[i] = cp
		if uint64(len(f.Data)) > math.MaxUint32 || int64(len(f.Data)) > cfg.maxMemory-rawInputSum {
			return nil, fmt.Errorf("%w: input exceeds memory or 4 GiB file limit", ErrLimitExceeded)
		}
		rawInputSum += int64(len(f.Data))
	}
	if err := validatePathSet(cleanRel); err != nil {
		return nil, err
	}

	type crackedItem struct {
		oz *deflate.OpenedZip
		ok bool
	}
	cracked := make([]crackedItem, len(files))
	if cfg.openZips {
		var usedExtra atomic.Int64
		maxExtra := cfg.maxMemory - rawInputSum
		var wg sync.WaitGroup
		ch := make(chan int, len(files))
		for i, f := range files {
			if len(f.Data) >= 128 && binary.LittleEndian.Uint32(f.Data[:4]) == 0x04034b50 {
				ch <- i
			}
		}
		close(ch)
		wCnt := min(cfg.workers, max(1, len(files)))
		wg.Add(wCnt)
		for range wCnt {
			go func() {
				defer wg.Done()
				for i := range ch {
					rem := maxExtra - usedExtra.Load()
					if rem <= int64(len(files[i].Data)) {
						continue
					}
					if oz, ok := deflate.TryOpenZip(files[i].Data, rem); ok {
						added := int64(len(oz.RawData)) + int64(len(oz.Skeleton)) + int64(len(oz.Notes)) - int64(len(files[i].Data))
						if usedExtra.Add(added) <= maxExtra {
							cracked[i] = crackedItem{oz: oz, ok: true}
						} else {
							usedExtra.Add(-added)
						}
					}
				}
			}()
		}
		wg.Wait()
	}

	type fileEntry struct {
		path      string
		mode      uint32
		isCracked bool
		streamOff uint64
		size      uint32
		crc       uint32
		exeSpans  []exe.CodeSpan
	}
	entries := make([]fileEntry, len(files))
	preFiltered := make([][]byte, len(files))
	{
		var fwg sync.WaitGroup
		fCh := make(chan int, len(files))
		for i := range files {
			fCh <- i
		}
		close(fCh)
		wCnt := min(cfg.workers, max(1, len(files)))
		fwg.Add(wCnt)
		for range wCnt {
			go func() {
				defer fwg.Done()
				for i := range fCh {
					entries[i].crc = checksum32(files[i].Data)
					perm := uint32(files[i].Mode.Perm())
					if perm == 0 {
						perm = 0644
					}
					entries[i].mode = perm
					if !cracked[i].ok && len(files[i].Data) >= 64 {
						m32 := binary.LittleEndian.Uint32(files[i].Data[:4])
						m16 := binary.LittleEndian.Uint16(files[i].Data[:2])
						if m32 == 0xFEEDFACF || m32 == 0xFEEDFACE || m32 == 0x464C457F || m16 == 0x5A4D {
							spans := exe.DetectSpans(files[i].Data)
							if len(spans) > 0 {
								cp := append([]byte(nil), files[i].Data...)
								exe.FilterForward(cp, spans)
								preFiltered[i] = cp
								entries[i].exeSpans = spans
							}
						}
					}
				}
			}()
		}
		fwg.Wait()
	}

	var totalVirtual int64
	for i, f := range files {
		if cracked[i].ok {
			oz := cracked[i].oz
			totalVirtual += int64(len(oz.RawData)) + int64(len(oz.Skeleton)) + int64(len(oz.Notes))
		} else {
			totalVirtual += int64(len(f.Data))
		}
	}
	if totalVirtual > cfg.maxMemory || totalVirtual > int64(math.MaxInt-1024) {
		return nil, fmt.Errorf("%w: expanded stream (%d bytes) exceeds maxMemory", ErrLimitExceeded, totalVirtual)
	}

	var textOrder, exeOrder, binOrder []int
	for i, f := range files {
		if cracked[i].ok {
			continue
		}
		if len(entries[i].exeSpans) > 0 {
			exeOrder = append(exeOrder, i)
		} else if isLikelyText(f.Data) {
			textOrder = append(textOrder, i)
		} else {
			binOrder = append(binOrder, i)
		}
	}

	var stream []byte
	var exeStreamStart, exeStreamEnd int
	var recipes []zipRecipe

	if len(files) == 1 && !cracked[0].ok && preFiltered[0] == nil {
		stream = files[0].Data
		entries[0].path = cleanRel[0]
		entries[0].isCracked = false
		entries[0].streamOff = 0
		entries[0].size = uint32(len(stream))
	} else {
		stream = make([]byte, 0, int(totalVirtual))
		appendEntry := func(i int) {
			data := files[i].Data
			if preFiltered[i] != nil {
				data = preFiltered[i]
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
			appendEntry(i)
		}

		for i := range files {
			if cracked[i].ok {
				oz := cracked[i].oz
				rawOff := uint64(len(stream))
				stream = append(stream, oz.RawData...)
				entries[i].path = cleanRel[i]
				entries[i].isCracked = true
				entries[i].streamOff = rawOff
				entries[i].size = oz.OrigSize
				recipes = append(recipes, zipRecipe{
					fileIdx:      uint32(i),
					origSize:     oz.OrigSize,
					rawStreamOff: rawOff,
					rawTotalSize: uint32(len(oz.RawData)),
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
				recIdx++
			}
		}
	}

	var live []byte
	var copies []copyExtent
	if len(files) == 1 && cfg.level == LevelFast {
		live = stream
	} else {
		live, copies = deduplicateStream(stream, cfg.workers)
	}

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
	var textSample []byte
	for off := 0; off < len(live); {
		end := min(len(live), off+blockSize)
		if off < exeLiveStart && end > exeLiveStart {
			end = exeLiveStart
		} else if off < exeLiveEnd && end > exeLiveEnd {
			end = exeLiveEnd
		}
		chunk := live[off:end]
		inPreExe := (off >= exeLiveStart && end <= exeLiveEnd && exeLiveEnd > exeLiveStart)
		txt := !inPreExe && isLikelyText(chunk)
		if cfg.level >= LevelDefault && txt && len(textSample) < 4*1024*1024 {
			take := min(len(chunk), 256*1024)
			textSample = append(textSample, chunk[:take]...)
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

	var sharedDict *text.WordDict
	var sharedDictBytes []byte
	if cfg.level >= LevelDefault && len(textSample) >= 1024 {
		sharedDict, sharedDictBytes = text.BuildWordDict(textSample)
	}

	var farIdx *lz.FarIndex
	if cfg.level >= LevelDefault {
		farIdx = lz.BuildFarIndex(live)
	}

	metas := make([]archBlockMeta, len(rawBlocks))
	jobCh := make(chan rawBlock, len(rawBlocks))
	for _, rb := range rawBlocks {
		jobCh <- rb
	}
	close(jobCh)

	effort := cfg.level
	var wg sync.WaitGroup
	nWorkers := min(cfg.workers, max(1, len(rawBlocks)))
	wg.Add(nWorkers)
	for range nWorkers {
		go func() {
			defer wg.Done()
			ws := acquireLaneWS()
			defer releaseLaneWS(ws)

			for rb := range jobCh {
				chunk := rb.data
				var bm archBlockMeta
				bm.rawLen = uint32(len(chunk))
				bm.crc = checksum32(chunk)

				if effort == LevelFast {
					work := chunk
					var spans []exe.CodeSpan
					var ds uint8
					if !rb.alreadyExeFilt && !rb.isText {
						spans = exe.DetectSpans(chunk)
						if len(spans) > 0 {
							ws.filtBuf = append(ws.filtBuf[:0], chunk...)
							exe.FilterForward(ws.filtBuf, spans)
							work = ws.filtBuf
						} else if d := delta.DetectStride(chunk); d != 0 {
							ws.filtBuf = delta.Encode(chunk, ws.filtBuf[:0], d)
							work = ws.filtBuf
							ds = d
						}
					}
					if shannonEntropy(work) <= 7.94 {
						comp := quick.Encode(work, &ws.quickWS)
						if len(comp) > 0 && len(comp) < len(chunk) {
							bm.lane = laneQuick
							bm.spans = spans
							bm.deltaStride = ds
							bm.payload = comp
							metas[rb.idx] = bm
							continue
						}
					}
					bm.lane = laneStored
					bm.payload = chunk
					metas[rb.idx] = bm
					continue
				}

				if !rb.alreadyExeFilt && !rb.isText {
					spans := exe.DetectSpans(chunk)
					if len(spans) > 0 {
						ws.filtBuf = append(ws.filtBuf[:0], chunk...)
						exe.FilterForward(ws.filtBuf, spans)
						comp := lz.Encode(ws.filtBuf, &ws.lzWS, effort)
						if len(comp) > 0 && len(comp) < len(chunk) {
							bm.lane = laneExe
							bm.spans = spans
							bm.payload = comp
							metas[rb.idx] = bm
							continue
						}
					}
				}

				if rb.isText && effort >= LevelDefault {
					work := chunk
					if sharedDict != nil {
						enc := sharedDict.Encode(chunk, nil)
						if len(enc) < len(chunk) {
							work = enc
							bm.usedDict = true
						}
					}
					bm.midLen = uint32(len(work))

					tryBWT := true
					tryStreamLZ := (effort >= LevelBest)
					if effort == LevelDefault && len(work) >= 96*1024 {
						mid := len(work) / 2
						tSlice := work[mid-32768 : mid+32768]
						tbwt := text.BWTEncode(tSlice, nil, &ws.bwtWS)
						trun := runs.Encode(tbwt[20:], &ws.runWS)
						tlz := lz.Encode(tSlice, &ws.lzWS, 1)
						if len(tlz)*100 < len(trun)*102 {
							tryBWT = false
							tryStreamLZ = true
						}
					}

					var bestPayload []byte
					var bestLane uint8
					var bestUsedDict, bestUsedLZP bool
					var bestLzpLen uint32

					if tryBWT && len(work) < (1<<24) {
						bwtIn := work
						usedL := false
						if lzpOut, ok := text.LZPEncode(work, 48, nil, &ws.lzpWS); ok {
							bwtIn = lzpOut
							usedL = true
						}
						bwtOut := text.BWTEncode(bwtIn, nil, &ws.bwtWS)
						runComp := runs.Encode(bwtOut[20:], &ws.runWS)
						payload := make([]byte, 20+len(runComp))
						copy(payload[:20], bwtOut[:20])
						copy(payload[20:], runComp)
						if len(payload) < len(chunk) {
							bestPayload = payload
							bestLane = laneTextBWT
							bestUsedDict = bm.usedDict
							bestUsedLZP = usedL
							bestLzpLen = uint32(len(bwtIn))
						}
					}

					if tryStreamLZ {
						lzComp := lz.EncodeWindow(live, rb.liveStart, rb.liveEnd, farIdx, &ws.lzWS, effort)
						if len(lzComp) > 0 && len(lzComp) < len(chunk) && (bestPayload == nil || len(lzComp) < len(bestPayload)) {
							bestPayload = lzComp
							bestLane = laneGenericLZ
							bestUsedDict = false
							bestUsedLZP = false
							bestLzpLen = 0
						}
					}

					if bestPayload != nil {
						bm.lane = bestLane
						bm.usedDict = bestUsedDict
						bm.usedLZP = bestUsedLZP
						bm.lzpLen = bestLzpLen
						bm.payload = bestPayload
						metas[rb.idx] = bm
						continue
					}
				}

				if !rb.alreadyExeFilt && !rb.isText {
					if ds := delta.DetectStride(chunk); ds != 0 {
						ws.filtBuf = delta.Encode(chunk, ws.filtBuf[:0], ds)
						lzComp := lz.Encode(ws.filtBuf, &ws.lzWS, effort)
						if len(lzComp) > 0 && len(lzComp) < len(chunk) {
							bm.lane = laneTextLZ
							bm.usedDict = false
							bm.deltaStride = ds
							bm.payload = lzComp
							metas[rb.idx] = bm
							continue
						}
					}
				}

				if shannonEntropy(chunk) > 7.94 {
					bm.lane = laneStored
					bm.usedDict = false
					bm.payload = chunk
					metas[rb.idx] = bm
					continue
				}

				lzComp := lz.EncodeWindow(live, rb.liveStart, rb.liveEnd, farIdx, &ws.lzWS, effort)
				if len(lzComp) > 0 && len(lzComp) < len(chunk) {
					bm.lane = laneGenericLZ
					bm.usedDict = false
					bm.payload = lzComp
				} else {
					bm.lane = laneStored
					bm.usedDict = false
					bm.payload = chunk
				}
				metas[rb.idx] = bm
			}
		}()
	}
	wg.Wait()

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
	putUvar(&idxBuf, uint64(len(stream)))
	putUvar(&idxBuf, uint64(len(live)))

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
			eFlags |= 1
		}
		if len(e.exeSpans) > 0 {
			eFlags |= 2
		}
		idxBuf.WriteByte(eFlags)
		putUvar(&idxBuf, e.streamOff)
		putUvar(&idxBuf, uint64(e.size))
		var crcBytes [4]byte
		binary.LittleEndian.PutUint32(crcBytes[:], e.crc)
		idxBuf.Write(crcBytes[:])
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
		if bm.deltaStride != 0 {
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
		if bm.deltaStride != 0 {
			idxBuf.WriteByte(bm.deltaStride)
		}
	}

	rawIndex := idxBuf.Bytes()
	if len(rawIndex) > maxIndexBytes {
		return nil, fmt.Errorf("%w: archive index (%d bytes) exceeds %d", ErrLimitExceeded, len(rawIndex), maxIndexBytes)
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
		lComp := lz.Encode(rawIndex, lws, 2)
		lz.ReleaseWorkspace(lws)
		if len(lComp) > 0 && len(lComp) < len(rawIndex) {
			idxStored = lComp
			idxFlag = 1
		}
	}
	idxCRC := checksum32(idxStored)

	var totalPayload int
	for _, bm := range metas {
		totalPayload += len(bm.payload)
	}

	out := make([]byte, 0, 19+len(idxStored)+totalPayload)
	out = append(out, archiveMagic...)
	out = append(out, idxFlag)
	var hdrNums [12]byte
	binary.LittleEndian.PutUint32(hdrNums[0:4], uint32(len(rawIndex)))
	binary.LittleEndian.PutUint32(hdrNums[4:8], uint32(len(idxStored)))
	binary.LittleEndian.PutUint32(hdrNums[8:12], idxCRC)
	out = append(out, hdrNums[:]...)
	out = append(out, idxStored...)
	for _, bm := range metas {
		out = append(out, bm.payload...)
	}
	return out, nil
}

func unpackArchiveBytes(archive []byte, cfg config) ([]File, error) {
	if len(archive) < 19 || string(archive[:6]) != archiveMagic {
		return nil, ErrCorrupt
	}
	idxFlag := archive[6]
	rawIdxLenU := binary.LittleEndian.Uint32(archive[7:11])
	compIdxLenU := binary.LittleEndian.Uint32(archive[11:15])
	wantIdxCRC := binary.LittleEndian.Uint32(archive[15:19])

	if rawIdxLenU > maxIndexBytes || compIdxLenU > maxIndexBytes || uint64(compIdxLenU) > uint64(len(archive)-19) {
		return nil, ErrCorrupt
	}
	rawIdxLen := int(rawIdxLenU)
	compIdxLen := int(compIdxLenU)
	idxSlice := archive[19 : 19+compIdxLen]
	if checksum32(idxSlice) != wantIdxCRC {
		return nil, ErrChecksum
	}
	payloadBase := 19 + compIdxLen

	var rawIndex []byte
	switch idxFlag {
	case 0:
		if compIdxLen != rawIdxLen {
			return nil, ErrCorrupt
		}
		rawIndex = idxSlice
	case 1:
		lws := lz.AcquireWorkspace()
		var ok bool
		rawIndex, ok = lz.Decode(idxSlice, rawIdxLen, nil, lws)
		lz.ReleaseWorkspace(lws)
		if !ok {
			return nil, ErrCorrupt
		}
	case 2:
		if rawIdxLen > quick.MaxBlock {
			return nil, ErrCorrupt
		}
		qws := quick.AcquireWorkspace()
		var ok bool
		rawIndex, ok = quick.Decode(idxSlice, rawIdxLen, nil, qws)
		quick.ReleaseWorkspace(qws)
		if !ok {
			return nil, ErrCorrupt
		}
	default:
		return nil, ErrCorrupt
	}

	maxMemU := uint64(cfg.maxMemory)
	ir := bytes.NewReader(rawIndex)
	streamLenU, ok1 := getUvar(ir)
	liveLenU, ok2 := getUvar(ir)
	dictLenU, ok3 := getUvar(ir)
	if !ok1 || !ok2 || !ok3 {
		return nil, ErrCorrupt
	}
	if streamLenU > maxMemU || streamLenU > uint64(math.MaxInt-1024) {
		return nil, ErrLimitExceeded
	}
	if liveLenU > streamLenU || dictLenU > 4<<20 || dictLenU > uint64(ir.Len()) {
		return nil, ErrCorrupt
	}
	streamLen := int(streamLenU)
	liveLen := int(liveLenU)

	var sharedDict *text.WordDict
	if dictLenU > 0 {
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
	if !ok || nCopiesU > uint64(ir.Len()/3+1) || nCopiesU > maxFilesCount*16 {
		return nil, ErrCorrupt
	}
	copies := make([]copyExtent, int(nCopiesU))
	for i := range copies {
		lb, ok1 := getUvar(ir)
		so, ok2 := getUvar(ir)
		ln, ok3 := getUvar(ir)
		if !ok1 || !ok2 || !ok3 || lb > uint64(liveLen) || so > streamLenU || ln > streamLenU || so+ln > streamLenU {
			return nil, ErrCorrupt
		}
		copies[i] = copyExtent{liveBefore: uint32(lb), srcOffset: so, length: uint32(ln)}
	}

	type fileEntry struct {
		path      string
		mode      fs.FileMode
		isCracked bool
		streamOff uint64
		size      uint32
		crc       uint32
		exeSpans  []exe.CodeSpan
	}
	nFilesU, ok := getUvar(ir)
	if !ok || nFilesU > maxFilesCount || nFilesU > uint64(ir.Len()/8+1) {
		return nil, ErrCorrupt
	}
	entries := make([]fileEntry, int(nFilesU))
	entryPaths := make([]string, int(nFilesU))
	var totalExtractedU uint64
	crackedCount := 0

	for i := range entries {
		pl, ok := getUvar(ir)
		if !ok || pl == 0 || pl > maxPathLen || pl > uint64(ir.Len()) {
			return nil, ErrCorrupt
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
		if !okM || errF != nil || !ok1 || !ok2 || errCRC != nil || (ef&^3) != 0 {
			return nil, ErrCorrupt
		}
		if sz > math.MaxUint32 || sz > maxMemU || totalExtractedU > maxMemU-sz {
			return nil, ErrLimitExceeded
		}
		totalExtractedU += sz

		isCracked := (ef & 1) != 0
		if isCracked {
			crackedCount++
		} else if so > streamLenU || sz > streamLenU-so {
			return nil, ErrCorrupt
		}

		var spans []exe.CodeSpan
		if (ef & 2) != 0 {
			if isCracked {
				return nil, ErrCorrupt
			}
			ns, okS := getUvar(ir)
			if !okS || ns == 0 || ns > exe.MaxSpans || ns > uint64(ir.Len()/3+1) {
				return nil, ErrCorrupt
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
		entries[i] = fileEntry{
			path:      cleanPath,
			mode:      fs.FileMode(modeU) & 0777,
			isCracked: isCracked,
			streamOff: so,
			size:      uint32(sz),
			crc:       binary.LittleEndian.Uint32(crcBytes[:]),
			exeSpans:  spans,
		}
	}
	if err := validatePathSet(entryPaths); err != nil {
		return nil, err
	}

	nRecU, ok := getUvar(ir)
	if !ok || nRecU != uint64(crackedCount) {
		return nil, ErrCorrupt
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
		mems := make([]deflate.MemberRecord, int(nmU))
		for k := range mems {
			co, okA := getUvar(ir)
			cs, okB := getUvar(ir)
			ro, okC := getUvar(ir)
			rs, okD := getUvar(ir)
			no, okE := getUvar(ir)
			ns, okF := getUvar(ir)
			if !okA || !okB || !okC || !okD || !okE || !okF ||
				co > osSz || cs > osSz-co || ro > rwSz || rs > rwSz-ro || no > ntSz || ns > ntSz-no {
				return nil, ErrCorrupt
			}
			mems[k] = deflate.MemberRecord{
				CompOffset: uint32(co), CompSize: uint32(cs),
				RawOffset: uint32(ro), RawSize: uint32(rs),
				NoteOffset: uint32(no), NoteSize: uint32(ns),
			}
		}
		recipes[i] = zipRecipe{
			fileIdx: uint32(fi), origSize: uint32(osSz),
			skelLiveOff: slOff, skelSize: uint32(slSz),
			notesLiveOff: ntOff, notesSize: uint32(ntSz),
			rawStreamOff: rwOff, rawTotalSize: uint32(rwSz),
			members: mems,
		}
	}

	nBlocksU, ok := getUvar(ir)
	if !ok || nBlocksU > uint64(ir.Len()/5+1) || nBlocksU > 1<<20 {
		return nil, ErrCorrupt
	}
	type decJob struct {
		idx     int
		meta    archBlockMeta
		liveOff int
	}
	jobs := make([]decJob, int(nBlocksU))
	pCursor := payloadBase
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
		if rl > maxBlockSize || ml > maxBlockSize*2 || ll > maxBlockSize*2 ||
			pl > uint64(len(archive)-pCursor) || rl > uint64(liveLen-liveCursor) {
			return nil, ErrCorrupt
		}
		var bm archBlockMeta
		bm.lane = flags & 0x0F
		bm.usedDict = (flags & (1 << 4)) != 0
		bm.usedLZP = (flags & (1 << 5)) != 0
		hasSpans := (flags & (1 << 6)) != 0
		hasDelta := (flags & (1 << 7)) != 0
		bm.rawLen = uint32(rl)
		bm.midLen = uint32(ml)
		bm.lzpLen = uint32(ll)
		bm.crc = binary.LittleEndian.Uint32(bcrc[:])
		if hasSpans {
			ns, okS := getUvar(ir)
			if !okS || ns == 0 || ns > exe.MaxSpans || ns > uint64(ir.Len()/3+1) {
				return nil, ErrCorrupt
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
			ds, errD := ir.ReadByte()
			if errD != nil || !delta.ValidStride(ds) {
				return nil, ErrCorrupt
			}
			bm.deltaStride = ds
		}
		pEnd := pCursor + int(pl)
		bm.payload = archive[pCursor:pEnd]
		pCursor = pEnd

		jobs[i] = decJob{idx: i, meta: bm, liveOff: liveCursor}
		liveCursor += int(bm.rawLen)
	}
	if ir.Len() != 0 || liveCursor != liveLen || pCursor != len(archive) {
		return nil, ErrCorrupt
	}

	live := make([]byte, liveLen)
	deferredPerBlock := make([][]lz.DeferredCopy, len(jobs))
	jobCh := make(chan decJob, len(jobs))
	for _, jb := range jobs {
		jobCh <- jb
	}
	close(jobCh)

	var decErr error
	var errOnce sync.Once
	var wg sync.WaitGroup
	nW := min(cfg.workers, max(1, len(jobs)))
	wg.Add(nW)
	for range nW {
		go func() {
			defer wg.Done()
			ws := acquireLaneWS()
			defer releaseLaneWS(ws)

			for jb := range jobCh {
				bm := jb.meta
				rawL := int(bm.rawLen)
				// Three-index cap prevents any block worker from touching neighboring block memory!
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
						dec, ok := quick.Decode(bm.payload, int(bm.midLen), nil, &ws.quickWS)
						if !ok {
							errOnce.Do(func() { decErr = ErrCorrupt })
							return
						}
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
						if bm.deltaStride != 0 && !delta.DecodeInPlace(dec, bm.deltaStride) {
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
					dec, def, ok := lz.DecodeWindow(bm.payload, jb.liveOff, rawL, target, &ws.lzWS)
					if !ok {
						errOnce.Do(func() { decErr = ErrCorrupt })
						return
					}
					copy(target, dec)
					deferredPerBlock[jb.idx] = def
					hasDef = len(def) > 0

				case laneTextLZ:
					midLen := rawL
					if bm.usedDict {
						midLen = int(bm.midLen)
						if midLen <= 0 || midLen > maxBlockSize*2 {
							errOnce.Do(func() { decErr = ErrCorrupt })
							return
						}
					}
					dec, ok := lz.Decode(bm.payload, midLen, nil, &ws.lzWS)
					if !ok {
						errOnce.Do(func() { decErr = ErrCorrupt })
						return
					}
					if bm.usedDict {
						if sharedDict == nil {
							errOnce.Do(func() { decErr = ErrCorrupt })
							return
						}
						rest, ok := sharedDict.Decode(dec, target[:0:rawL], rawL)
						if !ok || len(rest) != rawL {
							errOnce.Do(func() { decErr = ErrCorrupt })
							return
						}
						copy(target, rest)
					} else {
						if bm.deltaStride != 0 && !delta.DecodeInPlace(dec, bm.deltaStride) {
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
					decRuns, ok := runs.Decode(bm.payload[20:], bwtDataLen, nil, &ws.runWS)
					if !ok {
						errOnce.Do(func() { decErr = ErrCorrupt })
						return
					}
					fullBWT := make([]byte, 20+len(decRuns))
					copy(fullBWT[:20], bm.payload[:20])
					copy(fullBWT[20:], decRuns)
					afterBWT, ok := text.BWTDecode(fullBWT, nil, &ws.bwtWS)
					if !ok {
						errOnce.Do(func() { decErr = ErrCorrupt })
						return
					}
					work := afterBWT
					if bm.usedLZP {
						if bm.midLen == 0 || int(bm.midLen) > maxBlockSize*2 {
							errOnce.Do(func() { decErr = ErrCorrupt })
							return
						}
						var okL bool
						work, okL = text.LZPDecode(afterBWT, int(bm.midLen), nil, &ws.lzpWS)
						if !okL || len(work) != int(bm.midLen) {
							errOnce.Do(func() { decErr = ErrCorrupt })
							return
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
						copy(target, rest)
					} else {
						if len(work) != rawL {
							errOnce.Do(func() { decErr = ErrCorrupt })
							return
						}
						copy(target, work)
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
	if decErr != nil {
		return nil, decErr
	}

	for bIdx, defs := range deferredPerBlock {
		if len(defs) == 0 {
			continue
		}
		for _, c := range defs {
			if c.Src < 0 || c.Len < 0 || c.Src >= c.Dst || c.Dst > len(live)-c.Len {
				return nil, ErrCorrupt
			}
			dist := c.Dst - c.Src
			if dist >= c.Len {
				copy(live[c.Dst:c.Dst+c.Len], live[c.Src:c.Src+c.Len])
			} else {
				copied := copy(live[c.Dst:c.Dst+c.Len], live[c.Src:c.Dst])
				for copied < c.Len {
					copied += copy(live[c.Dst+copied:c.Dst+c.Len], live[c.Dst:c.Dst+copied])
				}
			}
		}
		jb := jobs[bIdx]
		target := live[jb.liveOff : jb.liveOff+int(jb.meta.rawLen)]
		if checksum32(target) != jb.meta.crc {
			return nil, ErrChecksum
		}
	}

	var stream []byte
	if len(copies) == 0 {
		if len(live) != streamLen {
			return nil, ErrCorrupt
		}
		stream = live
	} else {
		stream = make([]byte, 0, streamLen)
		livePos := 0
		for _, c := range copies {
			lb := int(c.liveBefore)
			cLen := int(c.length)
			if lb > len(live)-livePos || len(stream)+lb > streamLen {
				return nil, ErrCorrupt
			}
			stream = append(stream, live[livePos:livePos+lb]...)
			livePos += lb

			sOff := int(c.srcOffset)
			if sOff < 0 || cLen > len(stream)-sOff || len(stream)+cLen > streamLen {
				return nil, ErrCorrupt
			}
			stream = append(stream, stream[sOff:sOff+cLen]...)
		}
		remLive := len(live) - livePos
		if len(stream)+remLive != streamLen {
			return nil, ErrCorrupt
		}
		stream = append(stream, live[livePos:]...)
	}

	outFiles := make([]File, len(entries))
	{
		var fwg sync.WaitGroup
		fCh := make(chan int, len(entries))
		for i, e := range entries {
			if !e.isCracked {
				fCh <- i
			}
		}
		close(fCh)
		var fErr error
		var fOnce sync.Once
		wCnt := min(cfg.workers, max(1, len(entries)))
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
						cp := append([]byte(nil), stream[s:end]...)
						exe.FilterInverse(cp, e.exeSpans)
						data = cp[:len(cp):len(cp)]
					} else {
						// Three-index slice cap prevents caller append() from mutating adjacent files (fixes H4)!
						data = stream[s:end:end]
					}
					if checksum32(data) != e.crc {
						fOnce.Do(func() { fErr = ErrChecksum })
						return
					}
					outFiles[i] = File{Path: e.path, Data: data, Mode: e.mode}
				}
			}()
		}
		fwg.Wait()
		if fErr != nil {
			return nil, fErr
		}
	}

	if len(recipes) > 0 {
		recCh := make(chan zipRecipe, len(recipes))
		for _, rc := range recipes {
			recCh <- rc
		}
		close(recCh)

		var recErr error
		var recOnce sync.Once
		var rwg sync.WaitGroup
		rw := min(cfg.workers, len(recipes))
		rwg.Add(rw)
		for range rw {
			go func() {
				defer rwg.Done()
				for rc := range recCh {
					oz := &deflate.OpenedZip{
						Skeleton: stream[rc.skelLiveOff : rc.skelLiveOff+uint64(rc.skelSize)],
						Notes:    stream[rc.notesLiveOff : rc.notesLiveOff+uint64(rc.notesSize)],
						RawData:  stream[rc.rawStreamOff : rc.rawStreamOff+uint64(rc.rawTotalSize)],
						Members:  rc.members,
						OrigSize: rc.origSize,
					}
					e := entries[rc.fileIdx]
					zb, ok := deflate.ReconstructZip(oz)
					if !ok || checksum32(zb) != e.crc {
						recOnce.Do(func() { recErr = ErrChecksum })
						return
					}
					outFiles[rc.fileIdx] = File{Path: e.path, Data: zb[:len(zb):len(zb)], Mode: e.mode}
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

// Archive provides read-only access to an unpacked zz archive and implements
// [io/fs.FS], [io/fs.ReadFileFS], and [io/fs.StatFS] (including [io.ReadSeeker]
// and [io.ReaderAt] on opened files for full [net/http.FS] support).
type Archive struct {
	files    []File
	byPath   map[string]int
	dirItems map[string][]fs.DirEntry
}

// OpenArchive decompresses and verifies an archive in memory and indexes its directory tree
// for standard library [io/fs.FS] access (e.g., [io/fs.WalkDir], [net/http.FS], html/template).
func OpenArchive(data []byte, opts ...Option) (*Archive, error) {
	files, err := unpackArchiveBytes(data, applyOptions(opts))
	if err != nil {
		return nil, err
	}
	a := &Archive{
		files:    files,
		byPath:   make(map[string]int, len(files)),
		dirItems: make(map[string][]fs.DirEntry),
	}
	seenChild := make(map[string]map[string]bool)
	addDirChild := func(parent, childName string, entry fs.DirEntry) {
		m := seenChild[parent]
		if m == nil {
			m = make(map[string]bool)
			seenChild[parent] = m
		}
		if !m[childName] {
			m[childName] = true
			a.dirItems[parent] = append(a.dirItems[parent], entry)
		}
	}
	a.dirItems["."] = nil
	for i, f := range files {
		a.byPath[f.Path] = i
		cur := f.Path
		fi := &memFileInfo{name: path.Base(cur), size: int64(len(f.Data)), mode: f.Mode.Perm()}
		parent := path.Dir(cur)
		addDirChild(parent, fi.name, fs.FileInfoToDirEntry(fi))

		for parent != "." && parent != "/" {
			dirName := path.Base(parent)
			grand := path.Dir(parent)
			if _, exists := a.dirItems[parent]; !exists {
				a.dirItems[parent] = nil
			}
			di := &memFileInfo{name: dirName, mode: fs.ModeDir | 0755}
			addDirChild(grand, dirName, fs.FileInfoToDirEntry(di))
			parent = grand
		}
	}
	for dir := range a.dirItems {
		slices.SortFunc(a.dirItems[dir], func(x, y fs.DirEntry) int {
			return cmp.Compare(x.Name(), y.Name())
		})
	}
	return a, nil
}

// Files returns a copy of all [File] descriptors in the archive with capacity-capped slices.
func (a *Archive) Files() []File {
	out := make([]File, len(a.files))
	for i, f := range a.files {
		out[i] = File{
			Path: f.Path,
			Data: f.Data[:len(f.Data):len(f.Data)],
			Mode: f.Mode,
		}
	}
	return out
}

// Stat implements [io/fs.StatFS].
func (a *Archive) Stat(name string) (fs.FileInfo, error) {
	if !fs.ValidPath(name) {
		return nil, &fs.PathError{Op: "stat", Path: name, Err: fs.ErrInvalid}
	}
	if name == "." {
		return &memFileInfo{name: ".", mode: fs.ModeDir | 0755}, nil
	}
	if idx, ok := a.byPath[name]; ok {
		f := a.files[idx]
		return &memFileInfo{name: path.Base(name), size: int64(len(f.Data)), mode: f.Mode.Perm()}, nil
	}
	if _, ok := a.dirItems[name]; ok {
		return &memFileInfo{name: path.Base(name), mode: fs.ModeDir | 0755}, nil
	}
	return nil, &fs.PathError{Op: "stat", Path: name, Err: fs.ErrNotExist}
}

// ReadFile implements [io/fs.ReadFileFS].
func (a *Archive) ReadFile(name string) ([]byte, error) {
	if !fs.ValidPath(name) {
		return nil, &fs.PathError{Op: "read", Path: name, Err: fs.ErrInvalid}
	}
	if idx, ok := a.byPath[name]; ok {
		return append([]byte(nil), a.files[idx].Data...), nil
	}
	if _, ok := a.dirItems[name]; ok {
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
		info := &memFileInfo{name: path.Base(name), size: int64(len(f.Data)), mode: f.Mode.Perm()}
		return &memFile{Reader: bytes.NewReader(f.Data), info: info}, nil
	}
	if entries, ok := a.dirItems[name]; ok {
		dName := path.Base(name)
		if name == "." {
			dName = "."
		}
		info := &memFileInfo{name: dName, mode: fs.ModeDir | 0755}
		return &memDir{entries: entries, info: info}, nil
	}
	return nil, &fs.PathError{Op: "open", Path: name, Err: fs.ErrNotExist}
}

type memFileInfo struct {
	name string
	size int64
	mode fs.FileMode
}

func (m *memFileInfo) Name() string       { return m.name }
func (m *memFileInfo) Size() int64        { return m.size }
func (m *memFileInfo) Mode() fs.FileMode  { return m.mode }
func (m *memFileInfo) ModTime() time.Time { return time.Time{} }
func (m *memFileInfo) IsDir() bool        { return m.mode.IsDir() }
func (m *memFileInfo) Sys() any           { return nil }

// memFile embeds *bytes.Reader so it satisfies fs.File, io.ReadSeeker, and io.ReaderAt (fixes H5 for net/http.FS).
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
	if n <= 0 || d.pos+n > len(d.entries) {
		out := slices.Clone(d.entries[d.pos:])
		d.pos = len(d.entries)
		return out, nil
	}
	out := slices.Clone(d.entries[d.pos : d.pos+n])
	d.pos += n
	return out, nil
}
