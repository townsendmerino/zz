// Segmented 64-bit multi-file archiving (ZARC\x00\x02 archFlagSegmented):
//   - Bounded 64 MiB solid multi-file segments preserving global content-similarity grouping
//   - 64 MiB-batched multi-core streaming for arbitrarily large (> 4 GiB) single files
//   - 0-byte whole-file duplicate sharing (SHA-256 + CRC-32C + 64-bit size)
//   - O(1) header-only ListArchive, bounded-RAM VerifyArchive, and seek-accelerated path filtering
package zz

import (
	"bufio"
	"bytes"
	"cmp"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"hash"
	"hash/crc32"
	"io"
	"io/fs"
	"math"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/townsendmerino/zz/internal/lz"
	"github.com/townsendmerino/zz/internal/quick"
)

const (
	archFlagSegmented uint64 = 1 << 0

	entryFlagClone byte = 1 << 4
	segEntryFlags  byte = entryFlagModTime | entryFlagDir | entryFlagClone

	segKindSolid  uint8 = 1
	segKindStream uint8 = 2

	defaultSolidSegmentBytes = 64 << 20
	defaultStreamChunkBytes  = 64 << 20
	defaultSingleSolidMax    = 256 << 20
	maxFilesPerSolidSegment  = 16384
	segScanScratchSize       = 128 << 10
	maxDiskIOWorkers         = 8
)

var segScanBufPool = sync.Pool{
	New: func() any { return new([segScanScratchSize]byte) },
}

const (
	segClassText uint8 = iota
	segClassExe
	segClassBin
	segClassZip
)

type segDupKey struct {
	size   uint64
	crc    uint32
	sha256 [32]byte
}

type segPlanEntry struct {
	path     string
	mode     fs.FileMode
	modTime  time.Time
	isDir    bool
	isClone  bool
	size     uint64
	crc      uint32
	sha256   [32]byte
	class    uint8
	canonIdx int
	segIdx   int
	segOrd   int
}

type segPlanSegment struct {
	kind      uint8
	rawBytes  uint64
	entryIdxs []int
}

func peekArchFlags(rawIndex []byte) uint64 {
	v, n := binary.Uvarint(rawIndex)
	if n <= 0 {
		return math.MaxUint64
	}
	return v
}

func matchesArchiveFilter(p string, filters []string) bool {
	if len(filters) == 0 {
		return true
	}
	for _, flt := range filters {
		norm := strings.Trim(strings.ReplaceAll(flt, "\\", "/"), "/")
		if strings.TrimSpace(norm) == "" {
			continue
		}
		clean := path.Clean(norm)
		if clean == "." || p == clean || strings.HasPrefix(p, clean+"/") {
			return true
		}
	}
	return false
}

func segmentedBudgets(cfg config) (segTarget uint64, streamChunkBytes int, err error) {
	if cfg.maxMemory < 8192 {
		return 0, 0, ErrLimitExceeded
	}
	if cfg.maxMemory >= 4*int64(minBlockSize) {
		// Preserve exact existing 512 KiB..16 MiB thresholds for budgets <= 64 MiB while scaling
		// stream chunks up to 64 MiB (32 x 2 MiB blocks) on larger budgets for full multi-core saturation.
		safeQuarter := int64(min(uint64(cfg.maxMemory/4), maxSafeAllocUint64()/4))
		st := min(int64(defaultSolidSegmentBytes), safeQuarter)
		sc := int(min(int64(defaultStreamChunkBytes), safeQuarter))
		return uint64(st), sc, nil
	}
	// For tiny custom memory caps (8 KiB .. <256 KiB), size chunks strictly below maxMemory/2
	// so compressed_chunk + raw_chunk always fits within the reader's WithMaxMemory cap.
	sc := max(2048, (cfg.maxMemory-2048)/3)
	return uint64(sc), int(sc), nil
}

func packSolidSegmentBounded(segBuf *bytes.Buffer, segFiles []File, segRawBytes uint64, availBeforeSeg int64, cfg config, ownSegFiles bool, ps *packScratch) error {
	maxChunkCap := min(uint64(cfg.maxMemory), maxSafeAllocUint64())
	fitsBudget := func(avail int64) bool {
		sLen := segBuf.Len()
		if sLen <= 0 || uint64(sLen) >= maxChunkCap || int64(sLen) >= avail {
			return false
		}
		return archiveFitsUnpackMemory(segBuf.Bytes(), avail-int64(sLen))
	}

	if !cfg.openZips {
		segBuf.Reset()
		if err := packArchiveToWriterWithScratch(segBuf, segFiles, cfg, ownSegFiles, ps); err != nil {
			if errors.Is(err, errNeedsSegmented) {
				return ErrLimitExceeded
			}
			return err
		}
		if fitsBudget(cfg.maxMemory) {
			return nil
		}
		return ErrLimitExceeded
	}

	targetAvail := cfg.maxMemory
	if availBeforeSeg > 0 && availBeforeSeg < targetAvail {
		targetAvail = availBeforeSeg
	}

	if targetAvail >= int64(segRawBytes)+4096 {
		segBuf.Reset()
		segCfg := cfg
		if targetAvail < cfg.maxMemory {
			capGuess := targetAvail - int64(segRawBytes)
			if segCfg.zipBudgetCap <= 0 || capGuess < segCfg.zipBudgetCap {
				segCfg.zipBudgetCap = capGuess
			}
		}
		if err := packArchiveToWriter(segBuf, segFiles, segCfg, false); err == nil && fitsBudget(targetAvail) {
			return nil
		}

		room := targetAvail - 2*int64(segRawBytes) - (64 << 10)
		for _, tryCap := range []int64{room, room / 2} {
			if tryCap <= 0 {
				continue
			}
			segBuf.Reset()
			tryCfg := cfg
			tryCfg.zipBudgetCap = tryCap
			if pErr := packArchiveToWriter(segBuf, segFiles, tryCfg, false); pErr == nil && fitsBudget(targetAvail) {
				return nil
			}
		}
	}

	segBuf.Reset()
	closedCfg := cfg
	closedCfg.openZips = false
	closedCfg.zipBudgetCap = 0
	if pErr := packArchiveToWriterWithScratch(segBuf, segFiles, closedCfg, ownSegFiles, ps); pErr != nil {
		if errors.Is(pErr, errNeedsSegmented) {
			return ErrLimitExceeded
		}
		return pErr
	}
	if fitsBudget(targetAvail) || fitsBudget(cfg.maxMemory) {
		return nil
	}
	return ErrLimitExceeded
}

func packFilesSegmented(w io.Writer, files []File, cfg config) error {
	if len(files) > maxFilesCount {
		return fmt.Errorf("%w: too many files (%d > %d)", ErrLimitExceeded, len(files), maxFilesCount)
	}
	segTarget, streamChunkBytes, err := segmentedBudgets(cfg)
	if err != nil {
		return err
	}
	entries := make([]segPlanEntry, len(files))
	sizeCount := make(map[uint64]uint32, len(files))
	for i := range files {
		if !files[i].Mode.IsDir() && len(files[i].Data) > 0 {
			sizeCount[uint64(len(files[i].Data))]++
		}
	}
	var totalAllBytes uint64
	for i := range files {
		cp, sErr := sanitizeCallerRelPath(files[i].Path)
		if sErr != nil {
			return sErr
		}
		if files[i].Mode.IsDir() {
			if len(files[i].Data) != 0 {
				return fmt.Errorf("%w: directory entry %q cannot carry file data", ErrCorrupt, cp)
			}
			entries[i] = segPlanEntry{
				path:    cp,
				mode:    files[i].Mode,
				modTime: files[i].ModTime.UTC().Truncate(time.Second),
				isDir:   true,
				crc:     checksum32(nil),
			}
		} else {
			data := files[i].Data
			sz := uint64(len(data))
			totalAllBytes = satAddU64(totalAllBytes, sz)
			var digest [32]byte
			if sz > 0 && sizeCount[sz] > 1 {
				digest = sha256.Sum256(data)
			}
			entries[i] = segPlanEntry{
				path:    cp,
				mode:    files[i].Mode,
				modTime: files[i].ModTime.UTC().Truncate(time.Second),
				size:    sz,
				crc:     checksum32(data),
				sha256:  digest,
				class:   classifyFileHead(data[:min(len(data), 4096)], sz, segTarget, cfg.openZips),
			}
		}
	}
	sizeCount = nil

	cleanRel := make([]string, len(entries))
	isDirFlags := make([]bool, len(entries))
	for i := range entries {
		cleanRel[i] = entries[i].path
		isDirFlags[i] = entries[i].isDir
	}
	if err := validateEntryPaths(cleanRel, isDirFlags); err != nil {
		return err
	}
	cleanRel = nil
	isDirFlags = nil

	seenByDigest := make(map[segDupKey]int, len(entries)/2+8)
	var textUnique, exeUnique, binUnique, zipUnique, largeUnique []int
	for i := range entries {
		e := &entries[i]
		if e.isDir || e.size == 0 {
			continue
		}
		dk := segDupKey{size: e.size, crc: e.crc, sha256: e.sha256}
		if canon, ok := seenByDigest[dk]; ok {
			e.isClone = true
			e.canonIdx = canon
			continue
		}
		seenByDigest[dk] = i
		if e.size > segTarget {
			largeUnique = append(largeUnique, i)
			continue
		}
		switch e.class {
		case segClassText:
			textUnique = append(textUnique, i)
		case segClassExe:
			exeUnique = append(exeUnique, i)
		case segClassZip:
			zipUnique = append(zipUnique, i)
		default:
			binUnique = append(binUnique, i)
		}
	}
	seenByDigest = nil

	sortSegmentedSmallFiles(entries, textUnique, exeUnique, binUnique, zipUnique)
	orderedSmall := make([]int, 0, len(textUnique)+len(exeUnique)+len(binUnique)+len(zipUnique))
	orderedSmall = append(orderedSmall, textUnique...)
	orderedSmall = append(orderedSmall, exeUnique...)
	orderedSmall = append(orderedSmall, binUnique...)
	orderedSmall = append(orderedSmall, zipUnique...)

	var segments []segPlanSegment
	for pos := 0; pos < len(orderedSmall); {
		segIdx := len(segments)
		var segBytes uint64
		start := pos
		for pos < len(orderedSmall) && (pos-start) < maxFilesPerSolidSegment {
			sz := entries[orderedSmall[pos]].size
			if pos > start && segBytes+sz > segTarget {
				break
			}
			entries[orderedSmall[pos]].segIdx = segIdx
			entries[orderedSmall[pos]].segOrd = pos - start
			segBytes += sz
			pos++
		}
		segments = append(segments, segPlanSegment{
			kind:      segKindSolid,
			rawBytes:  segBytes,
			entryIdxs: orderedSmall[start:pos],
		})
	}
	for _, eIdx := range largeUnique {
		segIdx := len(segments)
		entries[eIdx].segIdx = segIdx
		entries[eIdx].segOrd = 0
		segments = append(segments, segPlanSegment{
			kind:      segKindStream,
			rawBytes:  entries[eIdx].size,
			entryIdxs: []int{eIdx},
		})
	}

	bw := bufio.NewWriterSize(w, 256<<10)
	if err := writeSegmentedFrontIndex(bw, entries, segments, cfg); err != nil {
		return err
	}

	var compChunkBuf bytes.Buffer
	var segBuf bytes.Buffer
	var ps packScratch
	maxChunkCap := min(uint64(cfg.maxMemory), maxSafeAllocUint64())
	trackRetained := totalAllBytes <= uint64(cfg.maxMemory)
	var retainedBeforeSeg uint64

	for sIdx := range segments {
		if err := cfg.ctxErr(); err != nil {
			return err
		}
		seg := &segments[sIdx]
		availBeforeSeg := cfg.maxMemory
		if trackRetained {
			availBeforeSeg = cfg.maxMemory - int64(retainedBeforeSeg)
		}
		if seg.kind == segKindSolid {
			segFiles := make([]File, len(seg.entryIdxs))
			for ord, eIdx := range seg.entryIdxs {
				e := &entries[eIdx]
				orig := &files[eIdx]
				segFiles[ord] = File{
					Path:    e.path,
					Data:    orig.Data,
					Mode:    e.mode,
					ModTime: e.modTime,
				}
			}
			if err := packSolidSegmentBounded(&segBuf, segFiles, seg.rawBytes, availBeforeSeg, cfg, false, &ps); err != nil {
				return err
			}
			if err := writeUvarToWriter(bw, uint64(segBuf.Len())); err != nil {
				return err
			}
			if _, err := bw.Write(segBuf.Bytes()); err != nil {
				return err
			}
		} else {
			eIdx := seg.entryIdxs[0]
			e := &entries[eIdx]
			data := files[eIdx].Data
			bSize := min(cfg.effectiveBlockSize(), max(minBlockSize, streamChunkBytes))
			for off := 0; off < len(data); off += streamChunkBytes {
				if err := cfg.ctxErr(); err != nil {
					return err
				}
				chunk := data[off:min(len(data), off+streamChunkBytes)]
				compChunkBuf.Reset()
				if err := CompressTo(&compChunkBuf, chunk,
					WithLevel(cfg.level),
					WithFastEffort(cfg.fastEffort),
					WithStaticANS(cfg.staticANS),
					WithWorkers(cfg.workers),
					WithBlockSize(bSize),
					WithContext(cfg.ctx),
				); err != nil {
					return err
				}
				if compChunkBuf.Len() == 0 {
					return ErrCorrupt
				}
				if uint64(compChunkBuf.Len()) >= maxChunkCap || int64(compChunkBuf.Len())+int64(len(chunk)) > cfg.maxMemory {
					return ErrLimitExceeded
				}
				if err := writeUvarToWriter(bw, uint64(compChunkBuf.Len())); err != nil {
					return err
				}
				if _, err := bw.Write(compChunkBuf.Bytes()); err != nil {
					return err
				}
			}
			if err := writeUvarToWriter(bw, 0); err != nil {
				return err
			}
			_ = e
		}
		retainedBeforeSeg = satAddU64(retainedBeforeSeg, seg.rawBytes)
	}
	return bw.Flush()
}

func singleSolidCutoff(cfg config) int64 {
	div := int64(3)
	if cfg.openZips {
		div = 4
	}
	return min(int64(defaultSingleSolidMax), cfg.maxMemory/div)
}

func packDirAuto(w io.Writer, root string, cfg config) error {
	origBase := filepath.Base(filepath.Clean(root))
	resolved, err := filepath.EvalSymlinks(root)
	if err == nil {
		root = resolved
	}
	info, err := os.Lstat(root)
	if err != nil {
		return err
	}
	cutoff := singleSolidCutoff(cfg)
	safeMax := maxSafeAllocUint64()

	if !info.IsDir() {
		if !info.Mode().IsRegular() {
			return fmt.Errorf("%w: non-regular file %q", fs.ErrInvalid, root)
		}
		if info.Size() < 0 {
			return fmt.Errorf("%w: negative file size for %q", ErrCorrupt, root)
		}
		if origBase == "." || origBase == string(filepath.Separator) || origBase == "" {
			origBase = filepath.Base(root)
		}
		if info.Size() <= cutoff && uint64(info.Size()) <= safeMax {
			files, err := loadDirFiles(root, &cfg)
			if err != nil {
				return err
			}
			if len(files) == 1 {
				files[0].Path = origBase
			}
			pErr := packArchiveToWriter(w, files, cfg, false)
			if !errors.Is(pErr, errNeedsSegmented) {
				return pErr
			}
		}
		return packSingleLargeFileSegmented(w, root, origBase, info, cfg)
	}

	osRoot, err := os.OpenRoot(root)
	if err != nil {
		return err
	}
	defer osRoot.Close()

	type walkItem struct {
		rel     string
		mode    fs.FileMode
		modTime time.Time
		size    int64
	}
	var fileItems []walkItem
	var dirEntries []File
	var walkTotal uint64
	var maxSingle int64

	err = fs.WalkDir(osRoot.FS(), ".", func(p string, d fs.DirEntry, wErr error) error {
		if wErr != nil {
			return wErr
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
			if fi.Size() < 0 {
				return fmt.Errorf("%w: negative file size on %q", ErrCorrupt, p)
			}
			walkTotal = satAddU64(walkTotal, uint64(fi.Size()))
			if fi.Size() > maxSingle {
				maxSingle = fi.Size()
			}
			fileItems = append(fileItems, walkItem{
				rel:     p,
				mode:    scannedDiskMode(fi.Mode(), false),
				modTime: fi.ModTime().UTC().Truncate(time.Second),
				size:    fi.Size(),
			})
		}
		return nil
	})
	if err != nil {
		return err
	}

	slices.SortFunc(fileItems, func(a, b walkItem) int {
		return cmp.Compare(a.rel, b.rel)
	})
	slices.SortFunc(dirEntries, func(a, b File) int {
		return cmp.Compare(a.Path, b.Path)
	})

	if walkTotal <= uint64(cutoff) && maxSingle <= cutoff && walkTotal <= safeMax {
		files := make([]File, len(fileItems), len(fileItems)+len(dirEntries))
		if len(fileItems) > 0 {
			var budget atomic.Int64
			budget.Store(cfg.maxMemory)
			var nextBatch atomic.Int64
			const readBatch = 32
			var readErr error
			var errOnce sync.Once
			nW := min(min(cfg.workers, maxDiskIOWorkers), len(fileItems))
			var wg sync.WaitGroup
			wg.Add(nW)
			for range nW {
				go func() {
					defer wg.Done()
					cur := rootDirCursor{top: osRoot}
					defer cur.close()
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
							f, oErr := parRoot.Open(baseName)
							if oErr != nil {
								errOnce.Do(func() { readErr = oErr })
								return
							}
							b, fi, rErr := readRegularCapped(f, &budget, safeMax)
							_ = f.Close()
							if rErr != nil {
								errOnce.Do(func() { readErr = rErr })
								return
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
				return readErr
			}
		}
		files = append(files, dirEntries...)
		pErr := packArchiveToWriter(w, files, cfg, false)
		if !errors.Is(pErr, errNeedsSegmented) {
			return pErr
		}
		files = nil
	}

	entries := make([]segPlanEntry, 0, len(fileItems)+len(dirEntries))
	for _, it := range fileItems {
		cp, err := sanitizeCallerRelPath(it.rel)
		if err != nil {
			return err
		}
		entries = append(entries, segPlanEntry{
			path:    cp,
			mode:    it.mode,
			modTime: it.modTime,
			size:    uint64(it.size),
		})
	}
	fileCount := len(entries)
	for _, de := range dirEntries {
		cp, err := sanitizeCallerRelPath(de.Path)
		if err != nil {
			return err
		}
		entries = append(entries, segPlanEntry{
			path:    cp,
			mode:    de.Mode,
			modTime: de.ModTime,
			isDir:   true,
			crc:     checksum32(nil),
		})
	}

	cleanRel := make([]string, len(entries))
	isDirFlags := make([]bool, len(entries))
	for i := range entries {
		cleanRel[i] = entries[i].path
		isDirFlags[i] = entries[i].isDir
	}
	if err := validateEntryPaths(cleanRel, isDirFlags); err != nil {
		return err
	}
	cleanRel = nil
	isDirFlags = nil

	segTarget, streamChunkBytes, err := segmentedBudgets(cfg)
	if err != nil {
		return err
	}

	// Step 1: Stream-hash all regular files in parallel via pooled 128 KiB buffers (0 retained file bytes).
	// Only compute SHA-256 for files whose byte size appears more than once in the tree; unique-sized files
	// cannot match any other entry's segDupKey{size, crc, sha256}, while CRC-32C + full byte-count verification
	// still runs on every file.
	if fileCount > 0 {
		sizeCount := make(map[uint64]uint32, fileCount)
		for i := range fileCount {
			if sz := entries[i].size; sz > 0 {
				sizeCount[sz]++
			}
		}
		var nextBatch atomic.Int64
		const scanBatch = 32
		var scanErr error
		var errOnce sync.Once
		nW := min(min(cfg.workers, maxDiskIOWorkers), fileCount)
		var wg sync.WaitGroup
		wg.Add(nW)
		for range nW {
			go func() {
				defer wg.Done()
				scratch := segScanBufPool.Get().(*[segScanScratchSize]byte)
				defer segScanBufPool.Put(scratch)
				cur := rootDirCursor{top: osRoot}
				defer cur.close()

				for {
					end := int(nextBatch.Add(scanBatch))
					start := end - scanBatch
					if start >= fileCount {
						return
					}
					if end > fileCount {
						end = fileCount
					}
					for idx := start; idx < end; idx++ {
						if err := cfg.ctxErr(); err != nil {
							errOnce.Do(func() { scanErr = err })
							return
						}
						e := &entries[idx]
						if e.size == 0 {
							e.crc = checksum32(nil)
							continue
						}
						parRoot, baseName, sErr := cur.split(filepath.FromSlash(e.path))
						if sErr != nil {
							errOnce.Do(func() { scanErr = sErr })
							return
						}
						f, oErr := parRoot.Open(baseName)
						if oErr != nil {
							errOnce.Do(func() { scanErr = oErr })
							return
						}
						if fi, stErr := f.Stat(); stErr != nil || !fi.Mode().IsRegular() {
							_ = f.Close()
							errOnce.Do(func() {
								if stErr != nil {
									scanErr = stErr
								} else {
									scanErr = fmt.Errorf("%w: non-regular file %q", fs.ErrInvalid, e.path)
								}
							})
							return
						}
						needSHA := sizeCount[e.size] > 1
						var h256 hash.Hash
						if needSHA {
							h256 = sha256.New()
						}
						var crc uint32
						var readN uint64
						headWant := int(min(e.size, uint64(len(scratch))))
						nHead, hErr := io.ReadFull(f, scratch[:headWant])
						if hErr != nil {
							_ = f.Close()
							errOnce.Do(func() {
								if errors.Is(hErr, io.EOF) || errors.Is(hErr, io.ErrUnexpectedEOF) {
									scanErr = fmt.Errorf("zz: concurrent file size change while scanning %q", e.path)
								} else {
									scanErr = hErr
								}
							})
							return
						}
						headSlice := scratch[:nHead]
						e.class = classifyFileHead(headSlice, e.size, segTarget, cfg.openZips)
						readN += uint64(nHead)
						if needSHA {
							_, _ = h256.Write(headSlice)
						}
						crc = crc32.Update(crc, crcTable, headSlice)

						for {
							if err := cfg.ctxErr(); err != nil {
								_ = f.Close()
								errOnce.Do(func() { scanErr = err })
								return
							}
							n, rErr := f.Read(scratch[:])
							if n > 0 {
								chunk := scratch[:n]
								readN += uint64(n)
								if readN > e.size {
									_ = f.Close()
									errOnce.Do(func() {
										scanErr = fmt.Errorf("zz: concurrent file size change while scanning %q", e.path)
									})
									return
								}
								if needSHA {
									_, _ = h256.Write(chunk)
								}
								crc = crc32.Update(crc, crcTable, chunk)
							}
							if rErr == io.EOF {
								break
							}
							if rErr != nil {
								_ = f.Close()
								errOnce.Do(func() { scanErr = rErr })
								return
							}
						}
						_ = f.Close()
						if readN != e.size {
							errOnce.Do(func() {
								scanErr = fmt.Errorf("zz: concurrent file size change while scanning %q", e.path)
							})
							return
						}
						e.crc = crc
						if needSHA {
							copy(e.sha256[:], h256.Sum(nil))
						}
					}
				}
			}()
		}
		wg.Wait()
		sizeCount = nil
		if scanErr != nil {
			return scanErr
		}
	}

	// Step 2: Deduplicate identical files across the entire tree and group unique files into solid/stream segments.
	seenByDigest := make(map[segDupKey]int, fileCount/2+8)
	var textUnique, exeUnique, binUnique, zipUnique, largeUnique []int
	for i := range fileCount {
		e := &entries[i]
		if e.size == 0 {
			continue
		}
		dk := segDupKey{size: e.size, crc: e.crc, sha256: e.sha256}
		if canon, ok := seenByDigest[dk]; ok {
			e.isClone = true
			e.canonIdx = canon
			continue
		}
		seenByDigest[dk] = i
		if e.size > segTarget {
			largeUnique = append(largeUnique, i)
			continue
		}
		switch e.class {
		case segClassText:
			textUnique = append(textUnique, i)
		case segClassExe:
			exeUnique = append(exeUnique, i)
		case segClassZip:
			zipUnique = append(zipUnique, i)
		default:
			binUnique = append(binUnique, i)
		}
	}
	seenByDigest = nil

	sortSegmentedSmallFiles(entries, textUnique, exeUnique, binUnique, zipUnique)

	orderedSmall := make([]int, 0, len(textUnique)+len(exeUnique)+len(binUnique)+len(zipUnique))
	orderedSmall = append(orderedSmall, textUnique...)
	orderedSmall = append(orderedSmall, exeUnique...)
	orderedSmall = append(orderedSmall, binUnique...)
	orderedSmall = append(orderedSmall, zipUnique...)
	textUnique, exeUnique, binUnique, zipUnique = nil, nil, nil, nil

	var segments []segPlanSegment
	for pos := 0; pos < len(orderedSmall); {
		segIdx := len(segments)
		var segBytes uint64
		start := pos
		for pos < len(orderedSmall) && (pos-start) < maxFilesPerSolidSegment {
			sz := entries[orderedSmall[pos]].size
			if pos > start && segBytes+sz > segTarget {
				break
			}
			entries[orderedSmall[pos]].segIdx = segIdx
			entries[orderedSmall[pos]].segOrd = pos - start
			segBytes += sz
			pos++
		}
		segments = append(segments, segPlanSegment{
			kind:      segKindSolid,
			rawBytes:  segBytes,
			entryIdxs: orderedSmall[start:pos],
		})
	}
	for _, eIdx := range largeUnique {
		segIdx := len(segments)
		entries[eIdx].segIdx = segIdx
		entries[eIdx].segOrd = 0
		segments = append(segments, segPlanSegment{
			kind:      segKindStream,
			rawBytes:  entries[eIdx].size,
			entryIdxs: []int{eIdx},
		})
	}

	bw := bufio.NewWriterSize(w, 256<<10)
	if err := writeSegmentedFrontIndex(bw, entries, segments, cfg); err != nil {
		return err
	}

	// Step 3: Stream each segment in bounded RAM directly to bw, reusing segment scratch buffers across iterations.
	var ps packScratch
	slabUsers := 0
	for sIdx := range segments {
		seg := &segments[sIdx]
		if seg.kind == segKindSolid {
			slabUsers++
			if int(seg.rawBytes) > ps.slabCapHint {
				ps.slabCapHint = int(seg.rawBytes)
			}
			if len(seg.entryIdxs) > 1 && int(seg.rawBytes) > ps.streamCapHint {
				ps.streamCapHint = int(seg.rawBytes)
			}
		} else {
			slabUsers++
			if streamChunkBytes > ps.slabCapHint {
				ps.slabCapHint = streamChunkBytes
			}
		}
	}
	if slabUsers < 2 {
		ps.slabCapHint = 0
	}
	var compChunkBuf bytes.Buffer
	var segBuf bytes.Buffer
	trackRetained := walkTotal <= uint64(cfg.maxMemory)
	var retainedBeforeSeg uint64

	for sIdx := range segments {
		if err := cfg.ctxErr(); err != nil {
			return err
		}
		seg := &segments[sIdx]
		availBeforeSeg := cfg.maxMemory
		if trackRetained {
			availBeforeSeg = cfg.maxMemory - int64(retainedBeforeSeg)
		}
		if seg.kind == segKindSolid {
			if err := writeSolidSegmentFromRoot(bw, &segBuf, osRoot, entries, seg, availBeforeSeg, cfg, &ps); err != nil {
				return err
			}
		} else {
			e := &entries[seg.entryIdxs[0]]
			f, oErr := osRoot.Open(filepath.FromSlash(e.path))
			if oErr != nil {
				return oErr
			}
			if fi, stErr := f.Stat(); stErr != nil || !fi.Mode().IsRegular() {
				_ = f.Close()
				if stErr != nil {
					return stErr
				}
				return fmt.Errorf("%w: non-regular file %q", fs.ErrInvalid, e.path)
			}
			if cap(ps.fileSlab) < streamChunkBytes {
				ps.fileSlab = make([]byte, streamChunkBytes)
			}
			err := streamLargeFileSegment(bw, &compChunkBuf, f, e.path, e.size, e.crc, ps.fileSlab[:streamChunkBytes], cfg)
			_ = f.Close()
			if err != nil {
				return err
			}
		}
		retainedBeforeSeg = satAddU64(retainedBeforeSeg, seg.rawBytes)
	}
	return bw.Flush()
}

func packSingleLargeFileSegmented(w io.Writer, filePath, archiveRelPath string, info fs.FileInfo, cfg config) error {
	cp, err := sanitizeCallerRelPath(archiveRelPath)
	if err != nil {
		return err
	}
	sz := uint64(info.Size())
	f, err := os.Open(filePath)
	if err != nil {
		return err
	}
	defer f.Close()
	if fi, stErr := f.Stat(); stErr != nil || !fi.Mode().IsRegular() {
		if stErr != nil {
			return stErr
		}
		return fmt.Errorf("%w: non-regular file %q", fs.ErrInvalid, filePath)
	}

	scratch := segScanBufPool.Get().(*[segScanScratchSize]byte)
	var crc uint32
	var readN uint64
	for {
		if err := cfg.ctxErr(); err != nil {
			segScanBufPool.Put(scratch)
			return err
		}
		n, rErr := f.Read(scratch[:])
		if n > 0 {
			readN += uint64(n)
			if readN > sz {
				segScanBufPool.Put(scratch)
				return fmt.Errorf("zz: concurrent file size change while scanning %q", filePath)
			}
			crc = crc32.Update(crc, crcTable, scratch[:n])
		}
		if rErr == io.EOF {
			break
		}
		if rErr != nil {
			segScanBufPool.Put(scratch)
			return rErr
		}
	}
	segScanBufPool.Put(scratch)
	if readN != sz {
		return fmt.Errorf("zz: concurrent file size change while scanning %q", filePath)
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return err
	}

	entries := []segPlanEntry{{
		path:    cp,
		mode:    scannedDiskMode(info.Mode(), false),
		modTime: info.ModTime().UTC().Truncate(time.Second),
		size:    sz,
		crc:     crc,
		segIdx:  0,
		segOrd:  0,
	}}
	var segments []segPlanSegment
	if sz > 0 {
		segments = []segPlanSegment{{
			kind:      segKindStream,
			rawBytes:  sz,
			entryIdxs: []int{0},
		}}
	}

	_, streamChunkBytes, err := segmentedBudgets(cfg)
	if err != nil {
		return err
	}
	bw := bufio.NewWriterSize(w, 256<<10)
	if err := writeSegmentedFrontIndex(bw, entries, segments, cfg); err != nil {
		return err
	}
	if sz > 0 {
		rawBuf := make([]byte, streamChunkBytes)
		var compBuf bytes.Buffer
		if err := streamLargeFileSegment(bw, &compBuf, f, cp, sz, crc, rawBuf, cfg); err != nil {
			return err
		}
	}
	return bw.Flush()
}

func classifyFileHead(head []byte, fullSize, segTarget uint64, openZips bool) uint8 {
	if openZips && fullSize >= 128 && fullSize <= segTarget/2 && len(head) >= 4 &&
		binary.LittleEndian.Uint32(head[:4]) == 0x04034b50 {
		return segClassZip
	}
	if len(head) >= 64 {
		m32 := binary.LittleEndian.Uint32(head[:4])
		m16 := binary.LittleEndian.Uint16(head[:2])
		if m32 == 0xFEEDFACF || m32 == 0xFEEDFACE || m32 == 0x464C457F || m16 == 0x5A4D {
			return segClassExe
		}
	}
	if isLikelyText(head) {
		return segClassText
	}
	return segClassBin
}

func sortSegmentedSmallFiles(entries []segPlanEntry, textIdxs, exeIdxs, binIdxs, zipIdxs []int) {
	if len(textIdxs) > 1 {
		type tKey struct {
			idx  int
			cat  int
			ext  string
			dir  string
			stem string
			rel  string
		}
		keys := make([]tKey, len(textIdxs))
		for k, idx := range textIdxs {
			rel := entries[idx].path
			base := strings.ToLower(path.Base(rel))
			ext := path.Ext(base)
			stem := strings.TrimSuffix(strings.TrimSuffix(base, ext), "_test")
			d := path.Dir(rel)
			if d == "." {
				d = ""
			}
			keys[k] = tKey{idx: idx, cat: fileCategoryOrder(rel), ext: ext, dir: strings.ToLower(d), stem: stem, rel: rel}
		}
		slices.SortFunc(keys, func(a, b tKey) int {
			if a.cat != b.cat {
				return cmp.Compare(a.cat, b.cat)
			}
			if a.ext != b.ext {
				return cmp.Compare(a.ext, b.ext)
			}
			if a.dir != b.dir {
				return cmp.Compare(a.dir, b.dir)
			}
			if a.stem != b.stem {
				return cmp.Compare(a.stem, b.stem)
			}
			return cmp.Compare(a.rel, b.rel)
		})
		for k := range keys {
			textIdxs[k] = keys[k].idx
		}
	}
	if len(exeIdxs) > 1 {
		slices.SortFunc(exeIdxs, func(a, b int) int {
			ea := strings.ToLower(path.Ext(entries[a].path))
			eb := strings.ToLower(path.Ext(entries[b].path))
			if ea != eb {
				return cmp.Compare(ea, eb)
			}
			if c := cmp.Compare(entries[b].size, entries[a].size); c != 0 {
				return c
			}
			return cmp.Compare(entries[a].path, entries[b].path)
		})
	}
	if len(binIdxs) > 1 {
		slices.SortFunc(binIdxs, func(a, b int) int {
			ea := strings.ToLower(path.Ext(entries[a].path))
			eb := strings.ToLower(path.Ext(entries[b].path))
			if ea != eb {
				return cmp.Compare(ea, eb)
			}
			ba := strings.ToLower(path.Base(entries[a].path))
			bb := strings.ToLower(path.Base(entries[b].path))
			if ba != bb {
				return cmp.Compare(ba, bb)
			}
			if c := cmp.Compare(entries[b].size, entries[a].size); c != 0 {
				return c
			}
			return cmp.Compare(entries[a].path, entries[b].path)
		})
	}
	if len(zipIdxs) > 1 {
		slices.SortFunc(zipIdxs, func(a, b int) int {
			if c := cmp.Compare(entries[b].size, entries[a].size); c != 0 {
				return c
			}
			return cmp.Compare(entries[a].path, entries[b].path)
		})
	}
}

func writeSegmentedFrontIndex(bw *bufio.Writer, entries []segPlanEntry, segments []segPlanSegment, cfg config) error {
	var idxBuf bytes.Buffer
	idxBuf.Grow(len(entries)*44 + len(segments)*16 + 32)
	putUvar(&idxBuf, archFlagSegmented)
	putUvar(&idxBuf, uint64(len(segments)))
	putUvar(&idxBuf, uint64(len(entries)))

	for i := range entries {
		e := &entries[i]
		putUvar(&idxBuf, uint64(len(e.path)))
		idxBuf.WriteString(e.path)
		putUvar(&idxBuf, uint64(encodePosixWireMode(e.mode, e.isDir)))
		var ef byte
		if !e.modTime.IsZero() {
			ef |= entryFlagModTime
		}
		if e.isDir {
			ef |= entryFlagDir
		}
		if e.isClone {
			ef |= entryFlagClone
		}
		idxBuf.WriteByte(ef)
		putUvar(&idxBuf, e.size)
		var c4 [4]byte
		binary.LittleEndian.PutUint32(c4[:], e.crc)
		idxBuf.Write(c4[:])
		if !e.modTime.IsZero() {
			putUvar(&idxBuf, encodeUnixSeconds(e.modTime))
		}
		if !e.isDir && e.size > 0 {
			if e.isClone {
				putUvar(&idxBuf, uint64(e.canonIdx))
			} else {
				putUvar(&idxBuf, uint64(e.segIdx))
				putUvar(&idxBuf, uint64(e.segOrd))
			}
		}
	}

	for s := range segments {
		idxBuf.WriteByte(segments[s].kind)
		putUvar(&idxBuf, uint64(len(segments[s].entryIdxs)))
		putUvar(&idxBuf, segments[s].rawBytes)
	}

	rawIndex := idxBuf.Bytes()
	if len(rawIndex) > maxIndexBytes {
		return fmt.Errorf("%w: segmented archive index (%d bytes) exceeds %d", ErrLimitExceeded, len(rawIndex), maxIndexBytes)
	}
	idxCap := effectiveIndexCap(cfg.maxMemory)
	if uint64(len(rawIndex)) > idxCap {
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
		return ErrLimitExceeded
	}

	var hdr [19]byte
	copy(hdr[0:6], archiveMagic)
	hdr[6] = idxFlag
	binary.LittleEndian.PutUint32(hdr[7:11], uint32(len(rawIndex)))
	binary.LittleEndian.PutUint32(hdr[11:15], uint32(len(idxStored)))
	binary.LittleEndian.PutUint32(hdr[15:19], checksum32(idxStored))

	if _, err := bw.Write(hdr[:]); err != nil {
		return err
	}
	_, err := bw.Write(idxStored)
	return err
}

func writeUvarToWriter(w io.Writer, v uint64) error {
	var tmp [10]byte
	n := binary.PutUvarint(tmp[:], v)
	_, err := w.Write(tmp[:n])
	return err
}

func writeSolidSegmentFromRoot(bw *bufio.Writer, segBuf *bytes.Buffer, osRoot *os.Root, entries []segPlanEntry, seg *segPlanSegment, availBeforeSeg int64, cfg config, ps *packScratch) error {
	segFiles := make([]File, len(seg.entryIdxs))
	offsets := make([]int, len(seg.entryIdxs))
	totalSegBytes := 0
	for ord, eIdx := range seg.entryIdxs {
		offsets[ord] = totalSegBytes
		totalSegBytes += int(entries[eIdx].size)
	}
	var slab []byte
	useSharedSlab := ps != nil && (cap(ps.fileSlab) >= totalSegBytes || ps.slabCapHint > 0)
	if totalSegBytes > 0 && useSharedSlab {
		if cap(ps.fileSlab) >= totalSegBytes {
			slab = ps.fileSlab[:totalSegBytes]
		} else {
			allocCap := max(totalSegBytes, ps.slabCapHint)
			slab = make([]byte, totalSegBytes, allocCap)
			ps.fileSlab = slab
		}
	}

	var next atomic.Int64
	var readErr error
	var errOnce sync.Once
	nW := min(min(cfg.workers, maxDiskIOWorkers), len(seg.entryIdxs))
	var wg sync.WaitGroup
	wg.Add(nW)
	for range nW {
		go func() {
			defer wg.Done()
			cur := rootDirCursor{top: osRoot}
			defer cur.close()
			for {
				ord := int(next.Add(1) - 1)
				if ord >= len(seg.entryIdxs) {
					return
				}
				if err := cfg.ctxErr(); err != nil {
					errOnce.Do(func() { readErr = err })
					return
				}
				e := &entries[seg.entryIdxs[ord]]
				parRoot, baseName, sErr := cur.split(filepath.FromSlash(e.path))
				if sErr != nil {
					errOnce.Do(func() { readErr = sErr })
					return
				}
				f, oErr := parRoot.Open(baseName)
				if oErr != nil {
					errOnce.Do(func() { readErr = oErr })
					return
				}
				if fi, stErr := f.Stat(); stErr != nil || !fi.Mode().IsRegular() {
					_ = f.Close()
					errOnce.Do(func() {
						if stErr != nil {
							readErr = stErr
						} else {
							readErr = fmt.Errorf("%w: non-regular file %q", fs.ErrInvalid, e.path)
						}
					})
					return
				}
				sz := int(e.size)
				var buf []byte
				if useSharedSlab {
					off := offsets[ord]
					buf = slab[off : off+sz : off+sz]
				} else if sz > 0 {
					buf = make([]byte, sz)
				}
				_, rErr := io.ReadFull(f, buf)
				var extra [1]byte
				nExtra, _ := f.Read(extra[:])
				_ = f.Close()
				if rErr != nil || nExtra > 0 {
					errOnce.Do(func() {
						if rErr != nil && !errors.Is(rErr, io.EOF) && !errors.Is(rErr, io.ErrUnexpectedEOF) {
							readErr = rErr
						} else {
							readErr = fmt.Errorf("zz: concurrent file size change on %q", e.path)
						}
					})
					return
				}
				if checksum32(buf) != e.crc {
					errOnce.Do(func() {
						readErr = fmt.Errorf("zz: concurrent file content change on %q", e.path)
					})
					return
				}
				segFiles[ord] = File{
					Path:    e.path,
					Data:    buf,
					Mode:    e.mode,
					ModTime: e.modTime,
				}
			}
		}()
	}
	wg.Wait()
	offsets = nil
	if readErr != nil {
		return readErr
	}

	if err := packSolidSegmentBounded(segBuf, segFiles, seg.rawBytes, availBeforeSeg, cfg, true, ps); err != nil {
		return err
	}
	segFiles = nil

	if err := writeUvarToWriter(bw, uint64(segBuf.Len())); err != nil {
		return err
	}
	_, err := bw.Write(segBuf.Bytes())
	return err
}

func streamLargeFileSegment(bw *bufio.Writer, compBuf *bytes.Buffer, r io.Reader, relPath string, expectedSize uint64, expectedCRC uint32, rawBuf []byte, cfg config) error {
	var totalRead uint64
	var runningCRC uint32
	bSize := cfg.effectiveBlockSize()

	for totalRead < expectedSize {
		if err := cfg.ctxErr(); err != nil {
			return err
		}
		want := len(rawBuf)
		if rem := expectedSize - totalRead; rem < uint64(want) {
			want = int(rem)
		}
		n, rErr := io.ReadFull(r, rawBuf[:want])
		if rErr != nil {
			if errors.Is(rErr, io.EOF) || errors.Is(rErr, io.ErrUnexpectedEOF) {
				return fmt.Errorf("zz: concurrent file truncation while streaming %q", relPath)
			}
			return rErr
		}
		chunk := rawBuf[:n]
		runningCRC = crc32.Update(runningCRC, crcTable, chunk)
		totalRead += uint64(n)

		compBuf.Reset()
		if err := CompressTo(compBuf, chunk,
			WithLevel(cfg.level),
			WithFastEffort(cfg.fastEffort),
			WithStaticANS(cfg.staticANS),
			WithWorkers(cfg.workers),
			WithBlockSize(bSize),
			WithContext(cfg.ctx),
		); err != nil {
			return err
		}
		if compBuf.Len() == 0 {
			return ErrCorrupt
		}
		if uint64(compBuf.Len()) >= min(uint64(cfg.maxMemory), maxSafeAllocUint64()) || int64(compBuf.Len())+int64(len(chunk)) > cfg.maxMemory {
			return ErrLimitExceeded
		}
		if err := writeUvarToWriter(bw, uint64(compBuf.Len())); err != nil {
			return err
		}
		if _, err := bw.Write(compBuf.Bytes()); err != nil {
			return err
		}
	}

	var extra [1]byte
	if nExtra, _ := r.Read(extra[:]); nExtra > 0 {
		return fmt.Errorf("zz: concurrent file growth while streaming %q", relPath)
	}
	if runningCRC != expectedCRC {
		return fmt.Errorf("zz: concurrent file modification while streaming %q", relPath)
	}
	return writeUvarToWriter(bw, 0)
}

type parsedSegmentedEntry struct {
	path     string
	mode     fs.FileMode
	modTime  time.Time
	isDir    bool
	isClone  bool
	size     uint64
	crc      uint32
	canonIdx int
	segIdx   int
	segOrd   int
}

type parsedSegmentDesc struct {
	kind      uint8
	fileCount int
	rawBytes  uint64
	entryIdxs []int
}

type parsedSegmentedIndex struct {
	entries  []parsedSegmentedEntry
	segments []parsedSegmentDesc
}

func parseSegmentedIndex(rawIndex []byte, cfg config) (*parsedSegmentedIndex, error) {
	maxMemU := uint64(cfg.maxMemory)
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
	nSegU, ok1 := getUvar(ir)
	nFilesU, ok2 := getUvar(ir)
	if !ok0 || !ok1 || !ok2 || archFlags != archFlagSegmented {
		return nil, ErrCorrupt
	}
	if nSegU > maxFilesCount || nFilesU > maxFilesCount || nSegU > nFilesU || nFilesU*9+nSegU*3 > uint64(ir.Len()) {
		return nil, ErrCorrupt
	}
	if err := chargeMeta(nFilesU*128 + nSegU*48); err != nil {
		return nil, err
	}

	entries := make([]parsedSegmentedEntry, int(nFilesU))
	entryPaths := make([]string, int(nFilesU))
	entryIsDir := make([]bool, int(nFilesU))
	var wantSegFiles uint64

	for i := range entries {
		pl, okP := getUvar(ir)
		if !okP || pl == 0 || pl > maxPathLen || pl > uint64(ir.Len()) {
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
		szU, okS := getUvar(ir)
		var crcBytes [4]byte
		_, errCRC := io.ReadFull(ir, crcBytes[:])
		if !okM || errF != nil || !okS || errCRC != nil || (ef&^segEntryFlags) != 0 || szU > math.MaxInt64 {
			return nil, ErrCorrupt
		}

		var modTime time.Time
		if (ef & entryFlagModTime) != 0 {
			mtU, okT := getUvar(ir)
			if !okT {
				return nil, ErrCorrupt
			}
			modTime = decodeUnixSeconds(mtU)
		}

		isDir := (ef & entryFlagDir) != 0
		isClone := (ef & entryFlagClone) != 0
		crc := binary.LittleEndian.Uint32(crcBytes[:])
		entryIsDir[i] = isDir

		mode := decodePosixWireMode(modeU, isDir)
		if isDir {
			if isClone || szU != 0 || crc != checksum32(nil) {
				return nil, ErrCorrupt
			}
		} else if szU == 0 {
			if isClone || crc != checksum32(nil) {
				return nil, ErrCorrupt
			}
		}

		pe := parsedSegmentedEntry{
			path:     cleanPath,
			mode:     mode,
			modTime:  modTime,
			isDir:    isDir,
			isClone:  isClone,
			size:     szU,
			crc:      crc,
			canonIdx: -1,
			segIdx:   -1,
			segOrd:   -1,
		}
		if !isDir && szU > 0 {
			if isClone {
				ciU, okC := getUvar(ir)
				if !okC || ciU >= uint64(i) {
					return nil, ErrCorrupt
				}
				canon := &entries[int(ciU)]
				if canon.isDir || canon.isClone || canon.size != szU || canon.crc != crc {
					return nil, ErrCorrupt
				}
				pe.canonIdx = int(ciU)
			} else {
				siU, ok1 := getUvar(ir)
				soU, ok2 := getUvar(ir)
				if !ok1 || !ok2 || siU >= nSegU || soU >= maxFilesCount {
					return nil, ErrCorrupt
				}
				pe.segIdx = int(siU)
				pe.segOrd = int(soU)
				wantSegFiles++
			}
		}
		entries[i] = pe
	}

	if nSegU > wantSegFiles {
		return nil, ErrCorrupt
	}
	if err := validateEntryPaths(entryPaths, entryIsDir); err != nil {
		return nil, err
	}

	segments := make([]parsedSegmentDesc, int(nSegU))
	remSegFiles := wantSegFiles
	for s := range segments {
		kind, errK := ir.ReadByte()
		fcU, okF := getUvar(ir)
		rbU, okR := getUvar(ir)
		if errK != nil || !okF || !okR || fcU == 0 || fcU > remSegFiles || rbU == 0 {
			return nil, ErrCorrupt
		}
		remSegFiles -= fcU
		switch kind {
		case segKindSolid:
			if rbU > maxMemU || rbU > maxSafeAllocUint64() {
				return nil, ErrLimitExceeded
			}
		case segKindStream:
			if fcU != 1 {
				return nil, ErrCorrupt
			}
		default:
			return nil, ErrCorrupt
		}
		if err := chargeMeta(fcU * 8); err != nil {
			return nil, err
		}
		entryIdxs := make([]int, int(fcU))
		for k := range entryIdxs {
			entryIdxs[k] = -1
		}
		segments[s] = parsedSegmentDesc{
			kind:      kind,
			fileCount: int(fcU),
			rawBytes:  rbU,
			entryIdxs: entryIdxs,
		}
	}
	if remSegFiles != 0 || ir.Len() != 0 {
		return nil, ErrCorrupt
	}

	// Verify bijective (segIdx, segOrd) assignment and exact rawBytes sums across all segments.
	segSums := make([]uint64, len(segments))
	assignedTotal := 0
	expectedTotal := 0
	for s := range segments {
		expectedTotal += segments[s].fileCount
	}
	for i := range entries {
		e := &entries[i]
		if e.isDir || e.size == 0 || e.isClone {
			continue
		}
		if e.segIdx < 0 || e.segIdx >= len(segments) {
			return nil, ErrCorrupt
		}
		seg := &segments[e.segIdx]
		if e.segOrd < 0 || e.segOrd >= seg.fileCount || seg.entryIdxs[e.segOrd] != -1 {
			return nil, ErrCorrupt
		}
		seg.entryIdxs[e.segOrd] = i
		if e.size > seg.rawBytes-segSums[e.segIdx] {
			return nil, ErrCorrupt
		}
		segSums[e.segIdx] += e.size
		assignedTotal++
	}
	if assignedTotal != expectedTotal {
		return nil, ErrCorrupt
	}
	for s := range segments {
		if segSums[s] != segments[s].rawBytes {
			return nil, ErrCorrupt
		}
	}

	return &parsedSegmentedIndex{
		entries:  entries,
		segments: segments,
	}, nil
}

func listSegmentedArchive(rawIndex []byte, cfg config) ([]ArchiveEntry, error) {
	parsed, err := parseSegmentedIndex(rawIndex, cfg)
	if err != nil {
		return nil, err
	}
	out := make([]ArchiveEntry, len(parsed.entries))
	for i := range parsed.entries {
		e := &parsed.entries[i]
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

type uvarByteReader struct {
	r   io.Reader
	buf [1]byte
}

func (ur *uvarByteReader) ReadByte() (byte, error) {
	if br, ok := ur.r.(io.ByteReader); ok {
		return br.ReadByte()
	}
	_, err := io.ReadFull(ur.r, ur.buf[:])
	return ur.buf[0], err
}

func readUvarFromStream(r io.Reader) (uint64, error) {
	v, err := binary.ReadUvarint(&uvarByteReader{r: r})
	if err != nil {
		if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
			return 0, ErrCorrupt
		}
		return 0, err
	}
	return v, nil
}

func skipStreamBytes(r io.Reader, n uint64) error {
	if n == 0 {
		return nil
	}
	if n > math.MaxInt64 {
		return ErrCorrupt
	}
	if stFile, ok := r.(*os.File); ok {
		if fi, err := stFile.Stat(); err == nil && fi.Mode().IsRegular() {
			cur, sErr := stFile.Seek(0, io.SeekCurrent)
			if sErr == nil {
				if int64(n) > fi.Size()-cur {
					return ErrCorrupt
				}
				_, sErr2 := stFile.Seek(int64(n), io.SeekCurrent)
				return sErr2
			}
		}
	}
	if br, ok := r.(*bytes.Reader); ok {
		if int64(n) > int64(br.Len()) {
			return ErrCorrupt
		}
		_, err := br.Seek(int64(n), io.SeekCurrent)
		return err
	}
	copied, err := io.CopyN(io.Discard, r, int64(n))
	if err != nil || copied != int64(n) {
		if err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, io.ErrUnexpectedEOF) {
			return err
		}
		return ErrCorrupt
	}
	return nil
}

// VerifyArchive verifies the structural integrity and all index, block, recipe, and per-file
// CRC-32C checksums of an archive read from r in bounded memory without writing files to disk.
func VerifyArchive(r io.Reader, opts ...Option) (fileCount int, totalBytes int64, err error) {
	cfg := applyOptions(opts)
	if err := cfg.ctxErr(); err != nil {
		return 0, 0, err
	}
	rawIndex, err := readArchiveFrontIndex(r, cfg)
	if err != nil {
		return 0, 0, err
	}
	if peekArchFlags(rawIndex) != archFlagSegmented {
		files, err := unpackClassicFilesAfterIndexMode(rawIndex, r, cfg, nil, true)
		if err != nil {
			return 0, 0, err
		}
		var tot int64
		cnt := 0
		for _, fl := range files {
			if !fl.Mode.IsDir() {
				tot += int64(len(fl.Data))
				cnt++
			}
		}
		return cnt, tot, nil
	}

	parsed, err := parseSegmentedIndex(rawIndex, cfg)
	rawIndex = nil
	if err != nil {
		return 0, 0, err
	}

	var rawScratch []byte
	var sc unpackScratch
	maxChunkCap := min(uint64(cfg.maxMemory), maxSafeAllocUint64())
	for s := range parsed.segments {
		if parsed.segments[s].kind == segKindSolid && parsed.segments[s].rawBytes <= maxChunkCap {
			if int(parsed.segments[s].rawBytes) > sc.liveCapHint {
				sc.liveCapHint = int(parsed.segments[s].rawBytes)
			}
		}
	}

	for s := range parsed.segments {
		if err := cfg.ctxErr(); err != nil {
			return 0, 0, err
		}
		seg := &parsed.segments[s]
		if seg.kind == segKindSolid {
			segLenU, err := readUvarFromStream(r)
			if err != nil {
				return 0, 0, err
			}
			if segLenU == 0 || segLenU >= maxChunkCap {
				return 0, 0, ErrLimitExceeded
			}
			segBytes, err := readSliceBoundedInto(sc.compBuf[:0], r, int(segLenU))
			if err != nil {
				if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
					return 0, 0, ErrCorrupt
				}
				return 0, 0, err
			}
			sc.compBuf = segBytes[:0]
			segCfg := cfg
			segCfg.maxMemory = cfg.maxMemory - int64(len(segBytes))
			segFiles, err := unpackArchiveBytesMode(segBytes, segCfg, &sc, true)
			segBytes = nil
			if err != nil {
				return 0, 0, err
			}
			if len(segFiles) != seg.fileCount {
				return 0, 0, ErrCorrupt
			}
			for ord, fl := range segFiles {
				pe := &parsed.entries[seg.entryIdxs[ord]]
				if fl.Path != pe.path || uint64(len(fl.Data)) != pe.size || checksum32(fl.Data) != pe.crc {
					return 0, 0, ErrChecksum
				}
			}
		} else {
			pe := &parsed.entries[seg.entryIdxs[0]]
			var decoded uint64
			var crc uint32
			for {
				if err := cfg.ctxErr(); err != nil {
					return 0, 0, err
				}
				cLenU, err := readUvarFromStream(r)
				if err != nil {
					return 0, 0, err
				}
				if cLenU == 0 {
					break
				}
				if cLenU >= maxChunkCap {
					return 0, 0, ErrLimitExceeded
				}
				compChunk, err := readSliceBoundedInto(sc.compBuf[:0], r, int(cLenU))
				if err != nil {
					if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
						return 0, 0, ErrCorrupt
					}
					return 0, 0, err
				}
				sc.compBuf = compChunk[:0]
				remMem := cfg.maxMemory - int64(len(compChunk))
				plain, err := Decompress(rawScratch[:0], compChunk,
					WithMaxMemory(remMem),
					WithWorkers(cfg.workers),
					WithContext(cfg.ctx),
				)
				if err != nil {
					return 0, 0, err
				}
				rawScratch = plain
				if len(plain) == 0 || uint64(len(plain)) > pe.size-decoded {
					return 0, 0, ErrCorrupt
				}
				crc = crc32.Update(crc, crcTable, plain)
				decoded += uint64(len(plain))
			}
			if decoded != pe.size || crc != pe.crc {
				return 0, 0, ErrChecksum
			}
		}
	}

	var trail [1]byte
	n, rErr := r.Read(trail[:])
	if n > 0 {
		return 0, 0, ErrCorrupt
	}
	if rErr != nil && !errors.Is(rErr, io.EOF) {
		return 0, 0, rErr
	}

	var tot uint64
	cnt := 0
	for i := range parsed.entries {
		if !parsed.entries[i].isDir {
			cnt++
			tot = satAddU64(tot, parsed.entries[i].size)
		}
	}
	if tot > math.MaxInt64 {
		tot = math.MaxInt64
	}
	return cnt, int64(tot), nil
}

func unpackSegmentedToDir(rawIndex []byte, r io.Reader, destDir string, cfg config) error {
	parsed, err := parseSegmentedIndex(rawIndex, cfg)
	rawIndex = nil
	if err != nil {
		return err
	}

	wantEntry := make([]bool, len(parsed.entries))
	hasFilter := len(cfg.pathFilters) > 0
	matchedAny := false
	for i := range parsed.entries {
		if !hasFilter || matchesArchiveFilter(parsed.entries[i].path, cfg.pathFilters) {
			wantEntry[i] = true
			matchedAny = true
		}
	}
	if hasFilter && !matchedAny {
		return ErrNoMatch
	}

	// If a filtered clone is wanted while its canonical donor was excluded by filters, redirect
	// the canonical extraction directly to the first wanted clone's path so no excluded paths are written.
	canonWriteTarget := make([]int, len(parsed.entries))
	for i := range canonWriteTarget {
		canonWriteTarget[i] = -1
	}
	var clonePairs [][2]int // [dstEntryIdx, donorEntryIdx]
	for i := range parsed.entries {
		pe := &parsed.entries[i]
		if pe.isDir || pe.size == 0 {
			continue
		}
		if !pe.isClone {
			if wantEntry[i] {
				canonWriteTarget[i] = i
			}
			continue
		}
		if !wantEntry[i] {
			continue
		}
		ci := pe.canonIdx
		if canonWriteTarget[ci] == -1 {
			canonWriteTarget[ci] = i
		} else {
			clonePairs = append(clonePairs, [2]int{i, canonWriteTarget[ci]})
		}
	}

	maxOut := cfg.effectiveMaxOutput()
	var totalOutBytes uint64
	for i := range parsed.entries {
		if wantEntry[i] && !parsed.entries[i].isDir {
			if parsed.entries[i].size > maxOut-totalOutBytes {
				return ErrLimitExceeded
			}
			totalOutBytes += parsed.entries[i].size
		}
	}

	needSeg := make([]bool, len(parsed.segments))
	for i := range parsed.entries {
		pe := &parsed.entries[i]
		if !pe.isDir && !pe.isClone && pe.size > 0 && canonWriteTarget[i] != -1 {
			needSeg[pe.segIdx] = true
		}
	}

	// Prepare destination directory tree under os.OpenRoot with Unicode SimpleFold case-collision protection
	// across wanted entries only (so WithPathFilter can extract clean subtrees even if excluded dirs collide).
	var foldedPaths []string
	var isDirFlags []bool
	hasNonASCII := false
	for i := range parsed.entries {
		if wantEntry[i] {
			p := parsed.entries[i].path
			if !hasNonASCII {
				for k := range len(p) {
					if p[k] >= utf8.RuneSelf {
						hasNonASCII = true
						break
					}
				}
			}
			foldedPaths = append(foldedPaths, foldPathCase(p))
			isDirFlags = append(isDirFlags, parsed.entries[i].isDir)
		}
	}
	hasCaseCollision := validateEntryPaths(foldedPaths, isDirFlags) != nil
	foldedPaths = nil
	isDirFlags = nil

	// Track any donor file lacking owner-read permission (e.g. 0000/0111/0200) so cloneSegmentedFileInRoot
	// can read its staged copy cleanly before we restore its exact final permission mode prior to commit().
	var donorNeedsReadFix map[int]fs.FileMode
	for _, pair := range clonePairs {
		donorIdx := pair[1]
		finalMode := applyExtractFileMode(parsed.entries[donorIdx].mode, true)
		if (finalMode & 0400) == 0 {
			if donorNeedsReadFix == nil {
				donorNeedsReadFix = make(map[int]fs.FileMode)
			}
			donorNeedsReadFix[donorIdx] = finalMode
		}
	}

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

	dirs := make(map[string]fs.FileMode, len(parsed.entries)/8+4)
	explicitDir := make(map[string]bool)
	dirTimes := make(map[string]time.Time)
	addAncestors := func(slashDir string) {
		for cur := slashDir; cur != "." && cur != "/"; cur = path.Dir(cur) {
			loc := filepath.FromSlash(cur)
			if _, exists := dirs[loc]; !exists {
				dirs[loc] = 0755
			}
		}
	}

	var emptyFileIdxs []int
	var allTargetFileIdxs []int
	for i := range parsed.entries {
		if !wantEntry[i] {
			continue
		}
		pe := &parsed.entries[i]
		if pe.isDir {
			addAncestors(path.Dir(pe.path))
			loc := filepath.FromSlash(pe.path)
			dirs[loc] = applyExtractDirMode(pe.mode, true)
			explicitDir[loc] = true
			if !pe.modTime.IsZero() {
				dirTimes[loc] = pe.modTime
			}
		} else {
			addAncestors(path.Dir(pe.path))
			allTargetFileIdxs = append(allTargetFileIdxs, i)
			if pe.size == 0 {
				emptyFileIdxs = append(emptyFileIdxs, i)
			}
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

	if !destWasEmpty || (hasNonASCII && len(dirList) > 0) {
		for _, idx := range allTargetFileIdxs {
			if err := cfg.ctxErr(); err != nil {
				return err
			}
			relLocal := filepath.FromSlash(parsed.entries[idx].path)
			if err := replaced.setAsideIfExisting(relLocal); err != nil {
				return err
			}
		}
	}
	allTargetFileIdxs = nil

	stagedRelByEntry := make([]string, len(parsed.entries))
	var stagedRelMu sync.Mutex
	setStagedEntryRel := func(targetIdx int, tmpRel string) {
		stagedRelMu.Lock()
		stagedRelByEntry[targetIdx] = tmpRel
		stagedRelMu.Unlock()
	}

	writeOneBuffer := func(cur *rootDirCursor, targetIdx int, data []byte) error {
		targetEntry := &parsed.entries[targetIdx]
		relLocal := filepath.FromSlash(targetEntry.path)
		tmpLocal := replaced.nextStagedPath(relLocal)
		applyMode := applyExtractFileMode(targetEntry.mode, true)
		if _, holdRead := donorNeedsReadFix[targetIdx]; holdRead {
			applyMode |= 0400
		}
		return writeBufferWithCursor(cur, root, tmpLocal, data, applyMode, targetEntry.modTime, func() {
			replaced.recordStagedFile(tmpLocal, relLocal)
			setStagedEntryRel(targetIdx, tmpLocal)
		})
	}

	// Write 0-byte empty regular files in parallel.
	if len(emptyFileIdxs) > 0 {
		var nextE atomic.Int64
		var empErr error
		var errOnce sync.Once
		nW := min(min(cfg.workers, maxDiskIOWorkers), len(emptyFileIdxs))
		var wg sync.WaitGroup
		wg.Add(nW)
		for range nW {
			go func() {
				defer wg.Done()
				cur := rootDirCursor{top: root}
				defer cur.close()
				for {
					pos := int(nextE.Add(1) - 1)
					if pos >= len(emptyFileIdxs) {
						return
					}
					if err := cfg.ctxErr(); err != nil {
						errOnce.Do(func() { empErr = err })
						return
					}
					if wErr := writeOneBuffer(&cur, emptyFileIdxs[pos], nil); wErr != nil {
						errOnce.Do(func() { empErr = wErr })
						return
					}
				}
			}()
		}
		wg.Wait()
		if empErr != nil {
			return empErr
		}
	}

	// Stream through segments in bounded RAM, seeking past unneeded segments when filters are active.
	var rawScratch []byte
	var sc unpackScratch
	maxChunkCap := min(uint64(cfg.maxMemory), maxSafeAllocUint64())
	for s := range parsed.segments {
		if needSeg[s] && parsed.segments[s].kind == segKindSolid && parsed.segments[s].rawBytes <= maxChunkCap {
			if int(parsed.segments[s].rawBytes) > sc.liveCapHint {
				sc.liveCapHint = int(parsed.segments[s].rawBytes)
			}
		}
	}

	for s := range parsed.segments {
		if err := cfg.ctxErr(); err != nil {
			return err
		}
		seg := &parsed.segments[s]
		if seg.kind == segKindSolid {
			segLenU, err := readUvarFromStream(r)
			if err != nil {
				return err
			}
			if segLenU == 0 || segLenU >= maxChunkCap {
				return ErrLimitExceeded
			}
			if !needSeg[s] {
				if err := skipStreamBytes(r, segLenU); err != nil {
					return err
				}
				continue
			}
			segBytes, err := readSliceBoundedInto(sc.compBuf[:0], r, int(segLenU))
			if err != nil {
				if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
					return ErrCorrupt
				}
				return err
			}
			sc.compBuf = segBytes[:0]
			segCfg := cfg
			segCfg.maxMemory = cfg.maxMemory - int64(len(segBytes))
			segFiles, err := unpackArchiveBytesMode(segBytes, segCfg, &sc, true)
			segBytes = nil
			if err != nil {
				return err
			}
			if len(segFiles) != seg.fileCount {
				return ErrCorrupt
			}

			var nextF atomic.Int64
			var segWriteErr error
			var errOnce sync.Once
			nW := min(min(cfg.workers, maxDiskIOWorkers), len(segFiles))
			var wg sync.WaitGroup
			wg.Add(nW)
			for range nW {
				go func() {
					defer wg.Done()
					cur := rootDirCursor{top: root}
					defer cur.close()
					for {
						ord := int(nextF.Add(1) - 1)
						if ord >= len(segFiles) {
							return
						}
						if err := cfg.ctxErr(); err != nil {
							errOnce.Do(func() { segWriteErr = err })
							return
						}
						canonEIdx := seg.entryIdxs[ord]
						pe := &parsed.entries[canonEIdx]
						fl := &segFiles[ord]
						if fl.Path != pe.path || uint64(len(fl.Data)) != pe.size || checksum32(fl.Data) != pe.crc {
							errOnce.Do(func() { segWriteErr = ErrChecksum })
							return
						}
						targetIdx := canonWriteTarget[canonEIdx]
						if targetIdx == -1 {
							continue
						}
						if wErr := writeOneBuffer(&cur, targetIdx, fl.Data); wErr != nil {
							errOnce.Do(func() { segWriteErr = wErr })
							return
						}
					}
				}()
			}
			wg.Wait()
			segFiles = nil
			if segWriteErr != nil {
				return segWriteErr
			}
		} else {
			canonEIdx := seg.entryIdxs[0]
			pe := &parsed.entries[canonEIdx]
			targetIdx := canonWriteTarget[canonEIdx]

			if !needSeg[s] || targetIdx == -1 {
				var skippedChunks uint64
				for {
					if err := cfg.ctxErr(); err != nil {
						return err
					}
					cLenU, err := readUvarFromStream(r)
					if err != nil {
						return err
					}
					if cLenU == 0 {
						break
					}
					skippedChunks++
					if skippedChunks > pe.size {
						return ErrCorrupt
					}
					if cLenU >= maxChunkCap {
						return ErrLimitExceeded
					}
					if err := skipStreamBytes(r, cLenU); err != nil {
						return err
					}
				}
				continue
			}

			tgtEntry := &parsed.entries[targetIdx]
			relLocal := filepath.FromSlash(tgtEntry.path)
			tmpLocal := replaced.nextStagedPath(relLocal)
			applyMode := applyExtractFileMode(tgtEntry.mode, true)
			if _, holdRead := donorNeedsReadFix[targetIdx]; holdRead {
				applyMode |= 0400
			}
			outF, oErr := root.OpenFile(tmpLocal, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
			if oErr != nil {
				return oErr
			}
			replaced.recordStagedFile(tmpLocal, relLocal)
			setStagedEntryRel(targetIdx, tmpLocal)

			var decoded uint64
			var crc uint32
			var streamErr error
			for {
				if err := cfg.ctxErr(); err != nil {
					streamErr = err
					break
				}
				cLenU, err := readUvarFromStream(r)
				if err != nil {
					streamErr = err
					break
				}
				if cLenU == 0 {
					break
				}
				if cLenU >= maxChunkCap {
					streamErr = ErrLimitExceeded
					break
				}
				compChunk, err := readSliceBoundedInto(sc.compBuf[:0], r, int(cLenU))
				if err != nil {
					if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
						streamErr = ErrCorrupt
					} else {
						streamErr = err
					}
					break
				}
				sc.compBuf = compChunk[:0]
				remMem := cfg.maxMemory - int64(len(compChunk))
				plain, err := Decompress(rawScratch[:0], compChunk,
					WithMaxMemory(remMem),
					WithWorkers(cfg.workers),
					WithContext(cfg.ctx),
				)
				if err != nil {
					streamErr = err
					break
				}
				rawScratch = plain
				if len(plain) == 0 || uint64(len(plain)) > pe.size-decoded {
					streamErr = ErrCorrupt
					break
				}
				crc = crc32.Update(crc, crcTable, plain)
				if _, wErr := outF.Write(plain); wErr != nil {
					streamErr = wErr
					break
				}
				decoded += uint64(len(plain))
			}

			if streamErr == nil && (decoded != pe.size || crc != pe.crc) {
				streamErr = ErrChecksum
			}
			cErr := outF.Close()
			if streamErr != nil || cErr != nil {
				_ = removeFileInRoot(root, tmpLocal)
				if streamErr != nil {
					return streamErr
				}
				return cErr
			}
			if !tgtEntry.modTime.IsZero() {
				if tErr := root.Chtimes(tmpLocal, tgtEntry.modTime, tgtEntry.modTime); tErr != nil {
					return tErr
				}
			}
			if runtime.GOOS != "windows" {
				if mErr := root.Chmod(tmpLocal, applyMode); mErr != nil {
					return mErr
				}
			}
		}
	}
	rawScratch = nil

	var trail [1]byte
	n, rErr := r.Read(trail[:])
	if n > 0 {
		return ErrCorrupt
	}
	if rErr != nil && !errors.Is(rErr, io.EOF) {
		return rErr
	}

	// Clone 0-byte duplicate files in parallel on disk via pooled 128 KiB streaming buffers.
	if len(clonePairs) > 0 {
		var nextC atomic.Int64
		var cloneErr error
		var errOnce sync.Once
		nW := min(min(cfg.workers, maxDiskIOWorkers), len(clonePairs))
		var wg sync.WaitGroup
		wg.Add(nW)
		for range nW {
			go func() {
				defer wg.Done()
				scratch := segScanBufPool.Get().(*[segScanScratchSize]byte)
				defer segScanBufPool.Put(scratch)

				for {
					pos := int(nextC.Add(1) - 1)
					if pos >= len(clonePairs) {
						return
					}
					if err := cfg.ctxErr(); err != nil {
						errOnce.Do(func() { cloneErr = err })
						return
					}
					dstE := &parsed.entries[clonePairs[pos][0]]
					donorStagedRel := stagedRelByEntry[clonePairs[pos][1]]
					if cErr := cloneSegmentedFileInRoot(root, replaced, donorStagedRel, dstE, scratch[:], cfg); cErr != nil {
						errOnce.Do(func() { cloneErr = cErr })
						return
					}
				}
			}()
		}
		wg.Wait()
		if cloneErr != nil {
			return cloneErr
		}
		if runtime.GOOS != "windows" {
			for donorIdx, finalPerm := range donorNeedsReadFix {
				if err := root.Chmod(stagedRelByEntry[donorIdx], finalPerm); err != nil {
					return err
				}
			}
		}
	}

	if err := replaced.commit(); err != nil {
		return err
	}
	return finalizeDirMetadata(root, dirList, dirs, explicitDir, dirTimes, preExistingMode)
}

func cloneSegmentedFileInRoot(root *os.Root, replaced *setAsideFiles, donorStagedNative string, dstEntry *parsedSegmentedEntry, buf []byte, cfg config) error {
	inF, err := root.Open(donorStagedNative)
	if err != nil {
		return err
	}
	defer inF.Close()

	dstNative := filepath.FromSlash(dstEntry.path)
	tmpNative := replaced.nextStagedPath(dstNative)
	applyMode := applyExtractFileMode(dstEntry.mode, true)
	outF, err := root.OpenFile(tmpNative, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	replaced.recordStagedFile(tmpNative, dstNative)

	var copied uint64
	var crc uint32
	var copyErr error
	for copied < dstEntry.size {
		if err := cfg.ctxErr(); err != nil {
			copyErr = err
			break
		}
		want := int(min(uint64(len(buf)), dstEntry.size-copied))
		n, rErr := inF.Read(buf[:want])
		if n > 0 {
			crc = crc32.Update(crc, crcTable, buf[:n])
			if _, wErr := outF.Write(buf[:n]); wErr != nil {
				copyErr = wErr
				break
			}
			copied += uint64(n)
		}
		if rErr == io.EOF {
			break
		}
		if rErr != nil {
			copyErr = rErr
			break
		}
	}
	if copyErr == nil && (copied != dstEntry.size || crc != dstEntry.crc) {
		copyErr = ErrChecksum
	}
	cErr := outF.Close()
	if copyErr != nil || cErr != nil {
		_ = removeFileInRoot(root, tmpNative)
		if copyErr != nil {
			return copyErr
		}
		return cErr
	}
	if !dstEntry.modTime.IsZero() {
		if tErr := root.Chtimes(tmpNative, dstEntry.modTime, dstEntry.modTime); tErr != nil {
			return tErr
		}
	}
	if runtime.GOOS != "windows" {
		return root.Chmod(tmpNative, applyMode)
	}
	return nil
}

func tryUnpackSegmentedBytes(archive []byte, cfg config) (bool, []File, error) {
	if len(archive) < 19 || string(archive[:6]) != archiveMagic {
		return false, nil, nil
	}
	idxFlag := archive[6]
	rawIdxLenU := uint64(binary.LittleEndian.Uint32(archive[7:11]))
	compIdxLenU := uint64(binary.LittleEndian.Uint32(archive[11:15]))
	wantIdxCRC := binary.LittleEndian.Uint32(archive[15:19])
	if rawIdxLenU > maxIndexBytes || compIdxLenU > maxIndexBytes || compIdxLenU > uint64(len(archive)-19) {
		return false, nil, nil
	}
	idxCap := effectiveIndexCap(cfg.maxMemory)
	if rawIdxLenU > idxCap || compIdxLenU > idxCap {
		return false, nil, nil
	}
	idxSlice := archive[19 : 19+int(compIdxLenU)]
	if checksum32(idxSlice) != wantIdxCRC {
		return false, nil, nil
	}
	rawIndex, err := decodeIndexPayload(idxFlag, idxSlice, int(rawIdxLenU))
	if err != nil || peekArchFlags(rawIndex) != archFlagSegmented {
		return false, nil, nil
	}
	files, uErr := unpackSegmentedFilesFromReader(rawIndex, bytes.NewReader(archive[19+int(compIdxLenU):]), cfg)
	return true, files, uErr
}

func unpackSegmentedFilesFromReader(rawIndex []byte, r io.Reader, cfg config) ([]File, error) {
	parsed, err := parseSegmentedIndex(rawIndex, cfg)
	rawIndex = nil
	if err != nil {
		return nil, err
	}

	safeMax := maxSafeAllocUint64()
	maxMemU := uint64(cfg.maxMemory)
	var totalBytes uint64
	for i := range parsed.entries {
		sz := parsed.entries[i].size
		if sz > safeMax || sz > maxMemU || totalBytes > maxMemU-sz || totalBytes > safeMax-sz {
			return nil, ErrLimitExceeded
		}
		totalBytes += sz
	}

	out := make([]File, len(parsed.entries))
	for i := range parsed.entries {
		pe := &parsed.entries[i]
		out[i] = File{
			Path:    pe.path,
			Mode:    pe.mode,
			ModTime: pe.modTime,
		}
	}

	var retainedBytes int64
	for s := range parsed.segments {
		if err := cfg.ctxErr(); err != nil {
			return nil, err
		}
		seg := &parsed.segments[s]
		if seg.kind == segKindSolid {
			segLenU, err := readUvarFromStream(r)
			if err != nil {
				return nil, err
			}
			if segLenU == 0 || segLenU >= maxMemU || segLenU > safeMax {
				return nil, ErrLimitExceeded
			}
			if int64(segLenU) >= cfg.maxMemory-retainedBytes {
				return nil, ErrLimitExceeded
			}
			segBytes, err := readSliceBounded(r, int(segLenU))
			if err != nil {
				if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
					return nil, ErrCorrupt
				}
				return nil, err
			}
			segCfg := cfg
			segCfg.maxMemory = cfg.maxMemory - retainedBytes - int64(len(segBytes))
			segFiles, err := unpackArchiveBytes(segBytes, segCfg)
			segBytes = nil
			if err != nil {
				return nil, err
			}
			if len(segFiles) != seg.fileCount {
				return nil, ErrCorrupt
			}
			for ord, fl := range segFiles {
				eIdx := seg.entryIdxs[ord]
				pe := &parsed.entries[eIdx]
				if fl.Path != pe.path || uint64(len(fl.Data)) != pe.size || checksum32(fl.Data) != pe.crc {
					return nil, ErrChecksum
				}
				out[eIdx].Data = fl.Data
				retainedBytes += int64(len(fl.Data))
			}
		} else {
			eIdx := seg.entryIdxs[0]
			pe := &parsed.entries[eIdx]
			if int64(pe.size) > cfg.maxMemory-retainedBytes {
				return nil, ErrLimitExceeded
			}
			full := make([]byte, 0, int(pe.size))
			var crc uint32
			for {
				if err := cfg.ctxErr(); err != nil {
					return nil, err
				}
				cLenU, err := readUvarFromStream(r)
				if err != nil {
					return nil, err
				}
				if cLenU == 0 {
					break
				}
				if cLenU >= maxMemU || cLenU > safeMax {
					return nil, ErrLimitExceeded
				}
				if int64(cLenU) >= cfg.maxMemory-retainedBytes-int64(cap(full)) {
					return nil, ErrLimitExceeded
				}
				compChunk, err := readSliceBounded(r, int(cLenU))
				if err != nil {
					if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
						return nil, ErrCorrupt
					}
					return nil, err
				}
				prevLen := len(full)
				remMem := cfg.maxMemory - retainedBytes - int64(cap(full)) - int64(len(compChunk))
				if remMem <= 0 {
					return nil, ErrLimitExceeded
				}
				spareInFull := int64(cap(full) - prevLen)
				chunkBudget := spareInFull + min(remMem, int64(64<<10))
				nextFull, err := Decompress(full, compChunk,
					WithMaxMemory(chunkBudget),
					WithWorkers(cfg.workers),
					WithContext(cfg.ctx),
				)
				if err != nil {
					return nil, err
				}
				plain := nextFull[prevLen:]
				if len(plain) == 0 || uint64(len(plain)) > pe.size-uint64(prevLen) {
					return nil, ErrCorrupt
				}
				crc = crc32.Update(crc, crcTable, plain)
				full = nextFull
			}
			if uint64(len(full)) != pe.size || crc != pe.crc {
				return nil, ErrChecksum
			}
			out[eIdx].Data = full
			retainedBytes += int64(len(full))
		}
	}

	var trail [1]byte
	n, rErr := r.Read(trail[:])
	if n > 0 {
		return nil, ErrCorrupt
	}
	if rErr != nil && !errors.Is(rErr, io.EOF) {
		return nil, rErr
	}

	for i := range parsed.entries {
		pe := &parsed.entries[i]
		if pe.isClone {
			out[i].Data = slices.Clone(out[pe.canonIdx].Data)
		}
	}
	return out, nil
}
