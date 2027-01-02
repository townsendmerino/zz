//go:build !tinygo

package zz

import (
	"bufio"
	"bytes"
	"cmp"
	"crypto/sha256"
	"errors"
	"fmt"
	"hash"
	"hash/crc32"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"slices"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"
)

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
