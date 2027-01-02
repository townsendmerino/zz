//go:build !tinygo

package zz

import (
	"cmp"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math"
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
)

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
