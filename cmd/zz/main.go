package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/townsendmerino/zz"
)

var version = ""

func resolvedVersion() string {
	if version != "" {
		return version
	}
	if bi, ok := debug.ReadBuildInfo(); ok && bi.Main.Version != "" && bi.Main.Version != "(devel)" {
		return bi.Main.Version
	}
	return "dev"
}

func printUsage(w io.Writer) {
	fmt.Fprintf(w, `zz %s — content-aware multi-lane archiver & compressor (simd=%v)

Archive commands:
  zz c [flags] <archive.zz> <input_path>         Create archive from file or directory
  zz x [flags] <archive.zz> <out_dir> [path...]  Extract archive (or selected paths) into directory
  zz l [flags] <archive.zz>                      List archive contents (reads index only)
  zz t [flags] <archive.zz>                      Verify archive integrity and CRC-32C checksums

Stream commands:
  zz s | compress   [flags] [input|-] [output|-]  Compress single stream
  zz d | decompress [flags] [input|-] [output|-]  Decompress single or concatenated stream

Other commands:
  zz version                                     Print version, toolchain, and SIMD status
  zz help                                        Show this help text

Flags:
  -1, -2, -3              Compression level: Fast (-1), Default (-2), Best (-3)
  --fast-effort <1|2>     Matchfinder effort at -1 (2 = deeper 100%% v1.0 wire-compatible quick)
  --static-ans            Use fast block-static 4-state/4-alignment tANS binary backend at -2
  -z, --open-zips         Losslessly decompose .zip/.jar/.whl DEFLATE entries for dedup
  --strict-paths          Fail instead of skipping non-portable relative paths during directory walks
  -j <N>                  Maximum worker goroutines (default: NumCPU)
  --max-memory <size>     Memory safety cap, e.g. 512M, 2G, 4G (default: 2G)
  -q, --quiet             Suppress timing and summary messages on stderr
  -V, --version           Print version information and exit
  -h, --help              Show help and exit
`, resolvedVersion(), zz.SIMDEnabled())
}

func failUsage() {
	printUsage(os.Stderr)
	os.Exit(2)
}

func parseByteSize(raw string) (int64, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return 0, fmt.Errorf("empty size")
	}
	upper := strings.ToUpper(s)
	mult := int64(1)
	for _, suf := range []struct {
		k string
		m int64
	}{
		{"KIB", 1 << 10}, {"KB", 1 << 10}, {"K", 1 << 10},
		{"MIB", 1 << 20}, {"MB", 1 << 20}, {"M", 1 << 20},
		{"GIB", 1 << 30}, {"GB", 1 << 30}, {"G", 1 << 30},
		{"B", 1},
	} {
		if strings.HasSuffix(upper, suf.k) {
			mult = suf.m
			s = strings.TrimSpace(s[:len(s)-len(suf.k)])
			break
		}
	}
	v, err := strconv.ParseInt(s, 10, 64)
	if err != nil || v <= 0 || v > math.MaxInt64/mult {
		return 0, fmt.Errorf("invalid byte size %q", raw)
	}
	return v * mult, nil
}

func safeDisplayPath(p string) string {
	for _, r := range p {
		if !unicode.IsPrint(r) {
			return strconv.Quote(p)
		}
	}
	return p
}

func createTempWithPerm(dir string, perm fs.FileMode) (*os.File, error) {
	var rnd [8]byte
	for range 8 {
		_, _ = rand.Read(rnd[:])
		name := filepath.Join(dir, ".zz-tmp-"+hex.EncodeToString(rnd[:]))
		f, err := os.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, perm)
		if err == nil {
			return f, nil
		}
		if !os.IsExist(err) {
			return nil, err
		}
	}
	return os.CreateTemp(dir, ".zz-tmp-*")
}

func resolveCanonicalPath(p string) (string, error) {
	abs, err := filepath.Abs(p)
	if err != nil {
		return "", err
	}
	cur := abs
	var tail []string
	for {
		if resolved, err := filepath.EvalSymlinks(cur); err == nil {
			for i := len(tail) - 1; i >= 0; i-- {
				resolved = filepath.Join(resolved, tail[i])
			}
			return filepath.Clean(resolved), nil
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			return filepath.Clean(abs), nil
		}
		tail = append(tail, filepath.Base(cur))
		cur = parent
	}
}

// archiveInsideInput reports whether archPath is inPath or lies beneath it. Comparing path
// strings alone misses this on case-insensitive and Unicode-normalizing filesystems, where
// "Dir/out.zz" is inside "dir", so each existing ancestor of the archive is also compared with
// the input by file identity.
func archiveInsideInput(archPath, inPath string) bool {
	canonArch, err := resolveCanonicalPath(archPath)
	if err != nil {
		return false
	}
	canonIn, err := resolveCanonicalPath(inPath)
	if err != nil {
		return false
	}
	if canonArch == canonIn || strings.HasPrefix(canonArch, canonIn+string(filepath.Separator)) {
		return true
	}
	stIn, err := os.Stat(canonIn)
	if err != nil {
		return false
	}
	for cur := canonArch; ; {
		if st, err := os.Stat(cur); err == nil && os.SameFile(st, stIn) {
			return true
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			return false
		}
		cur = parent
	}
}

// interruptibleReader makes reads from r give up when ctx is cancelled. A read blocked on a
// terminal or an idle pipe cannot be woken by closing the file, so standard input is read on a
// separate goroutine that is simply left behind when the command is interrupted.
type interruptibleReader struct {
	ctx    context.Context
	r      io.Reader
	chunks chan []byte
	ack    chan struct{}
	err    error
	rest   []byte
	once   sync.Once
}

func newInterruptibleReader(ctx context.Context, r io.Reader) *interruptibleReader {
	return &interruptibleReader{ctx: ctx, r: r, chunks: make(chan []byte), ack: make(chan struct{})}
}

func (ir *interruptibleReader) pump() {
	buf := make([]byte, 1<<20)
	for {
		n, err := ir.r.Read(buf)
		if n > 0 {
			select {
			case ir.chunks <- buf[:n]:
			case <-ir.ctx.Done():
				return
			}
			// The consumer copies out of buf before the next read may overwrite it.
			select {
			case <-ir.ack:
			case <-ir.ctx.Done():
				return
			}
		}
		if err != nil {
			ir.err = err
			close(ir.chunks)
			return
		}
	}
}

func (ir *interruptibleReader) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	ir.once.Do(func() { go ir.pump() })
	if len(ir.rest) == 0 {
		select {
		case chunk, ok := <-ir.chunks:
			if !ok {
				return 0, ir.err
			}
			ir.rest = chunk
		case <-ir.ctx.Done():
			return 0, ir.ctx.Err()
		}
	}
	n := copy(p, ir.rest)
	ir.rest = ir.rest[n:]
	if len(ir.rest) == 0 {
		ir.rest = nil
		select {
		case ir.ack <- struct{}{}:
		case <-ir.ctx.Done():
		}
	}
	return n, nil
}

func writeFileAtomic(ctx context.Context, destPath string, fn func(w io.Writer) error) (int64, error) {
	var keepPerm fs.FileMode
	hasExistingPerm := false
	if fi, err := os.Lstat(destPath); err == nil {
		if (fi.Mode() & os.ModeSymlink) != 0 {
			return 0, fmt.Errorf("refusing to overwrite symlink %q", destPath)
		}
		if fi.IsDir() {
			return 0, fmt.Errorf("destination %q is a directory", destPath)
		}
		if !fi.Mode().IsRegular() {
			f, err := os.OpenFile(destPath, os.O_WRONLY, 0)
			if err != nil {
				return 0, err
			}
			stopClose := context.AfterFunc(ctx, func() { _ = f.Close() })
			defer stopClose()
			cw := &countWriter{w: f}
			wErr := fn(cw)
			cErr := f.Close()
			if wErr != nil {
				return 0, wErr
			}
			return cw.n, cErr
		}
		keepPerm = fi.Mode().Perm()
		hasExistingPerm = true
	}

	dir := filepath.Dir(destPath)
	if err := os.MkdirAll(dir, 0755); err != nil {
		return 0, err
	}
	initPerm := fs.FileMode(0666)
	if hasExistingPerm {
		initPerm = 0600
	}
	tmp, err := createTempWithPerm(dir, initPerm)
	if err != nil {
		return 0, err
	}
	tmpName := tmp.Name()
	ok := false
	defer func() {
		if !ok {
			_ = tmp.Close()
			if runtime.GOOS == "windows" {
				_ = os.Chmod(tmpName, 0600)
			}
			_ = os.Remove(tmpName)
		}
	}()

	if err := fn(tmp); err != nil {
		return 0, err
	}
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	winReadOnlyTarget := runtime.GOOS == "windows" && hasExistingPerm && (keepPerm&0200) == 0
	if hasExistingPerm && !winReadOnlyTarget {
		if err := tmp.Chmod(keepPerm); err != nil {
			return 0, err
		}
	}
	info, err := tmp.Stat()
	if err != nil {
		return 0, err
	}
	sz := info.Size()
	if err := tmp.Sync(); err != nil {
		return 0, err
	}
	if err := tmp.Close(); err != nil {
		return 0, err
	}
	if winReadOnlyTarget {
		_ = os.Chmod(destPath, 0600)
	}
	if err := os.Rename(tmpName, destPath); err != nil {
		if winReadOnlyTarget {
			_ = os.Chmod(destPath, keepPerm)
		}
		return 0, err
	}
	if winReadOnlyTarget {
		if err := os.Chmod(destPath, keepPerm); err != nil {
			return 0, err
		}
	}
	ok = true
	return sz, nil
}

type countWriter struct {
	w io.Writer
	n int64
}

func (c *countWriter) Write(p []byte) (int, error) {
	n, err := c.w.Write(p)
	c.n += int64(n)
	return n, err
}

func openFileInterruptible(ctx context.Context, path string) (*os.File, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if fi, err := os.Lstat(path); err == nil && fi.Mode().IsRegular() {
		return os.Open(path)
	}
	type openRes struct {
		f   *os.File
		err error
	}
	ch := make(chan openRes, 1)
	go func() {
		f, err := os.Open(path)
		ch <- openRes{f: f, err: err}
	}()
	select {
	case res := <-ch:
		return res.f, res.err
	case <-ctx.Done():
		go func() {
			if res := <-ch; res.f != nil {
				_ = res.f.Close()
			}
		}()
		return nil, ctx.Err()
	}
}

func openArchiveSource(path string, maxMem int64) (f *os.File, mapped []byte, cleanup func(), err error) {
	f, err = os.Open(path)
	if err != nil {
		return nil, nil, nil, err
	}
	const idxSlack = int64(64<<20 + 4096)
	maxBytes := int64(math.MaxInt64)
	if maxMem < math.MaxInt64-idxSlack {
		maxBytes = maxMem + idxSlack
	}
	if fi, stErr := f.Stat(); stErr == nil && fi.Mode().IsRegular() && fi.Size() >= mmapThreshold && fi.Size() <= maxBytes {
		if data, unmap, ok := mmapReadOnly(f, fi.Size()); ok {
			var once sync.Once
			return f, data, func() {
				once.Do(func() {
					unmap()
					_ = f.Close()
				})
			}, nil
		}
	}
	var once sync.Once
	return f, nil, func() { once.Do(func() { _ = f.Close() }) }, nil
}

func main() {
	if len(os.Args) < 2 {
		failUsage()
	}
	switch os.Args[1] {
	case "-h", "--help", "help":
		printUsage(os.Stdout)
		return
	case "-V", "--version", "version":
		fmt.Printf("zz %s (%s %s/%s, simd=%v)\n", resolvedVersion(), runtime.Version(), runtime.GOOS, runtime.GOARCH, zz.SIMDEnabled())
		return
	}

	cmd := os.Args[1]
	level := zz.LevelDefault
	openZips := false
	strictPaths := false
	workers := runtime.NumCPU()
	maxMem := min(int64(2<<30), int64(uint(math.MaxInt)>>2))
	quiet := false
	fastEffort := 1
	staticANS := false

	var posArgs []string
	args := os.Args[2:]
	endFlags := false
	for i := 0; i < len(args); i++ {
		a := args[i]
		if endFlags {
			posArgs = append(posArgs, a)
			continue
		}
		switch {
		case a == "--":
			endFlags = true
		case a == "-h" || a == "--help":
			printUsage(os.Stdout)
			return
		case a == "-V" || a == "--version":
			fmt.Printf("zz %s (%s %s/%s, simd=%v)\n", resolvedVersion(), runtime.Version(), runtime.GOOS, runtime.GOARCH, zz.SIMDEnabled())
			return
		case a == "-1":
			level = zz.LevelFast
		case a == "-2":
			level = zz.LevelDefault
		case a == "-3":
			level = zz.LevelBest
		case a == "-z" || a == "--open-zips":
			openZips = true
		case a == "--strict-paths":
			strictPaths = true
		case a == "--static-ans":
			staticANS = true
		case a == "--fast-effort":
			if i+1 >= len(args) {
				failUsage()
			}
			i++
			v, err := strconv.Atoi(args[i])
			if err != nil || (v != 1 && v != 2) {
				failUsage()
			}
			fastEffort = v
		case strings.HasPrefix(a, "--fast-effort="):
			v, err := strconv.Atoi(strings.TrimPrefix(a, "--fast-effort="))
			if err != nil || (v != 1 && v != 2) {
				failUsage()
			}
			fastEffort = v
		case a == "-q" || a == "--quiet":
			quiet = true
		case a == "-j":
			if i+1 >= len(args) {
				failUsage()
			}
			i++
			v, err := strconv.Atoi(args[i])
			if err != nil || v <= 0 {
				failUsage()
			}
			workers = v
		case strings.HasPrefix(a, "-j="):
			v, err := strconv.Atoi(strings.TrimPrefix(a, "-j="))
			if err != nil || v <= 0 {
				failUsage()
			}
			workers = v
		case len(a) > 2 && strings.HasPrefix(a, "-j"):
			v, err := strconv.Atoi(a[2:])
			if err != nil || v <= 0 {
				failUsage()
			}
			workers = v
		case a == "--max-memory":
			if i+1 >= len(args) {
				failUsage()
			}
			i++
			sz, err := parseByteSize(args[i])
			if err != nil {
				fmt.Fprintf(os.Stderr, "zz: %v\n", err)
				os.Exit(2)
			}
			maxMem = sz
		case strings.HasPrefix(a, "--max-memory="):
			sz, err := parseByteSize(strings.TrimPrefix(a, "--max-memory="))
			if err != nil {
				fmt.Fprintf(os.Stderr, "zz: %v\n", err)
				os.Exit(2)
			}
			maxMem = sz
		case len(a) > 2 && a[0] == '-' && a[1] != '-':
			for _, ch := range a[1:] {
				switch ch {
				case '1':
					level = zz.LevelFast
				case '2':
					level = zz.LevelDefault
				case '3':
					level = zz.LevelBest
				case 'z':
					openZips = true
				case 'q':
					quiet = true
				case 'h':
					printUsage(os.Stdout)
					return
				case 'V':
					fmt.Printf("zz %s (%s %s/%s, simd=%v)\n", resolvedVersion(), runtime.Version(), runtime.GOOS, runtime.GOARCH, zz.SIMDEnabled())
					return
				default:
					fmt.Fprintf(os.Stderr, "zz: unknown flag %q\n", a)
					failUsage()
				}
			}
		case len(a) > 1 && a[0] == '-':
			fmt.Fprintf(os.Stderr, "zz: unknown flag %q\n", a)
			failUsage()
		default:
			posArgs = append(posArgs, a)
		}
	}

	if os.Getenv("GOMEMLIMIT") == "" && maxMem >= 64<<20 && maxMem < math.MaxInt64/2 {
		debug.SetMemoryLimit(maxMem + maxMem/8)
	}
	if os.Getenv("GOGC") == "" {
		isFastEncode := (cmd == "c" || cmd == "s" || cmd == "compress") && level == zz.LevelFast
		if isFastEncode && maxMem >= 512<<20 {
			debug.SetGCPercent(300)
		} else {
			debug.SetGCPercent(75)
		}
	}

	ctx, stop := signal.NotifyContext(context.Background(), notifySignals()...)
	defer stop()
	stopReset := context.AfterFunc(ctx, stop)
	defer stopReset()

	opts := []zz.Option{
		zz.WithLevel(level),
		zz.WithFastEffort(fastEffort),
		zz.WithStaticANS(staticANS),
		zz.WithWorkers(workers),
		zz.WithZipOpen(openZips),
		zz.WithStrictPaths(strictPaths),
		zz.WithMaxMemory(maxMem),
		zz.WithContext(ctx),
	}
	if !quiet {
		opts = append(opts, zz.WithWarningHandler(func(msg string) {
			fmt.Fprintln(os.Stderr, msg)
		}))
	}

	switch cmd {
	case "c":
		if len(posArgs) != 2 {
			failUsage()
		}
		archPath, inPath := posArgs[0], posArgs[1]
		if archiveInsideInput(archPath, inPath) {
			fmt.Fprintf(os.Stderr, "zz c error: output archive %q must not reside inside input path %q\n", archPath, inPath)
			os.Exit(1)
		}
		if stIn, err1 := os.Stat(inPath); err1 == nil {
			if stArch, err2 := os.Lstat(archPath); err2 == nil && os.SameFile(stIn, stArch) {
				fmt.Fprintf(os.Stderr, "zz c error: output archive %q and input %q refer to the same file\n", archPath, inPath)
				os.Exit(1)
			}
		}
		t0 := time.Now()
		sz, err := writeFileAtomic(ctx, archPath, func(w io.Writer) error {
			return zz.PackDir(w, inPath, opts...)
		})
		if err != nil {
			fmt.Fprintf(os.Stderr, "zz c error: %v\n", err)
			os.Exit(1)
		}
		if !quiet {
			fmt.Fprintf(os.Stderr, "packed -> %.2f MB in %v\n", float64(sz)/1e6, time.Since(t0).Round(time.Millisecond))
		}

	case "x":
		if len(posArgs) < 2 {
			failUsage()
		}
		archPath, outDir := posArgs[0], posArgs[1]
		filters := posArgs[2:]
		for _, flt := range filters {
			if strings.TrimSpace(flt) == "" {
				fmt.Fprintf(os.Stderr, "zz x error: empty path filter argument\n")
				os.Exit(2)
			}
		}
		t0 := time.Now()
		var f *os.File
		var mapped []byte
		var cleanup func()
		var err error
		if len(filters) == 0 {
			f, mapped, cleanup, err = openArchiveSource(archPath, min(maxMem/2, int64(256<<20)))
		} else {
			f, err = os.Open(archPath)
			if err == nil {
				cleanup = func() { _ = f.Close() }
			}
		}
		if err != nil {
			fmt.Fprintf(os.Stderr, "zz x open error: %v\n", err)
			os.Exit(1)
		}
		defer cleanup()

		if mapped != nil && len(filters) == 0 {
			// Only take the in-memory UnpackBytes shortcut when the front index confirms total
			// uncompressed output fits comfortably inside single-solid memory headroom.
			singleCap := uint64(min(maxMem/2, int64(256<<20)))
			canInMem := false
			if listed, lErr := zz.ListArchive(bytes.NewReader(mapped), opts...); lErr == nil {
				var totU uint64
				canInMem = true
				for _, e := range listed {
					if e.Size < 0 || uint64(e.Size) > singleCap-totU {
						canInMem = false
						break
					}
					totU += uint64(e.Size)
				}
			}
			if canInMem {
				files, uErr := zz.UnpackBytes(mapped, opts...)
				if uErr == nil {
					cleanup()
					mapped = nil
					if err := zz.ExtractDir(outDir, files, opts...); err != nil {
						fmt.Fprintf(os.Stderr, "zz x write error: %v\n", err)
						os.Exit(1)
					}
					if !quiet {
						fmt.Fprintf(os.Stderr, "unpacked %s -> %s in %v\n", archPath, outDir, time.Since(t0).Round(time.Millisecond))
					}
					return
				}
			}
			// Unmap before streaming disk extraction via f!
			cleanup()
			mapped = nil
			f, err = os.Open(archPath)
			if err != nil {
				fmt.Fprintf(os.Stderr, "zz x open error: %v\n", err)
				os.Exit(1)
			}
			defer f.Close()
		}

		xOpts := opts
		if len(filters) > 0 {
			xOpts = append(append([]zz.Option(nil), opts...), zz.WithPathFilter(filters...))
		}
		stopIn := context.AfterFunc(ctx, func() { _ = f.Close() })
		err = zz.UnpackDir(f, outDir, xOpts...)
		stopIn()
		if err != nil {
			if err == zz.ErrNoMatch {
				fmt.Fprintf(os.Stderr, "zz x error: no archive entries matched %v\n", filters)
			} else {
				fmt.Fprintf(os.Stderr, "zz x unpack error: %v\n", err)
			}
			os.Exit(1)
		}
		if !quiet {
			fmt.Fprintf(os.Stderr, "unpacked %s -> %s in %v\n", archPath, outDir, time.Since(t0).Round(time.Millisecond))
		}

	case "l":
		if len(posArgs) != 1 {
			failUsage()
		}
		f, err := os.Open(posArgs[0])
		if err != nil {
			fmt.Fprintf(os.Stderr, "zz l error: %v\n", err)
			os.Exit(1)
		}
		defer f.Close()
		stopIn := context.AfterFunc(ctx, func() { _ = f.Close() })
		entries, err := zz.ListArchive(f, opts...)
		stopIn()
		if err != nil {
			fmt.Fprintf(os.Stderr, "zz l error: %v\n", err)
			os.Exit(1)
		}
		var total uint64
		fileCount := 0
		for _, e := range entries {
			ts := "                   "
			if !e.ModTime.IsZero() {
				ts = e.ModTime.UTC().Format("2006-01-02 15:04:05")
			}
			if e.Mode.IsDir() {
				fmt.Printf("d%04o %10s  %s  %s/\n", e.Mode.Perm(), "-", ts, safeDisplayPath(e.Path))
			} else {
				fmt.Printf("-%04o %10d  %s  %s\n", e.Mode.Perm(), e.Size, ts, safeDisplayPath(e.Path))
				if e.Size > 0 {
					if uint64(e.Size) > math.MaxUint64-total {
						total = math.MaxUint64
					} else {
						total += uint64(e.Size)
					}
				}
				fileCount++
			}
		}
		fmt.Printf("----- %10d  (%d files)\n", total, fileCount)

	case "t":
		if len(posArgs) != 1 {
			failUsage()
		}
		t0 := time.Now()
		f, mapped, cleanup, err := openArchiveSource(posArgs[0], min(maxMem/2, int64(256<<20)))
		if err != nil {
			fmt.Fprintf(os.Stderr, "zz t error: %v\n", err)
			os.Exit(1)
		}
		defer cleanup()

		var src io.Reader = f
		var stopIn func() bool
		if mapped != nil {
			src = bytes.NewReader(mapped)
		} else {
			stopIn = context.AfterFunc(ctx, func() { _ = f.Close() })
		}
		fileCount, total, err := zz.VerifyArchive(src, opts...)
		if stopIn != nil {
			stopIn()
		}
		if err != nil {
			fmt.Fprintf(os.Stderr, "zz t FAILED: %v\n", err)
			os.Exit(1)
		}
		if !quiet {
			fmt.Fprintf(os.Stderr, "OK: %d files (%.2f MB) verified in %v\n", fileCount, float64(total)/1e6, time.Since(t0).Round(time.Millisecond))
		}

	case "s", "compress":
		if len(posArgs) > 2 {
			failUsage()
		}
		if len(posArgs) == 2 && posArgs[0] != "-" && posArgs[1] != "-" {
			if stIn, e1 := os.Stat(posArgs[0]); e1 == nil {
				if stOut, e2 := os.Lstat(posArgs[1]); e2 == nil && os.SameFile(stIn, stOut) {
					fmt.Fprintf(os.Stderr, "zz s error: input and output refer to the same file %q\n", posArgs[0])
					os.Exit(1)
				}
			}
		} else if len(posArgs) >= 1 && posArgs[0] != "-" && (len(posArgs) == 1 || posArgs[1] == "-") {
			if stIn, e1 := os.Stat(posArgs[0]); e1 == nil {
				if stOut, e2 := os.Stdout.Stat(); e2 == nil && stOut.Mode().IsRegular() && os.SameFile(stIn, stOut) {
					fmt.Fprintf(os.Stderr, "zz s error: input and stdout refer to the same file %q\n", posArgs[0])
					os.Exit(1)
				}
			}
		}
		var in io.Reader = newInterruptibleReader(ctx, os.Stdin)
		closeInput := func() {}
		if len(posArgs) >= 1 && posArgs[0] != "-" {
			f, err := openFileInterruptible(ctx, posArgs[0])
			if err != nil {
				if errors.Is(err, context.Canceled) {
					fmt.Fprintln(os.Stderr, "zz: interrupted")
					os.Exit(130)
				}
				fmt.Fprintf(os.Stderr, "zz s open error: %v\n", err)
				os.Exit(1)
			}
			stopIn := context.AfterFunc(ctx, func() { _ = f.Close() })
			in = f
			var once sync.Once
			closeInput = func() {
				once.Do(func() {
					stopIn()
					_ = f.Close()
				})
			}
			defer closeInput()
		}
		runCompress := func(out io.Writer) error {
			defer closeInput()
			zw, err := zz.NewWriter(out, opts...)
			if err != nil {
				return err
			}
			if _, err := io.Copy(zw, in); err != nil {
				if ctx.Err() != nil {
					return ctx.Err()
				}
				return err
			}
			return zw.Close()
		}
		if len(posArgs) >= 2 && posArgs[1] != "-" {
			if _, err := writeFileAtomic(ctx, posArgs[1], runCompress); err != nil {
				if errors.Is(err, context.Canceled) {
					fmt.Fprintln(os.Stderr, "zz: interrupted")
					os.Exit(130)
				}
				fmt.Fprintf(os.Stderr, "zz s error: %v\n", err)
				os.Exit(1)
			}
		} else {
			if err := runCompress(os.Stdout); err != nil {
				if errors.Is(err, context.Canceled) {
					fmt.Fprintln(os.Stderr, "zz: interrupted")
					os.Exit(130)
				}
				fmt.Fprintf(os.Stderr, "zz s error: %v\n", err)
				os.Exit(1)
			}
		}

	case "d", "decompress":
		if len(posArgs) > 2 {
			failUsage()
		}
		if len(posArgs) == 2 && posArgs[0] != "-" && posArgs[1] != "-" {
			if stIn, e1 := os.Stat(posArgs[0]); e1 == nil {
				if stOut, e2 := os.Lstat(posArgs[1]); e2 == nil && os.SameFile(stIn, stOut) {
					fmt.Fprintf(os.Stderr, "zz d error: input and output refer to the same file %q\n", posArgs[0])
					os.Exit(1)
				}
			}
		} else if len(posArgs) >= 1 && posArgs[0] != "-" && (len(posArgs) == 1 || posArgs[1] == "-") {
			if stIn, e1 := os.Stat(posArgs[0]); e1 == nil {
				if stOut, e2 := os.Stdout.Stat(); e2 == nil && stOut.Mode().IsRegular() && os.SameFile(stIn, stOut) {
					fmt.Fprintf(os.Stderr, "zz d error: input and stdout refer to the same file %q\n", posArgs[0])
					os.Exit(1)
				}
			}
		}
		var in io.Reader = newInterruptibleReader(ctx, os.Stdin)
		var mappedIn []byte
		closeInput := func() {}
		if len(posArgs) >= 1 && posArgs[0] != "-" {
			f, err := openFileInterruptible(ctx, posArgs[0])
			if err != nil {
				if errors.Is(err, context.Canceled) {
					fmt.Fprintln(os.Stderr, "zz: interrupted")
					os.Exit(130)
				}
				fmt.Fprintf(os.Stderr, "zz d open error: %v\n", err)
				os.Exit(1)
			}
			var unmapFn func()
			var stopIn func() bool
			if fi, stErr := f.Stat(); stErr == nil && fi.Mode().IsRegular() && fi.Size() >= mmapThreshold && fi.Size() <= maxMem {
				if data, unmap, ok := mmapReadOnly(f, fi.Size()); ok {
					mappedIn = data
					unmapFn = unmap
				}
			}
			if mappedIn == nil {
				stopIn = context.AfterFunc(ctx, func() { _ = f.Close() })
				in = f
			}
			var once sync.Once
			closeInput = func() {
				once.Do(func() {
					if stopIn != nil {
						stopIn()
					}
					if unmapFn != nil {
						unmapFn()
					}
					_ = f.Close()
				})
			}
			defer closeInput()
		}
		runDecompress := func(out io.Writer) error {
			defer closeInput()
			var src io.Reader = in
			if mappedIn != nil {
				src = bytes.NewReader(mappedIn)
			}
			zr, err := zz.NewReader(src, opts...)
			if err != nil {
				return err
			}
			defer zr.Close()
			_, err = io.Copy(out, zr)
			return err
		}
		if len(posArgs) >= 2 && posArgs[1] != "-" {
			if _, err := writeFileAtomic(ctx, posArgs[1], runDecompress); err != nil {
				fmt.Fprintf(os.Stderr, "zz d error: %v\n", err)
				os.Exit(1)
			}
		} else {
			if err := runDecompress(os.Stdout); err != nil {
				fmt.Fprintf(os.Stderr, "zz d error: %v\n", err)
				os.Exit(1)
			}
		}

	default:
		failUsage()
	}
}
