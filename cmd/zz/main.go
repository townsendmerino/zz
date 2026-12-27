package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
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
	"syscall"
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
  zz s [flags] [input|-] [output|-]              Compress single stream
  zz d [flags] [input|-] [output|-]              Decompress single or concatenated stream

Other commands:
  zz version                                     Print version, toolchain, and SIMD status
  zz help                                        Show this help text

Flags:
  -1, -2, -3              Compression level: Fast (-1), Default (-2), Best (-3)
  -z, --open-zips         Losslessly decompose .zip/.jar/.whl DEFLATE entries for dedup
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

func parseByteSize(s string) (int64, error) {
	s = strings.TrimSpace(s)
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
	} {
		if strings.HasSuffix(upper, suf.k) {
			mult = suf.m
			s = strings.TrimSpace(s[:len(s)-len(suf.k)])
			break
		}
	}
	v, err := strconv.ParseInt(s, 10, 64)
	if err != nil || v <= 0 || v > math.MaxInt64/mult {
		return 0, fmt.Errorf("invalid byte size %q", s)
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

func createTempRespectUmask(dir string) (*os.File, error) {
	var rnd [8]byte
	for range 8 {
		_, _ = rand.Read(rnd[:])
		name := filepath.Join(dir, ".zz-tmp-"+hex.EncodeToString(rnd[:]))
		f, err := os.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0666)
		if err == nil {
			return f, nil
		}
		if !os.IsExist(err) {
			return nil, err
		}
	}
	return os.CreateTemp(dir, ".zz-tmp-*")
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
	tmp, err := createTempRespectUmask(dir)
	if err != nil {
		return 0, err
	}
	tmpName := tmp.Name()
	ok := false
	defer func() {
		if !ok {
			_ = tmp.Close()
			_ = os.Remove(tmpName)
		}
	}()

	if err := fn(tmp); err != nil {
		return 0, err
	}
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	if hasExistingPerm {
		if err := tmp.Chmod(keepPerm); err != nil {
			return 0, err
		}
	}
	info, err := tmp.Stat()
	if err != nil {
		return 0, err
	}
	sz := info.Size()
	if err := tmp.Close(); err != nil {
		return 0, err
	}
	if err := os.Rename(tmpName, destPath); err != nil {
		return 0, err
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

func matchesFilter(p string, filters []string) bool {
	if len(filters) == 0 {
		return true
	}
	for _, flt := range filters {
		trimmed := strings.TrimSpace(flt)
		if trimmed == "" {
			continue
		}
		clean := strings.Trim(filepath.ToSlash(trimmed), "/")
		if clean == "." || p == clean || strings.HasPrefix(p, clean+"/") {
			return true
		}
	}
	return false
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
			return f, data, func() {
				unmap()
				_ = f.Close()
			}, nil
		}
	}
	return f, nil, func() { _ = f.Close() }, nil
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
	workers := runtime.NumCPU()
	maxMem := int64(2 << 30)
	quiet := false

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
		case len(a) > 1 && a[0] == '-':
			fmt.Fprintf(os.Stderr, "zz: unknown flag %q\n", a)
			failUsage()
		default:
			posArgs = append(posArgs, a)
		}
	}

	if os.Getenv("GOGC") == "" {
		debug.SetGCPercent(50)
	}
	if os.Getenv("GOMEMLIMIT") == "" && maxMem > 0 && maxMem < math.MaxInt64/2 {
		debug.SetMemoryLimit(maxMem)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	opts := []zz.Option{
		zz.WithLevel(level),
		zz.WithWorkers(workers),
		zz.WithZipOpen(openZips),
		zz.WithMaxMemory(maxMem),
		zz.WithContext(ctx),
	}

	switch cmd {
	case "c":
		if len(posArgs) != 2 {
			failUsage()
		}
		archPath, inPath := posArgs[0], posArgs[1]
		if absArch, err1 := filepath.Abs(archPath); err1 == nil {
			if absIn, err2 := filepath.Abs(inPath); err2 == nil {
				if absArch == absIn || strings.HasPrefix(absArch, absIn+string(filepath.Separator)) {
					fmt.Fprintf(os.Stderr, "zz c error: output archive %q must not reside inside input path %q\n", archPath, inPath)
					os.Exit(1)
				}
			}
		}
		t0 := time.Now()
		sz, err := writeFileAtomic(ctx, archPath, func(w io.Writer) error {
			resolvedIn := inPath
			if r, rErr := filepath.EvalSymlinks(inPath); rErr == nil {
				resolvedIn = r
			}
			if fi, stErr := os.Lstat(resolvedIn); stErr == nil && !fi.IsDir() && fi.Mode().IsRegular() && fi.Size() >= mmapThreshold && fi.Size() <= maxMem {
				inF, oErr := os.Open(resolvedIn)
				if oErr == nil {
					defer inF.Close()
					if fi2, stErr2 := inF.Stat(); stErr2 == nil && fi2.Mode().IsRegular() && fi2.Size() == fi.Size() {
						if mapped, unmap, ok := mmapReadOnly(inF, fi2.Size()); ok {
							defer unmap()
							return zz.PackFiles(w, []zz.File{{
								Path:    filepath.Base(resolvedIn),
								Data:    mapped,
								Mode:    fi2.Mode().Perm(),
								ModTime: fi2.ModTime().UTC().Truncate(time.Second),
							}}, opts...)
						}
					}
				}
			}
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
		f, mapped, cleanup, err := openArchiveSource(archPath, maxMem)
		if err != nil {
			fmt.Fprintf(os.Stderr, "zz x open error: %v\n", err)
			os.Exit(1)
		}
		defer cleanup()

		var files []zz.File
		if mapped != nil {
			files, err = zz.UnpackBytes(mapped, opts...)
		} else {
			stopIn := context.AfterFunc(ctx, func() { _ = f.Close() })
			files, err = zz.UnpackFiles(f, opts...)
			stopIn()
		}
		if err != nil {
			fmt.Fprintf(os.Stderr, "zz x unpack error: %v\n", err)
			os.Exit(1)
		}
		if len(filters) > 0 {
			selected := files[:0]
			for _, fl := range files {
				if matchesFilter(fl.Path, filters) {
					selected = append(selected, fl)
				}
			}
			if len(selected) == 0 {
				fmt.Fprintf(os.Stderr, "zz x error: no archive entries matched %v\n", filters)
				os.Exit(1)
			}
			files = selected
		}
		if err := zz.ExtractDir(outDir, files, opts...); err != nil {
			fmt.Fprintf(os.Stderr, "zz x write error: %v\n", err)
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
		var total int64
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
				total += e.Size
				fileCount++
			}
		}
		fmt.Printf("----- %10d  (%d files)\n", total, fileCount)

	case "t":
		if len(posArgs) != 1 {
			failUsage()
		}
		t0 := time.Now()
		f, mapped, cleanup, err := openArchiveSource(posArgs[0], maxMem)
		if err != nil {
			fmt.Fprintf(os.Stderr, "zz t error: %v\n", err)
			os.Exit(1)
		}
		defer cleanup()

		var files []zz.File
		if mapped != nil {
			files, err = zz.UnpackBytes(mapped, opts...)
		} else {
			stopIn := context.AfterFunc(ctx, func() { _ = f.Close() })
			files, err = zz.UnpackFiles(f, opts...)
			stopIn()
		}
		if err != nil {
			fmt.Fprintf(os.Stderr, "zz t FAILED: %v\n", err)
			os.Exit(1)
		}
		var total int64
		fileCount := 0
		for _, fl := range files {
			if !fl.Mode.IsDir() {
				total += int64(len(fl.Data))
				fileCount++
			}
		}
		if !quiet {
			fmt.Fprintf(os.Stderr, "OK: %d files (%.2f MB) verified in %v\n", fileCount, float64(total)/1e6, time.Since(t0).Round(time.Millisecond))
		}

	case "s", "compress":
		if len(posArgs) > 2 {
			failUsage()
		}
		var in io.Reader = os.Stdin
		var mappedIn []byte
		if len(posArgs) >= 1 && posArgs[0] != "-" {
			f, err := os.Open(posArgs[0])
			if err != nil {
				fmt.Fprintf(os.Stderr, "zz s open error: %v\n", err)
				os.Exit(1)
			}
			defer f.Close()
			if fi, stErr := f.Stat(); stErr == nil && fi.Mode().IsRegular() && fi.Size() >= mmapThreshold {
				if data, unmap, ok := mmapReadOnly(f, fi.Size()); ok {
					defer unmap()
					mappedIn = data
				}
			}
			if mappedIn == nil {
				stopIn := context.AfterFunc(ctx, func() { _ = f.Close() })
				defer stopIn()
				in = f
			}
		}
		runCompress := func(out io.Writer) error {
			if mappedIn != nil {
				return zz.CompressTo(out, mappedIn, opts...)
			}
			zw, err := zz.NewWriter(out, opts...)
			if err != nil {
				return err
			}
			if _, err := io.Copy(zw, in); err != nil {
				return err
			}
			return zw.Close()
		}
		if len(posArgs) >= 2 && posArgs[1] != "-" {
			if _, err := writeFileAtomic(ctx, posArgs[1], runCompress); err != nil {
				fmt.Fprintf(os.Stderr, "zz s error: %v\n", err)
				os.Exit(1)
			}
		} else {
			if err := runCompress(os.Stdout); err != nil {
				fmt.Fprintf(os.Stderr, "zz s error: %v\n", err)
				os.Exit(1)
			}
		}

	case "d", "decompress":
		if len(posArgs) > 2 {
			failUsage()
		}
		var in io.Reader = os.Stdin
		var mappedIn []byte
		if len(posArgs) >= 1 && posArgs[0] != "-" {
			f, err := os.Open(posArgs[0])
			if err != nil {
				fmt.Fprintf(os.Stderr, "zz d open error: %v\n", err)
				os.Exit(1)
			}
			defer f.Close()
			if fi, stErr := f.Stat(); stErr == nil && fi.Mode().IsRegular() && fi.Size() >= mmapThreshold {
				if data, unmap, ok := mmapReadOnly(f, fi.Size()); ok {
					defer unmap()
					mappedIn = data
				}
			}
			if mappedIn == nil {
				stopIn := context.AfterFunc(ctx, func() { _ = f.Close() })
				defer stopIn()
				in = f
			}
		}
		runDecompress := func(out io.Writer) error {
			var src io.Reader = in
			if mappedIn != nil {
				src = newByteSliceReader(mappedIn)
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

type byteSliceReader struct {
	b   []byte
	pos int
}

func newByteSliceReader(b []byte) *byteSliceReader {
	return &byteSliceReader{b: b}
}

func (r *byteSliceReader) Read(p []byte) (int, error) {
	if r.pos >= len(r.b) {
		return 0, io.EOF
	}
	n := copy(p, r.b[r.pos:])
	r.pos += n
	return n, nil
}

func (r *byteSliceReader) ReadByte() (byte, error) {
	if r.pos >= len(r.b) {
		return 0, io.EOF
	}
	b := r.b[r.pos]
	r.pos++
	return b, nil
}
