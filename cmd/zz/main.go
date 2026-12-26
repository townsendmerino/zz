package main

import (
	"bytes"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/townsendmerino/zz"
)

func usage() {
	fmt.Fprintf(os.Stderr, `zz - content-aware multi-lane archiver & compressor (SIMD=%v)

Archive commands:
  zz c [-1|-2|-3] [-z] [-j N] <archive.zz> <input_path>   Create archive from file or directory
  zz x [-j N] <archive.zz> <output_dir>                   Extract archive into directory
  zz l <archive.zz>                                       List archive contents
  zz t [-j N] <archive.zz>                                Test archive integrity & checksums

Stream commands:
  zz s [-1|-2|-3] [-j N] [input|-] [output|-]             Compress stream
  zz d [-j N] [input|-] [output|-]                        Decompress stream
`, zz.SIMDEnabled())
	os.Exit(2)
}

func safeDisplayPath(p string) string {
	for _, r := range p {
		if !unicode.IsPrint(r) {
			return strconv.Quote(p)
		}
	}
	return p
}

// writeFileAtomic writes via a temporary file in the destination directory, sets mode 0644,
// and atomically renames it while refusing to clobber existing symlinks.
func writeFileAtomic(destPath string, fn func(w io.Writer) error) (int64, error) {
	if fi, err := os.Lstat(destPath); err == nil && (fi.Mode()&os.ModeSymlink) != 0 {
		return 0, fmt.Errorf("refusing to overwrite symlink %q", destPath)
	}
	dir := filepath.Dir(destPath)
	if err := os.MkdirAll(dir, 0755); err != nil {
		return 0, err
	}
	tmp, err := os.CreateTemp(dir, ".zz-tmp-*")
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
	info, err := tmp.Stat()
	if err != nil {
		return 0, err
	}
	sz := info.Size()
	if err := tmp.Close(); err != nil {
		return 0, err
	}
	_ = os.Chmod(tmpName, 0644)
	if err := os.Rename(tmpName, destPath); err != nil {
		return 0, err
	}
	ok = true
	return sz, nil
}

func main() {
	if len(os.Args) < 2 {
		usage()
	}
	cmd := os.Args[1]
	level := zz.LevelDefault
	openZips := false
	workers := runtime.NumCPU()

	var posArgs []string
	args := os.Args[2:]
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch a {
		case "-1":
			level = zz.LevelFast
		case "-2":
			level = zz.LevelDefault
		case "-3":
			level = zz.LevelBest
		case "-z", "--open-zips":
			openZips = true
		case "-j":
			if i+1 >= len(args) {
				usage()
			}
			i++
			v, err := strconv.Atoi(args[i])
			if err != nil || v <= 0 {
				usage()
			}
			workers = v
		default:
			posArgs = append(posArgs, a)
		}
	}

	opts := []zz.Option{
		zz.WithLevel(level),
		zz.WithWorkers(workers),
		zz.WithZipOpen(openZips),
		zz.WithMaxMemory(2 << 30),
	}

	switch cmd {
	case "c":
		if len(posArgs) != 2 {
			usage()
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
		sz, err := writeFileAtomic(archPath, func(w io.Writer) error {
			return zz.PackDir(w, inPath, opts...)
		})
		if err != nil {
			fmt.Fprintf(os.Stderr, "zz c error: %v\n", err)
			os.Exit(1)
		}
		dt := time.Since(t0)
		fmt.Fprintf(os.Stderr, "packed -> %.2f MB in %v\n", float64(sz)/1e6, dt.Round(time.Millisecond))

	case "x":
		if len(posArgs) != 2 {
			usage()
		}
		archPath, outDir := posArgs[0], posArgs[1]
		t0 := time.Now()
		data, err := os.ReadFile(archPath)
		if err != nil {
			fmt.Fprintf(os.Stderr, "zz x read error: %v\n", err)
			os.Exit(1)
		}
		if err := zz.UnpackDir(bytes.NewReader(data), outDir, opts...); err != nil {
			fmt.Fprintf(os.Stderr, "zz x unpack error: %v\n", err)
			os.Exit(1)
		}
		dt := time.Since(t0)
		fmt.Fprintf(os.Stderr, "unpacked %s -> %s in %v\n", archPath, outDir, dt.Round(time.Millisecond))

	case "l":
		if len(posArgs) != 1 {
			usage()
		}
		data, err := os.ReadFile(posArgs[0])
		if err != nil {
			fmt.Fprintf(os.Stderr, "zz l error: %v\n", err)
			os.Exit(1)
		}
		arch, err := zz.OpenArchive(data, opts...)
		if err != nil {
			fmt.Fprintf(os.Stderr, "zz l error: %v\n", err)
			os.Exit(1)
		}
		var total int64
		files := arch.Files()
		for _, f := range files {
			fmt.Printf("%04o %10d  %s\n", f.Mode.Perm(), len(f.Data), safeDisplayPath(f.Path))
			total += int64(len(f.Data))
		}
		fmt.Printf("---- %10d  (%d files)\n", total, len(files))

	case "t":
		if len(posArgs) != 1 {
			usage()
		}
		t0 := time.Now()
		data, err := os.ReadFile(posArgs[0])
		if err != nil {
			fmt.Fprintf(os.Stderr, "zz t error: %v\n", err)
			os.Exit(1)
		}
		files, err := zz.UnpackFiles(bytes.NewReader(data), opts...)
		if err != nil {
			fmt.Fprintf(os.Stderr, "zz t FAILED: %v\n", err)
			os.Exit(1)
		}
		var total int64
		for _, f := range files {
			total += int64(len(f.Data))
		}
		fmt.Fprintf(os.Stderr, "OK: %d files (%.2f MB) verified in %v\n", len(files), float64(total)/1e6, time.Since(t0).Round(time.Millisecond))

	case "s", "compress":
		var in io.Reader = os.Stdin
		if len(posArgs) >= 1 && posArgs[0] != "-" {
			f, err := os.Open(posArgs[0])
			if err != nil {
				fmt.Fprintf(os.Stderr, "zz s open error: %v\n", err)
				os.Exit(1)
			}
			defer f.Close()
			in = f
		}
		runCompress := func(out io.Writer) error {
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
			if _, err := writeFileAtomic(posArgs[1], runCompress); err != nil {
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
		var in io.Reader = os.Stdin
		if len(posArgs) >= 1 && posArgs[0] != "-" {
			f, err := os.Open(posArgs[0])
			if err != nil {
				fmt.Fprintf(os.Stderr, "zz d open error: %v\n", err)
				os.Exit(1)
			}
			defer f.Close()
			in = f
		}
		runDecompress := func(out io.Writer) error {
			zr, err := zz.NewReader(in, opts...)
			if err != nil {
				return err
			}
			defer zr.Close()
			_, err = io.Copy(out, zr)
			return err
		}
		if len(posArgs) >= 2 && posArgs[1] != "-" {
			if _, err := writeFileAtomic(posArgs[1], runDecompress); err != nil {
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
		usage()
	}
}
