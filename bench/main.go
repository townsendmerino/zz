package main

import (
	"archive/tar"
	"bytes"
	stdgzip "compress/gzip"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"time"

	"github.com/andybalholm/brotli"
	kanziio "github.com/flanglet/kanzi-go/v2/io"
	"github.com/klauspost/compress/s2"
	"github.com/klauspost/compress/zstd"
	"github.com/klauspost/pgzip"
	"github.com/minio/minlz"
	"github.com/pierrec/lz4/v4"
	"github.com/townsendmerino/zz"
)

type nopWriteCloser struct{ io.Writer }

func (nopWriteCloser) Close() error { return nil }

type nopReadCloser struct{ io.Reader }

func (nopReadCloser) Close() error { return nil }

type libResult struct {
	name     string
	compSize int
	ratioPct float64
	encMBps  float64
	decMBps  float64
}

type cliResult struct {
	name      string
	sizeBytes int64
	ratioPct  float64
	packSec   float64
	packMBps  float64
	unpackSec float64
	unpMBps   float64
}

func medianFloat(vals []float64) float64 {
	cp := slices.Clone(vals)
	slices.Sort(cp)
	return cp[len(cp)/2]
}

func buildInMemoryCorpora(goroot string, targetBytes int) (srcCorpus []byte, binCorpus []byte) {
	var tarBuf bytes.Buffer
	tw := tar.NewWriter(&tarBuf)
	srcRoot := filepath.Join(goroot, "src")
	var relPaths []string
	_ = filepath.WalkDir(srcRoot, func(p string, d fs.DirEntry, err error) error {
		if err == nil && d.Type().IsRegular() {
			if rel, rErr := filepath.Rel(srcRoot, p); rErr == nil {
				relPaths = append(relPaths, rel)
			}
		}
		return nil
	})
	slices.Sort(relPaths)
	for _, rel := range relPaths {
		if tarBuf.Len() >= targetBytes {
			break
		}
		full := filepath.Join(srcRoot, rel)
		data, err := os.ReadFile(full)
		if err != nil {
			continue
		}
		_ = tw.WriteHeader(&tar.Header{
			Name: filepath.ToSlash(rel),
			Mode: 0644,
			Size: int64(len(data)),
		})
		_, _ = tw.Write(data)
	}
	_ = tw.Close()
	srcBytes := tarBuf.Bytes()
	if len(srcBytes) > targetBytes {
		srcBytes = srcBytes[:targetBytes]
	}

	toolDir := filepath.Join(goroot, "pkg", "tool", runtime.GOOS+"_"+runtime.GOARCH)
	binCandidates := []string{
		filepath.Join(toolDir, "compile"),
		filepath.Join(goroot, "bin", "go"),
		filepath.Join(toolDir, "link"),
		filepath.Join(toolDir, "pprof"),
		filepath.Join(toolDir, "trace"),
		filepath.Join(toolDir, "vet"),
	}
	var binBuf bytes.Buffer
	for _, p := range binCandidates {
		if binBuf.Len() >= targetBytes {
			break
		}
		if b, err := os.ReadFile(p); err == nil {
			take := min(len(b), targetBytes-binBuf.Len())
			binBuf.Write(b[:take])
		}
	}
	return slices.Clone(srcBytes), slices.Clone(binBuf.Bytes())
}

func measureGoCodec(
	name string,
	raw []byte,
	iters int,
	encFn func(src []byte, dst []byte) ([]byte, error),
	decFn func(comp []byte, dst []byte) ([]byte, error),
) (libResult, error) {
	var compBuf, decBuf []byte
	var err error
	compBuf, err = encFn(raw, compBuf[:0])
	if err != nil {
		return libResult{}, fmt.Errorf("%s encode warmup: %w", name, err)
	}
	decBuf, err = decFn(compBuf, decBuf[:0])
	if err != nil {
		return libResult{}, fmt.Errorf("%s decode warmup: %w", name, err)
	}
	if !bytes.Equal(decBuf, raw) {
		return libResult{}, fmt.Errorf("%s round-trip mismatch (got %d want %d)", name, len(decBuf), len(raw))
	}

	encTimes := make([]float64, iters)
	decTimes := make([]float64, iters)
	for i := range iters {
		t0 := time.Now()
		compBuf, err = encFn(raw, compBuf[:0])
		if err != nil {
			return libResult{}, err
		}
		encTimes[i] = time.Since(t0).Seconds()

		t1 := time.Now()
		decBuf, err = decFn(compBuf, decBuf[:0])
		if err != nil {
			return libResult{}, err
		}
		decTimes[i] = time.Since(t1).Seconds()
	}

	rawMB := float64(len(raw)) / 1e6
	medEnc := medianFloat(encTimes)
	medDec := medianFloat(decTimes)
	return libResult{
		name:     name,
		compSize: len(compBuf),
		ratioPct: float64(len(compBuf)) * 100 / float64(len(raw)),
		encMBps:  rawMB / medEnc,
		decMBps:  rawMB / medDec,
	}, nil
}

func runGoLibraryBenchmarks(title string, raw []byte, zzOnly bool) {
	cpus := runtime.NumCPU()
	fmt.Printf("\n=== Go Library Peers — %s (%.2f MB, %d cores, simd=%v) ===\n",
		title, float64(len(raw))/1e6, cpus, zz.SIMDEnabled())
	fmt.Printf("%-34s | %9s | %7s | %12s | %12s\n",
		"Library / Mode", "Size (MB)", "Ratio", "Compress", "Decompress")
	fmt.Println(strings.Repeat("-", 86))

	type peerSpec struct {
		name  string
		iters int
		enc   func(src, dst []byte) ([]byte, error)
		dec   func(comp, dst []byte) ([]byte, error)
	}

	makeZstdSpec := func(label string, lvl zstd.EncoderLevel, iters int) peerSpec {
		return peerSpec{
			name:  label,
			iters: iters,
			enc: func(src, dst []byte) ([]byte, error) {
				buf := bytes.NewBuffer(dst[:0])
				zw, err := zstd.NewWriter(buf, zstd.WithEncoderLevel(lvl), zstd.WithEncoderConcurrency(cpus))
				if err != nil {
					return nil, err
				}
				if _, err := zw.Write(src); err != nil {
					return nil, err
				}
				if err := zw.Close(); err != nil {
					return nil, err
				}
				return buf.Bytes(), nil
			},
			dec: func(comp, dst []byte) ([]byte, error) {
				zr, err := zstd.NewReader(nil, zstd.WithDecoderConcurrency(cpus))
				if err != nil {
					return nil, err
				}
				defer zr.Close()
				return zr.DecodeAll(comp, dst[:0])
			},
		}
	}

	makeMinLZSpec := func(label string, lvl int, iters int) peerSpec {
		return peerSpec{
			name:  label,
			iters: iters,
			enc: func(src, dst []byte) ([]byte, error) {
				buf := bytes.NewBuffer(dst[:0])
				mw := minlz.NewWriter(buf, minlz.WriterLevel(lvl), minlz.WriterConcurrency(cpus))
				if _, err := mw.Write(src); err != nil {
					return nil, err
				}
				if err := mw.Close(); err != nil {
					return nil, err
				}
				return buf.Bytes(), nil
			},
			dec: func(comp, dst []byte) ([]byte, error) {
				return minlz.AppendDecompressed(dst[:0], comp, int64(len(raw))*2, cpus)
			},
		}
	}

	makeKanziSpec := func(label, transf, entr string, iters int) peerSpec {
		return peerSpec{
			name:  label,
			iters: iters,
			enc: func(src, dst []byte) ([]byte, error) {
				buf := bytes.NewBuffer(dst[:0])
				kw, err := kanziio.NewWriter(nopWriteCloser{buf}, transf, entr, 4<<20, uint(cpus), 32, int64(len(src)), false)
				if err != nil {
					return nil, err
				}
				if _, err := kw.Write(src); err != nil {
					return nil, err
				}
				if err := kw.Close(); err != nil {
					return nil, err
				}
				return buf.Bytes(), nil
			},
			dec: func(comp, dst []byte) ([]byte, error) {
				kr, err := kanziio.NewReader(nopReadCloser{bytes.NewReader(comp)}, uint(cpus))
				if err != nil {
					return nil, err
				}
				out := bytes.NewBuffer(dst[:0])
				if _, err := io.Copy(out, kr); err != nil {
					return nil, err
				}
				_ = kr.Close()
				return out.Bytes(), nil
			},
		}
	}

	specs := []peerSpec{
		{
			name:  "zz LevelFast (-1)",
			iters: 5,
			enc: func(src, dst []byte) ([]byte, error) {
				return zz.Compress(dst[:0], src, zz.WithLevel(zz.LevelFast))
			},
			dec: func(comp, dst []byte) ([]byte, error) {
				return zz.Decompress(dst[:0], comp)
			},
		},
		{
			name:  "zz LevelFast (-1, effort 2)",
			iters: 5,
			enc: func(src, dst []byte) ([]byte, error) {
				return zz.Compress(dst[:0], src, zz.WithLevel(zz.LevelFast), zz.WithFastEffort(2))
			},
			dec: func(comp, dst []byte) ([]byte, error) {
				return zz.Decompress(dst[:0], comp)
			},
		},
		{
			name:  "zz LevelDefault (-2, static-ans)",
			iters: 5,
			enc: func(src, dst []byte) ([]byte, error) {
				return zz.Compress(dst[:0], src, zz.WithLevel(zz.LevelDefault), zz.WithStaticANS(true))
			},
			dec: func(comp, dst []byte) ([]byte, error) {
				return zz.Decompress(dst[:0], comp)
			},
		},
		{
			name:  "zz LevelDefault (-2)",
			iters: 3,
			enc: func(src, dst []byte) ([]byte, error) {
				return zz.Compress(dst[:0], src, zz.WithLevel(zz.LevelDefault))
			},
			dec: func(comp, dst []byte) ([]byte, error) {
				return zz.Decompress(dst[:0], comp)
			},
		},
		{
			name:  "zz LevelBest (-3)",
			iters: 3,
			enc: func(src, dst []byte) ([]byte, error) {
				return zz.Compress(dst[:0], src, zz.WithLevel(zz.LevelBest))
			},
			dec: func(comp, dst []byte) ([]byte, error) {
				return zz.Decompress(dst[:0], comp)
			},
		},
		makeZstdSpec("klauspost/zstd (Fastest)", zstd.SpeedFastest, 5),
		makeZstdSpec("klauspost/zstd (Default)", zstd.SpeedDefault, 5),
		makeZstdSpec("klauspost/zstd (Best)", zstd.SpeedBestCompression, 3),
		makeMinLZSpec("minio/minlz (Fastest)", minlz.LevelFastest, 5),
		makeMinLZSpec("minio/minlz (Smallest)", minlz.LevelSmallest, 3),
		{
			name:  "klauspost/s2 (Default)",
			iters: 5,
			enc: func(src, dst []byte) ([]byte, error) {
				buf := bytes.NewBuffer(dst[:0])
				sw := s2.NewWriter(buf, s2.WriterConcurrency(cpus))
				if _, err := sw.Write(src); err != nil {
					return nil, err
				}
				if err := sw.Close(); err != nil {
					return nil, err
				}
				return buf.Bytes(), nil
			},
			dec: func(comp, dst []byte) ([]byte, error) {
				sr := s2.NewReader(bytes.NewReader(comp))
				out := bytes.NewBuffer(dst[:0])
				if _, err := io.Copy(out, sr); err != nil {
					return nil, err
				}
				return out.Bytes(), nil
			},
		},
		{
			name:  "pierrec/lz4 (Fast)",
			iters: 5,
			enc: func(src, dst []byte) ([]byte, error) {
				buf := bytes.NewBuffer(dst[:0])
				lw := lz4.NewWriter(buf)
				_ = lw.Apply(lz4.ConcurrencyOption(cpus))
				if _, err := lw.Write(src); err != nil {
					return nil, err
				}
				if err := lw.Close(); err != nil {
					return nil, err
				}
				return buf.Bytes(), nil
			},
			dec: func(comp, dst []byte) ([]byte, error) {
				lr := lz4.NewReader(bytes.NewReader(comp))
				_ = lr.Apply(lz4.ConcurrencyOption(cpus))
				out := bytes.NewBuffer(dst[:0])
				if _, err := lr.WriteTo(out); err != nil {
					return nil, err
				}
				return out.Bytes(), nil
			},
		},
		{
			name:  "klauspost/pgzip (Default)",
			iters: 5,
			enc: func(src, dst []byte) ([]byte, error) {
				buf := bytes.NewBuffer(dst[:0])
				gw := pgzip.NewWriter(buf)
				_ = gw.SetConcurrency(1<<20, cpus)
				if _, err := gw.Write(src); err != nil {
					return nil, err
				}
				if err := gw.Close(); err != nil {
					return nil, err
				}
				return buf.Bytes(), nil
			},
			dec: func(comp, dst []byte) ([]byte, error) {
				gr, err := pgzip.NewReader(bytes.NewReader(comp))
				if err != nil {
					return nil, err
				}
				out := bytes.NewBuffer(dst[:0])
				if _, err := io.Copy(out, gr); err != nil {
					return nil, err
				}
				_ = gr.Close()
				return out.Bytes(), nil
			},
		},
		{
			name:  "stdlib compress/gzip (Default)",
			iters: 3,
			enc: func(src, dst []byte) ([]byte, error) {
				buf := bytes.NewBuffer(dst[:0])
				gw, _ := stdgzip.NewWriterLevel(buf, stdgzip.DefaultCompression)
				if _, err := gw.Write(src); err != nil {
					return nil, err
				}
				if err := gw.Close(); err != nil {
					return nil, err
				}
				return buf.Bytes(), nil
			},
			dec: func(comp, dst []byte) ([]byte, error) {
				gr, err := stdgzip.NewReader(bytes.NewReader(comp))
				if err != nil {
					return nil, err
				}
				out := bytes.NewBuffer(dst[:0])
				if _, err := io.Copy(out, gr); err != nil {
					return nil, err
				}
				_ = gr.Close()
				return out.Bytes(), nil
			},
		},
		{
			name:  "andybalholm/brotli (Default q=6)",
			iters: 2,
			enc: func(src, dst []byte) ([]byte, error) {
				buf := bytes.NewBuffer(dst[:0])
				bw := brotli.NewWriterLevel(buf, brotli.DefaultCompression)
				if _, err := bw.Write(src); err != nil {
					return nil, err
				}
				if err := bw.Close(); err != nil {
					return nil, err
				}
				return buf.Bytes(), nil
			},
			dec: func(comp, dst []byte) ([]byte, error) {
				br := brotli.NewReader(bytes.NewReader(comp))
				out := bytes.NewBuffer(dst[:0])
				if _, err := io.Copy(out, br); err != nil {
					return nil, err
				}
				return out.Bytes(), nil
			},
		},
		makeKanziSpec("flanglet/kanzi-go (-l 3)", "TEXT+UTF+PACK+MM+LZX", "HUFFMAN", 3),
		makeKanziSpec("flanglet/kanzi-go (-l 6)", "TEXT+UTF+BWT+SRT+ZRLT", "FPAQ", 2),
	}

	for _, sp := range specs {
		if zzOnly && !strings.HasPrefix(sp.name, "zz ") {
			continue
		}
		res, err := measureGoCodec(sp.name, raw, sp.iters, sp.enc, sp.dec)
		if err != nil {
			fmt.Fprintf(os.Stderr, "WARN %s: %v\n", sp.name, err)
			continue
		}
		fmt.Printf("%-34s | %9.2f | %6.2f%% | %8.0f MB/s | %8.0f MB/s\n",
			res.name, float64(res.compSize)/1e6, res.ratioPct, res.encMBps, res.decMBps)
	}
}

func dirBytes(root string) (int64, int) {
	var sum int64
	var cnt int
	_ = filepath.WalkDir(root, func(_ string, d fs.DirEntry, err error) error {
		if err == nil && d.Type().IsRegular() {
			if fi, e := d.Info(); e == nil {
				sum += fi.Size()
				cnt++
			}
		}
		return nil
	})
	return sum, cnt
}

func runCmd(name string, args ...string) error {
	c := exec.Command(name, args...)
	out, err := c.CombinedOutput()
	if err != nil {
		return fmt.Errorf("%s %v: %v (%s)", name, args, err, strings.TrimSpace(string(out)))
	}
	return nil
}

func runPipeToFile(leftName string, leftArgs []string, rightName string, rightArgs []string, outPath string) error {
	outF, err := os.Create(outPath)
	if err != nil {
		return err
	}
	defer outF.Close()

	left := exec.Command(leftName, leftArgs...)
	right := exec.Command(rightName, rightArgs...)
	pr, pw, err := os.Pipe()
	if err != nil {
		return err
	}
	left.Stdout = pw
	right.Stdin = pr
	right.Stdout = outF
	var lErr, rErr bytes.Buffer
	left.Stderr = &lErr
	right.Stderr = &rErr
	if err := left.Start(); err != nil {
		_ = pr.Close()
		_ = pw.Close()
		return err
	}
	if err := right.Start(); err != nil {
		_ = pw.Close()
		_ = pr.Close()
		_ = left.Wait()
		return err
	}
	_ = pw.Close()
	e1 := left.Wait()
	_ = pr.Close()
	e2 := right.Wait()
	if e1 != nil {
		return fmt.Errorf("%s: %v (%s)", leftName, e1, lErr.String())
	}
	if e2 != nil {
		return fmt.Errorf("%s: %v (%s)", rightName, e2, rErr.String())
	}
	return outF.Close()
}

func runPipeFromFile(inPath string, leftName string, leftArgs []string, rightName string, rightArgs []string) error {
	inF, err := os.Open(inPath)
	if err != nil {
		return err
	}
	defer inF.Close()

	left := exec.Command(leftName, leftArgs...)
	right := exec.Command(rightName, rightArgs...)
	pr, pw, err := os.Pipe()
	if err != nil {
		return err
	}
	left.Stdin = inF
	left.Stdout = pw
	right.Stdin = pr
	var lErr, rErr bytes.Buffer
	left.Stderr = &lErr
	right.Stderr = &rErr
	if err := left.Start(); err != nil {
		_ = pr.Close()
		_ = pw.Close()
		return err
	}
	if err := right.Start(); err != nil {
		_ = pw.Close()
		_ = pr.Close()
		_ = left.Wait()
		return err
	}
	_ = pw.Close()
	e1 := left.Wait()
	_ = pr.Close()
	e2 := right.Wait()
	if e1 != nil {
		return fmt.Errorf("%s: %v (%s)", leftName, e1, lErr.String())
	}
	if e2 != nil {
		return fmt.Errorf("%s: %v (%s)", rightName, e2, rErr.String())
	}
	return nil
}

func cleanRemoveAll(dir string) {
	_ = filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err == nil && d.IsDir() {
			_ = os.Chmod(p, 0700)
		}
		return nil
	})
	_ = os.RemoveAll(dir)
}

func copyTreeNormalPerms(srcRoot, dstRoot string) error {
	return filepath.WalkDir(srcRoot, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		rel, rErr := filepath.Rel(srcRoot, p)
		if rErr != nil {
			return nil
		}
		target := filepath.Join(dstRoot, rel)
		if d.IsDir() {
			return os.MkdirAll(target, 0755)
		}
		if d.Type().IsRegular() {
			b, err := os.ReadFile(p)
			if err != nil {
				return nil
			}
			return os.WriteFile(target, b, 0644)
		}
		return nil
	})
}

func benchNativeArchiver(label string, packFn func(arch string) error, unpackFn func(arch, outDir string) error, rawBytes int64, workDir, ext string) (cliResult, error) {
	arch := filepath.Join(workDir, "native"+ext)
	outDir := filepath.Join(workDir, "out_native")
	_ = os.Remove(arch)
	cleanRemoveAll(outDir)

	t0 := time.Now()
	if err := packFn(arch); err != nil {
		return cliResult{}, err
	}
	packSec := time.Since(t0).Seconds()
	st, err := os.Stat(arch)
	if err != nil {
		return cliResult{}, err
	}

	_ = os.MkdirAll(outDir, 0755)
	t1 := time.Now()
	if err := unpackFn(arch, outDir); err != nil {
		cleanRemoveAll(outDir)
		return cliResult{}, err
	}
	unpackSec := time.Since(t1).Seconds()

	_ = os.Remove(arch)
	cleanRemoveAll(outDir)

	rawMB := float64(rawBytes) / 1e6
	return cliResult{
		name:      label,
		sizeBytes: st.Size(),
		ratioPct:  float64(st.Size()) * 100 / float64(rawBytes),
		packSec:   packSec,
		packMBps:  rawMB / packSec,
		unpackSec: unpackSec,
		unpMBps:   rawMB / unpackSec,
	}, nil
}

func benchTarPipeCLI(label, dirPath string, rawBytes int64, workDir, ext, compBin string, compArgs, decompArgs []string) (cliResult, error) {
	if _, err := exec.LookPath(compBin); err != nil {
		return cliResult{}, err
	}
	return benchNativeArchiver(
		label,
		func(arch string) error {
			return runPipeToFile("tar", []string{"-cf", "-", "-C", dirPath, "."}, compBin, compArgs, arch)
		},
		func(arch, outDir string) error {
			return runPipeFromFile(arch, compBin, decompArgs, "tar", []string{"-xf", "-", "-C", outDir})
		},
		rawBytes, workDir, ext,
	)
}

func runCLIBenchmarks(zzBin, title, dirPath string, workDir string, zzOnly bool) {
	rawBytes, cnt := dirBytes(dirPath)
	fmt.Printf("\n=== Standard CLI Utilities — %s (%.2f MB, %d files) ===\n",
		title, float64(rawBytes)/1e6, cnt)
	fmt.Printf("%-26s | %9s | %7s | %8s | %9s | %8s | %9s\n",
		"CLI Tool", "Size (MB)", "Ratio", "Pack (s)", "Pack MB/s", "Unp (s)", "Unp MB/s")
	fmt.Println(strings.Repeat("-", 92))

	var rows []cliResult
	add := func(r cliResult, err error) {
		if err != nil {
			fmt.Fprintf(os.Stderr, "WARN CLI: %v\n", err)
			return
		}
		rows = append(rows, r)
		fmt.Printf("%-26s | %9.2f | %6.2f%% | %8.2f | %9.0f | %8.2f | %9.0f\n",
			r.name, float64(r.sizeBytes)/1e6, r.ratioPct, r.packSec, r.packMBps, r.unpackSec, r.unpMBps)
	}

	for _, z := range []struct {
		lbl   string
		flags []string
	}{
		{"zz -1 (Fast)", []string{"-1"}},
		{"zz -1 --fast-effort=2", []string{"-1", "--fast-effort=2"}},
		{"zz -2 --static-ans", []string{"-2", "--static-ans"}},
		{"zz -2 (Default)", []string{"-2"}},
		{"zz -3 (Best)", []string{"-3"}},
	} {
		add(benchNativeArchiver(
			z.lbl,
			func(arch string) error {
				args := append([]string{"c", "-q"}, z.flags...)
				args = append(args, arch, dirPath)
				return runCmd(zzBin, args...)
			},
			func(arch, outDir string) error { return runCmd(zzBin, "x", "-q", arch, outDir) },
			rawBytes, workDir, ".zz",
		))
	}
	if zzOnly {
		return
	}

	if _, err := exec.LookPath("7zz"); err == nil {
		for _, mx := range []struct {
			lbl  string
			flag string
		}{
			{"7zz -mx=5 -mmt=on", "-mx=5"},
			{"7zz -mx=9 -mmt=on", "-mx=9"},
		} {
			add(benchNativeArchiver(
				mx.lbl,
				func(arch string) error {
					return runCmd("7zz", "a", "-t7z", mx.flag, "-mmt=on", "-bso0", "-bsp0", arch, dirPath+"/.")
				},
				func(arch, outDir string) error {
					return runCmd("7zz", "x", "-y", "-bso0", "-bsp0", "-o"+outDir, arch)
				},
				rawBytes, workDir, ".7z",
			))
		}
	}

	add(benchTarPipeCLI("tar + lz4 -1", dirPath, rawBytes, workDir, ".tar.lz4", "lz4", []string{"-1", "-q", "-c"}, []string{"-d", "-q", "-c"}))
	add(benchTarPipeCLI("tar + lz4 -9", dirPath, rawBytes, workDir, ".tar.lz4", "lz4", []string{"-9", "-q", "-c"}, []string{"-d", "-q", "-c"}))
	add(benchTarPipeCLI("tar + zstd -1 -T0", dirPath, rawBytes, workDir, ".tar.zst", "zstd", []string{"-1", "-T0", "-q", "-c"}, []string{"-d", "-q", "-c"}))
	add(benchTarPipeCLI("tar + zstd -3 -T0", dirPath, rawBytes, workDir, ".tar.zst", "zstd", []string{"-3", "-T0", "-q", "-c"}, []string{"-d", "-q", "-c"}))
	add(benchTarPipeCLI("tar + zstd -19 -T0", dirPath, rawBytes, workDir, ".tar.zst", "zstd", []string{"-19", "-T0", "-q", "-c"}, []string{"-d", "-q", "-c"}))
	add(benchTarPipeCLI("tar + gzip -6", dirPath, rawBytes, workDir, ".tar.gz", "gzip", []string{"-6", "-c"}, []string{"-d", "-c"}))
	add(benchTarPipeCLI("tar + brotli -q 6", dirPath, rawBytes, workDir, ".tar.br", "brotli", []string{"-q", "6", "-c"}, []string{"-d", "-c"}))
	add(benchTarPipeCLI("tar + bzip2 -9", dirPath, rawBytes, workDir, ".tar.bz2", "bzip2", []string{"-9", "-c"}, []string{"-d", "-c"}))
	add(benchTarPipeCLI("tar + xz -6 -T0", dirPath, rawBytes, workDir, ".tar.xz", "xz", []string{"-6", "-T0", "-c"}, []string{"-d", "-c"}))
}

func main() {
	onlyGo := flag.Bool("go-only", false, "run only in-memory Go library benchmarks")
	onlyCLI := flag.Bool("cli-only", false, "run only disk-to-disk CLI benchmarks")
	zzOnly := flag.Bool("zz-only", false, "run only zz rows")
	corpusMB := flag.Int("mb", 32, "in-memory Go library corpus size in MB")
	flag.Parse()

	gorootOut, err := exec.Command("go", "env", "GOROOT").Output()
	if err != nil {
		panic(err)
	}
	goroot := strings.TrimSpace(string(gorootOut))
	if resolved, err := filepath.EvalSymlinks(goroot); err == nil {
		goroot = resolved
	}

	if !*onlyCLI {
		srcCorpus, binCorpus := buildInMemoryCorpora(goroot, *corpusMB*1_000_000)
		runGoLibraryBenchmarks("Go Stdlib Source Corpus", srcCorpus, *zzOnly)
		runGoLibraryBenchmarks("ARM64 Native Toolchain Binaries", binCorpus, *zzOnly)
	}

	if !*onlyGo {
		workDir, err := os.MkdirTemp("", "zz-peerbench-*")
		if err != nil {
			panic(err)
		}
		defer cleanRemoveAll(workDir)

		zzBin := filepath.Join(workDir, "zz")
		buildCmd := exec.Command("go", "build", "-trimpath", "-ldflags=-s -w", "-o", zzBin, "./cmd/zz")
		buildCmd.Dir = filepath.Clean("..")
		buildCmd.Env = append(os.Environ(), "CGO_ENABLED=0", "GOEXPERIMENT=simd", "GOWORK=off")
		if out, err := buildCmd.CombinedOutput(); err != nil {
			panic(fmt.Sprintf("build zz failed: %v\n%s", err, string(out)))
		}

		binDir := filepath.Join(workDir, "arm64_bins")
		_ = os.MkdirAll(binDir, 0755)
		toolDir := filepath.Join(goroot, "pkg", "tool", runtime.GOOS+"_"+runtime.GOARCH)
		for _, src := range []string{
			filepath.Join(goroot, "bin", "go"),
			filepath.Join(goroot, "bin", "gofmt"),
			filepath.Join(toolDir, "compile"),
			filepath.Join(toolDir, "link"),
			filepath.Join(toolDir, "asm"),
			filepath.Join(toolDir, "cgo"),
			filepath.Join(toolDir, "pprof"),
			filepath.Join(toolDir, "trace"),
			filepath.Join(toolDir, "vet"),
		} {
			if b, err := os.ReadFile(src); err == nil {
				_ = os.WriteFile(filepath.Join(binDir, filepath.Base(src)), b, 0755)
			}
		}

		srcTree := filepath.Join(workDir, "go_src")
		if err := copyTreeNormalPerms(filepath.Join(goroot, "src"), srcTree); err != nil {
			panic(err)
		}

		runCLIBenchmarks(zzBin, "ARM64 Toolchain Binaries", binDir, workDir, *zzOnly)
		runCLIBenchmarks(zzBin, "Go Stdlib Source Tree (GOROOT/src)", srcTree, workDir, *zzOnly)
	}
}
