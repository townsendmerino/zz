package main

import (
	"flag"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

type benchRow struct {
	tool       string
	sizeBytes  int64
	packSec    float64
	unpackSec  float64
	ratioPct   float64
	packMBps   float64
	unpackMBps float64
}

func dirBytes(root string) (int64, int) {
	resolved, err := filepath.EvalSymlinks(root)
	if err == nil {
		root = resolved
	}
	info, err := os.Stat(root)
	if err != nil {
		return 0, 0
	}
	if !info.IsDir() {
		return info.Size(), 1
	}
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
		return fmt.Errorf("%s %v failed: %v\n%s", name, args, err, string(out))
	}
	return nil
}

func runPipe(leftName string, leftArgs []string, rightName string, rightArgs []string) error {
	left := exec.Command(leftName, leftArgs...)
	right := exec.Command(rightName, rightArgs...)
	pr, pw, err := os.Pipe()
	if err != nil {
		return err
	}
	left.Stdout = pw
	right.Stdin = pr
	var leftErr, rightOut strings.Builder
	left.Stderr = &leftErr
	right.Stdout = &rightOut
	right.Stderr = &rightOut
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
	errL := left.Wait()
	_ = pr.Close()
	errR := right.Wait()
	if errL != nil {
		return fmt.Errorf("%s failed: %v (%s)", leftName, errL, leftErr.String())
	}
	if errR != nil {
		return fmt.Errorf("%s failed: %v (%s)", rightName, errR, rightOut.String())
	}
	return nil
}

func printTable(title string, rawBytes int64, fileCnt int, rows []benchRow) {
	rawMB := float64(rawBytes) / 1e6
	fmt.Printf("\n=== %s (%.2f MB, %d files) ===\n", title, rawMB, fileCnt)
	fmt.Printf("%-24s | %10s | %8s | %10s | %10s | %10s | %11s\n",
		"Tool", "Size (MB)", "Ratio", "Pack (s)", "Pack MB/s", "Unpack (s)", "Unpack MB/s")
	fmt.Println(strings.Repeat("-", 98))
	for _, r := range rows {
		fmt.Printf("%-24s | %10.2f | %7.2f%% | %10.3f | %10.1f | %10.3f | %11.1f\n",
			r.tool, float64(r.sizeBytes)/1e6, r.ratioPct, r.packSec, r.packMBps, r.unpackSec, r.unpackMBps)
	}
}

func benchZZ(zzBin string, label string, flags []string, inPath string, rawBytes int64, workDir string) (benchRow, error) {
	arch := filepath.Join(workDir, "test.zz")
	outDir := filepath.Join(workDir, "out_zz")
	_ = os.Remove(arch)
	_ = os.RemoveAll(outDir)

	cArgs := append([]string{"c", "-q"}, flags...)
	cArgs = append(cArgs, arch, inPath)
	t0 := time.Now()
	if err := runCmd(zzBin, cArgs...); err != nil {
		return benchRow{}, err
	}
	packSec := time.Since(t0).Seconds()

	st, err := os.Stat(arch)
	if err != nil {
		return benchRow{}, err
	}
	t1 := time.Now()
	if err := runCmd(zzBin, "x", "-q", arch, outDir); err != nil {
		return benchRow{}, err
	}
	unpackSec := time.Since(t1).Seconds()
	_ = os.Remove(arch)
	_ = os.RemoveAll(outDir)

	rawMB := float64(rawBytes) / 1e6
	return benchRow{
		tool:       label,
		sizeBytes:  st.Size(),
		packSec:    packSec,
		unpackSec:  unpackSec,
		ratioPct:   float64(st.Size()) * 100 / float64(rawBytes),
		packMBps:   rawMB / packSec,
		unpackMBps: rawMB / unpackSec,
	}, nil
}

func benchKanzi(kanziBin string, level int, inPath string, isDir bool, rawBytes int64, workDir string) (benchRow, error) {
	tarFile := inPath
	madeTar := false
	if isDir {
		tarFile = filepath.Join(workDir, "kanzi_in.tar")
		madeTar = true
	}
	knz := filepath.Join(workDir, "test.knz")
	outTar := filepath.Join(workDir, "kanzi_out.tar")
	outDir := filepath.Join(workDir, "kanzi_out_dir")
	_ = os.Remove(knz)
	_ = os.Remove(outTar)
	_ = os.RemoveAll(outDir)

	jobs := fmt.Sprintf("%d", runtime.NumCPU())
	lvl := fmt.Sprintf("%d", level)
	t0 := time.Now()
	if isDir {
		if err := runCmd("tar", "-cf", tarFile, "-C", inPath, "."); err != nil {
			return benchRow{}, err
		}
	}
	if err := runCmd(kanziBin, "-c", "-i", tarFile, "-o", knz, "-l", lvl, "-j", jobs, "-v", "0", "-f"); err != nil {
		return benchRow{}, err
	}
	packSec := time.Since(t0).Seconds()

	st, err := os.Stat(knz)
	if err != nil {
		return benchRow{}, err
	}

	t1 := time.Now()
	if err := runCmd(kanziBin, "-d", "-i", knz, "-o", outTar, "-j", jobs, "-v", "0", "-f"); err != nil {
		return benchRow{}, err
	}
	if isDir {
		_ = os.MkdirAll(outDir, 0755)
		if err := runCmd("tar", "-xf", outTar, "-C", outDir); err != nil {
			return benchRow{}, err
		}
	}
	unpackSec := time.Since(t1).Seconds()

	if madeTar {
		_ = os.Remove(tarFile)
	}
	_ = os.Remove(knz)
	_ = os.Remove(outTar)
	_ = os.RemoveAll(outDir)

	rawMB := float64(rawBytes) / 1e6
	lbl := fmt.Sprintf("kanzi-go -l %d", level)
	if isDir {
		lbl = fmt.Sprintf("tar + kanzi-go -l %d", level)
	}
	return benchRow{
		tool:       lbl,
		sizeBytes:  st.Size(),
		packSec:    packSec,
		unpackSec:  unpackSec,
		ratioPct:   float64(st.Size()) * 100 / float64(rawBytes),
		packMBps:   rawMB / packSec,
		unpackMBps: rawMB / unpackSec,
	}, nil
}

func benchZstd(level int, inPath string, isDir bool, rawBytes int64, workDir string) (benchRow, error) {
	outFile := filepath.Join(workDir, "test.zst")
	outTarget := filepath.Join(workDir, "zst_out")
	_ = os.Remove(outFile)
	_ = os.RemoveAll(outTarget)

	lvlFlag := fmt.Sprintf("-%d", level)
	t0 := time.Now()
	if isDir {
		if err := runPipe("tar", []string{"-cf", "-", "-C", inPath, "."}, "zstd", []string{lvlFlag, "-T0", "-q", "-f", "-o", outFile}); err != nil {
			return benchRow{}, err
		}
	} else {
		if err := runCmd("zstd", lvlFlag, "-T0", "-q", "-f", inPath, "-o", outFile); err != nil {
			return benchRow{}, err
		}
	}
	packSec := time.Since(t0).Seconds()
	st, err := os.Stat(outFile)
	if err != nil {
		return benchRow{}, err
	}

	t1 := time.Now()
	if isDir {
		_ = os.MkdirAll(outTarget, 0755)
		if err := runPipe("zstd", []string{"-d", "-q", "-c", outFile}, "tar", []string{"-xf", "-", "-C", outTarget}); err != nil {
			return benchRow{}, err
		}
	} else {
		if err := runCmd("zstd", "-d", "-q", "-f", outFile, "-o", outTarget); err != nil {
			return benchRow{}, err
		}
	}
	unpackSec := time.Since(t1).Seconds()
	_ = os.Remove(outFile)
	_ = os.RemoveAll(outTarget)

	rawMB := float64(rawBytes) / 1e6
	lbl := fmt.Sprintf("zstd -%d -T0", level)
	if isDir {
		lbl = "tar + " + lbl
	}
	return benchRow{
		tool:       lbl,
		sizeBytes:  st.Size(),
		packSec:    packSec,
		unpackSec:  unpackSec,
		ratioPct:   float64(st.Size()) * 100 / float64(rawBytes),
		packMBps:   rawMB / packSec,
		unpackMBps: rawMB / unpackSec,
	}, nil
}

func main() {
	zzBin := flag.String("zz", "./zz", "path to zz CLI binary")
	kanziBin := flag.String("kanzi", "", "optional path to kanzi-go CLI binary")
	fastOnly := flag.Bool("fast", false, "skip slow zstd -19")
	flag.Parse()

	workDir, err := os.MkdirTemp("", "zbench-*")
	if err != nil {
		panic(err)
	}
	defer os.RemoveAll(workDir)

	gorootOut, err := exec.Command("go", "env", "GOROOT").Output()
	if err != nil {
		panic(err)
	}
	goroot := strings.TrimSpace(string(gorootOut))
	if resolved, err := filepath.EvalSymlinks(goroot); err == nil {
		goroot = resolved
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

	srcDir := filepath.Join(goroot, "src")
	srcTar := filepath.Join(workDir, "go-src.tar")
	_ = runCmd("tar", "-cf", srcTar, "-C", srcDir, ".")

	gomodOut, _ := exec.Command("go", "env", "GOMODCACHE").Output()
	gomod := strings.TrimSpace(string(gomodOut))
	zipDir := filepath.Join(workDir, "zips")
	_ = os.MkdirAll(zipDir, 0755)
	var zipSum int64
	var zipIdx int
	_ = filepath.WalkDir(filepath.Join(gomod, "cache", "download"), func(p string, d fs.DirEntry, err error) error {
		if err == nil && d.Type().IsRegular() && strings.HasSuffix(p, ".zip") && zipSum < 36_500_000 {
			if fi, e := d.Info(); e == nil && fi.Size() >= 8192 && fi.Size() <= 4_000_000 {
				dst := filepath.Join(zipDir, fmt.Sprintf("m%03d.zip", zipIdx))
				if b, e2 := os.ReadFile(p); e2 == nil {
					_ = os.WriteFile(dst, b, 0644)
					zipSum += int64(len(b))
					zipIdx++
				}
			}
		}
		return nil
	})

	type dataset struct {
		title string
		path  string
		isDir bool
		isZip bool
	}
	sets := []dataset{
		{"Set 1: ARM64 Toolchain Binaries", binDir, true, false},
		{"Set 2: Go Stdlib Source Tree (GOROOT/src)", srcDir, true, false},
		{"Set 3: Single Tarball (go-src.tar)", srcTar, false, false},
	}
	if zipIdx > 0 {
		sets = append(sets, dataset{"Set 4: GOMODCACHE .zip Archives", zipDir, true, true})
	}

	for _, ds := range sets {
		rawBytes, cnt := dirBytes(ds.path)
		var rows []benchRow

		zFlags := []struct {
			lbl string
			fl  []string
		}{
			{"zz -1 (Fast)", []string{"-1"}},
			{"zz -2 (Default)", []string{"-2"}},
			{"zz -3 (Best)", []string{"-3"}},
		}
		if ds.isZip {
			zFlags = append(zFlags,
				struct {
					lbl string
					fl  []string
				}{"zz -2 -z (ZipOpen)", []string{"-2", "-z"}},
				struct {
					lbl string
					fl  []string
				}{"zz -3 -z (ZipOpen)", []string{"-3", "-z"}},
			)
		}
		for _, zf := range zFlags {
			r, err := benchZZ(*zzBin, zf.lbl, zf.fl, ds.path, rawBytes, workDir)
			if err != nil {
				fmt.Fprintf(os.Stderr, "benchZ(%s) error: %v\n", zf.lbl, err)
				continue
			}
			rows = append(rows, r)
		}

		if *kanziBin != "" {
			for _, kl := range []int{3, 5, 6} {
				r, err := benchKanzi(*kanziBin, kl, ds.path, ds.isDir, rawBytes, workDir)
				if err != nil {
					fmt.Fprintf(os.Stderr, "benchKanzi(-l %d) error: %v\n", kl, err)
					continue
				}
				rows = append(rows, r)
			}
		}

		if r, err := benchZstd(3, ds.path, ds.isDir, rawBytes, workDir); err == nil {
			rows = append(rows, r)
		}
		if !*fastOnly {
			if r, err := benchZstd(19, ds.path, ds.isDir, rawBytes, workDir); err == nil {
				rows = append(rows, r)
			}
		}
		printTable(ds.title, rawBytes, cnt, rows)
	}
}
