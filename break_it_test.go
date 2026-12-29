package zz

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"fmt"
	"io"
	"math/rand/v2"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/iotest"
)

func TestBreakItHotDirectoryConcurrentMutation(t *testing.T) {
	for _, tc := range []struct {
		name string
		opts []Option
	}{
		{name: "single_solid", opts: []Option{WithLevel(1), WithWorkers(2)}},
		{name: "segmented", opts: []Option{WithLevel(1), WithWorkers(2), WithBlockSize(256 << 10), WithMaxMemory(6 << 20)}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srcDir := t.TempDir()
			const numFiles = 24
			const baseSize = 96 << 10
			paths := make([]string, numFiles)
			for i := range numFiles {
				sub := filepath.Join(srcDir, fmt.Sprintf("sub_%02d", i%4))
				if err := os.MkdirAll(sub, 0o755); err != nil {
					t.Fatal(err)
				}
				p := filepath.Join(sub, fmt.Sprintf("hot_%02d.bin", i))
				buf := make([]byte, baseSize+(i*1024))
				for j := range buf {
					buf[j] = byte((i*31 + j*17) & 0xff)
				}
				if err := os.WriteFile(p, buf, 0o644); err != nil {
					t.Fatal(err)
				}
				paths[i] = p
			}

			var stop atomic.Bool
			var wg sync.WaitGroup
			for w := range 3 {
				wg.Add(1)
				go func(seed uint64) {
					defer wg.Done()
					rng := rand.New(rand.NewPCG(seed, seed^0x9e3779b97f4a7c15))
					patch := make([]byte, 4096)
					for !stop.Load() {
						target := paths[rng.IntN(len(paths))]
						for i := range patch {
							patch[i] = byte(rng.UintN(256))
						}
						switch rng.IntN(5) {
						case 0:
							// Same-size in-place WriteAt mutation (st.Size unchanged, content changes).
							if f, err := os.OpenFile(target, os.O_WRONLY, 0); err == nil {
								_, _ = f.WriteAt(patch, int64(rng.IntN(32<<10)))
								_ = f.Close()
							}
						case 1:
							// Append growth.
							if f, err := os.OpenFile(target, os.O_WRONLY|os.O_APPEND, 0); err == nil {
								_, _ = f.Write(patch[:512])
								_ = f.Close()
							}
						case 2:
							// Truncate shrink back toward baseSize.
							_ = os.Truncate(target, baseSize)
						case 3:
							// Atomic temp-file rename replacement.
							tmp := fmt.Sprintf("%s.swp.%d", target, seed)
							if err := os.WriteFile(tmp, bytes.Repeat(patch[:256], (baseSize/256)+1), 0o644); err == nil {
								_ = os.Rename(tmp, target)
								_ = os.Remove(tmp)
							}
						case 4:
							// Ephemeral file create + delete during directory scan.
							eph := filepath.Join(srcDir, fmt.Sprintf("ephemeral_%d_%d.tmp", seed, rng.IntN(8)))
							_ = os.WriteFile(eph, patch, 0o644)
							_ = os.Remove(eph)
						}
					}
				}(uint64(100 + w))
			}

			outRoot := t.TempDir()
			okRuns := 0
			cleanErrs := 0
			for iter := range 24 {
				archPath := filepath.Join(outRoot, fmt.Sprintf("iter_%02d.zz", iter))
				f, err := os.Create(archPath)
				if err != nil {
					stop.Store(true)
					wg.Wait()
					t.Fatal(err)
				}
				packErr := PackDir(f, srcDir, tc.opts...)
				closeErr := f.Close()
				if packErr != nil || closeErr != nil {
					cleanErrs++
					continue
				}
				okRuns++
				// Invariant: EVERY archive produced without error must pass full CRC/structural verification and unpack cleanly.
				vf, err := os.Open(archPath)
				if err != nil {
					stop.Store(true)
					wg.Wait()
					t.Fatal(err)
				}
				nFiles, _, vErr := VerifyArchive(vf, tc.opts...)
				_ = vf.Close()
				if vErr != nil {
					stop.Store(true)
					wg.Wait()
					t.Fatalf("iter %d: PackDir succeeded on hot dir, but VerifyArchive failed: %v", iter, vErr)
				}
				if nFiles == 0 {
					stop.Store(true)
					wg.Wait()
					t.Fatalf("iter %d: unexpected empty archive", iter)
				}
				uf, err := os.Open(archPath)
				if err != nil {
					stop.Store(true)
					wg.Wait()
					t.Fatal(err)
				}
				unpackDst := filepath.Join(outRoot, fmt.Sprintf("unpack_%02d", iter))
				uErr := UnpackDir(uf, unpackDst, tc.opts...)
				_ = uf.Close()
				if uErr != nil {
					stop.Store(true)
					wg.Wait()
					t.Fatalf("iter %d: PackDir succeeded on hot dir, but UnpackDir failed: %v", iter, uErr)
				}
			}
			stop.Store(true)
			wg.Wait()
			t.Logf("%s hot-dir runs: ok=%d cleanErrs=%d", tc.name, okRuns, cleanErrs)
		})
	}
}

func TestBreakItHostileFilenamesAndCLI(t *testing.T) {
	workDir := t.TempDir()
	// Root directory itself begins with a dash ("-n") to test "--" end-of-flags CLI handling!
	srcDir := filepath.Join(workDir, "-n")
	if err := os.MkdirAll(srcDir, 0o755); err != nil {
		t.Fatal(err)
	}

	relPaths := []string{
		"-1",
		"--help",
		"--quiet/-z/--max-memory=1M",
		"  leading and internal   spaces.txt",
		"it's 'single' quoted/!bang!/$HOME_$(echo_bad)_`tick`_a;b&c=1.txt",
		"100%_raw_%2f_%25_#hash_+plus+_[1]_(2)_@at.txt",
		"日本語_🚀_العربية/café_n\u0308_ß.txt",
		strings.Repeat("x", 251) + ".bin",
	}
	// 48-level deep nested path.
	var deepParts []string
	for i := range 48 {
		deepParts = append(deepParts, fmt.Sprintf("d%02d", i))
	}
	deepParts = append(deepParts, "-leaf.dat")
	relPaths = append(relPaths, strings.Join(deepParts, "/"))

	if runtime.GOOS != "windows" {
		relPaths = append(relPaths,
			`posix_"double_quote"/question?mark/star*wild|pipe<ang>.txt`,
		)
	}

	expected := make(map[string][32]byte, len(relPaths))
	for i, rel := range relPaths {
		full := filepath.Join(srcDir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		payload := bytes.Repeat([]byte(fmt.Sprintf("hostile-%02d:[%s]\n", i, rel)), 97)
		if err := os.WriteFile(full, payload, 0o644); err != nil {
			t.Fatalf("create %q: %v", full, err)
		}
		expected[rel] = sha256.Sum256(payload)
	}

	// Build cmd/zz binary and run CLI inside workDir with relative leading-dash directory "-- -n" and leading-dash archive "-out.zz"!
	binName := "zz"
	if runtime.GOOS == "windows" {
		binName = "zz.exe"
	}
	zzBin := filepath.Join(t.TempDir(), binName)
	buildCmd := exec.Command("go", "build", "-o", zzBin, "./cmd/zz")
	buildCmd.Env = append(os.Environ(), "GOWORK=off")
	if out, err := buildCmd.CombinedOutput(); err != nil {
		t.Fatalf("go build ./cmd/zz failed: %v\n%s", err, out)
	}

	runCLI := func(dir string, args ...string) {
		t.Helper()
		c := exec.Command(zzBin, args...)
		c.Dir = dir
		if out, err := c.CombinedOutput(); err != nil {
			t.Fatalf("zz %v failed: %v\n%s", args, err, out)
		}
	}

	// 1) zz c -1 -q -- -out.zz -n
	runCLI(workDir, "c", "-1", "-q", "--", "-out.zz", "-n")
	// 2) zz t -q -- -out.zz
	runCLI(workDir, "t", "-q", "--", "-out.zz")
	// 3) zz l -- -out.zz
	runCLI(workDir, "l", "--", "-out.zz")
	// 4) zz x -q -- -out.zz -unpacked
	runCLI(workDir, "x", "-q", "--", "-out.zz", "-unpacked")

	unpackedRoot := filepath.Join(workDir, "-unpacked")
	for rel, wantSum := range expected {
		got, err := os.ReadFile(filepath.Join(unpackedRoot, filepath.FromSlash(rel)))
		if err != nil {
			t.Fatalf("missing unpacked hostile file %q: %v", rel, err)
		}
		if sha256.Sum256(got) != wantSum {
			t.Fatalf("SHA-256 mismatch on unpacked hostile file %q", rel)
		}
	}

	// 5) Also verify OpenArchive (io/fs.FS) random access on every hostile path!
	archBytes, err := os.ReadFile(filepath.Join(workDir, "-out.zz"))
	if err != nil {
		t.Fatal(err)
	}
	archFS, err := OpenArchive(archBytes)
	if err != nil {
		t.Fatalf("OpenArchive failed on hostile paths: %v", err)
	}
	for rel, wantSum := range expected {
		got, err := archFS.ReadFile(rel)
		if err != nil {
			t.Fatalf("Archive.ReadFile(%q) failed: %v", rel, err)
		}
		if sha256.Sum256(got) != wantSum {
			t.Fatalf("Archive.ReadFile(%q) SHA-256 mismatch", rel)
		}
	}
}

func buildTestZipBytes(t *testing.T, method uint16, entries map[string][]byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for name, body := range entries {
		hdr := &zip.FileHeader{Name: name, Method: method}
		w, err := zw.CreateHeader(hdr)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write(body); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestBreakItDeceptiveZipsMmapAndMultiframe(t *testing.T) {
	t.Run("deceptive_and_nested_zips", func(t *testing.T) {
		sharedJSON := bytes.Repeat([]byte(`{"service":"zz","status":"ok","items":[1,2,3,4,5]}`+"\n"), 400)
		innerZip := buildTestZipBytes(t, zip.Deflate, map[string][]byte{
			"inner_a.json": sharedJSON,
			"inner_b.txt":  bytes.Repeat([]byte("inner-payload-line\n"), 300),
		})
		validZipA := buildTestZipBytes(t, zip.Deflate, map[string][]byte{
			"shared.json": sharedJSON,
			"nested.zip":  innerZip,
		})
		validZipB := buildTestZipBytes(t, zip.Deflate, map[string][]byte{
			"shared_copy.json": sharedJSON,
			"extra.txt":        bytes.Repeat([]byte("cross-zip-dedup\n"), 250),
		})
		storedOnlyZip := buildTestZipBytes(t, zip.Store, map[string][]byte{
			"stored.bin": bytes.Repeat([]byte("uncompressed-zip-member!"), 200),
		})
		highRatioZip := buildTestZipBytes(t, zip.Deflate, map[string][]byte{
			"zeros_2mb.bin": make([]byte, 2<<20),
		})

		// Streaming data-descriptor zip (standardzw.Create uses streaming data descriptor flags).
		var streamBuf bytes.Buffer
		szw := zip.NewWriter(&streamBuf)
		sw, err := szw.Create("streamed.txt")
		if err != nil {
			t.Fatal(err)
		}
		if _, err := sw.Write(sharedJSON); err != nil {
			t.Fatal(err)
		}
		if err := szw.Close(); err != nil {
			t.Fatal(err)
		}

		// Corrupt DEFLATE payload inside an otherwise structurally parseable zip!
		corruptZip := append([]byte(nil), validZipA...)
		if len(corruptZip) > 96 {
			for i := 48; i < 80; i++ {
				corruptZip[i] ^= 0xff
			}
		}

		// Fake PK\x03\x04 magic followed by deterministic pseudo-random garbage.
		rng := rand.New(rand.NewPCG(7, 13))
		fakeMagic := make([]byte, 1500)
		copy(fakeMagic, "PK\x03\x04")
		for i := 4; i < len(fakeMagic); i++ {
			fakeMagic[i] = byte(rng.UintN(256))
		}

		// Truncated zip cut at 65%.
		truncatedZip := validZipA[:(len(validZipA)*65)/100]

		inputs := map[string][]byte{
			"valid_a.zip":       validZipA,
			"valid_b.jar":       validZipB,
			"stored_only.zip":   storedOnlyZip,
			"streamed_desc.whl": streamBuf.Bytes(),
			"corrupt_body.zip":  corruptZip,
			"fake_magic.zip":    fakeMagic,
			"truncated.zip":     truncatedZip,
			"high_ratio.zip":    highRatioZip,
		}

		srcDir := t.TempDir()
		wantSHA := make(map[string][32]byte, len(inputs))
		for name, data := range inputs {
			if err := os.WriteFile(filepath.Join(srcDir, name), data, 0o644); err != nil {
				t.Fatal(err)
			}
			wantSHA[name] = sha256.Sum256(data)
		}

		for _, mode := range []struct {
			name string
			opts []Option
		}{
			{name: "single_solid_open_zips", opts: []Option{WithLevel(2), WithZipOpen(true), WithWorkers(2)}},
			{name: "segmented_tight_mem_open_zips", opts: []Option{WithLevel(1), WithZipOpen(true), WithWorkers(2), WithMaxMemory(2 << 20), WithBlockSize(256 << 10)}},
		} {
			t.Run(mode.name, func(t *testing.T) {
				var arch bytes.Buffer
				if err := PackDir(&arch, srcDir, mode.opts...); err != nil {
					t.Fatalf("PackDir(%s) failed: %v", mode.name, err)
				}
				if _, _, err := VerifyArchive(bytes.NewReader(arch.Bytes()), mode.opts...); err != nil {
					t.Fatalf("VerifyArchive(%s) failed: %v", mode.name, err)
				}
				dstDir := t.TempDir()
				if err := UnpackDir(bytes.NewReader(arch.Bytes()), dstDir, mode.opts...); err != nil {
					t.Fatalf("UnpackDir(%s) failed: %v", mode.name, err)
				}
				for name, want := range wantSHA {
					got, err := os.ReadFile(filepath.Join(dstDir, name))
					if err != nil {
						t.Fatalf("%s: missing %s: %v", mode.name, name, err)
					}
					if sha256.Sum256(got) != want {
						t.Fatalf("%s: bit-exact reconstruction failed for %s!", mode.name, name)
					}
				}
			})
		}
	})

	t.Run("multiframe_concatenated_streams", func(t *testing.T) {
		partA := bytes.Repeat([]byte("frame-A-text-lane-payload\n"), 2000)
		rng := rand.New(rand.NewPCG(77, 88))
		partB := make([]byte, 320<<10) // multi-block at 64 KiB block size
		for i := range partB {
			partB[i] = byte(rng.UintN(256))
		}
		partC := []byte("tiny-tail-frame")

		emptyFrame, err := Compress(nil, nil, WithLevel(1))
		if err != nil {
			t.Fatal(err)
		}
		frameA, err := Compress(nil, partA, WithLevel(2), WithBlockSize(64<<10))
		if err != nil {
			t.Fatal(err)
		}
		frameB, err := Compress(nil, partB, WithLevel(1), WithBlockSize(64<<10), WithWorkers(2))
		if err != nil {
			t.Fatal(err)
		}
		frameC, err := Compress(nil, partC, WithLevel(3))
		if err != nil {
			t.Fatal(err)
		}

		// Concatenate: empty + A + empty + B + empty + C + empty
		var concat bytes.Buffer
		for _, f := range [][]byte{emptyFrame, frameA, emptyFrame, frameB, emptyFrame, frameC, emptyFrame} {
			concat.Write(f)
		}
		var wantAll bytes.Buffer
		wantAll.Write(partA)
		wantAll.Write(partB)
		wantAll.Write(partC)
		wantBytes := wantAll.Bytes()

		// 1) In-memory parallel Decompress
		gotDec, err := Decompress(nil, concat.Bytes(), WithWorkers(2))
		if err != nil {
			t.Fatalf("Decompress multi-frame failed: %v", err)
		}
		if !bytes.Equal(gotDec, wantBytes) {
			t.Fatalf("Decompress multi-frame output mismatch (got %d, want %d)", len(gotDec), len(wantBytes))
		}

		// 2) Streaming NewReader over iotest.OneByteReader
		zr, err := NewReader(iotest.OneByteReader(bytes.NewReader(concat.Bytes())))
		if err != nil {
			t.Fatal(err)
		}
		gotStream, err := io.ReadAll(zr)
		if err != nil {
			t.Fatalf("NewReader(OneByteReader) multi-frame failed: %v", err)
		}
		if !bytes.Equal(gotStream, wantBytes) {
			t.Fatalf("NewReader(OneByteReader) output mismatch")
		}

		// 3) Multistream(false) frame-by-frame stepping over *bytes.Reader without over-reading a single byte
		br := bytes.NewReader(concat.Bytes())
		expectParts := [][]byte{{}, partA, {}, partB, {}, partC, {}}
		stepR, err := NewReader(br)
		if err != nil {
			t.Fatal(err)
		}
		for idx, wantPart := range expectParts {
			if idx > 0 {
				if err := stepR.Reset(br); err != nil {
					t.Fatal(err)
				}
			}
			stepR.Multistream(false)
			gotPart, err := io.ReadAll(stepR)
			if err != nil {
				t.Fatalf("Multistream(false) frame %d failed: %v", idx, err)
			}
			if !bytes.Equal(gotPart, wantPart) {
				t.Fatalf("Multistream(false) frame %d mismatch: got %d B, want %d B", idx, len(gotPart), len(wantPart))
			}
		}
		if br.Len() != 0 {
			t.Fatalf("expected 0 unconsumed bytes after stepping all frames, got %d", br.Len())
		}
	})

	t.Run("mmap_8mib_threshold_cli", func(t *testing.T) {
		binName := "zz"
		if runtime.GOOS == "windows" {
			binName = "zz.exe"
		}
		zzBin := filepath.Join(t.TempDir(), binName)
		buildCmd := exec.Command("go", "build", "-o", zzBin, "./cmd/zz")
		buildCmd.Env = append(os.Environ(), "GOWORK=off")
		if out, err := buildCmd.CombinedOutput(); err != nil {
			t.Fatalf("go build ./cmd/zz failed: %v\n%s", err, out)
		}

		// Build an 8 MiB + 1 B buffer with realistic compressible + pseudo-random structure so both
		// input mmap (>= 8 MiB) and output/archive paths cross the exact 8 MiB boundary cleanly.
		const base8M = 8 << 20
		master := make([]byte, base8M+1)
		rng := rand.New(rand.NewPCG(123, 456))
		for i := range master {
			if (i/4096)%2 == 0 {
				master[i] = byte('A' + (i % 26))
			} else {
				master[i] = byte(rng.UintN(256))
			}
		}

		for _, sz := range []int{base8M - 1, base8M, base8M + 1} {
			dir := t.TempDir()
			inFile := filepath.Join(dir, "payload.bin")
			data := master[:sz]
			wantSum := sha256.Sum256(data)
			if err := os.WriteFile(inFile, data, 0o644); err != nil {
				t.Fatal(err)
			}

			// Single-file archive c -> x roundtrip
			archFile := filepath.Join(dir, "payload.zz")
			outDir := filepath.Join(dir, "out")
			for _, args := range [][]string{
				{"c", "-1", "-q", archFile, inFile},
				{"x", "-q", archFile, outDir},
			} {
				if out, err := exec.Command(zzBin, args...).CombinedOutput(); err != nil {
					t.Fatalf("size=%d zz %v failed: %v\n%s", sz, args, err, out)
				}
			}
			gotArch, err := os.ReadFile(filepath.Join(outDir, "payload.bin"))
			if err != nil {
				t.Fatal(err)
			}
			if sha256.Sum256(gotArch) != wantSum {
				t.Fatalf("size=%d archive mmap roundtrip SHA-256 mismatch", sz)
			}

			// Stream s -> d roundtrip
			streamFile := filepath.Join(dir, "payload.zzs")
			restoredFile := filepath.Join(dir, "restored.bin")
			for _, args := range [][]string{
				{"s", "-1", "-q", inFile, streamFile},
				{"d", "-q", streamFile, restoredFile},
			} {
				if out, err := exec.Command(zzBin, args...).CombinedOutput(); err != nil {
					t.Fatalf("size=%d zz %v failed: %v\n%s", sz, args, err, out)
				}
			}
			gotStream, err := os.ReadFile(restoredFile)
			if err != nil {
				t.Fatal(err)
			}
			if sha256.Sum256(gotStream) != wantSum {
				t.Fatalf("size=%d stream mmap roundtrip SHA-256 mismatch", sz)
			}
		}
	})
}
