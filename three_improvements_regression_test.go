package zz_test

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/townsendmerino/zz"
)

// makeSyntheticELF64X86_64 builds a realistic 64-bit ELF x86-64 executable (EM_X86_64 = 62)
// with a .text section containing structured prologues, PC-relative CALL/Jcc targets,
// [RIP + disp32] global loads, and [rbp/rsp + disp32] / imm32 instructions.
func makeSyntheticELF64X86_64(totalSize int) []byte {
	if totalSize < 512 {
		totalSize = 512
	}
	buf := make([]byte, totalSize)
	const hdrLen = 192 // 64B ELF64 ehdr + 2*64B shdr (null + .text)
	// ELF64 little-endian header
	copy(buf[0:4], "\x7fELF")
	buf[4] = 2                                    // ELFCLASS64
	buf[5] = 1                                    // ELFDATA2LSB
	buf[6] = 1                                    // EV_CURRENT
	binary.LittleEndian.PutUint16(buf[16:18], 2)  // ET_EXEC
	binary.LittleEndian.PutUint16(buf[18:20], 62) // EM_X86_64
	binary.LittleEndian.PutUint32(buf[20:24], 1)  // EV_CURRENT
	binary.LittleEndian.PutUint64(buf[40:48], 64) // e_shoff = 64
	binary.LittleEndian.PutUint16(buf[52:54], 64) // e_ehsize
	binary.LittleEndian.PutUint16(buf[58:60], 64) // e_shentsize
	binary.LittleEndian.PutUint16(buf[60:62], 2)  // e_shnum = 2
	// Section header #1 (.text): SHT_PROGBITS (1), SHF_ALLOC|SHF_EXECINSTR (0x6)
	sh1 := buf[128:192]
	binary.LittleEndian.PutUint32(sh1[4:8], 1)                          // sh_type = SHT_PROGBITS
	binary.LittleEndian.PutUint64(sh1[8:16], 0x6)                       // sh_flags = SHF_ALLOC|SHF_EXECINSTR
	binary.LittleEndian.PutUint64(sh1[24:32], uint64(hdrLen))           // sh_offset
	binary.LittleEndian.PutUint64(sh1[32:40], uint64(totalSize-hdrLen)) // sh_size

	code := buf[hdrLen:]
	n := len(code)
	// Shared targets that callers and RIP-relative loads repeatedly reference.
	helperTargets := [16]int{}
	for i := range helperTargets {
		helperTargets[i] = (i * 1024) % max(64, n-64)
	}
	gotBase := n + 0x10000

	p := 0
	fn := 0
	for p+48 <= n {
		// Function prologue: push rbp; mov rbp, rsp; sub rsp, 0x120
		copy(code[p:], []byte{0x55, 0x48, 0x89, 0xE5, 0x48, 0x81, 0xEC})
		binary.LittleEndian.PutUint32(code[p+7:], uint32(0x120+((fn&7)*0x40)))
		p += 11

		// 1. REX.W mov rax, [rip + disp32] referencing one of 8 shared globals
		gotTarget := gotBase + (fn%8)*8
		copy(code[p:], []byte{0x48, 0x8B, 0x05})
		binary.LittleEndian.PutUint32(code[p+3:], uint32(int32(gotTarget-(p+7))))
		p += 7

		// 2. mov ecx, [rbp + disp32] (repeated struct/frame field displacement, including 0 escape test)
		disp := uint32((fn % 6) * 32)
		copy(code[p:], []byte{0x8B, 0x8D})
		binary.LittleEndian.PutUint32(code[p+2:], disp)
		p += 6

		// 3. CALL rel32 to one of 16 shared helper functions
		t1 := helperTargets[fn&15]
		code[p] = 0xE8
		binary.LittleEndian.PutUint32(code[p+1:], uint32(int32(t1-(p+5))))
		p += 5

		// 4. cmp eax, imm32 + JNE rel32 (0F 85) to shared error epilogue
		code[p] = 0x3D
		binary.LittleEndian.PutUint32(code[p+1:], uint32((fn%4)*1000))
		p += 5
		t2 := helperTargets[(fn+5)&15]
		code[p] = 0x0F
		code[p+1] = 0x85
		binary.LittleEndian.PutUint32(code[p+2:], uint32(int32(t2-(p+6))))
		p += 6

		// Epilogue: add rsp, 0x120; pop rbp; ret
		copy(code[p:], []byte{0x48, 0x81, 0xC4})
		binary.LittleEndian.PutUint32(code[p+3:], uint32(0x120+((fn&7)*0x40)))
		code[p+7] = 0x5D
		code[p+8] = 0xC3
		p += 9
		fn++
	}
	for ; p < n; p++ {
		code[p] = 0x90
	}
	return buf
}

// makeSyntheticCol32Table builds a 28-byte fixed-stride binary scientific catalog (7 x uint32/float32 columns,
// modeled on the SAO star catalog) with smooth sorted coordinates and noisy low mantissa bits.
func makeSyntheticCol32Table(totalSize int) []byte {
	const recSize = 28
	nRec := max(1, totalSize/recSize)
	buf := make([]byte, nRec*recSize)
	rng := uint64(0x9E3779B97F4A7C15)
	nextNoise := func() uint32 {
		rng ^= rng << 13
		rng ^= rng >> 7
		rng ^= rng << 17
		return uint32(rng)
	}
	var ra float64 = 0.01
	var dec float64 = -1.20
	for i := range nRec {
		off := i * recSize
		ra += 0.00017 + float64(nextNoise()&31)*1e-6
		dec += (float64(int32(nextNoise()%19)-9) * 0.00004)
		// Col 0 & 1: float64 (split across two uint32 words) right ascension
		binary.LittleEndian.PutUint64(buf[off:off+8], math.Float64bits(ra))
		// Col 2 & 3: float64 declination
		binary.LittleEndian.PutUint64(buf[off+8:off+16], math.Float64bits(dec))
		// Col 4: spectral + magnitude packed uint32
		binary.LittleEndian.PutUint32(buf[off+16:off+20], 0x41200000+uint32(i*3+(int(nextNoise())&255)))
		// Col 5 & 6: proper-motion float32s
		pm1 := float32(0.0012) + float32(int32(nextNoise()%41)-20)*1e-5
		pm2 := float32(-0.0008) + float32(int32(nextNoise()%41)-20)*1e-5
		binary.LittleEndian.PutUint32(buf[off+20:off+24], math.Float32bits(pm1))
		binary.LittleEndian.PutUint32(buf[off+24:off+28], math.Float32bits(pm2))
	}
	return buf
}

// makeSynthetic2D16Raster builds a width x height 16-bit grayscale raster with 2D spatial gradients,
// vertical/horizontal edges, and sensor noise so 2D MED prediction beats 1D delta.
func makeSynthetic2D16Raster(width, height int) []byte {
	buf := make([]byte, width*height*2)
	rng := uint32(0x12345678)
	cx, cy := float64(width)*0.47, float64(height)*0.52
	for y := range height {
		for x := range width {
			rng = rng*1664525 + 1013904223
			dx, dy := float64(x)-cx, float64(y)-cy
			r := math.Sqrt(dx*dx + dy*dy)
			val := 8000.0 + 4000.0*math.Cos(r*0.09) + float64((x/24)*350) + float64((y/20)*290)
			noise := int(int32(rng>>27)) - 16
			px := max(0, min(65535, int(val)+noise))
			binary.LittleEndian.PutUint16(buf[(y*width+x)*2:], uint16(px))
		}
	}
	return buf
}

func TestThreeImprovementsEndToEndAndDeterminism(t *testing.T) {
	elf64 := makeSyntheticELF64X86_64(600 * 1024) // > 2 x 256 KiB sub-windows
	col32 := makeSyntheticCol32Table(350 * 1024)  // 28-byte fixed records
	img16 := makeSynthetic2D16Raster(320, 320)    // 200 KiB 16-bit 2D raster

	cases := []struct {
		name     string
		data     []byte
		maxRatio float64
	}{
		{"x86_64_multi_subwindow", elf64, 0.30},
		{"col32_scientific_table", col32, 0.65},
		{"raster_2d16_med", img16, 0.58},
	}

	for _, tc := range cases {
		for _, lvl := range []int{zz.LevelFast, zz.LevelDefault, zz.LevelBest} {
			c1, err := zz.Compress(nil, tc.data, zz.WithLevel(lvl), zz.WithBlockSize(256*1024), zz.WithWorkers(1))
			if err != nil {
				t.Fatalf("%s L%d Compress w=1: %v", tc.name, lvl, err)
			}
			c4, err := zz.Compress(nil, tc.data, zz.WithLevel(lvl), zz.WithBlockSize(256*1024), zz.WithWorkers(4))
			if err != nil {
				t.Fatalf("%s L%d Compress w=4: %v", tc.name, lvl, err)
			}
			if !bytes.Equal(c1, c4) {
				t.Fatalf("%s L%d non-deterministic stream output between w=1 and w=4", tc.name, lvl)
			}
			ratio := float64(len(c1)) / float64(len(tc.data))
			if ratio > tc.maxRatio {
				t.Fatalf("%s L%d compressed ratio %.3f exceeds expected cap %.3f", tc.name, lvl, ratio, tc.maxRatio)
			}
			got, err := zz.Decompress(nil, c1, zz.WithWorkers(2))
			if err != nil || !bytes.Equal(got, tc.data) {
				t.Fatalf("%s L%d Decompress mismatch (err=%v)", tc.name, lvl, err)
			}
			rd, err := zz.NewReader(bytes.NewReader(c1))
			if err != nil {
				t.Fatalf("%s L%d NewReader: %v", tc.name, lvl, err)
			}
			streamGot, err := io.ReadAll(rd)
			_ = rd.Close()
			if err != nil || !bytes.Equal(streamGot, tc.data) {
				t.Fatalf("%s L%d Reader mismatch (err=%v)", tc.name, lvl, err)
			}
		}
	}

	// Verify multi-file ZARC archive round-trip & worker determinism with large binary block-boundary snapping.
	ts := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)
	files := []zz.File{
		{Path: "bin/tool_amd64", Data: elf64, Mode: 0755, ModTime: ts},
		{Path: "data/catalog.bin", Data: col32, Mode: 0644, ModTime: ts},
		{Path: "imagery/scan16.raw", Data: img16, Mode: 0644, ModTime: ts},
		{Path: "src/main.go", Data: makeSyntheticText(64 * 1024), Mode: 0644, ModTime: ts},
	}
	for _, lvl := range []int{zz.LevelFast, zz.LevelDefault, zz.LevelBest} {
		var b1, b4 bytes.Buffer
		if err := zz.PackFiles(&b1, files, zz.WithLevel(lvl), zz.WithWorkers(1)); err != nil {
			t.Fatalf("PackFiles L%d w=1: %v", lvl, err)
		}
		if err := zz.PackFiles(&b4, files, zz.WithLevel(lvl), zz.WithWorkers(4)); err != nil {
			t.Fatalf("PackFiles L%d w=4: %v", lvl, err)
		}
		if !bytes.Equal(b1.Bytes(), b4.Bytes()) {
			t.Fatalf("PackFiles L%d non-deterministic archive output between w=1 and w=4", lvl)
		}
		unpacked, err := zz.UnpackBytes(b1.Bytes(), zz.WithWorkers(3))
		if err != nil || len(unpacked) != len(files) {
			t.Fatalf("UnpackBytes L%d: err=%v len=%d", lvl, err, len(unpacked))
		}
		for i, want := range files {
			if unpacked[i].Path != want.Path || !bytes.Equal(unpacked[i].Data, want.Data) {
				t.Fatalf("UnpackBytes L%d entry %s mismatch", lvl, want.Path)
			}
		}
	}
}

func TestMalformedExtendedDeltaWireRejected(t *testing.T) {
	// Valid minimal ZFRM header with flagDelta (0x10) | codecQuick (0x01) = 0x11 and invalid deltaSpec bytes.
	badSpecs := [][]byte{
		{0x09},             // unknown 1-byte stride 9
		{0x41, 0x04},       // KindShuffle stride=2 with out-of-range mask bit 2 set
		{0x91, 0x08, 0x00}, // Kind2D8 width=8 (< min2DWidth 16)
		{0x92, 0x01, 0x80}, // Kind2D16 width=32769 (> max2DWidth 16384)
		{0xA0, 0x04, 0x00}, // KindCol32 K=2 with mask bit 2 set
		{0xAF, 0x00, 0x00}, // unknown KindCol32 tag > 0xAE
	}
	for i, spec := range badSpecs {
		var frame []byte
		frame = append(frame, "ZFRM\x00\x02"...)
		frame = append(frame, 0x00)       // frameFlags = 0
		frame = append(frame, 0x40)       // rawLen = 64
		frame = append(frame, 0x11)       // codecQuick | flagDelta
		frame = append(frame, 0x10)       // compLen = 16
		frame = append(frame, 0, 0, 0, 0) // blockCRC32
		frame = append(frame, spec...)
		frame = append(frame, make([]byte, 16)...)
		frame = append(frame, 0, 0, 0, 0, 0)
		if _, err := zz.Decompress(nil, frame); !errors.Is(err, zz.ErrCorrupt) {
			t.Fatalf("case %d (%x): Decompress err=%v, want ErrCorrupt", i, spec, err)
		}
		rd, err := zz.NewReader(bytes.NewReader(frame))
		if err == nil {
			_, err = io.ReadAll(rd)
			_ = rd.Close()
		}
		if !errors.Is(err, zz.ErrCorrupt) {
			t.Fatalf("case %d (%x): NewReader err=%v, want ErrCorrupt", i, spec, err)
		}
	}
}

func TestBatchedRootCursorEmptyNonEmptyAndReadOnlyTree(t *testing.T) {
	srcDir := t.TempDir()
	ts := time.Date(2026, 12, 29, 8, 30, 0, 0, time.UTC)

	// Build 120 small files across nested sibling subdirectories, including read-only 0444/0000 files,
	// executable 0755 files, non-ASCII directory/file names, and read-only 0555 directories.
	type wantEntry struct {
		rel  string
		data []byte
		mode fs.FileMode
	}
	var wants []wantEntry
	var roDirs []string
	for pkg := range 12 {
		sub := fmt.Sprintf("pkg/sub_%02d/leaf_%02d", pkg/3, pkg)
		if pkg == 11 {
			sub = "pkg/données_utf8"
		}
		fullDir := filepath.Join(srcDir, filepath.FromSlash(sub))
		if err := os.MkdirAll(fullDir, 0755); err != nil {
			t.Fatal(err)
		}
		for f := range 10 {
			rel := fmt.Sprintf("%s/file_%02d.go", sub, f)
			data := []byte(fmt.Sprintf("package leaf_%02d // file %d payload %s\n", pkg, f, string(makeSyntheticText(256))))
			mode := fs.FileMode(0644)
			switch {
			case f == 0:
				mode = 0755
			case f == 1:
				mode = 0444
			case f == 2 && runtime.GOOS != "windows":
				mode = 0400
			}
			fp := filepath.Join(srcDir, filepath.FromSlash(rel))
			if err := os.WriteFile(fp, data, 0644); err != nil {
				t.Fatal(err)
			}
			if err := os.Chtimes(fp, ts, ts); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(fp, mode); err != nil {
				t.Fatal(err)
			}
			wants = append(wants, wantEntry{rel: rel, data: data, mode: mode})
		}
		if pkg%4 == 0 && runtime.GOOS != "windows" {
			roDirs = append(roDirs, fullDir)
		}
	}
	for _, d := range roDirs {
		if err := os.Chmod(d, 0555); err != nil {
			t.Fatal(err)
		}
		_ = os.Chtimes(d, ts, ts)
	}
	t.Cleanup(func() {
		_ = filepath.WalkDir(srcDir, func(p string, d fs.DirEntry, err error) error {
			if err == nil {
				_ = os.Chmod(p, 0755)
			}
			return nil
		})
	})

	// Make a second pure-ASCII source directory (including 0-byte mode-0000 + non-empty mode-0444 files)
	// so PackDir produces an archive with explicit mode-0000 entries exercising directEmpty!
	asciiSrc := t.TempDir()
	t.Cleanup(func() {
		_ = filepath.WalkDir(asciiSrc, func(p string, d fs.DirEntry, err error) error {
			if err == nil {
				_ = os.Chmod(p, 0755)
			}
			return nil
		})
	})
	var asciiWants []wantEntry
	for i, w := range wants {
		p := w.rel
		if i >= 110 {
			p = fmt.Sprintf("pkg/ascii_only/file_%02d.go", i-110)
		}
		fp := filepath.Join(asciiSrc, filepath.FromSlash(p))
		if err := os.MkdirAll(filepath.Dir(fp), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(fp, w.data, 0644); err != nil {
			t.Fatal(err)
		}
		_ = os.Chtimes(fp, ts, ts)
		if err := os.Chmod(fp, w.mode); err != nil {
			t.Fatal(err)
		}
		asciiWants = append(asciiWants, wantEntry{rel: p, data: w.data, mode: w.mode})
	}

	var solidArc, segArc, asciiArc bytes.Buffer
	if err := zz.PackDir(&solidArc, srcDir, zz.WithLevel(zz.LevelDefault), zz.WithWorkers(4)); err != nil {
		t.Fatalf("PackDir solid: %v", err)
	}
	if err := zz.PackDir(&segArc, srcDir, zz.WithLevel(zz.LevelFast), zz.WithMaxMemory(2<<20), zz.WithWorkers(4)); err != nil {
		t.Fatalf("PackDir segmented: %v", err)
	}
	if err := zz.PackDir(&asciiArc, asciiSrc, zz.WithLevel(zz.LevelFast), zz.WithWorkers(4)); err != nil {
		t.Fatalf("PackDir asciiArc: %v", err)
	}

	relaxTree := func(root string) {
		_ = filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
			if err == nil {
				_ = os.Chmod(p, 0755)
			}
			return nil
		})
	}

	// 1. Empty destination (exercises directEmpty + rootDirCursor + fchmod + mode 0000 + mode 0444).
	emptyDest := filepath.Join(t.TempDir(), "fresh")
	t.Cleanup(func() { relaxTree(emptyDest) })
	if err := zz.UnpackDir(bytes.NewReader(asciiArc.Bytes()), emptyDest, zz.WithWorkers(4)); err != nil {
		t.Fatalf("UnpackDir directEmpty: %v", err)
	}
	for _, mf := range asciiWants {
		fp := filepath.Join(emptyDest, filepath.FromSlash(mf.rel))
		st, err := os.Lstat(fp)
		if err != nil {
			t.Fatalf("stat %s: %v", mf.rel, err)
		}
		if runtime.GOOS != "windows" && st.Mode().Perm() != mf.mode.Perm() {
			t.Fatalf("%s mode=%04o, want %04o", mf.rel, st.Mode().Perm(), mf.mode.Perm())
		}
		if mf.mode.Perm() != 0 {
			got, err := os.ReadFile(fp)
			if err != nil || !bytes.Equal(got, mf.data) {
				t.Fatalf("read %s mismatch: err=%v", mf.rel, err)
			}
		}
	}

	// 2. Overwrite into non-empty destination (exercises atomic staging + pre-existing mode-0000/0444 replacement).
	if err := os.WriteFile(filepath.Join(emptyDest, "unrelated.txt"), []byte("keep"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := zz.UnpackDir(bytes.NewReader(asciiArc.Bytes()), emptyDest, zz.WithWorkers(4)); err != nil {
		t.Fatalf("UnpackDir non-empty overwrite: %v", err)
	}
	if got, err := os.ReadFile(filepath.Join(emptyDest, "unrelated.txt")); err != nil || string(got) != "keep" {
		t.Fatalf("unrelated file lost during overwrite: err=%v", err)
	}

	// 3. Solid and segmented archives with read-only 0555 directories and UTF-8 paths.
	for name, raw := range map[string][]byte{"solid": solidArc.Bytes(), "segmented": segArc.Bytes()} {
		dst := filepath.Join(t.TempDir(), name)
		t.Cleanup(func() { relaxTree(dst) })
		if err := zz.UnpackDir(bytes.NewReader(raw), dst, zz.WithWorkers(4)); err != nil {
			t.Fatalf("UnpackDir %s: %v", name, err)
		}
		for _, d := range roDirs {
			rel, _ := filepath.Rel(srcDir, d)
			st, err := os.Lstat(filepath.Join(dst, rel))
			if err != nil {
				t.Fatalf("%s stat roDir %s: %v", name, rel, err)
			}
			if runtime.GOOS != "windows" && st.Mode().Perm() != 0555 {
				t.Fatalf("%s roDir %s mode=%o, want 0555", name, rel, st.Mode().Perm())
			}
		}
	}
}
