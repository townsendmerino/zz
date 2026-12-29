package zz_test

import (
	"archive/zip"
	"bytes"
	"compress/zlib"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"io/fs"
	"math"
	"math/rand/v2"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/townsendmerino/zz"
	"github.com/townsendmerino/zz/internal/exe"
)

func buildCraftedELFZlibBomb(t *testing.T) []byte {
	t.Helper()
	// Compress 64 MiB of zeros with zlib (~64 KB) inside an ELF64 SHF_COMPRESSED .shstrtab section.
	// Stdlib debug/elf.NewFile inflates .shstrtab unconditionally; our direct header parser must ignore it.
	var zbuf bytes.Buffer
	zw := zlib.NewWriter(&zbuf)
	zeros := make([]byte, 1<<20)
	for range 64 {
		if _, err := zw.Write(zeros); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	zData := zbuf.Bytes()

	// Elf64_Chdr (24 bytes): ch_type=1 (ELFCOMPRESS_ZLIB), ch_size=64 MiB, ch_addralign=1
	var chdr [24]byte
	binary.LittleEndian.PutUint32(chdr[0:4], 1)
	binary.LittleEndian.PutUint64(chdr[8:16], 64<<20)
	binary.LittleEndian.PutUint64(chdr[16:24], 1)

	code := bytes.Repeat([]byte{0xC0, 0x03, 0x5F, 0xD6}, 64) // 256 B ARM64 RET instructions

	var out bytes.Buffer
	var ehdr [64]byte
	copy(ehdr[0:4], "\x7fELF")
	ehdr[4] = 2                                     // ELFCLASS64
	ehdr[5] = 1                                     // ELFDATA2LSB
	ehdr[6] = 1                                     // EV_CURRENT
	binary.LittleEndian.PutUint16(ehdr[16:18], 2)   // ET_EXEC
	binary.LittleEndian.PutUint16(ehdr[18:20], 183) // EM_AARCH64
	binary.LittleEndian.PutUint32(ehdr[20:24], 1)
	binary.LittleEndian.PutUint16(ehdr[52:54], 64)
	binary.LittleEndian.PutUint16(ehdr[58:60], 64) // e_shentsize
	binary.LittleEndian.PutUint16(ehdr[60:62], 3)  // null + .text + .shstrtab
	binary.LittleEndian.PutUint16(ehdr[62:64], 2)  // e_shstrndx = 2

	codeOff := uint64(64)
	shstrOff := codeOff + uint64(len(code))
	shstrLen := uint64(len(chdr) + len(zData))
	shdrOff := (shstrOff + shstrLen + 7) &^ 7
	binary.LittleEndian.PutUint64(ehdr[40:48], shdrOff)

	out.Write(ehdr[:])
	out.Write(code)
	out.Write(chdr[:])
	out.Write(zData)
	for uint64(out.Len()) < shdrOff {
		out.WriteByte(0)
	}

	// Section 0: SHT_NULL
	var s0 [64]byte
	out.Write(s0[:])

	// Section 1: .text (SHT_PROGBITS=1, SHF_ALLOC|SHF_EXECINSTR=0x6)
	var s1 [64]byte
	binary.LittleEndian.PutUint32(s1[4:8], 1)
	binary.LittleEndian.PutUint64(s1[8:16], 0x6)
	binary.LittleEndian.PutUint64(s1[24:32], codeOff)
	binary.LittleEndian.PutUint64(s1[32:40], uint64(len(code)))
	out.Write(s1[:])

	// Section 2: .shstrtab (SHT_STRTAB=3, SHF_COMPRESSED=0x800)
	var s2 [64]byte
	binary.LittleEndian.PutUint32(s2[4:8], 3)
	binary.LittleEndian.PutUint64(s2[8:16], 0x800)
	binary.LittleEndian.PutUint64(s2[24:32], shstrOff)
	binary.LittleEndian.PutUint64(s2[32:40], shstrLen)
	out.Write(s2[:])

	return out.Bytes()
}

func buildCraftedPERelocBomb(t *testing.T) []byte {
	t.Helper()
	// 1,024 sections all pointing to a shared 65,535-entry relocation table (655,350 B):
	// stdlib debug/pe.NewFile allocates ~800+ MiB of []pe.Reloc; direct header parsing allocates ~0 B.
	const numSecs = 1024
	const nRelocs = 65535
	const relocTableBytes = nRelocs * 10

	var out bytes.Buffer
	var mz [64]byte
	mz[0], mz[1] = 'M', 'Z'
	binary.LittleEndian.PutUint32(mz[0x3c:0x40], 64)
	out.Write(mz[:])

	// "PE\x00\x00" + 20-byte COFF header
	out.WriteString("PE\x00\x00")
	var coff [20]byte
	binary.LittleEndian.PutUint16(coff[0:2], 0x8664) // AMD64
	binary.LittleEndian.PutUint16(coff[2:4], numSecs)
	binary.LittleEndian.PutUint16(coff[16:18], 0) // SizeOfOptionalHeader = 0
	out.Write(coff[:])

	secTableEnd := 64 + 24 + numSecs*40
	codeOff := uint32(secTableEnd)
	code := bytes.Repeat([]byte{0xE8, 0x10, 0x00, 0x00, 0x00, 0x90, 0x90, 0xC3}, 32) // 256 B x86 code
	relocOff := codeOff + uint32(len(code))

	for i := range numSecs {
		var sh [40]byte
		copy(sh[0:8], ".text")
		if i == 0 {
			binary.LittleEndian.PutUint32(sh[16:20], uint32(len(code)))
			binary.LittleEndian.PutUint32(sh[20:24], codeOff)
			binary.LittleEndian.PutUint32(sh[36:40], 0x60000020) // CNT_CODE | MEM_EXECUTE | MEM_READ
		} else {
			binary.LittleEndian.PutUint32(sh[16:20], 0)
			binary.LittleEndian.PutUint32(sh[20:24], codeOff)
			binary.LittleEndian.PutUint32(sh[36:40], 0x40000040) // initialized data
		}
		binary.LittleEndian.PutUint32(sh[24:28], relocOff)
		binary.LittleEndian.PutUint16(sh[32:34], nRelocs)
		out.Write(sh[:])
	}
	out.Write(code)
	out.Write(make([]byte, relocTableBytes))
	return out.Bytes()
}

func TestSonnetExeELFZlibAndPERelocBombs(t *testing.T) {
	elfBomb := buildCraftedELFZlibBomb(t)
	peBomb := buildCraftedPERelocBomb(t)

	for _, tc := range []struct {
		name string
		data []byte
	}{
		{name: "elf_zlib_shstrtab_bomb", data: elfBomb},
		{name: "pe_shared_reloc_bomb", data: peBomb},
	} {
		t.Run(tc.name, func(t *testing.T) {
			runtime.GC()
			var m0, m1 runtime.MemStats
			runtime.ReadMemStats(&m0)
			spans := exe.DetectSpans(tc.data)
			runtime.ReadMemStats(&m1)
			if len(spans) == 0 {
				t.Fatalf("expected valid executable code span on %s", tc.name)
			}
			allocDelta := m1.TotalAlloc - m0.TotalAlloc
			if allocDelta > 1<<20 {
				t.Fatalf("%s allocated %d bytes in DetectSpans (expected < 1 MiB)", tc.name, allocDelta)
			}
			comp, err := zz.Compress(nil, tc.data, zz.WithLevel(2), zz.WithMaxMemory(8<<20))
			if err != nil {
				t.Fatalf("Compress(%s) failed: %v", tc.name, err)
			}
			dec, err := zz.Decompress(nil, comp, zz.WithMaxMemory(8<<20))
			if err != nil || !bytes.Equal(dec, tc.data) {
				t.Fatalf("Decompress(%s) mismatch: err=%v", tc.name, err)
			}
		})
	}
}

func TestSonnetDirectoryStickySetgidAndPrivate0700(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX sticky/setgid/0700 permission test")
	}
	src := t.TempDir()
	for _, rel := range []string{"sticky_dir/a.txt", "setgid_ro/b.txt", "priv0700/c.txt"} {
		full := filepath.Join(src, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, bytes.Repeat([]byte(rel), 400), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	for _, mode := range []struct {
		name string
		opts []zz.Option
	}{
		{name: "single_solid", opts: []zz.Option{zz.WithLevel(1)}},
		{name: "segmented", opts: []zz.Option{zz.WithLevel(1), zz.WithMaxMemory(64 << 10)}},
	} {
		t.Run(mode.name, func(t *testing.T) {
			// Pack files without explicit top-level directory entries for priv0700 so priv0700 is an implicit parent,
			// while sticky_dir and setgid_ro are explicit or implicit pre-existing directories.
			files := []zz.File{
				{Path: "sticky_dir/a.txt", Data: bytes.Repeat([]byte("sticky"), 200), Mode: 0o644},
				{Path: "setgid_ro", Mode: fs.ModeDir | 0o555},
				{Path: "setgid_ro/b.txt", Data: bytes.Repeat([]byte("setgid"), 200), Mode: 0o644},
				{Path: "priv0700/c.txt", Data: bytes.Repeat([]byte("priv"), 200), Mode: 0o600},
			}
			var arch bytes.Buffer
			if err := zz.PackFiles(&arch, files, mode.opts...); err != nil {
				t.Fatalf("PackFiles: %v", err)
			}

			prepDest := func() string {
				dst := t.TempDir()
				t.Cleanup(func() {
					_ = os.Chmod(filepath.Join(dst, "setgid_ro"), 0o755)
				})
				for _, spec := range []struct {
					sub  string
					perm fs.FileMode
				}{
					{"sticky_dir", fs.ModeSticky | 0o777},
					{"setgid_ro", fs.ModeSetgid | 0o555},
					{"priv0700", 0o700},
				} {
					p := filepath.Join(dst, spec.sub)
					if err := os.MkdirAll(p, 0o755); err != nil {
						t.Fatal(err)
					}
					if err := os.Chmod(p, spec.perm); err != nil {
						// Some container filesystems forbid unprivileged ModeSetgid; skip setgid bit assertion only if kernel rejected Chmod.
						t.Logf("Chmod(%s, %v) skipped by OS: %v", spec.sub, spec.perm, err)
					}
				}
				return dst
			}

			// 1. Failed truncated unpack rollback must preserve sticky, setgid, and 0700 bits!
			dstFail := prepDest()
			wantSticky, _ := os.Lstat(filepath.Join(dstFail, "sticky_dir"))
			wantSetgid, _ := os.Lstat(filepath.Join(dstFail, "setgid_ro"))
			wantPriv, _ := os.Lstat(filepath.Join(dstFail, "priv0700"))

			full := arch.Bytes()
			if err := zz.UnpackDir(bytes.NewReader(full[:len(full)*3/4]), dstFail, mode.opts...); err == nil {
				t.Fatal("expected truncated archive unpack to fail")
			}
			for _, chk := range []struct {
				sub  string
				want fs.FileMode
			}{
				{"sticky_dir", wantSticky.Mode()},
				{"setgid_ro", wantSetgid.Mode()},
				{"priv0700", wantPriv.Mode()},
			} {
				got, err := os.Lstat(filepath.Join(dstFail, chk.sub))
				if err != nil {
					t.Fatal(err)
				}
				if got.Mode() != chk.want {
					t.Fatalf("rollback mode mismatch on %s: got %v, want %v", chk.sub, got.Mode(), chk.want)
				}
			}

			// 2. Successful unpack must preserve sticky/setgid bits and keep implicit priv0700 at 0700!
			dstOK := prepDest()
			wantStickyOK, _ := os.Lstat(filepath.Join(dstOK, "sticky_dir"))
			wantSetgidOK, _ := os.Lstat(filepath.Join(dstOK, "setgid_ro"))
			if err := zz.UnpackDir(bytes.NewReader(full), dstOK, mode.opts...); err != nil {
				t.Fatalf("UnpackDir failed: %v", err)
			}
			gotSticky, _ := os.Lstat(filepath.Join(dstOK, "sticky_dir"))
			if gotSticky.Mode() != wantStickyOK.Mode() {
				t.Fatalf("sticky_dir mode stripped: got %v, want %v", gotSticky.Mode(), wantStickyOK.Mode())
			}
			gotSetgid, _ := os.Lstat(filepath.Join(dstOK, "setgid_ro"))
			if gotSetgid.Mode() != wantSetgidOK.Mode() {
				t.Fatalf("setgid_ro mode stripped: got %v, want %v", gotSetgid.Mode(), wantSetgidOK.Mode())
			}
			gotPriv, _ := os.Lstat(filepath.Join(dstOK, "priv0700"))
			if gotPriv.Mode().Perm() != 0o700 {
				t.Fatalf("priv0700 widened: got %o, want 0700", gotPriv.Mode().Perm())
			}
		})
	}
}

func TestSonnetPackFilesAndSegmentedMemorySymmetry(t *testing.T) {
	rng := rand.New(rand.NewPCG(2026, 1228))

	// 1. PackFiles with random incompressible data > singleSolidCutoff (10 MiB under 16 MiB MaxMemory)
	// must automatically segment and unpack cleanly under the exact same 16 MiB MaxMemory!
	t.Run("random_exceeding_cutoff", func(t *testing.T) {
		const limit = 16 << 20
		blob := make([]byte, 10<<20)
		for i := range blob {
			blob[i] = byte(rng.UintN(256))
		}
		want := sha256.Sum256(blob)
		var arch bytes.Buffer
		if err := zz.PackFiles(&arch, []zz.File{{Path: "rand.bin", Data: blob}}, zz.WithLevel(1), zz.WithMaxMemory(limit)); err != nil {
			t.Fatalf("PackFiles failed: %v", err)
		}
		dst := t.TempDir()
		if err := zz.UnpackDir(bytes.NewReader(arch.Bytes()), dst, zz.WithMaxMemory(limit)); err != nil {
			t.Fatalf("UnpackDir at same WithMaxMemory failed: %v", err)
		}
		got, err := os.ReadFile(filepath.Join(dst, "rand.bin"))
		if err != nil || sha256.Sum256(got) != want {
			t.Fatalf("round-trip mismatch after segmented PackFiles")
		}
	})

	// 2.Partially duplicated data where liveLen + streamLen would exceed MaxMemory if FastCDC copies were kept!
	t.Run("duplicated_stream_near_limit", func(t *testing.T) {
		const limit = 8 << 20
		unit := make([]byte, 1<<20)
		for i := range unit {
			unit[i] = byte(rng.UintN(256))
		}
		// 2 MiB unique + 1 MiB duplicate = 3 MiB > cutoff (8/3 = 2.66 MiB), plus test 2.5 MiB <= cutoff!
		half := unit[:600<<10]
		files := []zz.File{
			{Path: "a.bin", Data: unit},
			{Path: "b.bin", Data: append(bytes.Clone(half), bytes.Repeat([]byte{0x5A}, 200<<10)...)},
			{Path: "c.bin", Data: bytes.Clone(half)},
		}
		var arch bytes.Buffer
		if err := zz.PackFiles(&arch, files, zz.WithLevel(2), zz.WithMaxMemory(limit)); err != nil {
			t.Fatalf("PackFiles failed: %v", err)
		}
		unpacked, err := zz.UnpackFiles(bytes.NewReader(arch.Bytes()), zz.WithMaxMemory(limit))
		if err != nil {
			t.Fatalf("UnpackFiles at same WithMaxMemory failed: %v", err)
		}
		if len(unpacked) != len(files) {
			t.Fatalf("got %d files, want %d", len(unpacked), len(files))
		}
	})

	// 3. Tiny segmented budget (24 KiB) packs and unpacks cleanly at the exact same 24 KiB limit!
	t.Run("tiny_24kib_budget_symmetry", func(t *testing.T) {
		const tinyLimit = 24 << 10
		src := t.TempDir()
		payload := make([]byte, 40<<10)
		for i := range payload {
			payload[i] = byte(rng.UintN(256))
		}
		if err := os.WriteFile(filepath.Join(src, "blob.bin"), payload, 0o644); err != nil {
			t.Fatal(err)
		}
		var arch bytes.Buffer
		if err := zz.PackDir(&arch, src, zz.WithLevel(1), zz.WithMaxMemory(tinyLimit)); err != nil {
			t.Fatalf("PackDir(24 KiB) failed: %v", err)
		}
		dst := t.TempDir()
		if err := zz.UnpackDir(bytes.NewReader(arch.Bytes()), dst, zz.WithMaxMemory(tinyLimit)); err != nil {
			t.Fatalf("UnpackDir(24 KiB) failed: %v", err)
		}
		got, err := os.ReadFile(filepath.Join(dst, "blob.bin"))
		if err != nil || !bytes.Equal(got, payload) {
			t.Fatal("24 KiB round-trip mismatch")
		}
	})
}

func TestSonnetDuplicateZipOffsetsAndMemDirOverflow(t *testing.T) {
	// 1. Crafted .zip with 1,500 central directory entries all pointing at the same invalid DEFLATE stream offset.
	t.Run("duplicate_zip_central_dir_entries_fast", func(t *testing.T) {
		var baseZip bytes.Buffer
		zw := zip.NewWriter(&baseZip)
		w, err := zw.CreateHeader(&zip.FileHeader{Name: "entry0.bin", Method: zip.Deflate})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write(bytes.Repeat([]byte("compressible-zip-payload-1234567890\n"), 500)); err != nil {
			t.Fatal(err)
		}
		if err := zw.Close(); err != nil {
			t.Fatal(err)
		}
		orig := bytes.Clone(baseZip.Bytes())
		// Flip compressed bytes so CrackDeflate fails on entry 0, then replicate central directory entry 1,500 times!
		if len(orig) > 96 {
			for i := 45; i < 75; i++ {
				orig[i] ^= 0xff
			}
		}
		eocdOff := bytes.LastIndex(orig, []byte("PK\x05\x06"))
		cdOff := int(binary.LittleEndian.Uint32(orig[eocdOff+16 : eocdOff+20]))
		cdEntry := orig[cdOff:eocdOff]
		const clones = 1500
		var crafted bytes.Buffer
		crafted.Write(orig[:cdOff])
		for range clones {
			crafted.Write(cdEntry)
		}
		var eocd [22]byte
		copy(eocd[:], orig[eocdOff:eocdOff+22])
		binary.LittleEndian.PutUint16(eocd[8:10], clones)
		binary.LittleEndian.PutUint16(eocd[10:12], clones)
		binary.LittleEndian.PutUint32(eocd[12:16], uint32(len(cdEntry)*clones))
		binary.LittleEndian.PutUint32(eocd[16:20], uint32(cdOff))
		crafted.Write(eocd[:])
		craftedBytes := crafted.Bytes()

		t0 := time.Now()
		var arch bytes.Buffer
		if err := zz.PackFiles(&arch, []zz.File{{Path: "dup.zip", Data: craftedBytes}}, zz.WithLevel(1), zz.WithZipOpen(true)); err != nil {
			t.Fatalf("PackFiles failed: %v", err)
		}
		if elapsed := time.Since(t0); elapsed > 2*time.Second {
			t.Fatalf("duplicate zip entries took too long: %v", elapsed)
		}
		unpacked, err := zz.UnpackBytes(arch.Bytes())
		if err != nil || len(unpacked) != 1 || !bytes.Equal(unpacked[0].Data, craftedBytes) {
			t.Fatalf("lossless fallback mismatch on duplicate-offset zip: err=%v", err)
		}
	})

	// 2. memDir.ReadDir(math.MaxInt) after partial read must not overflow d.pos + n and panic.
	t.Run("memdir_readdir_maxint_no_panic", func(t *testing.T) {
		var arch bytes.Buffer
		if err := zz.PackFiles(&arch, []zz.File{
			{Path: "a.txt", Data: []byte("1")},
			{Path: "b.txt", Data: []byte("2")},
			{Path: "c.txt", Data: []byte("3")},
		}, zz.WithLevel(1)); err != nil {
			t.Fatal(err)
		}
		afs, err := zz.OpenArchive(arch.Bytes())
		if err != nil {
			t.Fatal(err)
		}
		df, err := afs.Open(".")
		if err != nil {
			t.Fatal(err)
		}
		defer df.Close()
		rdf := df.(fs.ReadDirFile)
		first, err := rdf.ReadDir(1)
		if err != nil || len(first) != 1 {
			t.Fatalf("first ReadDir(1): len=%d err=%v", len(first), err)
		}
		rest, err := rdf.ReadDir(math.MaxInt)
		if err != nil || len(rest) != 2 {
			t.Fatalf("ReadDir(MaxInt) after partial read: len=%d err=%v", len(rest), err)
		}
	})

	// 3. Case-insensitive rollback preserves original on-disk spelling ("README" vs failing "readme").
	t.Run("case_insensitive_rollback_preserves_spelling", func(t *testing.T) {
		dst := t.TempDir()
		origFile := filepath.Join(dst, "README")
		if err := os.WriteFile(origFile, []byte("original-uppercase"), 0o644); err != nil {
			t.Fatal(err)
		}
		// Check if TempDir is case-insensitive.
		stUpper, _ := os.Lstat(origFile)
		stLower, errL := os.Lstat(filepath.Join(dst, "readme"))
		if errL != nil || !os.SameFile(stUpper, stLower) {
			t.Skip("destination filesystem is case-sensitive")
		}

		var arch bytes.Buffer
		if err := zz.PackFiles(&arch, []zz.File{
			{Path: "readme", Data: bytes.Repeat([]byte("lowercase-replacement"), 500)},
			{Path: "second.bin", Data: bytes.Repeat([]byte("more-bytes"), 2000)},
		}, zz.WithLevel(1)); err != nil {
			t.Fatal(err)
		}
		raw := arch.Bytes()
		if err := zz.UnpackDir(bytes.NewReader(raw[:len(raw)*2/3]), dst); err == nil {
			t.Fatal("expected truncated unpack to fail")
		}
		ents, err := os.ReadDir(dst)
		if err != nil || len(ents) != 1 || ents[0].Name() != "README" {
			t.Fatalf("expected on-disk name 'README' after rollback, got entries=%v err=%v", ents, err)
		}
	})

	// 4. Writerless FIFO interruptibility on Unix.
	t.Run("writerless_fifo_sigint_exits_promptly", func(t *testing.T) {
		if runtime.GOOS == "windows" {
			t.Skip("POSIX FIFO test")
		}
		fifoPath := filepath.Join(t.TempDir(), "stuck.fifo")
		mkfifoForTest(fifoPath)
		if fi, err := os.Lstat(fifoPath); err != nil || (fi.Mode()&os.ModeNamedPipe) == 0 {
			t.Skip("mkfifo not supported on this platform")
		}

		zzBin := filepath.Join(t.TempDir(), "zz")
		buildCmd := exec.Command("go", "build", "-o", zzBin, "./cmd/zz")
		buildCmd.Env = append(os.Environ(), "GOWORK=off")
		if out, err := buildCmd.CombinedOutput(); err != nil {
			t.Fatalf("go build ./cmd/zz: %v\n%s", err, out)
		}

		cmd := exec.Command(zzBin, "s", fifoPath, filepath.Join(t.TempDir(), "out.zzs"))
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		time.Sleep(80 * time.Millisecond)
		_ = cmd.Process.Signal(syscall.SIGINT)

		done := make(chan error, 1)
		go func() { done <- cmd.Wait() }()
		select {
		case err := <-done:
			var exitErr *exec.ExitError
			if !errors.As(err, &exitErr) {
				t.Fatalf("expected non-zero exit on SIGINT, got err=%v", err)
			}
			if exitErr.ExitCode() != 130 && !strings.Contains(err.Error(), "interrupt") {
				t.Fatalf("expected exit code 130 or interrupt signal, got code=%d err=%v", exitErr.ExitCode(), err)
			}
		case <-time.After(3 * time.Second):
			_ = cmd.Process.Kill()
			t.Fatal("zz s hung ignoring SIGINT on writerless FIFO")
		}
	})
}
