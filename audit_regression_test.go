package zz_test

import (
	"archive/zip"
	"bytes"
	"compress/flate"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"hash/crc32"
	"io"
	"io/fs"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/townsendmerino/zz"
	"github.com/townsendmerino/zz/internal/lz"
	"github.com/townsendmerino/zz/internal/text"
)

func putTestUvar(buf *bytes.Buffer, v uint64) {
	var tmp [10]byte
	n := binary.PutUvarint(tmp[:], v)
	buf.Write(tmp[:n])
}

func buildRawIndexArchive(rawIndex []byte, payloads ...[]byte) []byte {
	crcTab := crc32.MakeTable(crc32.Castagnoli)
	var out bytes.Buffer
	out.WriteString("ZARC\x00\x02")
	out.WriteByte(0)
	var hdr [12]byte
	binary.LittleEndian.PutUint32(hdr[0:4], uint32(len(rawIndex)))
	binary.LittleEndian.PutUint32(hdr[4:8], uint32(len(rawIndex)))
	binary.LittleEndian.PutUint32(hdr[8:12], crc32.Checksum(rawIndex, crcTab))
	out.Write(hdr[:])
	out.Write(rawIndex)
	for _, p := range payloads {
		out.Write(p)
	}
	return out.Bytes()
}

func TestAuditIndexAndHeaderMemoryBombs(t *testing.T) {
	var hdrBomb [32]byte
	copy(hdrBomb[:6], "ZARC\x00\x02")
	hdrBomb[6] = 1
	binary.LittleEndian.PutUint32(hdrBomb[7:11], 60<<20)
	binary.LittleEndian.PutUint32(hdrBomb[11:15], 8)
	if _, err := zz.OpenArchive(hdrBomb[:], zz.WithMaxMemory(4096)); !errors.Is(err, zz.ErrLimitExceeded) {
		t.Fatalf("expected ErrLimitExceeded on oversized rawIdxLen, got %v", err)
	}
	if _, err := zz.ListArchive(bytes.NewReader(hdrBomb[:]), zz.WithMaxMemory(4096)); !errors.Is(err, zz.ErrLimitExceeded) {
		t.Fatalf("expected ErrLimitExceeded from ListArchive, got %v", err)
	}
	if _, err := zz.UnpackFiles(bytes.NewReader(hdrBomb[:]), zz.WithMaxMemory(4096)); !errors.Is(err, zz.ErrLimitExceeded) {
		t.Fatalf("expected ErrLimitExceeded from UnpackFiles, got %v", err)
	}

	var idxCopies bytes.Buffer
	putTestUvar(&idxCopies, 0)
	putTestUvar(&idxCopies, 2048)
	putTestUvar(&idxCopies, 2048)
	putTestUvar(&idxCopies, 0)
	putTestUvar(&idxCopies, 500)
	for range 500 {
		putTestUvar(&idxCopies, 0)
		putTestUvar(&idxCopies, 0)
		putTestUvar(&idxCopies, 0)
	}
	putTestUvar(&idxCopies, 0)
	putTestUvar(&idxCopies, 0)
	putTestUvar(&idxCopies, 0)
	archCopies := buildRawIndexArchive(idxCopies.Bytes())
	if _, err := zz.OpenArchive(archCopies, zz.WithMaxMemory(4096)); !errors.Is(err, zz.ErrCorrupt) {
		t.Fatalf("expected ErrCorrupt on zero-length copyExtent bomb, got %v", err)
	}

	var fBomb bytes.Buffer
	fBomb.WriteString("ZFRM\x00\x02")
	putTestUvar(&fBomb, 0)
	putTestUvar(&fBomb, 16)
	fBomb.WriteByte(2 | (1 << 5))
	putTestUvar(&fBomb, 15)
	putTestUvar(&fBomb, 16000000)
	fBomb.Write(make([]byte, 4))
	fBomb.Write(make([]byte, 15))
	putTestUvar(&fBomb, 0)
	if _, err := zz.Decompress(nil, fBomb.Bytes(), zz.WithMaxMemory(65536)); !errors.Is(err, zz.ErrCorrupt) {
		t.Fatalf("expected ErrCorrupt on frame lzpLen bomb, got %v", err)
	}
	zr, err := zz.NewReader(bytes.NewReader(fBomb.Bytes()), zz.WithMaxMemory(65536))
	if err == nil {
		_, err = io.ReadAll(zr)
	}
	if !errors.Is(err, zz.ErrCorrupt) {
		t.Fatalf("expected ErrCorrupt from Reader on frame lzpLen bomb, got %v", err)
	}

	var idxBWT bytes.Buffer
	putTestUvar(&idxBWT, 0)
	putTestUvar(&idxBWT, 32)
	putTestUvar(&idxBWT, 32)
	putTestUvar(&idxBWT, 0)
	putTestUvar(&idxBWT, 0)
	putTestUvar(&idxBWT, 0)
	putTestUvar(&idxBWT, 0)
	putTestUvar(&idxBWT, 1)
	idxBWT.WriteByte(1 | (1 << 5))
	putTestUvar(&idxBWT, 32)
	putTestUvar(&idxBWT, 32)
	putTestUvar(&idxBWT, 16000000)
	putTestUvar(&idxBWT, 24)
	idxBWT.Write(make([]byte, 4))
	archBWT := buildRawIndexArchive(idxBWT.Bytes(), make([]byte, 24))
	if _, err := zz.OpenArchive(archBWT, zz.WithMaxMemory(65536)); !errors.Is(err, zz.ErrCorrupt) {
		t.Fatalf("expected ErrCorrupt on archive block lzpLen bomb, got %v", err)
	}

	var manyBlocks bytes.Buffer
	manyBlocks.WriteString("ZFRM\x00\x02")
	putTestUvar(&manyBlocks, 0)
	crcA := crc32.Checksum([]byte{'a'}, crc32.MakeTable(crc32.Castagnoli))
	var crcABytes [4]byte
	binary.LittleEndian.PutUint32(crcABytes[:], crcA)
	for range 4000 {
		putTestUvar(&manyBlocks, 1)
		manyBlocks.WriteByte(0)
		manyBlocks.Write(crcABytes[:])
		manyBlocks.WriteByte('a')
	}
	putTestUvar(&manyBlocks, 0)
	manyBlocks.Write(make([]byte, 4))
	if _, err := zz.Decompress(nil, manyBlocks.Bytes(), zz.WithMaxMemory(4096)); !errors.Is(err, zz.ErrLimitExceeded) {
		t.Fatalf("expected ErrLimitExceeded on 1-byte block metadata bomb, got %v", err)
	}
}

func TestAuditDisjointStreamExtents(t *testing.T) {
	payload := []byte("0123456789abcdef")
	crc := crc32.Checksum(payload, crc32.MakeTable(crc32.Castagnoli))
	var crcB [4]byte
	binary.LittleEndian.PutUint32(crcB[:], crc)

	var idx bytes.Buffer
	putTestUvar(&idx, 0)
	putTestUvar(&idx, 16)
	putTestUvar(&idx, 16)
	putTestUvar(&idx, 0)
	putTestUvar(&idx, 0)
	putTestUvar(&idx, 2)
	for _, name := range []string{"f1.txt", "f2.txt"} {
		putTestUvar(&idx, uint64(len(name)))
		idx.WriteString(name)
		putTestUvar(&idx, 0644)
		idx.WriteByte(0)
		putTestUvar(&idx, 0)
		putTestUvar(&idx, 16)
		idx.Write(crcB[:])
	}
	putTestUvar(&idx, 0)
	putTestUvar(&idx, 1)
	idx.WriteByte(0)
	putTestUvar(&idx, 16)
	putTestUvar(&idx, 0)
	putTestUvar(&idx, 0)
	putTestUvar(&idx, 16)
	idx.Write(crcB[:])

	arch := buildRawIndexArchive(idx.Bytes(), payload)
	if _, err := zz.OpenArchive(arch); !errors.Is(err, zz.ErrCorrupt) {
		t.Fatalf("expected ErrCorrupt on overlapping file stream extents, got %v", err)
	}
}

func TestAuditPathPortabilityAndSlashFirstConflict(t *testing.T) {
	deepParts := make([]string, 130)
	for i := range deepParts {
		deepParts[i] = "d"
	}
	badPaths := []string{
		strings.Join(deepParts, "/"),
		strings.Repeat("x", 256) + ".txt",
		"CON",
		"sub/nul.txt",
		"COM1.log",
		"dir/lpt9",
		"COM\u00b9",
		"trailing /file.txt",
		"trailing./file.txt",
	}
	for _, bp := range badPaths {
		var buf bytes.Buffer
		if err := zz.PackFiles(&buf, []zz.File{{Path: bp, Data: []byte("x")}}); !errors.Is(err, zz.ErrInvalidPath) {
			t.Fatalf("expected ErrInvalidPath for non-portable path %q, got %v", bp, err)
		}
	}

	var conflictBuf bytes.Buffer
	err := zz.PackFiles(&conflictBuf, []zz.File{
		{Path: "a", Data: []byte("file")},
		{Path: "a.txt", Data: []byte("sibling")},
		{Path: "a/b", Data: []byte("child")},
	})
	if !errors.Is(err, zz.ErrCorrupt) {
		t.Fatalf("expected ErrCorrupt for file/dir conflict {a, a.txt, a/b}, got %v", err)
	}

	var validBuf bytes.Buffer
	err = zz.PackFiles(&validBuf, []zz.File{
		{Path: "a", Mode: fs.ModeDir | 0750},
		{Path: "a.txt", Data: []byte("sibling")},
		{Path: "a/b", Data: []byte("child")},
	})
	if err != nil {
		t.Fatalf("expected valid explicit dir + sibling + child to succeed, got %v", err)
	}
}

func TestAuditBWT32BitPrimaryIdxLargeLZAndAliasing(t *testing.T) {
	for _, badIdx := range []uint32{0xFFFFFFFF, 0x80000000, 100} {
		raw := make([]byte, 20+16)
		binary.LittleEndian.PutUint32(raw[:4], badIdx)
		var ws text.BWTWorkspace
		if _, ok := text.BWTDecode(raw, nil, &ws); ok {
			t.Fatalf("expected BWTDecode to reject primaryIdx=%#x", badIdx)
		}
	}

	hiEnt := make([]byte, 160*1024)
	_, _ = rand.Read(hiEnt)
	lws := lz.AcquireWorkspace()
	encLZ := lz.Encode(hiEnt, lws, 2)
	decLZ, ok := lz.Decode(encLZ, len(hiEnt), nil, lws)
	lz.ReleaseWorkspace(lws)
	if !ok || !bytes.Equal(decLZ, hiEnt) {
		t.Fatalf("multi-segment >65536 literal lz round-trip failed (ok=%v len=%d)", ok, len(decLZ))
	}

	blockA := makeSyntheticARM64Code(300 * 1024)
	blockB := make([]byte, 300*1024)
	for off := 0; off+32 <= len(blockB); off += 32 {
		copy(blockB[off:off+24], blockA[off:off+24])
		binary.LittleEndian.PutUint64(blockB[off+24:off+32], uint64(off)*0x9E3779B97F4A7C15)
	}
	var crossArch bytes.Buffer
	if err := zz.PackFiles(&crossArch, []zz.File{
		{Path: "one.bin", Data: blockA},
		{Path: "two.bin", Data: blockB},
	}, zz.WithLevel(zz.LevelBest), zz.WithBlockSize(64*1024)); err != nil {
		t.Fatal(err)
	}
	unpackedCross, err := zz.UnpackBytes(crossArch.Bytes())
	if err != nil || len(unpackedCross) != 2 || !bytes.Equal(unpackedCross[0].Data, blockA) || !bytes.Equal(unpackedCross[1].Data, blockB) {
		t.Fatalf("cross-block DeferredCopy round-trip failed: err=%v", err)
	}

	if got := zz.MaxCompressedLen(math.MaxInt); got <= 0 {
		t.Fatalf("MaxCompressedLen(math.MaxInt) wrapped negative: %d", got)
	}

	orig := makeSyntheticText(32 * 1024)
	shared := make([]byte, zz.MaxCompressedLen(len(orig))+len(orig))
	copy(shared, orig)
	comp, err := zz.Compress(shared[:0], shared[:len(orig)], zz.WithLevel(zz.LevelFast), zz.WithWorkers(math.MaxInt))
	if err != nil {
		t.Fatalf("aliased Compress failed: %v", err)
	}
	decShared := make([]byte, max(len(comp), len(orig))+64)
	copy(decShared, comp)
	dec, err := zz.Decompress(decShared[:0], decShared[:len(comp)], zz.WithWorkers(math.MaxInt))
	if err != nil || !bytes.Equal(dec, orig) {
		t.Fatalf("aliased Decompress mismatch: err=%v", err)
	}
}

func TestAuditFilesystemPermissionsFIFOAndCollisions(t *testing.T) {
	if runtime.GOOS != "windows" {
		src := t.TempDir()
		privDir := filepath.Join(src, "private")
		roDir := filepath.Join(src, "readonly")
		if err := os.MkdirAll(privDir, 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(roDir, 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(privDir, "key.pem"), []byte("secret-key"), 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(roDir, "manifest.txt"), []byte("immutable"), 0444); err != nil {
			t.Fatal(err)
		}
		mkfifoForTest(filepath.Join(src, "ignored.fifo"))
		if err := os.Chmod(roDir, 0555); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(roDir, 0755) })

		var arch bytes.Buffer
		if err := zz.PackDir(&arch, src); err != nil {
			t.Fatalf("PackDir with 0700/0555 dirs and FIFO failed: %v", err)
		}

		dst := t.TempDir()
		t.Cleanup(func() { _ = os.Chmod(filepath.Join(dst, "readonly"), 0755) })
		if err := zz.UnpackDir(bytes.NewReader(arch.Bytes()), dst); err != nil {
			t.Fatalf("UnpackDir with 0555 dir + child failed: %v", err)
		}
		stPriv, err := os.Stat(filepath.Join(dst, "private"))
		if err != nil || stPriv.Mode().Perm() != 0700 {
			t.Fatalf("expected non-empty dir perm 0700 preserved, got %v (err=%v)", stPriv.Mode().Perm(), err)
		}
		stRO, err := os.Stat(filepath.Join(dst, "readonly"))
		if err != nil || stRO.Mode().Perm() != 0555 {
			t.Fatalf("expected read-only dir perm 0555 preserved, got %v (err=%v)", stRO.Mode().Perm(), err)
		}
		gotRO, err := os.ReadFile(filepath.Join(dst, "readonly", "manifest.txt"))
		if err != nil || string(gotRO) != "immutable" {
			t.Fatalf("readonly child mismatch: %q err=%v", string(gotRO), err)
		}
		if _, err := os.Lstat(filepath.Join(dst, "ignored.fifo")); !os.IsNotExist(err) {
			t.Fatalf("expected FIFO to be skipped, got err=%v", err)
		}

		if err := zz.UnpackDir(bytes.NewReader(arch.Bytes()), dst); err != nil {
			t.Fatalf("second UnpackDir overwrite failed: %v", err)
		}
	}

	probeDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(probeDir, "ProbeCase"), []byte("1"), 0644); err == nil {
		if _, errLower := os.Stat(filepath.Join(probeDir, "probECASE")); errLower == nil {
			dest := t.TempDir()
			err := zz.ExtractDir(dest, []zz.File{
				{Path: "Config.yml", Data: []byte("upper")},
				{Path: "config.yml", Data: []byte("lower")},
			}, zz.WithWorkers(4))
			if !errors.Is(err, zz.ErrCorrupt) {
				t.Fatalf("expected ErrCorrupt on case-colliding ExtractDir paths, got %v", err)
			}
		}
	}
}

func TestAuditDeterministicZipBudgetAndCrossISADeterminism(t *testing.T) {
	makeZip := func(seed string, n int) []byte {
		var buf bytes.Buffer
		zw := zip.NewWriter(&buf)
		zw.RegisterCompressor(zip.Deflate, func(out io.Writer) (io.WriteCloser, error) {
			return flate.NewWriter(out, 6)
		})
		fw, err := zw.Create(seed + ".txt")
		if err != nil {
			t.Fatal(err)
		}
		_, _ = fw.Write(bytes.Repeat([]byte(seed+"-content-line\n"), n))
		if err := zw.Close(); err != nil {
			t.Fatal(err)
		}
		return buf.Bytes()
	}

	files := []zz.File{
		{Path: "a.zip", Data: makeZip("alpha", 1500)},
		{Path: "b.zip", Data: makeZip("bravo", 1600)},
		{Path: "c.zip", Data: makeZip("charlie", 1700)},
		{Path: "d.zip", Data: makeZip("delta", 1800)},
	}
	const tightBudget = 110 * 1024
	var out1, out8 bytes.Buffer
	if err := zz.PackFiles(&out1, files, zz.WithZipOpen(true), zz.WithWorkers(1), zz.WithMaxMemory(tightBudget)); err != nil {
		t.Fatalf("PackFiles -j 1: %v", err)
	}
	if err := zz.PackFiles(&out8, files, zz.WithZipOpen(true), zz.WithWorkers(8), zz.WithMaxMemory(tightBudget)); err != nil {
		t.Fatalf("PackFiles -j 8: %v", err)
	}
	if !bytes.Equal(out1.Bytes(), out8.Bytes()) {
		t.Fatal("PackFiles WithZipOpen produced non-deterministic output under tight WithMaxMemory across worker counts")
	}

	if os.Getenv("ZZ_PRINT_ISA_DIGEST") == "1" {
		h := sha256.New()
		periodic := make([]byte, 64*1024)
		for i := 0; i < len(periodic); i += 4 {
			v := uint16((i/4)*37 + 1000)
			binary.LittleEndian.PutUint16(periodic[i:], v)
			binary.LittleEndian.PutUint16(periodic[i+2:], v^0x55AA)
		}
		txt := makeSyntheticText(96 * 1024)
		arm := makeSyntheticARM64Code(64 * 1024)
		x86 := makeSyntheticX86Code(64 * 1024)
		for _, lvl := range []int{zz.LevelFast, zz.LevelDefault, zz.LevelBest} {
			for _, blob := range [][]byte{periodic, txt, arm, x86} {
				c, err := zz.Compress(nil, blob, zz.WithLevel(lvl), zz.WithWorkers(2))
				if err != nil {
					t.Fatal(err)
				}
				h.Write(c)
			}
			var ab bytes.Buffer
			if err := zz.PackFiles(&ab, []zz.File{
				{Path: "p.pcm", Data: periodic},
				{Path: "t.go", Data: txt},
				{Path: "a.bin", Data: arm},
				{Path: "x.bin", Data: x86},
			}, zz.WithLevel(lvl), zz.WithWorkers(2)); err != nil {
				t.Fatal(err)
			}
			h.Write(ab.Bytes())
		}
		os.Stdout.WriteString("DIGEST=" + hex.EncodeToString(h.Sum(nil)) + "\n")
		return
	}

	if runtime.GOOS == "darwin" && runtime.GOARCH == "arm64" {
		cmdArm := exec.Command("go", "test", "-v", "-run", "^TestAuditDeterministicZipBudgetAndCrossISADeterminism$", ".")
		cmdArm.Env = append(os.Environ(), "GOWORK=off", "ZZ_PRINT_ISA_DIGEST=1", "GOARCH=arm64")
		outArm, errArm := cmdArm.CombinedOutput()
		if errArm != nil {
			t.Fatalf("arm64 digest subprocess failed: %v\n%s", errArm, string(outArm))
		}

		cmdAmd := exec.Command("go", "test", "-v", "-run", "^TestAuditDeterministicZipBudgetAndCrossISADeterminism$", ".")
		cmdAmd.Env = append(os.Environ(), "GOWORK=off", "ZZ_PRINT_ISA_DIGEST=1", "GOARCH=amd64")
		outAmd, errAmd := cmdAmd.CombinedOutput()
		if errAmd == nil {
			extractDigest := func(b []byte) string {
				for _, line := range strings.Split(string(b), "\n") {
					if strings.HasPrefix(line, "DIGEST=") {
						return strings.TrimSpace(line)
					}
				}
				return ""
			}
			dArm, dAmd := extractDigest(outArm), extractDigest(outAmd)
			if dArm == "" || dArm != dAmd {
				t.Fatalf("cross-ISA compressed output drift: arm64=%q vs amd64=%q", dArm, dAmd)
			}
		}
	}
}

func TestCLIAndMmapFastPath(t *testing.T) {
	binPath := filepath.Join(t.TempDir(), "zz")
	if runtime.GOOS == "windows" {
		binPath += ".exe"
	}
	buildCmd := exec.Command("go", "build", "-o", binPath, "./cmd/zz")
	buildCmd.Env = append(os.Environ(), "GOWORK=off")
	if out, err := buildCmd.CombinedOutput(); err != nil {
		t.Fatalf("go build ./cmd/zz failed: %v\n%s", err, string(out))
	}

	runZZ := func(args ...string) (string, error) {
		cmd := exec.Command(binPath, args...)
		out, err := cmd.CombinedOutput()
		return string(out), err
	}

	if out, err := runZZ("--version"); err != nil || !strings.Contains(out, "zz ") {
		t.Fatalf("--version failed: err=%v out=%q", err, out)
	}
	if out, err := runZZ("--help"); err != nil || !strings.Contains(out, "Archive commands:") {
		t.Fatalf("--help failed: err=%v out=%q", err, out)
	}

	work := t.TempDir()
	bigPayload := make([]byte, 9<<20)
	_, _ = rand.Read(bigPayload[:(8<<20)+(256<<10)])
	copy(bigPayload[(8<<20)+(256<<10):], makeSyntheticText(768<<10))
	wantSum := sha256.Sum256(bigPayload)

	bigFile := filepath.Join(work, "big.bin")
	if err := os.WriteFile(bigFile, bigPayload, 0640); err != nil {
		t.Fatal(err)
	}

	streamZZ := filepath.Join(work, "big.bin.zz")
	if err := os.WriteFile(streamZZ, []byte("old"), 0600); err != nil {
		t.Fatal(err)
	}
	if out, err := runZZ("s", "-1", "-q", bigFile, streamZZ); err != nil {
		t.Fatalf("zz s mmap failed: %v\n%s", err, out)
	}
	if runtime.GOOS != "windows" {
		if st, err := os.Stat(streamZZ); err != nil || st.Mode().Perm() != 0600 {
			t.Fatalf("expected existing 0600 mode preserved on streamZZ, got %v (err=%v)", st.Mode().Perm(), err)
		}
	}
	restoredStream := filepath.Join(work, "big.restored")
	if out, err := runZZ("d", "-q", streamZZ, restoredStream); err != nil {
		t.Fatalf("zz d mmap failed: %v\n%s", err, out)
	}
	gotBytes, err := os.ReadFile(restoredStream)
	if err != nil || sha256.Sum256(gotBytes) != wantSum {
		t.Fatalf("zz s -> zz d 9 MiB mmap round-trip SHA-256 mismatch (err=%v)", err)
	}

	inDir := filepath.Join(work, "tree")
	if err := os.MkdirAll(filepath.Join(inDir, "keep"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(inDir, "skip"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(inDir, "keep", "big.bin"), bigPayload, 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(inDir, "skip", "other.txt"), []byte("do not extract"), 0644); err != nil {
		t.Fatal(err)
	}

	singleArch := filepath.Join(work, "single.zz")
	if out, err := runZZ("c", "-1", "-q", singleArch, bigFile); err != nil {
		t.Fatalf("zz c single >= 8 MiB mmap failed: %v\n%s", err, out)
	}
	if out, err := runZZ("t", "-q", singleArch); err != nil {
		t.Fatalf("zz t single >= 8 MiB mmap failed: %v\n%s", err, out)
	}

	treeArch := filepath.Join(work, "tree.zz")
	if out, err := runZZ("c", "-1", "-q", treeArch, inDir); err != nil {
		t.Fatalf("zz c tree failed: %v\n%s", err, out)
	}
	listOut, err := runZZ("l", treeArch)
	if err != nil || !strings.Contains(listOut, "keep/big.bin") {
		t.Fatalf("zz l failed: err=%v out=%q", err, listOut)
	}
	if out, err := runZZ("t", "-q", treeArch); err != nil {
		t.Fatalf("zz t tree >= 8 MiB mmap failed: %v\n%s", err, out)
	}

	if _, err := runZZ("x", treeArch, filepath.Join(work, "bad_extract"), ""); err == nil {
		t.Fatal("expected empty filter argument to zz x to fail")
	}

	extractOut := filepath.Join(work, "extracted")
	if out, err := runZZ("x", "-q", treeArch, extractOut, "keep"); err != nil {
		t.Fatalf("zz x filtered >= 8 MiB mmap failed: %v\n%s", err, out)
	}
	gotKeep, err := os.ReadFile(filepath.Join(extractOut, "keep", "big.bin"))
	if err != nil || sha256.Sum256(gotKeep) != wantSum {
		t.Fatalf("filtered zz x keep/big.bin mismatch (err=%v)", err)
	}
	if _, err := os.Stat(filepath.Join(extractOut, "skip", "other.txt")); !os.IsNotExist(err) {
		t.Fatalf("expected skip/other.txt excluded by filter, got err=%v", err)
	}

	// Clustered short flags, -j<N>, and --max-memory=<N>B suffix support.
	clustArch := filepath.Join(work, "clustered.zz")
	if out, err := runZZ("c", "-1zq", "-j2", "--max-memory=128MB", clustArch, inDir); err != nil {
		t.Fatalf("clustered flags zz c failed: %v\n%s", err, out)
	}

	// Symlinked directory self-inclusion rejection.
	if runtime.GOOS != "windows" {
		symDir := filepath.Join(work, "sym-tree")
		if err := os.Symlink(inDir, symDir); err == nil {
			if _, err := runZZ("c", filepath.Join(symDir, "inside.zz"), inDir); err == nil {
				t.Fatal("expected zz c to reject output archive inside symlinked input tree")
			}
		}
	}

	// Same-file input/output rejection on zz s / zz d.
	if _, err := runZZ("s", bigFile, bigFile); err == nil {
		t.Fatal("expected zz s to reject identical input and output file")
	}
}

func TestPre10CarbonReviewRegressions(t *testing.T) {
	// 1. ParseWordDict malformed nPref=255, nTwo=0 must return false without panicking.
	badDict := make([]byte, 3+255+32)
	badDict[0] = 0   // nSing = 0
	badDict[1] = 255 // nPref = 255
	for i := range 255 {
		badDict[3+i] = byte(i)
	}
	// nTwo = 0 at badDict[3+255 : 3+255+2]
	if _, ok := text.ParseWordDict(badDict); ok {
		t.Fatal("expected ParseWordDict to reject nPref=255 with nTwo=0")
	}

	// 2. Empty-frame concatenation metadata bomb in Decompress.
	var emptyFrame bytes.Buffer
	emptyFrame.WriteString("ZFRM\x00\x02")
	emptyFrame.WriteByte(0) // frameFlags = 0
	emptyFrame.WriteByte(0) // EOF rawLen = 0
	var zeroCRC [4]byte
	binary.LittleEndian.PutUint32(zeroCRC[:], crc32.Checksum(nil, crc32.MakeTable(crc32.Castagnoli)))
	emptyFrame.Write(zeroCRC[:])
	concatEmpty := bytes.Repeat(emptyFrame.Bytes(), 5000)
	if _, err := zz.Decompress(nil, concatEmpty, zz.WithMaxMemory(4096)); !errors.Is(err, zz.ErrLimitExceeded) {
		t.Fatalf("expected ErrLimitExceeded on concatenated empty-frame metadata bomb, got %v", err)
	}

	// 3. Reader.Close -> io.ErrClosedPipe and immediate first-byte magic rejection.
	validStream, err := zz.Compress(nil, []byte("hello world"), zz.WithLevel(zz.LevelFast))
	if err != nil {
		t.Fatal(err)
	}
	rd, err := zz.NewReader(bytes.NewReader(validStream))
	if err != nil {
		t.Fatal(err)
	}
	if err := rd.Close(); err != nil {
		t.Fatal(err)
	}
	var one [1]byte
	if _, err := rd.Read(one[:]); !errors.Is(err, io.ErrClosedPipe) {
		t.Fatalf("expected io.ErrClosedPipe after Reader.Close, got %v", err)
	}

	badMagicRd, err := zz.NewReader(strings.NewReader("X"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := badMagicRd.Read(one[:]); !errors.Is(err, zz.ErrCorrupt) {
		t.Fatalf("expected immediate ErrCorrupt on 1-byte bad magic, got %v", err)
	}

	// 4. CompressTo multi-block parity & Archive.ReadFile empty non-nil slice.
	multiPayload := bytes.Repeat(makeSyntheticText(64*1024), 4)
	var ctoBuf bytes.Buffer
	if err := zz.CompressTo(&ctoBuf, multiPayload, zz.WithLevel(zz.LevelDefault), zz.WithBlockSize(64*1024), zz.WithWorkers(2)); err != nil {
		t.Fatalf("CompressTo failed: %v", err)
	}
	decCto, err := zz.Decompress(nil, ctoBuf.Bytes())
	if err != nil || !bytes.Equal(decCto, multiPayload) {
		t.Fatalf("CompressTo round-trip mismatch: err=%v", err)
	}

	var emptyArchBuf bytes.Buffer
	if err := zz.PackFiles(&emptyArchBuf, []zz.File{{Path: "empty.txt", Data: nil}}); err != nil {
		t.Fatal(err)
	}
	archFS, err := zz.OpenArchive(emptyArchBuf.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	emptyData, err := archFS.ReadFile("empty.txt")
	if err != nil || emptyData == nil || len(emptyData) != 0 {
		t.Fatalf("expected non-nil empty []byte{} from Archive.ReadFile, got nil=%v len=%d err=%v", emptyData == nil, len(emptyData), err)
	}

	// 5. ExtractDir pre-existing 0500 implicit ancestor preservation and local conflict error classification.
	if runtime.GOOS != "windows" {
		dst := t.TempDir()
		anc := filepath.Join(dst, "vault")
		if err := os.MkdirAll(anc, 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(anc, 0500); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(anc, 0700) })

		if err := zz.ExtractDir(dst, []zz.File{{Path: "vault/item.txt", Data: []byte("ok")}}); err != nil {
			t.Fatalf("ExtractDir into 0500 ancestor failed: %v", err)
		}
		stAnc, err := os.Stat(anc)
		if err != nil || stAnc.Mode().Perm() != 0500 {
			t.Fatalf("expected pre-existing implicit ancestor perm 0500 preserved, got %04o (err=%v)", stAnc.Mode().Perm(), err)
		}

		// Local destination conflict (existing file obstructing directory) must NOT masquerade as ErrCorrupt.
		conflictDst := t.TempDir()
		if err := os.WriteFile(filepath.Join(conflictDst, "blocker"), []byte("file"), 0644); err != nil {
			t.Fatal(err)
		}
		cErr := zz.ExtractDir(conflictDst, []zz.File{{Path: "blocker/child.txt", Data: []byte("x")}})
		if cErr == nil || errors.Is(cErr, zz.ErrCorrupt) || !errors.Is(cErr, fs.ErrExist) {
			t.Fatalf("expected fs.ErrExist (not ErrCorrupt) on local destination conflict, got %v", cErr)
		}
	}

	// 6. Case-insensitive preflight rejection for file-vs-dir prefix ("App" vs "app/x") and dir-vs-dir ("DirA" vs "dira").
	probeDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(probeDir, "CaseCheck"), []byte("1"), 0644); err == nil {
		if _, errLower := os.Stat(filepath.Join(probeDir, "casecheck")); errLower == nil {
			ciDest := t.TempDir()
			keepFile := filepath.Join(ciDest, "untouched.txt")
			if err := os.WriteFile(keepFile, []byte("safe"), 0644); err != nil {
				t.Fatal(err)
			}
			if err := zz.ExtractDir(ciDest, []zz.File{
				{Path: "App", Data: []byte("bin")},
				{Path: "app/config.json", Data: []byte("{}")},
			}); !errors.Is(err, zz.ErrCorrupt) {
				t.Fatalf("expected ErrCorrupt on case-colliding file/dir prefix, got %v", err)
			}
			if err := zz.ExtractDir(ciDest, []zz.File{
				{Path: "DirA", Mode: fs.ModeDir | 0700},
				{Path: "dira", Mode: fs.ModeDir | 0755},
			}); !errors.Is(err, zz.ErrCorrupt) {
				t.Fatalf("expected ErrCorrupt on case-colliding explicit dirs, got %v", err)
			}
		}
	}
}

func TestSegmentedArchiveStreamingClonesAndFilterSeek(t *testing.T) {
	srcDir := t.TempDir()

	// Force segmented mode under a tight 8 MiB WithMaxMemory cap (cutoff = 4 MiB, segTarget = 2 MiB):
	// - 2 identical 3.5 MiB high-entropy binary blobs (> 2 MiB segTarget -> segKindStream + 0-byte entryFlagClone!)
	// - 20 source/JSON files + duplicate source files + an embedded .zip + empty dir.
	bigWeights := make([]byte, 3500*1024)
	for i := 0; i+8 <= len(bigWeights); i += 8 {
		binary.LittleEndian.PutUint64(bigWeights[i:], uint64(i)*0x9E3779B97F4A7C15^0xBF58476D1CE4E5B9)
	}
	for _, rel := range []string{"models/a/weights.safetensors", "worktrees/dup/weights.safetensors"} {
		full := filepath.Join(srcDir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(full), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, bigWeights, 0600); err != nil {
			t.Fatal(err)
		}
	}

	var zipBuf bytes.Buffer
	zw := zip.NewWriter(&zipBuf)
	zf, err := zw.Create("nested/hello.go")
	if err != nil {
		t.Fatal(err)
	}
	_, _ = zf.Write(bytes.Repeat([]byte("package nested\nfunc Run() int { return 42 }\n"), 300))
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(srcDir, "cache"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(srcDir, "cache/mod.zip"), zipBuf.Bytes(), 0644); err != nil {
		t.Fatal(err)
	}

	for i := range 20 {
		body := bytes.Repeat([]byte("package engine\n// Segmented solid block test file\n"), 600)
		body = append(body, byte('A'+(i%5))) // 4x duplicate groups across 20 files!
		full := filepath.Join(srcDir, "pkg", "sub", "f_"+string(rune('a'+i))+".go")
		if err := os.MkdirAll(filepath.Dir(full), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, body, 0644); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.MkdirAll(filepath.Join(srcDir, "empty_dir"), 0750); err != nil {
		t.Fatal(err)
	}

	archPath := filepath.Join(t.TempDir(), "segmented.zz")
	af, err := os.Create(archPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := zz.PackDir(af, srcDir, zz.WithLevel(zz.LevelDefault), zz.WithZipOpen(true), zz.WithMaxMemory(8<<20), zz.WithWorkers(4)); err != nil {
		_ = af.Close()
		t.Fatalf("segmented PackDir failed: %v", err)
	}
	if err := af.Close(); err != nil {
		t.Fatal(err)
	}

	archBytes, err := os.ReadFile(archPath)
	if err != nil {
		t.Fatal(err)
	}
	// Duplicate 3.5 MiB high-entropy file must be deduplicated via entryFlagClone (< 4.2 MiB total archive!).
	if len(archBytes) >= 4300*1024 {
		t.Fatalf("expected 0-byte clone dedup on 2x3.5 MiB incompressible blobs (<4.3 MiB), got %d B", len(archBytes))
	}

	// 1. Header-only ListArchive must succeed even when payload bytes are stripped completely!
	compIdxLen := int(binary.LittleEndian.Uint32(archBytes[11:15]))
	headerAndIndexOnly := archBytes[:19+compIdxLen]
	listed, err := zz.ListArchive(bytes.NewReader(headerAndIndexOnly), zz.WithMaxMemory(8<<20))
	if err != nil {
		t.Fatalf("header-only ListArchive on segmented archive failed: %v", err)
	}
	if len(listed) < 23 {
		t.Fatalf("unexpected entry count from ListArchive: %d", len(listed))
	}

	// 2. Bounded-memory VerifyArchive must pass on intact archive and fail on payload bit flip.
	fCnt, totB, err := zz.VerifyArchive(bytes.NewReader(archBytes), zz.WithMaxMemory(8<<20), zz.WithWorkers(4))
	if err != nil || fCnt != 23 || totB <= int64(len(bigWeights)*2) {
		t.Fatalf("VerifyArchive failed: cnt=%d tot=%d err=%v", fCnt, totB, err)
	}
	corruptCopy := bytes.Clone(archBytes)
	corruptCopy[len(corruptCopy)-17] ^= 0xFF
	if _, _, err := zz.VerifyArchive(bytes.NewReader(corruptCopy), zz.WithMaxMemory(8<<20)); err == nil {
		t.Fatal("expected VerifyArchive error on corrupted segmented payload")
	}

	// 3. Full UnpackDir under tight 8 MiB WithMaxMemory cap must restore all files & clones bit-for-bit.
	fullOut := t.TempDir()
	rf, err := os.Open(archPath)
	if err != nil {
		t.Fatal(err)
	}
	err = zz.UnpackDir(rf, fullOut, zz.WithMaxMemory(8<<20), zz.WithWorkers(4))
	_ = rf.Close()
	if err != nil {
		t.Fatalf("segmented UnpackDir failed: %v", err)
	}
	for _, rel := range []string{"models/a/weights.safetensors", "worktrees/dup/weights.safetensors"} {
		got, rErr := os.ReadFile(filepath.Join(fullOut, filepath.FromSlash(rel)))
		if rErr != nil || !bytes.Equal(got, bigWeights) {
			t.Fatalf("mismatch on extracted %s: err=%v", rel, rErr)
		}
	}
	gotZip, err := os.ReadFile(filepath.Join(fullOut, "cache/mod.zip"))
	if err != nil || !bytes.Equal(gotZip, zipBuf.Bytes()) {
		t.Fatalf("mismatch on cracked .zip inside segmented archive: err=%v", err)
	}

	// 4. Filtered UnpackDir requesting ONLY the clone ("worktrees/dup") while excluding canonical ("models/a")
	// must extract ONLY worktrees/dup/weights.safetensors and write zero excluded paths.
	fltOut := t.TempDir()
	rf2, err := os.Open(archPath)
	if err != nil {
		t.Fatal(err)
	}
	err = zz.UnpackDir(rf2, fltOut, zz.WithMaxMemory(8<<20), zz.WithPathFilter("worktrees/dup"))
	_ = rf2.Close()
	if err != nil {
		t.Fatalf("filtered clone UnpackDir failed: %v", err)
	}
	gotCloneOnly, err := os.ReadFile(filepath.Join(fltOut, "worktrees/dup/weights.safetensors"))
	if err != nil || !bytes.Equal(gotCloneOnly, bigWeights) {
		t.Fatalf("filtered clone content mismatch: err=%v", err)
	}
	if _, err := os.Stat(filepath.Join(fltOut, "models")); !os.IsNotExist(err) {
		t.Fatalf("excluded canonical path was unexpectedly extracted: err=%v", err)
	}

	// 5. WithMaxOutput disk-bomb guard rejects extraction before writing exceeding total bytes.
	if err := zz.UnpackDir(bytes.NewReader(archBytes), t.TempDir(), zz.WithMaxMemory(8<<20), zz.WithMaxOutput(2<<20)); !errors.Is(err, zz.ErrLimitExceeded) {
		t.Fatalf("expected ErrLimitExceeded from WithMaxOutput(2 MiB), got %v", err)
	}
}
