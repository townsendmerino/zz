package zz_test

import (
	"archive/zip"
	"bytes"
	"compress/flate"
	"encoding/binary"
	"errors"
	"io"
	"math"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/townsendmerino/zz"
	"github.com/townsendmerino/zz/internal/delta"
)

// A failed UnpackDir must remove newly created files and directories from earlier segments and
// restore pre-existing directories' original permissions and timestamps rather than leaving
// partial output or applying the failed archive's directory metadata.
func TestFailedUnpackRollsBackNewEntriesAndPreservesDirMeta(t *testing.T) {
	dst := t.TempDir()
	privDir := filepath.Join(dst, "priv")
	if err := os.MkdirAll(privDir, 0o700); err != nil {
		t.Fatal(err)
	}
	origTime := time.Date(2020, 3, 14, 15, 9, 26, 0, time.UTC)
	oldFile := filepath.Join(privDir, "existing.txt")
	if err := os.WriteFile(oldFile, []byte("precious original"), 0o600); err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" {
		if err := os.Chmod(privDir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Chtimes(privDir, origTime, origTime); err != nil {
		t.Fatal(err)
	}

	src := t.TempDir()
	for name, body := range map[string][]byte{
		"empty_new.txt":     nil,
		"newdir/seg0.bin":   bytes.Repeat([]byte("segment0-data-"), 90_000),
		"priv/existing.txt": bytes.Repeat([]byte("replacement-"), 90_000),
		"tail/seg1.bin":     bytes.Repeat([]byte("segment1-tail-"), 200_000),
	} {
		p := filepath.Join(src, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, body, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	newTime := time.Date(2026, 8, 1, 0, 0, 0, 0, time.UTC)
	_ = os.Chmod(filepath.Join(src, "priv"), 0o755)
	_ = os.Chtimes(filepath.Join(src, "priv"), newTime, newTime)

	var buf bytes.Buffer
	if err := zz.PackDir(&buf, src, zz.WithLevel(zz.LevelFast), zz.WithMaxMemory(1<<20)); err != nil {
		t.Fatal(err)
	}
	full := buf.Bytes()
	cut := len(full) * 2 / 3
	if err := zz.UnpackDir(bytes.NewReader(full[:cut]), dst, zz.WithMaxMemory(1<<20)); err == nil {
		t.Fatal("truncated segmented archive unexpectedly unpacked without error")
	}

	if _, err := os.Lstat(filepath.Join(dst, "empty_new.txt")); !os.IsNotExist(err) {
		t.Errorf("newly created 0-byte file leaked after rollback: err=%v", err)
	}
	if _, err := os.Lstat(filepath.Join(dst, "newdir")); !os.IsNotExist(err) {
		t.Errorf("newly created directory leaked after rollback: err=%v", err)
	}
	if got, err := os.ReadFile(oldFile); err != nil || string(got) != "precious original" {
		t.Fatalf("existing.txt after rollback = %q, %v", got, err)
	}
	st, err := os.Lstat(privDir)
	if err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" && st.Mode().Perm() != 0o700 {
		t.Errorf("privDir perm mutated by failed archive: got %o, want 0700", st.Mode().Perm())
	}
	if !st.ModTime().Truncate(time.Second).Equal(origTime) {
		t.Errorf("privDir mtime mutated by failed archive: got %v, want %v", st.ModTime(), origTime)
	}
}

func TestUnicodeNormalizationCollisionRejectedCleanly(t *testing.T) {
	probe := t.TempDir()
	nfc := "caf\u00e9"
	nfd := "cafe\u0301"
	if err := os.Mkdir(filepath.Join(probe, nfc), 0o755); err != nil {
		t.Fatal(err)
	}
	st1, _ := os.Lstat(filepath.Join(probe, nfc))
	st2, err := os.Lstat(filepath.Join(probe, nfd))
	if err != nil || !os.SameFile(st1, st2) {
		t.Skip("filesystem does not fold NFC/NFD Unicode normalization")
	}

	var arch bytes.Buffer
	err = zz.PackFiles(&arch, []zz.File{
		{Path: nfc + "/a.txt", Data: []byte("one"), Mode: 0o644},
		{Path: nfd + "/b.txt", Data: []byte("two"), Mode: 0o644},
	})
	if err != nil {
		t.Fatal(err)
	}

	for _, nonEmpty := range []bool{false, true} {
		dst := t.TempDir()
		if nonEmpty {
			if err := os.WriteFile(filepath.Join(dst, "keep.txt"), []byte("keep"), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		err := zz.UnpackDir(bytes.NewReader(arch.Bytes()), dst)
		if !errors.Is(err, zz.ErrCorrupt) {
			t.Fatalf("nonEmpty=%v: got %v, want ErrCorrupt", nonEmpty, err)
		}
		if _, sErr := os.Lstat(filepath.Join(dst, nfc)); !os.IsNotExist(sErr) {
			t.Errorf("nonEmpty=%v: colliding directory left behind after rollback", nonEmpty)
		}
	}
}

func TestMaxMemorySymmetryAndPathFilterNormalization(t *testing.T) {
	// 1. ZipOpen solid-segment pack under tight budget must verify and unpack under the same budget.
	src := t.TempDir()
	var zbuf bytes.Buffer
	zw := zip.NewWriter(&zbuf)
	zw.RegisterCompressor(zip.Deflate, func(out io.Writer) (io.WriteCloser, error) {
		return flate.NewWriter(out, 6)
	})
	chunk := bytes.Repeat([]byte("repeated-zip-member-content-0123456789abcdef\n"), 2400) // ~108 KiB
	for i := range 50 {
		fw, err := zw.Create(filepath.ToSlash(filepath.Join("m", string(rune('a'+i%26)), string(rune('0'+i/26))+".txt")))
		if err != nil {
			t.Fatal(err)
		}
		_, _ = fw.Write(chunk)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(src, "pkg", "sub"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(src, "pkg", "sub", "bundle.zip"), zbuf.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(src, " leading.txt"), []byte("space prefix"), 0o644); err != nil {
		t.Fatal(err)
	}

	const budget = 8 << 20
	var arch bytes.Buffer
	if err := zz.PackDir(&arch, src, zz.WithMaxMemory(budget), zz.WithZipOpen(true), zz.WithLevel(zz.LevelFast)); err != nil {
		t.Fatalf("PackDir(8 MiB, ZipOpen): %v", err)
	}
	if _, _, err := zz.VerifyArchive(bytes.NewReader(arch.Bytes()), zz.WithMaxMemory(budget)); err != nil {
		t.Fatalf("VerifyArchive(8 MiB): %v", err)
	}
	out := t.TempDir()
	if err := zz.UnpackDir(bytes.NewReader(arch.Bytes()), out, zz.WithMaxMemory(budget), zz.WithPathFilter("./pkg//sub/", " leading.txt")); err != nil {
		t.Fatalf("UnpackDir(8 MiB, normalized filters): %v", err)
	}
	if got, err := os.ReadFile(filepath.Join(out, "pkg", "sub", "bundle.zip")); err != nil || !bytes.Equal(got, zbuf.Bytes()) {
		t.Fatalf("reconstructed zip mismatch: err=%v", err)
	}
	if got, err := os.ReadFile(filepath.Join(out, " leading.txt")); err != nil || string(got) != "space prefix" {
		t.Fatalf("leading-space filtered file mismatch: %q, %v", got, err)
	}

	// 2. Small 64 KiB budget packs and unpacks a 100 KiB file via streaming segments without ErrLimitExceeded.
	smallSrc := t.TempDir()
	payload100k := bytes.Repeat([]byte("small-budget-streaming-check-"), 3600)
	if err := os.WriteFile(filepath.Join(smallSrc, "data.bin"), payload100k, 0o644); err != nil {
		t.Fatal(err)
	}
	var smallArch bytes.Buffer
	if err := zz.PackDir(&smallArch, smallSrc, zz.WithMaxMemory(64<<10), zz.WithLevel(zz.LevelFast)); err != nil {
		t.Fatalf("PackDir(64 KiB): %v", err)
	}
	smallOut := t.TempDir()
	if err := zz.UnpackDir(bytes.NewReader(smallArch.Bytes()), smallOut, zz.WithMaxMemory(64<<10)); err != nil {
		t.Fatalf("UnpackDir(64 KiB): %v", err)
	}
}

func TestOversizedQuickAndBWTFrameHeadersRejectedEarly(t *testing.T) {
	for _, codecFlag := range []byte{1, 3} { // codecQuick (>2 MiB) and codecTextBWT (==16 MiB)
		var frame []byte
		frame = append(frame, "ZFRM\x00\x02"...)
		frame = append(frame, 0) // frame flags
		var uv [binary.MaxVarintLen64]byte
		n := binary.PutUvarint(uv[:], 16<<20) // rawLen = 16 MiB
		frame = append(frame, uv[:n]...)
		frame = append(frame, codecFlag)
		frame = append(frame, 1)          // compLen = 1
		frame = append(frame, 0, 0, 0, 0) // crc32
		frame = append(frame, 0xff)       // 1 byte payload
		frame = append(frame, 0, 0, 0, 0, 0)

		if _, err := zz.Decompress(nil, frame); !errors.Is(err, zz.ErrCorrupt) {
			t.Fatalf("Decompress(codec=%d, rawLen=16MiB): got %v, want ErrCorrupt", codecFlag, err)
		}
		zr, err := zz.NewReader(bytes.NewReader(frame))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := io.ReadAll(zr); !errors.Is(err, zz.ErrCorrupt) {
			t.Fatalf("Reader(codec=%d, rawLen=16MiB): got %v, want ErrCorrupt", codecFlag, err)
		}
	}
}

func TestEntropyQ16AboveUint32Total(t *testing.T) {
	if math.MaxInt <= math.MaxUint32 {
		t.Skip("64-bit int required")
	}
	var hist [256]int
	perSym := 1 << 20
	perSym <<= 4 // 2^24 on 64-bit platforms
	total := 0
	for i := range hist {
		hist[i] = perSym
		total += perSym
	}
	got := float64(delta.EntropyQ16(&hist, total)) / 65536.0
	if math.Abs(got-8.0) > 0.001 {
		t.Fatalf("EntropyQ16(2^32 uniform) = %.4f, want 8.0000", got)
	}
}
