package zz_test

import (
	"archive/zip"
	"bytes"
	"compress/flate"
	"encoding/binary"
	"hash/crc32"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/townsendmerino/zz"
)

var fuzzCRC32C = crc32.MakeTable(crc32.Castagnoli)

func FuzzDecompress(f *testing.F) {
	samples := [][]byte{
		nil,
		[]byte("a"),
		makeSyntheticText(512),
		makeSyntheticText(8192),
		makeSyntheticARM64Code(4096),
		makeSyntheticX86Code(4096),
		makeSyntheticELF64X86_64(8192),
		makeSyntheticCol32Table(8192),
		makeSynthetic2D16Raster(64, 64),
		makeSyntheticPCM16Stereo(512),
	}
	for _, lvl := range []int{zz.LevelFast, zz.LevelDefault, zz.LevelBest} {
		for _, s := range samples {
			if c, err := zz.Compress(nil, s, zz.WithLevel(lvl)); err == nil {
				f.Add(c)
			}
		}
	}
	for _, s := range samples {
		if c, err := zz.Compress(nil, s, zz.WithLevel(zz.LevelDefault), zz.WithStaticANS(true)); err == nil {
			f.Add(c)
		}
	}
	f.Add([]byte("ZFRM\x00\x02\x00\x80\x02\x01\x10\x00\x00\x00\x00\x03\x02\x00\x01\x01\x01\x00\x00\x00\x00"))

	f.Fuzz(func(t *testing.T, data []byte) {
		_, _ = zz.Decompress(nil, data, zz.WithMaxMemory(2<<20))
		rd, err := zz.NewReader(bytes.NewReader(data), zz.WithMaxMemory(2<<20))
		if err == nil {
			var buf [4096]byte
			total := 0
			for total <= (2 << 20) {
				n, rErr := rd.Read(buf[:])
				total += n
				if rErr != nil {
					break
				}
			}
			_ = rd.Close()
		}
	})
}

func FuzzCompressRoundTrip(f *testing.F) {
	f.Add([]byte(nil), uint8(1), uint8(1))
	f.Add([]byte("z"), uint8(2), uint8(2))
	f.Add(makeSyntheticText(4096), uint8(2), uint8(2))
	f.Add(makeSyntheticARM64Code(4096), uint8(3), uint8(2))
	f.Add(makeSyntheticX86Code(4096), uint8(1), uint8(4))
	f.Add(makeSyntheticELF64X86_64(8192), uint8(2), uint8(2))
	f.Add(makeSyntheticCol32Table(8192), uint8(2), uint8(2))
	f.Add(makeSynthetic2D16Raster(64, 64), uint8(1), uint8(2))
	f.Add(makeSyntheticPCM16Stereo(512), uint8(2), uint8(1))

	f.Fuzz(func(t *testing.T, src []byte, lvlRaw uint8, workersRaw uint8) {
		if len(src) > 256*1024 {
			src = src[:256*1024]
		}
		mode := int(lvlRaw % 5)
		workers := int(workersRaw%4) + 1
		opts := []zz.Option{zz.WithBlockSize(64 * 1024), zz.WithWorkers(workers)}
		switch mode {
		case 0:
			opts = append(opts, zz.WithLevel(zz.LevelFast))
		case 1:
			opts = append(opts, zz.WithLevel(zz.LevelDefault))
		case 2:
			opts = append(opts, zz.WithLevel(zz.LevelBest))
		case 3:
			opts = append(opts, zz.WithLevel(zz.LevelFast), zz.WithFastEffort(2))
		default:
			opts = append(opts, zz.WithLevel(zz.LevelDefault), zz.WithStaticANS(true))
		}

		comp, err := zz.Compress(nil, src, opts...)
		if err != nil {
			t.Fatalf("Compress(len=%d, mode=%d): %v", len(src), mode, err)
		}
		if len(comp) > zz.MaxCompressedLen(len(src)) {
			t.Fatalf("len(comp)=%d > MaxCompressedLen(%d)=%d", len(comp), len(src), zz.MaxCompressedLen(len(src)))
		}
		got, err := zz.Decompress(nil, comp, zz.WithWorkers(workers))
		if err != nil {
			t.Fatalf("Decompress(len=%d, mode=%d): %v", len(src), mode, err)
		}
		if !bytes.Equal(got, src) {
			t.Fatalf("round-trip mismatch (len=%d, got=%d, mode=%d)", len(src), len(got), mode)
		}
	})
}

func FuzzOpenArchive(f *testing.F) {
	var zipBuf bytes.Buffer
	zw := zip.NewWriter(&zipBuf)
	zw.RegisterCompressor(zip.Deflate, func(out io.Writer) (io.WriteCloser, error) {
		return flate.NewWriter(out, 6)
	})
	if fw, err := zw.Create("m.txt"); err == nil {
		_, _ = fw.Write(makeSyntheticText(1024))
	}
	_ = zw.Close()

	files := []zz.File{
		{Path: "a.go", Data: makeSyntheticText(2048), Mode: 0644, ModTime: time.Unix(1700000000, 0)},
		{Path: "bin/exe", Data: makeSyntheticARM64Code(4096), Mode: 0755},
		{Path: "pkg/mod.zip", Data: zipBuf.Bytes(), Mode: 0644},
		{Path: "empty", Mode: fs.ModeDir | 0755},
	}
	for _, lvl := range []int{zz.LevelFast, zz.LevelDefault, zz.LevelBest} {
		var buf bytes.Buffer
		if err := zz.PackFiles(&buf, files, zz.WithLevel(lvl), zz.WithZipOpen(true)); err == nil {
			f.Add(buf.Bytes())
		}
	}
	{
		var buf bytes.Buffer
		if err := zz.PackFiles(&buf, files, zz.WithLevel(zz.LevelDefault), zz.WithStaticANS(true), zz.WithZipOpen(true)); err == nil {
			f.Add(buf.Bytes())
		}
	}
	var uncompBuf bytes.Buffer
	if err := zz.PackFiles(&uncompBuf, files[:1], zz.WithLevel(zz.LevelFast)); err == nil {
		f.Add(uncompBuf.Bytes())
	}

	// Seed a segmented ZARC\x00\x02 (archFlags == 1) archive with solid, clone, zip, and empty dir entries.
	if segDir, err := os.MkdirTemp("", "zz-fuzz-seg-*"); err == nil {
		_ = os.MkdirAll(filepath.Join(segDir, "pkg"), 0755)
		_ = os.MkdirAll(filepath.Join(segDir, "dup"), 0755)
		_ = os.MkdirAll(filepath.Join(segDir, "empty"), 0755)
		blob := bytes.Repeat(makeSyntheticText(4096), 300) // ~1.2 MiB > singleSolidCutoff when maxMemory=2 MiB
		_ = os.WriteFile(filepath.Join(segDir, "pkg/a.go"), blob, 0644)
		_ = os.WriteFile(filepath.Join(segDir, "dup/a_clone.go"), blob, 0644)
		_ = os.WriteFile(filepath.Join(segDir, "pkg/mod.zip"), zipBuf.Bytes(), 0644)
		var segBuf bytes.Buffer
		if err := zz.PackDir(&segBuf, segDir, zz.WithLevel(zz.LevelFast), zz.WithZipOpen(true), zz.WithMaxMemory(2<<20)); err == nil {
			f.Add(segBuf.Bytes())
		}
		_ = os.RemoveAll(segDir)
	}

	exerciseArchive := func(t *testing.T, raw []byte) {
		opts := []zz.Option{zz.WithMaxMemory(2 << 20), zz.WithMaxOutput(2 << 20), zz.WithWorkers(2)}
		_, _ = zz.ListArchive(bytes.NewReader(raw), opts...)
		_, _, _ = zz.VerifyArchive(bytes.NewReader(raw), opts...)
		_, _ = zz.OpenArchive(raw, opts...)
		_, _ = zz.UnpackBytes(raw, opts...)
		// Exercise non-seekable reader path + path-filter seek/skip path into temp dirs when header is plausible.
		if len(raw) >= 19 && string(raw[:6]) == "ZARC\x00\x02" {
			_ = zz.UnpackDir(io.NopCloser(bytes.NewReader(raw)), t.TempDir(), opts...)
			fOpts := append(append([]zz.Option(nil), opts...), zz.WithPathFilter("pkg"))
			_ = zz.UnpackDir(bytes.NewReader(raw), t.TempDir(), fOpts...)
		}
	}

	f.Fuzz(func(t *testing.T, data []byte) {
		exerciseArchive(t, data)

		if len(data) >= 19 && string(data[:6]) == "ZARC\x00\x02" {
			compIdxLen := binary.LittleEndian.Uint32(data[11:15])
			if uint64(compIdxLen) <= uint64(len(data)-19) {
				patched := append([]byte(nil), data...)
				crc := crc32.Checksum(patched[19:19+int(compIdxLen)], fuzzCRC32C)
				binary.LittleEndian.PutUint32(patched[15:19], crc)
				exerciseArchive(t, patched)
			}
		}
	})
}
