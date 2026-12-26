package zz_test

import (
	"archive/zip"
	"bytes"
	"compress/flate"
	"crypto/sha256"
	"encoding/binary"
	"flag"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/townsendmerino/zz"
)

var updateGolden = flag.Bool("update-golden", false, "regenerate testdata/golden/*.zz backward-compatibility fixtures")

func deterministicGoldenCorpus(t *testing.T, goldenDir string) (streamPayload []byte, archFiles []zz.File) {
	t.Helper()
	textPart := makeSyntheticText(48 * 1024)
	armPart := makeSyntheticARM64Code(32 * 1024)
	x86Part := makeSyntheticX86Code(32 * 1024)
	periodic := make([]byte, 32*1024)
	for i := 0; i < len(periodic); i += 4 {
		v := uint16((i/4)*29 + 512)
		binary.LittleEndian.PutUint16(periodic[i:], v)
		binary.LittleEndian.PutUint16(periodic[i+2:], v^0x3C3C)
	}

	streamPayload = slices_concat(textPart, armPart, periodic)

	ts := time.Date(2026, 12, 26, 0, 0, 0, 0, time.UTC)
	depZipPath := filepath.Join(goldenDir, "dep.zip")
	if *updateGolden {
		if err := os.MkdirAll(goldenDir, 0755); err != nil {
			t.Fatal(err)
		}
		var zipBuf bytes.Buffer
		zw := zip.NewWriter(&zipBuf)
		zw.RegisterCompressor(zip.Deflate, func(out io.Writer) (io.WriteCloser, error) {
			return flate.NewWriter(out, 6)
		})
		fw, err := zw.CreateHeader(&zip.FileHeader{
			Name:     "pkg/data.go",
			Method:   zip.Deflate,
			Modified: ts,
		})
		if err != nil {
			t.Fatal(err)
		}
		_, _ = fw.Write(textPart[:16*1024])
		if err := zw.Close(); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(depZipPath, zipBuf.Bytes(), 0644); err != nil {
			t.Fatal(err)
		}
	}
	depZipBytes, err := os.ReadFile(depZipPath)
	if err != nil {
		t.Fatalf("missing golden zip fixture %s (run with -update-golden): %v", depZipPath, err)
	}

	archFiles = []zz.File{
		{Path: "src/server.go", Data: textPart, Mode: 0644, ModTime: ts},
		{Path: "src/server_copy.go", Data: textPart, Mode: 0644, ModTime: ts},
		{Path: "bin/app_arm64", Data: armPart, Mode: 0755, ModTime: ts},
		{Path: "bin/app_amd64", Data: x86Part, Mode: 0755, ModTime: ts},
		{Path: "audio/clip.pcm", Data: periodic, Mode: 0644, ModTime: ts},
		{Path: "vendor/dep.zip", Data: depZipBytes, Mode: 0644, ModTime: ts},
		{Path: "var/empty", Mode: fs.ModeDir | 0750, ModTime: ts},
	}
	return streamPayload, archFiles
}

func TestGoldenWireCompatibility(t *testing.T) {
	goldenDir := filepath.Join("testdata", "golden")
	streamPayload, archFiles := deterministicGoldenCorpus(t, goldenDir)

	streamCases := []struct {
		file  string
		level int
	}{
		{"stream_l1.zz", zz.LevelFast},
		{"stream_l2.zz", zz.LevelDefault},
		{"stream_l3.zz", zz.LevelBest},
	}
	archCases := []struct {
		file     string
		level    int
		openZips bool
	}{
		{"archive_l1.zz", zz.LevelFast, false},
		{"archive_l2.zz", zz.LevelDefault, false},
		{"archive_l3_zip.zz", zz.LevelBest, true},
	}

	if *updateGolden {
		for _, sc := range streamCases {
			c, err := zz.Compress(nil, streamPayload, zz.WithLevel(sc.level), zz.WithBlockSize(64*1024), zz.WithWorkers(2))
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(goldenDir, sc.file), c, 0644); err != nil {
				t.Fatal(err)
			}
		}
		for _, ac := range archCases {
			var buf bytes.Buffer
			if err := zz.PackFiles(&buf, archFiles, zz.WithLevel(ac.level), zz.WithZipOpen(ac.openZips), zz.WithBlockSize(64*1024), zz.WithWorkers(2)); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(goldenDir, ac.file), buf.Bytes(), 0644); err != nil {
				t.Fatal(err)
			}
		}
	}

	wantStreamSum := sha256.Sum256(streamPayload)
	for _, sc := range streamCases {
		raw, err := os.ReadFile(filepath.Join(goldenDir, sc.file))
		if err != nil {
			t.Fatalf("missing golden fixture %s (run with -update-golden): %v", sc.file, err)
		}
		dec, err := zz.Decompress(nil, raw)
		if err != nil || sha256.Sum256(dec) != wantStreamSum {
			t.Fatalf("golden %s Decompress mismatch: err=%v", sc.file, err)
		}
		zr, err := zz.NewReader(bytes.NewReader(raw))
		if err != nil {
			t.Fatalf("golden %s NewReader: %v", sc.file, err)
		}
		decR, err := io.ReadAll(zr)
		_ = zr.Close()
		if err != nil || sha256.Sum256(decR) != wantStreamSum {
			t.Fatalf("golden %s Reader mismatch: err=%v", sc.file, err)
		}
	}

	for _, ac := range archCases {
		raw, err := os.ReadFile(filepath.Join(goldenDir, ac.file))
		if err != nil {
			t.Fatalf("missing golden fixture %s (run with -update-golden): %v", ac.file, err)
		}
		entries, err := zz.ListArchive(bytes.NewReader(raw))
		if err != nil || len(entries) != len(archFiles) {
			t.Fatalf("golden %s ListArchive failed: err=%v len=%d", ac.file, err, len(entries))
		}
		gotFiles, err := zz.UnpackBytes(raw)
		if err != nil || len(gotFiles) != len(archFiles) {
			t.Fatalf("golden %s UnpackBytes failed: err=%v len=%d", ac.file, err, len(gotFiles))
		}
		for i, want := range archFiles {
			got := gotFiles[i]
			if got.Path != want.Path || got.Mode != want.Mode || !got.ModTime.Equal(want.ModTime) || !bytes.Equal(got.Data, want.Data) {
				t.Fatalf("golden %s entry %d (%s) mismatch", ac.file, i, want.Path)
			}
		}
	}
}
