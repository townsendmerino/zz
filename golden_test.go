package zz_test

import (
	"archive/zip"
	"bytes"
	"compress/flate"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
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

func buildSegmentedGoldenFixture(t *testing.T, archFiles []zz.File) []byte {
	t.Helper()
	srcDir := t.TempDir()
	ts := time.Date(2026, 12, 26, 0, 0, 0, 0, time.UTC)

	// Add a 1.2 MiB large file + its 0-byte clone so WithMaxMemory(2 MiB) emits archFlags == 1
	// containing segKindStream + segKindSolid + entryFlagClone + cracked .zip + empty dir.
	bigArm := bytes.Repeat(makeSyntheticARM64Code(32*1024), 38) // 1,216 KiB
	all := append(append([]zz.File(nil), archFiles...),
		zz.File{Path: "models/weights.bin", Data: bigArm, Mode: 0644, ModTime: ts},
		zz.File{Path: "worktree/weights_clone.bin", Data: bigArm, Mode: 0644, ModTime: ts},
	)

	var dirs []string
	for _, f := range all {
		full := filepath.Join(srcDir, filepath.FromSlash(f.Path))
		if f.Mode.IsDir() {
			if err := os.MkdirAll(full, f.Mode.Perm()); err != nil {
				t.Fatal(err)
			}
			dirs = append(dirs, full)
			continue
		}
		if err := os.MkdirAll(filepath.Dir(full), 0755); err != nil {
			t.Fatal(err)
		}
		dirs = append(dirs, filepath.Dir(full))
		if err := os.WriteFile(full, f.Data, f.Mode.Perm()); err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(full, f.ModTime, f.ModTime); err != nil {
			t.Fatal(err)
		}
	}
	for i := len(dirs) - 1; i >= 0; i-- {
		_ = os.Chtimes(dirs[i], ts, ts)
	}

	var buf bytes.Buffer
	if err := zz.PackDir(&buf, srcDir,
		zz.WithLevel(zz.LevelDefault),
		zz.WithZipOpen(true),
		zz.WithMaxMemory(2<<20),
		zz.WithWorkers(2),
	); err != nil {
		t.Fatalf("PackDir segmented golden: %v", err)
	}
	return buf.Bytes()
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

	segGoldenPath := filepath.Join(goldenDir, "archive_segmented_l2.zz")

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
		if err := os.WriteFile(segGoldenPath, buildSegmentedGoldenFixture(t, archFiles), 0644); err != nil {
			t.Fatal(err)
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
		if _, _, err := zz.VerifyArchive(bytes.NewReader(raw)); err != nil {
			t.Fatalf("golden %s VerifyArchive failed: %v", ac.file, err)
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

	// Verify locked segmented ZARC\x00\x02 (archFlags == 1) golden fixture across all archive readers.
	segRaw, err := os.ReadFile(segGoldenPath)
	if err != nil {
		t.Fatalf("missing segmented golden fixture %s: %v", segGoldenPath, err)
	}
	segListed, err := zz.ListArchive(bytes.NewReader(segRaw), zz.WithMaxMemory(16<<20))
	if err != nil || len(segListed) < len(archFiles)+2 {
		t.Fatalf("segmented golden ListArchive failed: err=%v len=%d", err, len(segListed))
	}
	if fCnt, _, err := zz.VerifyArchive(bytes.NewReader(segRaw), zz.WithMaxMemory(4<<20)); err != nil || fCnt != 8 {
		t.Fatalf("segmented golden VerifyArchive failed: cnt=%d err=%v", fCnt, err)
	}
	segFiles, err := zz.UnpackBytes(segRaw, zz.WithMaxMemory(16<<20))
	if err != nil {
		t.Fatalf("segmented golden UnpackBytes failed: %v", err)
	}
	byPath := make(map[string]zz.File, len(segFiles))
	for _, f := range segFiles {
		byPath[f.Path] = f
	}
	bigArm := bytes.Repeat(makeSyntheticARM64Code(32*1024), 38)
	for _, p := range []string{"models/weights.bin", "worktree/weights_clone.bin"} {
		if !bytes.Equal(byPath[p].Data, bigArm) {
			t.Fatalf("segmented golden %s payload mismatch", p)
		}
	}
	for _, want := range archFiles {
		if !want.Mode.IsDir() && !bytes.Equal(byPath[want.Path].Data, want.Data) {
			t.Fatalf("segmented golden %s payload mismatch", want.Path)
		}
	}
	fltOut := t.TempDir()
	if err := zz.UnpackDir(bytes.NewReader(segRaw), fltOut, zz.WithMaxMemory(4<<20), zz.WithPathFilter("worktree", "vendor")); err != nil {
		t.Fatalf("segmented golden filtered UnpackDir failed: %v", err)
	}
	if got, err := os.ReadFile(filepath.Join(fltOut, "worktree/weights_clone.bin")); err != nil || !bytes.Equal(got, bigArm) {
		t.Fatalf("segmented golden filtered clone mismatch: err=%v", err)
	}
}

// TestCrossISAWireDeterminism locks exact v1.0 SHA-256 wire digests across all OSes
// (Linux, macOS, Windows), architectures (arm64, amd64, 386), SIMD vs. portable builds,
// and worker counts (w=1 vs. w=4), guaranteeing zero silent encoder drift across platforms.
func TestCrossISAWireDeterminism(t *testing.T) {
	goldenDir := filepath.Join("testdata", "golden")
	streamPayload, archFiles := deterministicGoldenCorpus(t, goldenDir)

	streamDigests := []struct {
		level      int
		wantSHA256 string
	}{
		{zz.LevelFast, "d369e0a146a00a0de1a45938ff25dd8c46e3ec2ff6e5036abb7b6752749c4f1b"},
		{zz.LevelDefault, "f762c73752d4e3f4c812a131e0dd23a9c886f8dc4093bc38403c7209aa7496c0"},
		{zz.LevelBest, "64fe4aa54abf050275fc27cfb813e1a12fe48124be46eaa5cf0d1c0793d451b1"},
	}
	for _, tc := range streamDigests {
		for _, wCnt := range []int{1, 4} {
			enc, err := zz.Compress(nil, streamPayload, zz.WithLevel(tc.level), zz.WithBlockSize(64*1024), zz.WithWorkers(wCnt))
			if err != nil {
				t.Fatalf("Compress L%d w=%d: %v", tc.level, wCnt, err)
			}
			got := hexHash(enc)
			if got != tc.wantSHA256 {
				t.Errorf("stream L%d w=%d SHA-256=%s, want %s", tc.level, wCnt, got, tc.wantSHA256)
			}
		}
	}

	archDigests := []struct {
		level      int
		openZips   bool
		wantSHA256 string
	}{
		{zz.LevelFast, false, "398a330f35f4bebd56d6ea25d1cc1aa5e5ecca92aa0b5b83cd05ae4a25e7804b"},
		{zz.LevelDefault, false, "af41acd371bdee744ab393e421537e8a7c4c53bfc7127afc699c22e5add46114"},
		{zz.LevelBest, true, "6d58977c0e6bf3b6432ff18c0f5dd533da6dcc24062028db31205ef53ceea390"},
	}
	for _, tc := range archDigests {
		for _, wCnt := range []int{1, 4} {
			var b bytes.Buffer
			if err := zz.PackFiles(&b, archFiles, zz.WithLevel(tc.level), zz.WithZipOpen(tc.openZips), zz.WithBlockSize(64*1024), zz.WithWorkers(wCnt)); err != nil {
				t.Fatalf("PackFiles L%d w=%d: %v", tc.level, wCnt, err)
			}
			got := hexHash(b.Bytes())
			if got != tc.wantSHA256 {
				t.Errorf("PackFiles L%d w=%d SHA-256=%s, want %s", tc.level, wCnt, got, tc.wantSHA256)
			}
		}
	}

	// Also lock cross-ISA determinism for Tier 2A (--fast-effort=2) and Tier 2B (--static-ans).
	for _, extra := range []struct {
		name           string
		opts           []zz.Option
		wantStreamHash string
		wantArchHash   string
	}{
		{
			name:           "L1_FastEffort2",
			opts:           []zz.Option{zz.WithLevel(zz.LevelFast), zz.WithFastEffort(2)},
			wantStreamHash: "6789e898c0d6ad3ecc5e75ff53de10da17c7087d406347be1a0725e810270822",
			wantArchHash:   "fe6d8221eef6989e806c64ef5c798d77266c6a0bbc7694e6284ce93b2bac2d4c",
		},
		{
			name:           "L2_StaticANS",
			opts:           []zz.Option{zz.WithLevel(zz.LevelDefault), zz.WithStaticANS(true)},
			wantStreamHash: "7ef23e46720232a38116847cd8de26d37078afb826d2f4e37cf9cb977b203574",
			wantArchHash:   "98f90ae8c938dea78eb6af583954c6c34337724833b6051865b84617f000779b",
		},
	} {
		for _, wCnt := range []int{1, 4} {
			sOpts := append(append([]zz.Option(nil), extra.opts...), zz.WithBlockSize(64*1024), zz.WithWorkers(wCnt))
			enc, err := zz.Compress(nil, streamPayload, sOpts...)
			if err != nil {
				t.Fatalf("%s Compress w=%d: %v", extra.name, wCnt, err)
			}
			if got := hexHash(enc); got != extra.wantStreamHash {
				t.Errorf("%s stream w=%d SHA-256=%s, want %s", extra.name, wCnt, got, extra.wantStreamHash)
			}
			var b bytes.Buffer
			if err := zz.PackFiles(&b, archFiles, sOpts...); err != nil {
				t.Fatalf("%s PackFiles w=%d: %v", extra.name, wCnt, err)
			}
			if got := hexHash(b.Bytes()); got != extra.wantArchHash {
				t.Errorf("%s arch w=%d SHA-256=%s, want %s", extra.name, wCnt, got, extra.wantArchHash)
			}
		}
	}
}

func hexHash(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}
