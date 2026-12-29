package zz

// Regression tests for the findings from the December 2026 correctness review (zz at
// v1.0.0-rc.6). The tests that need Unix permissions or signals are in
// review_repro_unix_test.go, review_repro_modezero_unix_test.go, and
// cmd/zz/review_repro_unix_test.go.

import (
	"archive/zip"
	"bytes"
	"compress/flate"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math/rand/v2"
	"os"
	"path/filepath"
	"slices"
	"testing"
)

func reproRandBytes(seed uint64, n int) []byte {
	rng := rand.New(rand.NewPCG(seed, 0x7a7a))
	b := make([]byte, n)
	for i := 0; i+8 <= n; i += 8 {
		v := rng.Uint64()
		for j := range 8 {
			b[i+j] = byte(v >> (8 * j))
		}
	}
	return b
}

func reproWriteFile(t *testing.T, path string, data []byte, perm fs.FileMode) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, perm); err != nil {
		t.Fatal(err)
	}
}

// reproIsSegmented reports which of the two archive layouts arch uses, so a test that means to
// cover both can tell if a threshold change has quietly turned one case into the other.
func reproIsSegmented(t *testing.T, arch []byte) bool {
	t.Helper()
	rawIndex, err := readArchiveFrontIndex(bytes.NewReader(arch), applyOptions(nil))
	if err != nil {
		t.Fatalf("reading the archive index: %v", err)
	}
	return peekArchFlags(rawIndex) == archFlagSegmented
}

// reproLayouts are the two ways PackDir and PackFiles lay an archive out. reproFiller is sized
// so that a tree holding it is over the single-solid cutoff for the small cap and under it for
// the large one.
var reproLayouts = []struct {
	name      string
	maxMemory int64
	segmented bool
}{
	{"single-solid", 64 << 20, false},
	{"segmented", 4 << 20, true},
}

func reproFiller() []byte { return reproRandBytes(42, 2<<20) }

// reproWordText is text drawn from a fixed vocabulary: DEFLATE roughly thirds it, and the
// zip-open path accepts every member compressed from it at flate level 9.
func reproWordText(seed uint64, n int) []byte {
	rng := rand.New(rand.NewPCG(seed, 0x776f7264))
	words := make([][]byte, 200)
	for i := range words {
		w := make([]byte, 3+rng.IntN(7))
		for j := range w {
			w[j] = byte('a' + rng.IntN(26))
		}
		words[i] = w
	}
	b := make([]byte, 0, n+16)
	for len(b) < n {
		b = append(b, words[rng.IntN(len(words))]...)
		b = append(b, ' ')
	}
	return b[:n]
}

func reproZip(t *testing.T, seed uint64, members, memberSize int) []byte {
	t.Helper()
	var b bytes.Buffer
	zw := zip.NewWriter(&b)
	zw.RegisterCompressor(zip.Deflate, func(out io.Writer) (io.WriteCloser, error) {
		return flate.NewWriter(out, flate.BestCompression)
	})
	for m := range members {
		fw, err := zw.CreateHeader(&zip.FileHeader{Name: fmt.Sprintf("m%03d.txt", m), Method: zip.Deflate})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := fw.Write(reproWordText(seed*1000+uint64(m), memberSize)); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

// zz-2. With WithZipOpen, the packer admits zips for opening while their inflated bytes fit the
// memory cap, then fails the whole pack if those bytes plus the compressed payloads do not
// (the check near the end of packArchiveToWriter). PackDir reports ErrLimitExceeded after doing
// all the work; PackFiles returns the unexported "exceeds single-solid unpack memory budget"
// error from its segmented path. Both layouts are affected: for the tree below, caps from about
// 2 to 4 times its size on disk fail in the segmented layout and caps a little over 4 times fail
// in the single-solid one. The same tree packs at every one of these caps without WithZipOpen,
// so a cap that is too small to open every zip should cost ratio, not the archive.
func TestReproZipOpenPacksUnderAnyMemoryCap(t *testing.T) {
	if testing.Short() {
		t.Skip("packs a 12 MiB tree eighteen times")
	}
	src := t.TempDir()
	var files []File
	var onDisk int64
	for i := range 12 {
		data := reproZip(t, uint64(i+1), 16, 64<<10)
		name := fmt.Sprintf("lib%02d.jar", i)
		reproWriteFile(t, filepath.Join(src, name), data, 0o644)
		files = append(files, File{Path: name, Data: data, Mode: 0o644})
		onDisk += int64(len(data))
	}
	for _, tenths := range []int64{25, 35, 39, 41, 44, 50} {
		maxMemory := onDisk * tenths / 10
		t.Run(fmt.Sprintf("cap=%.1fx", float64(tenths)/10), func(t *testing.T) {
			opts := []Option{WithLevel(LevelFast), WithMaxMemory(maxMemory)}
			var closed bytes.Buffer
			if err := PackDir(&closed, src, opts...); err != nil {
				t.Fatalf("PackDir without WithZipOpen, cap %d: %v", maxMemory, err)
			}
			opts = append(opts, WithZipOpen(true))

			var fromDir bytes.Buffer
			if err := PackDir(&fromDir, src, opts...); err != nil {
				t.Errorf("PackDir with WithZipOpen, cap %d (tree is %d on disk): %v", maxMemory, onDisk, err)
			} else {
				reproCheckZips(t, "PackDir", fromDir.Bytes(), files, maxMemory)
			}

			var fromFiles bytes.Buffer
			if err := PackFiles(&fromFiles, files, opts...); err != nil {
				if !errors.Is(err, ErrLimitExceeded) {
					t.Errorf("PackFiles failed with an error callers cannot match: %v", err)
				}
				t.Errorf("PackFiles with WithZipOpen, cap %d (tree is %d on disk): %v", maxMemory, onDisk, err)
			} else {
				reproCheckZips(t, "PackFiles", fromFiles.Bytes(), files, maxMemory)
			}
		})
	}
}

func reproCheckZips(t *testing.T, what string, arch []byte, want []File, maxMemory int64) {
	t.Helper()
	got, err := UnpackBytes(arch, WithMaxMemory(maxMemory))
	if err != nil {
		t.Errorf("%s: archive does not unpack under the cap it was packed with: %v", what, err)
		return
	}
	byPath := map[string][]byte{}
	for _, f := range got {
		byPath[f.Path] = f.Data
	}
	for _, f := range want {
		if !bytes.Equal(byPath[f.Path], f.Data) {
			t.Errorf("%s: %s did not come back bit for bit", what, f.Path)
		}
	}
}

// zz-3. UnpackFiles and UnpackBytes return entries in the order PackFiles was given them for a
// single-solid archive, but sorted by path with directories last for a segmented one. Which
// layout a caller gets depends only on input size against the memory cap, so the same code
// starts returning a different order once its input grows past the cutoff. If the decision is
// that order is unspecified, document that and turn this test into one that pins it.
func TestReproUnpackOrderDoesNotDependOnLayout(t *testing.T) {
	files := []File{
		{Path: "zeta.bin", Data: reproRandBytes(1, 700<<10), Mode: 0o644},
		{Path: "docs", Mode: fs.ModeDir | 0o755},
		{Path: "docs/notes.txt", Data: reproWordText(2, 500<<10), Mode: 0o644},
		{Path: "alpha.bin", Data: reproRandBytes(3, 700<<10), Mode: 0o644},
		{Path: "empty", Mode: fs.ModeDir | 0o755},
		{Path: "beta.txt", Data: reproWordText(4, 500<<10), Mode: 0o644},
	}
	var want []string
	for _, f := range files {
		want = append(want, f.Path)
	}
	for _, layout := range reproLayouts {
		t.Run(layout.name, func(t *testing.T) {
			var buf bytes.Buffer
			if err := PackFiles(&buf, files, WithMaxMemory(layout.maxMemory), WithLevel(LevelFast)); err != nil {
				t.Fatal(err)
			}
			if got := reproIsSegmented(t, buf.Bytes()); got != layout.segmented {
				t.Fatalf("archive segmented = %v, want %v: the layout thresholds have moved, resize the inputs", got, layout.segmented)
			}
			for _, unpack := range []struct {
				name string
				fn   func() ([]File, error)
			}{
				{"UnpackBytes", func() ([]File, error) { return UnpackBytes(buf.Bytes(), WithMaxMemory(layout.maxMemory)) }},
				{"UnpackFiles", func() ([]File, error) {
					return UnpackFiles(bytes.NewReader(buf.Bytes()), WithMaxMemory(layout.maxMemory))
				}},
			} {
				out, err := unpack.fn()
				if err != nil {
					t.Fatalf("%s: %v", unpack.name, err)
				}
				var got []string
				for _, f := range out {
					got = append(got, f.Path)
				}
				if !slices.Equal(got, want) {
					t.Errorf("%s returned %v, packed as %v", unpack.name, got, want)
				}
			}
		})
	}
}
