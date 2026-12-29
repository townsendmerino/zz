package zz

import (
	"bytes"
	"errors"
	"math/rand/v2"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeTreeForRestoreTest(t *testing.T, dir string, files map[string][]byte) {
	t.Helper()
	for name, data := range files {
		p := filepath.Join(dir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, data, 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

func assertOldCopiesIntact(t *testing.T, dst string, old map[string][]byte) {
	t.Helper()
	for name, want := range old {
		got, err := os.ReadFile(filepath.Join(dst, filepath.FromSlash(name)))
		if err != nil {
			t.Errorf("%s: previous copy is gone: %v", name, err)
		} else if !bytes.Equal(got, want) {
			t.Errorf("%s: previous copy was replaced by %d bytes from a failed extraction", name, len(got))
		}
	}
	err := filepath.WalkDir(dst, func(p string, d os.DirEntry, err error) error {
		if err == nil && (strings.HasPrefix(d.Name(), ".zz-old-") || strings.HasPrefix(d.Name(), ".zz-new-")) {
			t.Errorf("staging or set-aside file left behind: %s", p)
		}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
}

// Extracting over an existing tree used to delete every file it was going to replace before
// decoding anything, so a truncated or corrupt archive destroyed the previous copies and put
// nothing in their place. A failed extraction must leave them as they were.
func TestUnpackDirFailureKeepsExistingFiles(t *testing.T) {
	rng := rand.New(rand.NewPCG(7, 7))
	src := t.TempDir()
	srcFiles := map[string][]byte{}
	for _, name := range []string{"a.bin", "b.bin", "sub/c.bin", "sub/d.bin"} {
		b := make([]byte, 900<<10)
		for i := range b {
			b[i] = byte(rng.Uint32())
		}
		srcFiles[name] = b
	}
	writeTreeForRestoreTest(t, src, srcFiles)

	old := map[string][]byte{}
	for name := range srcFiles {
		old[name] = []byte("precious old copy of " + name)
	}

	for _, tc := range []struct {
		name      string
		maxMemory int64
	}{
		{"segmented", 4 << 20},
		{"classic", 64 << 20},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var buf bytes.Buffer
			if err := PackDir(&buf, src, WithMaxMemory(tc.maxMemory), WithLevel(1)); err != nil {
				t.Fatal(err)
			}
			full := buf.Bytes()

			t.Run("truncated", func(t *testing.T) {
				dst := t.TempDir()
				writeTreeForRestoreTest(t, dst, old)
				cut := len(full) * 2 / 3
				err := UnpackDir(bytes.NewReader(full[:cut]), dst, WithMaxMemory(tc.maxMemory))
				if err == nil {
					t.Fatal("truncated archive extracted without error")
				}
				assertOldCopiesIntact(t, dst, old)
			})

			t.Run("corrupt payload", func(t *testing.T) {
				dst := t.TempDir()
				writeTreeForRestoreTest(t, dst, old)
				bad := bytes.Clone(full)
				bad[len(bad)*2/3] ^= 0x55
				err := UnpackDir(bytes.NewReader(bad), dst, WithMaxMemory(tc.maxMemory))
				if err == nil {
					t.Fatal("corrupt archive extracted without error")
				}
				if !errors.Is(err, ErrCorrupt) && !errors.Is(err, ErrChecksum) {
					t.Logf("error class: %v", err)
				}
				assertOldCopiesIntact(t, dst, old)
			})

			t.Run("intact archive still replaces", func(t *testing.T) {
				dst := t.TempDir()
				writeTreeForRestoreTest(t, dst, old)
				if err := UnpackDir(bytes.NewReader(full), dst, WithMaxMemory(tc.maxMemory)); err != nil {
					t.Fatal(err)
				}
				assertOldCopiesIntact(t, dst, srcFiles)
			})
		})
	}
}
