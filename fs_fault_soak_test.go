package zz_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"math/rand/v2"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"

	"github.com/townsendmerino/zz"
)

type soakTreeSpec struct {
	files map[string]soakFileSpec
	dirs  map[string]fs.FileMode
}

type soakFileSpec struct {
	data []byte
	perm fs.FileMode
}

func makeSoakWritableCleanup(t *testing.T, root string) {
	t.Helper()
	t.Cleanup(func() {
		makeSoakTreeWritable(root)
	})
}

func makeSoakTreeWritable(root string) {
	_ = filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if d.IsDir() {
			_ = os.Chmod(p, 0o755)
		} else if d.Type().IsRegular() {
			_ = os.Chmod(p, 0o644)
		}
		return nil
	})
}

func generateSoakPayload(rng *rand.Rand, kind, size int) []byte {
	buf := make([]byte, size)
	switch kind % 4 {
	case 0: // structured source/text
		words := []string{"func ", "return ", "if err != nil {\n", "\tcount += 1\n", "// comment line\n", "package main\n"}
		pos := 0
		for pos < size {
			w := words[rng.IntN(len(words))]
			n := copy(buf[pos:], w)
			pos += n
		}
	case 1: // stride-4 numeric delta friendly
		v := uint32(rng.Uint32())
		for i := 0; i+4 <= size; i += 4 {
			v += uint32(rng.IntN(33)) - 16
			buf[i] = byte(v)
			buf[i+1] = byte(v >> 8)
			buf[i+2] = byte(v >> 16)
			buf[i+3] = byte(v >> 24)
		}
	case 2: // ARM64-like branch words + structured binary
		for i := 0; i+4 <= size; i += 4 {
			if rng.IntN(8) == 0 {
				imm := uint32(rng.IntN(4096)) & 0x03ffffff
				w := uint32(0x94000000) | imm
				buf[i] = byte(w)
				buf[i+1] = byte(w >> 8)
				buf[i+2] = byte(w >> 16)
				buf[i+3] = byte(w >> 24)
			} else {
				buf[i] = byte(i)
				buf[i+1] = byte(rng.IntN(32))
			}
		}
	default: // high-entropy 160-symbol / random bytes
		sym := 160
		if rng.IntN(2) == 0 {
			sym = 256
		}
		for i := range buf {
			buf[i] = byte(rng.IntN(sym))
		}
	}
	return buf
}

func buildRandomSoakSpec(rng *rand.Rand, step int) soakTreeSpec {
	spec := soakTreeSpec{
		files: make(map[string]soakFileSpec),
		dirs:  make(map[string]fs.FileMode),
	}
	dirPool := []string{"alpha", "alpha/nested", "beta", "gamma/deep/leaf", "ro_box", "empty_dir"}
	for _, d := range dirPool {
		if rng.IntN(3) != 0 || d == "ro_box" {
			perm := fs.FileMode(0o755)
			if d == "ro_box" && rng.IntN(2) == 0 && runtime.GOOS != "windows" {
				perm = 0o555
			}
			spec.dirs[d] = perm
		}
	}

	donor := generateSoakPayload(rng, step, 220<<10+rng.IntN(180<<10))
	nFiles := 6 + rng.IntN(7)
	for idx := range nFiles {
		var rel string
		switch idx {
		case 0:
			rel = "root_readme.txt"
		case 1:
			rel = "ro_box/locked.bin"
		case 2:
			rel = "alpha/dup_a.bin"
		case 3:
			rel = "beta/dup_b.bin"
		default:
			d := dirPool[rng.IntN(len(dirPool)-1)]
			rel = fmt.Sprintf("%s/f_%d_%d.dat", d, step%2, idx)
		}

		var data []byte
		switch {
		case idx == 2:
			data = bytes.Clone(donor)
		case idx == 3:
			data = bytes.Clone(donor)
			if rng.IntN(2) == 0 && len(data) > 4096 {
				// Near-duplicate for FastCDC dedup segment coverage.
				for k := range 128 {
					data[2048+k] ^= 0x3c
				}
			}
		case rng.IntN(7) == 0:
			data = nil // 0-byte empty file
		default:
			sz := 64 + rng.IntN(320<<10)
			data = generateSoakPayload(rng, idx+step, sz)
		}

		perm := fs.FileMode(0o644)
		switch rng.IntN(4) {
		case 0:
			perm = 0o444
		case 1:
			if runtime.GOOS != "windows" {
				perm = 0o755
			}
		}
		spec.files[rel] = soakFileSpec{data: data, perm: perm}
	}
	return spec
}

func materializeSoakTree(t *testing.T, dir string, spec soakTreeSpec) {
	t.Helper()
	makeSoakTreeWritable(dir)
	for d := range spec.dirs {
		if err := os.MkdirAll(filepath.Join(dir, filepath.FromSlash(d)), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for rel, f := range spec.files {
		p := filepath.Join(dir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, f.data, 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(p, f.perm); err != nil {
			t.Fatal(err)
		}
	}
	if runtime.GOOS != "windows" {
		// Apply read-only directory modes deepest-first after populating children.
		for _, wantLen := range []int{3, 2, 1} {
			for d, perm := range spec.dirs {
				if strings.Count(d, "/")+1 == wantLen && perm != 0o755 {
					if err := os.Chmod(filepath.Join(dir, filepath.FromSlash(d)), perm); err != nil {
						t.Fatal(err)
					}
				}
			}
		}
	}
}

func snapshotRegularFiles(t *testing.T, dir string) map[string][32]byte {
	t.Helper()
	out := make(map[string][32]byte)
	err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if p == dir {
			return nil
		}
		rel, err := filepath.Rel(dir, p)
		if err != nil {
			return err
		}
		relSlash := filepath.ToSlash(rel)
		if strings.HasPrefix(d.Name(), ".zz-old-") || strings.HasPrefix(d.Name(), ".zz-tmp-") {
			t.Errorf("leaked temporary extraction file: %s", relSlash)
		}
		if d.Type().IsRegular() {
			b, rErr := os.ReadFile(p)
			if rErr != nil {
				return rErr
			}
			out[relSlash] = sha256.Sum256(b)
		}
		return nil
	})
	if err != nil {
		t.Fatalf("snapshotRegularFiles(%s): %v", dir, err)
	}
	return out
}

type cancelAtByteReader struct {
	r      io.Reader
	cancel context.CancelFunc
	left   int
}

func (c *cancelAtByteReader) Read(p []byte) (int, error) {
	if c.left <= 0 {
		c.cancel()
		return 0, context.Canceled
	}
	if len(p) > c.left {
		p = p[:c.left]
	}
	n, err := c.r.Read(p)
	c.left -= n
	if c.left <= 0 {
		c.cancel()
	}
	return n, err
}

// TestStatefulFilesystemFaultInjectionSoak exercises randomized multi-generation directory trees
// (with read-only 0444 files, 0555 directories, FastCDC duplicate/near-duplicate donors, and
// pre-existing destination symlinks) across both classic and streaming segmented archives under
// truncation, corruption, and mid-stream context cancellation, followed by in-place recovery.
func TestStatefulFilesystemFaultInjectionSoak(t *testing.T) {
	iters := 20
	if testing.Short() {
		iters = 8
	}
	if raw := os.Getenv("SOAK_ITERS"); raw != "" {
		if v, err := strconv.Atoi(raw); err == nil && v > 0 {
			iters = v
		}
	}

	rng := rand.New(rand.NewPCG(0x20261228, 0x55aa77cc))
	dst := t.TempDir()
	makeSoakWritableCleanup(t, dst)

	// Seed destination with an initial tree plus a non-obstructing symlink that must survive every run.
	initSpec := buildRandomSoakSpec(rng, 0)
	materializeSoakTree(t, dst, initSpec)
	haveSymlink := false
	keepLinkPath := filepath.Join(dst, "keep_external_link")
	if err := os.Symlink("root_readme.txt", keepLinkPath); err == nil {
		haveSymlink = true
	}

	for step := 1; step <= iters; step++ {
		src := t.TempDir()
		makeSoakWritableCleanup(t, src)
		spec := buildRandomSoakSpec(rng, step)
		materializeSoakTree(t, src, spec)

		level := (step-1)%3 + 1
		// Alternate between tight 2 MiB segmented streaming archives and 64 MiB classic archives.
		maxMem := int64(2 << 20)
		if step%3 == 0 {
			maxMem = 64 << 20
		}

		var archBuf bytes.Buffer
		if err := zz.PackDir(&archBuf, src, zz.WithLevel(level), zz.WithMaxMemory(maxMem), zz.WithWorkers(1+(step%4))); err != nil {
			t.Fatalf("step %d: PackDir(level=%d, maxMem=%d): %v", step, level, maxMem, err)
		}
		full := archBuf.Bytes()
		if len(full) < 64 {
			t.Fatalf("step %d: unexpectedly tiny archive (%d bytes)", step, len(full))
		}

		// Record all pre-existing regular files in dst before injecting faults.
		beforeFault := snapshotRegularFiles(t, dst)

		// Fault 1: Mid-stream truncation over occupied dst.
		cut := len(full) * (25 + rng.IntN(65)) / 100
		if cut >= len(full) {
			cut = len(full) - 1
		}
		if err := zz.UnpackDir(bytes.NewReader(full[:cut]), dst, zz.WithMaxMemory(maxMem), zz.WithWorkers(1+(step%4))); err == nil {
			t.Fatalf("step %d: truncated archive (%d/%d) unexpectedly succeeded", step, cut, len(full))
		}
		afterTrunc := snapshotRegularFiles(t, dst)
		if !maps.Equal(afterTrunc, beforeFault) {
			t.Fatalf("step %d: destination regular files changed after truncated UnpackDir (before=%d after=%d)", step, len(beforeFault), len(afterTrunc))
		}

		// Fault 2: Payload bit-flip corruption in the body of the archive.
		bad := bytes.Clone(full)
		flipPos := len(bad)/2 + rng.IntN(max(1, len(bad)/2-2))
		bad[flipPos] ^= 0x5a
		beforeCorrupt := snapshotRegularFiles(t, dst)
		if err := zz.UnpackDir(bytes.NewReader(bad), dst, zz.WithMaxMemory(maxMem), zz.WithWorkers(1+(step%4))); err == nil {
			t.Fatalf("step %d: corrupted archive at byte %d/%d unexpectedly succeeded", step, flipPos, len(bad))
		}
		afterCorrupt := snapshotRegularFiles(t, dst)
		if !maps.Equal(afterCorrupt, beforeCorrupt) {
			t.Fatalf("step %d: destination regular files changed after corrupt UnpackDir (before=%d after=%d)", step, len(beforeCorrupt), len(afterCorrupt))
		}

		// Fault 3: Mid-stream context cancellation.
		beforeCancel := snapshotRegularFiles(t, dst)
		ctx, cancel := context.WithCancel(context.Background())
		cancelCut := max(16, len(full)*(20+rng.IntN(60))/100)
		cr := &cancelAtByteReader{r: bytes.NewReader(full), cancel: cancel, left: cancelCut}
		err := zz.UnpackDir(cr, dst, zz.WithContext(ctx), zz.WithMaxMemory(maxMem), zz.WithWorkers(1+(step%4)))
		cancel()
		if err == nil || !errors.Is(err, context.Canceled) {
			if err == nil {
				t.Fatalf("step %d: cancelled UnpackDir unexpectedly succeeded", step)
			}
		}
		afterCancel := snapshotRegularFiles(t, dst)
		if !maps.Equal(afterCancel, beforeCancel) {
			t.Fatalf("step %d: destination regular files changed after cancelled UnpackDir (before=%d after=%d)", step, len(beforeCancel), len(afterCancel))
		}

		// Recovery: Full intact UnpackDir directly on top of the faulted destination must succeed cleanly.
		if err := zz.UnpackDir(bytes.NewReader(full), dst, zz.WithMaxMemory(maxMem), zz.WithWorkers(1+(step%4))); err != nil {
			t.Fatalf("step %d: recovery UnpackDir failed: %v", step, err)
		}
		afterClean := snapshotRegularFiles(t, dst)
		for rel, f := range spec.files {
			wantSum := sha256.Sum256(f.data)
			gotSum, ok := afterClean[rel]
			if !ok || gotSum != wantSum {
				t.Fatalf("step %d: extracted file %q mismatch (exists=%v)", step, rel, ok)
			}
			if runtime.GOOS != "windows" {
				st, sErr := os.Lstat(filepath.Join(dst, filepath.FromSlash(rel)))
				if sErr != nil || st.Mode().Perm() != f.perm {
					t.Fatalf("step %d: file %q perm = %v, want %v (err=%v)", step, rel, st.Mode().Perm(), f.perm, sErr)
				}
			}
		}
		if haveSymlink {
			if gotTarget, lErr := os.Readlink(keepLinkPath); lErr != nil || filepath.ToSlash(gotTarget) != "root_readme.txt" {
				t.Fatalf("step %d: pre-existing symlink damaged: target=%q err=%v", step, gotTarget, lErr)
			}
		}
	}
}
