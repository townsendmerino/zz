//go:build unix

package zz

// Regression tests for review finding both-1 (mode 0000 preservation) and unprivileged
// coverage for mode 0000, special bits (07000), and strict vs warning path handling.

import (
	"bytes"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

// both-1. A permission field of zero is read as "not set" and replaced by a default, so a file
// that is deliberately chmod 000 is extracted as 0644 and such a directory as 0755. /etc/shadow
// on Fedora and RHEL is the usual example of a mode-0000 file. PackDir always knows the real
// mode of what it scanned, so it can tell a real zero from a File.Mode the caller left unset.
func TestReproModeZeroRoundTrips(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("only root can read a mode-0000 file, so only root can pack one")
	}
	src := t.TempDir()
	reproWriteFile(t, filepath.Join(src, "filler.bin"), reproFiller(), 0o644)
	reproWriteFile(t, filepath.Join(src, "private.txt"), []byte("owner only\n"), 0o600)
	reproWriteFile(t, filepath.Join(src, "zero.txt"), []byte("nobody may read this\n"), 0o000)
	reproWriteFile(t, filepath.Join(src, "d0", "inside.txt"), []byte("in a closed directory\n"), 0o644)
	if err := os.Chmod(filepath.Join(src, "d0"), 0o000); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(src, "d0empty"), 0o000); err != nil {
		t.Fatal(err)
	}

	for _, layout := range reproLayouts {
		t.Run(layout.name, func(t *testing.T) {
			out := reproPackUnpackDir(t, src, layout.maxMemory, layout.segmented)
			for _, tc := range []struct {
				rel  string
				want fs.FileMode
			}{
				{"private.txt", 0o600},
				{"zero.txt", 0o000},
				{"d0", 0o000},
				{"d0empty", 0o000},
			} {
				if got := reproMode(t, filepath.Join(out, tc.rel)); got != tc.want {
					t.Errorf("%s: mode %04o, want %04o", tc.rel, got, tc.want)
				}
			}
		})
	}
}

func TestReproModeZeroAndSpecialBitsUnprivilegedCoverage(t *testing.T) {
	defer syscall.Umask(syscall.Umask(0o022))

	dupPayload := reproWordText(77, 128<<10)
	files := []File{
		{Path: "filler.bin", Data: reproFiller(), Mode: scannedDiskMode(0o644, false)},
		{Path: "zero_a.txt", Data: dupPayload, Mode: scannedDiskMode(0o000, false)},
		{Path: "zero_b.txt", Data: dupPayload, Mode: scannedDiskMode(0o000, false)},
		{Path: "d0", Mode: scannedDiskMode(0o000, true)},
		{Path: "d0/inside.txt", Data: []byte("in a closed directory\n"), Mode: scannedDiskMode(0o600, false)},
		{Path: "d0empty", Mode: scannedDiskMode(0o000, true)},
		{Path: "scratch", Mode: scannedDiskMode(0o777|fs.ModeSticky, true)},
		{Path: "scratch/item.txt", Data: []byte("sticky\n"), Mode: scannedDiskMode(0o644, false)},
		{Path: "default_file.txt", Data: []byte("unset mode\n")},
		{Path: "default_dir", Mode: fs.ModeDir},
	}

	for _, layout := range reproLayouts {
		t.Run(layout.name, func(t *testing.T) {
			var buf bytes.Buffer
			if err := PackFiles(&buf, files, WithMaxMemory(layout.maxMemory), WithLevel(LevelFast)); err != nil {
				t.Fatalf("PackFiles: %v", err)
			}
			if got := reproIsSegmented(t, buf.Bytes()); got != layout.segmented {
				t.Fatalf("archive segmented = %v, want %v", got, layout.segmented)
			}

			listed, err := ListArchive(bytes.NewReader(buf.Bytes()), WithMaxMemory(layout.maxMemory))
			if err != nil {
				t.Fatalf("ListArchive: %v", err)
			}
			listModes := map[string]fs.FileMode{}
			for _, e := range listed {
				listModes[e.Path] = e.Mode
			}
			if got := listModes["zero_a.txt"]; got != 0 {
				t.Errorf("ListArchive zero_a.txt mode = %v, want 0", got)
			}
			if got := listModes["d0"]; got != fs.ModeDir {
				t.Errorf("ListArchive d0 mode = %v, want ModeDir|0000", got)
			}
			if got := listModes["scratch"]; got != (fs.ModeDir | 0o777 | fs.ModeSticky) {
				t.Errorf("ListArchive scratch mode = %v, want %v", got, fs.ModeDir|0o777|fs.ModeSticky)
			}
			if got := listModes["default_file.txt"]; got != 0o644 {
				t.Errorf("ListArchive default_file.txt mode = %04o, want 0644", got)
			}
			if got := listModes["default_dir"]; got != (fs.ModeDir | 0o755) {
				t.Errorf("ListArchive default_dir mode = %v, want ModeDir|0755", got)
			}

			archFS, err := OpenArchive(buf.Bytes(), WithMaxMemory(layout.maxMemory))
			if err != nil {
				t.Fatalf("OpenArchive: %v", err)
			}
			if fi, err := archFS.Stat("zero_a.txt"); err != nil || fi.Mode() != 0 {
				t.Errorf("OpenArchive.Stat(zero_a.txt) = (%v, %v), want mode 0", fi, err)
			}
			if fi, err := archFS.Stat("d0"); err != nil || fi.Mode() != fs.ModeDir {
				t.Errorf("OpenArchive.Stat(d0) = (%v, %v), want ModeDir|0000", fi, err)
			}

			// 1. Unprivileged extraction: preserves 0000 and drops special bits when not root.
			prevRoot := isEffectiveRoot
			isEffectiveRoot = func() bool { return false }
			outUnpriv := filepath.Join(t.TempDir(), "unpriv")
			t.Cleanup(func() {
				_ = os.Chmod(filepath.Join(outUnpriv, "d0"), 0o700)
				_ = os.Chmod(filepath.Join(outUnpriv, "d0empty"), 0o700)
				_ = os.Chmod(filepath.Join(outUnpriv, "zero_a.txt"), 0o600)
				_ = os.Chmod(filepath.Join(outUnpriv, "zero_b.txt"), 0o600)
			})
			err = UnpackDir(bytes.NewReader(buf.Bytes()), outUnpriv, WithMaxMemory(layout.maxMemory))
			isEffectiveRoot = prevRoot
			if err != nil {
				t.Fatalf("UnpackDir (unprivileged): %v", err)
			}
			for _, tc := range []struct {
				rel  string
				want fs.FileMode
			}{
				{"zero_a.txt", 0o000},
				{"zero_b.txt", 0o000},
				{"d0", 0o000},
				{"d0empty", 0o000},
				{"scratch", 0o777},
				{"default_file.txt", 0o644},
				{"default_dir", 0o755},
			} {
				if got := reproMode(t, filepath.Join(outUnpriv, tc.rel)); got != tc.want {
					t.Errorf("unprivileged %s: mode %v (%04o), want %v (%04o)", tc.rel, got, got&fs.ModePerm, tc.want, tc.want&fs.ModePerm)
				}
			}

			// 2. Root-mode extraction: restores sticky bit on directories (permitted on unprivileged tmpdir).
			isEffectiveRoot = func() bool { return true }
			outRoot := filepath.Join(t.TempDir(), "asroot")
			t.Cleanup(func() {
				_ = os.Chmod(filepath.Join(outRoot, "d0"), 0o700)
				_ = os.Chmod(filepath.Join(outRoot, "d0empty"), 0o700)
				_ = os.Chmod(filepath.Join(outRoot, "zero_a.txt"), 0o600)
				_ = os.Chmod(filepath.Join(outRoot, "zero_b.txt"), 0o600)
			})
			err = UnpackDir(bytes.NewReader(buf.Bytes()), outRoot, WithMaxMemory(layout.maxMemory))
			isEffectiveRoot = prevRoot
			if err != nil {
				t.Fatalf("UnpackDir (root policy): %v", err)
			}
			if got := reproMode(t, filepath.Join(outRoot, "scratch")); got != (0o777 | fs.ModeSticky) {
				t.Errorf("root-policy scratch: mode %v, want %v", got, 0o777|fs.ModeSticky)
			}
		})
	}

	t.Run("StrictPathsAndWarnings", func(t *testing.T) {
		src := t.TempDir()
		reproWriteFile(t, filepath.Join(src, "good.txt"), []byte("ok\n"), 0o644)
		reproWriteFile(t, filepath.Join(src, "drivers", "aux.c"), []byte("device stem\n"), 0o644)

		var strictBuf bytes.Buffer
		err := PackDir(&strictBuf, src, WithStrictPaths(true), WithLevel(LevelFast))
		if !errors.Is(err, ErrInvalidPath) {
			t.Fatalf("PackDir WithStrictPaths(true) err = %v, want ErrInvalidPath", err)
		}
		if errors.Is(err, ErrCorrupt) {
			t.Fatalf("PackDir WithStrictPaths(true) should not wrap ErrCorrupt: %v", err)
		}

		var warnings []string
		var warnBuf bytes.Buffer
		if err := PackDir(&warnBuf, src, WithWarningHandler(func(msg string) {
			warnings = append(warnings, msg)
		}), WithLevel(LevelFast)); err != nil {
			t.Fatalf("PackDir default skip err = %v", err)
		}
		if len(warnings) != 1 || !strings.Contains(warnings[0], "drivers/aux.c") {
			t.Errorf("warnings = %v, want single warning mentioning drivers/aux.c", warnings)
		}
	})
}
