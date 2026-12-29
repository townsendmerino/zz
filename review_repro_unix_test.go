//go:build unix

package zz

// Regression tests for December 2026 correctness review findings that need Unix permissions.

import (
	"bytes"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

// reproPackUnpackDir packs src with PackDir in the given layout and extracts it into a new
// directory, which it returns.
func reproPackUnpackDir(t *testing.T, src string, maxMemory int64, segmented bool) string {
	t.Helper()
	var buf bytes.Buffer
	if err := PackDir(&buf, src, WithMaxMemory(maxMemory), WithLevel(LevelFast)); err != nil {
		t.Fatalf("PackDir: %v", err)
	}
	if got := reproIsSegmented(t, buf.Bytes()); got != segmented {
		t.Fatalf("archive segmented = %v, want %v: the layout thresholds have moved, resize the filler", got, segmented)
	}
	out := filepath.Join(t.TempDir(), "out")
	if err := UnpackDir(bytes.NewReader(buf.Bytes()), out, WithMaxMemory(maxMemory)); err != nil {
		t.Fatalf("UnpackDir: %v", err)
	}
	return out
}

const reproModeBits = fs.ModePerm | fs.ModeSetuid | fs.ModeSetgid | fs.ModeSticky

func reproMode(t *testing.T, path string) fs.FileMode {
	t.Helper()
	fi, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	return fi.Mode() & reproModeBits
}

// zz-4. Extraction creates each new directory with Mkdir(mode|0700), which the kernel masks
// with the umask, and finalizeDirMetadata then skips the chmod whenever the target mode already
// includes owner rwx. Under the usual umask of 022 a 0775 directory therefore comes back as
// 0755 and a 0777 one as 0755. Files are not affected (they get an explicit chmod), and neither
// are directories that already existed in the destination.
func TestReproNewDirectoriesKeepTheirModeUnderUmask(t *testing.T) {
	defer syscall.Umask(syscall.Umask(0o022))

	modes := []fs.FileMode{0o700, 0o711, 0o733, 0o750, 0o755, 0o770, 0o775, 0o777}
	names := []string{"d700", "d711", "d733", "d750", "d755", "d770", "d775", "d777"}
	src := t.TempDir()
	reproWriteFile(t, filepath.Join(src, "filler.bin"), reproFiller(), 0o644)
	reproWriteFile(t, filepath.Join(src, "shared.txt"), []byte("group-writable file\n"), 0o664)
	for i, name := range names {
		reproWriteFile(t, filepath.Join(src, name, "inside.txt"), []byte(name), 0o644)
		if err := os.Mkdir(filepath.Join(src, name, "empty"), 0o700); err != nil {
			t.Fatal(err)
		}
		for _, d := range []string{filepath.Join(src, name, "empty"), filepath.Join(src, name)} {
			if err := os.Chmod(d, modes[i]); err != nil {
				t.Fatal(err)
			}
		}
	}

	for _, layout := range reproLayouts {
		t.Run(layout.name, func(t *testing.T) {
			out := reproPackUnpackDir(t, src, layout.maxMemory, layout.segmented)
			if got := reproMode(t, filepath.Join(out, "shared.txt")); got != 0o664 {
				t.Errorf("file shared.txt: mode %04o, want 0664", got)
			}
			for i, name := range names {
				for _, rel := range []string{name, filepath.Join(name, "empty")} {
					if got := reproMode(t, filepath.Join(out, rel)); got != modes[i] {
						t.Errorf("new directory %s: mode %04o, want %04o", rel, got, modes[i])
					}
				}
			}
		})
	}
}

// both-3. Only the nine permission bits are stored, so setuid, setgid and the sticky bit are
// dropped: a 1777 shared scratch directory is extracted as 0777. docs/FORMAT.md says the format
// keeps nine bits; the review suggested either saying so in the README as well, or carrying the
// three bits and applying them when running as root. This test is for the second option: if
// the decision is to keep dropping them, delete it.
func TestReproSpecialModeBitsRoundTrip(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("runs as root, the one case where every answer to this finding restores the bits")
	}
	defer syscall.Umask(syscall.Umask(0)) // keep zz-4 out of this test's results
	src := t.TempDir()
	reproWriteFile(t, filepath.Join(src, "filler.bin"), reproFiller(), 0o644)
	cases := []struct {
		rel   string
		mode  fs.FileMode
		isDir bool
	}{
		{"scratch", 0o777 | fs.ModeSticky, true},
		{"team", 0o775 | fs.ModeSetgid, true},
		{"tool", 0o755 | fs.ModeSetuid, false},
		{"spool", 0o755 | fs.ModeSetgid, false},
	}
	for _, tc := range cases {
		p := filepath.Join(src, tc.rel)
		if tc.isDir {
			reproWriteFile(t, filepath.Join(p, "inside.txt"), []byte(tc.rel), 0o644)
		} else {
			reproWriteFile(t, p, []byte(tc.rel), 0o755)
		}
		if err := os.Chmod(p, tc.mode); err != nil {
			t.Fatal(err)
		}
		if got := reproMode(t, p); got != tc.mode {
			t.Skipf("this filesystem does not keep %v on %s (got %v)", tc.mode, tc.rel, got)
		}
	}

	for _, layout := range reproLayouts {
		t.Run(layout.name, func(t *testing.T) {
			out := reproPackUnpackDir(t, src, layout.maxMemory, layout.segmented)
			for _, tc := range cases {
				if got := reproMode(t, filepath.Join(out, tc.rel)); got != tc.mode {
					t.Errorf("%s: mode %v, want %v", tc.rel, got, tc.mode)
				}
			}
		})
	}
}

// both-2. Archive paths are held to portable rules: no colon, backslash or control character,
// valid UTF-8, no trailing dot or space, no Windows device stem. A tree with one such name
// cannot be packed at all, although the name is legal where it lives and would be legal where it
// is extracted. That rules out a Maildir (every message name has ":2,"), logs named with ISO
// timestamps, and the Linux kernel source (it has files named aux.c). The error also wraps
// ErrCorrupt, so a naming rule is reported as corrupt data.
//
// The review left the policy open: skip such entries with a warning and offer a strict mode, or
// accept them and reject only what the local filesystem cannot hold. This test passes under
// either: the pack must succeed and the ordinary files must survive. It logs which way the
// awkward name went.
func TestReproOneAwkwardNameDoesNotFailTheWholePack(t *testing.T) {
	names := []struct{ why, rel string }{
		{"colon in a Maildir message", "mail/cur/1700000000.M1P1.host:2,S"},
		{"colon in an ISO timestamp", "logs/2026-12-28T10:00:00.log"},
		{"Windows device stem", "drivers/aux.c"},
		{"trailing dot", "notes/draft."},
		{"trailing space", "notes/draft "},
		{"backslash", `odd/back\slash.txt`},
		{"control character", "odd/tab\there.txt"},
		{"not UTF-8", "odd/caf\xe9.txt"},
	}
	ordinary := map[string][]byte{
		"keep/a.txt": []byte("an ordinary file\n"),
		"keep/b.txt": []byte("another ordinary file\n"),
	}
	for _, layout := range reproLayouts {
		for _, tc := range names {
			t.Run(layout.name+"/"+tc.why, func(t *testing.T) {
				src := t.TempDir()
				if layout.segmented {
					reproWriteFile(t, filepath.Join(src, "filler.bin"), reproFiller(), 0o644)
				}
				for rel, data := range ordinary {
					reproWriteFile(t, filepath.Join(src, filepath.FromSlash(rel)), data, 0o644)
				}
				awkward := filepath.Join(src, filepath.FromSlash(tc.rel))
				if err := os.MkdirAll(filepath.Dir(awkward), 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(awkward, []byte("awkward\n"), 0o644); err != nil {
					t.Skipf("this filesystem cannot hold the name: %v", err)
				}

				var buf bytes.Buffer
				if err := PackDir(&buf, src, WithMaxMemory(layout.maxMemory), WithLevel(LevelFast)); err != nil {
					if errors.Is(err, ErrCorrupt) {
						t.Errorf("a naming rule is reported as corrupt data")
					}
					t.Fatalf("one file name failed the whole pack: %v", err)
				}
				out := filepath.Join(t.TempDir(), "out")
				if err := UnpackDir(bytes.NewReader(buf.Bytes()), out, WithMaxMemory(layout.maxMemory)); err != nil {
					t.Fatalf("UnpackDir: %v", err)
				}
				for rel, want := range ordinary {
					got, err := os.ReadFile(filepath.Join(out, filepath.FromSlash(rel)))
					if err != nil || !bytes.Equal(got, want) {
						t.Errorf("%s did not survive: err=%v", rel, err)
					}
				}
				switch got, err := os.ReadFile(filepath.Join(out, filepath.FromSlash(tc.rel))); {
				case err == nil && bytes.Equal(got, []byte("awkward\n")):
					t.Logf("%q was carried", tc.rel)
				case err == nil:
					t.Errorf("%q was carried with the wrong content", tc.rel)
				default:
					t.Logf("%q was left out of the archive", tc.rel)
				}
			})
		}
	}
}
