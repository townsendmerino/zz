package main

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func buildZZ(t *testing.T) string {
	t.Helper()
	bin := filepath.Join(t.TempDir(), "zz_bin")
	if runtime.GOOS == "windows" {
		bin += ".exe"
	}
	cmd := exec.Command("go", "build", "-o", bin, ".")
	cmd.Env = append(os.Environ(), "GOWORK=off")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build: %v\n%s", err, out)
	}
	return bin
}

func TestArchiveInsideInput(t *testing.T) {
	tmp := t.TempDir()
	in := filepath.Join(tmp, "data")
	if err := os.MkdirAll(filepath.Join(in, "sub"), 0o755); err != nil {
		t.Fatal(err)
	}
	for arch, want := range map[string]bool{
		filepath.Join(in, "out.zz"):         true,
		filepath.Join(in, "sub", "out.zz"):  true,
		filepath.Join(in, "new", "out.zz"):  true,
		in:                                  true,
		filepath.Join(tmp, "out.zz"):        false,
		filepath.Join(tmp, "data2", "o.zz"): false,
		filepath.Join(tmp, "data.zz"):       false,
	} {
		if got := archiveInsideInput(arch, in); got != want {
			t.Errorf("archiveInsideInput(%q, %q) = %v, want %v", arch, in, got, want)
		}
	}

	// On a case-insensitive filesystem "DATA/out.zz" is inside "data" although no path
	// string says so. The old guard compared strings only.
	upper := filepath.Join(tmp, "DATA")
	stLower, _ := os.Stat(in)
	stUpper, err := os.Stat(upper)
	if err != nil || !os.SameFile(stLower, stUpper) {
		t.Skip("filesystem is case-sensitive")
	}
	for _, arch := range []string{
		filepath.Join(upper, "out.zz"),
		filepath.Join(upper, "SUB", "out.zz"),
		filepath.Join(upper, "new", "out.zz"),
	} {
		if !archiveInsideInput(arch, in) {
			t.Errorf("archiveInsideInput(%q, %q) = false on a case-insensitive filesystem", arch, in)
		}
	}
}

func TestPackRefusesArchiveInsideInputByOtherCase(t *testing.T) {
	tmp := t.TempDir()
	in := filepath.Join(tmp, "data")
	if err := os.MkdirAll(in, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(in, "a.txt"), []byte("hello"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(tmp, "DATA")); err != nil {
		t.Skip("filesystem is case-sensitive")
	}
	bin := buildZZ(t)
	out, err := exec.Command(bin, "c", filepath.Join(tmp, "DATA", "out.zz"), in).CombinedOutput()
	if err == nil || !strings.Contains(string(out), "must not reside inside input path") {
		t.Errorf("zz c accepted an archive inside its own input: err=%v\n%s", err, out)
	}
	if _, err := os.Stat(filepath.Join(in, "out.zz")); err == nil {
		t.Error("archive was written inside the input directory")
	}
}

func TestInterruptibleReaderPassesDataThrough(t *testing.T) {
	want := bytes.Repeat([]byte("0123456789abcdef"), 300_000) // 4.8 MB, several pump chunks
	got, err := io.ReadAll(newInterruptibleReader(context.Background(), iotest1(want)))
	if err != nil || !bytes.Equal(got, want) {
		t.Fatalf("read %d bytes, err %v; want %d bytes", len(got), err, len(want))
	}
}

// iotest1 returns short, uneven reads so chunk boundaries do not line up with the caller's.
func iotest1(b []byte) io.Reader { return &unevenReader{b: b} }

type unevenReader struct {
	b []byte
	i int
}

func (u *unevenReader) Read(p []byte) (int, error) {
	if len(u.b) == 0 {
		return 0, io.EOF
	}
	u.i++
	n := min(len(p), len(u.b), 1+(u.i*7919)%70_000)
	copy(p, u.b[:n])
	u.b = u.b[n:]
	return n, nil
}

func TestInterruptibleReaderStopsOnCancel(t *testing.T) {
	pr, pw := io.Pipe() // never written: Read blocks for good
	defer pw.Close()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		_, err := newInterruptibleReader(ctx, pr).Read(make([]byte, 16))
		done <- err
	}()
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("Read returned %v, want context.Canceled", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("Read stayed blocked after cancel")
	}
}

// `zz s - out` and `zz d - out` caught SIGINT but kept waiting on standard input, so Ctrl-C
// did nothing until the writer on the other end went away.
func TestStdinCommandsStopOnInterrupt(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("os.Interrupt cannot be sent to a child on Windows")
	}
	bin := buildZZ(t)
	for _, sub := range []string{"s", "d"} {
		t.Run(sub, func(t *testing.T) {
			tmp := t.TempDir()
			pr, pw, err := os.Pipe() // an open, idle pipe as the child's stdin
			if err != nil {
				t.Fatal(err)
			}
			defer pr.Close()
			defer pw.Close()
			cmd := exec.Command(bin, sub, "-", filepath.Join(tmp, "out"))
			cmd.Stdin = pr
			var stderr bytes.Buffer
			cmd.Stderr = &stderr
			if err := cmd.Start(); err != nil {
				t.Fatal(err)
			}
			time.Sleep(500 * time.Millisecond) // let it install its signal handler and block
			if err := cmd.Process.Signal(os.Interrupt); err != nil {
				t.Fatal(err)
			}
			done := make(chan error, 1)
			go func() { done <- cmd.Wait() }()
			select {
			case err := <-done:
				if err == nil {
					t.Errorf("interrupted command exited 0; stderr: %s", stderr.String())
				}
			case <-time.After(10 * time.Second):
				_ = cmd.Process.Kill()
				<-done
				t.Fatal("still blocked on stdin 10 s after SIGINT")
			}
			if ents, _ := os.ReadDir(tmp); len(ents) != 0 {
				t.Errorf("interrupted command left files behind: %v", ents)
			}
		})
	}
}
