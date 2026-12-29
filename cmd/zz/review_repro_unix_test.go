//go:build unix

package main

// Regression test for finding zz-1 from the December 2026 correctness review.

import (
	"bytes"
	"fmt"
	"math/rand/v2"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

// zz-1. Before it writes anything, `zz x` renames every existing file it is about to replace
// to .zz-old-<token>-<n>, and it puts them back only from a deferred rollback. The rollback
// runs on errors, SIGINT and SIGTERM. A process that is killed outright, or that gets a signal
// the CLI does not catch such as SIGHUP from a closed terminal or a dropped SSH session, leaves
// the directory without any of the files it had: they sit under their set-aside names, and a
// deploy script that extracts over a live directory has left it empty.
//
// A file being replaced should stay reachable under its own name, with its old or its new
// content, at every moment of the extraction. The SIGTERM case passes today and is here as
// the control for the other two.
func TestReproExtractStoppedMidRunKeepsExistingFiles(t *testing.T) {
	if testing.Short() {
		t.Skip("builds the binary and extracts a 64 MiB archive several times")
	}
	bin := buildZZ(t)
	tmp := t.TempDir()

	const nFiles, fileSize = 64, 1 << 20
	rng := rand.New(rand.NewPCG(11, 11))
	src := filepath.Join(tmp, "src")
	if err := os.Mkdir(src, 0o755); err != nil {
		t.Fatal(err)
	}
	newData := map[string][]byte{}
	oldData := map[string][]byte{}
	for i := range nFiles {
		name := fmt.Sprintf("f%03d.bin", i)
		b := make([]byte, fileSize)
		for j := 0; j < len(b); j += 8 {
			v := rng.Uint64()
			for k := range 8 {
				b[j+k] = byte(v >> (8 * k))
			}
		}
		newData[name] = b
		oldData[name] = []byte("the copy of " + name + " that was here before\n")
		if err := os.WriteFile(filepath.Join(src, name), b, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	arch := filepath.Join(tmp, "new.zz")
	if out, err := exec.Command(bin, "c", "-1", "-q", arch, src).CombinedOutput(); err != nil {
		t.Fatalf("zz c: %v\n%s", err, out)
	}

	for _, tc := range []struct {
		name     string
		sig      syscall.Signal
		rollback bool // the process gets to run its rollback, so nothing may be left behind
	}{
		{"SIGTERM", syscall.SIGTERM, true},
		{"SIGHUP", syscall.SIGHUP, true},
		{"SIGKILL", syscall.SIGKILL, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for attempt := 0; attempt < 5; attempt++ {
				dst := filepath.Join(t.TempDir(), "dst")
				if err := os.Mkdir(dst, 0o755); err != nil {
					t.Fatal(err)
				}
				for name, b := range oldData {
					if err := os.WriteFile(filepath.Join(dst, name), b, 0o644); err != nil {
						t.Fatal(err)
					}
				}
				cmd := exec.Command(bin, "x", "-q", arch, dst)
				var stderr bytes.Buffer
				cmd.Stderr = &stderr
				if err := cmd.Start(); err != nil {
					t.Fatal(err)
				}
				done := make(chan error, 1)
				go func() { done <- cmd.Wait() }()

				// Stop the process as soon as staging has begun in dst.
				var waitErr error
				exited := false
				deadline := time.Now().Add(60 * time.Second)
			poll:
				for {
					select {
					case waitErr = <-done:
						exited = true
						break poll
					default:
					}
					ents, _ := os.ReadDir(dst)
					for _, e := range ents {
						if strings.HasPrefix(e.Name(), ".zz-new-") || strings.HasPrefix(e.Name(), ".zz-old-") {
							break poll
						}
					}
					if time.Now().After(deadline) {
						_ = cmd.Process.Kill()
						<-done
						t.Fatal("no staged file appeared within 60 s")
					}
					time.Sleep(200 * time.Microsecond)
				}
				if !exited {
					_ = cmd.Process.Signal(tc.sig)
					waitErr = <-done
				}
				if waitErr == nil {
					continue // the extraction finished before the signal landed: try again
				}

				missing, stagedLeft := 0, 0
				for name := range oldData {
					got, err := os.ReadFile(filepath.Join(dst, name))
					switch {
					case err != nil:
						missing++
					case !bytes.Equal(got, oldData[name]) && !bytes.Equal(got, newData[name]):
						t.Errorf("%s holds neither its old nor its new content (%d bytes)", name, len(got))
					}
				}
				ents, _ := os.ReadDir(dst)
				for _, e := range ents {
					if strings.HasPrefix(e.Name(), ".zz-old-") || strings.HasPrefix(e.Name(), ".zz-new-") {
						stagedLeft++
					}
				}
				if missing > 0 {
					t.Errorf("after %s mid-extraction, %d of %d files are gone from their own names (%d staging files remain)",
						tc.name, missing, nFiles, stagedLeft)
				}
				if tc.rollback && stagedLeft > 0 {
					t.Errorf("after %s mid-extraction, %d staged/set-aside files were left behind", tc.name, stagedLeft)
				}
				if t.Failed() {
					t.Logf("zz x exited with %v; stderr: %s", waitErr, strings.TrimSpace(stderr.String()))
				}
				return
			}
			t.Skip("the extraction finished before the signal could land, five times in a row")
		})
	}
}
