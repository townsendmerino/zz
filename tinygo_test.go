//go:build tinygo

package zz

import (
	"bytes"
	"errors"
	"io"
	"io/fs"
	"testing"
)

func TestTinyGoCoreCodecAndInMemoryArchive(t *testing.T) {
	// Include short-period (dist=3) data to exercise wildcopyMatchBase and wildcopyQuickMatch.
	payload := append(
		bytes.Repeat([]byte("abc"), 8192),
		bytes.Repeat([]byte("hello tinygo zz compression 0123456789\n"), 512)...,
	)

	for _, lvl := range []int{LevelFast, LevelDefault, LevelBest} {
		comp, err := Compress(nil, payload, WithLevel(lvl), WithWorkers(1))
		if err != nil {
			t.Fatalf("Compress(level=%d): %v", lvl, err)
		}
		got, err := Decompress(nil, comp, WithWorkers(1))
		if err != nil {
			t.Fatalf("Decompress(level=%d): %v", lvl, err)
		}
		if !bytes.Equal(payload, got) {
			t.Fatalf("round-trip mismatch at level %d", lvl)
		}
	}

	// Streaming Writer / Reader round-trip.
	var streamBuf bytes.Buffer
	w, err := NewWriter(&streamBuf, WithLevel(LevelFast), WithWorkers(1))
	if err != nil {
		t.Fatalf("NewWriter: %v", err)
	}
	if _, err := w.Write(payload); err != nil {
		t.Fatalf("Write: %v", err)
	}
	if err := w.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	r, err := NewReader(&streamBuf, WithWorkers(1))
	if err != nil {
		t.Fatalf("NewReader: %v", err)
	}
	gotStream, err := io.ReadAll(r)
	if err != nil {
		t.Fatalf("ReadAll: %v", err)
	}
	if !bytes.Equal(payload, gotStream) {
		t.Fatalf("streaming round-trip mismatch")
	}

	// Pure in-memory/stream archive APIs: PackFiles, ListArchive, VerifyArchive,
	// UnpackFiles, UnpackBytes, OpenArchive (fs.FS).
	files := []File{
		{Path: "dir/hello.txt", Data: []byte("hello from tinygo\n"), Mode: 0o644},
		{Path: "dir/repeat.bin", Data: bytes.Repeat([]byte("xyz"), 4096), Mode: 0o644},
	}
	var archBuf bytes.Buffer
	if err := PackFiles(&archBuf, files, WithLevel(LevelFast), WithWorkers(1)); err != nil {
		t.Fatalf("PackFiles: %v", err)
	}
	archBytes := archBuf.Bytes()

	entries, err := ListArchive(bytes.NewReader(archBytes))
	if err != nil {
		t.Fatalf("ListArchive: %v", err)
	}
	if len(entries) != len(files) {
		t.Fatalf("ListArchive count = %d, want %d", len(entries), len(files))
	}

	cnt, tot, err := VerifyArchive(bytes.NewReader(archBytes), WithWorkers(1))
	if err != nil {
		t.Fatalf("VerifyArchive: %v", err)
	}
	if cnt != len(files) || tot != int64(len(files[0].Data)+len(files[1].Data)) {
		t.Fatalf("VerifyArchive = (%d, %d), want (%d, %d)", cnt, tot, len(files), len(files[0].Data)+len(files[1].Data))
	}

	unpacked, err := UnpackBytes(archBytes, WithWorkers(1))
	if err != nil {
		t.Fatalf("UnpackBytes: %v", err)
	}
	if len(unpacked) != len(files) {
		t.Fatalf("UnpackBytes count = %d, want %d", len(unpacked), len(files))
	}
	for i := range files {
		if unpacked[i].Path != files[i].Path || !bytes.Equal(unpacked[i].Data, files[i].Data) {
			t.Fatalf("UnpackBytes[%d] mismatch", i)
		}
	}

	unpackedReader, err := UnpackFiles(bytes.NewReader(archBytes), WithWorkers(1))
	if err != nil {
		t.Fatalf("UnpackFiles: %v", err)
	}
	if len(unpackedReader) != len(files) {
		t.Fatalf("UnpackFiles count = %d, want %d", len(unpackedReader), len(files))
	}

	archFS, err := OpenArchive(archBytes, WithWorkers(1))
	if err != nil {
		t.Fatalf("OpenArchive: %v", err)
	}
	fsData, err := fs.ReadFile(archFS, "dir/hello.txt")
	if err != nil {
		t.Fatalf("fs.ReadFile: %v", err)
	}
	if !bytes.Equal(fsData, files[0].Data) {
		t.Fatalf("fs.ReadFile mismatch: got %q", fsData)
	}

	// Disk-directory helpers must fail cleanly with errors.ErrUnsupported under TinyGo.
	if err := PackDir(io.Discard, "."); !errors.Is(err, errors.ErrUnsupported) {
		t.Fatalf("PackDir err = %v, want errors.ErrUnsupported", err)
	}
	if err := ExtractDir(".", files); !errors.Is(err, errors.ErrUnsupported) {
		t.Fatalf("ExtractDir err = %v, want errors.ErrUnsupported", err)
	}
	if err := UnpackDir(bytes.NewReader(archBytes), "."); !errors.Is(err, errors.ErrUnsupported) {
		t.Fatalf("UnpackDir err = %v, want errors.ErrUnsupported", err)
	}
}
