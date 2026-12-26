package zz_test

import (
	"bytes"
	"fmt"
	"io"
	"io/fs"
	"log"
	"strings"
	"time"

	"github.com/townsendmerino/zz"
)

func ExampleCompress() {
	src := []byte(strings.Repeat("content-aware compression in pure Go\n", 16))

	compressed, err := zz.Compress(nil, src, zz.WithLevel(zz.LevelDefault))
	if err != nil {
		log.Fatal(err)
	}

	restored, err := zz.Decompress(nil, compressed)
	if err != nil {
		log.Fatal(err)
	}

	fmt.Printf("equal=%v smaller=%v\n", bytes.Equal(restored, src), len(compressed) < len(src))
	// Output:
	// equal=true smaller=true
}

func ExampleNewWriter() {
	var stream bytes.Buffer

	w, err := zz.NewWriter(&stream, zz.WithLevel(zz.LevelFast))
	if err != nil {
		log.Fatal(err)
	}
	if _, err := io.WriteString(w, "hello streaming zz frame"); err != nil {
		log.Fatal(err)
	}
	if err := w.Close(); err != nil {
		log.Fatal(err)
	}

	r, err := zz.NewReader(&stream)
	if err != nil {
		log.Fatal(err)
	}
	defer r.Close()

	plain, err := io.ReadAll(r)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(string(plain))
	// Output:
	// hello streaming zz frame
}

func ExamplePackFiles() {
	ts := time.Date(2026, 1, 15, 12, 0, 0, 0, time.UTC)
	files := []zz.File{
		{Path: "README.md", Data: []byte("# Project\n"), Mode: 0644, ModTime: ts},
		{Path: "cmd/tool/main.go", Data: []byte("package main\nfunc main() {}\n"), Mode: 0644, ModTime: ts},
		{Path: "var/empty", Mode: fs.ModeDir | 0750, ModTime: ts},
	}

	var archive bytes.Buffer
	if err := zz.PackFiles(&archive, files, zz.WithLevel(zz.LevelDefault)); err != nil {
		log.Fatal(err)
	}

	unpacked, err := zz.UnpackBytes(archive.Bytes())
	if err != nil {
		log.Fatal(err)
	}
	fmt.Printf("entries=%d first=%s\n", len(unpacked), unpacked[0].Path)
	// Output:
	// entries=3 first=README.md
}

func ExampleListArchive() {
	files := []zz.File{
		{Path: "docs/guide.txt", Data: []byte("hello archive index"), Mode: 0644},
		{Path: "logs", Mode: fs.ModeDir | 0755},
	}

	var archive bytes.Buffer
	if err := zz.PackFiles(&archive, files, zz.WithLevel(zz.LevelFast)); err != nil {
		log.Fatal(err)
	}

	entries, err := zz.ListArchive(&archive)
	if err != nil {
		log.Fatal(err)
	}
	for _, e := range entries {
		fmt.Printf("%s dir=%v size=%d\n", e.Path, e.Mode.IsDir(), e.Size)
	}
	// Output:
	// docs/guide.txt dir=false size=19
	// logs dir=true size=0
}

func ExampleOpenArchive() {
	var archive bytes.Buffer
	err := zz.PackFiles(&archive, []zz.File{
		{Path: "static/index.html", Data: []byte("<h1>Hello zz</h1>"), Mode: 0644},
	})
	if err != nil {
		log.Fatal(err)
	}

	fsys, err := zz.OpenArchive(archive.Bytes())
	if err != nil {
		log.Fatal(err)
	}

	body, err := fs.ReadFile(fsys, "static/index.html")
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(string(body))
	// Output:
	// <h1>Hello zz</h1>
}
