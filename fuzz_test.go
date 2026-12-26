package zz_test

import (
	"bytes"
	"testing"

	"github.com/townsendmerino/zz"
)

func FuzzDecompress(f *testing.F) {
	samples := [][]byte{
		nil,
		[]byte("a"),
		makeSyntheticText(512),
		makeSyntheticText(8192),
		makeSyntheticARM64Code(4096),
		makeSyntheticX86Code(4096),
		makeSyntheticPCM16Stereo(512),
	}
	for _, lvl := range []int{zz.LevelFast, zz.LevelDefault, zz.LevelBest} {
		for _, s := range samples {
			if c, err := zz.Compress(nil, s, zz.WithLevel(lvl)); err == nil {
				f.Add(c)
			}
		}
	}
	// Hostile short frame seed (C2 regression seed)
	f.Add([]byte("ZFRM\x00\x02\x80\x02\x01\x10\x00\x00\x00\x00\x03\x02\x00\x01\x01\x01\x00\x00\x00\x00"))

	f.Fuzz(func(t *testing.T, data []byte) {
		// Enforce a 2 MiB limit so hostile headers never allocate large buffers during fuzzing
		_, _ = zz.Decompress(nil, data, zz.WithMaxMemory(2<<20))
		rd, err := zz.NewReader(bytes.NewReader(data), zz.WithMaxMemory(2<<20))
		if err == nil {
			var buf [4096]byte
			total := 0
			for total <= (2 << 20) {
				n, rErr := rd.Read(buf[:])
				total += n
				if rErr != nil {
					break
				}
			}
			_ = rd.Close()
		}
	})
}

func FuzzOpenArchive(f *testing.F) {
	files := []zz.File{
		{Path: "a.go", Data: makeSyntheticText(2048), Mode: 0644},
		{Path: "bin/exe", Data: makeSyntheticARM64Code(4096), Mode: 0755},
	}
	for _, lvl := range []int{zz.LevelFast, zz.LevelDefault, zz.LevelBest} {
		var buf bytes.Buffer
		if err := zz.PackFiles(&buf, files, zz.WithLevel(lvl)); err == nil {
			f.Add(buf.Bytes())
		}
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		_, _ = zz.OpenArchive(data, zz.WithMaxMemory(2<<20))
	})
}
