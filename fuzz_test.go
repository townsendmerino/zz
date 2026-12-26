package zz_test

import (
	"archive/zip"
	"bytes"
	"compress/flate"
	"encoding/binary"
	"hash/crc32"
	"io"
	"io/fs"
	"testing"
	"time"

	"github.com/townsendmerino/zz"
)

var fuzzCRC32C = crc32.MakeTable(crc32.Castagnoli)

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
	f.Add([]byte("ZFRM\x00\x02\x00\x80\x02\x01\x10\x00\x00\x00\x00\x03\x02\x00\x01\x01\x01\x00\x00\x00\x00"))

	f.Fuzz(func(t *testing.T, data []byte) {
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
	var zipBuf bytes.Buffer
	zw := zip.NewWriter(&zipBuf)
	zw.RegisterCompressor(zip.Deflate, func(out io.Writer) (io.WriteCloser, error) {
		return flate.NewWriter(out, 6)
	})
	if fw, err := zw.Create("m.txt"); err == nil {
		_, _ = fw.Write(makeSyntheticText(1024))
	}
	_ = zw.Close()

	files := []zz.File{
		{Path: "a.go", Data: makeSyntheticText(2048), Mode: 0644, ModTime: time.Unix(1700000000, 0)},
		{Path: "bin/exe", Data: makeSyntheticARM64Code(4096), Mode: 0755},
		{Path: "pkg/mod.zip", Data: zipBuf.Bytes(), Mode: 0644},
		{Path: "empty", Mode: fs.ModeDir | 0755},
	}
	for _, lvl := range []int{zz.LevelFast, zz.LevelDefault, zz.LevelBest} {
		var buf bytes.Buffer
		if err := zz.PackFiles(&buf, files, zz.WithLevel(lvl), zz.WithZipOpen(true)); err == nil {
			f.Add(buf.Bytes())
		}
	}
	var uncompBuf bytes.Buffer
	if err := zz.PackFiles(&uncompBuf, files[:1], zz.WithLevel(zz.LevelFast)); err == nil {
		f.Add(uncompBuf.Bytes())
	}

	f.Fuzz(func(t *testing.T, data []byte) {
		_, _ = zz.ListArchive(bytes.NewReader(data), zz.WithMaxMemory(2<<20))
		_, _ = zz.OpenArchive(data, zz.WithMaxMemory(2<<20))

		if len(data) >= 19 && string(data[:6]) == "ZARC\x00\x02" {
			compIdxLen := binary.LittleEndian.Uint32(data[11:15])
			if uint64(compIdxLen) <= uint64(len(data)-19) {
				patched := append([]byte(nil), data...)
				crc := crc32.Checksum(patched[19:19+int(compIdxLen)], fuzzCRC32C)
				binary.LittleEndian.PutUint32(patched[15:19], crc)
				_, _ = zz.ListArchive(bytes.NewReader(patched), zz.WithMaxMemory(2<<20))
				_, _ = zz.OpenArchive(patched, zz.WithMaxMemory(2<<20))
			}
		}
	})
}
