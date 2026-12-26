package zz_test

import (
	"archive/zip"
	"bufio"
	"bytes"
	"compress/flate"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"io"
	"io/fs"
	"math"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"testing/fstest"

	"github.com/townsendmerino/zz"
)

func makeSyntheticText(n int) []byte {
	snippet := []byte(`package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
)

func HandleRequest(ctx context.Context, w http.ResponseWriter, r *http.Request) error {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return fmt.Errorf("invalid method %s", r.Method)
	}
	var payload map[string]any
	if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
		return err
	}
	return json.NewEncoder(w).Encode(payload)
}
`)
	out := make([]byte, 0, n)
	for len(out) < n {
		take := min(len(snippet), n-len(out))
		out = append(out, snippet[:take]...)
	}
	return out
}

func makeSyntheticX86Code(n int) []byte {
	buf := make([]byte, n)
	targets := []int{64, 192, 512, 1024, 2048}
	pos := 0
	fnIdx := 0
	for pos+32 < n {
		copy(buf[pos:], []byte{0x55, 0x48, 0x89, 0xE5, 0x48, 0x83, 0xEC, 0x20})
		pos += 8
		copy(buf[pos:], []byte{0x48, 0x89, 0xF7, 0x48, 0x8D, 0x45, 0xF8, 0x90})
		pos += 8
		tgt := targets[fnIdx%len(targets)]
		fnIdx++
		buf[pos] = 0xE8
		rel := int32(tgt - pos)
		binary.LittleEndian.PutUint32(buf[pos+1:], uint32(rel))
		pos += 5
		copy(buf[pos:], []byte{0x85, 0xC0, 0x48, 0x83, 0xC4, 0x20, 0x5D, 0xC3, 0x90, 0x90, 0x90})
		pos += 11
	}
	return buf
}

func makeSyntheticPCM16Stereo(samples int) []byte {
	buf := make([]byte, samples*4)
	for i := range samples {
		t := float64(i) * 0.02
		left := int16(math.Sin(t) * 24000)
		right := int16(math.Cos(t) * 22000)
		binary.LittleEndian.PutUint16(buf[i*4:], uint16(left))
		binary.LittleEndian.PutUint16(buf[i*4+2:], uint16(right))
	}
	return buf
}

func makeSyntheticARM64Code(n int) []byte {
	buf := make([]byte, n&^3)
	targets := []int{16, 64, 256, 512}
	for i := 0; i+16 <= len(buf); i += 16 {
		binary.LittleEndian.PutUint32(buf[i:], 0xA9BF7BFD)
		pageRel := int32(12 - (i >> 12))
		u := uint32(pageRel) & 0x1FFFFF
		adrp := uint32(0x90000000) | ((u & 3) << 29) | ((u >> 2) << 5)
		binary.LittleEndian.PutUint32(buf[i+4:], adrp)
		wIdx := i/4 + 2
		rel := int32(targets[(i/16)%len(targets)] - wIdx)
		binary.LittleEndian.PutUint32(buf[i+8:], 0x94000000|(uint32(rel)&0x03FFFFFF))
		binary.LittleEndian.PutUint32(buf[i+12:], 0xD65F03C0)
	}
	return buf
}

func TestBufferAndStreamRoundTrips(t *testing.T) {
	rnd := make([]byte, 65536)
	_, _ = rand.Read(rnd)

	cases := []struct {
		name string
		data []byte
	}{
		{"empty", nil},
		{"tiny_1B", []byte("z")},
		{"tiny_19B", []byte("hello world hello z")},
		{"text_200K", makeSyntheticText(200 * 1024)},
		{"x86_128K", makeSyntheticX86Code(128 * 1024)},
		{"arm64_128K", makeSyntheticARM64Code(128 * 1024)},
		{"pcm_delta_128K", makeSyntheticPCM16Stereo(32 * 1024)},
		{"random_64K", rnd},
		{"multiblock_2.5M", makeSyntheticText(2500 * 1024)},
	}

	for _, level := range []int{zz.LevelFast, zz.LevelDefault, zz.LevelBest} {
		for _, tc := range cases {
			comp, err := zz.Compress(nil, tc.data, zz.WithLevel(level), zz.WithBlockSize(256*1024))
			if err != nil {
				t.Fatalf("L%d %s Compress: %v", level, tc.name, err)
			}
			if len(comp) > zz.MaxCompressedLen(len(tc.data)) {
				t.Fatalf("L%d %s len(comp)=%d exceeded MaxCompressedLen=%d", level, tc.name, len(comp), zz.MaxCompressedLen(len(tc.data)))
			}

			got, err := zz.Decompress(nil, comp)
			if err != nil {
				t.Fatalf("L%d %s Decompress: %v", level, tc.name, err)
			}
			if !bytes.Equal(got, tc.data) {
				t.Fatalf("L%d %s buffer mismatch", level, tc.name)
			}

			rd, err := zz.NewReader(bytes.NewReader(comp))
			if err != nil {
				t.Fatalf("L%d %s NewReader: %v", level, tc.name, err)
			}
			gotStream, err := io.ReadAll(rd)
			_ = rd.Close()
			if err != nil {
				t.Fatalf("L%d %s Reader.ReadAll: %v", level, tc.name, err)
			}
			if !bytes.Equal(gotStream, tc.data) {
				t.Fatalf("L%d %s Compress->Reader mismatch", level, tc.name)
			}

			var sbuf bytes.Buffer
			wr, err := zz.NewWriter(&sbuf, zz.WithLevel(level), zz.WithBlockSize(128*1024))
			if err != nil {
				t.Fatalf("NewWriter: %v", err)
			}
			for pos := 0; pos < len(tc.data); {
				step := min(len(tc.data)-pos, 17389)
				n, err := wr.Write(tc.data[pos : pos+step])
				if err != nil || n != step {
					t.Fatalf("Writer.Write: n=%d err=%v", n, err)
				}
				pos += step
			}
			if err := wr.Close(); err != nil {
				t.Fatalf("Writer.Close: %v", err)
			}
			gotFromWriter, err := zz.Decompress(nil, sbuf.Bytes())
			if err != nil {
				t.Fatalf("L%d %s Writer->Decompress: %v", level, tc.name, err)
			}
			if !bytes.Equal(gotFromWriter, tc.data) {
				t.Fatalf("L%d %s Writer->Decompress mismatch", level, tc.name)
			}
		}
	}
}

func TestArchiveFSHTTPAndDeterminism(t *testing.T) {
	var zipBuf bytes.Buffer
	zw := zip.NewWriter(&zipBuf)
	zw.RegisterCompressor(zip.Deflate, func(out io.Writer) (io.WriteCloser, error) {
		return flate.NewWriter(out, 6)
	})
	for i, name := range []string{"a.go", "sub/b.go", "sub/c.json"} {
		fw, err := zw.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = fw.Write(makeSyntheticText(24*1024 + i*1024))
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	origZip := zipBuf.Bytes()

	files := []zz.File{
		{Path: "README.md", Data: makeSyntheticText(16 * 1024), Mode: 0644},
		{Path: "cmd/app/main.go", Data: makeSyntheticText(32 * 1024), Mode: 0644},
		{Path: "bin/tool_arm64", Data: makeSyntheticARM64Code(64 * 1024), Mode: 0755},
		{Path: "bin/tool_amd64", Data: makeSyntheticX86Code(64 * 1024), Mode: 0755},
		{Path: "assets/audio.pcm", Data: makeSyntheticPCM16Stereo(16 * 1024), Mode: 0644},
		{Path: "vendor/module.zip", Data: origZip, Mode: 0644},
	}

	// Verify deterministic archive output across worker counts (1 vs 8)
	var archW1, archW8 bytes.Buffer
	if err := zz.PackFiles(&archW1, files, zz.WithLevel(zz.LevelDefault), zz.WithWorkers(1), zz.WithZipOpen(true)); err != nil {
		t.Fatal(err)
	}
	if err := zz.PackFiles(&archW8, files, zz.WithLevel(zz.LevelDefault), zz.WithWorkers(8), zz.WithZipOpen(true)); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(archW1.Bytes(), archW8.Bytes()) {
		t.Fatal("PackFiles output differed between 1 worker and 8 workers")
	}

	for _, level := range []int{zz.LevelFast, zz.LevelDefault, zz.LevelBest} {
		var archBuf bytes.Buffer
		if err := zz.PackFiles(&archBuf, files, zz.WithLevel(level), zz.WithZipOpen(true)); err != nil {
			t.Fatalf("L%d PackFiles: %v", level, err)
		}

		// Verify WithMaxMemory(math.MaxInt64) works without integer overflow!
		unpackedMax, err := zz.UnpackFiles(bytes.NewReader(archBuf.Bytes()), zz.WithMaxMemory(math.MaxInt64))
		if err != nil || len(unpackedMax) != len(files) {
			t.Fatalf("L%d UnpackFiles(MaxInt64): err=%v len=%d", level, err, len(unpackedMax))
		}

		arch, err := zz.OpenArchive(archBuf.Bytes())
		if err != nil {
			t.Fatalf("L%d OpenArchive: %v", level, err)
		}
		expectedNames := make([]string, len(files))
		for i, f := range files {
			expectedNames[i] = f.Path
		}
		if err := fstest.TestFS(arch, expectedNames...); err != nil {
			t.Fatalf("L%d fstest.TestFS failed: %v", level, err)
		}

		// Verify H4: appending to Files()[0].Data does not overwrite Files()[1].Data,
		// and mutating ReadDir results does not mutate Archive state!
		flist := arch.Files()
		origSecond := append([]byte(nil), flist[1].Data...)
		_ = append(flist[0].Data, []byte("MUTATION_TEST_BYTES")...)
		if !bytes.Equal(arch.Files()[1].Data, origSecond) {
			t.Fatal("append on Files()[0].Data corrupted Files()[1].Data")
		}
		de1, err := fs.ReadDir(arch, ".")
		if err != nil || len(de1) == 0 {
			t.Fatalf("fs.ReadDir: %v", err)
		}
		origFirstDirName := de1[0].Name()
		de1[0] = nil
		de2, err := fs.ReadDir(arch, ".")
		if err != nil || de2[0] == nil || de2[0].Name() != origFirstDirName {
			t.Fatal("mutating fs.ReadDir slice corrupted internal Archive directory entries")
		}

		// Verify H5: net/http.FS serves extensionless files (MIME sniffing Seek) and HTTP Range requests!
		srv := httptest.NewServer(http.FileServer(http.FS(arch)))
		req, _ := http.NewRequest("GET", srv.URL+"/bin/tool_arm64", nil)
		req.Header.Set("Range", "bytes=8-23")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			srv.Close()
			t.Fatal(err)
		}
		rangeBody, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		srv.Close()
		if resp.StatusCode != http.StatusPartialContent || !bytes.Equal(rangeBody, files[2].Data[8:24]) {
			t.Fatalf("http.FS Range request failed: status=%d len=%d", resp.StatusCode, len(rangeBody))
		}
	}
}

type customIOErr struct{}

func (customIOErr) Error() string { return "simulated transport failure" }

type failingReader struct {
	data []byte
	pos  int
}

func (f *failingReader) Read(p []byte) (int, error) {
	if f.pos >= len(f.data) {
		return 0, customIOErr{}
	}
	n := copy(p, f.data[f.pos:])
	f.pos += n
	return n, nil
}

func TestSecurityAndReaderConventions(t *testing.T) {
	// 1. Reject invalid, traversal, backslash, duplicate, and conflicting file/dir paths
	for _, bad := range []string{"../evil", "/etc/passwd", "a/../../evil", "a\x00b", "a\\b", "c:foo", ""} {
		var buf bytes.Buffer
		err := zz.PackFiles(&buf, []zz.File{{Path: bad, Data: []byte("hi")}})
		if !errors.Is(err, zz.ErrCorrupt) {
			t.Fatalf("expected ErrCorrupt for path %q, got %v", bad, err)
		}
	}
	for _, pair := range [][2]string{{"a.txt", "a.txt"}, {"sub", "sub/file.txt"}} {
		var buf bytes.Buffer
		err := zz.PackFiles(&buf, []zz.File{
			{Path: pair[0], Data: []byte("1")},
			{Path: pair[1], Data: []byte("2")},
		})
		if !errors.Is(err, zz.ErrCorrupt) {
			t.Fatalf("expected ErrCorrupt for conflicting paths %v, got %v", pair, err)
		}
	}

	// 2. Reject nested symlink escape sub/deep/x.txt via os.Root (C6)
	if runtime.GOOS != "windows" {
		var arch bytes.Buffer
		if err := zz.PackFiles(&arch, []zz.File{{Path: "sub/deep/target.txt", Data: []byte("escape")}}); err != nil {
			t.Fatal(err)
		}
		dest := t.TempDir()
		outside := t.TempDir()
		if err := os.MkdirAll(filepath.Join(outside, "deep"), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(outside, filepath.Join(dest, "sub")); err != nil {
			t.Fatal(err)
		}
		if err := zz.UnpackDir(bytes.NewReader(arch.Bytes()), dest); err == nil {
			t.Fatal("expected UnpackDir to block nested symlink escape sub/deep/target.txt")
		}
		if _, err := os.Stat(filepath.Join(outside, "deep", "target.txt")); !os.IsNotExist(err) {
			t.Fatal("nested symlink escape wrote outside destDir!")
		}
	}

	// 3. Reader io conventions (H6): preserves trailing bytes on bufio.Reader, doesn't hijack caller's bufio.Reader,
	// maps truncated stream to io.ErrUnexpectedEOF, and preserves underlying I/O errors.
	payload := makeSyntheticText(8192)
	comp, err := zz.Compress(nil, payload, zz.WithLevel(zz.LevelFast))
	if err != nil {
		t.Fatal(err)
	}
	withTrailing := append(append([]byte(nil), comp...), []byte("TRAILING_BYTES")...)
	callerBR := bufio.NewReader(bytes.NewReader(withTrailing))
	zr, err := zz.NewReader(callerBR)
	if err != nil {
		t.Fatal(err)
	}
	out, err := io.ReadAll(zr)
	if err != nil || !bytes.Equal(out, payload) {
		t.Fatalf("Reader decode failed: %v", err)
	}
	trailing, err := io.ReadAll(callerBR)
	if err != nil || string(trailing) != "TRAILING_BYTES" {
		t.Fatalf("expected exact trailing bytes preserved on caller bufio.Reader, got %q (err=%v)", string(trailing), err)
	}
	// Resetting zr to another reader must NOT redirect callerBR!
	otherComp, _ := zz.Compress(nil, []byte("second"))
	_ = zr.Reset(bytes.NewReader(otherComp))
	out2, err := io.ReadAll(zr)
	_ = zr.Close()
	if err != nil || string(out2) != "second" {
		t.Fatalf("Reader.Reset failed: %q %v", string(out2), err)
	}

	// Truncated stream -> io.ErrUnexpectedEOF
	trReader, _ := zz.NewReader(bytes.NewReader(comp[:len(comp)/2]))
	_, err = io.ReadAll(trReader)
	if !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("expected io.ErrUnexpectedEOF on truncated stream, got %v", err)
	}

	// Underlying transport error -> preserved, not masked as ErrCorrupt
	failR, _ := zz.NewReader(&failingReader{data: comp[:10]})
	_, err = io.ReadAll(failR)
	if !errors.Is(err, customIOErr{}) {
		t.Fatalf("expected customIOErr preserved, got %v", err)
	}
}

func BenchmarkCompressSmall4K_Fast(b *testing.B) {
	data := makeSyntheticText(4096)
	var dst []byte
	b.SetBytes(int64(len(data)))
	b.ReportAllocs()
	for b.Loop() {
		var err error
		dst, err = zz.Compress(dst[:0], data, zz.WithLevel(zz.LevelFast))
		if err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkCompress1M_Fast(b *testing.B) {
	data := makeSyntheticText(1 << 20)
	var dst []byte
	b.SetBytes(int64(len(data)))
	b.ReportAllocs()
	for b.Loop() {
		var err error
		dst, err = zz.Compress(dst[:0], data, zz.WithLevel(zz.LevelFast))
		if err != nil {
			b.Fatal(err)
		}
	}
	b.ReportMetric(float64(len(dst))*100/float64(len(data)), "%_ratio")
}

func BenchmarkDecompress1M_Fast(b *testing.B) {
	data := makeSyntheticText(1 << 20)
	comp, err := zz.Compress(nil, data, zz.WithLevel(zz.LevelFast))
	if err != nil {
		b.Fatal(err)
	}
	var dst []byte
	prefix := []byte("package server")
	b.SetBytes(int64(len(data)))
	b.ReportAllocs()
	for b.Loop() {
		dst, err = zz.Decompress(dst[:0], comp)
		if err != nil || !bytes.HasPrefix(dst, prefix) {
			b.Fatal(err)
		}
	}
}
