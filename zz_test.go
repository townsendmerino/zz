package zz_test

import (
	"archive/zip"
	"bufio"
	"bytes"
	"compress/flate"
	"context"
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
	"time"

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

func TestMultistreamConcatenation(t *testing.T) {
	p1 := makeSyntheticText(12000)
	p2 := []byte(nil)
	p3 := makeSyntheticARM64Code(16384)

	c1, err := zz.Compress(nil, p1, zz.WithLevel(zz.LevelFast))
	if err != nil {
		t.Fatal(err)
	}
	c2, err := zz.Compress(nil, p2, zz.WithLevel(zz.LevelDefault))
	if err != nil {
		t.Fatal(err)
	}
	c3, err := zz.Compress(nil, p3, zz.WithLevel(zz.LevelBest))
	if err != nil {
		t.Fatal(err)
	}

	concat := slices_concat(c1, c2, c3)
	want := slices_concat(p1, p2, p3)

	gotBuf, err := zz.Decompress(nil, concat)
	if err != nil || !bytes.Equal(gotBuf, want) {
		t.Fatalf("Decompress multistream failed: err=%v len=%d want=%d", err, len(gotBuf), len(want))
	}

	zr, err := zz.NewReader(bytes.NewReader(concat))
	if err != nil {
		t.Fatal(err)
	}
	gotStream, err := io.ReadAll(zr)
	_ = zr.Close()
	if err != nil || !bytes.Equal(gotStream, want) {
		t.Fatalf("Reader multistream failed: err=%v len=%d want=%d", err, len(gotStream), len(want))
	}

	if _, err := zz.Decompress(nil, append(append([]byte(nil), c1...), []byte("junk")...)); !errors.Is(err, zz.ErrCorrupt) {
		t.Fatalf("expected ErrCorrupt on trailing garbage, got %v", err)
	}
}

func slices_concat(parts ...[]byte) []byte {
	var out []byte
	for _, p := range parts {
		out = append(out, p...)
	}
	return out
}

func TestArchiveFSHTTPMetadataAndListIndex(t *testing.T) {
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

	tModern := time.Date(2026, 12, 26, 15, 30, 45, 0, time.UTC)
	tPre1970 := time.Date(1968, 7, 20, 20, 17, 40, 0, time.UTC)

	files := []zz.File{
		{Path: "README.md", Data: makeSyntheticText(16 * 1024), Mode: 0644, ModTime: tModern},
		{Path: "cmd/app/main.go", Data: makeSyntheticText(32 * 1024), Mode: 0644, ModTime: tPre1970},
		{Path: "bin/tool_arm64", Data: makeSyntheticARM64Code(64 * 1024), Mode: 0755, ModTime: tModern},
		{Path: "bin/tool_amd64", Data: makeSyntheticX86Code(64 * 1024), Mode: 0755},
		{Path: "assets/audio.pcm", Data: makeSyntheticPCM16Stereo(16 * 1024), Mode: 0644},
		{Path: "vendor/module.zip", Data: origZip, Mode: 0644, ModTime: tModern},
		{Path: "empty/cache", Mode: fs.ModeDir | 0750, ModTime: tModern},
	}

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

	rawArch := archW1.Bytes()
	compIdxLen := int(binary.LittleEndian.Uint32(rawArch[11:15]))
	headerAndIdxOnly := rawArch[:19+compIdxLen]
	listed, err := zz.ListArchive(bytes.NewReader(headerAndIdxOnly))
	if err != nil || len(listed) != len(files) {
		t.Fatalf("ListArchive index-only failed: err=%v len=%d", err, len(listed))
	}

	for _, level := range []int{zz.LevelFast, zz.LevelDefault, zz.LevelBest} {
		var archBuf bytes.Buffer
		if err := zz.PackFiles(&archBuf, files, zz.WithLevel(level), zz.WithZipOpen(true)); err != nil {
			t.Fatalf("L%d PackFiles: %v", level, err)
		}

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

		stModern, err := arch.Stat("README.md")
		if err != nil || !stModern.ModTime().Equal(tModern) {
			t.Fatalf("L%d expected ModTime %v, got %v (err=%v)", level, tModern, stModern.ModTime(), err)
		}
		stPre, err := arch.Stat("cmd/app/main.go")
		if err != nil || !stPre.ModTime().Equal(tPre1970) {
			t.Fatalf("L%d expected pre-1970 ModTime %v, got %v (err=%v)", level, tPre1970, stPre.ModTime(), err)
		}
		stEmpty, err := arch.Stat("empty/cache")
		if err != nil || !stEmpty.IsDir() || !stEmpty.ModTime().Equal(tModern) {
			t.Fatalf("L%d empty dir stat failed: %+v err=%v", level, stEmpty, err)
		}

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

		srv := httptest.NewServer(http.FileServer(http.FS(arch)))
		req, _ := http.NewRequest("GET", srv.URL+"/bin/tool_arm64", nil)
		req.Header.Set("Range", "bytes=8-23")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			srv.Close()
			t.Fatal(err)
		}
		rangeBody, _ := io.ReadAll(resp.Body)
		lastMod := resp.Header.Get("Last-Modified")
		_ = resp.Body.Close()
		srv.Close()
		if resp.StatusCode != http.StatusPartialContent || !bytes.Equal(rangeBody, files[2].Data[8:24]) {
			t.Fatalf("http.FS Range request failed: status=%d len=%d", resp.StatusCode, len(rangeBody))
		}
		if lastMod == "" {
			t.Fatal("expected Last-Modified HTTP header from ModTime")
		}
	}

	srcDir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(srcDir, "empty_sub", "leaf"), 0755); err != nil {
		t.Fatal(err)
	}
	filePath := filepath.Join(srcDir, "hello.txt")
	if err := os.WriteFile(filePath, []byte("hello archive"), 0640); err != nil {
		t.Fatal(err)
	}
	_ = os.Chtimes(filePath, tModern, tModern)

	var dirArch bytes.Buffer
	if err := zz.PackDir(&dirArch, srcDir); err != nil {
		t.Fatal(err)
	}
	dstDir := t.TempDir()
	if err := zz.UnpackDir(bytes.NewReader(dirArch.Bytes()), dstDir); err != nil {
		t.Fatal(err)
	}
	if st, err := os.Stat(filepath.Join(dstDir, "empty_sub", "leaf")); err != nil || !st.IsDir() {
		t.Fatalf("expected empty subdirectory unpacked on disk, got err=%v", err)
	}
	if st, err := os.Stat(filepath.Join(dstDir, "hello.txt")); err != nil || !st.ModTime().UTC().Truncate(time.Second).Equal(tModern) {
		t.Fatalf("expected unpacked file ModTime %v, got %v (err=%v)", tModern, st.ModTime(), err)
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

func TestSecurityContextAndReaderConventions(t *testing.T) {
	for _, bad := range []string{"../evil", "/etc/passwd", "a/../../evil", "a\x00b", "a\\b", "c:foo", ""} {
		var buf bytes.Buffer
		err := zz.PackFiles(&buf, []zz.File{{Path: bad, Data: []byte("hi")}})
		if !errors.Is(err, zz.ErrInvalidPath) {
			t.Fatalf("expected ErrInvalidPath for path %q, got %v", bad, err)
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
			t.Fatal("nested symlink escape wrote outside destDir")
		}
	}

	var bomb bytes.Buffer
	bomb.WriteString("ZFRM\x00\x02")
	bomb.WriteByte(0)
	var uv [10]byte
	n := binary.PutUvarint(uv[:], 16<<20)
	bomb.Write(uv[:n])
	bomb.WriteByte(1)
	bomb.WriteByte(4)
	bomb.Write([]byte{0, 0, 0, 0})
	bomb.Write([]byte{0xff, 0xff, 0xff, 0xff})
	bomb.Write([]byte{0, 0, 0, 0, 0})
	if _, err := zz.Decompress(nil, bomb.Bytes(), zz.WithMaxMemory(512<<20)); !errors.Is(err, zz.ErrCorrupt) {
		t.Fatalf("expected ErrCorrupt on crafted header bomb, got %v", err)
	}
	zeros := make([]byte, 8<<20)
	zComp, err := zz.Compress(nil, zeros, zz.WithLevel(zz.LevelFast), zz.WithBlockSize(1<<20))
	if err != nil {
		t.Fatal(err)
	}
	zDec, err := zz.Decompress(nil, zComp)
	if err != nil || !bytes.Equal(zDec, zeros) {
		t.Fatalf("progressive high-ratio Decompress failed: err=%v len=%d", err, len(zDec))
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := zz.Compress(nil, makeSyntheticText(64*1024), zz.WithContext(ctx)); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled from Compress, got %v", err)
	}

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
	zr.Multistream(false)
	out, err := io.ReadAll(zr)
	if err != nil || !bytes.Equal(out, payload) {
		t.Fatalf("Reader decode failed: %v", err)
	}
	trailing, err := io.ReadAll(callerBR)
	if err != nil || string(trailing) != "TRAILING_BYTES" {
		t.Fatalf("expected exact trailing bytes preserved on caller bufio.Reader, got %q (err=%v)", string(trailing), err)
	}

	otherComp, _ := zz.Compress(nil, []byte("second"))
	_ = zr.Reset(bytes.NewReader(otherComp))
	out2, err := io.ReadAll(zr)
	_ = zr.Close()
	if err != nil || string(out2) != "second" {
		t.Fatalf("Reader.Reset failed: %q %v", string(out2), err)
	}

	trReader, _ := zz.NewReader(bytes.NewReader(comp[:len(comp)/2]))
	_, err = io.ReadAll(trReader)
	if !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("expected io.ErrUnexpectedEOF on truncated stream, got %v", err)
	}

	failR, _ := zz.NewReader(&failingReader{data: comp[:10]})
	_, err = io.ReadAll(failR)
	if !errors.Is(err, customIOErr{}) {
		t.Fatalf("expected customIOErr preserved, got %v", err)
	}
}

type limitFailWriter struct {
	limit int
	wrote int
}

func (w *limitFailWriter) Write(p []byte) (int, error) {
	if w.wrote+len(p) > w.limit {
		return 0, customIOErr{}
	}
	w.wrote += len(p)
	return len(p), nil
}

func TestCompressToBitIdentityAndAbort(t *testing.T) {
	multi := slices_concat(makeSyntheticText(220*1024), makeSyntheticARM64Code(180*1024), makeSyntheticText(260*1024))
	for _, tc := range [][]byte{nil, []byte("short"), multi} {
		for _, lvl := range []int{zz.LevelFast, zz.LevelDefault, zz.LevelBest} {
			opts := []zz.Option{zz.WithLevel(lvl), zz.WithBlockSize(64 * 1024), zz.WithWorkers(3)}
			want, err := zz.Compress(nil, tc, opts...)
			if err != nil {
				t.Fatal(err)
			}
			var got bytes.Buffer
			if err := zz.CompressTo(&got, tc, opts...); err != nil {
				t.Fatalf("CompressTo level=%d len=%d failed: %v", lvl, len(tc), err)
			}
			if !bytes.Equal(got.Bytes(), want) {
				t.Fatalf("CompressTo bit-identity mismatch at level=%d len=%d", lvl, len(tc))
			}
		}
	}

	// Verify many-block broken writer aborts cleanly without deadlock under -race.
	big := makeSyntheticText(2 * 1024 * 1024)
	fw := &limitFailWriter{limit: 128}
	err := zz.CompressTo(fw, big, zz.WithLevel(zz.LevelFast), zz.WithBlockSize(64*1024), zz.WithWorkers(4))
	if !errors.Is(err, customIOErr{}) {
		t.Fatalf("expected customIOErr from broken writer in CompressTo, got %v", err)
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

func BenchmarkCompress1M_DefaultText(b *testing.B) {
	data := makeSyntheticText(1 << 20)
	var dst []byte
	b.SetBytes(int64(len(data)))
	b.ReportAllocs()
	for b.Loop() {
		var err error
		dst, err = zz.Compress(dst[:0], data, zz.WithLevel(zz.LevelDefault), zz.WithWorkers(1))
		if err != nil {
			b.Fatal(err)
		}
	}
	b.ReportMetric(float64(len(dst))*100/float64(len(data)), "%_ratio")
}

func BenchmarkDecompress1M_DefaultText(b *testing.B) {
	data := makeSyntheticText(1 << 20)
	comp, err := zz.Compress(nil, data, zz.WithLevel(zz.LevelDefault), zz.WithWorkers(1))
	if err != nil {
		b.Fatal(err)
	}
	var dst []byte
	b.SetBytes(int64(len(data)))
	b.ReportAllocs()
	for b.Loop() {
		dst, err = zz.Decompress(dst[:0], comp, zz.WithWorkers(1))
		if err != nil || len(dst) != len(data) {
			b.Fatal(err)
		}
	}
}

func BenchmarkCompress1M_DefaultBin(b *testing.B) {
	data := makeSyntheticELF64X86_64(1 << 20)
	var dst []byte
	b.SetBytes(int64(len(data)))
	b.ReportAllocs()
	for b.Loop() {
		var err error
		dst, err = zz.Compress(dst[:0], data, zz.WithLevel(zz.LevelDefault), zz.WithWorkers(1))
		if err != nil {
			b.Fatal(err)
		}
	}
	b.ReportMetric(float64(len(dst))*100/float64(len(data)), "%_ratio")
}

func BenchmarkDecompress1M_DefaultBin(b *testing.B) {
	data := makeSyntheticELF64X86_64(1 << 20)
	comp, err := zz.Compress(nil, data, zz.WithLevel(zz.LevelDefault), zz.WithWorkers(1))
	if err != nil {
		b.Fatal(err)
	}
	var dst []byte
	b.SetBytes(int64(len(data)))
	b.ReportAllocs()
	for b.Loop() {
		dst, err = zz.Decompress(dst[:0], comp, zz.WithWorkers(1))
		if err != nil || len(dst) != len(data) {
			b.Fatal(err)
		}
	}
}

func TestFastEffort2WireCompatibleRoundTrip(t *testing.T) {
	textData := makeSyntheticText(3 << 20)
	binData := makeSyntheticELF64X86_64(3 << 20)

	for _, tc := range []struct {
		name string
		data []byte
	}{
		{"text_3M", textData},
		{"elf64_3M", binData},
	} {
		c1, err := zz.Compress(nil, tc.data, zz.WithLevel(zz.LevelFast), zz.WithFastEffort(2), zz.WithWorkers(1))
		if err != nil {
			t.Fatalf("%s Compress w=1: %v", tc.name, err)
		}
		c4, err := zz.Compress(nil, tc.data, zz.WithLevel(zz.LevelFast), zz.WithFastEffort(2), zz.WithWorkers(4))
		if err != nil {
			t.Fatalf("%s Compress w=4: %v", tc.name, err)
		}
		if !bytes.Equal(c1, c4) {
			t.Fatalf("%s Compress w=1 vs w=4 non-deterministic", tc.name)
		}
		var streamBuf bytes.Buffer
		if err := zz.CompressTo(&streamBuf, tc.data, zz.WithLevel(zz.LevelFast), zz.WithFastEffort(2), zz.WithWorkers(3)); err != nil {
			t.Fatalf("%s CompressTo: %v", tc.name, err)
		}
		if !bytes.Equal(c1, streamBuf.Bytes()) {
			t.Fatalf("%s Compress vs CompressTo mismatch", tc.name)
		}
		dec, err := zz.Decompress(nil, c1)
		if err != nil || !bytes.Equal(dec, tc.data) {
			t.Fatalf("%s Decompress mismatch: %v", tc.name, err)
		}
	}

	var archBuf bytes.Buffer
	files := []zz.File{
		{Path: "src/main.txt", Data: textData[:512<<10]},
		{Path: "bin/app", Data: binData[:512<<10], Mode: 0755},
	}
	if err := zz.PackFiles(&archBuf, files, zz.WithLevel(zz.LevelFast), zz.WithFastEffort(2), zz.WithWorkers(4)); err != nil {
		t.Fatalf("PackFiles: %v", err)
	}
	outFiles, err := zz.UnpackBytes(archBuf.Bytes())
	if err != nil || len(outFiles) != 2 {
		t.Fatalf("UnpackBytes: err=%v len=%d", err, len(outFiles))
	}
	if !bytes.Equal(outFiles[0].Data, files[0].Data) || !bytes.Equal(outFiles[1].Data, files[1].Data) {
		t.Fatalf("UnpackBytes content mismatch")
	}
}

func TestStaticANSRoundTripDeterminismAndRejections(t *testing.T) {
	armData := makeSyntheticARM64Code(512 << 10)
	elfData := makeSyntheticELF64X86_64(512 << 10)
	colData := makeSyntheticCol32Table(512 << 10)
	txtData := makeSyntheticText(512 << 10)

	for _, tc := range []struct {
		name string
		data []byte
	}{
		{"arm64", armData},
		{"elf64_x86_64", elfData},
		{"col32_table", colData},
		{"mixed_stream", bytes.Join([][]byte{armData[:128<<10], colData[:128<<10], txtData[:128<<10]}, nil)},
	} {
		c1, err := zz.Compress(nil, tc.data, zz.WithLevel(zz.LevelDefault), zz.WithStaticANS(true), zz.WithBlockSize(128<<10), zz.WithWorkers(1))
		if err != nil {
			t.Fatalf("%s Compress w=1: %v", tc.name, err)
		}
		c4, err := zz.Compress(nil, tc.data, zz.WithLevel(zz.LevelDefault), zz.WithStaticANS(true), zz.WithBlockSize(128<<10), zz.WithWorkers(4))
		if err != nil {
			t.Fatalf("%s Compress w=4: %v", tc.name, err)
		}
		if !bytes.Equal(c1, c4) {
			t.Fatalf("%s w=1 vs w=4 stream non-deterministic", tc.name)
		}
		var wBuf bytes.Buffer
		zw, err := zz.NewWriter(&wBuf, zz.WithLevel(zz.LevelDefault), zz.WithStaticANS(true), zz.WithBlockSize(128<<10), zz.WithWorkers(3))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := zw.Write(tc.data); err != nil {
			t.Fatal(err)
		}
		if err := zw.Close(); err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(c1, wBuf.Bytes()) {
			t.Fatalf("%s Compress vs NewWriter mismatch", tc.name)
		}
		dec, err := zz.Decompress(nil, c1, zz.WithWorkers(3))
		if err != nil || !bytes.Equal(dec, tc.data) {
			t.Fatalf("%s Decompress mismatch: %v", tc.name, err)
		}
		zr, err := zz.NewReader(bytes.NewReader(c1))
		if err != nil {
			t.Fatal(err)
		}
		decR, err := io.ReadAll(zr)
		_ = zr.Close()
		if err != nil || !bytes.Equal(decR, tc.data) {
			t.Fatalf("%s Reader mismatch: %v", tc.name, err)
		}
	}

	// Solid archive with cross-file FarIndex + EXE prefilter + Delta + Text BWT
	files := []zz.File{
		{Path: "bin/a_arm64", Data: armData, Mode: 0755},
		{Path: "bin/b_arm64_near", Data: append(append([]byte(nil), armData[:256<<10]...), elfData[:128<<10]...), Mode: 0755},
		{Path: "bin/c_elf64", Data: elfData, Mode: 0755},
		{Path: "data/table.bin", Data: colData, Mode: 0644},
		{Path: "src/app.go", Data: txtData, Mode: 0644},
	}
	var a1, a4 bytes.Buffer
	if err := zz.PackFiles(&a1, files, zz.WithLevel(zz.LevelDefault), zz.WithStaticANS(true), zz.WithBlockSize(256<<10), zz.WithWorkers(1)); err != nil {
		t.Fatalf("PackFiles w=1: %v", err)
	}
	if err := zz.PackFiles(&a4, files, zz.WithLevel(zz.LevelDefault), zz.WithStaticANS(true), zz.WithBlockSize(256<<10), zz.WithWorkers(4)); err != nil {
		t.Fatalf("PackFiles w=4: %v", err)
	}
	if !bytes.Equal(a1.Bytes(), a4.Bytes()) {
		t.Fatalf("PackFiles StaticANS w=1 vs w=4 non-deterministic")
	}
	if cnt, _, err := zz.VerifyArchive(bytes.NewReader(a1.Bytes())); err != nil || cnt != len(files) {
		t.Fatalf("VerifyArchive: cnt=%d err=%v", cnt, err)
	}
	gotFiles, err := zz.UnpackBytes(a1.Bytes(), zz.WithWorkers(4))
	if err != nil || len(gotFiles) != len(files) {
		t.Fatalf("UnpackBytes: err=%v len=%d", err, len(gotFiles))
	}
	for i, want := range files {
		if !bytes.Equal(gotFiles[i].Data, want.Data) {
			t.Fatalf("entry %s payload mismatch", want.Path)
		}
	}

	// Reject reserved codec=5 and invalid flagWordDict|codecStaticANS (0x24) with ErrCorrupt.
	for _, badFlags := range []byte{5, 0x24, 0x44} {
		badFrame := []byte("ZFRM\x00\x02\x00\x40" + string(badFlags) + "\x04\x00\x00\x00\x00\x5a\x02\x00\x00\x00\x00\x00\x00\x00")
		if _, err := zz.Decompress(nil, badFrame); !errors.Is(err, zz.ErrCorrupt) {
			t.Fatalf("Decompress(flags=0x%02x): got %v, want ErrCorrupt", badFlags, err)
		}
	}
}

func TestSegmentedLargeStreamChunkDeterminism(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping 70 MiB segmented stream test in -short mode")
	}
	srcDir := t.TempDir()
	tile := makeSyntheticELF64X86_64(1 << 20)
	bigBin := bytes.Repeat(tile, 70) // 70 MiB > 64 MiB segTarget -> segKindStream with 64 MiB + 6 MiB chunks
	binPath := filepath.Join(srcDir, "large_elf.bin")
	if err := os.WriteFile(binPath, bigBin, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(srcDir, "small.go"), makeSyntheticText(32<<10), 0644); err != nil {
		t.Fatal(err)
	}

	var b1, b8 bytes.Buffer
	if err := zz.PackDir(&b1, srcDir, zz.WithLevel(zz.LevelDefault), zz.WithStaticANS(true), zz.WithMaxMemory(512<<20), zz.WithWorkers(1)); err != nil {
		t.Fatalf("PackDir w=1: %v", err)
	}
	if err := zz.PackDir(&b8, srcDir, zz.WithLevel(zz.LevelDefault), zz.WithStaticANS(true), zz.WithMaxMemory(512<<20), zz.WithWorkers(8)); err != nil {
		t.Fatalf("PackDir w=8: %v", err)
	}
	if !bytes.Equal(b1.Bytes(), b8.Bytes()) {
		t.Fatalf("64 MiB segKindStream PackDir w=1 (%d B) != w=8 (%d B)", b1.Len(), b8.Len())
	}
	if cnt, _, err := zz.VerifyArchive(bytes.NewReader(b8.Bytes()), zz.WithMaxMemory(512<<20), zz.WithWorkers(8)); err != nil || cnt != 2 {
		t.Fatalf("VerifyArchive: cnt=%d err=%v", cnt, err)
	}
	outDir := t.TempDir()
	if err := zz.UnpackDir(bytes.NewReader(b8.Bytes()), outDir, zz.WithMaxMemory(512<<20), zz.WithWorkers(8)); err != nil {
		t.Fatalf("UnpackDir: %v", err)
	}
	gotBin, err := os.ReadFile(filepath.Join(outDir, "large_elf.bin"))
	if err != nil || !bytes.Equal(gotBin, bigBin) {
		t.Fatalf("extracted large_elf.bin mismatch: err=%v len=%d", err, len(gotBin))
	}
}

func TestSegmentedDedupAndInPlaceEXEFilter(t *testing.T) {
	// Force segmented packing via an 8 MiB memory budget with ~6 MiB of total files:
	// - two unique-sized ELF binaries (exercises unique-size SHA-256 skip + in-place ownSegFiles EXE filter)
	// - two identical 1 MiB ELF binaries (exercises clone deduplication when sizeCount[sz] > 1)
	// - two equal-sized but distinct 1 MiB ELF binaries (exercises SHA-256 non-collision when sizeCount[sz] > 1)
	exeUniqueA := makeSyntheticELF64X86_64(1100 << 10)
	exeUniqueB := makeSyntheticELF64X86_64(1300 << 10)
	exeDup := makeSyntheticELF64X86_64(1024 << 10)
	exeSameSizeDiffA := makeSyntheticELF64X86_64(900 << 10)
	exeSameSizeDiffB := append([]byte(nil), exeSameSizeDiffA...)
	exeSameSizeDiffB[len(exeSameSizeDiffB)/2] ^= 0x5a

	files := []zz.File{
		{Path: "bin/unique_a", Data: append([]byte(nil), exeUniqueA...), Mode: 0755},
		{Path: "bin/unique_b", Data: append([]byte(nil), exeUniqueB...), Mode: 0755},
		{Path: "bin/dup_1", Data: append([]byte(nil), exeDup...), Mode: 0755},
		{Path: "bin/dup_2", Data: append([]byte(nil), exeDup...), Mode: 0755},
		{Path: "bin/samesize_a", Data: append([]byte(nil), exeSameSizeDiffA...), Mode: 0755},
		{Path: "bin/samesize_b", Data: append([]byte(nil), exeSameSizeDiffB...), Mode: 0755},
	}
	callerCopy := make([][]byte, len(files))
	for i := range files {
		callerCopy[i] = append([]byte(nil), files[i].Data...)
	}

	srcDir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(srcDir, "bin"), 0755); err != nil {
		t.Fatal(err)
	}
	for _, f := range files {
		if err := os.WriteFile(filepath.Join(srcDir, filepath.FromSlash(f.Path)), f.Data, f.Mode); err != nil {
			t.Fatal(err)
		}
	}

	opts := []zz.Option{zz.WithMaxMemory(8 << 20), zz.WithWorkers(4), zz.WithStaticANS(true)}
	var dirBuf, filesBuf bytes.Buffer
	if err := zz.PackDir(&dirBuf, srcDir, opts...); err != nil {
		t.Fatalf("PackDir segmented: %v", err)
	}
	if err := zz.PackFiles(&filesBuf, files, opts...); err != nil {
		t.Fatalf("PackFiles segmented: %v", err)
	}
	// Caller-owned PackFiles buffers must never be mutated in place by EXE pre-filtering.
	for i := range files {
		if !bytes.Equal(files[i].Data, callerCopy[i]) {
			t.Fatalf("PackFiles mutated caller buffer %s in place", files[i].Path)
		}
	}

	for name, raw := range map[string][]byte{"PackDir": dirBuf.Bytes(), "PackFiles": filesBuf.Bytes()} {
		if len(raw) < 7 || !bytes.HasPrefix(raw, []byte("ZARC\x00\x02")) || raw[6]&1 == 0 {
			t.Fatalf("%s did not produce segmented ZARC container", name)
		}
		outDir := t.TempDir()
		if err := zz.UnpackDir(bytes.NewReader(raw), outDir, zz.WithMaxMemory(8<<20), zz.WithWorkers(4)); err != nil {
			t.Fatalf("%s UnpackDir: %v", name, err)
		}
		for i, want := range files {
			got, err := os.ReadFile(filepath.Join(outDir, filepath.FromSlash(want.Path)))
			if err != nil || !bytes.Equal(got, callerCopy[i]) {
				t.Fatalf("%s entry %s mismatch: err=%v len=%d", name, want.Path, err, len(got))
			}
		}
	}

	// Verify clone deduplication actually fired for dup_2: adding a 3rd identical copy adds only ~tens of bytes.
	if err := os.WriteFile(filepath.Join(srcDir, "bin", "dup_3"), exeDup, 0755); err != nil {
		t.Fatal(err)
	}
	var dirBuf3 bytes.Buffer
	if err := zz.PackDir(&dirBuf3, srcDir, opts...); err != nil {
		t.Fatalf("PackDir segmented with 3rd dup: %v", err)
	}
	if delta := dirBuf3.Len() - dirBuf.Len(); delta > 256 {
		t.Fatalf("clone deduplication did not fire: 3rd identical 1 MiB file added %d compressed bytes", delta)
	}
}

func TestBufferReuseZeroStreamAndMultiSegment(t *testing.T) {
	// Exercise:
	// 1. Single-solid FastCDC deduplication: whole-file duplicates (redirected 0-copy to live),
	//    partial-file straddling duplicates (materialized in parallel straddleSlab), and EXE files
	//    under copies across UnpackDir, VerifyArchive, and UnpackBytes (verifying UnpackBytes slices
	//    remain completely independent when mutated by the caller).
	// 2. Multi-segment solid + stream buffer reuse across 1-file and multi-file solid segments.
	sharedText := makeSyntheticText(128 << 10)
	straddleA := append(append([]byte("HEADER-A\n"), sharedText...), []byte("\nFOOTER-A")...)
	straddleB := append(append([]byte("HEADER-B\n"), sharedText...), []byte("\nFOOTER-B")...)
	exeBase := makeSyntheticELF64X86_64(192 << 10)
	exeMod := append(append([]byte(nil), exeBase[:160<<10]...), makeSyntheticELF64X86_64(64 << 10)[32<<10:]...)

	files := []zz.File{
		{Path: "src/shared_1.txt", Data: append([]byte(nil), sharedText...), Mode: 0644},
		{Path: "src/shared_2.txt", Data: append([]byte(nil), sharedText...), Mode: 0644},
		{Path: "src/shared_3.txt", Data: append([]byte(nil), sharedText...), Mode: 0644},
		{Path: "src/straddle_a.txt", Data: append([]byte(nil), straddleA...), Mode: 0644},
		{Path: "src/straddle_b.txt", Data: append([]byte(nil), straddleB...), Mode: 0644},
		{Path: "bin/exe_1", Data: append([]byte(nil), exeBase...), Mode: 0755},
		{Path: "bin/exe_2", Data: append([]byte(nil), exeBase...), Mode: 0755},
		{Path: "bin/exe_mod", Data: append([]byte(nil), exeMod...), Mode: 0755},
		{Path: "empty.txt", Data: nil, Mode: 0644},
	}

	srcDir := t.TempDir()
	for _, sub := range []string{"src", "bin"} {
		if err := os.MkdirAll(filepath.Join(srcDir, sub), 0755); err != nil {
			t.Fatal(err)
		}
	}
	for _, f := range files {
		if err := os.WriteFile(filepath.Join(srcDir, filepath.FromSlash(f.Path)), f.Data, f.Mode); err != nil {
			t.Fatal(err)
		}
	}

	for _, lvl := range []int{zz.LevelFast, zz.LevelDefault, zz.LevelBest} {
		var solidBuf bytes.Buffer
		if err := zz.PackDir(&solidBuf, srcDir, zz.WithLevel(lvl), zz.WithWorkers(4)); err != nil {
			t.Fatalf("PackDir solid lvl=%d: %v", lvl, err)
		}
		cnt, tot, err := zz.VerifyArchive(bytes.NewReader(solidBuf.Bytes()), zz.WithWorkers(4))
		if err != nil || cnt != len(files) {
			t.Fatalf("VerifyArchive solid lvl=%d: cnt=%d tot=%d err=%v", lvl, cnt, tot, err)
		}

		outDir := t.TempDir()
		if err := zz.UnpackDir(bytes.NewReader(solidBuf.Bytes()), outDir, zz.WithWorkers(4)); err != nil {
			t.Fatalf("UnpackDir solid lvl=%d: %v", lvl, err)
		}
		for _, want := range files {
			got, rErr := os.ReadFile(filepath.Join(outDir, filepath.FromSlash(want.Path)))
			if rErr != nil || !bytes.Equal(got, want.Data) {
				t.Fatalf("UnpackDir solid lvl=%d file %s mismatch", lvl, want.Path)
			}
		}

		// Caller mutation independence check on UnpackBytes (9 regular files + 2 directory entries "src", "bin").
		unpacked, err := zz.UnpackBytes(solidBuf.Bytes(), zz.WithWorkers(4))
		if err != nil || len(unpacked) != len(files)+2 {
			t.Fatalf("UnpackBytes lvl=%d: len=%d err=%v", lvl, len(unpacked), err)
		}
		byPath := make(map[string][]byte, len(unpacked))
		for _, uf := range unpacked {
			byPath[uf.Path] = uf.Data
		}
		byPath["src/shared_1.txt"][0] ^= 0xFF
		if !bytes.Equal(byPath["src/shared_2.txt"], sharedText) {
			t.Fatalf("UnpackBytes lvl=%d shared backing array across duplicate files", lvl)
		}
	}

	// Multi-segment reuse across 1-file solid segments, multi-file solid segments, and streamed files.
	segSrc := t.TempDir()
	segExpect := make(map[string][]byte)
	writeSegFile := func(name string, data []byte) {
		if err := os.WriteFile(filepath.Join(segSrc, name), data, 0644); err != nil {
			t.Fatal(err)
		}
		segExpect[name] = data
	}
	// Under WithMaxMemory(8 MiB), segTarget = 2 MiB:
	// - one 1.8 MiB standalone binary (1-file solid segment -> tests no fileSlab/streamBuf aliasing)
	// - four ~700 KiB text files (2 multi-file solid segments with FastCDC copies)
	// - one 2.6 MiB large file (> 2 MiB segTarget -> segKindStream)
	writeSegFile("solo.elf", makeSyntheticELF64X86_64(1800<<10))
	for i := range 4 {
		chunk := append([]byte{byte('A' + i)}, makeSyntheticText(700<<10)...)
		writeSegFile(filepath.Join("t_"+string(rune('a'+i))+".txt"), chunk)
	}
	writeSegFile("big_stream.bin", bytes.Repeat(makeSyntheticELF64X86_64(256<<10), 11))

	var segArch bytes.Buffer
	if err := zz.PackDir(&segArch, segSrc, zz.WithLevel(zz.LevelDefault), zz.WithMaxMemory(8<<20), zz.WithWorkers(4)); err != nil {
		t.Fatalf("PackDir multi-seg: %v", err)
	}
	if cnt, _, err := zz.VerifyArchive(bytes.NewReader(segArch.Bytes()), zz.WithMaxMemory(8<<20), zz.WithWorkers(4)); err != nil || cnt != len(segExpect) {
		t.Fatalf("VerifyArchive multi-seg: cnt=%d err=%v", cnt, err)
	}
	segOut := t.TempDir()
	if err := zz.UnpackDir(bytes.NewReader(segArch.Bytes()), segOut, zz.WithMaxMemory(8<<20), zz.WithWorkers(4)); err != nil {
		t.Fatalf("UnpackDir multi-seg: %v", err)
	}
	for name, want := range segExpect {
		got, err := os.ReadFile(filepath.Join(segOut, name))
		if err != nil || !bytes.Equal(got, want) {
			t.Fatalf("multi-seg file %s mismatch: err=%v len=%d", name, err, len(got))
		}
	}
}
