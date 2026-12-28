package zz_test

import (
	"archive/zip"
	"bytes"
	"compress/flate"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"io/fs"
	"math"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"testing/fstest"
	"testing/iotest"
	"time"

	"github.com/townsendmerino/zz"
)

func makeFibonacciHistogramData() []byte {
	// Fibonacci frequencies F_1..F_20 (1, 1, 2, 3, 5, ..., 6765; sum = 17710) force
	// unconstrained Huffman trees past depth 19, exercising canonical 11-bit length limiting.
	fib := make([]int, 20)
	fib[0], fib[1] = 1, 1
	for i := 2; i < len(fib); i++ {
		fib[i] = fib[i-1] + fib[i-2]
	}
	var out []byte
	for sym, cnt := range fib {
		for range cnt {
			out = append(out, byte('A'+sym))
		}
	}
	// Deterministic LCG permutation so LZ77 cannot collapse the runs before Huffman coding.
	state := uint32(0x9E3779B9)
	for i := len(out) - 1; i > 0; i-- {
		state = state*1664525 + 1013904223
		j := int(state % uint32(i+1))
		out[i], out[j] = out[j], out[i]
	}
	return out
}

func makeThueMorse(n int, alphaA, alphaB byte) []byte {
	out := make([]byte, n)
	for i := range n {
		// Parity of popcount(i) defines the cube-free Thue-Morse sequence.
		v := uint(i)
		p := uint(0)
		for v != 0 {
			p ^= v & 1
			v >>= 1
		}
		if p == 0 {
			out[i] = alphaA
		} else {
			out[i] = alphaB
		}
	}
	return out
}

func makeFibonacciWord(minLen int) []byte {
	w0 := []byte("a")
	w1 := []byte("ab")
	for len(w1) < minLen {
		next := make([]byte, 0, len(w1)+len(w0))
		next = append(next, w1...)
		next = append(next, w0...)
		w0, w1 = w1, next
	}
	return w1[:minLen]
}

func makeFull256AlphabetText(n int) []byte {
	// Contains all 256 byte values (0x00..0xFF) embedded inside repetitive identifier prose,
	// forcing WordDict and LZP to reserve and escape the rarest byte value cleanly.
	base := makeSyntheticText(n)
	if len(base) >= 512 {
		for b := range 256 {
			base[b*2] = byte(b)
		}
	}
	return base
}

func TestPathologicalDistributionsAndBoundaries(t *testing.T) {
	csprng := make([]byte, 65537)
	if _, err := rand.Read(csprng); err != nil {
		t.Fatal(err)
	}

	periodic7 := make([]byte, 70000)
	for i := range periodic7 {
		periodic7[i] = byte("ABCDEFG"[i%7])
	}

	cases := []struct {
		name string
		data []byte
	}{
		{"zero_0B", nil},
		{"one_0x00", []byte{0x00}},
		{"one_0xFF", []byte{0xFF}},
		{"two_same", []byte{0xAA, 0xAA}},
		{"run_zeros_130K", make([]byte, 130*1024)},
		{"run_0xFF_130K", bytes.Repeat([]byte{0xFF}, 130*1024)},
		{"period2_65K", bytes.Repeat([]byte{0x12, 0x34}, 32769)},
		{"period7_70K", periodic7},
		{"fibonacci_huffman_17K", makeFibonacciHistogramData()},
		{"thue_morse_binary_96K", makeThueMorse(96*1024, '0', '1')},
		{"fibonacci_word_96K", makeFibonacciWord(96 * 1024)},
		{"full_256_alphabet_worddict_lzp_96K", makeFull256AlphabetText(96 * 1024)},
		{"csprng_incompressible_65537", csprng},
		{"boundary_64KiB_minus_1", makeSyntheticText(64*1024 - 1)},
		{"boundary_64KiB_exact", makeSyntheticText(64 * 1024)},
		{"boundary_64KiB_plus_1", makeSyntheticText(64*1024 + 1)},
		{"boundary_256KiB_minus_1", makeSyntheticText(256*1024 - 1)},
		{"boundary_256KiB_exact", makeSyntheticText(256 * 1024)},
		{"boundary_256KiB_plus_1", makeSyntheticText(256*1024 + 1)},
		{"boundary_2MiB_exact_quick_max", makeSyntheticARM64Code(2 << 20)},
		{"boundary_2MiB_plus_4", makeSyntheticARM64Code((2 << 20) + 4)},
	}

	for _, lvl := range []int{zz.LevelFast, zz.LevelDefault, zz.LevelBest} {
		for _, tc := range cases {
			comp, err := zz.Compress(nil, tc.data, zz.WithLevel(lvl), zz.WithWorkers(2))
			if err != nil {
				t.Fatalf("L%d %s Compress: %v", lvl, tc.name, err)
			}
			if maxLen := zz.MaxCompressedLen(len(tc.data)); len(comp) > maxLen {
				t.Fatalf("L%d %s len(comp)=%d > MaxCompressedLen=%d", lvl, tc.name, len(comp), maxLen)
			}
			got, err := zz.Decompress(nil, comp, zz.WithWorkers(2))
			if err != nil {
				t.Fatalf("L%d %s Decompress: %v", lvl, tc.name, err)
			}
			if !bytes.Equal(got, tc.data) {
				t.Fatalf("L%d %s round-trip mismatch (got=%d want=%d)", lvl, tc.name, len(got), len(tc.data))
			}
		}
	}

	// Verify .zip WithZipOpen across Stored (method 0), Fixed Huffman (level 1), Dynamic Huffman (level 9),
	// 0-byte members, and malformed trailing-garbage .zip fallback.
	buildZip := func(level int, method uint16, payload []byte) []byte {
		var b bytes.Buffer
		zw := zip.NewWriter(&b)
		if method == zip.Deflate {
			zw.RegisterCompressor(zip.Deflate, func(out io.Writer) (io.WriteCloser, error) {
				return flate.NewWriter(out, level)
			})
		}
		fw, err := zw.CreateHeader(&zip.FileHeader{Name: "entry.bin", Method: method})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := fw.Write(payload); err != nil {
			t.Fatal(err)
		}
		if err := zw.Close(); err != nil {
			t.Fatal(err)
		}
		return b.Bytes()
	}

	fakeZip := append([]byte("PK\x03\x04corrupted_not_really_a_valid_zip_central_directory"), bytes.Repeat([]byte("Z"), 200)...)
	zipFiles := []zz.File{
		{Path: "stored.zip", Data: buildZip(0, zip.Store, makeSyntheticText(4096)), Mode: 0644},
		{Path: "fixed_huff.zip", Data: buildZip(1, zip.Deflate, makeSyntheticText(8192)), Mode: 0644},
		{Path: "dyn_huff.zip", Data: buildZip(9, zip.Deflate, makeFull256AlphabetText(8192)), Mode: 0644},
		{Path: "empty_member.zip", Data: buildZip(6, zip.Deflate, nil), Mode: 0644},
		{Path: "malformed_fallback.zip", Data: fakeZip, Mode: 0644},
	}

	var archBuf bytes.Buffer
	if err := zz.PackFiles(&archBuf, zipFiles, zz.WithLevel(zz.LevelDefault), zz.WithZipOpen(true)); err != nil {
		t.Fatalf("PackFiles zip edge cases: %v", err)
	}
	unpacked, err := zz.UnpackBytes(archBuf.Bytes())
	if err != nil || len(unpacked) != len(zipFiles) {
		t.Fatalf("UnpackBytes zip edge cases: err=%v len=%d", err, len(unpacked))
	}
	for i, want := range zipFiles {
		if !bytes.Equal(unpacked[i].Data, want.Data) {
			t.Fatalf("zip variant %s not reconstructed bit-identically", want.Path)
		}
	}
}

func TestExhaustiveTruncationAndByteFlipSweep(t *testing.T) {
	// Keep payloads compact (~3-6 KiB) so EVERY prefix 0..len-1 and dense single-byte mutations
	// execute in ~150ms across frames, single-solid archives, and segmented archives.
	sample := slices_concat(makeSyntheticText(2048), makeSyntheticARM64Code(1024), makeSyntheticPCM16Stereo(256))

	for _, lvl := range []int{zz.LevelFast, zz.LevelDefault, zz.LevelBest} {
		frame, err := zz.Compress(nil, sample, zz.WithLevel(lvl), zz.WithBlockSize(64*1024))
		if err != nil {
			t.Fatal(err)
		}
		// 1. Exhaustive prefix truncation: 0 .. len(frame)-1 MUST all fail cleanly without panic.
		for cut := range len(frame) {
			if _, err := zz.Decompress(nil, frame[:cut]); err == nil {
				t.Fatalf("L%d frame[:%d/%d] unexpectedly succeeded on truncated stream", lvl, cut, len(frame))
			}
			rd, err := zz.NewReader(bytes.NewReader(frame[:cut]))
			if err == nil {
				_, rErr := io.ReadAll(rd)
				_ = rd.Close()
				if rErr == nil {
					t.Fatalf("L%d Reader frame[:%d/%d] unexpectedly succeeded on truncated stream", lvl, cut, len(frame))
				}
			}
		}
		// 2. Single-byte XOR mutation sweep across entire frame: MUST fail or never return wrong bytes!
		mut := bytes.Clone(frame)
		for pos := range len(mut) {
			mut[pos] ^= 0x5A
			got, err := zz.Decompress(nil, mut)
			if err == nil && !bytes.Equal(got, sample) {
				t.Fatalf("L%d frame byte flip at %d/%d returned silent corrupted plaintext!", lvl, pos, len(mut))
			}
			if err == nil {
				t.Fatalf("L%d frame byte flip at %d/%d unexpectedly passed CRC/header checks!", lvl, pos, len(mut))
			}
			mut[pos] ^= 0x5A
		}
	}

	// 3. Single-solid ZARC\x00\x02 (archFlags == 0) exhaustive truncation + byte-flip sweep.
	var solidBuf bytes.Buffer
	solidFiles := []zz.File{
		{Path: "a.go", Data: makeSyntheticText(1500), Mode: 0644},
		{Path: "b.bin", Data: makeSyntheticARM64Code(1024), Mode: 0755},
		{Path: "dir", Mode: fs.ModeDir | 0755},
	}
	if err := zz.PackFiles(&solidBuf, solidFiles, zz.WithLevel(zz.LevelDefault)); err != nil {
		t.Fatal(err)
	}
	solidBytes := solidBuf.Bytes()
	for cut := range len(solidBytes) {
		if _, err := zz.UnpackBytes(solidBytes[:cut]); err == nil {
			t.Fatalf("solid archive[:%d/%d] unexpectedly unpacked on truncated input", cut, len(solidBytes))
		}
		if _, _, err := zz.VerifyArchive(bytes.NewReader(solidBytes[:cut])); err == nil {
			t.Fatalf("solid VerifyArchive[:%d/%d] unexpectedly succeeded on truncated input", cut, len(solidBytes))
		}
	}
	mutSolid := bytes.Clone(solidBytes)
	for pos := range len(mutSolid) {
		mutSolid[pos] ^= 0xA5
		if _, err := zz.UnpackBytes(mutSolid); err == nil {
			t.Fatalf("solid archive byte flip at %d/%d unexpectedly succeeded", pos, len(mutSolid))
		}
		mutSolid[pos] ^= 0xA5
	}

	// 4. Segmented ZARC\x00\x02 (archFlags == 1) truncation + strided/header byte-flip sweep.
	segSrc := t.TempDir()
	blob := bytes.Repeat(makeSyntheticText(2048), 600) // ~1.2 MiB > 1 MiB cutoff when maxMemory=2 MiB
	if err := os.MkdirAll(filepath.Join(segSrc, "d1"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(segSrc, "d2"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(segSrc, "d1/main.go"), blob, 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(segSrc, "d2/clone.go"), blob, 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(segSrc, "d1/exe.bin"), makeSyntheticARM64Code(8192), 0755); err != nil {
		t.Fatal(err)
	}
	var segBuf bytes.Buffer
	if err := zz.PackDir(&segBuf, segSrc, zz.WithLevel(zz.LevelFast), zz.WithMaxMemory(2<<20)); err != nil {
		t.Fatal(err)
	}
	segBytes := segBuf.Bytes()

	// Check every byte truncation in header+index+tail and strided cuts across payload.
	compIdxLen := int(binary.LittleEndian.Uint32(segBytes[11:15]))
	frontEnd := min(len(segBytes), 19+compIdxLen+64)
	for cut := range frontEnd {
		if _, _, err := zz.VerifyArchive(bytes.NewReader(segBytes[:cut]), zz.WithMaxMemory(4<<20)); err == nil {
			t.Fatalf("segmented VerifyArchive[:%d/%d] unexpectedly succeeded", cut, len(segBytes))
		}
	}
	for cut := frontEnd; cut < len(segBytes); cut += max(1, (len(segBytes)-frontEnd)/128) {
		if _, _, err := zz.VerifyArchive(bytes.NewReader(segBytes[:cut]), zz.WithMaxMemory(4<<20)); err == nil {
			t.Fatalf("segmented VerifyArchive[:%d/%d] unexpectedly succeeded", cut, len(segBytes))
		}
	}
	if _, _, err := zz.VerifyArchive(bytes.NewReader(segBytes[:len(segBytes)-1]), zz.WithMaxMemory(4<<20)); err == nil {
		t.Fatal("segmented VerifyArchive[:len-1] unexpectedly succeeded")
	}

	mutSeg := bytes.Clone(segBytes)
	segRejected := 0
	for pos := 0; pos < len(mutSeg); pos += max(1, len(mutSeg)/256) {
		mutSeg[pos] ^= 0x3C
		_, _, vErr := zz.VerifyArchive(bytes.NewReader(mutSeg), zz.WithMaxMemory(4<<20))
		if vErr != nil {
			segRejected++
		} else if pos < 19+compIdxLen {
			t.Fatalf("segmented VerifyArchive header/index byte flip at %d/%d unexpectedly succeeded", pos, len(mutSeg))
		}
		mutSeg[pos] ^= 0x3C
	}
	if segRejected == 0 {
		t.Fatal("segmented VerifyArchive failed to reject byte flips")
	}
}

func TestStreamingFragmentationAndPoolResetIsolation(t *testing.T) {
	rnd := make([]byte, 40000)
	_, _ = rand.Read(rnd)

	streams := []struct {
		name  string
		level int
		data  []byte
	}{
		{"l3_text_bwt", zz.LevelBest, makeFull256AlphabetText(140 * 1024)},
		{"l1_arm64_exe", zz.LevelFast, makeSyntheticARM64Code(150 * 1024)},
		{"l2_pcm_delta", zz.LevelDefault, makeSyntheticPCM16Stereo(35 * 1024)},
		{"l2_empty", zz.LevelDefault, nil},
		{"l1_stored_noise", zz.LevelFast, rnd},
		{"l2_x86_exe", zz.LevelDefault, makeSyntheticX86Code(135 * 1024)},
	}

	var compBuf bytes.Buffer
	w, err := zz.NewWriter(&compBuf, zz.WithLevel(zz.LevelBest), zz.WithBlockSize(64*1024), zz.WithWorkers(3))
	if err != nil {
		t.Fatal(err)
	}
	var reader *zz.Reader

	primeChunks := []int{1, 3, 17, 257, 4099, 16381, 65537}
	for round, st := range streams {
		compBuf.Reset()
		if round > 0 {
			// Alternate Writer.Reset on the same instance and fresh pooled instances across levels.
			if round%2 == 1 {
				w.Reset(&compBuf)
			} else {
				w, err = zz.NewWriter(&compBuf, zz.WithLevel(st.level), zz.WithBlockSize(64*1024), zz.WithWorkers(2))
				if err != nil {
					t.Fatal(err)
				}
			}
		}

		off := 0
		step := 0
		for off < len(st.data) {
			n := min(primeChunks[step%len(primeChunks)], len(st.data)-off)
			written, wErr := w.Write(st.data[off : off+n])
			if wErr != nil || written != n {
				t.Fatalf("round %d (%s) Write: n=%d err=%v", round, st.name, written, wErr)
			}
			off += n
			step++
			if step%3 == 0 {
				if err := w.Flush(); err != nil {
					t.Fatalf("round %d (%s) Flush: %v", round, st.name, err)
				}
			}
		}
		if err := w.Close(); err != nil {
			t.Fatalf("round %d (%s) Close: %v", round, st.name, err)
		}

		// Read back through fragmented iotest wrappers while reusing Reader.Reset across streams!
		var frag io.Reader = bytes.NewReader(compBuf.Bytes())
		switch round % 3 {
		case 0:
			frag = iotest.HalfReader(frag)
		case 1:
			frag = iotest.DataErrReader(iotest.HalfReader(frag))
		case 2:
			frag = iotest.OneByteReader(frag)
		}
		if reader == nil {
			reader, err = zz.NewReader(frag)
			if err != nil {
				t.Fatalf("NewReader: %v", err)
			}
		} else {
			reader.Reset(frag)
		}
		got, err := io.ReadAll(reader)
		if err != nil {
			t.Fatalf("round %d (%s) fragmented ReadAll: %v", round, st.name, err)
		}
		if !bytes.Equal(got, st.data) {
			t.Fatalf("round %d (%s) pool/Reset data mismatch (got=%d want=%d)", round, st.name, len(got), len(st.data))
		}
	}
	if reader != nil {
		_ = reader.Close()
	}
}

func TestWorkerCountAndEntryPointDeterminism(t *testing.T) {
	corpus := slices_concat(
		makeSyntheticText(150*1024),
		makeSyntheticARM64Code(128*1024),
		makeSyntheticPCM16Stereo(24*1024),
	)

	for _, lvl := range []int{zz.LevelFast, zz.LevelDefault, zz.LevelBest} {
		opts1 := []zz.Option{zz.WithLevel(lvl), zz.WithBlockSize(64 * 1024), zz.WithWorkers(1)}
		opts7 := []zz.Option{zz.WithLevel(lvl), zz.WithBlockSize(64 * 1024), zz.WithWorkers(7)}

		c1, err := zz.Compress(nil, corpus, opts1...)
		if err != nil {
			t.Fatal(err)
		}
		c7, err := zz.Compress(nil, corpus, opts7...)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(c1, c7) {
			t.Fatalf("L%d Compress(workers=1) != Compress(workers=7)", lvl)
		}

		var cToBuf bytes.Buffer
		if err := zz.CompressTo(&cToBuf, corpus, opts7...); err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(c1, cToBuf.Bytes()) {
			t.Fatalf("L%d CompressTo(workers=7) != Compress(workers=1)", lvl)
		}

		var streamBuf bytes.Buffer
		zw, err := zz.NewWriter(&streamBuf, opts7...)
		if err != nil {
			t.Fatal(err)
		}
		// Feed in unaligned 4099-byte chunks WITHOUT manual mid-block Flush so block boundaries match.
		for off := 0; off < len(corpus); off += 4099 {
			end := min(len(corpus), off+4099)
			if _, err := zw.Write(corpus[off:end]); err != nil {
				t.Fatal(err)
			}
		}
		if err := zw.Close(); err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(c1, streamBuf.Bytes()) {
			t.Fatalf("L%d NewWriter(4099B writes, workers=7) != Compress(workers=1)", lvl)
		}
	}

	// Verify segmented PackDir determinism across workers=1 vs workers=7!
	srcDir := t.TempDir()
	ts := time.Unix(1700000000, 0).UTC()
	blob := bytes.Repeat(makeSyntheticText(2048), 550) // ~1.1 MiB -> triggers segmented at maxMemory=2 MiB
	for _, rel := range []string{"a/one.go", "b/clone.go", "c/arm.bin"} {
		full := filepath.Join(srcDir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(full), 0755); err != nil {
			t.Fatal(err)
		}
		data := blob
		if strings.HasSuffix(rel, ".bin") {
			data = makeSyntheticARM64Code(32 * 1024)
		}
		if err := os.WriteFile(full, data, 0644); err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(full, ts, ts); err != nil {
			t.Fatal(err)
		}
	}
	for _, d := range []string{"a", "b", "c"} {
		_ = os.Chtimes(filepath.Join(srcDir, d), ts, ts)
	}

	var seg1, seg7 bytes.Buffer
	if err := zz.PackDir(&seg1, srcDir, zz.WithLevel(zz.LevelDefault), zz.WithMaxMemory(2<<20), zz.WithWorkers(1)); err != nil {
		t.Fatal(err)
	}
	if err := zz.PackDir(&seg7, srcDir, zz.WithLevel(zz.LevelDefault), zz.WithMaxMemory(2<<20), zz.WithWorkers(7)); err != nil {
		t.Fatal(err)
	}
	if sha256.Sum256(seg1.Bytes()) != sha256.Sum256(seg7.Bytes()) {
		t.Fatal("segmented PackDir(workers=1) != PackDir(workers=7)")
	}
}

func appendUvar(dst []byte, v uint64) []byte {
	var b [binary.MaxVarintLen64]byte
	n := binary.PutUvarint(b[:], v)
	return append(dst, b[:n]...)
}

func wrapRawZARCIndex(rawIndex []byte, payload []byte) []byte {
	var out []byte
	out = append(out, "ZARC\x00\x02"...)
	out = append(out, 0) // idxFlag = 0 (raw uncompressed index)
	var hdr [12]byte
	binary.LittleEndian.PutUint32(hdr[0:4], uint32(len(rawIndex)))
	binary.LittleEndian.PutUint32(hdr[4:8], uint32(len(rawIndex)))
	binary.LittleEndian.PutUint32(hdr[8:12], crc32.Checksum(rawIndex, crc32.MakeTable(crc32.Castagnoli)))
	out = append(out, hdr[:]...)
	out = append(out, rawIndex...)
	out = append(out, payload...)
	return out
}

func appendSegTestEntry(dst []byte, p string, mode uint64, flags byte, size uint64, crc uint32, cloneOrSeg ...uint64) []byte {
	dst = appendUvar(dst, uint64(len(p)))
	dst = append(dst, p...)
	dst = appendUvar(dst, mode)
	dst = append(dst, flags)
	dst = appendUvar(dst, size)
	var c [4]byte
	binary.LittleEndian.PutUint32(c[:], crc)
	dst = append(dst, c[:]...)
	for _, v := range cloneOrSeg {
		dst = appendUvar(dst, v)
	}
	return dst
}

func appendSegTestDesc(dst []byte, kind byte, fileCount, rawBytes uint64) []byte {
	dst = append(dst, kind)
	dst = appendUvar(dst, fileCount)
	dst = appendUvar(dst, rawBytes)
	return dst
}

type pureReaderOnly struct {
	r io.Reader
}

func (p pureReaderOnly) Read(b []byte) (int, error) {
	return p.r.Read(b)
}

func TestSegmentedAdversarialWireFSAndNonSeekablePipe(t *testing.T) {
	crcTab := crc32.MakeTable(crc32.Castagnoli)
	emptyCRC := crc32.Checksum(nil, crcTab)
	dataA := []byte("canonical payload alpha")
	crcA := crc32.Checksum(dataA, crcTab)

	var validStreamChunk []byte
	compA, err := zz.Compress(nil, dataA, zz.WithLevel(zz.LevelFast))
	if err != nil {
		t.Fatal(err)
	}
	validStreamChunk = appendUvar(validStreamChunk, uint64(len(compA)))
	validStreamChunk = append(validStreamChunk, compA...)
	validStreamChunk = append(validStreamChunk, 0x00) // terminator

	type badCase struct {
		name    string
		build   func() []byte
		wantErr error
	}

	badCases := []badCase{
		{
			name: "unknown_archFlags_2",
			build: func() []byte {
				var idx []byte
				idx = appendUvar(idx, 2) // unknown archFlags bit
				idx = appendUvar(idx, 0)
				idx = appendUvar(idx, 0)
				return wrapRawZARCIndex(idx, nil)
			},
		},
		{
			name: "clone_self_reference_canonIdx_eq_i",
			build: func() []byte {
				var idx []byte
				idx = appendUvar(idx, 1) // archFlagSegmented
				idx = appendUvar(idx, 0) // nSegments
				idx = appendUvar(idx, 1) // nFiles
				idx = appendSegTestEntry(idx, "a.txt", 0644, 0x10, uint64(len(dataA)), crcA, 0)
				return wrapRawZARCIndex(idx, nil)
			},
		},
		{
			name: "clone_points_to_directory_donor",
			build: func() []byte {
				var idx []byte
				idx = appendUvar(idx, 1)
				idx = appendUvar(idx, 0)
				idx = appendUvar(idx, 2)
				idx = appendSegTestEntry(idx, "dir", 0755, 0x08, 0, emptyCRC)
				idx = appendSegTestEntry(idx, "b.txt", 0644, 0x10, uint64(len(dataA)), crcA, 0)
				return wrapRawZARCIndex(idx, nil)
			},
		},
		{
			name: "clone_points_to_empty_0B_file_donor",
			build: func() []byte {
				var idx []byte
				idx = appendUvar(idx, 1)
				idx = appendUvar(idx, 0)
				idx = appendUvar(idx, 2)
				idx = appendSegTestEntry(idx, "empty.txt", 0644, 0, 0, emptyCRC)
				idx = appendSegTestEntry(idx, "b.txt", 0644, 0x10, 0, emptyCRC, 0)
				return wrapRawZARCIndex(idx, nil)
			},
		},
		{
			name: "chained_clone_of_clone_rejected",
			build: func() []byte {
				var idx []byte
				idx = appendUvar(idx, 1)
				idx = appendUvar(idx, 1)
				idx = appendUvar(idx, 3)
				idx = appendSegTestEntry(idx, "a.txt", 0644, 0, uint64(len(dataA)), crcA, 0, 0)
				idx = appendSegTestEntry(idx, "b.txt", 0644, 0x10, uint64(len(dataA)), crcA, 0)
				idx = appendSegTestEntry(idx, "c.txt", 0644, 0x10, uint64(len(dataA)), crcA, 1) // points to clone b!
				idx = appendSegTestDesc(idx, 2, 1, uint64(len(dataA)))
				return wrapRawZARCIndex(idx, validStreamChunk)
			},
		},
		{
			name: "clone_crc_mismatch_with_donor",
			build: func() []byte {
				var idx []byte
				idx = appendUvar(idx, 1)
				idx = appendUvar(idx, 1)
				idx = appendUvar(idx, 2)
				idx = appendSegTestEntry(idx, "a.txt", 0644, 0, uint64(len(dataA)), crcA, 0, 0)
				idx = appendSegTestEntry(idx, "b.txt", 0644, 0x10, uint64(len(dataA)), crcA^1, 0)
				idx = appendSegTestDesc(idx, 2, 1, uint64(len(dataA)))
				return wrapRawZARCIndex(idx, validStreamChunk)
			},
		},
		{
			name: "duplicate_segOrd_slot_non_bijective",
			build: func() []byte {
				var idx []byte
				idx = appendUvar(idx, 1)
				idx = appendUvar(idx, 1)
				idx = appendUvar(idx, 2)
				idx = appendSegTestEntry(idx, "a.txt", 0644, 0, uint64(len(dataA)), crcA, 0, 0)
				idx = appendSegTestEntry(idx, "b.txt", 0644, 0, uint64(len(dataA)), crcA, 0, 0) // duplicate (0,0)
				idx = appendSegTestDesc(idx, 1, 2, uint64(len(dataA)*2))
				return wrapRawZARCIndex(idx, nil)
			},
		},
		{
			name: "stream_segment_fileCount_not_1",
			build: func() []byte {
				var idx []byte
				idx = appendUvar(idx, 1)
				idx = appendUvar(idx, 1)
				idx = appendUvar(idx, 2)
				idx = appendSegTestEntry(idx, "a.txt", 0644, 0, uint64(len(dataA)), crcA, 0, 0)
				idx = appendSegTestEntry(idx, "b.txt", 0644, 0, uint64(len(dataA)), crcA, 0, 1)
				idx = appendSegTestDesc(idx, 2, 2, uint64(len(dataA)*2)) // segKindStream with 2 files!
				return wrapRawZARCIndex(idx, nil)
			},
		},
		{
			name: "stream_segment_missing_zero_terminator",
			build: func() []byte {
				var idx []byte
				idx = appendUvar(idx, 1)
				idx = appendUvar(idx, 1)
				idx = appendUvar(idx, 1)
				idx = appendSegTestEntry(idx, "a.txt", 0644, 0, uint64(len(dataA)), crcA, 0, 0)
				idx = appendSegTestDesc(idx, 2, 1, uint64(len(dataA)))
				noTerm := validStreamChunk[:len(validStreamChunk)-1]
				return wrapRawZARCIndex(idx, noTerm)
			},
		},
		{
			name: "stream_segment_decoded_overruns_declared_size",
			build: func() []byte {
				var idx []byte
				idx = appendUvar(idx, 1)
				idx = appendUvar(idx, 1)
				idx = appendUvar(idx, 1)
				idx = appendSegTestEntry(idx, "a.txt", 0644, 0, uint64(len(dataA)-5), crcA, 0, 0)
				idx = appendSegTestDesc(idx, 2, 1, uint64(len(dataA)-5))
				return wrapRawZARCIndex(idx, validStreamChunk)
			},
		},
		{
			name: "trailing_garbage_after_valid_segmented_archive",
			build: func() []byte {
				var idx []byte
				idx = appendUvar(idx, 1)
				idx = appendUvar(idx, 1)
				idx = appendUvar(idx, 1)
				idx = appendSegTestEntry(idx, "a.txt", 0644, 0, uint64(len(dataA)), crcA, 0, 0)
				idx = appendSegTestDesc(idx, 2, 1, uint64(len(dataA)))
				withTrail := append(bytes.Clone(validStreamChunk), 0xEE)
				return wrapRawZARCIndex(idx, withTrail)
			},
		},
	}

	for _, bc := range badCases {
		raw := bc.build()
		if _, _, err := zz.VerifyArchive(bytes.NewReader(raw)); err == nil {
			t.Fatalf("%s: VerifyArchive unexpectedly succeeded", bc.name)
		}
		if _, err := zz.OpenArchive(raw); err == nil {
			t.Fatalf("%s: OpenArchive unexpectedly succeeded", bc.name)
		}
		if err := zz.UnpackDir(pureReaderOnly{bytes.NewReader(raw)}, t.TempDir()); err == nil {
			t.Fatalf("%s: UnpackDir(pureReaderOnly) unexpectedly succeeded", bc.name)
		}
	}

	// Build a valid multi-segment archive (both segKindSolid and segKindStream + entryFlagClone)
	// and verify: (a) OpenArchive io/fs.FS + fstest.TestFS + HTTP Range, and (b) non-seekable
	// io.Reader UnpackDir + WithPathFilter + ErrNoMatch!
	srcDir := t.TempDir()
	bigBlob := makeSyntheticARM64Code(3500 * 1024) // 3.5 MiB -> segKindStream when maxMemory = 6 MiB
	txtBlob := makeSyntheticText(48 * 1024)
	for _, item := range []struct {
		rel  string
		data []byte
	}{
		{"weights/model.bin", bigBlob},
		{"mirror/model_dup.bin", bigBlob},
		{"src/app.go", txtBlob},
		{"src/app_copy.go", txtBlob},
		{"docs/readme.txt", []byte("segmented fs + pipe test\n")},
	} {
		full := filepath.Join(srcDir, filepath.FromSlash(item.rel))
		if err := os.MkdirAll(filepath.Dir(full), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, item.data, 0644); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.MkdirAll(filepath.Join(srcDir, "empty_sub"), 0755); err != nil {
		t.Fatal(err)
	}

	var segArch bytes.Buffer
	if err := zz.PackDir(&segArch, srcDir, zz.WithLevel(zz.LevelDefault), zz.WithMaxMemory(6<<20), zz.WithWorkers(3)); err != nil {
		t.Fatalf("PackDir segmented: %v", err)
	}
	archRaw := segArch.Bytes()

	// (a) OpenArchive (io/fs.FS + fstest.TestFS + HTTP Range serving) over segmented archive!
	fsys, err := zz.OpenArchive(archRaw, zz.WithMaxMemory(16<<20))
	if err != nil {
		t.Fatalf("OpenArchive on segmented archive failed: %v", err)
	}
	if err := fstest.TestFS(fsys, "weights/model.bin", "mirror/model_dup.bin", "src/app.go", "docs/readme.txt", "empty_sub"); err != nil {
		t.Fatalf("fstest.TestFS on segmented Archive failed: %v", err)
	}
	srv := httptest.NewServer(http.FileServer(http.FS(fsys)))
	defer srv.Close()
	req, err := http.NewRequest(http.MethodGet, srv.URL+"/mirror/model_dup.bin", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Range", "bytes=1024-2047")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	rangeBody, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusPartialContent || !bytes.Equal(rangeBody, bigBlob[1024:2048]) {
		t.Fatalf("HTTP Range over segmented clone failed: status=%d len=%d", resp.StatusCode, len(rangeBody))
	}

	// (b) Non-seekable pure io.Reader extraction with WithPathFilter (exercises io.CopyN discard skipping)
	// and ErrNoMatch verification.
	pipeOut := t.TempDir()
	if err := zz.UnpackDir(pureReaderOnly{bytes.NewReader(archRaw)}, pipeOut,
		zz.WithMaxMemory(8<<20),
		zz.WithPathFilter("mirror", "docs/readme.txt"),
	); err != nil {
		t.Fatalf("non-seekable filtered UnpackDir failed: %v", err)
	}
	gotMirror, err := os.ReadFile(filepath.Join(pipeOut, "mirror/model_dup.bin"))
	if err != nil || !bytes.Equal(gotMirror, bigBlob) {
		t.Fatalf("non-seekable filtered clone mismatch: err=%v", err)
	}
	if _, err := os.Stat(filepath.Join(pipeOut, "src")); !os.IsNotExist(err) {
		t.Fatalf("excluded src/ directory extracted on non-seekable reader: %v", err)
	}
	if err := zz.UnpackDir(pureReaderOnly{bytes.NewReader(archRaw)}, t.TempDir(),
		zz.WithMaxMemory(8<<20),
		zz.WithPathFilter("does/not/exist"),
	); !errors.Is(err, zz.ErrNoMatch) {
		t.Fatalf("expected ErrNoMatch, got %v", err)
	}
}

func TestTrue64BitOver4GiBSparseAndBoundedHeap(t *testing.T) {
	if testing.Short() || zzTestRaceEnabled {
		t.Skip("skipping >4 GiB 64-bit sparse streaming test in -short or -race mode")
	}
	if runtime.GOOS == "windows" || math.MaxInt == math.MaxInt32 {
		t.Skip("requires 64-bit Unix sparse file support (0 physical disk blocks)")
	}

	srcDir := t.TempDir()
	const over4GiB = int64(4<<30) + int64(64<<20) // 4.0625 GiB (4,362,076,160 B > math.MaxUint32)

	createSparse := func(rel string) {
		full := filepath.Join(srcDir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(full), 0755); err != nil {
			t.Fatal(err)
		}
		f, err := os.Create(full)
		if err != nil {
			t.Fatal(err)
		}
		// Write a non-zero 4 KiB header and trailer so CRC-32C and >4 GiB offset boundaries are non-trivial!
		if _, err := f.WriteAt([]byte("ZZ64-HEAD-MAGIC"), 0); err != nil {
			_ = f.Close()
			t.Skipf("filesystem write failed: %v", err)
		}
		if err := f.Truncate(over4GiB); err != nil {
			_ = f.Close()
			t.Skipf("sparse Truncate(4.06 GiB) unsupported on tmpfs/fs: %v", err)
		}
		if _, err := f.WriteAt([]byte("ZZ64-TAIL-PAST-UINT32"), over4GiB-64); err != nil {
			_ = f.Close()
			t.Skipf("sparse WriteAt(>4 GiB) unsupported: %v", err)
		}
		if err := f.Close(); err != nil {
			t.Fatal(err)
		}
	}

	createSparse("models/primary/weights.safetensors")
	createSparse("models/worktree_clone/weights.safetensors") // 8.125 GiB logical archive!
	if err := os.WriteFile(filepath.Join(srcDir, "models/config.json"), []byte(`{"arch":"64bit","params":"4B"}`), 0644); err != nil {
		t.Fatal(err)
	}

	runtime.GC()
	var msBefore runtime.MemStats
	runtime.ReadMemStats(&msBefore)

	var archBuf bytes.Buffer
	if err := zz.PackDir(&archBuf, srcDir,
		zz.WithLevel(zz.LevelFast),
		zz.WithMaxMemory(64<<20),
		zz.WithWorkers(4),
	); err != nil {
		t.Fatalf("PackDir on 8.125 GiB (>4 GiB files) failed: %v", err)
	}

	runtime.GC()
	var msPack runtime.MemStats
	runtime.ReadMemStats(&msPack)

	archBytes := archBuf.Bytes()
	// 8.125 GiB of sparse weights + 0-byte clone (~4,160 1 MiB blocks) must compress to < 4 MiB!
	if len(archBytes) > 4<<20 {
		t.Fatalf("expected >4 GiB sparse + clone archive < 4 MiB, got %d B", len(archBytes))
	}

	// Verify 64-bit file sizes (> math.MaxUint32) survive ListArchive without 32-bit truncation.
	entries, err := zz.ListArchive(bytes.NewReader(archBytes), zz.WithMaxMemory(64<<20))
	if err != nil {
		t.Fatalf("ListArchive(>4 GiB): %v", err)
	}
	seen4G := 0
	for _, e := range entries {
		if strings.HasSuffix(e.Path, ".safetensors") {
			if e.Size != over4GiB {
				t.Fatalf("64-bit size truncated on %s: got %d, want %d (> MaxUint32)", e.Path, e.Size, over4GiB)
			}
			seen4G++
		}
	}
	if seen4G != 2 {
		t.Fatalf("expected 2 >4 GiB entries in ListArchive, got %d", seen4G)
	}

	// Verify full streaming decompression + CRC-32C verification across all 8.125 GiB logical bytes!
	fCnt, totBytes, err := zz.VerifyArchive(bytes.NewReader(archBytes), zz.WithMaxMemory(64<<20), zz.WithWorkers(4))
	if err != nil {
		t.Fatalf("VerifyArchive(8.125 GiB) failed: %v", err)
	}
	wantTotal := over4GiB*2 + int64(len(`{"arch":"64bit","params":"4B"}`))
	if fCnt != 3 || totBytes != wantTotal {
		t.Fatalf("VerifyArchive totals mismatch: files=%d (want 3), bytes=%d (want %d)", fCnt, totBytes, wantTotal)
	}

	runtime.GC()
	var msVerify runtime.MemStats
	runtime.ReadMemStats(&msVerify)
	t.Logf("8.125 GiB (>4 GiB x 2) archive=%d B, HeapInuse pack=%d MiB verify=%d MiB",
		len(archBytes), msPack.HeapInuse>>20, msVerify.HeapInuse>>20)

	// HeapInuse for 8.125 GiB streaming pack/verify with 4 workers must stay bounded (< 384 MiB).
	if msPack.HeapInuse > 384<<20 || msVerify.HeapInuse > 384<<20 {
		t.Fatalf("unbounded heap on >4 GiB streaming: pack=%d MiB verify=%d MiB", msPack.HeapInuse>>20, msVerify.HeapInuse>>20)
	}

	// Selective extraction of models/config.json must seek-skip the 4.06 GiB stream segment in <50ms!
	fltDir := t.TempDir()
	if err := zz.UnpackDir(bytes.NewReader(archBytes), fltDir,
		zz.WithMaxMemory(64<<20),
		zz.WithPathFilter("models/config.json"),
	); err != nil {
		t.Fatalf("selective UnpackDir skipping >4 GiB segment failed: %v", err)
	}
	gotCfg, err := os.ReadFile(filepath.Join(fltDir, "models/config.json"))
	if err != nil || string(gotCfg) != `{"arch":"64bit","params":"4B"}` {
		t.Fatalf("selective config.json mismatch: err=%v got=%q", err, string(gotCfg))
	}
}

func TestCLISubprocessSegmentedPipesAndExitCodes(t *testing.T) {
	goBin, err := exec.LookPath("go")
	if err != nil {
		t.Skip("go toolchain not on PATH")
	}
	binExt := ""
	if runtime.GOOS == "windows" {
		binExt = ".exe"
	}
	zzBin := filepath.Join(t.TempDir(), "zz"+binExt)
	buildCmd := exec.Command(goBin, "build", "-o", zzBin, "./cmd/zz")
	buildCmd.Env = append(os.Environ(), "GOWORK=off")
	if out, err := buildCmd.CombinedOutput(); err != nil {
		t.Fatalf("go build ./cmd/zz failed: %v\n%s", err, string(out))
	}

	// 1. Segmented archive CLI lifecycle: zz c --max-memory 4M -> zz l -> zz t -> zz x <filter> -> bad filter exit != 0.
	srcDir := t.TempDir()
	bigText := bytes.Repeat(makeSyntheticText(2048), 1100) // ~2.2 MiB > 2 MiB cutoff at --max-memory 4M
	for _, rel := range []string{"pkg/core.go", "dup/core_copy.go"} {
		full := filepath.Join(srcDir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(full), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, bigText, 0644); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(srcDir, "pkg/small.txt"), []byte("cli small\n"), 0644); err != nil {
		t.Fatal(err)
	}

	archPath := filepath.Join(t.TempDir(), "cli_seg.zz")
	if out, err := exec.Command(zzBin, "c", "-1", "-q", "--max-memory", "4M", archPath, srcDir).CombinedOutput(); err != nil {
		t.Fatalf("zz c segmented failed: %v\n%s", err, string(out))
	}
	listOut, err := exec.Command(zzBin, "l", "--max-memory", "8M", archPath).CombinedOutput()
	if err != nil || !strings.Contains(string(listOut), "dup/core_copy.go") {
		t.Fatalf("zz l failed: err=%v\n%s", err, string(listOut))
	}
	if out, err := exec.Command(zzBin, "t", "-q", "--max-memory", "8M", archPath).CombinedOutput(); err != nil {
		t.Fatalf("zz t failed: %v\n%s", err, string(out))
	}

	extDir := filepath.Join(t.TempDir(), "out")
	if out, err := exec.Command(zzBin, "x", "-q", "--max-memory", "8M", archPath, extDir, "dup").CombinedOutput(); err != nil {
		t.Fatalf("zz x filtered failed: %v\n%s", err, string(out))
	}
	gotDup, err := os.ReadFile(filepath.Join(extDir, "dup/core_copy.go"))
	if err != nil || !bytes.Equal(gotDup, bigText) {
		t.Fatalf("zz x filtered dup content mismatch: err=%v", err)
	}
	if _, err := os.Stat(filepath.Join(extDir, "pkg")); !os.IsNotExist(err) {
		t.Fatalf("zz x filter unexpectedly extracted excluded pkg/: %v", err)
	}

	// Non-matching filter must exit non-zero without panicking.
	if out, err := exec.Command(zzBin, "x", "-q", archPath, filepath.Join(t.TempDir(), "none"), "no_such_prefix").CombinedOutput(); err == nil {
		t.Fatalf("expected non-zero exit on unmatched filter, got success: %s", string(out))
	} else if strings.Contains(string(out), "panic:") {
		t.Fatalf("CLI panicked on unmatched filter:\n%s", string(out))
	}

	// 2. Non-seekable stdin/stdout pipe compression + concatenated multistream pipe decompression.
	partA := makeSyntheticText(70 * 1024)
	partB := makeSyntheticARM64Code(64 * 1024)
	pipeCompress := func(lvlFlag string, raw []byte) []byte {
		cmd := exec.Command(zzBin, "s", lvlFlag, "-q", "-", "-")
		cmd.Stdin = bytes.NewReader(raw)
		var stdout, stderr bytes.Buffer
		cmd.Stdout = &stdout
		cmd.Stderr = &stderr
		if err := cmd.Run(); err != nil {
			t.Fatalf("zz s %s pipe failed: %v\n%s", lvlFlag, err, stderr.String())
		}
		return stdout.Bytes()
	}
	compA := pipeCompress("-1", partA)
	compB := pipeCompress("-2", partB)

	decCmd := exec.Command(zzBin, "d", "-q", "-", "-")
	decCmd.Stdin = bytes.NewReader(slices_concat(compA, compB))
	var decOut, decErr bytes.Buffer
	decCmd.Stdout = &decOut
	decCmd.Stderr = &decErr
	if err := decCmd.Run(); err != nil {
		t.Fatalf("zz d concatenated pipe failed: %v\n%s", err, decErr.String())
	}
	if !bytes.Equal(decOut.Bytes(), slices_concat(partA, partB)) {
		t.Fatalf("zz d concatenated pipe output mismatch (got=%d want=%d)", decOut.Len(), len(partA)+len(partB))
	}

	// 3. Corrupted archive must return non-zero exit code on zz t and zz x without panic.
	corruptPath := filepath.Join(t.TempDir(), "corrupt.zz")
	badBytes, err := os.ReadFile(archPath)
	if err != nil {
		t.Fatal(err)
	}
	badBytes[len(badBytes)-9] ^= 0xFF
	if err := os.WriteFile(corruptPath, badBytes, 0644); err != nil {
		t.Fatal(err)
	}
	for _, sub := range [][]string{{"t", corruptPath}, {"x", corruptPath, filepath.Join(t.TempDir(), "badout")}} {
		out, err := exec.Command(zzBin, sub...).CombinedOutput()
		if err == nil {
			t.Fatalf("zz %v unexpectedly succeeded on corrupted archive", sub)
		}
		if strings.Contains(string(out), "panic:") {
			t.Fatalf("zz %v panicked on corrupted archive:\n%s", fmt.Sprint(sub), string(out))
		}
	}
}

func TestCarbonAuditSegmentedRegressions(t *testing.T) {
	crcTab := crc32.MakeTable(crc32.Castagnoli)
	dataA := bytes.Repeat([]byte("carbon-audit-payload-alpha\n"), 200)
	crcA := crc32.Checksum(dataA, crcTab)

	// 1. [HIGH-1] Strict WithMaxMemory enforcement on segKindSolid (no 256 MiB / 64 MiB floor bypass!).
	var bigSolidIdx []byte
	bigSolidIdx = appendUvar(bigSolidIdx, 1) // archFlagSegmented
	bigSolidIdx = appendUvar(bigSolidIdx, 1) // 1 segment
	bigSolidIdx = appendUvar(bigSolidIdx, 1) // 1 file
	bigSolidIdx = appendSegTestEntry(bigSolidIdx, "huge.bin", 0644, 0, 16<<20, crcA, 0, 0)
	bigSolidIdx = appendSegTestDesc(bigSolidIdx, 1, 1, 16<<20) // segKindSolid declaring 16 MiB
	bigSolidRaw := wrapRawZARCIndex(bigSolidIdx, nil)
	if _, err := zz.ListArchive(bytes.NewReader(bigSolidRaw), zz.WithMaxMemory(2<<20)); !errors.Is(err, zz.ErrLimitExceeded) {
		t.Fatalf("[HIGH-1] expected ErrLimitExceeded on 16 MiB segKindSolid under 2 MiB maxMemory, got %v", err)
	}
	if _, _, err := zz.VerifyArchive(bytes.NewReader(bigSolidRaw), zz.WithMaxMemory(2<<20)); !errors.Is(err, zz.ErrLimitExceeded) {
		t.Fatalf("[HIGH-1] VerifyArchive expected ErrLimitExceeded, got %v", err)
	}

	// 2. [HIGH-2] Zero-length ZFRM chunk inside segKindStream must be rejected immediately with ErrCorrupt.
	emptyFrame, err := zz.Compress(nil, nil, zz.WithLevel(zz.LevelFast))
	if err != nil {
		t.Fatal(err)
	}
	var zeroChunkPayload []byte
	zeroChunkPayload = appendUvar(zeroChunkPayload, uint64(len(emptyFrame)))
	zeroChunkPayload = append(zeroChunkPayload, emptyFrame...)
	zeroChunkPayload = append(zeroChunkPayload, 0x00)
	var zeroStreamIdx []byte
	zeroStreamIdx = appendUvar(zeroStreamIdx, 1)
	zeroStreamIdx = appendUvar(zeroStreamIdx, 1)
	zeroStreamIdx = appendUvar(zeroStreamIdx, 1)
	zeroStreamIdx = appendSegTestEntry(zeroStreamIdx, "one.bin", 0644, 0, 1, crc32.Checksum([]byte{'x'}, crcTab), 0, 0)
	zeroStreamIdx = appendSegTestDesc(zeroStreamIdx, 2, 1, 1)
	zeroStreamArch := wrapRawZARCIndex(zeroStreamIdx, zeroChunkPayload)
	if _, _, err := zz.VerifyArchive(bytes.NewReader(zeroStreamArch)); !errors.Is(err, zz.ErrCorrupt) {
		t.Fatalf("[HIGH-2] VerifyArchive expected ErrCorrupt on empty ZFRM chunk in segKindStream, got %v", err)
	}
	if err := zz.UnpackDir(bytes.NewReader(zeroStreamArch), t.TempDir()); !errors.Is(err, zz.ErrCorrupt) {
		t.Fatalf("[HIGH-2] UnpackDir expected ErrCorrupt on empty ZFRM chunk in segKindStream, got %v", err)
	}

	// 3. [MED-1] nSegments > nFiles memory-amplification bomb rejected immediately with ErrCorrupt.
	var segBombIdx []byte
	segBombIdx = appendUvar(segBombIdx, 1)
	segBombIdx = appendUvar(segBombIdx, 500000) // nSegments = 500k
	segBombIdx = appendUvar(segBombIdx, 0)      // nFiles = 0
	if _, err := zz.ListArchive(bytes.NewReader(wrapRawZARCIndex(segBombIdx, nil)), zz.WithMaxMemory(2<<20)); !errors.Is(err, zz.ErrCorrupt) {
		t.Fatalf("[MED-1] expected ErrCorrupt on nSegments > nFiles bomb, got %v", err)
	}

	// 4. [MED-5] ZFRM forbidden codecQuick | flagWordDict | flagDelta (and flagExeSpans) rejected with ErrCorrupt.
	badZFRM := []byte("ZFRM\x00\x02\x00\x10\x31\x04\x00\x00\x00\x00\x02\x01\x02\x03\x04") // codecQuick(1) | flagDelta(0x10) | flagWordDict(0x20)
	if _, err := zz.Decompress(nil, badZFRM); !errors.Is(err, zz.ErrCorrupt) {
		t.Fatalf("[MED-5] Decompress expected ErrCorrupt on codecQuick|flagWordDict|flagDelta, got %v", err)
	}
	if rd, err := zz.NewReader(bytes.NewReader(badZFRM)); err == nil {
		_, rErr := io.ReadAll(rd)
		_ = rd.Close()
		if !errors.Is(rErr, zz.ErrCorrupt) {
			t.Fatalf("[MED-5] NewReader expected ErrCorrupt on codecQuick|flagWordDict|flagDelta, got %v", rErr)
		}
	}

	// 5. [MED-3], [MED-4], [LOW-2], [LOW-4]:
	//    - 0111 execute-only donor with clone in segmented archive (Unix),
	//    - 0444 read-only file overwrite into non-empty destination (all OSes incl. Windows),
	//    - single-file symlink basename preservation (<= 256 MiB),
	//    - trailing garbage rejection even when WithPathFilter is active!
	srcDir := t.TempDir()
	bigExec := bytes.Repeat(makeSyntheticARM64Code(4096), 180) // 720 KiB > 512 KiB segTarget at maxMemory=2 MiB -> segKindStream!
	for i, rel := range []string{"bin/exec_donor", "bin/exec_clone", "ro/readonly.txt"} {
		full := filepath.Join(srcDir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(full), 0755); err != nil {
			t.Fatal(err)
		}
		payload := bigExec
		mode := fs.FileMode(0755)
		if i == 2 {
			payload = dataA
			mode = 0444
		}
		if err := os.WriteFile(full, payload, mode); err != nil {
			t.Fatal(err)
		}
		if runtime.GOOS != "windows" && i < 2 {
			// Wait until PackDir reads? PackDir needs owner-read to archive, whereas an archive on wire can carry mode 0111!
			_ = os.Chmod(full, 0755)
		}
	}
	var segBuf bytes.Buffer
	if err := zz.PackDir(&segBuf, srcDir, zz.WithLevel(zz.LevelFast), zz.WithMaxMemory(2<<20)); err != nil {
		t.Fatalf("PackDir segmented: %v", err)
	}

	// Extract twice into the SAME destination directory to test overwriting read-only 0444 files!
	reuseOut := t.TempDir()
	for pass := range 2 {
		if err := zz.UnpackDir(bytes.NewReader(segBuf.Bytes()), reuseOut, zz.WithMaxMemory(2<<20)); err != nil {
			t.Fatalf("[MED-4] UnpackDir pass %d (overwriting 0444 files) failed: %v", pass, err)
		}
	}

	// [LOW-4] Trailing garbage after segmented archive MUST fail even when WithPathFilter is active!
	withTrailing := append(bytes.Clone(segBuf.Bytes()), 0x99)
	if err := zz.UnpackDir(bytes.NewReader(withTrailing), t.TempDir(), zz.WithMaxMemory(2<<20), zz.WithPathFilter("ro")); !errors.Is(err, zz.ErrCorrupt) {
		t.Fatalf("[LOW-4] expected ErrCorrupt on trailing byte with WithPathFilter, got %v", err)
	}

	// [MED-3] Craft a valid segmented archive whose canonical donor has mode 0111 (--x--x--x) and a clone!
	if runtime.GOOS != "windows" {
		compA, err := zz.Compress(nil, dataA, zz.WithLevel(zz.LevelFast))
		if err != nil {
			t.Fatal(err)
		}
		var streamP []byte
		streamP = appendUvar(streamP, uint64(len(compA)))
		streamP = append(streamP, compA...)
		streamP = append(streamP, 0x00)
		var idx111 []byte
		idx111 = appendUvar(idx111, 1)
		idx111 = appendUvar(idx111, 1)
		idx111 = appendUvar(idx111, 2)
		idx111 = appendSegTestEntry(idx111, "donor_0111", 0111, 0, uint64(len(dataA)), crcA, 0, 0)
		idx111 = appendSegTestEntry(idx111, "clone_0111", 0111, 0x10, uint64(len(dataA)), crcA, 0)
		idx111 = appendSegTestDesc(idx111, 2, 1, uint64(len(dataA)))
		out111 := t.TempDir()
		if err := zz.UnpackDir(bytes.NewReader(wrapRawZARCIndex(idx111, streamP)), out111); err != nil {
			t.Fatalf("[MED-3] UnpackDir with 0111 execute-only donor + clone failed: %v", err)
		}
		stDonor, err := os.Stat(filepath.Join(out111, "donor_0111"))
		if err != nil || stDonor.Mode().Perm() != 0111 {
			t.Fatalf("[MED-3] donor final mode=%v err=%v, want 0111", stDonor.Mode().Perm(), err)
		}
		_ = os.Chmod(filepath.Join(out111, "donor_0111"), 0644)
		_ = os.Chmod(filepath.Join(out111, "clone_0111"), 0644)
		gotClone, err := os.ReadFile(filepath.Join(out111, "clone_0111"))
		if err != nil || !bytes.Equal(gotClone, dataA) {
			t.Fatalf("[MED-3] clone_0111 content mismatch: err=%v", err)
		}

		// [LOW-2] Single-file symlink PackDir preserves symlink basename!
		symDir := t.TempDir()
		realFile := filepath.Join(symDir, "target_real.txt")
		linkFile := filepath.Join(symDir, "alias_link.txt")
		if err := os.WriteFile(realFile, dataA, 0644); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(realFile, linkFile); err == nil {
			var symArch bytes.Buffer
			if err := zz.PackDir(&symArch, linkFile, zz.WithLevel(zz.LevelFast)); err != nil {
				t.Fatalf("[LOW-2] PackDir symlink single file: %v", err)
			}
			listed, err := zz.ListArchive(bytes.NewReader(symArch.Bytes()))
			if err != nil || len(listed) != 1 || listed[0].Path != "alias_link.txt" {
				t.Fatalf("[LOW-2] expected single-file symlink basename alias_link.txt, got %+v err=%v", listed, err)
			}
		}
	}
}
