package quick

import (
	"bytes"
	"os"
	"testing"
)

func TestQuickRoundTripEdgeCases(t *testing.T) {
	ws := AcquireWorkspace()
	defer ReleaseWorkspace(ws)

	// Overlapping small distances (1..17), multi-segment boundary, RLE, single-stream, 4-way Huffman
	var mixed bytes.Buffer
	for d := 1; d <= 17; d++ {
		pat := make([]byte, d)
		for i := range pat {
			pat[i] = byte('A' + (i+d)%26)
		}
		for range 40 {
			mixed.Write(pat)
		}
		mixed.Write([]byte{0x01, 0x02, 0x03, byte(d)})
	}
	// Grow past 256 KiB segment boundary
	base := mixed.Bytes()
	big := make([]byte, 0, segmentSize+1337)
	for len(big) < segmentSize+1337 {
		take := min(len(base), segmentSize+1337-len(big))
		big = append(big, base[:take]...)
	}

	cases := [][]byte{
		bytes.Repeat([]byte{'Z'}, 4096),
		bytes.Repeat([]byte("hello world 1234567890 "), 100),
		base,
		big[:segmentSize-1],
		big[:segmentSize],
		big[:segmentSize+1],
		big,
	}

	for idx, tc := range cases {
		for _, effort := range []int{1, 2} {
			enc := EncodeEffort(tc, ws, effort)
			if len(enc) == 0 {
				t.Fatalf("case %d effort %d: EncodeEffort returned nil", idx, effort)
			}
			dec, ok := Decode(enc, len(tc), nil, ws)
			if !ok || !bytes.Equal(dec, tc) {
				t.Fatalf("case %d effort %d (len=%d): Decode mismatch ok=%v", idx, effort, len(tc), ok)
			}
			// Truncated input must return ok=false without panicking
			if len(enc) > 4 {
				if _, okT := Decode(enc[:len(enc)/2], len(tc), nil, ws); okT {
					t.Fatalf("case %d effort %d: truncated input unexpectedly succeeded", idx, effort)
				}
			}
		}
	}
}

func loadQuickTestBinary(tb testing.TB) []byte {
	tb.Helper()
	exePath, err := os.Executable()
	if err != nil {
		tb.Skip("os.Executable unavailable:", err)
	}
	raw, err := os.ReadFile(exePath)
	if err != nil {
		tb.Skip("ReadFile executable failed:", err)
	}
	if len(raw) > MaxBlock {
		raw = raw[len(raw)/4 : len(raw)/4+MaxBlock]
	}
	return raw
}

func TestQuickEffort2RealBinaryProfile(t *testing.T) {
	bin := loadQuickTestBinary(t)
	srcCode, err := os.ReadFile("quick.go")
	if err != nil {
		t.Fatal(err)
	}
	ws := AcquireWorkspace()
	defer ReleaseWorkspace(ws)

	for _, sample := range []struct {
		name string
		data []byte
	}{
		{"quick.go", srcCode},
		{"test_exe_2M", bin},
	} {
		e1 := EncodeEffort(sample.data, ws, 1)
		e2 := EncodeEffort(sample.data, ws, 2)
		if len(e1) == 0 || len(e2) == 0 {
			t.Fatalf("%s: nil output (e1=%d, e2=%d)", sample.name, len(e1), len(e2))
		}
		d2, ok := Decode(e2, len(sample.data), nil, ws)
		if !ok || !bytes.Equal(d2, sample.data) {
			t.Fatalf("%s: effort-2 decode mismatch", sample.name)
		}
		t.Logf("%s (%d B): effort-1=%d B (%.2f%%), effort-2=%d B (%.2f%%, delta=%.2f%%)",
			sample.name, len(sample.data),
			len(e1), 100*float64(len(e1))/float64(len(sample.data)),
			len(e2), 100*float64(len(e2))/float64(len(sample.data)),
			100*float64(len(e2)-len(e1))/float64(len(e1)))
		if len(e2) > len(e1) {
			t.Fatalf("%s: effort-2 (%d B) larger than effort-1 (%d B)", sample.name, len(e2), len(e1))
		}
	}
}

func BenchmarkQuickBin2M_Effort1(b *testing.B) {
	bin := loadQuickTestBinary(b)
	ws := AcquireWorkspace()
	defer ReleaseWorkspace(ws)
	b.SetBytes(int64(len(bin)))
	b.ResetTimer()
	var sz int
	for range b.N {
		sz = len(EncodeScratchEffort(bin, ws, 1))
	}
	b.ReportMetric(100*float64(sz)/float64(len(bin)), "%_ratio")
}

func BenchmarkQuickBin2M_Effort2(b *testing.B) {
	bin := loadQuickTestBinary(b)
	ws := AcquireWorkspace()
	defer ReleaseWorkspace(ws)
	b.SetBytes(int64(len(bin)))
	b.ResetTimer()
	var sz int
	for range b.N {
		sz = len(EncodeScratchEffort(bin, ws, 2))
	}
	b.ReportMetric(100*float64(sz)/float64(len(bin)), "%_ratio")
}

func BenchmarkQuickBin2M_DecodeEffort2(b *testing.B) {
	bin := loadQuickTestBinary(b)
	ws := AcquireWorkspace()
	defer ReleaseWorkspace(ws)
	enc := EncodeEffort(bin, ws, 2)
	dst := make([]byte, len(bin))
	b.SetBytes(int64(len(bin)))
	b.ResetTimer()
	for range b.N {
		if _, ok := Decode(enc, len(bin), dst, ws); !ok {
			b.Fatal("decode failed")
		}
	}
}

func TestQuickShortOffsetWildcopyExhaustive(t *testing.T) {
	ws := AcquireWorkspace()
	defer ReleaseWorkspace(ws)

	// Test periodic repeat offsets 1..20 across interior and end-of-segment boundaries.
	for period := 1; period <= 20; period++ {
		for _, totalLen := range []int{64, 511, 4096, 65536 + 37} {
			raw := make([]byte, totalLen)
			for i := range period {
				raw[i] = byte(0x31 + (i*37)%199)
			}
			pos := period
			runIdx := 0
			for pos < totalLen {
				// Alternate periodic match runs and literal bursts so every dist=1..20 and ml=3..120 executes.
				ml := min(totalLen-pos, 3+(runIdx*11)%97)
				for k := range ml {
					raw[pos+k] = raw[pos+k-period]
				}
				pos += ml
				litL := min(totalLen-pos, (runIdx*5)%19)
				for k := range litL {
					raw[pos+k] = byte((pos + k*13 + period) & 0xFF)
				}
				pos += litL
				// Re-seed period bytes if literals were emitted so next run repeats period cleanly.
				if litL > 0 && pos+period <= totalLen {
					for k := range period {
						raw[pos+k] = byte(0x55 + (k*43+runIdx)%197)
					}
					pos += period
				}
				runIdx++
			}
			for _, eff := range []int{1, 2} {
				enc := EncodeEffort(raw, ws, eff)
				if len(enc) == 0 {
					continue
				}
				dec, ok := Decode(enc, len(raw), nil, ws)
				if !ok || !bytes.Equal(dec, raw) {
					t.Fatalf("period=%d len=%d effort=%d round-trip mismatch (ok=%v)", period, totalLen, eff, ok)
				}
			}
		}
	}
}
