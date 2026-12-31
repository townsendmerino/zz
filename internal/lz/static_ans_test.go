package lz

import (
	"bytes"
	"math/rand/v2"
	"os"
	"testing"
)

func TestStaticANSStreamModesAndEdgeCases(t *testing.T) {
	sw := &staticANSWorkspace{}

	// 1. Raw (<32B), RLE (1 symbol), skewed 2-symbol (<1 bit/symbol!), 1-table tANS, 4-stripe 4-byte-aligned tANS, incompressible
	skewed := make([]byte, 8192)
	for i := range skewed {
		if i%37 == 0 {
			skewed[i] = 1
		}
	}

	striped4 := make([]byte, 16384)
	rng := rand.New(rand.NewPCG(42, 99))
	for i := 0; i < len(striped4); i += 4 {
		striped4[i] = byte(rng.IntN(4))          // lane 0: 0..3
		striped4[i+1] = byte(64 + rng.IntN(8))   // lane 1: 64..71
		striped4[i+2] = byte(128 + rng.IntN(16)) // lane 2: 128..143
		striped4[i+3] = byte(0x91 + (rng.IntN(4) << 1))
	}

	incomp := make([]byte, 4096)
	for i := range incomp {
		incomp[i] = byte(rng.Uint32())
	}

	cases := []struct {
		name  string
		data  []byte
		maxSz int
	}{
		{"short_17", []byte("hello static ans!"), 32},
		{"rle_5000", bytes.Repeat([]byte{0xAB}, 5000), 16},
		{"skewed_8192", skewed, 600}, // < 0.6 bits/byte (Huffman cannot go below 1024 B!)
		{"striped4_16384", striped4, 7000},
		{"tail_mod1", striped4[:8193], 4000},
		{"tail_mod2", striped4[:8194], 4000},
		{"tail_mod3", striped4[:8195], 4000},
		{"incomp_4096", incomp, 4110},
	}

	var outBuf []byte
	for _, tc := range cases {
		enc := encodeStaticStream(nil, tc.data, true, sw)
		if len(enc) > tc.maxSz {
			t.Fatalf("%s: encoded len=%d exceeds expected max %d", tc.name, len(enc), tc.maxSz)
		}
		dec, endPos, ok := decodeStaticStream(enc, 0, len(enc), len(tc.data), &outBuf, sw)
		if !ok || endPos != len(enc) || !bytes.Equal(dec, tc.data) {
			t.Fatalf("%s: decode failed ok=%v endPos=%d/%d equal=%v", tc.name, ok, endPos, len(enc), bytes.Equal(dec, tc.data))
		}
		// Corrupt/truncated streams must fail cleanly without panicking.
		for cut := 0; cut < len(enc); cut += max(1, len(enc)/16) {
			_, _, okC := decodeStaticStream(enc[:cut], 0, cut, len(tc.data), &outBuf, sw)
			if okC {
				t.Fatalf("%s: truncated at %d/%d unexpectedly succeeded", tc.name, cut, len(enc))
			}
		}
	}
}

func TestStaticANSWindowAndDeferredCopies(t *testing.T) {
	ws := AcquireWorkspace()
	defer ReleaseWorkspace(ws)

	// Build a 3 MiB stream where block 2 (offset 2 MiB) copies long anchors from block 0 (offset 0) via FarIndex
	// plus overlapping intra-block matches and >300 KiB literal/match spans.
	rng := rand.New(rand.NewPCG(7, 13))
	block0 := make([]byte, 1<<20)
	for i := 0; i < len(block0); i += 4 {
		u := uint32(rng.IntN(512))*0x04010001 ^ 0x91000000
		block0[i] = byte(u)
		block0[i+1] = byte(u >> 8)
		block0[i+2] = byte(u >> 16)
		block0[i+3] = byte(u >> 24)
	}
	noiseBlock := make([]byte, 1<<20)
	for i := range noiseBlock {
		noiseBlock[i] = byte(rng.Uint32())
	}
	block2 := make([]byte, 1<<20)
	copy(block2[0:300<<10], block0[128<<10:428<<10])
	copy(block2[300<<10:364<<10], noiseBlock[:64<<10])
	copy(block2[364<<10:], block0[300<<10:300<<10+(660<<10)])

	stream := bytes.Join([][]byte{block0, noiseBlock, block2}, nil)
	far := BuildFarIndexEffort(stream, 2, 2)

	b2Start := 2 << 20
	b2End := 3 << 20
	enc := EncodeStaticWindow(stream, b2Start, b2End, far, ws, 2)
	if len(enc) == 0 || len(enc) > 120<<10 {
		t.Fatalf("expected FarIndex cross-block compression <= 120 KiB, got %d B", len(enc))
	}

	recon := make([]byte, len(stream))
	copy(recon[:b2Start], stream[:b2Start])
	dec, defs, ok := DecodeStaticWindow(enc, b2Start, 1<<20, recon[b2Start:b2End], ws)
	if !ok || len(dec) != 1<<20 || len(defs) == 0 {
		t.Fatalf("DecodeStaticWindow failed: ok=%v len=%d defs=%d", ok, len(dec), len(defs))
	}
	for _, df := range defs {
		for k := uint32(0); k < df.Len; k++ {
			recon[df.Dst+k] = recon[df.Src+k]
		}
	}
	if !bytes.Equal(recon[b2Start:b2End], stream[b2Start:b2End]) {
		t.Fatalf("cross-block FarIndex + DeferredCopy reconstruction mismatch")
	}
}

func BenchmarkStaticANSBin2M(b *testing.B) {
	exePath, err := os.Executable()
	if err != nil {
		b.Skip(err)
	}
	raw, err := os.ReadFile(exePath)
	if err != nil {
		b.Skip(err)
	}
	if len(raw) > 2<<20 {
		raw = raw[len(raw)/4 : len(raw)/4+(2<<20)]
	}
	ws := AcquireWorkspace()
	defer ReleaseWorkspace(ws)

	b.Run("Encode_Effort1", func(b *testing.B) {
		b.SetBytes(int64(len(raw)))
		var sz int
		for b.Loop() {
			sz = len(EncodeStaticScratch(raw, ws, 1))
		}
		b.ReportMetric(100*float64(sz)/float64(len(raw)), "%_ratio")
	})
	b.Run("Encode_Effort2", func(b *testing.B) {
		b.SetBytes(int64(len(raw)))
		var sz int
		for b.Loop() {
			sz = len(EncodeStaticScratch(raw, ws, 2))
		}
		b.ReportMetric(100*float64(sz)/float64(len(raw)), "%_ratio")
	})
	b.Run("Decode_Effort2", func(b *testing.B) {
		enc := EncodeStatic(raw, ws, 2)
		dst := make([]byte, len(raw))
		b.SetBytes(int64(len(raw)))
		for b.Loop() {
			if _, ok := DecodeStatic(enc, len(raw), dst, ws); !ok {
				b.Fatal("DecodeStatic failed")
			}
		}
	})
	b.Run("AdaptiveRANS_Encode_Effort2", func(b *testing.B) {
		b.SetBytes(int64(len(raw)))
		var sz int
		for b.Loop() {
			sz = len(EncodeScratch(raw, ws, 2))
		}
		b.ReportMetric(100*float64(sz)/float64(len(raw)), "%_ratio")
	})
	b.Run("AdaptiveRANS_Decode_Effort2", func(b *testing.B) {
		enc := Encode(raw, ws, 2)
		dst := make([]byte, len(raw))
		b.SetBytes(int64(len(raw)))
		for b.Loop() {
			if _, ok := Decode(enc, len(raw), dst, ws); !ok {
				b.Fatal("Decode failed")
			}
		}
	})
}

func TestCopyMatchFastAndStaticWildcopyExhaustive(t *testing.T) {
	// 1. Direct oracle verification of copyMatchFast across every dist=1..24, ml=3..96, and tail slack 0..24.
	for dist := 1; dist <= 24; dist++ {
		for ml := 3; ml <= 96; ml++ {
			for slack := 0; slack <= 24; slack += 3 {
				outLen := dist + ml + slack
				got := make([]byte, outLen+8)
				want := make([]byte, outLen+8)
				for i := range outLen + 8 {
					b := byte(0xA5 ^ (i * 29))
					got[i] = b
					want[i] = b
				}
				for i := range dist {
					b := byte(0x11 + (i*53)%239)
					got[i] = b
					want[i] = b
				}
				copyMatchFast(got[:outLen], dist, dist, ml, outLen)
				for k := range ml {
					want[dist+k] = want[k]
				}
				if !bytes.Equal(got[:dist+ml], want[:dist+ml]) {
					t.Fatalf("copyMatchFast mismatch dist=%d ml=%d slack=%d", dist, ml, slack)
				}
				if !bytes.Equal(got[outLen:], want[outLen:]) {
					t.Fatalf("copyMatchFast wrote past outLen dist=%d ml=%d slack=%d", dist, ml, slack)
				}
			}
		}
	}

	// 2. End-to-end StaticANS and Adaptive rANS round-trips over periodic offset=1..20 patterns.
	ws := AcquireWorkspace()
	defer ReleaseWorkspace(ws)
	for period := 1; period <= 20; period++ {
		raw := make([]byte, 16384+period*3)
		for i := range period {
			raw[i] = byte(0x21 + (i*41)%211)
		}
		for i := period; i < len(raw); i++ {
			if (i/97)%5 == 3 {
				raw[i] = byte(i * 17)
			} else {
				raw[i] = raw[i-period]
			}
		}
		sEnc := EncodeStatic(raw, ws, 2)
		if len(sEnc) > 0 {
			sDec, ok := DecodeStatic(sEnc, len(raw), nil, ws)
			if !ok || !bytes.Equal(sDec, raw) {
				t.Fatalf("StaticANS period=%d round-trip failed", period)
			}
		}
		aEnc := Encode(raw, ws, 2)
		if len(aEnc) > 0 {
			aDec, ok := Decode(aEnc, len(raw), nil, ws)
			if !ok || !bytes.Equal(aDec, raw) {
				t.Fatalf("Adaptive LZ period=%d round-trip failed", period)
			}
		}
	}
}
