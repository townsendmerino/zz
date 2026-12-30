package delta

import (
	"bytes"
	"encoding/binary"
	"math/rand/v2"
	"testing"
)

func TestSWARBitIdentityAndRoundTrip(t *testing.T) {
	// Exhaustive 256x256 verification of subBytes64, zigzag64, unzigzag64, addBytes64
	for a := range 256 {
		var cur [8]byte
		var prev [8]byte
		for b := 0; b < 256; b += 8 {
			for k := range 8 {
				cur[k] = byte(a)
				prev[k] = byte(b + k)
			}
			var cu, pu uint64
			for k := range 8 {
				cu |= uint64(cur[k]) << (8 * k)
				pu |= uint64(prev[k]) << (8 * k)
			}
			zz := zigzag64(subBytes64(cu, pu))
			uz := unzigzag64(zz)
			restored := addBytes64(pu, uz)
			for k := range 8 {
				wantZ := zigzagByte(cur[k], prev[k])
				gotZ := byte(zz >> (8 * k))
				if gotZ != wantZ {
					t.Fatalf("zigzag64(%d,%d): got %d want %d", cur[k], prev[k], gotZ, wantZ)
				}
				if byte(restored>>(8*k)) != cur[k] {
					t.Fatalf("roundtrip(%d,%d): got %d want %d", cur[k], prev[k], byte(restored>>(8*k)), cur[k])
				}
			}
		}
	}

	for _, stride := range []uint8{1, 2, 3, 4, 8} {
		for _, n := range []int{0, 1, 2, 3, 4, 7, 8, 9, 15, 16, 17, 31, 32, 33, 257, 4096} {
			src := make([]byte, n)
			for i := range src {
				src[i] = byte((i*73 + (i >> 3) ^ 0xA5) & 255)
			}
			wantEnc := make([]byte, n)
			copy(wantEnc[:min(n, int(stride))], src[:min(n, int(stride))])
			for i := int(stride); i < n; i++ {
				wantEnc[i] = zigzagByte(src[i], src[i-int(stride)])
			}
			gotEnc := Encode(src, nil, stride)
			if !bytes.Equal(gotEnc, wantEnc) {
				t.Fatalf("stride=%d n=%d: Encode diverged from scalar", stride, n)
			}
			if !DecodeInPlace(gotEnc, stride) || !bytes.Equal(gotEnc, src) {
				t.Fatalf("stride=%d n=%d: DecodeInPlace mismatch", stride, n)
			}
		}
	}
}

func TestExtendedSpecWireAndBijectiveRoundTrip(t *testing.T) {
	rng := rand.New(rand.NewPCG(0x20261230, 0x11223344))
	var scratch []byte

	specs := []Spec{
		{Kind: KindByteDelta, Stride: 1},
		{Kind: KindByteDelta, Stride: 2},
		{Kind: KindByteDelta, Stride: 3},
		{Kind: KindByteDelta, Stride: 4},
		{Kind: KindByteDelta, Stride: 8},
		{Kind: KindWord16Delta, Stride: 2},
		{Kind: Kind2D8, Stride: 16},
		{Kind: Kind2D8, Stride: 512},
		{Kind: Kind2D16, Stride: 16},
		{Kind: Kind2D16, Stride: 1900},
	}
	for kCols := uint16(2); kCols <= 16; kCols++ {
		maxM := (uint64(1) << kCols) - 1
		specs = append(specs,
			Spec{Kind: KindCol32, Stride: kCols, Mask: 0},
			Spec{Kind: KindCol32, Stride: kCols, Mask: maxM},
			Spec{Kind: KindCol32, Stride: kCols, Mask: rng.Uint64() & maxM},
		)
	}
	for s := uint16(2); s <= 64; s++ {
		var maxMask uint64 = ^uint64(0)
		if s < 64 {
			maxMask = (uint64(1) << s) - 1
		}
		specs = append(specs,
			Spec{Kind: KindShuffle, Stride: s, Mask: 0},
			Spec{Kind: KindShuffle, Stride: s, Mask: maxMask},
			Spec{Kind: KindShuffle, Stride: s, Mask: rng.Uint64() & maxMask},
		)
	}

	for _, sp := range specs {
		if !sp.Valid() {
			t.Fatalf("expected valid spec: %+v", sp)
		}
		wire := sp.AppendWire(nil)
		if len(wire) != sp.WireLen() {
			t.Fatalf("spec %+v WireLen=%d != len(wire)=%d", sp, sp.WireLen(), len(wire))
		}
		rd := bytes.NewReader(wire)
		gotSp, ok, err := ReadWire(rd)
		if err != nil || !ok || gotSp != sp || rd.Len() != 0 {
			t.Fatalf("ReadWire(%+v) -> got=%+v ok=%v err=%v rem=%d", sp, gotSp, ok, err, rd.Len())
		}

		for _, n := range []int{0, 1, 2, 3, 7, 17, 63, 64, 65, 513, 4099} {
			src := make([]byte, n)
			for i := range src {
				src[i] = byte(rng.Uint32())
			}
			enc := EncodeSpec(src, nil, sp)
			if len(enc) != n {
				t.Fatalf("EncodeSpec(%+v, n=%d) len=%d", sp, n, len(enc))
			}
			if !DecodeSpecInPlace(enc, sp, &scratch) || !bytes.Equal(enc, src) {
				t.Fatalf("DecodeSpecInPlace(%+v, n=%d) round-trip mismatch", sp, n)
			}
		}
	}

	// Verify malformed wire bytes are rejected cleanly.
	badWires := [][]byte{
		{0x00},
		{0x05},
		{0x40, 0x00},       // stride 1 shuffle forbidden
		{0x41, 0x04},       // stride 2 shuffle with out-of-range mask bit 2 set
		{0xA0, 0x04, 0x00}, // KindCol32 K=2 with out-of-range mask bit 2 set
		{0xAF, 0x00, 0x00}, // KindCol32 K=17 out of range
		{0xA0, 0x01},       // KindCol32 truncated mask
		{0x91, 0x0F, 0x00}, // 2D width 15 < min2DWidth
		{0x92, 0x01, 0x40}, // 2D width 16385 > max2DWidth
		{0x41},             // truncated shuffle mask
		{0x91, 0x20},       // truncated 2D width
		{0xFE},             // reserved mode byte
	}
	for _, bw := range badWires {
		_, ok, err := ReadWire(bytes.NewReader(bw))
		if err == nil && ok {
			t.Fatalf("expected malformed wire %x to fail ReadWire", bw)
		}
	}
}

func TestDetectSpecFindsShuffleAnd2DRaster(t *testing.T) {
	// 1. 28-byte fixed-stride star catalog table (float64 monotonic + float64 random + ASCII + float32s).
	const nRec = 4096
	tbl := make([]byte, nRec*28)
	rng := rand.New(rand.NewPCG(1, 2))
	for r := range nRec {
		off := r * 28
		ra := uint64(0x3fe0000000000000) + uint64(r)*0x0000000180000000 + uint64(rng.Uint32())
		dec := uint64(0x3fd0000000000000) ^ (uint64(rng.Uint32()) << 12)
		binary.LittleEndian.PutUint64(tbl[off:], ra)
		binary.LittleEndian.PutUint64(tbl[off+8:], dec)
		tbl[off+16] = 'G'
		tbl[off+17] = '2'
		binary.LittleEndian.PutUint16(tbl[off+18:], uint16(800+(r%30)))
		binary.LittleEndian.PutUint32(tbl[off+20:], 0x3b800000|rng.Uint32()&0x007fffff)
		binary.LittleEndian.PutUint32(tbl[off+24:], 0xbb800000|rng.Uint32()&0x007fffff)
	}
	spTbl := DetectSpec(tbl)
	if spTbl.Kind != KindCol32 || spTbl.Stride != 7 {
		t.Fatalf("expected KindCol32(7) on 28-byte star table, got %+v", spTbl)
	}

	// 2. Synthetic 2D 16-bit medical scan phantom (width=300 pixels, height=200).
	const w, h = 300, 200
	img := make([]byte, w*h*2)
	for y := range h {
		for x := range w {
			dx, dy := x-150, y-100
			colFeature := (x * 19) & 255
			val := uint16(10000 + (dx*dx+dy*dy)/4 + colFeature*4 + int(rng.IntN(3)))
			binary.LittleEndian.PutUint16(img[(y*w+x)*2:], val)
		}
	}
	spImg := DetectSpec(img)
	if spImg.Kind != Kind2D16 || spImg.Stride != w {
		t.Fatalf("expected Kind2D16(%d) on 16-bit 2D image, got %+v", w, spImg)
	}
}
