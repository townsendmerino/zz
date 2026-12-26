package delta

import (
	"bytes"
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
