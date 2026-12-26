package exe

import (
	"bytes"
	"encoding/binary"
	"testing"
)

func TestFilterBijectionEdgeCases(t *testing.T) {
	// ARM64: cover B, BL, ADRP, non-branch instructions, and all tail sizes mod 16
	for _, n := range []int{64, 68, 72, 76, 80, 4096, 8196} {
		orig := make([]byte, n)
		for i := 0; i+4 <= n; i += 4 {
			switch (i / 4) % 5 {
			case 0:
				binary.LittleEndian.PutUint32(orig[i:], 0x94000000|uint32((5-(i/4))&0x03FFFFFF)) // BL
			case 1:
				binary.LittleEndian.PutUint32(orig[i:], 0x14000000|uint32((3-(i/4))&0x03FFFFFF)) // B
			case 2:
				u := uint32((17 - (i >> 12)) & 0x1FFFFF)
				binary.LittleEndian.PutUint32(orig[i:], 0x90000005|((u&3)<<29)|((u>>2)<<5)) // ADRP
			case 3:
				binary.LittleEndian.PutUint32(orig[i:], 0xD65F03C0) // RET
			default:
				binary.LittleEndian.PutUint32(orig[i:], 0xAA0103E0) // MOV
			}
		}
		buf := append([]byte(nil), orig...)
		spans := []CodeSpan{{Offset: 0, Size: uint32(n), Arch: ArchARM64}}
		FilterForward(buf, spans)
		if bytes.Equal(buf, orig) {
			t.Fatalf("ARM64 n=%d: FilterForward made no changes", n)
		}
		FilterInverse(buf, spans)
		if !bytes.Equal(buf, orig) {
			t.Fatalf("ARM64 n=%d: FilterInverse did not restore exact bytes", n)
		}
	}

	// x86: cover E8, E9, consecutive E8/E9 bytes, and tail bytes within last 12 bytes
	for _, n := range []int{64, 69, 73, 79, 4096} {
		orig := make([]byte, n)
		for i := range orig {
			orig[i] = byte((i*31 + 7) & 255)
		}
		// Place E8/E9 at every offset mod 8 including near the end
		for _, off := range []int{0, 5, 11, 17, 24, 31, n - 12, n - 5} {
			if off >= 0 && off+5 <= n {
				if (off & 1) == 0 {
					orig[off] = 0xE8
				} else {
					orig[off] = 0xE9
				}
				binary.LittleEndian.PutUint32(orig[off+1:], uint32(int32(32-off)))
			}
		}
		buf := append([]byte(nil), orig...)
		spans := []CodeSpan{{Offset: 0, Size: uint32(n), Arch: ArchX86}}
		FilterForward(buf, spans)
		FilterInverse(buf, spans)
		if !bytes.Equal(buf, orig) {
			t.Fatalf("x86 n=%d: FilterInverse did not restore exact bytes", n)
		}
	}
}
