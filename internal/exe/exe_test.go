package exe

import (
	"bytes"
	"encoding/binary"
	"math/rand/v2"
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

	// Legacy 32-bit x86: cover E8, E9, consecutive E8/E9 bytes, and tail bytes within last 12 bytes
	for _, n := range []int{64, 69, 73, 79, 4096} {
		orig := make([]byte, n)
		for i := range orig {
			orig[i] = byte((i*31 + 7) & 255)
		}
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

func TestX86_64SplitBijectionRandomAndAdversarial(t *testing.T) {
	rng := rand.New(rand.NewPCG(0x20261230, 0x8664cafe))
	opcodePool := []byte{
		0x40, 0x48, 0x4C, 0x4F,
		0x88, 0x89, 0x8A, 0x8B, 0x8D, 0x38, 0x39, 0x3A, 0x3B, 0x01, 0x03, 0x29, 0x2B, 0x63, 0x84, 0x85,
		0x05, 0x0D, 0x15, 0x25, 0x3D, 0x80, 0x83, 0x84, 0x24,
		0xE8, 0xE9, 0x0F, 0x80, 0x85, 0x10, 0x28, 0xB6, 0xFF, 0xC7, 0xC0, 0x81,
		0x00, 0xFF,
	}

	// Test across sub-window boundaries (> 256 KiB) as well as every tail remainder mod 8.
	sizes := []int{64, 65, 66, 67, 68, 69, 70, 71, 72, 513, 4099, x86SplitSubWin - 3, x86SplitSubWin, x86SplitSubWin + 7, x86SplitSubWin*2 + 19}
	for _, n := range sizes {
		for mode := range 3 {
			orig := make([]byte, n)
			switch mode {
			case 0: // uniform random bytes
				for i := range orig {
					orig[i] = byte(rng.Uint32())
				}
			case 1: // adversarial soup of all rule trigger opcodes/prefixes/ModRMs
				for i := range orig {
					orig[i] = opcodePool[rng.IntN(len(opcodePool))]
				}
			case 2: // realistic x86-64 sequences (CALL, JNE, LEA [RIP+disp32], MOV [rsp+disp32], MOV [rbx+disp32])
				pos := 0
				for pos+16 <= n {
					switch rng.IntN(5) {
					case 0:
						orig[pos] = 0xE8
						binary.LittleEndian.PutUint32(orig[pos+1:], uint32(int32(rng.IntN(8192)-4096)))
						pos += 5
					case 1:
						orig[pos] = 0x0F
						orig[pos+1] = 0x85
						binary.LittleEndian.PutUint32(orig[pos+2:], uint32(int32(rng.IntN(512)-256)))
						pos += 6
					case 2:
						orig[pos] = 0x48
						orig[pos+1] = 0x8D
						orig[pos+2] = 0x05
						binary.LittleEndian.PutUint32(orig[pos+3:], uint32(int32(rng.IntN(65536))))
						pos += 7
					case 3:
						orig[pos] = 0x48
						orig[pos+1] = 0x89
						orig[pos+2] = 0x84
						orig[pos+3] = 0x24
						binary.LittleEndian.PutUint32(orig[pos+4:], uint32(0x120))
						pos += 8
					default:
						orig[pos] = 0x48
						orig[pos+1] = 0x8B
						orig[pos+2] = 0x83
						binary.LittleEndian.PutUint32(orig[pos+3:], uint32(0x48))
						pos += 7
					}
				}
			}
			buf := bytes.Clone(orig)
			sp := []CodeSpan{{Offset: 0, Size: uint32(n), Arch: ArchX86_64}}
			if !ValidateSpans(sp, uint64(n)) {
				t.Fatalf("ValidateSpans rejected ArchX86_64")
			}
			FilterForward(buf, sp)
			FilterInverse(buf, sp)
			if !bytes.Equal(buf, orig) {
				t.Fatalf("ArchX86_64 round-trip mismatch (n=%d mode=%d)", n, mode)
			}
		}
	}

	// Additional 2,000 randomized fuzz buffers
	for iter := range 2000 {
		n := 64 + rng.IntN(2048)
		orig := make([]byte, n)
		for i := range orig {
			if (iter & 1) == 0 {
				orig[i] = opcodePool[rng.IntN(len(opcodePool))]
			} else {
				orig[i] = byte(rng.Uint32())
			}
		}
		buf := bytes.Clone(orig)
		sp := []CodeSpan{{Offset: 0, Size: uint32(n), Arch: ArchX86_64}}
		FilterForward(buf, sp)
		FilterInverse(buf, sp)
		if !bytes.Equal(buf, orig) {
			t.Fatalf("ArchX86_64 random iter %d mismatch", iter)
		}
	}
}

func TestX86LeadByteTableCompletenessAndParallelSubWindows(t *testing.T) {
	// 1. Exhaustively verify that any b0 not marked in x86LeadByte never matches matchX86_64Rule.
	var probe [8]byte
	probe[3] = 0x24
	for b0 := range 256 {
		if x86LeadByte[b0] {
			continue
		}
		probe[0] = byte(b0)
		for b1 := range 256 {
			probe[1] = byte(b1)
			for b2 := range 256 {
				probe[2] = byte(b2)
				if hl, _ := matchX86_64Rule(probe[:], 8); hl != 0 {
					t.Fatalf("unmarked lead byte 0x%02X matched with b1=0x%02X b2=0x%02X (hl=%d)", b0, b1, b2, hl)
				}
			}
		}
	}

	// 2. Multi-MiB (>= 9 sub-windows) parallel FilterForward/FilterInverse bit-identity vs sequential sub-windows.
	const bigLen = 9*x86SplitSubWin + 12345
	orig := make([]byte, bigLen)
	s := uint64(0xCAFEBABE12345678)
	for i := range orig {
		s ^= s << 13
		s ^= s >> 7
		s ^= s << 17
		orig[i] = byte(s)
	}
	parBuf := bytes.Clone(orig)
	sp := []CodeSpan{{Offset: 0, Size: uint32(bigLen), Arch: ArchX86_64}}
	FilterForward(parBuf, sp)

	seqBuf := bytes.Clone(orig)
	wBytes := int32(min(uint64(len(seqBuf))+(16<<20), 1<<30))
	sc := &x86SplitScratch{}
	for subOff := 0; subOff < bigLen; subOff += x86SplitSubWin {
		sub := seqBuf[subOff:min(bigLen, subOff+x86SplitSubWin)]
		filterX86_64SubForward(sub, subOff, wBytes, sc)
	}
	if !bytes.Equal(parBuf, seqBuf) {
		t.Fatalf("parallel FilterForward diverged from sequential sub-windows")
	}

	FilterInverse(parBuf, sp)
	if !bytes.Equal(parBuf, orig) {
		t.Fatalf("parallel FilterInverse round-trip mismatch")
	}
}
