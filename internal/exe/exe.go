// Package exe implements zero-expansion, bijective in-place machine-code pre-filters:
//   - ArchARM64 (1): 4-byte aligned ARM64 PC-relative B, BL, and ADRP target conversion
//   - ArchX86 (2): 32-bit x86 E8/E9 CALL/JMP PC-relative target conversion
//   - ArchX86_64 (3): 64-bit x86-64 256 KiB-windowed instruction/operand stream splitter
//     separating instruction skeletons from PC-relative branch targets (CALL/JMP/Jcc),
//     RIP-relative data displacements, and 32-bit struct/stack/immediate operands
//
// Supported across Mach-O, ELF, Windows PE, and raw stream blocks.
package exe

import (
	"cmp"
	"encoding/binary"
	"math"
	"math/bits"
	"runtime"
	"slices"
	"sync"
	"sync/atomic"
)

const (
	ArchARM64  uint8 = 1
	ArchX86    uint8 = 2
	ArchX86_64 uint8 = 3
	MaxSpans         = 4096

	x86SplitSubWin = 256 << 10
)

// CodeSpan marks a disjoint executable machine-code interval [Offset, Offset+Size) and its architecture.
type CodeSpan struct {
	Offset uint32
	Size   uint32
	Arch   uint8
}

func validArch(a uint8) bool {
	return a == ArchARM64 || a == ArchX86 || a == ArchX86_64
}

// ValidateSpans verifies that spans are sorted, disjoint, aligned, in-bounds, and <= MaxSpans.
func ValidateSpans(spans []CodeSpan, rawLen uint64) bool {
	if len(spans) > MaxSpans {
		return false
	}
	var prevEnd uint64
	for _, sp := range spans {
		if !validArch(sp.Arch) {
			return false
		}
		off := uint64(sp.Offset)
		sz := uint64(sp.Size)
		if sz < 64 || off < prevEnd || off > rawLen || sz > rawLen-off {
			return false
		}
		if sp.Arch == ArchARM64 && ((off&3) != 0 || (sz&3) != 0) {
			return false
		}
		prevEnd = off + sz
	}
	return true
}

func sanitizeSpans(spans []CodeSpan, bufLen int) []CodeSpan {
	if len(spans) == 0 {
		return nil
	}
	slices.SortFunc(spans, func(a, b CodeSpan) int {
		return cmp.Compare(a.Offset, b.Offset)
	})
	out := spans[:0]
	var prevEnd uint64
	for _, sp := range spans {
		if !validArch(sp.Arch) {
			continue
		}
		start := uint64(sp.Offset)
		end := min(uint64(sp.Offset)+uint64(sp.Size), uint64(bufLen))
		if sp.Arch == ArchARM64 {
			start = (start + 3) &^ 3
			end &= ^uint64(3)
		}
		if start < prevEnd {
			start = prevEnd
			if sp.Arch == ArchARM64 {
				start = (start + 3) &^ 3
			}
		}
		if end >= start+64 {
			maxMerge := uint64(1 << 24)
			if sp.Arch == ArchX86_64 {
				maxMerge = 1 << 30
			}
			if len(out) > 0 {
				last := &out[len(out)-1]
				if last.Arch == sp.Arch && uint64(last.Offset)+uint64(last.Size) == start &&
					end-uint64(last.Offset) <= maxMerge {
					last.Size = uint32(end - uint64(last.Offset))
					prevEnd = end
					continue
				}
			}
			out = append(out, CodeSpan{Offset: uint32(start), Size: uint32(end - start), Arch: sp.Arch})
			prevEnd = end
			if len(out) == MaxSpans {
				break
			}
		}
	}
	return out
}

// DetectSpans parses Mach-O, ELF, or PE headers to locate exact executable sections,
// falling back to a 4 KiB heuristic machine-code scanner for raw tar/stream blocks.
func DetectSpans(data []byte) []CodeSpan {
	if len(data) < 64 {
		return nil
	}
	magic32 := binary.LittleEndian.Uint32(data[:4])
	magic16 := binary.LittleEndian.Uint16(data[:2])

	if magic32 == 0xFEEDFACF || magic32 == 0xFEEDFACE {
		if spans, ok := detectMachOSpans(data, magic32 == 0xFEEDFACF); ok && len(spans) > 0 {
			return sanitizeSpans(spans, len(data))
		}
	}

	if magic32 == 0x464C457F {
		if spans, ok := detectELFSpans(data); ok && len(spans) > 0 {
			return sanitizeSpans(spans, len(data))
		}
	}

	if magic16 == 0x5A4D {
		if spans, ok := detectPESpans(data); ok && len(spans) > 0 {
			return sanitizeSpans(spans, len(data))
		}
	}

	var spans []CodeSpan
	const win = 4096
	minRawSpan := uint32(win)
	if len(data) >= 16384 {
		minRawSpan = 2 * win
	}
	var curArch uint8
	var spanStart int
	limit := int(min(uint64(len(data)), uint64(math.MaxUint32))) &^ 3
	for off := 0; off+win <= limit; off += win {
		wArch := detectWindowArch(data[off : off+win])
		if wArch != curArch {
			if curArch != 0 && uint32(off-spanStart) >= minRawSpan {
				spans = append(spans, CodeSpan{Offset: uint32(spanStart), Size: uint32(off - spanStart), Arch: curArch})
			}
			curArch = wArch
			spanStart = off
		}
	}
	if curArch != 0 {
		end := (limit / win) * win
		if end > spanStart && uint32(end-spanStart) >= minRawSpan {
			spans = append(spans, CodeSpan{Offset: uint32(spanStart), Size: uint32(end - spanStart), Arch: curArch})
		}
	}
	return sanitizeSpans(spans, len(data))
}

func appendBoundedSpan(spans []CodeSpan, dataLen int, off, rawSize uint64, arch uint8) []CodeSpan {
	if rawSize < 64 || off > math.MaxUint32 || off > uint64(dataLen) || uint64(dataLen)-off < 64 {
		return spans
	}
	sz := min(rawSize, min(uint64(dataLen)-off, uint64(math.MaxUint32)-off))
	if sz >= 64 {
		spans = append(spans, CodeSpan{Offset: uint32(off), Size: uint32(sz), Arch: arch})
	}
	return spans
}

func detectMachOSpans(data []byte, is64 bool) ([]CodeSpan, bool) {
	hdrSize := 28
	if is64 {
		hdrSize = 32
	}
	if len(data) < hdrSize {
		return nil, false
	}
	var arch uint8
	switch binary.LittleEndian.Uint32(data[4:8]) {
	case 0x0100000C: // CPU_TYPE_ARM64
		arch = ArchARM64
	case 0x01000007: // CPU_TYPE_X86_64
		arch = ArchX86_64
	case 0x00000007: // CPU_TYPE_I386
		arch = ArchX86
	default:
		return nil, false
	}
	ncmds := binary.LittleEndian.Uint32(data[16:20])
	sizeofcmds := binary.LittleEndian.Uint32(data[20:24])
	if ncmds > 16384 || uint64(hdrSize)+uint64(sizeofcmds) > uint64(len(data)) {
		return nil, false
	}
	cmds := data[hdrSize : hdrSize+int(sizeofcmds)]
	var spans []CodeSpan
	pos := 0
	for range ncmds {
		if len(cmds)-pos < 8 {
			return nil, false
		}
		cmd := binary.LittleEndian.Uint32(cmds[pos : pos+4])
		cmdSz := int(binary.LittleEndian.Uint32(cmds[pos+4 : pos+8]))
		if cmdSz < 8 || cmdSz > len(cmds)-pos {
			return nil, false
		}
		if !is64 && cmd == 0x1 { // LC_SEGMENT
			if cmdSz < 56 {
				return nil, false
			}
			nsects := binary.LittleEndian.Uint32(cmds[pos+48 : pos+52])
			if nsects > uint32((cmdSz-56)/68) {
				return nil, false
			}
			for s := range int(nsects) {
				sb := pos + 56 + s*68
				flags := binary.LittleEndian.Uint32(cmds[sb+56 : sb+60])
				if (flags & (0x80000000 | 0x00000400)) != 0 {
					secSz := uint64(binary.LittleEndian.Uint32(cmds[sb+36 : sb+40]))
					secOff := uint64(binary.LittleEndian.Uint32(cmds[sb+40 : sb+44]))
					spans = appendBoundedSpan(spans, len(data), secOff, secSz, arch)
				}
			}
		} else if is64 && cmd == 0x19 { // LC_SEGMENT_64
			if cmdSz < 72 {
				return nil, false
			}
			nsects := binary.LittleEndian.Uint32(cmds[pos+64 : pos+68])
			if nsects > uint32((cmdSz-72)/80) {
				return nil, false
			}
			for s := range int(nsects) {
				sb := pos + 72 + s*80
				flags := binary.LittleEndian.Uint32(cmds[sb+64 : sb+68])
				if (flags & (0x80000000 | 0x00000400)) != 0 {
					secSz := binary.LittleEndian.Uint64(cmds[sb+40 : sb+48])
					secOff := uint64(binary.LittleEndian.Uint32(cmds[sb+48 : sb+52]))
					spans = appendBoundedSpan(spans, len(data), secOff, secSz, arch)
				}
			}
		}
		pos += cmdSz
	}
	return spans, true
}

func detectELFSpans(data []byte) ([]CodeSpan, bool) {
	if len(data) < 52 || data[6] != 1 {
		return nil, false
	}
	eiClass := data[4]
	var bo binary.ByteOrder
	switch data[5] {
	case 1:
		bo = binary.LittleEndian
	case 2:
		bo = binary.BigEndian
	default:
		return nil, false
	}
	var arch uint8
	switch bo.Uint16(data[18:20]) {
	case 183: // EM_AARCH64
		arch = ArchARM64
	case 62: // EM_X86_64
		if bo != binary.LittleEndian {
			return nil, false
		}
		arch = ArchX86_64
	case 3: // EM_386
		if bo != binary.LittleEndian {
			return nil, false
		}
		arch = ArchX86
	default:
		return nil, false
	}

	const (
		shtProgbits    = 1
		shfExecinstr   = 0x4
		maxELFSections = 65536
	)

	var spans []CodeSpan
	switch eiClass {
	case 1: // ELFCLASS32
		shOff := uint64(bo.Uint32(data[32:36]))
		shEntSz := uint64(bo.Uint16(data[46:48]))
		shNum := uint64(bo.Uint16(data[48:50]))
		if shOff == 0 || shEntSz < 40 || shEntSz > 4096 || shOff > uint64(len(data)) {
			return nil, false
		}
		if shNum == 0 {
			if uint64(len(data))-shOff < 40 {
				return nil, false
			}
			shNum = uint64(bo.Uint32(data[shOff+20 : shOff+24]))
		}
		if shNum > maxELFSections || shNum > (uint64(len(data))-shOff)/shEntSz {
			return nil, false
		}
		for i := range int(shNum) {
			sh := data[int(shOff)+i*int(shEntSz):]
			shType := bo.Uint32(sh[4:8])
			shFlags := bo.Uint32(sh[8:12])
			if shType == shtProgbits && (shFlags&shfExecinstr) != 0 {
				off := uint64(bo.Uint32(sh[16:20]))
				sz := uint64(bo.Uint32(sh[20:24]))
				spans = appendBoundedSpan(spans, len(data), off, sz, arch)
			}
		}
	case 2: // ELFCLASS64
		if len(data) < 64 {
			return nil, false
		}
		shOff := bo.Uint64(data[40:48])
		shEntSz := uint64(bo.Uint16(data[58:60]))
		shNum := uint64(bo.Uint16(data[60:62]))
		if shOff == 0 || shEntSz < 64 || shEntSz > 4096 || shOff > uint64(len(data)) {
			return nil, false
		}
		if shNum == 0 {
			if uint64(len(data))-shOff < 64 {
				return nil, false
			}
			shNum = bo.Uint64(data[shOff+32 : shOff+40])
		}
		if shNum > maxELFSections || shNum > (uint64(len(data))-shOff)/shEntSz {
			return nil, false
		}
		for i := range int(shNum) {
			sh := data[int(shOff)+i*int(shEntSz):]
			shType := bo.Uint32(sh[4:8])
			shFlags := bo.Uint64(sh[8:16])
			if shType == shtProgbits && (shFlags&shfExecinstr) != 0 {
				off := bo.Uint64(sh[24:32])
				sz := bo.Uint64(sh[32:40])
				spans = appendBoundedSpan(spans, len(data), off, sz, arch)
			}
		}
	default:
		return nil, false
	}
	return spans, true
}

func detectPESpans(data []byte) ([]CodeSpan, bool) {
	if len(data) < 64 {
		return nil, false
	}
	peOff := uint64(binary.LittleEndian.Uint32(data[0x3c:0x40]))
	if peOff > uint64(len(data)) || uint64(len(data))-peOff < 24 {
		return nil, false
	}
	if binary.LittleEndian.Uint32(data[peOff:peOff+4]) != 0x00004550 { // "PE\x00\x00"
		return nil, false
	}
	coff := peOff + 4
	var arch uint8
	switch binary.LittleEndian.Uint16(data[coff : coff+2]) {
	case 0xAA64: // IMAGE_FILE_MACHINE_ARM64
		arch = ArchARM64
	case 0x8664: // IMAGE_FILE_MACHINE_AMD64
		arch = ArchX86_64
	case 0x014C: // IMAGE_FILE_MACHINE_I386
		arch = ArchX86
	default:
		return nil, false
	}
	numSecs := uint64(binary.LittleEndian.Uint16(data[coff+2 : coff+4]))
	optHdrSz := uint64(binary.LittleEndian.Uint16(data[coff+16 : coff+18]))
	if optHdrSz > uint64(len(data))-(coff+20) {
		return nil, false
	}
	secTable := coff + 20 + optHdrSz
	if numSecs > (uint64(len(data))-secTable)/40 {
		return nil, false
	}
	var spans []CodeSpan
	for i := range int(numSecs) {
		sh := data[int(secTable)+i*40:]
		chars := binary.LittleEndian.Uint32(sh[36:40])
		if (chars & (0x00000020 | 0x20000000)) != 0 {
			sz := uint64(binary.LittleEndian.Uint32(sh[16:20]))
			off := uint64(binary.LittleEndian.Uint32(sh[20:24]))
			spans = appendBoundedSpan(spans, len(data), off, sz, arch)
		}
	}
	return spans, true
}

func detectWindowArch(chunk []byte) uint8 {
	var armHits, armAnchors int
	for i := 0; i+4 <= len(chunk); i += 4 {
		w := binary.LittleEndian.Uint32(chunk[i:])
		switch {
		case (w & 0xFFFFFC1F) == 0xD65F0000:
			armHits += 4
			armAnchors++
		case w == 0x910003FD || w == 0xD503233F || w == 0xD50323BF:
			armHits += 3
			armAnchors++
		case (w & 0xFE007FFF) == 0xA8007BFD:
			armHits += 3
			armAnchors++
		case (w & 0xFC000000) == 0x94000000:
			armHits += 3
		case (w & 0x9F000000) == 0x90000000:
			armHits += 2
		case (w&0xFFC003FF) == 0xA98003FD || (w&0x7F800000) == 0x29000000:
			armHits++
		case (w & 0xFF800000) == 0x91000000:
			armHits++
		}
	}
	if armHits >= 96 && armAnchors >= 2 {
		return ArchARM64
	}

	var callValid, callInvalid, rexHits, retHits int
	for i := 0; i+5 < len(chunk); i++ {
		b := chunk[i]
		switch b {
		case 0xE8:
			sgn := chunk[i+4]
			if sgn == 0x00 || sgn == 0xFF {
				callValid++
			} else {
				callInvalid++
			}
		case 0x48, 0x4C:
			nb := chunk[i+1]
			if nb == 0x89 || nb == 0x8B || nb == 0x83 || nb == 0x8D {
				rexHits++
			}
		case 0xC3:
			retHits++
		}
	}
	if callValid >= 12 && callValid > callInvalid*2 {
		if rexHits >= 24 {
			return ArchX86_64
		}
		if retHits >= 6 {
			return ArchX86
		}
	}
	return 0
}

func signExt26(v uint32) int32 { return int32(v<<6) >> 6 }
func signExt21(v uint32) int32 { return int32(v<<11) >> 11 }

// permuteForward is a mathematical bijection on ALL int32 values for any 0 <= pc < w:
//
//	rel in [-pc, w - pc) -> rel + pc   in [0, w)   (in-range PC-relative target -> absolute target)
//	rel in [w - pc, w)   -> rel - w    in [-pc, 0) (displaced values -> vacated negative slots)
//	all other rel        -> unchanged
func permuteForward(rel, pc, w int32) int32 {
	if rel >= -pc && rel < w-pc {
		return rel + pc
	}
	if rel >= w-pc && rel < w {
		return rel - w
	}
	return rel
}

func permuteInverse(val, pc, w int32) int32 {
	if val >= 0 && val < w {
		return val - pc
	}
	if val >= -pc && val < 0 {
		return val + w
	}
	return val
}

func e8OrE9Mask(u uint64) uint64 {
	x := (u & 0xFEFEFEFEFEFEFEFE) ^ 0xE8E8E8E8E8E8E8E8
	return (x - 0x0101010101010101) & ^x & 0x8080808080808080
}

// x86-64 operand stream classes for ArchX86_64.
const (
	x86StreamNone   uint8 = 0
	x86StreamBranch uint8 = 1 // CALL/JMP/Jcc PC-relative targets (permuted to absolute code offset)
	x86StreamRIP    uint8 = 2 // [RIP + disp32] data/GOT targets (permuted to absolute file offset)
	x86StreamDisp   uint8 = 3 // [reg + disp32], [rsp + disp32], and 32-bit immediate operands
)

// matchX86_64Rule classifies an x86-64 instruction prefix at s[0:] given remaining original
// sub-window bytes rem = subLen - origPos.
//
// Prefix-freedom / No-Desync Invariant (guaranteeing 100% bijection on arbitrary bytes):
//   - H1 (hdrLen=1) contains ONLY {0xE8, 0xE9}.
//   - H2 (hdrLen=2) never starts with H1.
//   - H3 (hdrLen=3) never starts with H1 or H2, and s[1] is never in H1.
//   - H4 (hdrLen=4) never starts with H1, H2, or H3, s[1] is never in H1, (s[1],s[2]) is never in H2,
//     and s[2] is never in H1.
//
// Consequently, Forward and Inverse parse identical instruction boundaries on every byte slice []byte.
func matchX86_64Rule(s []byte, rem int) (hdrLen int, streamKind uint8) {
	if rem < 5 {
		return 0, x86StreamNone
	}
	b0 := s[0]
	if b0 == 0xE8 || b0 == 0xE9 {
		return 1, x86StreamBranch
	}
	if rem < 6 {
		return 0, x86StreamNone
	}
	b1 := s[1]
	if b0 == 0x0F && (b1&0xF0) == 0x80 {
		return 2, x86StreamBranch
	}
	if b0 == 0xFF && (b1 == 0x15 || b1 == 0x25) {
		return 2, x86StreamRIP
	}
	switch b0 {
	case 0x88, 0x89, 0x8A, 0x8B, 0x8D, 0x38, 0x39, 0x3A, 0x3B, 0x01, 0x03, 0x29, 0x2B, 0x84, 0x85:
		if (b1 & 0xC7) == 0x05 {
			return 2, x86StreamRIP
		}
		if (b1&0xC0) == 0x80 && (b1&0x07) != 0x04 {
			switch b0 {
			case 0x88, 0x89, 0x8A, 0x8B, 0x8D, 0x39, 0x3B, 0x85:
				return 2, x86StreamDisp
			}
		}
	case 0xC7:
		if (b1 & 0xF8) == 0xC0 {
			return 2, x86StreamDisp
		}
	case 0x81:
		if (b1 & 0xC0) == 0xC0 {
			return 2, x86StreamDisp
		}
	}

	if rem < 7 || b1 == 0xE8 || b1 == 0xE9 {
		return 0, x86StreamNone
	}
	b2 := s[2]
	if (b0 & 0xF0) == 0x40 {
		switch b1 {
		case 0x88, 0x89, 0x8A, 0x8B, 0x8D, 0x38, 0x39, 0x3A, 0x3B, 0x01, 0x03, 0x29, 0x2B, 0x63, 0x84, 0x85:
			if (b2 & 0xC7) == 0x05 {
				return 3, x86StreamRIP
			}
			if (b2&0xC0) == 0x80 && (b2&0x07) != 0x04 {
				switch b1 {
				case 0x88, 0x89, 0x8A, 0x8B, 0x8D, 0x39, 0x3B, 0x63, 0x85:
					return 3, x86StreamDisp
				}
			}
			// H4: REX + MOV/LEA/CMP + ModRM([SIB + disp32]) + SIB(0x24 = [rsp/r12 + disp32])
			if rem >= 8 && (b2&0xC7) == 0x84 {
				switch b1 {
				case 0x88, 0x89, 0x8A, 0x8B, 0x8D, 0x39, 0x3B:
					if s[3] == 0x24 {
						return 4, x86StreamDisp
					}
				}
			}
		case 0xC7:
			if (b0&0xF8) == 0x48 && (b2&0xF8) == 0xC0 {
				return 3, x86StreamDisp
			}
		case 0x81:
			if (b0&0xF8) == 0x48 && (b2&0xC0) == 0xC0 {
				return 3, x86StreamDisp
			}
		}
		return 0, x86StreamNone
	}
	if (b1&0xC7) == 0x84 && b2 == 0x24 {
		switch b0 {
		case 0x88, 0x89, 0x8A, 0x8B, 0x8D, 0x39, 0x3B:
			return 3, x86StreamDisp
		}
	}
	if b0 == 0x0F {
		switch b1 {
		case 0x10, 0x11, 0x28, 0x29, 0x2E, 0x2F, 0xB6, 0xB7, 0xBE, 0xBF:
			if (b2 & 0xC7) == 0x05 {
				return 3, x86StreamRIP
			}
		}
	}
	return 0, x86StreamNone
}

var x86LeadByte = [256]bool{
	0x01: true, 0x03: true, 0x0F: true,
	0x29: true, 0x2B: true,
	0x38: true, 0x39: true, 0x3A: true, 0x3B: true,
	0x40: true, 0x41: true, 0x42: true, 0x43: true, 0x44: true, 0x45: true, 0x46: true, 0x47: true,
	0x48: true, 0x49: true, 0x4A: true, 0x4B: true, 0x4C: true, 0x4D: true, 0x4E: true, 0x4F: true,
	0x81: true, 0x84: true, 0x85: true,
	0x88: true, 0x89: true, 0x8A: true, 0x8B: true, 0x8D: true,
	0xC7: true, 0xE8: true, 0xE9: true, 0xFF: true,
}

type x86SplitScratch struct {
	buf    [x86SplitSubWin]byte
	branch []uint32
	rip    []uint32
	disp   []uint32
	tags   []uint32
}

var x86ScratchPool = sync.Pool{
	New: func() any {
		return &x86SplitScratch{
			branch: make([]uint32, 0, 8192),
			rip:    make([]uint32, 0, 8192),
			disp:   make([]uint32, 0, 8192),
			tags:   make([]uint32, 0, 16384),
		}
	},
}

func filterX86_64SubForward(sub []byte, baseFileOff int, wBytes int32, sc *x86SplitScratch) {
	m := len(sub)
	skel := sc.buf[:m]
	sLen := 0
	br := sc.branch[:0]
	rp := sc.rip[:0]
	dp := sc.disp[:0]

	pos := 0
	fastLim := m - 4
	for pos < fastLim {
		runStart := pos
		for pos < fastLim && !x86LeadByte[sub[pos]] {
			pos++
		}
		if pos > runStart {
			sLen += copy(skel[sLen:], sub[runStart:pos])
			if pos >= fastLim {
				break
			}
		}
		hl, kind := matchX86_64Rule(sub[pos:], m-pos)
		if hl == 0 {
			skel[sLen] = sub[pos]
			sLen++
			pos++
			continue
		}
		sLen += copy(skel[sLen:], sub[pos:pos+hl])
		v := binary.LittleEndian.Uint32(sub[pos+hl:])
		switch kind {
		case x86StreamBranch:
			pc := int32(baseFileOff + pos + hl + 4)
			if uint64(pc) < uint64(wBytes) {
				v = uint32(permuteForward(int32(v), pc, wBytes))
			}
			br = append(br, v)
		case x86StreamRIP:
			pc := int32(baseFileOff + pos + hl + 4)
			if uint64(pc) < uint64(wBytes) {
				v = uint32(permuteForward(int32(v), pc, wBytes))
			}
			rp = append(rp, v)
		default:
			dp = append(dp, v)
		}
		pos += hl + 4
	}
	if pos < m {
		sLen += copy(skel[sLen:], sub[pos:m])
	}
	sc.branch = br
	sc.rip = rp
	sc.disp = dp

	copy(sub, skel[:sLen])
	outPos := sLen
	for _, v := range br {
		binary.LittleEndian.PutUint32(sub[outPos:], v)
		outPos += 4
	}
	for _, v := range rp {
		binary.LittleEndian.PutUint32(sub[outPos:], v)
		outPos += 4
	}
	for _, v := range dp {
		binary.LittleEndian.PutUint32(sub[outPos:], v)
		outPos += 4
	}
}

func filterX86_64SplitForward(seg []byte, spanFileStart int, wBytes int32) {
	nSub := (len(seg) + x86SplitSubWin - 1) / x86SplitSubWin
	if nSub <= 1 {
		if nSub == 1 {
			sc := x86ScratchPool.Get().(*x86SplitScratch)
			filterX86_64SubForward(seg, spanFileStart, wBytes, sc)
			x86ScratchPool.Put(sc)
		}
		return
	}
	nW := 1
	if nSub >= 4 {
		nW = min(min(runtime.GOMAXPROCS(0), 8), nSub)
	}
	if nW <= 1 {
		sc := x86ScratchPool.Get().(*x86SplitScratch)
		for subOff := 0; subOff < len(seg); subOff += x86SplitSubWin {
			sub := seg[subOff:min(len(seg), subOff+x86SplitSubWin)]
			filterX86_64SubForward(sub, spanFileStart+subOff, wBytes, sc)
		}
		x86ScratchPool.Put(sc)
		return
	}
	var nextIdx atomic.Int64
	work := func() {
		sc := x86ScratchPool.Get().(*x86SplitScratch)
		defer x86ScratchPool.Put(sc)
		for {
			idx := int(nextIdx.Add(1) - 1)
			if idx >= nSub {
				return
			}
			subOff := idx * x86SplitSubWin
			sub := seg[subOff:min(len(seg), subOff+x86SplitSubWin)]
			filterX86_64SubForward(sub, spanFileStart+subOff, wBytes, sc)
		}
	}
	var wg sync.WaitGroup
	wg.Add(nW - 1)
	for range nW - 1 {
		go func() {
			defer wg.Done()
			work()
		}()
	}
	work()
	wg.Wait()
}

func filterX86_64SubInverse(sub []byte, baseFileOff int, wBytes int32, sc *x86SplitScratch) {
	m := len(sub)
	copy(sc.buf[:m], sub)
	src := sc.buf[:m]

	// Pass 1: walk skeleton once, skipping non-lead runs and recording post-header skeleton offsets.
	tags := sc.tags[:0]
	sPos, origPos := 0, 0
	kBr, kRip := 0, 0
	fastLim := m - 4
	for origPos < fastLim {
		for origPos < fastLim && !x86LeadByte[src[sPos]] {
			sPos++
			origPos++
		}
		if origPos >= fastLim {
			break
		}
		hl, kind := matchX86_64Rule(src[sPos:], m-origPos)
		if hl == 0 {
			sPos++
			origPos++
			continue
		}
		sPos += hl
		origPos += hl + 4
		tags = append(tags, (uint32(sPos)<<2)|uint32(kind))
		if kind == x86StreamBranch {
			kBr++
		} else if kind == x86StreamRIP {
			kRip++
		}
	}
	sPos += m - origPos
	sc.tags = tags

	brBase := sPos
	ripBase := brBase + 4*kBr
	dispBase := ripBase + 4*kRip

	// Pass 2: replay recorded tags with bulk memmove slices + 4-byte operand interleaving.
	prevSPos, wPos := 0, 0
	iBr, iRip, iDisp := 0, 0, 0
	for _, tag := range tags {
		sEnd := int(tag >> 2)
		kind := uint8(tag & 3)
		wPos += copy(sub[wPos:], src[prevSPos:sEnd])
		prevSPos = sEnd
		var v uint32
		switch kind {
		case x86StreamBranch:
			v = binary.LittleEndian.Uint32(src[brBase+iBr*4:])
			iBr++
			pc := int32(baseFileOff + wPos + 4)
			if uint64(pc) < uint64(wBytes) {
				v = uint32(permuteInverse(int32(v), pc, wBytes))
			}
		case x86StreamRIP:
			v = binary.LittleEndian.Uint32(src[ripBase+iRip*4:])
			iRip++
			pc := int32(baseFileOff + wPos + 4)
			if uint64(pc) < uint64(wBytes) {
				v = uint32(permuteInverse(int32(v), pc, wBytes))
			}
		default:
			v = binary.LittleEndian.Uint32(src[dispBase+iDisp*4:])
			iDisp++
		}
		binary.LittleEndian.PutUint32(sub[wPos:], v)
		wPos += 4
	}
	if prevSPos < sPos {
		copy(sub[wPos:], src[prevSPos:sPos])
	}
}

func filterX86_64SplitInverse(seg []byte, spanFileStart int, wBytes int32) {
	nSub := (len(seg) + x86SplitSubWin - 1) / x86SplitSubWin
	if nSub <= 1 {
		if nSub == 1 {
			sc := x86ScratchPool.Get().(*x86SplitScratch)
			filterX86_64SubInverse(seg, spanFileStart, wBytes, sc)
			x86ScratchPool.Put(sc)
		}
		return
	}
	nW := 1
	if nSub >= 4 {
		nW = min(min(runtime.GOMAXPROCS(0), 8), nSub)
	}
	if nW <= 1 {
		sc := x86ScratchPool.Get().(*x86SplitScratch)
		for subOff := 0; subOff < len(seg); subOff += x86SplitSubWin {
			sub := seg[subOff:min(len(seg), subOff+x86SplitSubWin)]
			filterX86_64SubInverse(sub, spanFileStart+subOff, wBytes, sc)
		}
		x86ScratchPool.Put(sc)
		return
	}
	var nextIdx atomic.Int64
	work := func() {
		sc := x86ScratchPool.Get().(*x86SplitScratch)
		defer x86ScratchPool.Put(sc)
		for {
			idx := int(nextIdx.Add(1) - 1)
			if idx >= nSub {
				return
			}
			subOff := idx * x86SplitSubWin
			sub := seg[subOff:min(len(seg), subOff+x86SplitSubWin)]
			filterX86_64SubInverse(sub, spanFileStart+subOff, wBytes, sc)
		}
	}
	var wg sync.WaitGroup
	wg.Add(nW - 1)
	for range nW - 1 {
		go func() {
			defer wg.Done()
			work()
		}()
	}
	work()
	wg.Wait()
}

func filterARM64Forward(seg []byte, start int, totalPages int32) {
	n := len(seg) &^ 3
	if n == 0 {
		return
	}
	seg = seg[:n]
	_ = seg[n-1]
	wWords := int32(min(uint64(n)>>2, 1<<24))
	patch := func(off int, ins uint32) {
		if (ins & 0x7C000000) == 0x14000000 {
			if (uint64(off) >> 2) < uint64(wWords) {
				pc := int32(uint64(off) >> 2)
				rel := signExt26(ins & 0x03FFFFFF)
				out := permuteForward(rel, pc, wWords)
				binary.LittleEndian.PutUint32(seg[off:], (ins&0xFC000000)|(uint32(out)&0x03FFFFFF))
			}
			return
		}
		if (ins & 0x9F000000) == 0x90000000 {
			if ((uint64(start) + uint64(off)) >> 12) < uint64(totalPages) {
				pcPage := int32((uint64(start) + uint64(off)) >> 12)
				immlo := (ins >> 29) & 3
				immhi := (ins >> 5) & 0x7FFFF
				rel := signExt21((immhi << 2) | immlo)
				out := permuteForward(rel, pcPage, totalPages)
				u := uint32(out) & 0x1FFFFF
				newIns := (ins & 0x9F00001F) | ((u & 3) << 29) | ((u >> 2) << 5)
				binary.LittleEndian.PutUint32(seg[off:], newIns)
			}
		}
	}
	off := 0
	for ; off+16 <= n; off += 16 {
		w := seg[off : off+16 : off+16]
		u0 := binary.LittleEndian.Uint64(w[0:8])
		u1 := binary.LittleEndian.Uint64(w[8:16])
		i0, i1 := uint32(u0), uint32(u0>>32)
		i2, i3 := uint32(u1), uint32(u1>>32)
		if (i0&0x7C000000) == 0x14000000 || (i0&0x9F000000) == 0x90000000 {
			patch(off, i0)
		}
		if (i1&0x7C000000) == 0x14000000 || (i1&0x9F000000) == 0x90000000 {
			patch(off+4, i1)
		}
		if (i2&0x7C000000) == 0x14000000 || (i2&0x9F000000) == 0x90000000 {
			patch(off+8, i2)
		}
		if (i3&0x7C000000) == 0x14000000 || (i3&0x9F000000) == 0x90000000 {
			patch(off+12, i3)
		}
	}
	for ; off < n; off += 4 {
		ins := binary.LittleEndian.Uint32(seg[off:])
		if (ins&0x7C000000) == 0x14000000 || (ins&0x9F000000) == 0x90000000 {
			patch(off, ins)
		}
	}
}

func filterARM64Inverse(seg []byte, start int, totalPages int32) {
	n := len(seg) &^ 3
	if n == 0 {
		return
	}
	seg = seg[:n]
	_ = seg[n-1]
	wWords := int32(min(uint64(n)>>2, 1<<24))
	patch := func(off int, ins uint32) {
		if (ins & 0x7C000000) == 0x14000000 {
			if (uint64(off) >> 2) < uint64(wWords) {
				pc := int32(uint64(off) >> 2)
				val := signExt26(ins & 0x03FFFFFF)
				orig := permuteInverse(val, pc, wWords)
				binary.LittleEndian.PutUint32(seg[off:], (ins&0xFC000000)|(uint32(orig)&0x03FFFFFF))
			}
			return
		}
		if (ins & 0x9F000000) == 0x90000000 {
			if ((uint64(start) + uint64(off)) >> 12) < uint64(totalPages) {
				pcPage := int32((uint64(start) + uint64(off)) >> 12)
				immlo := (ins >> 29) & 3
				immhi := (ins >> 5) & 0x7FFFF
				val := signExt21((immhi << 2) | immlo)
				orig := permuteInverse(val, pcPage, totalPages)
				u := uint32(orig) & 0x1FFFFF
				newIns := (ins & 0x9F00001F) | ((u & 3) << 29) | ((u >> 2) << 5)
				binary.LittleEndian.PutUint32(seg[off:], newIns)
			}
		}
	}
	off := 0
	for ; off+16 <= n; off += 16 {
		w := seg[off : off+16 : off+16]
		u0 := binary.LittleEndian.Uint64(w[0:8])
		u1 := binary.LittleEndian.Uint64(w[8:16])
		i0, i1 := uint32(u0), uint32(u0>>32)
		i2, i3 := uint32(u1), uint32(u1>>32)
		if (i0&0x7C000000) == 0x14000000 || (i0&0x9F000000) == 0x90000000 {
			patch(off, i0)
		}
		if (i1&0x7C000000) == 0x14000000 || (i1&0x9F000000) == 0x90000000 {
			patch(off+4, i1)
		}
		if (i2&0x7C000000) == 0x14000000 || (i2&0x9F000000) == 0x90000000 {
			patch(off+8, i2)
		}
		if (i3&0x7C000000) == 0x14000000 || (i3&0x9F000000) == 0x90000000 {
			patch(off+12, i3)
		}
	}
	for ; off < n; off += 4 {
		ins := binary.LittleEndian.Uint32(seg[off:])
		if (ins&0x7C000000) == 0x14000000 || (ins&0x9F000000) == 0x90000000 {
			patch(off, ins)
		}
	}
}

// FilterForward transforms PC-relative calls/jumps/pages/displacements in-place with zero size change.
func FilterForward(buf []byte, spans []CodeSpan) {
	totalPages := int32(min(((uint64(len(buf))+4095)>>12)+16384, 1<<19))
	wBytes64 := int32(min(uint64(len(buf))+(16<<20), 1<<30))
	for _, sp := range spans {
		start := int(sp.Offset)
		end := start + int(sp.Size)
		if start < 0 || end > len(buf) || end <= start {
			continue
		}
		switch sp.Arch {
		case ArchARM64:
			filterARM64Forward(buf[start:end], start, totalPages)
		case ArchX86_64:
			filterX86_64SplitForward(buf[start:end], start, wBytes64)
		case ArchX86:
			seg := buf[start:end]
			n := len(seg)
			wBytes := int32(min(uint64(n), 1<<24))
			pos := 0
			for pos+12 <= n {
				m := e8OrE9Mask(binary.LittleEndian.Uint64(seg[pos:]))
				if m == 0 {
					pos += 8
					continue
				}
				pos += bits.TrailingZeros64(m) >> 3
				if uint64(pos) < uint64(wBytes) {
					pc := int32(pos)
					rel := int32(binary.LittleEndian.Uint32(seg[pos+1:]))
					out := permuteForward(rel, pc, wBytes)
					binary.LittleEndian.PutUint32(seg[pos+1:], uint32(out))
				}
				pos += 5
			}
			for pos+5 <= n {
				b := seg[pos]
				if b == 0xE8 || b == 0xE9 {
					if uint64(pos) < uint64(wBytes) {
						pc := int32(pos)
						rel := int32(binary.LittleEndian.Uint32(seg[pos+1:]))
						out := permuteForward(rel, pc, wBytes)
						binary.LittleEndian.PutUint32(seg[pos+1:], uint32(out))
					}
					pos += 5
				} else {
					pos++
				}
			}
		}
	}
}

// FilterInverse restores the exact original bytes modified by FilterForward.
func FilterInverse(buf []byte, spans []CodeSpan) {
	totalPages := int32(min(((uint64(len(buf))+4095)>>12)+16384, 1<<19))
	wBytes64 := int32(min(uint64(len(buf))+(16<<20), 1<<30))
	for idx := len(spans) - 1; idx >= 0; idx-- {
		sp := spans[idx]
		start := int(sp.Offset)
		end := start + int(sp.Size)
		if start < 0 || end > len(buf) || end <= start {
			continue
		}
		switch sp.Arch {
		case ArchARM64:
			filterARM64Inverse(buf[start:end], start, totalPages)
		case ArchX86_64:
			filterX86_64SplitInverse(buf[start:end], start, wBytes64)
		case ArchX86:
			seg := buf[start:end]
			n := len(seg)
			wBytes := int32(min(uint64(n), 1<<24))
			pos := 0
			for pos+12 <= n {
				m := e8OrE9Mask(binary.LittleEndian.Uint64(seg[pos:]))
				if m == 0 {
					pos += 8
					continue
				}
				pos += bits.TrailingZeros64(m) >> 3
				if uint64(pos) < uint64(wBytes) {
					pc := int32(pos)
					val := int32(binary.LittleEndian.Uint32(seg[pos+1:]))
					orig := permuteInverse(val, pc, wBytes)
					binary.LittleEndian.PutUint32(seg[pos+1:], uint32(orig))
				}
				pos += 5
			}
			for pos+5 <= n {
				b := seg[pos]
				if b == 0xE8 || b == 0xE9 {
					if uint64(pos) < uint64(wBytes) {
						pc := int32(pos)
						val := int32(binary.LittleEndian.Uint32(seg[pos+1:]))
						orig := permuteInverse(val, pc, wBytes)
						binary.LittleEndian.PutUint32(seg[pos+1:], uint32(orig))
					}
					pos += 5
				} else {
					pos++
				}
			}
		}
	}
}
