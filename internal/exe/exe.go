// Package exe implements zero-expansion, bijective in-place PC-relative branch and page
// target filters for ARM64 (B, BL, ADRP) and x86/x86-64 (E8 CALL, E9 JMP) across
// Mach-O, ELF, Windows PE, and raw stream blocks.
package exe

import (
	"cmp"
	"encoding/binary"
	"math"
	"math/bits"
	"slices"
)

const (
	ArchARM64 uint8 = 1
	ArchX86   uint8 = 2
	MaxSpans        = 4096
)

// CodeSpan marks a disjoint executable machine-code interval [Offset, Offset+Size) and its architecture.
type CodeSpan struct {
	Offset uint32
	Size   uint32
	Arch   uint8
}

// ValidateSpans verifies that spans are sorted, disjoint, aligned, in-bounds, and <= MaxSpans.
func ValidateSpans(spans []CodeSpan, rawLen uint64) bool {
	if len(spans) > MaxSpans {
		return false
	}
	var prevEnd uint64
	for _, sp := range spans {
		if sp.Arch != ArchARM64 && sp.Arch != ArchX86 {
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
		if sp.Arch != ArchARM64 && sp.Arch != ArchX86 {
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
			if len(out) > 0 {
				last := &out[len(out)-1]
				if last.Arch == sp.Arch && uint64(last.Offset)+uint64(last.Size) == start &&
					end-uint64(last.Offset) <= (1<<24) {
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

// detectMachOSpans parses Mach-O 32/64-bit load commands directly from data without allocating
// symbol/string tables.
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
	case 0x01000007, 0x00000007: // CPU_TYPE_X86_64, CPU_TYPE_I386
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

// detectELFSpans parses ELF32/ELF64 section headers directly without inflating .shstrtab or DWARF sections.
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
	case 62, 3: // EM_X86_64, EM_386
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

// detectPESpans parses PE/COFF 40-byte section headers directly without loading relocation or symbol tables.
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
	case 0x8664, 0x014C: // IMAGE_FILE_MACHINE_AMD64, IMAGE_FILE_MACHINE_I386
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
			sz := uint64(binary.LittleEndian.Uint32(sh[16:20]))  // SizeOfRawData
			off := uint64(binary.LittleEndian.Uint32(sh[20:24])) // PointerToRawData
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
		case (w & 0xFFFFFC1F) == 0xD65F0000: // RET Rn (including 0xD65F03C0)
			armHits += 4
			armAnchors++
		case w == 0x910003FD || w == 0xD503233F || w == 0xD50323BF: // MOV x29,sp / PACIASP / AUTIASP
			armHits += 3
			armAnchors++
		case (w & 0xFE007FFF) == 0xA8007BFD: // 64-bit STP/LDP x29, x30, [sp, #imm] (signed/pre/post-index)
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
		case 0x48:
			nb := chunk[i+1]
			if nb == 0x89 || nb == 0x8B || nb == 0x83 || nb == 0x8D {
				rexHits++
			}
		case 0xC3:
			retHits++
		}
	}
	if callValid >= 12 && callValid > callInvalid*2 && (rexHits >= 24 || retHits >= 6) {
		return ArchX86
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

// e8OrE9Mask returns a non-zero mask whose lowest set bit is in the first byte equal to 0xE8 or 0xE9.
func e8OrE9Mask(u uint64) uint64 {
	x := (u & 0xFEFEFEFEFEFEFEFE) ^ 0xE8E8E8E8E8E8E8E8
	return (x - 0x0101010101010101) & ^x & 0x8080808080808080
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

// FilterForward transforms PC-relative calls/jumps/pages to absolute offsets in-place with zero size change.
func FilterForward(buf []byte, spans []CodeSpan) {
	totalPages := int32(min(((uint64(len(buf))+4095)>>12)+16384, 1<<19))
	for _, sp := range spans {
		start := int(sp.Offset)
		end := start + int(sp.Size)
		if start < 0 || end > len(buf) || end <= start {
			continue
		}
		if sp.Arch == ArchARM64 {
			filterARM64Forward(buf[start:end], start, totalPages)
		} else if sp.Arch == ArchX86 {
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
	for idx := len(spans) - 1; idx >= 0; idx-- {
		sp := spans[idx]
		start := int(sp.Offset)
		end := start + int(sp.Size)
		if start < 0 || end > len(buf) || end <= start {
			continue
		}
		if sp.Arch == ArchARM64 {
			filterARM64Inverse(buf[start:end], start, totalPages)
		} else if sp.Arch == ArchX86 {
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
