// Package exe implements zero-expansion, 100% bijective in-place machine-code
// PC-relative branch/page filters for both ARM64 (AArch64) and x86-64/x86 executables
// across Mach-O, ELF, Windows PE, and raw tar/stream slices.
package exe

import (
	"bytes"
	"cmp"
	"debug/elf"
	"debug/macho"
	"debug/pe"
	"encoding/binary"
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

// ValidateSpans verifies that untrusted decoded spans are strictly sorted, non-overlapping,
// in-bounds for rawLen, and bounded by MaxSpans (fixes C5 and H2).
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
			// Coalesce adjacent same-arch sections (e.g. ELF -ffunction-sections) up to 16 MiB window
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

	// 1. Mach-O 64-bit / 32-bit
	if magic32 == 0xFEEDFACF || magic32 == 0xFEEDFACE {
		if f, err := macho.NewFile(bytes.NewReader(data)); err == nil {
			var arch uint8
			switch f.Cpu {
			case macho.CpuArm64:
				arch = ArchARM64
			case macho.CpuAmd64, macho.Cpu386:
				arch = ArchX86
			}
			if arch != 0 {
				var spans []CodeSpan
				for _, sec := range f.Sections {
					if (sec.Flags&(0x80000000|0x00000400)) != 0 && sec.Size >= 64 {
						off := uint64(sec.Offset)
						if off+64 <= uint64(len(data)) {
							sz := min(sec.Size, uint64(len(data))-off)
							if sz >= 64 {
								spans = append(spans, CodeSpan{Offset: uint32(off), Size: uint32(sz), Arch: arch})
							}
						}
					}
				}
				if len(spans) > 0 {
					return sanitizeSpans(spans, len(data))
				}
			}
		}
	}

	// 2. ELF
	if magic32 == 0x464C457F {
		if f, err := elf.NewFile(bytes.NewReader(data)); err == nil {
			var arch uint8
			switch f.Machine {
			case elf.EM_AARCH64:
				arch = ArchARM64
			case elf.EM_X86_64, elf.EM_386:
				arch = ArchX86
			}
			if arch != 0 {
				var spans []CodeSpan
				for _, sec := range f.Sections {
					if sec.Type == elf.SHT_PROGBITS && (sec.Flags&elf.SHF_EXECINSTR) != 0 && sec.Size >= 64 {
						off := sec.Offset
						if off+64 <= uint64(len(data)) {
							sz := min(sec.Size, uint64(len(data))-off)
							if sz >= 64 {
								spans = append(spans, CodeSpan{Offset: uint32(off), Size: uint32(sz), Arch: arch})
							}
						}
					}
				}
				if len(spans) > 0 {
					return sanitizeSpans(spans, len(data))
				}
			}
		}
	}

	// 3. Windows PE ("MZ" = 0x5A4D)
	if magic16 == 0x5A4D {
		if f, err := pe.NewFile(bytes.NewReader(data)); err == nil {
			var arch uint8
			switch f.Machine {
			case pe.IMAGE_FILE_MACHINE_ARM64:
				arch = ArchARM64
			case pe.IMAGE_FILE_MACHINE_AMD64, pe.IMAGE_FILE_MACHINE_I386:
				arch = ArchX86
			}
			if arch != 0 {
				var spans []CodeSpan
				for _, sec := range f.Sections {
					// IMAGE_SCN_CNT_CODE (0x20) or IMAGE_SCN_MEM_EXECUTE (0x20000000)
					if (sec.Characteristics&(0x00000020|0x20000000)) != 0 && sec.Size >= 64 {
						off := uint64(sec.Offset)
						if off+64 <= uint64(len(data)) {
							sz := min(uint64(sec.Size), uint64(len(data))-off)
							if sz >= 64 {
								spans = append(spans, CodeSpan{Offset: uint32(off), Size: uint32(sz), Arch: arch})
							}
						}
					}
				}
				if len(spans) > 0 {
					return sanitizeSpans(spans, len(data))
				}
			}
		}
	}

	// 4. Heuristic 4 KiB window scanner for raw blocks sliced out of tar/streams
	var spans []CodeSpan
	const win = 4096
	var curArch uint8
	var spanStart int
	limit := len(data) &^ 3
	for off := 0; off+win <= limit; off += win {
		wArch := detectWindowArch(data[off : off+win])
		if wArch != curArch {
			if curArch != 0 {
				spans = append(spans, CodeSpan{Offset: uint32(spanStart), Size: uint32(off - spanStart), Arch: curArch})
			}
			curArch = wArch
			spanStart = off
		}
	}
	if curArch != 0 {
		end := (limit / win) * win
		if end > spanStart {
			spans = append(spans, CodeSpan{Offset: uint32(spanStart), Size: uint32(end - spanStart), Arch: curArch})
		}
	}
	return sanitizeSpans(spans, len(data))
}

func detectWindowArch(chunk []byte) uint8 {
	// Check canonical AArch64 instruction density first (fixed 32-bit width makes signature crisp)
	var armHits int
	for i := 0; i+4 <= len(chunk); i += 4 {
		w := binary.LittleEndian.Uint32(chunk[i:])
		switch {
		case (w & 0xFC000000) == 0x94000000: // BL
			armHits += 3
		case w == 0xD65F03C0: // RET
			armHits += 4
		case (w & 0x9F000000) == 0x90000000: // ADRP
			armHits += 2
		case (w&0xFFC003FF) == 0xA98003FD || (w&0x7F800000) == 0x29000000: // STP/LDP
			armHits++
		case (w & 0xFF800000) == 0x91000000: // ADD Xd, Xn, #imm
			armHits++
		}
	}
	if armHits >= 96 {
		return ArchARM64
	}

	// Check x86-64 code signature: E8 CALL rel32 with small signed displacement (0x00 or 0xFF high byte)
	// plus REX.W (0x48) prefixes and 0xC3 RET instructions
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
//   rel in [-pc, w - pc) -> rel + pc   in [0, w)   (in-range PC-relative target -> absolute target)
//   rel in [w - pc, w)   -> rel - w    in [-pc, 0) (displaced values -> vacated negative slots)
//   all other rel        -> unchanged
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

// hasE8orE9 returns true if any byte of u is 0xE8 or 0xE9 (zero false negatives).
func hasE8orE9(u uint64) bool {
	x := (u & 0xFEFEFEFEFEFEFEFE) ^ 0xE8E8E8E8E8E8E8E8
	return ((x - 0x0101010101010101) & ^x & 0x8080808080808080) != 0
}

// FilterForward transforms PC-relative calls/jumps/pages to absolute offsets in-place with zero size change.
func FilterForward(buf []byte, spans []CodeSpan) {
	totalPages := min(int32((len(buf)+4095)>>12)+16384, 1<<19)
	for _, sp := range spans {
		start := int(sp.Offset)
		end := start + int(sp.Size)
		if start < 0 || end > len(buf) || end <= start {
			continue
		}
		if sp.Arch == ArchARM64 {
			end = start + int(sp.Size&^3)
			wWords := min(int32((end-start)>>2), 1<<24)
			for pos := start; pos < end; pos += 4 {
				ins := binary.LittleEndian.Uint32(buf[pos:])
				op6 := ins & 0xFC000000
				if op6 == 0x94000000 || op6 == 0x14000000 {
					pc := int32((pos - start) >> 2)
					if pc < wWords {
						rel := signExt26(ins & 0x03FFFFFF)
						out := permuteForward(rel, pc, wWords)
						binary.LittleEndian.PutUint32(buf[pos:], op6|(uint32(out)&0x03FFFFFF))
					}
					continue
				}
				if (ins & 0x9F000000) == 0x90000000 {
					pcPage := int32(pos >> 12)
					if pcPage < totalPages {
						immlo := (ins >> 29) & 3
						immhi := (ins >> 5) & 0x7FFFF
						rel := signExt21((immhi << 2) | immlo)
						out := permuteForward(rel, pcPage, totalPages)
						u := uint32(out) & 0x1FFFFF
						newIns := (ins & 0x9F00001F) | ((u & 3) << 29) | ((u >> 2) << 5)
						binary.LittleEndian.PutUint32(buf[pos:], newIns)
					}
				}
			}
		} else if sp.Arch == ArchX86 {
			wBytes := min(int32(end-start), 1<<24)
			pos := start
			for pos+12 <= end {
				if !hasE8orE9(binary.LittleEndian.Uint64(buf[pos:])) {
					pos += 8
					continue
				}
				b := buf[pos]
				if b == 0xE8 || b == 0xE9 {
					pc := int32(pos - start)
					if pc < wBytes {
						rel := int32(binary.LittleEndian.Uint32(buf[pos+1:]))
						out := permuteForward(rel, pc, wBytes)
						binary.LittleEndian.PutUint32(buf[pos+1:], uint32(out))
					}
					pos += 5
				} else {
					pos++
				}
			}
			for pos+5 <= end {
				b := buf[pos]
				if b == 0xE8 || b == 0xE9 {
					pc := int32(pos - start)
					if pc < wBytes {
						rel := int32(binary.LittleEndian.Uint32(buf[pos+1:]))
						out := permuteForward(rel, pc, wBytes)
						binary.LittleEndian.PutUint32(buf[pos+1:], uint32(out))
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
	totalPages := min(int32((len(buf)+4095)>>12)+16384, 1<<19)
	for idx := len(spans) - 1; idx >= 0; idx-- {
		sp := spans[idx]
		start := int(sp.Offset)
		end := start + int(sp.Size)
		if start < 0 || end > len(buf) || end <= start {
			continue
		}
		if sp.Arch == ArchARM64 {
			end = start + int(sp.Size&^3)
			wWords := min(int32((end-start)>>2), 1<<24)
			for pos := start; pos < end; pos += 4 {
				ins := binary.LittleEndian.Uint32(buf[pos:])
				op6 := ins & 0xFC000000
				if op6 == 0x94000000 || op6 == 0x14000000 {
					pc := int32((pos - start) >> 2)
					if pc < wWords {
						val := signExt26(ins & 0x03FFFFFF)
						orig := permuteInverse(val, pc, wWords)
						binary.LittleEndian.PutUint32(buf[pos:], op6|(uint32(orig)&0x03FFFFFF))
					}
					continue
				}
				if (ins & 0x9F000000) == 0x90000000 {
					pcPage := int32(pos >> 12)
					if pcPage < totalPages {
						immlo := (ins >> 29) & 3
						immhi := (ins >> 5) & 0x7FFFF
						val := signExt21((immhi << 2) | immlo)
						orig := permuteInverse(val, pcPage, totalPages)
						u := uint32(orig) & 0x1FFFFF
						newIns := (ins & 0x9F00001F) | ((u & 3) << 29) | ((u >> 2) << 5)
						binary.LittleEndian.PutUint32(buf[pos:], newIns)
					}
				}
			}
		} else if sp.Arch == ArchX86 {
			wBytes := min(int32(end-start), 1<<24)
			pos := start
			for pos+12 <= end {
				if !hasE8orE9(binary.LittleEndian.Uint64(buf[pos:])) {
					pos += 8
					continue
				}
				b := buf[pos]
				if b == 0xE8 || b == 0xE9 {
					pc := int32(pos - start)
					if pc < wBytes {
						val := int32(binary.LittleEndian.Uint32(buf[pos+1:]))
						orig := permuteInverse(val, pc, wBytes)
						binary.LittleEndian.PutUint32(buf[pos+1:], uint32(orig))
					}
					pos += 5
				} else {
					pos++
				}
			}
			for pos+5 <= end {
				b := buf[pos]
				if b == 0xE8 || b == 0xE9 {
					pc := int32(pos - start)
					if pc < wBytes {
						val := int32(binary.LittleEndian.Uint32(buf[pos+1:]))
						orig := permuteInverse(val, pc, wBytes)
						binary.LittleEndian.PutUint32(buf[pos+1:], uint32(orig))
					}
					pos += 5
				} else {
					pos++
				}
			}
		}
	}
}
