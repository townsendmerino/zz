package lz

import (
	"unsafe"
)

func taintWordsFor(n int) int {
	return (n + 63) >> 6
}

func setTaintBits(t []uint64, start, length int) {
	if length <= 0 {
		return
	}
	end := start + length
	w0 := start >> 6
	b0 := uint(start & 63)
	w1 := (end - 1) >> 6
	b1 := uint((end - 1) & 63)
	m0 := ^uint64(0) << b0
	m1 := ^uint64(0) >> (63 - b1)
	if w0 == w1 {
		t[w0] |= m0 & m1
		return
	}
	t[w0] |= m0
	for w := w0 + 1; w < w1; w++ {
		t[w] = ^uint64(0)
	}
	t[w1] |= m1
}

func hasTaintBits(t []uint64, start, length int) bool {
	if length <= 0 || len(t) == 0 {
		return false
	}
	end := start + length
	w0 := start >> 6
	b0 := uint(start & 63)
	w1 := (end - 1) >> 6
	b1 := uint((end - 1) & 63)
	m0 := ^uint64(0) << b0
	m1 := ^uint64(0) >> (63 - b1)
	if w0 == w1 {
		return (t[w0] & m0 & m1) != 0
	}
	if (t[w0] & m0) != 0 {
		return true
	}
	for w := w0 + 1; w < w1; w++ {
		if t[w] != 0 {
			return true
		}
	}
	return (t[w1] & m1) != 0
}

func readTaint64(t []uint64, pos int) uint64 {
	w := pos >> 6
	b := uint(pos & 63)
	v := t[w] >> b
	if b != 0 && w+1 < len(t) {
		v |= t[w+1] << (64 - b)
	}
	return v
}

func writeTaint64(t []uint64, pos int, val uint64) {
	w := pos >> 6
	b := uint(pos & 63)
	if b == 0 {
		t[w] = val
		return
	}
	lowMask := (uint64(1) << b) - 1
	t[w] = (t[w] & lowMask) | (val << b)
	t[w+1] = (t[w+1] &^ lowMask) | (val >> (64 - b))
}

func copyOverlapTaintBits(t []uint64, outPos, dist, ml int) {
	from := outPos - dist
	k := 0
	if dist >= 64 {
		for ; k+64 <= ml; k += 64 {
			writeTaint64(t, outPos+k, readTaint64(t, from+k))
		}
	}
	for ; k < ml; k++ {
		srcIdx := from + k
		dstIdx := outPos + k
		bit := (t[srcIdx>>6] >> uint(srcIdx&63)) & 1
		dw := dstIdx >> 6
		mask := uint64(1) << uint(dstIdx&63)
		if bit != 0 {
			t[dw] |= mask
		} else {
			t[dw] &^= mask
		}
	}
}

func wildcopyMatchBase(dstBase unsafe.Pointer, outPos, dist, ml int) {
	from := outPos - dist
	if dist >= 8 {
		storeU64LE(dstBase, uintptr(outPos), loadU64LE(dstBase, uintptr(from)))
		if ml <= 8 {
			return
		}
		storeU64LE(dstBase, uintptr(outPos+8), loadU64LE(dstBase, uintptr(from+8)))
		if ml <= 16 {
			return
		}
		if dist >= 16 {
			for k := 16; k < ml; k += 16 {
				storeU64LE(dstBase, uintptr(outPos+k), loadU64LE(dstBase, uintptr(from+k)))
				storeU64LE(dstBase, uintptr(outPos+k+8), loadU64LE(dstBase, uintptr(from+k+8)))
			}
			return
		}
		for k := 16; k < ml; k += 8 {
			storeU64LE(dstBase, uintptr(outPos+k), loadU64LE(dstBase, uintptr(from+k)))
		}
		return
	}
	switch dist {
	case 1:
		pat := uint64(*(*byte)(unsafe.Add(dstBase, uintptr(from)))) * 0x0101010101010101
		storeU64LE(dstBase, uintptr(outPos), pat)
		storeU64LE(dstBase, uintptr(outPos+8), pat)
		for k := 16; k < ml; k += 16 {
			storeU64LE(dstBase, uintptr(outPos+k), pat)
			storeU64LE(dstBase, uintptr(outPos+k+8), pat)
		}
	case 2:
		u16 := uint64(uint16(loadU32LE(dstBase, uintptr(from))))
		pat := u16 * 0x0001000100010001
		storeU64LE(dstBase, uintptr(outPos), pat)
		storeU64LE(dstBase, uintptr(outPos+8), pat)
		for k := 16; k < ml; k += 16 {
			storeU64LE(dstBase, uintptr(outPos+k), pat)
			storeU64LE(dstBase, uintptr(outPos+k+8), pat)
		}
	case 4:
		u32 := uint64(loadU32LE(dstBase, uintptr(from)))
		pat := u32 | (u32 << 32)
		storeU64LE(dstBase, uintptr(outPos), pat)
		storeU64LE(dstBase, uintptr(outPos+8), pat)
		for k := 16; k < ml; k += 16 {
			storeU64LE(dstBase, uintptr(outPos+k), pat)
			storeU64LE(dstBase, uintptr(outPos+k+8), pat)
		}
	case 3:
		storeU64LE(dstBase, uintptr(outPos), loadU64LE(dstBase, uintptr(from)))
		storeU64LE(dstBase, uintptr(outPos+3), loadU64LE(dstBase, uintptr(from)))
		for k := 9; k < ml; k += 8 {
			storeU64LE(dstBase, uintptr(outPos+k), loadU64LE(dstBase, uintptr(outPos+k-9)))
		}
	default: // dist == 5, 6, 7
		storeU64LE(dstBase, uintptr(outPos), loadU64LE(dstBase, uintptr(from)))
		storeU64LE(dstBase, uintptr(outPos+dist), loadU64LE(dstBase, uintptr(from)))
		period := dist << 1
		for k := period; k < ml; k += 8 {
			storeU64LE(dstBase, uintptr(outPos+k), loadU64LE(dstBase, uintptr(outPos+k-period)))
		}
	}
}

func copyMatchFast(dst []byte, outPos, dist, ml, outLen int) {
	if outPos+ml+16 <= outLen {
		wildcopyMatchBase(unsafe.Pointer(unsafe.SliceData(dst)), outPos, dist, ml)
		return
	}
	from := outPos - dist
	if dist >= ml {
		copy(dst[outPos:outPos+ml], dst[from:from+ml])
		return
	}
	dstBase := unsafe.Pointer(unsafe.SliceData(dst))
	for k := range ml {
		*(*byte)(unsafe.Add(dstBase, uintptr(outPos+k))) = *(*byte)(unsafe.Add(dstBase, uintptr(from+k)))
	}
}

func copyOverlapBytes(dst []byte, outPos, dist, ml int) {
	from := outPos - dist
	if dist >= ml {
		copy(dst[outPos:outPos+ml], dst[from:from+ml])
		return
	}
	copied := copy(dst[outPos:outPos+ml], dst[from:outPos])
	for copied < ml {
		copied += copy(dst[outPos+copied:outPos+ml], dst[outPos:outPos+copied])
	}
}
