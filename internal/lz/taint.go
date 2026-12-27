package lz

import (
	"encoding/binary"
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

func copyMatchFast(dst []byte, outPos, dist, ml, outLen int) {
	from := outPos - dist
	if dist >= ml {
		if ml <= 8 && outPos+8 <= outLen {
			binary.LittleEndian.PutUint64(dst[outPos:], binary.LittleEndian.Uint64(dst[from:]))
			return
		}
		if ml <= 16 && outPos+16 <= outLen {
			binary.LittleEndian.PutUint64(dst[outPos:], binary.LittleEndian.Uint64(dst[from:]))
			binary.LittleEndian.PutUint64(dst[outPos+8:], binary.LittleEndian.Uint64(dst[from+8:]))
			return
		}
		copy(dst[outPos:outPos+ml], dst[from:from+ml])
		return
	}
	if dist == 1 {
		b := dst[from]
		v := uint64(b) * 0x0101010101010101
		end := outPos + ml
		i := outPos
		for ; i+8 <= end; i += 8 {
			binary.LittleEndian.PutUint64(dst[i:], v)
		}
		for ; i < end; i++ {
			dst[i] = b
		}
		return
	}
	copied := copy(dst[outPos:outPos+ml], dst[from:outPos])
	for copied < ml {
		copied += copy(dst[outPos+copied:outPos+ml], dst[outPos:outPos+copied])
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
