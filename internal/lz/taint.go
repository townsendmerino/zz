package lz

import (
	"bytes"
	"encoding/binary"
	"unsafe"
)

func boolsAsBytes(b []bool) []byte {
	if len(b) == 0 {
		return nil
	}
	return unsafe.Slice((*byte)(unsafe.Pointer(unsafe.SliceData(b))), len(b))
}

func hasTaintByte(tBytes []byte, from, length int) bool {
	return bytes.IndexByte(tBytes[from:from+length], 1) >= 0
}

func fillOnes(dst []byte) {
	n := len(dst)
	const ones64 = 0x0101010101010101
	i := 0
	for ; i+8 <= n; i += 8 {
		binary.LittleEndian.PutUint64(dst[i:], ones64)
	}
	for ; i < n; i++ {
		dst[i] = 1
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
