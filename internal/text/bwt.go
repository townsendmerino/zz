// Package text implements text preprocessing and block-sorting transforms:
// linear-time SA-IS Burrows-Wheeler Transform (Nong-Zhang-Chan 2009) with 4-way
// interleaved LF-mapping checkpoints, 48-bit hash LZP, and frequency-ranked WordDict
// token substitution.
package text

import (
	"encoding/binary"
	"unsafe"
)

// BWTWorkspace holds reusable scratch memory for allocation-free linear-time SA-IS BWT
// and 4-way interleaved inverse BWT.
type BWTWorkspace struct {
	SharedU32 *[]uint32
	sa        []int32
	tmp       [512]int32
	lf        []uint32
}

func (ws *BWTWorkspace) Trim(maxBytes int) {
	if cap(ws.sa)*4 > maxBytes {
		ws.sa = nil
	}
	if cap(ws.lf)*4 > maxBytes {
		ws.lf = nil
	}
}

// BWTEncode computes the Burrows-Wheeler Transform of src (len < 16 MiB) using linear-time SA-IS
// and records 4 O(1) SA checkpoints so BWTDecode walks 4 independent LF chains simultaneously (4x DRAM MLP).
func BWTEncode(src []byte, dst []byte, ws *BWTWorkspace) []byte {
	n := len(src)
	if n == 0 {
		return dst[:0]
	}
	if n >= 1<<24 {
		panic("BWTEncode: block >= 16 MiB exceeds 24-bit packed LF limit")
	}

	var sa []int32
	if ws.SharedU32 != nil {
		buf := *ws.SharedU32
		if cap(buf) < n {
			buf = make([]uint32, n)
		} else {
			buf = buf[:n]
			clear(buf)
		}
		*ws.SharedU32 = buf
		sa = unsafe.Slice((*int32)(unsafe.Pointer(unsafe.SliceData(buf))), n)
	} else if cap(ws.sa) < n {
		ws.sa = make([]int32, n)
		sa = ws.sa
	} else {
		ws.sa = ws.sa[:n]
		clear(ws.sa)
		sa = ws.sa
	}
	sais_8_32(src, 256, sa, ws.tmp[:])

	if cap(dst) < 20+n {
		dst = make([]byte, 20+n)
	} else {
		dst = dst[:20+n]
	}
	bwt := dst[20 : 20+n]

	q := n / 4
	var primaryIdx, cp0, cp1, cp2, cp3 uint32
	bwt[0] = src[n-1]
	outIdx := 1
	pCp2 := int32(n - q)
	pCp1 := int32(n - 2*q)
	pCp0 := int32(n - 3*q)

	srcBase := unsafe.Pointer(unsafe.SliceData(src))
	bwtBase := unsafe.Pointer(unsafe.SliceData(bwt))
	for k, p := range sa {
		row := uint32(k + 1)
		if p == 0 {
			primaryIdx = row
		} else {
			*(*byte)(unsafe.Add(bwtBase, uintptr(outIdx))) = *(*byte)(unsafe.Add(srcBase, uintptr(p-1)))
			outIdx++
		}
		if q > 0 && (p == pCp2 || p == pCp1 || p == pCp0) {
			switch p {
			case pCp2:
				cp2 = row
			case pCp1:
				cp1 = row
			case pCp0:
				cp0 = row
			}
		}
	}

	binary.LittleEndian.PutUint32(dst[0:4], primaryIdx)
	binary.LittleEndian.PutUint32(dst[4:8], cp0)
	binary.LittleEndian.PutUint32(dst[8:12], cp1)
	binary.LittleEndian.PutUint32(dst[12:16], cp2)
	binary.LittleEndian.PutUint32(dst[16:20], cp3)
	return dst
}

func fillLFPacked(bwt []byte, lf []uint32, cum *[256]uint32) {
	n := len(bwt)
	if n == 0 {
		return
	}
	_ = bwt[n-1]
	_ = lf[n-1]
	r := 0
	for ; r+4 <= n; r += 4 {
		u := binary.LittleEndian.Uint32(bwt[r:])
		c0 := byte(u)
		c1 := byte(u >> 8)
		c2 := byte(u >> 16)
		c3 := byte(u >> 24)
		s := lf[r : r+4 : r+4]
		v0 := cum[c0]
		cum[c0] = v0 + 256
		s[0] = v0
		v1 := cum[c1]
		cum[c1] = v1 + 256
		s[1] = v1
		v2 := cum[c2]
		cum[c2] = v2 + 256
		s[2] = v2
		v3 := cum[c3]
		cum[c3] = v3 + 256
		s[3] = v3
	}
	for ; r < n; r++ {
		c := bwt[r]
		v := cum[c]
		cum[c] = v + 256
		lf[r] = v
	}
}

// BWTDecode inverts BWTEncode using 4-way interleaved LF chains for 4x memory-level parallelism.
func BWTDecode(src []byte, dst []byte, ws *BWTWorkspace) ([]byte, bool) {
	if len(src) == 0 {
		return dst[:0], true
	}
	if len(src) < 20 {
		return nil, false
	}
	return BWTDecodeParts(src[:20], src[20:], dst, ws)
}

// BWTDecodeParts inverts BWTEncode given the 20-byte checkpoint header and BWT payload separately,
// avoiding any intermediate header+payload concatenation allocation.
func BWTDecodeParts(hdr20 []byte, bwt []byte, dst []byte, ws *BWTWorkspace) ([]byte, bool) {
	if len(hdr20) < 20 {
		return nil, false
	}
	n := len(bwt)
	primaryIdx := binary.LittleEndian.Uint32(hdr20[0:4])
	cp0 := binary.LittleEndian.Uint32(hdr20[4:8])
	cp1 := binary.LittleEndian.Uint32(hdr20[8:12])
	cp2 := binary.LittleEndian.Uint32(hdr20[12:16])
	cp3 := binary.LittleEndian.Uint32(hdr20[16:20])
	if n <= 0 || n >= 1<<24 || primaryIdx == 0 || uint64(primaryIdx) > uint64(n) {
		return nil, false
	}
	maxRow := uint32(n)
	if cp0 > maxRow || cp1 > maxRow || cp2 > maxRow || cp3 > maxRow {
		return nil, false
	}

	if cap(dst) < n {
		dst = make([]byte, n)
	} else {
		dst = dst[:n]
	}

	var lf []uint32
	if ws.SharedU32 != nil {
		buf := *ws.SharedU32
		if cap(buf) < n+1 {
			buf = make([]uint32, n+1)
		} else {
			buf = buf[:n+1]
		}
		*ws.SharedU32 = buf
		lf = buf
	} else if cap(ws.lf) < n+1 {
		ws.lf = make([]uint32, n+1)
		lf = ws.lf
	} else {
		ws.lf = ws.lf[:n+1]
		lf = ws.lf
	}

	var h0, h1, h2, h3 [256]uint32
	i := 0
	for ; i+8 <= n; i += 8 {
		u := binary.LittleEndian.Uint64(bwt[i:])
		h0[byte(u)]++
		h1[byte(u>>8)]++
		h2[byte(u>>16)]++
		h3[byte(u>>24)]++
		h0[byte(u>>32)]++
		h1[byte(u>>40)]++
		h2[byte(u>>48)]++
		h3[byte(u>>56)]++
	}
	for ; i < n; i++ {
		h0[bwt[i]]++
	}
	var cum [256]uint32
	sum := uint32(1)
	for c := range 256 {
		cnt := h0[c] + h1[c] + h2[c] + h3[c]
		cum[c] = (sum << 8) | uint32(c)
		sum += cnt
	}

	pIdx := int(primaryIdx)
	fillLFPacked(bwt[:pIdx], lf[:pIdx], &cum)
	lf[pIdx] = 0
	fillLFPacked(bwt[pIdx:n], lf[pIdx+1:n+1], &cum)

	q := n / 4
	if q < 16 {
		r := uint32(0)
		for pos := n - 1; pos >= 0; pos-- {
			entry := lf[r]
			dst[pos] = byte(entry)
			r = entry >> 8
		}
		if r != primaryIdx {
			return nil, false
		}
		return dst, true
	}

	// All lf entries satisfy (entry >> 8) <= n and cp0..cp3 <= n, so lfBase and dBase indexing are always in-bounds.
	lfBase := unsafe.Pointer(unsafe.SliceData(lf))
	r0, r1, r2, r3 := cp0, cp1, cp2, cp3
	rem := n - 4*q
	dBase0 := unsafe.Pointer(unsafe.SliceData(dst[rem:]))
	dBase1 := unsafe.Add(dBase0, uintptr(q))
	dBase2 := unsafe.Add(dBase0, uintptr(2*q))
	dBase3 := unsafe.Add(dBase0, uintptr(3*q))

	for k := q - 1; k >= 0; k-- {
		uk := uintptr(k)
		e0 := *(*uint32)(unsafe.Add(lfBase, uintptr(r0)<<2))
		e1 := *(*uint32)(unsafe.Add(lfBase, uintptr(r1)<<2))
		e2 := *(*uint32)(unsafe.Add(lfBase, uintptr(r2)<<2))
		e3 := *(*uint32)(unsafe.Add(lfBase, uintptr(r3)<<2))
		*(*byte)(unsafe.Add(dBase0, uk)) = byte(e0)
		*(*byte)(unsafe.Add(dBase1, uk)) = byte(e1)
		*(*byte)(unsafe.Add(dBase2, uk)) = byte(e2)
		*(*byte)(unsafe.Add(dBase3, uk)) = byte(e3)
		r0 = e0 >> 8
		r1 = e1 >> 8
		r2 = e2 >> 8
		r3 = e3 >> 8
	}
	for p0 := rem - 1; p0 >= 0; p0-- {
		e0 := *(*uint32)(unsafe.Add(lfBase, uintptr(r0)<<2))
		dst[p0] = byte(e0)
		r0 = e0 >> 8
	}
	if r3 != cp2 || r2 != cp1 || r1 != cp0 || r0 != primaryIdx {
		return nil, false
	}
	return dst, true
}
