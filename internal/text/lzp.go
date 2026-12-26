package text

import (
	"bytes"
	"encoding/binary"
	"math/bits"
)

const (
	lzpHashBits = 16
	lzpHashSize = 1 << lzpHashBits
	lzpFirst    = 8
	lzpShort    = 200
	lzpMaxExtra = (53 << 12) + 4095
)

type LZPWorkspace struct {
	table [lzpHashSize]uint32
}

func lzpContextFromU64(prev uint64) uint32 {
	v := prev >> 16
	return uint32((v * 0x9E3779B97F4A7C15) >> (64 - lzpHashBits))
}

func rarestByte(data []byte) (byte, bool) {
	var h0, h1, h2, h3 [256]uint32
	n := len(data)
	i := 0
	for ; i+4 <= n; i += 4 {
		u := binary.LittleEndian.Uint32(data[i:])
		h0[byte(u)]++
		h1[byte(u>>8)]++
		h2[byte(u>>16)]++
		h3[byte(u>>24)]++
	}
	for ; i < n; i++ {
		h0[data[i]]++
	}
	best := 0
	bestCnt := h0[0] + h1[0] + h2[0] + h3[0]
	for b := 1; b < 256; b++ {
		cnt := h0[b] + h1[b] + h2[b] + h3[b]
		if cnt < bestCnt {
			best = b
			bestCnt = cnt
		}
	}
	return byte(best), bestCnt != 0
}

// LZPEncode removes context-predicted repeats >= minLen (multiple of 8, >= 32).
// If savings < 1.5%, returns (nil, false) so caller skips LZP without overhead.
func LZPEncode(src []byte, minLen int, dst []byte, ws *LZPWorkspace) ([]byte, bool) {
	n := len(src)
	if n < minLen+lzpFirst+64 {
		return nil, false
	}
	esc, needEsc := rarestByte(src)
	clear(ws.table[:])

	out := dst[:0]
	out = append(out, esc, byte(minLen/8))

	emitLiterals := func(from, to int) {
		if !needEsc {
			out = append(out, src[from:to]...)
			return
		}
		seg := src[from:to]
		for len(seg) > 0 {
			idx := bytes.IndexByte(seg, esc)
			if idx < 0 {
				out = append(out, seg...)
				return
			}
			out = append(out, seg[:idx+1]...)
			out = append(out, 0)
			seg = seg[idx+1:]
		}
	}

	written := 0
	probe := lzpFirst + (n / 8)
	saved := 0
	tab := &ws.table

	for i := lzpFirst; i < n; i++ {
		if i == probe && saved < probe/64 {
			return nil, false
		}
		prev := binary.LittleEndian.Uint64(src[i-8:])
		prev8 := uint32(prev)
		prev4 := uint32(prev >> 32)
		if (prev4*0x9E3779B1)>>30 != 0 && prev4 != prev8 {
			continue
		}
		ctx := lzpContextFromU64(prev)
		cand := int(tab[ctx])
		tab[ctx] = uint32(i)
		if i < written || cand == 0 || i+minLen > n {
			continue
		}
		if binary.LittleEndian.Uint64(src[i:]) != binary.LittleEndian.Uint64(src[cand:]) {
			continue
		}
		if binary.LittleEndian.Uint64(src[i+minLen-8:]) != binary.LittleEndian.Uint64(src[cand+minLen-8:]) {
			continue
		}
		maxL := min(n-i, minLen+lzpMaxExtra)
		l := 8
		for l+8 <= maxL {
			diff := binary.LittleEndian.Uint64(src[i+l:]) ^ binary.LittleEndian.Uint64(src[cand+l:])
			if diff != 0 {
				l += bits.TrailingZeros64(diff) >> 3
				goto checkLen
			}
			l += 8
		}
		for l < maxL && src[i+l] == src[cand+l] {
			l++
		}
	checkLen:
		if l < minLen {
			continue
		}
		emitLiterals(written, i)
		x := uint32(l - minLen)
		if x < lzpShort {
			out = append(out, esc, byte(1+x))
		} else {
			rem := x - lzpShort
			out = append(out, esc, byte(1+lzpShort+(rem>>12)), byte((rem>>6)&63), byte(rem&63))
		}
		written = i + l
		saved += l - 3
	}
	if written < n {
		emitLiterals(written, n)
	}
	if len(out)+n/64 >= n {
		return nil, false
	}
	return out, true
}

// LZPDecode restores exact original bytes from an LZPEncode stream, enforcing maxOutLen.
func LZPDecode(src []byte, maxOutLen int, dst []byte, ws *LZPWorkspace) ([]byte, bool) {
	if len(src) < 2 || maxOutLen < 0 {
		return nil, false
	}
	esc := src[0]
	minLen := int(src[1]) * 8
	if minLen < 32 {
		return nil, false
	}
	clear(ws.table[:])
	tab := &ws.table
	out := dst[:0]
	next := lzpFirst

	advanceTable := func(limit int) {
		for next < limit {
			prev := binary.LittleEndian.Uint64(out[next-8:])
			prev8 := uint32(prev)
			prev4 := uint32(prev >> 32)
			if (prev4*0x9E3779B1)>>30 == 0 || prev4 == prev8 {
				tab[lzpContextFromU64(prev)] = uint32(next)
			}
			next++
		}
	}

	p := 2
	n := len(src)
	for p < n {
		idx := bytes.IndexByte(src[p:], esc)
		if idx < 0 {
			rem := n - p
			if len(out)+rem > maxOutLen {
				return nil, false
			}
			out = append(out, src[p:]...)
			break
		}
		if idx > 0 {
			if len(out)+idx > maxOutLen {
				return nil, false
			}
			out = append(out, src[p:p+idx]...)
			p += idx
		}
		p++
		if p >= n {
			return nil, false
		}
		code := uint32(src[p])
		p++
		if code == 0 {
			if len(out)+1 > maxOutLen {
				return nil, false
			}
			out = append(out, esc)
			continue
		}
		o := len(out)
		if o < lzpFirst {
			return nil, false
		}
		x := code - 1
		if x >= lzpShort {
			if p+2 > n {
				return nil, false
			}
			x = lzpShort + (((x - lzpShort) << 12) | (uint32(src[p]&63) << 6) | uint32(src[p+1]&63))
			p += 2
		}
		l := minLen + int(x)
		if l <= 0 || o+l > maxOutLen {
			return nil, false
		}
		advanceTable(o)
		prev := binary.LittleEndian.Uint64(out[o-8:])
		ctx := lzpContextFromU64(prev)
		from := int(tab[ctx])
		tab[ctx] = uint32(o)
		next = o + 1
		if from == 0 || from >= o {
			return nil, false
		}
		if cap(out)-o < l {
			grow := make([]byte, o+l, max((o+l)*2, o+l+4096))
			copy(grow, out)
			out = grow
		} else {
			out = out[:o+l]
		}
		if o-from >= l {
			copy(out[o:o+l], out[from:from+l])
		} else {
			copied := copy(out[o:o+l], out[from:o])
			for copied < l {
				copied += copy(out[o+copied:o+l], out[o:o+copied])
			}
		}
	}
	return out, true
}
