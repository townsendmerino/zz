package text

import (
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

func lzpContext(buf []byte, pos int) uint32 {
	v := binary.LittleEndian.Uint64(buf[pos-8:]) >> 16
	return uint32((v * 0x9E3779B97F4A7C15) >> (64 - lzpHashBits))
}

func rarestByte(data []byte) (byte, bool) {
	var h [256]uint32
	for _, b := range data {
		h[b]++
	}
	best := 0
	for i := 1; i < 256; i++ {
		if h[i] < h[best] {
			best = i
		}
	}
	return byte(best), h[best] != 0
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
		for k := from; k < to; k++ {
			c := src[k]
			out = append(out, c)
			if c == esc {
				out = append(out, 0)
			}
		}
	}

	written := 0
	probe := lzpFirst + (n / 8)
	saved := 0

	for i := lzpFirst; i < n; i++ {
		if i == probe && saved < probe/64 {
			return nil, false
		}
		prev4 := binary.LittleEndian.Uint32(src[i-4:])
		prev8 := binary.LittleEndian.Uint32(src[i-8:])
		if (prev4*0x9E3779B1)>>30 != 0 && prev4 != prev8 {
			continue
		}
		ctx := lzpContext(src, i)
		cand := int(ws.table[ctx])
		ws.table[ctx] = uint32(i)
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
	out := dst[:0]
	next := lzpFirst

	advanceTable := func(limit int) {
		for next < limit {
			prev4 := binary.LittleEndian.Uint32(out[next-4:])
			prev8 := binary.LittleEndian.Uint32(out[next-8:])
			if (prev4*0x9E3779B1)>>30 == 0 || prev4 == prev8 {
				ws.table[lzpContext(out, next)] = uint32(next)
			}
			next++
		}
	}

	p := 2
	n := len(src)
	for p < n {
		start := p
		for p < n && src[p] != esc {
			p++
		}
		if p > start {
			if len(out)+(p-start) > maxOutLen {
				return nil, false
			}
			out = append(out, src[start:p]...)
		}
		if p >= n {
			break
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
		ctx := lzpContext(out, o)
		from := int(ws.table[ctx])
		ws.table[ctx] = uint32(o)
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
			for k := range l {
				out[o+k] = out[from+k]
			}
		}
	}
	return out, true
}
