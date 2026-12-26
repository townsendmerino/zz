// Package delta implements an entropy-probed fixed-stride (1, 2, 3, 4, 8-byte)
// multi-channel delta and ZigZag residual filter for structured numeric and PCM data,
// using pure-integer Q16 binary-squaring entropy for cross-architecture bit-identity.
package delta

import "math/bits"

// log2FracQ16[k] = floor(65536 * log2(1 + k/256)) computed via pure integer binary squaring.
var log2FracQ16 = func() [256]uint16 {
	var tab [256]uint16
	for k := range 256 {
		m := uint64(256+k) << 24 // Q32 value in [1.0, 2.0)
		var frac uint16
		for b := 15; b >= 0; b-- {
			m = (m * m) >> 32
			if m >= (uint64(2) << 32) {
				frac |= 1 << uint(b)
				m >>= 1
			}
		}
		tab[k] = frac
	}
	return tab
}()

func ulog2Q16(x uint32) uint64 {
	if x <= 1 {
		return 0
	}
	e := uint32(31 - bits.LeadingZeros32(x))
	var idx, rem uint32
	if e >= 8 {
		shift := e - 8
		idx = (x >> shift) & 0xff
		if shift > 0 {
			rem = (x & ((1 << shift) - 1)) << (8 - shift)
		}
	} else {
		idx = (x << (8 - e)) & 0xff
	}
	f0 := uint32(log2FracQ16[idx])
	var f1 uint32 = 65536
	if idx < 255 {
		f1 = uint32(log2FracQ16[idx+1])
	}
	frac := f0 + (((f1 - f0) * rem) >> 8)
	return (uint64(e) << 16) + uint64(frac)
}

// EntropyQ16 computes the first-order Shannon entropy of hist (with sum == total)
// in Q16 fixed-point bits/byte (65536 == 1.0 bit/byte; max 524288 == 8.0 bits/byte).
func EntropyQ16(hist *[256]int, total int) uint32 {
	if total <= 1 {
		return 0
	}
	var sumCLogC uint64
	for _, c := range hist {
		if c > 1 {
			sumCLogC += uint64(c) * ulog2Q16(uint32(c))
		}
	}
	totLog := ulog2Q16(uint32(total))
	mean := sumCLogC / uint64(total)
	if mean >= totLog {
		return 0
	}
	return uint32(totLog - mean)
}

// SampleEntropyQ16 returns the sampled first-order Shannon entropy of sample in Q16 bits/byte.
func SampleEntropyQ16(sample []byte) uint32 {
	if len(sample) == 0 {
		return 0
	}
	var h [256]int
	total := 0
	addWin := func(s []byte) {
		for _, b := range s {
			h[b]++
		}
		total += len(s)
	}
	if len(sample) <= 16384 {
		addWin(sample)
	} else {
		const w = 4096
		addWin(sample[:w])
		addWin(sample[len(sample)/3 : len(sample)/3+w])
		addWin(sample[2*len(sample)/3 : 2*len(sample)/3+w])
		addWin(sample[len(sample)-w:])
	}
	return EntropyQ16(&h, total)
}

func zigzagByte(cur, prev byte) byte {
	d := cur - prev
	return (d << 1) ^ uint8(int8(d)>>7)
}

func unzigzagByte(v byte) byte {
	return (v >> 1) ^ (0 - (v & 1))
}

func ValidStride(s uint8) bool {
	return s == 1 || s == 2 || s == 3 || s == 4 || s == 8
}

// DetectStride samples 3 windows across src (len >= 1024) and returns the best stride in {1, 2, 3, 4, 8}
// if ZigZag delta reduces sampled first-order entropy by at least 0.45 bits/byte (29491 in Q16).
func DetectStride(src []byte) uint8 {
	n := len(src)
	if n < 1024 {
		return 0
	}
	var h [6][256]int
	win := min(2048, (n-16)/3)
	if win < 256 {
		return 0
	}
	offsets := [3]int{8, n/2 - win/2, n - win}
	total := 0
	for _, start := range offsets {
		end := start + win
		for i := start; i < end; i++ {
			b := src[i]
			h[0][b]++
			h[1][zigzagByte(b, src[i-1])]++
			h[2][zigzagByte(b, src[i-2])]++
			h[3][zigzagByte(b, src[i-3])]++
			h[4][zigzagByte(b, src[i-4])]++
			h[5][zigzagByte(b, src[i-8])]++
		}
		total += win
	}

	rawEnt := EntropyQ16(&h[0], total)
	bestIdx := 0
	bestEnt := rawEnt
	strides := [6]uint8{0, 1, 2, 3, 4, 8}
	for k := 1; k < 6; k++ {
		e := EntropyQ16(&h[k], total)
		if e < bestEnt {
			bestEnt = e
			bestIdx = k
		}
	}
	const minGainQ16 = 29491 // 0.45 * 65536
	if bestIdx == 0 || rawEnt-bestEnt < minGainQ16 {
		return 0
	}
	return strides[bestIdx]
}

// Encode writes the fixed-stride ZigZag delta transform of src into dst (same length as src).
func Encode(src, dst []byte, stride uint8) []byte {
	n := len(src)
	s := int(stride)
	if cap(dst) < n {
		dst = make([]byte, n)
	} else {
		dst = dst[:n]
	}
	if n <= s || !ValidStride(stride) {
		copy(dst, src)
		return dst
	}
	copy(dst[:s], src[:s])
	i := s
	for ; i+4 <= n; i += 4 {
		dst[i+0] = zigzagByte(src[i+0], src[i+0-s])
		dst[i+1] = zigzagByte(src[i+1], src[i+1-s])
		dst[i+2] = zigzagByte(src[i+2], src[i+2-s])
		dst[i+3] = zigzagByte(src[i+3], src[i+3-s])
	}
	for ; i < n; i++ {
		dst[i] = zigzagByte(src[i], src[i-s])
	}
	return dst
}

// DecodeInPlace inverts Encode in-place on buf.
func DecodeInPlace(buf []byte, stride uint8) bool {
	if !ValidStride(stride) {
		return false
	}
	n := len(buf)
	s := int(stride)
	if n <= s {
		return true
	}
	switch s {
	case 8:
		var a [8]byte
		copy(a[:], buf[:8])
		i := 8
		for ; i+8 <= n; i += 8 {
			a[0] += unzigzagByte(buf[i+0])
			a[1] += unzigzagByte(buf[i+1])
			a[2] += unzigzagByte(buf[i+2])
			a[3] += unzigzagByte(buf[i+3])
			a[4] += unzigzagByte(buf[i+4])
			a[5] += unzigzagByte(buf[i+5])
			a[6] += unzigzagByte(buf[i+6])
			a[7] += unzigzagByte(buf[i+7])
			copy(buf[i:i+8], a[:])
		}
		for ; i < n; i++ {
			buf[i] = buf[i-8] + unzigzagByte(buf[i])
		}
	case 4:
		a0, a1, a2, a3 := buf[0], buf[1], buf[2], buf[3]
		i := 4
		for ; i+4 <= n; i += 4 {
			a0 += unzigzagByte(buf[i+0])
			a1 += unzigzagByte(buf[i+1])
			a2 += unzigzagByte(buf[i+2])
			a3 += unzigzagByte(buf[i+3])
			buf[i+0], buf[i+1], buf[i+2], buf[i+3] = a0, a1, a2, a3
		}
		for ; i < n; i++ {
			buf[i] = buf[i-4] + unzigzagByte(buf[i])
		}
	case 2:
		a0, a1 := buf[0], buf[1]
		i := 2
		for ; i+2 <= n; i += 2 {
			a0 += unzigzagByte(buf[i+0])
			a1 += unzigzagByte(buf[i+1])
			buf[i+0], buf[i+1] = a0, a1
		}
		for ; i < n; i++ {
			buf[i] = buf[i-2] + unzigzagByte(buf[i])
		}
	case 1:
		acc := buf[0]
		for i := 1; i < n; i++ {
			acc += unzigzagByte(buf[i])
			buf[i] = acc
		}
	default:
		for i := s; i < n; i++ {
			buf[i] = buf[i-s] + unzigzagByte(buf[i])
		}
	}
	return true
}
