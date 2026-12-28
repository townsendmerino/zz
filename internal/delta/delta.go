// Package delta implements an entropy-probed fixed-stride (1, 2, 3, 4, 8-byte)
// multi-channel delta and ZigZag residual filter for structured numeric and PCM data,
// using pure-integer Q16 binary-squaring entropy for cross-architecture bit-identity.
package delta

import (
	"encoding/binary"
	"math"
	"math/bits"
)

// log2FracQ16[k] = floor(65536 * log2(1 + k/256)) computed via pure integer binary squaring.
var log2FracQ16 = func() [256]uint16 {
	var tab [256]uint16
	for k := range 256 {
		m := uint64(256+k) << 24 // Q32 value in [1.0, 2.0)
		var frac uint16
		for b := 15; b >= 0; b-- {
			// m is Q32 in [1, 2), so m*m needs up to 66 bits: take the full 128-bit product.
			hi, lo := bits.Mul64(m, m)
			m = hi<<32 | lo>>32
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
			// Scale the bits below the table index to an 8-bit interpolation weight.
			rem = x & ((1 << shift) - 1)
			if shift <= 8 {
				rem <<= 8 - shift
			} else {
				rem >>= shift - 8
			}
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

func ulog2Q16_64(x uint64) uint64 {
	if x <= 1 {
		return 0
	}
	e := uint64(63 - bits.LeadingZeros64(x))
	var idx, rem uint64
	if e >= 8 {
		shift := e - 8
		idx = (x >> shift) & 0xff
		if shift > 0 {
			rem = x & ((1 << shift) - 1)
			if shift <= 8 {
				rem <<= 8 - shift
			} else {
				rem >>= shift - 8
			}
		}
	} else {
		idx = (x << (8 - e)) & 0xff
	}
	f0 := uint64(log2FracQ16[idx])
	var f1 uint64 = 65536
	if idx < 255 {
		f1 = uint64(log2FracQ16[idx+1])
	}
	frac := f0 + (((f1 - f0) * rem) >> 8)
	return (e << 16) + frac
}

// EntropyQ16 computes the first-order Shannon entropy of hist (with sum == total)
// in Q16 fixed-point bits/byte (65536 == 1.0 bit/byte; max 524288 == 8.0 bits/byte).
func EntropyQ16(hist *[256]int, total int) uint32 {
	if total <= 1 {
		return 0
	}
	totU := uint64(total)
	if totU <= math.MaxUint32 {
		var sumCLogC uint64
		for _, c := range hist {
			if c > 1 {
				sumCLogC += uint64(c) * ulog2Q16(uint32(c))
			}
		}
		totLog := ulog2Q16(uint32(totU))
		mean := sumCLogC / totU
		if mean >= totLog {
			return 0
		}
		return uint32(totLog - mean)
	}
	var sumHi, sumLo uint64
	for _, c := range hist {
		if c > 1 {
			hi, lo := bits.Mul64(uint64(c), ulog2Q16_64(uint64(c)))
			var carry uint64
			sumLo, carry = bits.Add64(sumLo, lo, 0)
			sumHi += hi + carry
		}
	}
	totLog := ulog2Q16_64(totU)
	if sumHi >= totU {
		return 0
	}
	mean, _ := bits.Div64(sumHi, sumLo, totU)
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

const (
	hiBits64 = 0x8080808080808080
	loBits64 = 0x0101010101010101
)

func subBytes64(a, b uint64) uint64 {
	return ((a | hiBits64) - (b &^ hiBits64)) ^ ((a ^ ^b) & hiBits64)
}

func addBytes64(a, b uint64) uint64 {
	return ((a &^ hiBits64) + (b &^ hiBits64)) ^ ((a ^ b) & hiBits64)
}

func zigzag64(d uint64) uint64 {
	return ((d << 1) & 0xFEFEFEFEFEFEFEFE) ^ (((d & hiBits64) >> 7) * 0xFF)
}

func unzigzag64(v uint64) uint64 {
	return ((v >> 1) & 0x7F7F7F7F7F7F7F7F) ^ ((v & loBits64) * 0xFF)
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
	curSlice := src[s:]
	prevSlice := src[:n-s]
	outSlice := dst[s:]
	m := len(curSlice)
	i := 0
	for ; i+8 <= m; i += 8 {
		c := binary.LittleEndian.Uint64(curSlice[i:])
		p := binary.LittleEndian.Uint64(prevSlice[i:])
		binary.LittleEndian.PutUint64(outSlice[i:], zigzag64(subBytes64(c, p)))
	}
	for ; i < m; i++ {
		outSlice[i] = zigzagByte(curSlice[i], prevSlice[i])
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
	_ = buf[n-1]
	switch s {
	case 8:
		acc := binary.LittleEndian.Uint64(buf[0:8])
		i := 8
		for ; i+8 <= n; i += 8 {
			acc = addBytes64(acc, unzigzag64(binary.LittleEndian.Uint64(buf[i:])))
			binary.LittleEndian.PutUint64(buf[i:], acc)
		}
		for ; i < n; i++ {
			buf[i] = buf[i-8] + unzigzagByte(buf[i])
		}
	case 4:
		acc := uint64(binary.LittleEndian.Uint32(buf[0:4]))
		i := 4
		for ; i+8 <= n; i += 8 {
			u := unzigzag64(binary.LittleEndian.Uint64(buf[i:]))
			lo := addBytes64(acc, u&0xFFFFFFFF)
			hi := addBytes64(lo, u>>32)
			binary.LittleEndian.PutUint64(buf[i:], lo|(hi<<32))
			acc = hi
		}
		for ; i < n; i++ {
			buf[i] = buf[i-4] + unzigzagByte(buf[i])
		}
	case 2:
		a0, a1 := buf[0], buf[1]
		i := 2
		for ; i+8 <= n; i += 8 {
			u := unzigzag64(binary.LittleEndian.Uint64(buf[i:]))
			a0 += byte(u)
			a1 += byte(u >> 8)
			b0, b1 := a0, a1
			a0 += byte(u >> 16)
			a1 += byte(u >> 24)
			b2, b3 := a0, a1
			a0 += byte(u >> 32)
			a1 += byte(u >> 40)
			b4, b5 := a0, a1
			a0 += byte(u >> 48)
			a1 += byte(u >> 56)
			out := uint64(b0) | uint64(b1)<<8 | uint64(b2)<<16 | uint64(b3)<<24 |
				uint64(b4)<<32 | uint64(b5)<<40 | uint64(a0)<<48 | uint64(a1)<<56
			binary.LittleEndian.PutUint64(buf[i:], out)
		}
		for ; i < n; i++ {
			buf[i] = buf[i-2] + unzigzagByte(buf[i])
		}
	case 1:
		acc := buf[0]
		i := 1
		for ; i+8 <= n; i += 8 {
			u := unzigzag64(binary.LittleEndian.Uint64(buf[i:]))
			acc += byte(u)
			b0 := acc
			acc += byte(u >> 8)
			b1 := acc
			acc += byte(u >> 16)
			b2 := acc
			acc += byte(u >> 24)
			b3 := acc
			acc += byte(u >> 32)
			b4 := acc
			acc += byte(u >> 40)
			b5 := acc
			acc += byte(u >> 48)
			b6 := acc
			acc += byte(u >> 56)
			out := uint64(b0) | uint64(b1)<<8 | uint64(b2)<<16 | uint64(b3)<<24 |
				uint64(b4)<<32 | uint64(b5)<<40 | uint64(b6)<<48 | uint64(acc)<<56
			binary.LittleEndian.PutUint64(buf[i:], out)
		}
		for ; i < n; i++ {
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
