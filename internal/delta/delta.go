// Package delta implements a fast fixed-stride ZigZag delta pre-filter
// (strides 1, 2, 3, 4, 8) for structured multimedia, audio, image, and numeric tables.
package delta

import "math"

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
// if ZigZag delta reduces sampled first-order entropy by at least 0.45 bits/byte; otherwise returns 0.
func DetectStride(src []byte) uint8 {
	n := len(src)
	if n < 1024 {
		return 0
	}
	var h [6][256]int // 0=raw, 1=s1, 2=s2, 3=s3, 4=s4, 5=s8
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

	inv := 1.0 / float64(total)
	entOf := func(hist *[256]int) float64 {
		var e float64
		for _, c := range hist {
			if c > 0 {
				p := float64(c) * inv
				e -= p * math.Log2(p)
			}
		}
		return e
	}

	rawEnt := entOf(&h[0])
	bestIdx := 0
	bestEnt := rawEnt
	strides := [6]uint8{0, 1, 2, 3, 4, 8}
	for k := 1; k < 6; k++ {
		e := entOf(&h[k])
		if e < bestEnt {
			bestEnt = e
			bestIdx = k
		}
	}
	if bestIdx == 0 || rawEnt-bestEnt < 0.45 {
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
