// Package delta implements entropy-probed zero-expansion structured and spatial
// pre-filters for numeric arrays, fixed-width record tables, 16-bit PCM/medical
// signals, and 2D uncompressed rasters, using pure-integer Q16 binary-squaring
// entropy for cross-architecture bit-identity.
package delta

import (
	"encoding/binary"
	"io"
	"math"
	"math/bits"
)

// Filter kinds carried in Spec.Kind.
const (
	KindNone        uint8 = 0
	KindByteDelta   uint8 = 1 // Legacy fixed-stride byte ZigZag delta (Stride in {1, 2, 3, 4, 8}; 1 wire byte)
	KindShuffle     uint8 = 2 // Byte-transpose (Stride in 2..64) + per-plane ZigZag delta Mask (1 + ceil(Stride/8) wire bytes)
	KindWord16Delta uint8 = 3 // 1D little-endian uint16 ZigZag delta + 2-plane byte-transpose (1 wire byte: 0x82)
	Kind2D8         uint8 = 4 // 2D 8-bit MED spatial predictor (3 wire bytes: 0x91 + uint16 LE row width)
	Kind2D16        uint8 = 5 // 2D little-endian uint16 MED spatial predictor + 2-plane byte-transpose (3 wire bytes: 0x92 + uint16 LE row width)
	KindCol32       uint8 = 6 // 4-byte uint32 column transpose (Stride = K in 2..16 cols = 8..64 B) + per-column uint32 ZigZag delta Mask (3 wire bytes: 0xA0+(K-2) + uint16 LE mask)

	wireShuffleBase uint8 = 0x40 // 0x41..0x7F => KindShuffle with Stride = (b - 0x40) + 1 in 2..64
	wireWord16Delta uint8 = 0x82
	wire2D8         uint8 = 0x91
	wire2D16        uint8 = 0x92
	wireCol32Base   uint8 = 0xA0 // 0xA0..0xAE => KindCol32 with Stride = K = (b - 0xA0) + 2 in 2..16

	min2DWidth = 16
	max2DWidth = 16384
)

// Spec describes a zero-expansion bijective structured or spatial delta filter.
// Its zero value (Kind == KindNone) indicates no pre-filter.
type Spec struct {
	Kind   uint8
	Stride uint16 // Byte stride (KindByteDelta/KindShuffle), uint32 column count K (KindCol32), or row pixel width (Kind2D8/Kind2D16)
	Mask   uint64 // Per-plane / per-column delta enable bitmask (KindShuffle, KindCol32)
}

// IsZero reports whether s specifies no pre-filter.
func (s Spec) IsZero() bool { return s.Kind == KindNone }

// AlignUnit returns the natural byte alignment unit of s for aligned sub-block trial sampling.
func (s Spec) AlignUnit() int {
	switch s.Kind {
	case KindByteDelta, KindShuffle:
		if s.Stride >= 1 {
			return int(s.Stride)
		}
	case KindCol32:
		if s.Stride >= 2 {
			return int(s.Stride) * 4
		}
	case KindWord16Delta, Kind2D16:
		return 2
	}
	return 1
}

// Valid reports whether s is a canonical, in-range filter specification.
func (s Spec) Valid() bool {
	switch s.Kind {
	case KindNone:
		return s.Stride == 0 && s.Mask == 0
	case KindByteDelta:
		return ValidStride(uint8(s.Stride)) && s.Stride <= 8 && s.Mask == 0
	case KindShuffle:
		if s.Stride < 2 || s.Stride > 64 {
			return false
		}
		if s.Stride < 64 && (s.Mask>>s.Stride) != 0 {
			return false
		}
		return true
	case KindWord16Delta:
		return s.Stride == 2 && s.Mask == 0
	case Kind2D8, Kind2D16:
		return s.Stride >= min2DWidth && s.Stride <= max2DWidth && s.Mask == 0
	case KindCol32:
		if s.Stride < 2 || s.Stride > 16 {
			return false
		}
		return (s.Mask >> s.Stride) == 0
	default:
		return false
	}
}

// WireLen returns the serialized byte length of s when non-zero (0 when s.IsZero()).
func (s Spec) WireLen() int {
	switch s.Kind {
	case KindNone:
		return 0
	case KindByteDelta, KindWord16Delta:
		return 1
	case KindShuffle:
		return 1 + int((s.Stride+7)/8)
	case Kind2D8, Kind2D16, KindCol32:
		return 3
	default:
		return 0
	}
}

// AppendWire appends the canonical wire representation of a non-zero Spec to dst.
// Legacy KindByteDelta specs write the exact single stride byte {1, 2, 3, 4, 8}.
func (s Spec) AppendWire(dst []byte) []byte {
	switch s.Kind {
	case KindByteDelta:
		return append(dst, uint8(s.Stride))
	case KindShuffle:
		dst = append(dst, wireShuffleBase+uint8(s.Stride-1))
		mBytes := int((s.Stride + 7) / 8)
		for i := range mBytes {
			dst = append(dst, byte(s.Mask>>(8*i)))
		}
		return dst
	case KindWord16Delta:
		return append(dst, wireWord16Delta)
	case Kind2D8:
		return append(dst, wire2D8, byte(s.Stride), byte(s.Stride>>8))
	case Kind2D16:
		return append(dst, wire2D16, byte(s.Stride), byte(s.Stride>>8))
	case KindCol32:
		return append(dst, wireCol32Base+uint8(s.Stride-2), byte(s.Mask), byte(s.Mask>>8))
	default:
		return dst
	}
}

// ReadWire parses a canonical wire-encoded Spec from r.
func ReadWire(r io.ByteReader) (Spec, bool, error) {
	b0, err := r.ReadByte()
	if err != nil {
		return Spec{}, false, err
	}
	switch {
	case ValidStride(b0):
		return Spec{Kind: KindByteDelta, Stride: uint16(b0)}, true, nil
	case b0 >= wireShuffleBase+1 && b0 <= wireShuffleBase+63:
		stride := uint16(b0-wireShuffleBase) + 1
		mBytes := int((stride + 7) / 8)
		var mask uint64
		for i := range mBytes {
			mb, mErr := r.ReadByte()
			if mErr != nil {
				return Spec{}, false, mErr
			}
			mask |= uint64(mb) << (8 * i)
		}
		sp := Spec{Kind: KindShuffle, Stride: stride, Mask: mask}
		if !sp.Valid() {
			return Spec{}, false, nil
		}
		return sp, true, nil
	case b0 == wireWord16Delta:
		return Spec{Kind: KindWord16Delta, Stride: 2}, true, nil
	case b0 == wire2D8 || b0 == wire2D16:
		lo, err1 := r.ReadByte()
		if err1 != nil {
			return Spec{}, false, err1
		}
		hi, err2 := r.ReadByte()
		if err2 != nil {
			return Spec{}, false, err2
		}
		w := uint16(lo) | (uint16(hi) << 8)
		kind := Kind2D8
		if b0 == wire2D16 {
			kind = Kind2D16
		}
		sp := Spec{Kind: kind, Stride: w}
		if !sp.Valid() {
			return Spec{}, false, nil
		}
		return sp, true, nil
	case b0 >= wireCol32Base && b0 <= wireCol32Base+14:
		kCols := uint16(b0-wireCol32Base) + 2
		lo, err1 := r.ReadByte()
		if err1 != nil {
			return Spec{}, false, err1
		}
		hi, err2 := r.ReadByte()
		if err2 != nil {
			return Spec{}, false, err2
		}
		mask := uint64(uint16(lo) | (uint16(hi) << 8))
		sp := Spec{Kind: KindCol32, Stride: kCols, Mask: mask}
		if !sp.Valid() {
			return Spec{}, false, nil
		}
		return sp, true, nil
	default:
		return Spec{}, false, nil
	}
}

// log2FracQ16[k] = floor(65536 * log2(1 + k/256)) computed via pure integer binary squaring.
var log2FracQ16 = func() [256]uint16 {
	var tab [256]uint16
	for k := range 256 {
		m := uint64(256+k) << 24 // Q32 value in [1.0, 2.0)
		var frac uint16
		for b := 15; b >= 0; b-- {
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

// EffectiveSampleEntropyQ16 estimates the post-filter entropy of work in Q16 bits/byte.
// For multi-plane transforms, each contiguous plane/column is measured in its own local window.
func EffectiveSampleEntropyQ16(work []byte, spec Spec) uint32 {
	nPlanes := 1
	switch spec.Kind {
	case KindShuffle, KindCol32:
		nPlanes = int(spec.Stride)
	case KindWord16Delta, Kind2D16:
		nPlanes = 2
	}
	n := len(work)
	if nPlanes <= 1 || n < nPlanes*64 {
		return SampleEntropyQ16(work)
	}
	pLen := (n / (nPlanes * 4)) * 4
	if pLen < 64 {
		return SampleEntropyQ16(work)
	}
	step := max(1, nPlanes/8)
	var acc uint64
	var cnt uint64
	win := min(2048, pLen)
	midOff := (pLen - win) / 2
	for p := 0; p < nPlanes; p += step {
		var h [256]int
		s := work[p*pLen+midOff : p*pLen+midOff+win]
		for _, b := range s {
			h[b]++
		}
		acc += uint64(EntropyQ16(&h, win))
		cnt++
	}
	return uint32(acc / cnt)
}

func zigzagByte(cur, prev byte) byte {
	d := cur - prev
	return (d << 1) ^ uint8(int8(d)>>7)
}

func unzigzagByte(v byte) byte {
	return (v >> 1) ^ (0 - (v & 1))
}

func zigzag16(cur, prev uint16) uint16 {
	d := int16(cur - prev)
	return uint16((d << 1) ^ (d >> 15))
}

func unzigzag16(v uint16) uint16 {
	return (v >> 1) ^ (0 - (v & 1))
}

func zigzag32(cur, prev uint32) uint32 {
	d := int32(cur - prev)
	return uint32((d << 1) ^ (d >> 31))
}

func unzigzag32(v uint32) uint32 {
	return (v >> 1) ^ (0 - (v & 1))
}

func medInt(a, b, c int) int {
	mn, mx := a, b
	if b < a {
		mn, mx = b, a
	}
	if c >= mx {
		return mn
	}
	if c <= mn {
		return mx
	}
	return a + b - c
}

func ValidStride(s uint8) bool {
	return s == 1 || s == 2 || s == 3 || s == 4 || s == 8
}

// DetectStride preserves the legacy 1-byte stride detector over {1, 2, 3, 4, 8}.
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

func evalShuffleCandidate(src []byte, s int) (entQ16 uint32, mask uint64) {
	n := len(src)
	if s < 2 || s > 64 || n < s*64 {
		return math.MaxUint32, 0
	}
	nRecTotal := n / s
	recsPerWin := min(256, max(32, min(4096/s, (nRecTotal-2)/3)))
	if recsPerWin < 16 {
		return math.MaxUint32, 0
	}
	starts := [3]int{
		s,
		((nRecTotal/2 - recsPerWin/2) * s),
		((nRecTotal - recsPerWin) * s),
	}
	if starts[1] < s {
		starts[1] = s
	}
	if starts[2] < s {
		starts[2] = s
	}

	var hRaw, hDel [256]int
	const planeDeltaMinGainQ16 = 6554 // 0.10 bits/byte
	var sumEnt uint64
	samplesPerPlane := recsPerWin * 3

	for c := range s {
		clear(hRaw[:])
		clear(hDel[:])
		for _, base := range starts {
			pos := base + c
			for range recsPerWin {
				cur := src[pos]
				prev := src[pos-s]
				hRaw[cur]++
				hDel[zigzagByte(cur, prev)]++
				pos += s
			}
		}
		eR := EntropyQ16(&hRaw, samplesPerPlane)
		eD := EntropyQ16(&hDel, samplesPerPlane)
		if eD+planeDeltaMinGainQ16 < eR {
			sumEnt += uint64(eD)
			mask |= uint64(1) << uint(c)
		} else {
			sumEnt += uint64(eR)
		}
	}
	return uint32(sumEnt / uint64(s)), mask
}

func evalCol32Candidate(src []byte, kCols int) (entQ16 uint32, mask uint64) {
	s := kCols * 4
	n := len(src)
	if kCols < 2 || kCols > 16 || n < s*64 {
		return math.MaxUint32, 0
	}
	nRecTotal := n / s
	recsPerWin := min(256, max(32, min(4096/s, (nRecTotal-2)/3)))
	if recsPerWin < 16 {
		return math.MaxUint32, 0
	}
	starts := [3]int{
		s,
		(nRecTotal/2 - recsPerWin/2) * s,
		(nRecTotal - recsPerWin) * s,
	}
	if starts[1] < s {
		starts[1] = s
	}
	if starts[2] < s {
		starts[2] = s
	}

	var hRaw, hDel [4][256]int
	const colDeltaMinGainQ16 = 6554 // 0.10 bits/byte
	var sumEnt uint64
	samples := recsPerWin * 3

	for c := range kCols {
		for b := range 4 {
			clear(hRaw[b][:])
			clear(hDel[b][:])
		}
		for _, base := range starts {
			pos := base + c*4
			for range recsPerWin {
				cur := binary.LittleEndian.Uint32(src[pos:])
				prev := binary.LittleEndian.Uint32(src[pos-s:])
				z := zigzag32(cur, prev)
				hRaw[0][byte(cur)]++
				hRaw[1][byte(cur>>8)]++
				hRaw[2][byte(cur>>16)]++
				hRaw[3][byte(cur>>24)]++
				hDel[0][byte(z)]++
				hDel[1][byte(z>>8)]++
				hDel[2][byte(z>>16)]++
				hDel[3][byte(z>>24)]++
				pos += s
			}
		}
		var eR, eD uint64
		for b := range 4 {
			eR += uint64(EntropyQ16(&hRaw[b], samples))
			eD += uint64(EntropyQ16(&hDel[b], samples))
		}
		eR /= 4
		eD /= 4
		if eD+colDeltaMinGainQ16 < eR {
			sumEnt += eD
			mask |= uint64(1) << uint(c)
		} else {
			sumEnt += eR
		}
	}
	return uint32(sumEnt / uint64(kCols)), mask
}

func evalWord16Candidate(src []byte) uint32 {
	nWords := len(src) / 2
	if nWords < 512 {
		return math.MaxUint32
	}
	winW := min(1024, (nWords-2)/3)
	starts := [3]int{1, nWords/2 - winW/2, nWords - winW}
	var hLo, hHi [256]int
	tot := 0
	for _, st := range starts {
		end := st + winW
		for k := st; k < end; k++ {
			cur := binary.LittleEndian.Uint16(src[2*k:])
			prev := binary.LittleEndian.Uint16(src[2*(k-1):])
			z := zigzag16(cur, prev)
			hLo[byte(z)]++
			hHi[byte(z>>8)]++
		}
		tot += winW
	}
	return (EntropyQ16(&hLo, tot) + EntropyQ16(&hHi, tot)) / 2
}

func detect2DRaster(src []byte, try8, try16 bool) (bestSpec Spec, bestEnt uint32) {
	bestEnt = math.MaxUint32
	n := len(src)
	if n < 32768 {
		return
	}

	if try16 {
		nWords := n / 2
		maxW := min(4096, nWords/6)
		if maxW >= min2DWidth {
			// Gather up to 48 active-gradient word indices (cur != prev) across the interior of src
			// so constant black borders around MRI/CT/sprite images cannot alias at small widths.
			const maxProbes = 48
			var probeIdx [maxProbes]int
			var probeVal [maxProbes]int
			nProbes := 0
			loIdx := maxW + 4
			hiIdx := nWords - 4
			if hiIdx > loIdx+64 {
				scanStep := max(1, (hiIdx-loIdx)/(maxProbes*8))
				for idx := loIdx; idx < hiIdx && nProbes < maxProbes; idx += scanStep {
					cur := int(binary.LittleEndian.Uint16(src[2*idx:]))
					prev := int(binary.LittleEndian.Uint16(src[2*(idx-1):]))
					if cur != prev {
						probeIdx[nProbes] = idx
						probeVal[nProbes] = cur
						nProbes++
					}
				}
			}
			if nProbes >= 16 {
				var topW [2]int
				topCost := [2]uint64{math.MaxUint64, math.MaxUint64}
				for w := min2DWidth; w <= maxW; w++ {
					var cost uint64
					for p := range nProbes {
						up := int(binary.LittleEndian.Uint16(src[2*(probeIdx[p]-w):]))
						d := probeVal[p] - up
						if d < 0 {
							d = -d
						}
						cost += uint64(d)
					}
					if cost < topCost[0] {
						if topW[0] != 0 && w%topW[0] != 0 {
							topCost[1], topW[1] = topCost[0], topW[0]
						}
						topCost[0], topW[0] = cost, w
					} else if cost < topCost[1] && (topW[0] == 0 || w%topW[0] != 0) {
						topCost[1], topW[1] = cost, w
					}
				}
				// Evaluate entropy across 3 interior windows so framed images are scored over active regions too.
				winW := min(2048, (nWords-(maxW+8))/3)
				if winW >= 256 {
					starts := [3]int{
						maxW + 4,
						max(maxW+4, nWords/2-winW/2),
						max(maxW+4, nWords-winW-2),
					}
					candsW := [5]int{topW[0], topW[0] * 2, topW[0] + 1, topW[0] - 1, topW[1]}
					for ci, w := range candsW {
						if w < min2DWidth || w > maxW {
							continue
						}
						dupW := false
						for cj := range ci {
							if candsW[cj] == w {
								dupW = true
								break
							}
						}
						if dupW {
							continue
						}
						var hLo, hHi [256]int
						tot := 0
						for _, st := range starts {
							for k := st; k < st+winW; k++ {
								cur := binary.LittleEndian.Uint16(src[2*k:])
								left := int(binary.LittleEndian.Uint16(src[2*(k-1):]))
								up := int(binary.LittleEndian.Uint16(src[2*(k-w):]))
								upL := int(binary.LittleEndian.Uint16(src[2*(k-w-1):]))
								pred := uint16(medInt(left, up, upL))
								z := zigzag16(cur, pred)
								hLo[byte(z)]++
								hHi[byte(z>>8)]++
							}
							tot += winW
						}
						e := (EntropyQ16(&hLo, tot) + EntropyQ16(&hHi, tot)) / 2
						if e < bestEnt {
							bestEnt = e
							bestSpec = Spec{Kind: Kind2D16, Stride: uint16(w)}
						}
					}
				}
			}
		}
	}

	if try8 {
		maxW := min(4096, n/6)
		if maxW >= min2DWidth {
			const maxProbes = 48
			var probeIdx [maxProbes]int
			var probeVal [maxProbes]int
			nProbes := 0
			loIdx := maxW + 4
			hiIdx := n - 4
			if hiIdx > loIdx+64 {
				scanStep := max(1, (hiIdx-loIdx)/(maxProbes*8))
				for idx := loIdx; idx < hiIdx && nProbes < maxProbes; idx += scanStep {
					cur := int(src[idx])
					prev := int(src[idx-1])
					if cur != prev {
						probeIdx[nProbes] = idx
						probeVal[nProbes] = cur
						nProbes++
					}
				}
			}
			if nProbes >= 16 {
				var topW [2]int
				topCost := [2]uint64{math.MaxUint64, math.MaxUint64}
				for w := min2DWidth; w <= maxW; w++ {
					var cost uint64
					for p := range nProbes {
						d := probeVal[p] - int(src[probeIdx[p]-w])
						if d < 0 {
							d = -d
						}
						cost += uint64(d)
					}
					if cost < topCost[0] {
						if topW[0] != 0 && w%topW[0] != 0 {
							topCost[1], topW[1] = topCost[0], topW[0]
						}
						topCost[0], topW[0] = cost, w
					} else if cost < topCost[1] && (topW[0] == 0 || w%topW[0] != 0) {
						topCost[1], topW[1] = cost, w
					}
				}
				winN := min(2048, (n-(maxW+8))/3)
				if winN >= 256 {
					starts := [3]int{
						maxW + 4,
						max(maxW+4, n/2-winN/2),
						max(maxW+4, n-winN-2),
					}
					candsW := [5]int{topW[0], topW[0] * 2, topW[0] + 1, topW[0] - 1, topW[1]}
					for ci, w := range candsW {
						if w < min2DWidth || w > maxW {
							continue
						}
						dupW := false
						for cj := range ci {
							if candsW[cj] == w {
								dupW = true
								break
							}
						}
						if dupW {
							continue
						}
						var h [256]int
						tot := 0
						for _, st := range starts {
							for k := st; k < st+winN; k++ {
								pred := byte(medInt(int(src[k-1]), int(src[k-w]), int(src[k-w-1])))
								h[zigzagByte(src[k], pred)]++
							}
							tot += winN
						}
						e := EntropyQ16(&h, tot)
						if e < bestEnt {
							bestEnt = e
							bestSpec = Spec{Kind: Kind2D8, Stride: uint16(w)}
						}
					}
				}
			}
		}
	}

	return bestSpec, bestEnt
}

// DetectSpec probes src (len >= 1024) in L1-resident windows and returns up to two ranked
// candidate pre-filter specifications (Primary, Fallback). Callers validate multi-plane
// candidates with a fast sub-block LZ/Quick probe so no block ever regresses vs. raw LZ.
func DetectSpec(src []byte) Spec {
	pri, _ := DetectCandidates(src)
	return pri
}

// DetectCandidates returns the top pre-filter candidate and an optional secondary candidate
// (such as 4-byte KindCol32 alongside 1-byte KindShuffle, or legacy KindByteDelta).
func DetectCandidates(src []byte) (primary Spec, secondary Spec) {
	n := len(src)
	if n < 1024 {
		return Spec{}, Spec{}
	}
	win := min(2048, (n-128)/3)
	if win < 256 {
		if ds := DetectStride(src); ds != 0 {
			return Spec{Kind: KindByteDelta, Stride: uint16(ds)}, Spec{}
		}
		return Spec{}, Spec{}
	}

	var h [6][256]int
	offsets := [3]int{64, n/2 - win/2, n - win}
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
	const minByteDeltaGainQ16 = 29491 // 0.45 * 65536
	const minShuffleGainQ16 = 45875   // 0.70 * 65536
	const minExtraOverLegacy = 16384  // 0.25 * 65536

	var legacySpec Spec
	legacyEnt := rawEnt
	strides := [6]uint8{0, 1, 2, 3, 4, 8}
	var ent1, ent2 uint32 = rawEnt, rawEnt
	for k := 1; k < 6; k++ {
		e := EntropyQ16(&h[k], total)
		if k == 1 {
			ent1 = e
		} else if k == 2 {
			ent2 = e
		}
		if e < legacyEnt && rawEnt-e >= minByteDeltaGainQ16 {
			legacyEnt = e
			legacySpec = Spec{Kind: KindByteDelta, Stride: uint16(strides[k])}
		}
	}

	bestSpec := legacySpec
	bestEnt := legacyEnt
	secondSpec := legacySpec

	if n >= 4096 {
		var lagHits [65]uint16
		probePerWin := min(128, win/4)
		for _, start := range offsets {
			for p := range probePerWin {
				idx := start + p*4
				b := src[idx]
				bHi := b & 0xF0
				for s := 2; s <= 64; s++ {
					prev := src[idx-s]
					if prev == b {
						lagHits[s] += 3
					} else if (prev & 0xF0) == bHi {
						lagHits[s]++
					}
				}
			}
		}
		var topS [2]int
		var topScore [2]uint16
		var baseAvg uint32
		for s := 2; s <= 64; s++ {
			baseAvg += uint32(lagHits[s])
		}
		baseAvg /= 63
		for s := 2; s <= 64; s++ {
			sc := lagHits[s]
			if uint32(sc) <= baseAvg+uint32(probePerWin)/2 {
				continue
			}
			if topS[0] >= 2 && s%topS[0] == 0 && uint32(sc)*100 <= uint32(topScore[0])*106 {
				continue
			}
			if sc > topScore[0] {
				topScore[1], topS[1] = topScore[0], topS[0]
				topScore[0], topS[0] = sc, s
			} else if sc > topScore[1] && (topS[0] == 0 || s%topS[0] != 0) {
				topScore[1], topS[1] = sc, s
			}
		}
		cands := [4]int{topS[0], topS[1], 4, 8}
		var bestColSpec Spec
		bestColEnt := uint32(math.MaxUint32)
		for i, s := range cands {
			if s < 2 {
				continue
			}
			dup := false
			for j := range i {
				if cands[j] == s {
					dup = true
					break
				}
			}
			if dup {
				continue
			}
			if s >= 8 && (s&3) == 0 {
				eCol, cMask := evalCol32Candidate(src, s/4)
				if eCol < rawEnt && rawEnt-eCol >= minShuffleGainQ16 && eCol < bestColEnt {
					bestColEnt = eCol
					bestColSpec = Spec{Kind: KindCol32, Stride: uint16(s / 4), Mask: cMask}
				}
			}
			eShuf, mask := evalShuffleCandidate(src, s)
			if eShuf < rawEnt && rawEnt-eShuf >= minShuffleGainQ16 && eShuf+minExtraOverLegacy < legacyEnt && eShuf < bestEnt {
				bestEnt = eShuf
				bestSpec = Spec{Kind: KindShuffle, Stride: uint16(s), Mask: mask}
			}
		}
		// Prefer 4-byte column transpose as primary when record stride is a multiple of 4 (>= 8B)
		// because it preserves 4-byte LZ77 value repeats, keeping 1-byte Shuffle as secondary.
		if !bestColSpec.IsZero() && bestColEnt+minExtraOverLegacy < legacyEnt {
			if bestSpec.Kind == KindShuffle {
				secondSpec = bestSpec
			}
			bestSpec = bestColSpec
			bestEnt = min(bestEnt, bestColEnt)
		}
	}

	const horizGateQ16 = 22938 // 0.35 * 65536
	smooth8 := ent1 < rawEnt && rawEnt-ent1 >= horizGateQ16
	smooth16 := ent2 < rawEnt && rawEnt-ent2 >= horizGateQ16
	if smooth16 {
		eW16 := evalWord16Candidate(src)
		if eW16 < rawEnt && rawEnt-eW16 >= minByteDeltaGainQ16 && eW16+minExtraOverLegacy < legacyEnt && eW16 < bestEnt {
			secondSpec = bestSpec
			bestEnt = eW16
			bestSpec = Spec{Kind: KindWord16Delta, Stride: 2}
		}
	}
	if (smooth8 || smooth16) && n >= 32768 {
		sp2D, e2D := detect2DRaster(src, smooth8, smooth16)
		if !sp2D.IsZero() && e2D < rawEnt && rawEnt-e2D >= minShuffleGainQ16 {
			if e2D <= bestEnt {
				secondSpec = bestSpec
				bestEnt = e2D
				bestSpec = sp2D
			} else {
				secondSpec = sp2D
			}
		}
	}

	if secondSpec == bestSpec {
		secondSpec = legacySpec
		if secondSpec == bestSpec {
			secondSpec = Spec{}
		}
	}
	return bestSpec, secondSpec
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

// Encode writes the legacy fixed-stride ZigZag delta transform of src into dst (same length as src).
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

// DecodeInPlace inverts legacy fixed-stride Encode in-place on buf.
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

func encodePlaceDelta1InPlace(plane []byte) {
	n := len(plane)
	if n <= 1 {
		return
	}
	prev := plane[0]
	for i := 1; i < n; i++ {
		cur := plane[i]
		plane[i] = zigzagByte(cur, prev)
		prev = cur
	}
}

// EncodeSpec applies spec to src and writes len(src) transformed bytes into dst.
func EncodeSpec(src, dst []byte, spec Spec) []byte {
	n := len(src)
	if cap(dst) < n {
		dst = make([]byte, n)
	} else {
		dst = dst[:n]
	}
	if !spec.Valid() || spec.Kind == KindNone {
		copy(dst, src)
		return dst
	}

	switch spec.Kind {
	case KindByteDelta:
		return Encode(src, dst, uint8(spec.Stride))

	case KindShuffle:
		s := int(spec.Stride)
		nRec := n / s
		if nRec <= 1 {
			copy(dst, src)
			return dst
		}
		body := nRec * s
		switch s {
		case 2:
			p0 := dst[0:nRec]
			p1 := dst[nRec : 2*nRec]
			for r := range nRec {
				u := binary.LittleEndian.Uint16(src[2*r:])
				p0[r] = byte(u)
				p1[r] = byte(u >> 8)
			}
		case 4:
			p0 := dst[0:nRec]
			p1 := dst[nRec : 2*nRec]
			p2 := dst[2*nRec : 3*nRec]
			p3 := dst[3*nRec : 4*nRec]
			for r := range nRec {
				u := binary.LittleEndian.Uint32(src[4*r:])
				p0[r] = byte(u)
				p1[r] = byte(u >> 8)
				p2[r] = byte(u >> 16)
				p3[r] = byte(u >> 24)
			}
		case 8:
			p0 := dst[0:nRec]
			p1 := dst[nRec : 2*nRec]
			p2 := dst[2*nRec : 3*nRec]
			p3 := dst[3*nRec : 4*nRec]
			p4 := dst[4*nRec : 5*nRec]
			p5 := dst[5*nRec : 6*nRec]
			p6 := dst[6*nRec : 7*nRec]
			p7 := dst[7*nRec : 8*nRec]
			for r := range nRec {
				u := binary.LittleEndian.Uint64(src[8*r:])
				p0[r] = byte(u)
				p1[r] = byte(u >> 8)
				p2[r] = byte(u >> 16)
				p3[r] = byte(u >> 24)
				p4[r] = byte(u >> 32)
				p5[r] = byte(u >> 40)
				p6[r] = byte(u >> 48)
				p7[r] = byte(u >> 56)
			}
		default:
			const tile = 256
			for r0 := 0; r0 < nRec; r0 += tile {
				rEnd := min(nRec, r0+tile)
				for r := r0; r < rEnd; r++ {
					rec := src[r*s : (r+1)*s]
					for c := range s {
						dst[c*nRec+r] = rec[c]
					}
				}
			}
		}
		if spec.Mask != 0 {
			for c := range s {
				if (spec.Mask & (uint64(1) << uint(c))) != 0 {
					encodePlaceDelta1InPlace(dst[c*nRec : (c+1)*nRec])
				}
			}
		}
		if body < n {
			copy(dst[body:], src[body:])
		}
		return dst

	case KindCol32:
		kCols := int(spec.Stride)
		s := kCols * 4
		nRec := n / s
		if nRec <= 1 {
			copy(dst, src)
			return dst
		}
		body := nRec * s
		colBytes := nRec * 4
		const tile = 256
		for r0 := 0; r0 < nRec; r0 += tile {
			rEnd := min(nRec, r0+tile)
			for r := r0; r < rEnd; r++ {
				rec := src[r*s : (r+1)*s]
				for c := range kCols {
					u := binary.LittleEndian.Uint32(rec[c*4:])
					binary.LittleEndian.PutUint32(dst[c*colBytes+r*4:], u)
				}
			}
		}
		if spec.Mask != 0 {
			for c := range kCols {
				if (spec.Mask & (uint64(1) << uint(c))) != 0 {
					col := dst[c*colBytes : (c+1)*colBytes]
					prev := binary.LittleEndian.Uint32(col[0:4])
					for r := 1; r < nRec; r++ {
						cur := binary.LittleEndian.Uint32(col[r*4:])
						binary.LittleEndian.PutUint32(col[r*4:], zigzag32(cur, prev))
						prev = cur
					}
				}
			}
		}
		if body < n {
			copy(dst[body:], src[body:])
		}
		return dst

	case KindWord16Delta:
		nWords := n / 2
		if nWords <= 1 {
			copy(dst, src)
			return dst
		}
		lo := dst[:nWords]
		hi := dst[nWords : 2*nWords]
		prev := binary.LittleEndian.Uint16(src[0:2])
		lo[0] = byte(prev)
		hi[0] = byte(prev >> 8)
		for k := 1; k < nWords; k++ {
			cur := binary.LittleEndian.Uint16(src[2*k:])
			z := zigzag16(cur, prev)
			lo[k] = byte(z)
			hi[k] = byte(z >> 8)
			prev = cur
		}
		if 2*nWords < n {
			dst[2*nWords] = src[2*nWords]
		}
		return dst

	case Kind2D8:
		w := int(spec.Stride)
		if n <= w+1 {
			copy(dst, src)
			return dst
		}
		dst[0] = src[0]
		for i := 1; i < w; i++ {
			dst[i] = zigzagByte(src[i], src[i-1])
		}
		dst[w] = zigzagByte(src[w], src[0])
		for i := w + 1; i < n; i++ {
			pred := byte(medInt(int(src[i-1]), int(src[i-w]), int(src[i-w-1])))
			dst[i] = zigzagByte(src[i], pred)
		}
		return dst

	case Kind2D16:
		w := int(spec.Stride)
		nWords := n / 2
		if nWords <= w+1 {
			copy(dst, src)
			return dst
		}
		lo := dst[:nWords]
		hi := dst[nWords : 2*nWords]
		w0 := binary.LittleEndian.Uint16(src[0:2])
		lo[0] = byte(w0)
		hi[0] = byte(w0 >> 8)
		prev := w0
		for k := 1; k < w; k++ {
			cur := binary.LittleEndian.Uint16(src[2*k:])
			z := zigzag16(cur, prev)
			lo[k] = byte(z)
			hi[k] = byte(z >> 8)
			prev = cur
		}
		wRow := binary.LittleEndian.Uint16(src[2*w:])
		zRow := zigzag16(wRow, w0)
		lo[w] = byte(zRow)
		hi[w] = byte(zRow >> 8)
		for k := w + 1; k < nWords; k++ {
			cur := binary.LittleEndian.Uint16(src[2*k:])
			left := int(binary.LittleEndian.Uint16(src[2*(k-1):]))
			up := int(binary.LittleEndian.Uint16(src[2*(k-w):]))
			upL := int(binary.LittleEndian.Uint16(src[2*(k-w-1):]))
			pred := uint16(medInt(left, up, upL))
			z := zigzag16(cur, pred)
			lo[k] = byte(z)
			hi[k] = byte(z >> 8)
		}
		if 2*nWords < n {
			dst[2*nWords] = src[2*nWords]
		}
		return dst
	}
	copy(dst, src)
	return dst
}

func ensureScratchCopy(scratch *[]byte, src []byte) []byte {
	n := len(src)
	if scratch == nil {
		cp := make([]byte, n)
		copy(cp, src)
		return cp
	}
	buf := *scratch
	if cap(buf) < n {
		buf = make([]byte, n)
	} else {
		buf = buf[:n]
	}
	copy(buf, src)
	*scratch = buf
	return buf
}

// DecodeSpecInPlace inverts EncodeSpec in-place on buf, borrowing *scratch when plane unshuffling is needed.
func DecodeSpecInPlace(buf []byte, spec Spec, scratch *[]byte) bool {
	if !spec.Valid() {
		return false
	}
	n := len(buf)
	switch spec.Kind {
	case KindNone:
		return true
	case KindByteDelta:
		return DecodeInPlace(buf, uint8(spec.Stride))

	case KindShuffle:
		s := int(spec.Stride)
		nRec := n / s
		if nRec <= 1 {
			return true
		}
		body := nRec * s
		if spec.Mask != 0 {
			for c := range s {
				if (spec.Mask & (uint64(1) << uint(c))) != 0 {
					DecodeInPlace(buf[c*nRec:(c+1)*nRec], 1)
				}
			}
		}
		tmp := ensureScratchCopy(scratch, buf[:body])
		switch s {
		case 2:
			p0 := tmp[0:nRec]
			p1 := tmp[nRec : 2*nRec]
			for r := range nRec {
				binary.LittleEndian.PutUint16(buf[2*r:], uint16(p0[r])|(uint16(p1[r])<<8))
			}
		case 4:
			p0 := tmp[0:nRec]
			p1 := tmp[nRec : 2*nRec]
			p2 := tmp[2*nRec : 3*nRec]
			p3 := tmp[3*nRec : 4*nRec]
			for r := range nRec {
				u := uint32(p0[r]) | (uint32(p1[r]) << 8) | (uint32(p2[r]) << 16) | (uint32(p3[r]) << 24)
				binary.LittleEndian.PutUint32(buf[4*r:], u)
			}
		case 8:
			p0 := tmp[0:nRec]
			p1 := tmp[nRec : 2*nRec]
			p2 := tmp[2*nRec : 3*nRec]
			p3 := tmp[3*nRec : 4*nRec]
			p4 := tmp[4*nRec : 5*nRec]
			p5 := tmp[5*nRec : 6*nRec]
			p6 := tmp[6*nRec : 7*nRec]
			p7 := tmp[7*nRec : 8*nRec]
			for r := range nRec {
				u := uint64(p0[r]) | (uint64(p1[r]) << 8) | (uint64(p2[r]) << 16) | (uint64(p3[r]) << 24) |
					(uint64(p4[r]) << 32) | (uint64(p5[r]) << 40) | (uint64(p6[r]) << 48) | (uint64(p7[r]) << 56)
				binary.LittleEndian.PutUint64(buf[8*r:], u)
			}
		default:
			const tile = 256
			for r0 := 0; r0 < nRec; r0 += tile {
				rEnd := min(nRec, r0+tile)
				for r := r0; r < rEnd; r++ {
					rec := buf[r*s : (r+1)*s]
					for c := range s {
						rec[c] = tmp[c*nRec+r]
					}
				}
			}
		}
		return true

	case KindCol32:
		kCols := int(spec.Stride)
		s := kCols * 4
		nRec := n / s
		if nRec <= 1 {
			return true
		}
		body := nRec * s
		colBytes := nRec * 4
		if spec.Mask != 0 {
			for c := range kCols {
				if (spec.Mask & (uint64(1) << uint(c))) != 0 {
					col := buf[c*colBytes : (c+1)*colBytes]
					acc := binary.LittleEndian.Uint32(col[0:4])
					for r := 1; r < nRec; r++ {
						acc += unzigzag32(binary.LittleEndian.Uint32(col[r*4:]))
						binary.LittleEndian.PutUint32(col[r*4:], acc)
					}
				}
			}
		}
		tmp := ensureScratchCopy(scratch, buf[:body])
		const tile = 256
		for r0 := 0; r0 < nRec; r0 += tile {
			rEnd := min(nRec, r0+tile)
			for r := r0; r < rEnd; r++ {
				rec := buf[r*s : (r+1)*s]
				for c := range kCols {
					u := binary.LittleEndian.Uint32(tmp[c*colBytes+r*4:])
					binary.LittleEndian.PutUint32(rec[c*4:], u)
				}
			}
		}
		return true

	case KindWord16Delta:
		nWords := n / 2
		if nWords <= 1 {
			return true
		}
		tmp := ensureScratchCopy(scratch, buf[:2*nWords])
		lo := tmp[:nWords]
		hi := tmp[nWords : 2*nWords]
		acc := uint16(lo[0]) | (uint16(hi[0]) << 8)
		binary.LittleEndian.PutUint16(buf[0:2], acc)
		for k := 1; k < nWords; k++ {
			z := uint16(lo[k]) | (uint16(hi[k]) << 8)
			acc += unzigzag16(z)
			binary.LittleEndian.PutUint16(buf[2*k:], acc)
		}
		return true

	case Kind2D8:
		w := int(spec.Stride)
		if n <= w+1 {
			return true
		}
		for i := 1; i < w; i++ {
			buf[i] = buf[i-1] + unzigzagByte(buf[i])
		}
		buf[w] = buf[0] + unzigzagByte(buf[w])
		for i := w + 1; i < n; i++ {
			pred := byte(medInt(int(buf[i-1]), int(buf[i-w]), int(buf[i-w-1])))
			buf[i] = pred + unzigzagByte(buf[i])
		}
		return true

	case Kind2D16:
		w := int(spec.Stride)
		nWords := n / 2
		if nWords <= w+1 {
			return true
		}
		tmp := ensureScratchCopy(scratch, buf[:2*nWords])
		lo := tmp[:nWords]
		hi := tmp[nWords : 2*nWords]
		w0 := uint16(lo[0]) | (uint16(hi[0]) << 8)
		binary.LittleEndian.PutUint16(buf[0:2], w0)
		acc := w0
		for k := 1; k < w; k++ {
			z := uint16(lo[k]) | (uint16(hi[k]) << 8)
			acc += unzigzag16(z)
			binary.LittleEndian.PutUint16(buf[2*k:], acc)
		}
		zRow := uint16(lo[w]) | (uint16(hi[w]) << 8)
		binary.LittleEndian.PutUint16(buf[2*w:], w0+unzigzag16(zRow))
		for k := w + 1; k < nWords; k++ {
			left := int(binary.LittleEndian.Uint16(buf[2*(k-1):]))
			up := int(binary.LittleEndian.Uint16(buf[2*(k-w):]))
			upL := int(binary.LittleEndian.Uint16(buf[2*(k-w-1):]))
			pred := uint16(medInt(left, up, upL))
			z := uint16(lo[k]) | (uint16(hi[k]) << 8)
			binary.LittleEndian.PutUint16(buf[2*k:], pred+unzigzag16(z))
		}
		return true
	}
	return false
}
