// Package cdf implements 16-symbol adaptive cumulative distribution functions (Cdf16),
// integer fixed-point online EM probability mixing, and a 4-way interleaved 32-bit rANS
// entropy coder (Duda, Asymmetric Numeral Systems) with bit-identical pure-Go,
// ARM64 NEON, and AMD64 AVX2 backends.
package cdf

import (
	"encoding/binary"
	"math/bits"
	"unsafe"
)

const (
	ProbBits  = 15
	ProbOne   = 1 << ProbBits
	Floor     = 16
	WeightSum = 65536 - 2*16*Floor
	RansLow   = 1 << 16
	Slack     = 64
	rawBase   = 0x7ff0
)

// Cdf16 holds 16 cumulative probabilities in 1/32768.
// Lane 0 is a warm-up counter (0..32767) and is masked to 0 when mixing.
type Cdf16 struct {
	C [16]uint16
}

// CdfByte models one byte as a high nibble + 16 conditional low-nibble models.
type CdfByte struct {
	High Cdf16
	Low  [16]Cdf16
}

var (
	NewCdf16 = func() Cdf16 {
		var m Cdf16
		for i := range 16 {
			m.C[i] = uint16(i * 2048)
		}
		return m
	}()

	stepTable = func() [16][16]int16 {
		var t [16][16]int16
		for s := range 16 {
			for i := range 16 {
				if i > s || i == 0 {
					t[s][i] = 32767
				}
			}
		}
		return t
	}()

	rateShifts = func() [8][32]uint8 {
		var all [8][32]uint8
		for steady := range 8 {
			for i := range 32 {
				var r int
				switch {
				case i < 8:
					r = 1
				case i < 22:
					r = 2
				case i < 26:
					r = 3
				case i < 29:
					r = 4
				case i == 29:
					r = 5
				default:
					r = 7
				}
				if r > steady {
					r = steady
				}
				all[steady][i] = uint8(r)
			}
		}
		return all
	}()

	// rcpTable[f] = ceil(2^63 / f) for f in 1..ProbOne (32768).
	// For every uint32 y and every f in 1..32768, the high 64 bits of (uint64(y)<<1) * rcpTable[f]
	// equal floor(y / f) identically (zero approximation error), replacing 15..26-cycle hardware UDIV/DIVL
	// in Collector.Flush with a 1-cycle pipelined UMULH/MULQ.
	rcpTable = func() [ProbOne + 1]uint64 {
		var t [ProbOne + 1]uint64
		for f := uint64(1); f <= ProbOne; f++ {
			t[f] = ((uint64(1) << 63) + f - 1) / f
		}
		return t
	}()
)

func (m *Cdf16) Reset() {
	*m = NewCdf16
}

func (b *CdfByte) Reset() {
	b.High = NewCdf16
	for i := range b.Low {
		b.Low[i] = NewCdf16
	}
}

func ResetSlice(models []Cdf16) {
	for i := range models {
		models[i] = NewCdf16
	}
}

// AdaptScalar is the reference scalar implementation of Adapt, exposed for cross-backend testing.
func AdaptScalar(m *Cdf16, s uint32, rate uint64) {
	st := &stepTable[s&15]
	for i := range 16 {
		v := int32(m.C[i])
		t := int32(st[i])
		m.C[i] = uint16(v + ((t - v) >> rate))
	}
}

// AdaptWarmScalar is the reference scalar implementation of AdaptWarm.
func AdaptWarmScalar(m *Cdf16, s uint32, steady uint8) {
	r := uint64(rateShifts[steady&7][(m.C[0]>>10)&31])
	AdaptScalar(m, s, r)
}

// Weights holds integer fixed-point EM mixture weights for up to 4 Cdf16 models.
type Weights struct {
	W [4]uint16
	N int
}

const totalWeight = uint32(WeightSum - 16)

func NewWeights(n int) Weights {
	var w Weights
	w.N = n
	base := uint16(totalWeight / uint32(n))
	rem := uint16(totalWeight - uint32(base)*uint32(n))
	for i := range n {
		w.W[i] = base
	}
	w.W[0] += rem
	return w
}

func modelProbU64(m *Cdf16, s uint32) uint64 {
	s &= 15
	var lo uint32
	if s > 0 {
		lo = uint32(m.C[s])
	}
	hi := uint32(ProbOne)
	if s < 15 {
		hi = uint32(m.C[s+1])
	}
	return uint64(hi - lo)
}

func (w *Weights) Learn2(m0, m1 *Cdf16, s uint32, rateShift uint32) {
	const mainW = (uint64(totalWeight) * 63) / 64
	const uniW = (uint64(totalWeight) - mainW) / 2
	s0 := uint64(w.W[0]) * modelProbU64(m0, s)
	s1 := uint64(w.W[1]) * modelProbU64(m1, s)
	rateShift = min(rateShift, 7)
	sum := s0 + s1 + 1
	t0 := uint32((s0*mainW)/sum + uniW)
	t1 := totalWeight - t0
	w0 := uint32(w.W[0]) - (uint32(w.W[0]) >> rateShift) + (t0 >> rateShift)
	w1 := totalWeight - w0
	w.W[0] = uint16(w0)
	w.W[1] = uint16(w1)
	_ = t1
}

func (w *Weights) Learn3(m0, m1, m2 *Cdf16, s uint32, rateShift uint32) {
	rateShift = min(rateShift, 7)
	const mainW = (uint64(totalWeight) * 63) / 64
	const uniW = (uint64(totalWeight) - mainW) / 3
	s0 := uint64(w.W[0]) * modelProbU64(m0, s)
	s1 := uint64(w.W[1]) * modelProbU64(m1, s)
	s2 := uint64(w.W[2]) * modelProbU64(m2, s)
	sum := s0 + s1 + s2 + 1
	t0 := uint32((s0*mainW)/sum + uniW)
	t1 := uint32((s1*mainW)/sum + uniW)
	t2 := totalWeight - t0 - t1
	w0 := uint32(w.W[0]) - (uint32(w.W[0]) >> rateShift) + (t0 >> rateShift)
	w1 := uint32(w.W[1]) - (uint32(w.W[1]) >> rateShift) + (t1 >> rateShift)
	w2 := totalWeight - w0 - w1
	w.W[0] = uint16(w0)
	w.W[1] = uint16(w1)
	w.W[2] = uint16(w2)
	_ = t2
}

func (w *Weights) Learn4(m0, m1, m2, m3 *Cdf16, s uint32, rateShift uint32) {
	rateShift = min(rateShift, 7)
	const mainW = (uint64(totalWeight) * 63) / 64
	const uniW = (uint64(totalWeight) - mainW) / 4
	s0 := uint64(w.W[0]) * modelProbU64(m0, s)
	s1 := uint64(w.W[1]) * modelProbU64(m1, s)
	s2 := uint64(w.W[2]) * modelProbU64(m2, s)
	s3 := uint64(w.W[3]) * modelProbU64(m3, s)
	sum := s0 + s1 + s2 + s3 + 1
	t0 := uint32((s0*mainW)/sum + uniW)
	t1 := uint32((s1*mainW)/sum + uniW)
	t2 := uint32((s2*mainW)/sum + uniW)
	w0 := uint32(w.W[0]) - (uint32(w.W[0]) >> rateShift) + (t0 >> rateShift)
	w1 := uint32(w.W[1]) - (uint32(w.W[1]) >> rateShift) + (t1 >> rateShift)
	w2 := uint32(w.W[2]) - (uint32(w.W[2]) >> rateShift) + (t2 >> rateShift)
	w3 := totalWeight - w0 - w1 - w2
	w.W[0] = uint16(w0)
	w.W[1] = uint16(w1)
	w.W[2] = uint16(w2)
	w.W[3] = uint16(w3)
}

func AloneInterval(m *Cdf16, s uint32) (start, freq uint32) {
	s &= 15
	if s > 0 {
		start = ((uint32(m.C[s]) * WeightSum) >> 16) + s*Floor
	}
	end := uint32(ProbOne)
	if s < 15 {
		s1 := s + 1
		end = ((uint32(m.C[s1]) * WeightSum) >> 16) + s1*Floor
	}
	return start, end - start
}

func Mix2Interval(m0, m1 *Cdf16, w *Weights, s uint32) (start, freq uint32) {
	s &= 15
	w0, w1 := uint32(w.W[0]), uint32(w.W[1])
	if s > 0 {
		start = ((uint32(m0.C[s]) * w0) >> 16) + ((uint32(m1.C[s]) * w1) >> 16) + s*Floor
	}
	end := uint32(ProbOne)
	if s < 15 {
		s1 := s + 1
		end = ((uint32(m0.C[s1]) * w0) >> 16) + ((uint32(m1.C[s1]) * w1) >> 16) + s1*Floor
	}
	return start, end - start
}

func Mix3Interval(m0, m1, m2 *Cdf16, w *Weights, s uint32) (start, freq uint32) {
	s &= 15
	w0, w1, w2 := uint32(w.W[0]), uint32(w.W[1]), uint32(w.W[2])
	if s > 0 {
		start = ((uint32(m0.C[s]) * w0) >> 16) + ((uint32(m1.C[s]) * w1) >> 16) + ((uint32(m2.C[s]) * w2) >> 16) + s*Floor
	}
	end := uint32(ProbOne)
	if s < 15 {
		s1 := s + 1
		end = ((uint32(m0.C[s1]) * w0) >> 16) + ((uint32(m1.C[s1]) * w1) >> 16) + ((uint32(m2.C[s1]) * w2) >> 16) + s1*Floor
	}
	return start, end - start
}

func Mix4Interval(m0, m1, m2, m3 *Cdf16, w *Weights, s uint32) (start, freq uint32) {
	s &= 15
	w0, w1, w2, w3 := uint32(w.W[0]), uint32(w.W[1]), uint32(w.W[2]), uint32(w.W[3])
	if s > 0 {
		start = ((uint32(m0.C[s]) * w0) >> 16) + ((uint32(m1.C[s]) * w1) >> 16) + ((uint32(m2.C[s]) * w2) >> 16) + ((uint32(m3.C[s]) * w3) >> 16) + s*Floor
	}
	end := uint32(ProbOne)
	if s < 15 {
		s1 := s + 1
		end = ((uint32(m0.C[s1]) * w0) >> 16) + ((uint32(m1.C[s1]) * w1) >> 16) + ((uint32(m2.C[s1]) * w2) >> 16) + ((uint32(m3.C[s1]) * w3) >> 16) + s1*Floor
	}
	return start, end - start
}

func decodeAloneScalar(m *Cdf16, v uint32) (s, start, freq uint32) {
	var idx, lo uint32
	hi := uint32(ProbOne)

	d := ((uint32(m.C[8]) * WeightSum) >> 16) + 8*Floor
	if v >= d {
		idx = 8
		lo = d
	} else {
		hi = d
	}
	mid := (idx + 4) & 15
	d = ((uint32(m.C[mid]) * WeightSum) >> 16) + mid*Floor
	if v >= d {
		idx = mid
		lo = d
	} else {
		hi = d
	}
	mid = (idx + 2) & 15
	d = ((uint32(m.C[mid]) * WeightSum) >> 16) + mid*Floor
	if v >= d {
		idx = mid
		lo = d
	} else {
		hi = d
	}
	mid = (idx + 1) & 15
	d = ((uint32(m.C[mid]) * WeightSum) >> 16) + mid*Floor
	if v >= d {
		idx = mid
		lo = d
	} else {
		hi = d
	}
	return idx, lo, hi - lo
}

func decodeMix2Scalar(m0, m1 *Cdf16, w *Weights, v uint32) (s, start, freq uint32) {
	w0, w1 := uint32(w.W[0]), uint32(w.W[1])
	var idx, lo uint32
	hi := uint32(ProbOne)

	d := ((uint32(m0.C[8]) * w0) >> 16) + ((uint32(m1.C[8]) * w1) >> 16) + 8*Floor
	if v >= d {
		idx = 8
		lo = d
	} else {
		hi = d
	}
	mid := (idx + 4) & 15
	d = ((uint32(m0.C[mid]) * w0) >> 16) + ((uint32(m1.C[mid]) * w1) >> 16) + mid*Floor
	if v >= d {
		idx = mid
		lo = d
	} else {
		hi = d
	}
	mid = (idx + 2) & 15
	d = ((uint32(m0.C[mid]) * w0) >> 16) + ((uint32(m1.C[mid]) * w1) >> 16) + mid*Floor
	if v >= d {
		idx = mid
		lo = d
	} else {
		hi = d
	}
	mid = (idx + 1) & 15
	d = ((uint32(m0.C[mid]) * w0) >> 16) + ((uint32(m1.C[mid]) * w1) >> 16) + mid*Floor
	if v >= d {
		idx = mid
		lo = d
	} else {
		hi = d
	}
	return idx, lo, hi - lo
}

func decodeMix3Scalar(m0, m1, m2 *Cdf16, w *Weights, v uint32) (s, start, freq uint32) {
	w0, w1, w2 := uint32(w.W[0]), uint32(w.W[1]), uint32(w.W[2])
	var idx, lo uint32
	hi := uint32(ProbOne)

	d := ((uint32(m0.C[8]) * w0) >> 16) + ((uint32(m1.C[8]) * w1) >> 16) + ((uint32(m2.C[8]) * w2) >> 16) + 8*Floor
	if v >= d {
		idx = 8
		lo = d
	} else {
		hi = d
	}
	mid := (idx + 4) & 15
	d = ((uint32(m0.C[mid]) * w0) >> 16) + ((uint32(m1.C[mid]) * w1) >> 16) + ((uint32(m2.C[mid]) * w2) >> 16) + mid*Floor
	if v >= d {
		idx = mid
		lo = d
	} else {
		hi = d
	}
	mid = (idx + 2) & 15
	d = ((uint32(m0.C[mid]) * w0) >> 16) + ((uint32(m1.C[mid]) * w1) >> 16) + ((uint32(m2.C[mid]) * w2) >> 16) + mid*Floor
	if v >= d {
		idx = mid
		lo = d
	} else {
		hi = d
	}
	mid = (idx + 1) & 15
	d = ((uint32(m0.C[mid]) * w0) >> 16) + ((uint32(m1.C[mid]) * w1) >> 16) + ((uint32(m2.C[mid]) * w2) >> 16) + mid*Floor
	if v >= d {
		idx = mid
		lo = d
	} else {
		hi = d
	}
	return idx, lo, hi - lo
}

func decodeMix4Scalar(m0, m1, m2, m3 *Cdf16, w *Weights, v uint32) (s, start, freq uint32) {
	w0, w1, w2, w3 := uint32(w.W[0]), uint32(w.W[1]), uint32(w.W[2]), uint32(w.W[3])
	var idx, lo uint32
	hi := uint32(ProbOne)

	d := ((uint32(m0.C[8]) * w0) >> 16) + ((uint32(m1.C[8]) * w1) >> 16) + ((uint32(m2.C[8]) * w2) >> 16) + ((uint32(m3.C[8]) * w3) >> 16) + 8*Floor
	if v >= d {
		idx = 8
		lo = d
	} else {
		hi = d
	}
	mid := (idx + 4) & 15
	d = ((uint32(m0.C[mid]) * w0) >> 16) + ((uint32(m1.C[mid]) * w1) >> 16) + ((uint32(m2.C[mid]) * w2) >> 16) + ((uint32(m3.C[mid]) * w3) >> 16) + mid*Floor
	if v >= d {
		idx = mid
		lo = d
	} else {
		hi = d
	}
	mid = (idx + 2) & 15
	d = ((uint32(m0.C[mid]) * w0) >> 16) + ((uint32(m1.C[mid]) * w1) >> 16) + ((uint32(m2.C[mid]) * w2) >> 16) + ((uint32(m3.C[mid]) * w3) >> 16) + mid*Floor
	if v >= d {
		idx = mid
		lo = d
	} else {
		hi = d
	}
	mid = (idx + 1) & 15
	d = ((uint32(m0.C[mid]) * w0) >> 16) + ((uint32(m1.C[mid]) * w1) >> 16) + ((uint32(m2.C[mid]) * w2) >> 16) + ((uint32(m3.C[mid]) * w3) >> 16) + mid*Floor
	if v >= d {
		idx = mid
		lo = d
	} else {
		hi = d
	}
	return idx, lo, hi - lo
}

// Mix3Scalar computes the 17-point cumulative distribution in scalar Go for cross-testing.
func Mix3Scalar(m0, m1, m2 *Cdf16, w *Weights, out *[17]uint16) {
	w0, w1, w2 := uint32(w.W[0]), uint32(w.W[1]), uint32(w.W[2])
	out[0] = 0
	for i := 1; i < 16; i++ {
		v := ((uint32(m0.C[i]) * w0) >> 16) + ((uint32(m1.C[i]) * w1) >> 16) + ((uint32(m2.C[i]) * w2) >> 16) + uint32(i*Floor)
		out[i] = uint16(v)
	}
	out[16] = ProbOne
}

// DecodeScalar performs a 4-step branchless binary search over a 17-entry CDF array.
func DecodeScalar(dist *[17]uint16, v uint32) (s, start, freq uint32) {
	var idx uint32
	if v >= uint32(dist[8]) {
		idx = 8
	}
	if v >= uint32(dist[idx+4]) {
		idx += 4
	}
	if v >= uint32(dist[idx+2]) {
		idx += 2
	}
	if v >= uint32(dist[idx+1]) {
		idx++
	}
	st := uint32(dist[idx])
	return idx, st, uint32(dist[idx+1]) - st
}

// Coded packs (start, freq, state) or raw bits into one 32-bit event for reverse rANS encoding.
type Coded uint32

func NewCoded(start, freq uint32, state int) Coded {
	return Coded(start | (freq << 15) | (uint32(state) << 30))
}

func NewCodedRaw(val, bits uint32, state int) Coded {
	return Coded(val | ((rawBase + bits) << 15) | (uint32(state) << 30))
}

// Collector buffers forward-order Coded events and flushes them backwards into an interleaved rANS byte stream.
type Collector struct {
	Events []Coded
	Pos    int
	States int
}

func NewCollector(states, maxEvents int) Collector {
	return Collector{
		Events: make([]Coded, maxEvents),
		Pos:    0,
		States: states,
	}
}

func (c *Collector) EnsureCap(maxEvents int) {
	if len(c.Events) < maxEvents {
		grown := make([]Coded, maxEvents)
		copy(grown, c.Events[:c.Pos])
		c.Events = grown
	}
}

func (c *Collector) Trim(maxBytes int) {
	if cap(c.Events)*4 > maxBytes {
		c.Events = nil
		c.Pos = 0
	}
}

func (c *Collector) Reset() {
	c.Pos = 0
}

func (c *Collector) Len() int {
	return c.Pos
}

func (c *Collector) Put(start, freq uint32, state int) {
	c.Events[c.Pos] = NewCoded(start, freq, state)
	c.Pos++
}

func (c *Collector) Bits(val, n uint32, state int) {
	c.Events[c.Pos] = NewCodedRaw(val, n, state)
	c.Pos++
}

func WorstBytes(symbols, states int) int {
	return 2*symbols + 4*states + 8
}

// Flush encodes Events[:Pos] backwards into dst (len >= WorstBytes(Pos, States))
// and returns the encoded subslice of dst.
func (c *Collector) Flush(dst []byte) []byte {
	n := c.Pos
	states := c.States
	need := WorstBytes(n, states)
	if len(dst) < need {
		panic("cdf.Collector.Flush: dst too small")
	}
	x := [4]uint32{RansLow, RansLow, RansLow, RansLow}
	end := uintptr(len(dst))
	dstBase := unsafe.Pointer(unsafe.SliceData(dst))
	if n > 0 {
		_ = c.Events[n-1]
		evBase := unsafe.Pointer(unsafe.SliceData(c.Events))
		rcpBase := unsafe.Pointer(&rcpTable[0])
		for off := uintptr(n-1) << 2; ; off -= 4 {
			v := *(*uint32)(unsafe.Add(evBase, off))
			f := (v >> 15) & 0x7fff
			start := v & 0x7fff
			stIdx := v >> 30
			y := x[stIdx]
			if f < rawBase {
				if uint64(y) >= uint64(f)<<17 {
					end -= 2
					storeU16LE(dstBase, end, uint16(y))
					y >>= 16
				}
				rcp := *(*uint64)(unsafe.Add(rcpBase, uintptr(f)<<3))
				q64, _ := bits.Mul64(uint64(y)<<1, rcp)
				x[stIdx] = y + start + uint32(q64)*(ProbOne-f)
			} else {
				nb := f - rawBase
				if nb != 0 && y >= uint32(1)<<(32-nb) {
					end -= 2
					storeU16LE(dstBase, end, uint16(y))
					y >>= 16
				}
				x[stIdx] = (y << nb) | start
			}
			if off == 0 {
				break
			}
		}
	}
	end -= uintptr(4 * states)
	for i := range states {
		binary.LittleEndian.PutUint32(dst[int(end)+4*i:], x[i])
	}
	c.Pos = 0
	return dst[end:]
}

// RansReader decodes up to 4 interleaved 32-bit rANS states from a Slack-padded buffer.
type RansReader struct {
	X      [4]uint32
	base   unsafe.Pointer
	pos    uintptr
	end    uintptr
	States int
}

// Init initializes RansReader from paddedBuf[:size]. len(paddedBuf) must be >= size + 8.
func (r *RansReader) Init(paddedBuf []byte, size, states int) bool {
	if states <= 0 || states > 4 || size < 4*states || len(paddedBuf) < 8 || size > len(paddedBuf)-8 {
		return false
	}
	for i := range states {
		x := binary.LittleEndian.Uint32(paddedBuf[4*i:])
		if x < RansLow {
			return false
		}
		r.X[i] = x
	}
	r.base = unsafe.Pointer(unsafe.SliceData(paddedBuf))
	r.pos = uintptr(4 * states)
	r.end = uintptr(size)
	r.States = states
	return true
}

func (r *RansReader) refill(state int, x uint32) {
	word := loadU16LE(r.base, r.pos)
	need := ((x >> 16) - 1) >> 31
	mask := -need
	x = (x &^ mask) | (((x << 16) | word) & mask)
	p := r.pos + uintptr(need<<1)
	if p > r.end {
		p = r.end + 2
	}
	r.pos = p
	r.X[state&3] = x
}

func (r *RansReader) Decode(state int, d Dist16) uint32 {
	st := state & 3
	x := r.X[st]
	v := x & (ProbOne - 1)
	s, start, freq := DecodeDist(d, v)
	r.refill(st, freq*(x>>ProbBits)+v-start)
	return s
}

func (r *RansReader) Bits(state int, n uint32) uint32 {
	st := state & 3
	x := r.X[st]
	r.refill(st, x>>n)
	return x & ((uint32(1) << n) - 1)
}

func (r *RansReader) Overrun() bool {
	return r.pos > r.end
}

func (r *RansReader) FinishedCleanly() bool {
	if r.pos != r.end {
		return false
	}
	for i := range r.States {
		if r.X[i] != RansLow {
			return false
		}
	}
	return true
}

//go:noinline
func aloneScalarWords(m *Cdf16) (w0, w1, w2, w3 uint64) {
	var out [16]uint16
	for i := 1; i < 16; i++ {
		out[i] = uint16(((uint32(m.C[i]) * WeightSum) >> 16) + uint32(i*Floor))
	}
	p := (*[4]uint64)(unsafe.Pointer(&out[0]))
	return p[0], p[1], p[2], p[3]
}

//go:noinline
func mix2ScalarWords(m0, m1 *Cdf16, w *Weights) (r0, r1, r2, r3 uint64) {
	var out [16]uint16
	w0, w1 := uint32(w.W[0]), uint32(w.W[1])
	for i := 1; i < 16; i++ {
		out[i] = uint16(((uint32(m0.C[i]) * w0) >> 16) + ((uint32(m1.C[i]) * w1) >> 16) + uint32(i*Floor))
	}
	p := (*[4]uint64)(unsafe.Pointer(&out[0]))
	return p[0], p[1], p[2], p[3]
}

//go:noinline
func mix3ScalarWords(m0, m1, m2 *Cdf16, w *Weights) (r0, r1, r2, r3 uint64) {
	var out [17]uint16
	Mix3Scalar(m0, m1, m2, w, &out)
	p := (*[4]uint64)(unsafe.Pointer(&out[0]))
	return p[0], p[1], p[2], p[3]
}

//go:noinline
func mix4ScalarWords(m0, m1, m2, m3 *Cdf16, w *Weights) (r0, r1, r2, r3 uint64) {
	var out [16]uint16
	w0, w1, w2, w3 := uint32(w.W[0]), uint32(w.W[1]), uint32(w.W[2]), uint32(w.W[3])
	for i := 1; i < 16; i++ {
		out[i] = uint16(((uint32(m0.C[i]) * w0) >> 16) + ((uint32(m1.C[i]) * w1) >> 16) + ((uint32(m2.C[i]) * w2) >> 16) + ((uint32(m3.C[i]) * w3) >> 16) + uint32(i*Floor))
	}
	p := (*[4]uint64)(unsafe.Pointer(&out[0]))
	return p[0], p[1], p[2], p[3]
}

//go:noinline
func decodeScalarWords(w0, w1, w2, w3 uint64, v uint32) (s, start, freq uint32) {
	var out [17]uint16
	p := (*[4]uint64)(unsafe.Pointer(&out[0]))
	p[0], p[1], p[2], p[3] = w0, w1, w2, w3
	out[16] = ProbOne
	return DecodeScalar(&out, v)
}
