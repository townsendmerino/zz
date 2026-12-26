//go:build !go1.27 || !goexperiment.simd || (!arm64 && !amd64)

package cdf

func SIMDEnabled() bool {
	return false
}

// Dist16 holds 17 cumulative probability borders (lane 0 = 0 .. lane 16 = ProbOne) in pure Go.
type Dist16 [17]uint16

func Adapt(m *Cdf16, s uint32, rate uint64) {
	st := &stepTable[s&15]
	r := min(rate, 15)
	for i := range 16 {
		v := int32(m.C[i])
		t := int32(st[i])
		m.C[i] = uint16(v + ((t - v) >> r))
	}
}

func Adapt2(m0, m1 *Cdf16, s uint32, rate uint64) {
	st := &stepTable[s&15]
	r := min(rate, 15)
	for i := range 16 {
		t := int32(st[i])
		v0 := int32(m0.C[i])
		v1 := int32(m1.C[i])
		m0.C[i] = uint16(v0 + ((t - v0) >> r))
		m1.C[i] = uint16(v1 + ((t - v1) >> r))
	}
}

func AdaptPair(m0 *Cdf16, rate0 uint64, m1 *Cdf16, rate1 uint64, s uint32) {
	st := &stepTable[s&15]
	r0 := min(rate0, 15)
	r1 := min(rate1, 15)
	for i := range 16 {
		t := int32(st[i])
		v0 := int32(m0.C[i])
		v1 := int32(m1.C[i])
		m0.C[i] = uint16(v0 + ((t - v0) >> r0))
		m1.C[i] = uint16(v1 + ((t - v1) >> r1))
	}
}

func AdaptWarm(m *Cdf16, s uint32, steady uint8) {
	r := uint64(rateShifts[steady&7][(m.C[0]>>10)&31] & 7)
	st := &stepTable[s&15]
	for i := range 16 {
		v := int32(m.C[i])
		t := int32(st[i])
		m.C[i] = uint16(v + ((t - v) >> r))
	}
}

func AdaptWarm2(m0, m1 *Cdf16, s uint32, steady uint8) {
	rs := &rateShifts[steady&7]
	r0 := uint64(rs[(m0.C[0]>>10)&31] & 7)
	r1 := uint64(rs[(m1.C[0]>>10)&31] & 7)
	st := &stepTable[s&15]
	for i := range 16 {
		t := int32(st[i])
		v0 := int32(m0.C[i])
		v1 := int32(m1.C[i])
		m0.C[i] = uint16(v0 + ((t - v0) >> r0))
		m1.C[i] = uint16(v1 + ((t - v1) >> r1))
	}
}

func AdaptWarm3(m0, m1, m2 *Cdf16, s uint32, steady uint8) {
	rs := &rateShifts[steady&7]
	r0 := uint64(rs[(m0.C[0]>>10)&31] & 7)
	r1 := uint64(rs[(m1.C[0]>>10)&31] & 7)
	r2 := uint64(rs[(m2.C[0]>>10)&31] & 7)
	st := &stepTable[s&15]
	for i := range 16 {
		t := int32(st[i])
		v0 := int32(m0.C[i])
		v1 := int32(m1.C[i])
		v2 := int32(m2.C[i])
		m0.C[i] = uint16(v0 + ((t - v0) >> r0))
		m1.C[i] = uint16(v1 + ((t - v1) >> r1))
		m2.C[i] = uint16(v2 + ((t - v2) >> r2))
	}
}

func Alone(m *Cdf16) Dist16 {
	var out Dist16
	for i := 1; i < 16; i++ {
		out[i] = uint16(((uint32(m.C[i]) * WeightSum) >> 16) + uint32(i*Floor))
	}
	out[16] = ProbOne
	return out
}

func Mix2(m0, m1 *Cdf16, w *Weights) Dist16 {
	var out Dist16
	w0, w1 := uint32(w.W[0]), uint32(w.W[1])
	for i := 1; i < 16; i++ {
		out[i] = uint16(((uint32(m0.C[i]) * w0) >> 16) + ((uint32(m1.C[i]) * w1) >> 16) + uint32(i*Floor))
	}
	out[16] = ProbOne
	return out
}

func Mix3(m0, m1, m2 *Cdf16, w *Weights) Dist16 {
	var out Dist16
	w0, w1, w2 := uint32(w.W[0]), uint32(w.W[1]), uint32(w.W[2])
	for i := 1; i < 16; i++ {
		out[i] = uint16(((uint32(m0.C[i]) * w0) >> 16) + ((uint32(m1.C[i]) * w1) >> 16) + ((uint32(m2.C[i]) * w2) >> 16) + uint32(i*Floor))
	}
	out[16] = ProbOne
	return out
}

func Mix4(m0, m1, m2, m3 *Cdf16, w *Weights) Dist16 {
	var out Dist16
	w0, w1, w2, w3 := uint32(w.W[0]), uint32(w.W[1]), uint32(w.W[2]), uint32(w.W[3])
	for i := 1; i < 16; i++ {
		out[i] = uint16(((uint32(m0.C[i]) * w0) >> 16) + ((uint32(m1.C[i]) * w1) >> 16) + ((uint32(m2.C[i]) * w2) >> 16) + ((uint32(m3.C[i]) * w3) >> 16) + uint32(i*Floor))
	}
	out[16] = ProbOne
	return out
}

func DecodeDist(d Dist16, v uint32) (s, start, freq uint32) {
	return DecodeScalar((*[17]uint16)(&d), v)
}

func decodeAlone(m *Cdf16, v uint32) (s, start, freq uint32) {
	return decodeAloneScalar(m, v)
}

func decodeMix2(m0, m1 *Cdf16, w *Weights, v uint32) (s, start, freq uint32) {
	return decodeMix2Scalar(m0, m1, w, v)
}

func decodeMix3(m0, m1, m2 *Cdf16, w *Weights, v uint32) (s, start, freq uint32) {
	return decodeMix3Scalar(m0, m1, m2, w, v)
}

func decodeMix4(m0, m1, m2, m3 *Cdf16, w *Weights, v uint32) (s, start, freq uint32) {
	return decodeMix4Scalar(m0, m1, m2, m3, w, v)
}

func (r *RansReader) DecodeAlone(state int, m *Cdf16) uint32 {
	st := state & 3
	x := r.X[st]
	v := x & (ProbOne - 1)
	s, start, freq := decodeAloneScalar(m, v)
	r.refill(st, freq*(x>>ProbBits)+v-start)
	return s
}

func (r *RansReader) DecodeAloneAdaptWarm(state int, m *Cdf16, steady uint8) uint32 {
	st := state & 3
	x := r.X[st]
	v := x & (ProbOne - 1)
	s, start, freq := decodeAloneScalar(m, v)
	r.refill(st, freq*(x>>ProbBits)+v-start)
	AdaptWarm(m, s, steady)
	return s
}

func (r *RansReader) DecodeMix2(state int, m0, m1 *Cdf16, w *Weights) uint32 {
	st := state & 3
	x := r.X[st]
	v := x & (ProbOne - 1)
	s, start, freq := decodeMix2Scalar(m0, m1, w, v)
	r.refill(st, freq*(x>>ProbBits)+v-start)
	return s
}

func (r *RansReader) DecodeMix2AdaptWarm2(state int, m0, m1 *Cdf16, w *Weights, steady uint8) uint32 {
	st := state & 3
	x := r.X[st]
	v := x & (ProbOne - 1)
	s, start, freq := decodeMix2Scalar(m0, m1, w, v)
	r.refill(st, freq*(x>>ProbBits)+v-start)
	AdaptWarm2(m0, m1, s, steady)
	return s
}

func (r *RansReader) DecodeMix3(state int, m0, m1, m2 *Cdf16, w *Weights) uint32 {
	st := state & 3
	x := r.X[st]
	v := x & (ProbOne - 1)
	s, start, freq := decodeMix3Scalar(m0, m1, m2, w, v)
	r.refill(st, freq*(x>>ProbBits)+v-start)
	return s
}

func (r *RansReader) DecodeMix3Adapt1(state int, m0, m1, m2 *Cdf16, w *Weights, rate uint64) uint32 {
	st := state & 3
	x := r.X[st]
	v := x & (ProbOne - 1)
	s, start, freq := decodeMix3Scalar(m0, m1, m2, w, v)
	r.refill(st, freq*(x>>ProbBits)+v-start)
	Adapt(m2, s, rate)
	return s
}

func (r *RansReader) DecodeMix3AdaptWarm3(state int, m0, m1, m2 *Cdf16, w *Weights, steady uint8) uint32 {
	st := state & 3
	x := r.X[st]
	v := x & (ProbOne - 1)
	s, start, freq := decodeMix3Scalar(m0, m1, m2, w, v)
	r.refill(st, freq*(x>>ProbBits)+v-start)
	AdaptWarm3(m0, m1, m2, s, steady)
	return s
}

func (r *RansReader) DecodeMix4(state int, m0, m1, m2, m3 *Cdf16, w *Weights) uint32 {
	st := state & 3
	x := r.X[st]
	v := x & (ProbOne - 1)
	s, start, freq := decodeMix4Scalar(m0, m1, m2, m3, w, v)
	r.refill(st, freq*(x>>ProbBits)+v-start)
	return s
}

func (r *RansReader) DecodeMix4Adapt2(state int, m0, m1, m2, m3 *Cdf16, w *Weights, rate uint64) uint32 {
	st := state & 3
	x := r.X[st]
	v := x & (ProbOne - 1)
	s, start, freq := decodeMix4Scalar(m0, m1, m2, m3, w, v)
	r.refill(st, freq*(x>>ProbBits)+v-start)
	Adapt2(m2, m3, s, rate)
	return s
}
