//go:build !go1.27 || !goexperiment.simd || (!arm64 && !amd64)

package cdf

func SIMDEnabled() bool {
	return false
}

// Dist16 holds 17 cumulative probability borders (lane 0 = 0 .. lane 16 = ProbOne) in pure Go.
type Dist16 [17]uint16

func Adapt(m *Cdf16, s uint32, rate uint64) {
	st := &stepTable[s&15]
	for i := range 16 {
		v := int32(m.C[i])
		t := int32(st[i])
		m.C[i] = uint16(v + ((t - v) >> rate))
	}
}

func AdaptWarm(m *Cdf16, s uint32, steady uint8) {
	r := uint64(rateShifts[steady&7][(m.C[0]>>10)&31])
	Adapt(m, s, r)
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
