//go:build go1.27 && goexperiment.simd && amd64

package cdf

import (
	"math/bits"
	"simd/archsimd"
	"unsafe"
)

var hasAVX2 = archsimd.X86.AVX2()

func SIMDEnabled() bool {
	return hasAVX2
}

type Dist16 [17]uint16

var (
	rampAdd16 = [16]uint16{
		0 * Floor, 1 * Floor, 2 * Floor, 3 * Floor, 4 * Floor, 5 * Floor, 6 * Floor, 7 * Floor,
		8 * Floor, 9 * Floor, 10 * Floor, 11 * Floor, 12 * Floor, 13 * Floor, 14 * Floor, 15 * Floor,
	}
	rampMask16 = [16]uint16{
		0x0000, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff,
		0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff,
	}
)

func adaptVecAVX2(m *Cdf16, st archsimd.Int16x16, rate uint64) {
	p := (*[16]int16)(unsafe.Pointer(&m.C[0]))
	v := archsimd.LoadInt16x16Array(p)
	v.Add(st.Sub(v).ShiftAllRight(rate)).StoreArray(p)
}

//go:noinline
func adaptAVX2(m *Cdf16, s uint32, rate uint64) {
	st := archsimd.LoadInt16x16Array(&stepTable[s&15])
	adaptVecAVX2(m, st, rate)
}

//go:noinline
func adapt2AVX2(m0, m1 *Cdf16, s uint32, rate uint64) {
	st := archsimd.LoadInt16x16Array(&stepTable[s&15])
	adaptVecAVX2(m0, st, rate)
	adaptVecAVX2(m1, st, rate)
}

//go:noinline
func adaptPairAVX2(m0 *Cdf16, rate0 uint64, m1 *Cdf16, rate1 uint64, s uint32) {
	st := archsimd.LoadInt16x16Array(&stepTable[s&15])
	adaptVecAVX2(m0, st, rate0)
	adaptVecAVX2(m1, st, rate1)
}

//go:noinline
func adaptWarm2AVX2(m0, m1 *Cdf16, s uint32, steady uint8) {
	rs := &rateShifts[steady&7]
	r0 := uint64(rs[(m0.C[0]>>10)&31])
	r1 := uint64(rs[(m1.C[0]>>10)&31])
	st := archsimd.LoadInt16x16Array(&stepTable[s&15])
	adaptVecAVX2(m0, st, r0)
	adaptVecAVX2(m1, st, r1)
}

//go:noinline
func adaptWarm3AVX2(m0, m1, m2 *Cdf16, s uint32, steady uint8) {
	rs := &rateShifts[steady&7]
	r0 := uint64(rs[(m0.C[0]>>10)&31])
	r1 := uint64(rs[(m1.C[0]>>10)&31])
	r2 := uint64(rs[(m2.C[0]>>10)&31])
	st := archsimd.LoadInt16x16Array(&stepTable[s&15])
	adaptVecAVX2(m0, st, r0)
	adaptVecAVX2(m1, st, r1)
	adaptVecAVX2(m2, st, r2)
}

func Adapt(m *Cdf16, s uint32, rate uint64) {
	if hasAVX2 {
		adaptAVX2(m, s, rate)
		return
	}
	AdaptScalar(m, s, rate)
}

func Adapt2(m0, m1 *Cdf16, s uint32, rate uint64) {
	if hasAVX2 {
		adapt2AVX2(m0, m1, s, rate)
		return
	}
	AdaptScalar(m0, s, rate)
	AdaptScalar(m1, s, rate)
}

func AdaptPair(m0 *Cdf16, rate0 uint64, m1 *Cdf16, rate1 uint64, s uint32) {
	if hasAVX2 {
		adaptPairAVX2(m0, rate0, m1, rate1, s)
		return
	}
	AdaptScalar(m0, s, rate0)
	AdaptScalar(m1, s, rate1)
}

func AdaptWarm(m *Cdf16, s uint32, steady uint8) {
	r := uint64(rateShifts[steady&7][(m.C[0]>>10)&31])
	Adapt(m, s, r)
}

func AdaptWarm2(m0, m1 *Cdf16, s uint32, steady uint8) {
	if hasAVX2 {
		adaptWarm2AVX2(m0, m1, s, steady)
		return
	}
	AdaptWarmScalar(m0, s, steady)
	AdaptWarmScalar(m1, s, steady)
}

func AdaptWarm3(m0, m1, m2 *Cdf16, s uint32, steady uint8) {
	if hasAVX2 {
		adaptWarm3AVX2(m0, m1, m2, s, steady)
		return
	}
	AdaptWarmScalar(m0, s, steady)
	AdaptWarmScalar(m1, s, steady)
	AdaptWarmScalar(m2, s, steady)
}

func scale16(m *Cdf16, w uint16) archsimd.Uint16x16 {
	return archsimd.LoadUint16x16Array(&m.C).MulHigh(archsimd.BroadcastUint16x16(w))
}

func floor16(v archsimd.Uint16x16) archsimd.Uint16x16 {
	return v.Add(archsimd.LoadUint16x16Array(&rampAdd16)).And(archsimd.LoadUint16x16Array(&rampMask16))
}

func storeFloor16(v archsimd.Uint16x16, out *Dist16) {
	floor16(v).StoreArray((*[16]uint16)(unsafe.Pointer(&out[0])))
	out[16] = ProbOne
}

func decodeVecAVX2(res archsimd.Uint16x16, v uint32) (s, start, freq uint32) {
	var spread [17]uint16
	res.StoreArray((*[16]uint16)(unsafe.Pointer(&spread[0])))
	spread[16] = ProbOne
	gt := res.AsInt16x16().Greater(archsimd.BroadcastInt16x16(int16(v))).ToInt16x16().AsInt8x32()
	gtMask32 := gt.Less(archsimd.BroadcastInt8x32(0)).ToBits()
	s = uint32((bits.TrailingZeros64(uint64(gtMask32)|(uint64(1)<<32)) >> 1) - 1)
	st := uint32(spread[s&15])
	return s, st, uint32(spread[(s&15)+1]) - st
}

//go:noinline
func aloneAVX2(m *Cdf16, out *Dist16) {
	storeFloor16(scale16(m, WeightSum), out)
}

//go:noinline
func mix2AVX2(m0, m1 *Cdf16, w *Weights, out *Dist16) {
	storeFloor16(scale16(m0, w.W[0]).Add(scale16(m1, w.W[1])), out)
}

//go:noinline
func mix3AVX2(m0, m1, m2 *Cdf16, w *Weights, out *Dist16) {
	storeFloor16(scale16(m0, w.W[0]).Add(scale16(m1, w.W[1])).Add(scale16(m2, w.W[2])), out)
}

//go:noinline
func mix4AVX2(m0, m1, m2, m3 *Cdf16, w *Weights, out *Dist16) {
	storeFloor16(scale16(m0, w.W[0]).Add(scale16(m1, w.W[1])).Add(scale16(m2, w.W[2])).Add(scale16(m3, w.W[3])), out)
}

//go:noinline
func decodeAloneAVX2(m *Cdf16, v uint32) (s, start, freq uint32) {
	return decodeVecAVX2(floor16(scale16(m, WeightSum)), v)
}

//go:noinline
func decodeMix2AVX2(m0, m1 *Cdf16, w *Weights, v uint32) (s, start, freq uint32) {
	return decodeVecAVX2(floor16(scale16(m0, w.W[0]).Add(scale16(m1, w.W[1]))), v)
}

//go:noinline
func decodeMix3AVX2(m0, m1, m2 *Cdf16, w *Weights, v uint32) (s, start, freq uint32) {
	return decodeVecAVX2(floor16(scale16(m0, w.W[0]).Add(scale16(m1, w.W[1])).Add(scale16(m2, w.W[2]))), v)
}

//go:noinline
func decodeMix4AVX2(m0, m1, m2, m3 *Cdf16, w *Weights, v uint32) (s, start, freq uint32) {
	return decodeVecAVX2(floor16(scale16(m0, w.W[0]).Add(scale16(m1, w.W[1])).Add(scale16(m2, w.W[2])).Add(scale16(m3, w.W[3]))), v)
}

func Alone(m *Cdf16) Dist16 {
	var out Dist16
	if hasAVX2 {
		aloneAVX2(m, &out)
		return out
	}
	for i := 1; i < 16; i++ {
		out[i] = uint16(((uint32(m.C[i]) * WeightSum) >> 16) + uint32(i*Floor))
	}
	out[16] = ProbOne
	return out
}

func Mix2(m0, m1 *Cdf16, w *Weights) Dist16 {
	var out Dist16
	if hasAVX2 {
		mix2AVX2(m0, m1, w, &out)
		return out
	}
	w0, w1 := uint32(w.W[0]), uint32(w.W[1])
	for i := 1; i < 16; i++ {
		out[i] = uint16(((uint32(m0.C[i]) * w0) >> 16) + ((uint32(m1.C[i]) * w1) >> 16) + uint32(i*Floor))
	}
	out[16] = ProbOne
	return out
}

func Mix3(m0, m1, m2 *Cdf16, w *Weights) Dist16 {
	var out Dist16
	if hasAVX2 {
		mix3AVX2(m0, m1, m2, w, &out)
		return out
	}
	Mix3Scalar(m0, m1, m2, w, (*[17]uint16)(&out))
	return out
}

func Mix4(m0, m1, m2, m3 *Cdf16, w *Weights) Dist16 {
	var out Dist16
	if hasAVX2 {
		mix4AVX2(m0, m1, m2, m3, w, &out)
		return out
	}
	w0, w1, w2, w3 := uint32(w.W[0]), uint32(w.W[1]), uint32(w.W[2]), uint32(w.W[3])
	for i := 1; i < 16; i++ {
		out[i] = uint16(((uint32(m0.C[i]) * w0) >> 16) + ((uint32(m1.C[i]) * w1) >> 16) + ((uint32(m2.C[i]) * w2) >> 16) + ((uint32(m3.C[i]) * w3) >> 16) + uint32(i*Floor))
	}
	out[16] = ProbOne
	return out
}

//go:noinline
func decodeAVX2(d *Dist16, v uint32) uint32 {
	dv := archsimd.LoadInt16x16Array((*[16]int16)(unsafe.Pointer(&d[0])))
	gt := dv.Greater(archsimd.BroadcastInt16x16(int16(v))).ToInt16x16().AsInt8x32()
	gtMask32 := gt.Less(archsimd.BroadcastInt8x32(0)).ToBits()
	return uint32((bits.TrailingZeros64(uint64(gtMask32)|(uint64(1)<<32)) >> 1) - 1)
}

func DecodeDist(d Dist16, v uint32) (s, start, freq uint32) {
	if hasAVX2 {
		s = decodeAVX2(&d, v)
		st := uint32(d[s&15])
		return s, st, uint32(d[(s&15)+1]) - st
	}
	return DecodeScalar((*[17]uint16)(&d), v)
}

//go:noinline
func decodeAloneAdaptWarmAVX2(m *Cdf16, v uint32, steady uint8) (s, start, freq uint32) {
	mv := archsimd.LoadUint16x16Array(&m.C)
	res := floor16(mv.MulHigh(archsimd.BroadcastUint16x16(WeightSum)))
	s, start, freq = decodeVecAVX2(res, v)
	r := uint64(rateShifts[steady&7][(m.C[0]>>10)&31])
	st := archsimd.LoadInt16x16Array(&stepTable[s&15])
	iv := mv.AsInt16x16()
	iv.Add(st.Sub(iv).ShiftAllRight(r)).StoreArray((*[16]int16)(unsafe.Pointer(&m.C[0])))
	return s, start, freq
}

//go:noinline
func decodeMix3AdaptWarm3AVX2(m0, m1, m2 *Cdf16, w *Weights, v uint32, steady uint8) (s, start, freq uint32) {
	v0 := archsimd.LoadUint16x16Array(&m0.C)
	v1 := archsimd.LoadUint16x16Array(&m1.C)
	v2 := archsimd.LoadUint16x16Array(&m2.C)
	res := floor16(
		v0.MulHigh(archsimd.BroadcastUint16x16(w.W[0])).
			Add(v1.MulHigh(archsimd.BroadcastUint16x16(w.W[1]))).
			Add(v2.MulHigh(archsimd.BroadcastUint16x16(w.W[2]))),
	)
	s, start, freq = decodeVecAVX2(res, v)
	rs := &rateShifts[steady&7]
	r0 := uint64(rs[(m0.C[0]>>10)&31])
	r1 := uint64(rs[(m1.C[0]>>10)&31])
	r2 := uint64(rs[(m2.C[0]>>10)&31])
	st := archsimd.LoadInt16x16Array(&stepTable[s&15])
	iv0 := v0.AsInt16x16()
	iv1 := v1.AsInt16x16()
	iv2 := v2.AsInt16x16()
	iv0.Add(st.Sub(iv0).ShiftAllRight(r0)).StoreArray((*[16]int16)(unsafe.Pointer(&m0.C[0])))
	iv1.Add(st.Sub(iv1).ShiftAllRight(r1)).StoreArray((*[16]int16)(unsafe.Pointer(&m1.C[0])))
	iv2.Add(st.Sub(iv2).ShiftAllRight(r2)).StoreArray((*[16]int16)(unsafe.Pointer(&m2.C[0])))
	return s, start, freq
}

func (r *RansReader) DecodeAlone(state int, m *Cdf16) uint32 {
	st := state & 3
	x := r.X[st]
	v := x & (ProbOne - 1)
	var s, start, freq uint32
	if hasAVX2 {
		s, start, freq = decodeAloneAVX2(m, v)
	} else {
		s, start, freq = decodeAloneScalar(m, v)
	}
	r.refill(st, freq*(x>>ProbBits)+v-start)
	return s
}

func (r *RansReader) DecodeAloneAdaptWarm(state int, m *Cdf16, steady uint8) uint32 {
	st := state & 3
	x := r.X[st]
	v := x & (ProbOne - 1)
	if hasAVX2 {
		s, start, freq := decodeAloneAdaptWarmAVX2(m, v, steady)
		r.refill(st, freq*(x>>ProbBits)+v-start)
		return s
	}
	s, start, freq := decodeAloneScalar(m, v)
	r.refill(st, freq*(x>>ProbBits)+v-start)
	AdaptWarmScalar(m, s, steady)
	return s
}

//go:noinline
func decodeMix2AdaptWarm2AVX2(m0, m1 *Cdf16, w *Weights, v uint32, steady uint8) (s, start, freq uint32) {
	v0 := archsimd.LoadUint16x16Array(&m0.C)
	v1 := archsimd.LoadUint16x16Array(&m1.C)
	res := floor16(v0.MulHigh(archsimd.BroadcastUint16x16(w.W[0])).Add(v1.MulHigh(archsimd.BroadcastUint16x16(w.W[1]))))
	s, start, freq = decodeVecAVX2(res, v)
	rs := &rateShifts[steady&7]
	r0 := uint64(rs[(m0.C[0]>>10)&31])
	r1 := uint64(rs[(m1.C[0]>>10)&31])
	st := archsimd.LoadInt16x16Array(&stepTable[s&15])
	iv0 := v0.AsInt16x16()
	iv1 := v1.AsInt16x16()
	iv0.Add(st.Sub(iv0).ShiftAllRight(r0)).StoreArray((*[16]int16)(unsafe.Pointer(&m0.C[0])))
	iv1.Add(st.Sub(iv1).ShiftAllRight(r1)).StoreArray((*[16]int16)(unsafe.Pointer(&m1.C[0])))
	return s, start, freq
}

//go:noinline
func decodeMix3Adapt1AVX2(m0, m1, m2 *Cdf16, w *Weights, v uint32, rate uint64) (s, start, freq uint32) {
	v2 := archsimd.LoadUint16x16Array(&m2.C)
	res := floor16(
		scale16(m0, w.W[0]).
			Add(scale16(m1, w.W[1])).
			Add(v2.MulHigh(archsimd.BroadcastUint16x16(w.W[2]))),
	)
	s, start, freq = decodeVecAVX2(res, v)
	st := archsimd.LoadInt16x16Array(&stepTable[s&15])
	iv2 := v2.AsInt16x16()
	iv2.Add(st.Sub(iv2).ShiftAllRight(rate)).StoreArray((*[16]int16)(unsafe.Pointer(&m2.C[0])))
	return s, start, freq
}

//go:noinline
func decodeMix4Adapt2AVX2(m0, m1, m2, m3 *Cdf16, w *Weights, v uint32, rate uint64) (s, start, freq uint32) {
	v2 := archsimd.LoadUint16x16Array(&m2.C)
	v3 := archsimd.LoadUint16x16Array(&m3.C)
	res := floor16(
		scale16(m0, w.W[0]).
			Add(scale16(m1, w.W[1])).
			Add(v2.MulHigh(archsimd.BroadcastUint16x16(w.W[2]))).
			Add(v3.MulHigh(archsimd.BroadcastUint16x16(w.W[3]))),
	)
	s, start, freq = decodeVecAVX2(res, v)
	st := archsimd.LoadInt16x16Array(&stepTable[s&15])
	iv2 := v2.AsInt16x16()
	iv3 := v3.AsInt16x16()
	iv2.Add(st.Sub(iv2).ShiftAllRight(rate)).StoreArray((*[16]int16)(unsafe.Pointer(&m2.C[0])))
	iv3.Add(st.Sub(iv3).ShiftAllRight(rate)).StoreArray((*[16]int16)(unsafe.Pointer(&m3.C[0])))
	return s, start, freq
}

func (r *RansReader) DecodeMix2(state int, m0, m1 *Cdf16, w *Weights) uint32 {
	st := state & 3
	x := r.X[st]
	v := x & (ProbOne - 1)
	var s, start, freq uint32
	if hasAVX2 {
		s, start, freq = decodeMix2AVX2(m0, m1, w, v)
	} else {
		s, start, freq = decodeMix2Scalar(m0, m1, w, v)
	}
	r.refill(st, freq*(x>>ProbBits)+v-start)
	return s
}

func (r *RansReader) DecodeMix2AdaptWarm2(state int, m0, m1 *Cdf16, w *Weights, steady uint8) uint32 {
	st := state & 3
	x := r.X[st]
	v := x & (ProbOne - 1)
	if hasAVX2 {
		s, start, freq := decodeMix2AdaptWarm2AVX2(m0, m1, w, v, steady)
		r.refill(st, freq*(x>>ProbBits)+v-start)
		return s
	}
	s, start, freq := decodeMix2Scalar(m0, m1, w, v)
	r.refill(st, freq*(x>>ProbBits)+v-start)
	AdaptWarmScalar(m0, s, steady)
	AdaptWarmScalar(m1, s, steady)
	return s
}

func (r *RansReader) DecodeMix3(state int, m0, m1, m2 *Cdf16, w *Weights) uint32 {
	st := state & 3
	x := r.X[st]
	v := x & (ProbOne - 1)
	var s, start, freq uint32
	if hasAVX2 {
		s, start, freq = decodeMix3AVX2(m0, m1, m2, w, v)
	} else {
		s, start, freq = decodeMix3Scalar(m0, m1, m2, w, v)
	}
	r.refill(st, freq*(x>>ProbBits)+v-start)
	return s
}

func (r *RansReader) DecodeMix3Adapt1(state int, m0, m1, m2 *Cdf16, w *Weights, rate uint64) uint32 {
	st := state & 3
	x := r.X[st]
	v := x & (ProbOne - 1)
	if hasAVX2 {
		s, start, freq := decodeMix3Adapt1AVX2(m0, m1, m2, w, v, rate)
		r.refill(st, freq*(x>>ProbBits)+v-start)
		return s
	}
	s, start, freq := decodeMix3Scalar(m0, m1, m2, w, v)
	r.refill(st, freq*(x>>ProbBits)+v-start)
	AdaptScalar(m2, s, rate)
	return s
}

func (r *RansReader) DecodeMix3AdaptWarm3(state int, m0, m1, m2 *Cdf16, w *Weights, steady uint8) uint32 {
	st := state & 3
	x := r.X[st]
	v := x & (ProbOne - 1)
	if hasAVX2 {
		s, start, freq := decodeMix3AdaptWarm3AVX2(m0, m1, m2, w, v, steady)
		r.refill(st, freq*(x>>ProbBits)+v-start)
		return s
	}
	s, start, freq := decodeMix3Scalar(m0, m1, m2, w, v)
	r.refill(st, freq*(x>>ProbBits)+v-start)
	AdaptWarmScalar(m0, s, steady)
	AdaptWarmScalar(m1, s, steady)
	AdaptWarmScalar(m2, s, steady)
	return s
}

func (r *RansReader) DecodeMix4(state int, m0, m1, m2, m3 *Cdf16, w *Weights) uint32 {
	st := state & 3
	x := r.X[st]
	v := x & (ProbOne - 1)
	var s, start, freq uint32
	if hasAVX2 {
		s, start, freq = decodeMix4AVX2(m0, m1, m2, m3, w, v)
	} else {
		s, start, freq = decodeMix4Scalar(m0, m1, m2, m3, w, v)
	}
	r.refill(st, freq*(x>>ProbBits)+v-start)
	return s
}

func (r *RansReader) DecodeMix4Adapt2(state int, m0, m1, m2, m3 *Cdf16, w *Weights, rate uint64) uint32 {
	st := state & 3
	x := r.X[st]
	v := x & (ProbOne - 1)
	if hasAVX2 {
		s, start, freq := decodeMix4Adapt2AVX2(m0, m1, m2, m3, w, v, rate)
		r.refill(st, freq*(x>>ProbBits)+v-start)
		return s
	}
	s, start, freq := decodeMix4Scalar(m0, m1, m2, m3, w, v)
	r.refill(st, freq*(x>>ProbBits)+v-start)
	AdaptScalar(m2, s, rate)
	AdaptScalar(m3, s, rate)
	return s
}

func decodeAlone(m *Cdf16, v uint32) (s, start, freq uint32) {
	if hasAVX2 {
		return decodeAloneAVX2(m, v)
	}
	return decodeAloneScalar(m, v)
}

func decodeMix2(m0, m1 *Cdf16, w *Weights, v uint32) (s, start, freq uint32) {
	if hasAVX2 {
		return decodeMix2AVX2(m0, m1, w, v)
	}
	return decodeMix2Scalar(m0, m1, w, v)
}

func decodeMix3(m0, m1, m2 *Cdf16, w *Weights, v uint32) (s, start, freq uint32) {
	if hasAVX2 {
		return decodeMix3AVX2(m0, m1, m2, w, v)
	}
	return decodeMix3Scalar(m0, m1, m2, w, v)
}

func decodeMix4(m0, m1, m2, m3 *Cdf16, w *Weights, v uint32) (s, start, freq uint32) {
	if hasAVX2 {
		return decodeMix4AVX2(m0, m1, m2, m3, w, v)
	}
	return decodeMix4Scalar(m0, m1, m2, m3, w, v)
}
