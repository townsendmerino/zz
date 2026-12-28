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

// Dist16 holds the 16 uint16 cumulative probabilities in 4 scalar uint64 fields (<= Go SSA's
// 4-field register decomposition limit), so ABIInternal passes/returns it strictly in 4 GP
// registers (AX, BX, CX, DI): zero VEX YMM instructions execute when !hasAVX2 on pre-AVX CPUs,
// and zero non-VEX XMM struct-zeroing MOVUPS instructions are emitted when hasAVX2 is active.
type Dist16 struct {
	w0, w1, w2, w3 uint64
}

func packDist16AVX2(v archsimd.Uint16x16) Dist16 {
	lo := v.GetLo().AsUint64x2()
	hi := v.GetHi().AsUint64x2()
	return Dist16{
		w0: lo.GetElem(0),
		w1: lo.GetElem(1),
		w2: hi.GetElem(0),
		w3: hi.GetElem(1),
	}
}

func unpackDist16AVX2(d Dist16) archsimd.Uint16x16 {
	lo := archsimd.BroadcastUint64x2(d.w0).SetElem(1, d.w1)
	hi := archsimd.BroadcastUint64x2(d.w2).SetElem(1, d.w3)
	return archsimd.BroadcastUint64x4(0).SetLo(lo).SetHi(hi).AsUint16x16()
}

var (
	rampAdd16 = [16]uint16{
		0 * Floor, 1 * Floor, 2 * Floor, 3 * Floor, 4 * Floor, 5 * Floor, 6 * Floor, 7 * Floor,
		8 * Floor, 9 * Floor, 10 * Floor, 11 * Floor, 12 * Floor, 13 * Floor, 14 * Floor, 15 * Floor,
	}
	rampMask16 = [16]uint16{
		0x0000, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff,
		0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff,
	}

	// Branchless VEX-only variable arithmetic right shift tables for r in 1..16:
	// For r in 2..16, (diff * 2^(16-r)) >> 16 via signed VPMULHW equals (diff >> r)
	// with positive int16 multipliers 1..16384 (avoiding Go 1.27's non-VEX MOVQ
	// emission in variable ShiftAllRight). For r == 1, immediate VPSRAW $1 is selected.
	shiftMulTable = func() [17][16]int16 {
		var t [17][16]int16
		for r := 2; r <= 16; r++ {
			mul := int16(1 << (16 - r))
			for lane := range 16 {
				t[r][lane] = mul
			}
		}
		return t
	}()

	shiftOneMask = func() [17][16]int16 {
		var t [17][16]int16
		for lane := range 16 {
			t[1][lane] = -1
		}
		return t
	}()

	pairShufLo = func() [16][16]int8 {
		var t [16][16]int8
		for s := range 16 {
			for b := range 16 {
				t[s][b] = -1
			}
			if s < 8 {
				t[s][0] = int8(2 * s)
				t[s][1] = int8(2*s + 1)
			}
			if s+1 < 8 {
				t[s][2] = int8(2 * (s + 1))
				t[s][3] = int8(2*(s+1) + 1)
			}
		}
		return t
	}()

	pairShufHi = func() [16][16]int8 {
		var t [16][16]int8
		for s := range 16 {
			for b := range 16 {
				t[s][b] = -1
			}
			if s >= 8 {
				hiIdx := s - 8
				t[s][0] = int8(2 * hiIdx)
				t[s][1] = int8(2*hiIdx + 1)
			}
			if s+1 >= 8 && s+1 < 16 {
				hiIdx := (s + 1) - 8
				t[s][2] = int8(2 * hiIdx)
				t[s][3] = int8(2*hiIdx + 1)
			}
		}
		return t
	}()

	pairEndPad = [16]uint32{
		0, 0, 0, 0, 0, 0, 0, 0,
		0, 0, 0, 0, 0, 0, 0, uint32(ProbOne) << 16,
	}
)

// shiftRightWarmAVX2 computes arithmetic (diff >> r) for r in 1..16 using strictly VEX-encoded
// AVX2 instructions (VPMULHW + VPSRAW $1 + VPAND + VPOR), avoiding AVX-SSE transition penalties.
func shiftRightWarmAVX2(diff archsimd.Int16x16, r uint8) archsimd.Int16x16 {
	idx := min(uint(r), 16)
	return diff.MulHigh(archsimd.LoadInt16x16Array(&shiftMulTable[idx])).
		Or(diff.ShiftAllRight(1).And(archsimd.LoadInt16x16Array(&shiftOneMask[idx])))
}

func shiftRightGenAVX2(diff archsimd.Int16x16, rate uint64) archsimd.Int16x16 {
	if rate == 0 {
		return diff
	}
	if rate >= 16 {
		// Arithmetic shift >= 16 yields sign mask (0 or -1).
		return diff.ShiftAllRight(15)
	}
	return shiftRightWarmAVX2(diff, uint8(rate))
}

func adaptVecGenAVX2(m *Cdf16, st archsimd.Int16x16, rate uint64) {
	p := (*[16]int16)(unsafe.Pointer(&m.C[0]))
	v := archsimd.LoadInt16x16Array(p)
	v.Add(shiftRightGenAVX2(st.Sub(v), rate)).StoreArray(p)
}

func adaptVecWarmAVX2(m *Cdf16, st archsimd.Int16x16, r uint8) {
	p := (*[16]int16)(unsafe.Pointer(&m.C[0]))
	v := archsimd.LoadInt16x16Array(p)
	v.Add(shiftRightWarmAVX2(st.Sub(v), r)).StoreArray(p)
}

func Adapt(m *Cdf16, s uint32, rate uint64) {
	if hasAVX2 {
		st := archsimd.LoadInt16x16Array(&stepTable[s&15])
		adaptVecGenAVX2(m, st, rate)
		return
	}
	AdaptScalar(m, s, rate)
}

func Adapt2(m0, m1 *Cdf16, s uint32, rate uint64) {
	if hasAVX2 {
		st := archsimd.LoadInt16x16Array(&stepTable[s&15])
		adaptVecGenAVX2(m0, st, rate)
		adaptVecGenAVX2(m1, st, rate)
		return
	}
	AdaptScalar(m0, s, rate)
	AdaptScalar(m1, s, rate)
}

func AdaptPair(m0 *Cdf16, rate0 uint64, m1 *Cdf16, rate1 uint64, s uint32) {
	if hasAVX2 {
		st := archsimd.LoadInt16x16Array(&stepTable[s&15])
		adaptVecGenAVX2(m0, st, rate0)
		adaptVecGenAVX2(m1, st, rate1)
		return
	}
	AdaptScalar(m0, s, rate0)
	AdaptScalar(m1, s, rate1)
}

func AdaptWarm(m *Cdf16, s uint32, steady uint8) {
	r := rateShifts[steady&7][(m.C[0]>>10)&31]
	if hasAVX2 && r > 0 {
		st := archsimd.LoadInt16x16Array(&stepTable[s&15])
		adaptVecWarmAVX2(m, st, r)
		return
	}
	AdaptScalar(m, s, uint64(r))
}

func AdaptWarm2(m0, m1 *Cdf16, s uint32, steady uint8) {
	if hasAVX2 {
		rs := &rateShifts[steady&7]
		r0 := rs[(m0.C[0]>>10)&31]
		r1 := rs[(m1.C[0]>>10)&31]
		if r0 > 0 && r1 > 0 {
			st := archsimd.LoadInt16x16Array(&stepTable[s&15])
			adaptVecWarmAVX2(m0, st, r0)
			adaptVecWarmAVX2(m1, st, r1)
			return
		}
	}
	AdaptWarmScalar(m0, s, steady)
	AdaptWarmScalar(m1, s, steady)
}

func AdaptWarm3(m0, m1, m2 *Cdf16, s uint32, steady uint8) {
	if hasAVX2 {
		rs := &rateShifts[steady&7]
		r0 := rs[(m0.C[0]>>10)&31]
		r1 := rs[(m1.C[0]>>10)&31]
		r2 := rs[(m2.C[0]>>10)&31]
		if r0 > 0 && r1 > 0 && r2 > 0 {
			st := archsimd.LoadInt16x16Array(&stepTable[s&15])
			adaptVecWarmAVX2(m0, st, r0)
			adaptVecWarmAVX2(m1, st, r1)
			adaptVecWarmAVX2(m2, st, r2)
			return
		}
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

func decodeVecAVX2(res archsimd.Uint16x16, v uint32) (s, start, freq uint32) {
	gt := res.AsInt16x16().Greater(archsimd.BroadcastInt16x16(int16(v))).ToInt16x16().AsInt8x32()
	gtMask32 := gt.Less(archsimd.BroadcastInt8x32(0)).ToBits()
	s = uint32((bits.TrailingZeros64(uint64(gtMask32)|(uint64(1)<<32)) >> 1) - 1)
	idx := s & 15
	pLo := res.GetLo().AsUint8x16().PermuteOrZero(archsimd.LoadInt8x16Array(&pairShufLo[idx]))
	pHi := res.GetHi().AsUint8x16().PermuteOrZero(archsimd.LoadInt8x16Array(&pairShufHi[idx]))
	pair := pLo.Or(pHi).AsUint32x4().GetElem(0) | pairEndPad[idx]
	start = pair & 0xFFFF
	return s, start, (pair >> 16) - start
}

func Alone(m *Cdf16) Dist16 {
	if hasAVX2 {
		return packDist16AVX2(floor16(scale16(m, WeightSum)))
	}
	w0, w1, w2, w3 := aloneScalarWords(m)
	return Dist16{w0: w0, w1: w1, w2: w2, w3: w3}
}

func Mix2(m0, m1 *Cdf16, w *Weights) Dist16 {
	if hasAVX2 {
		return packDist16AVX2(floor16(scale16(m0, w.W[0]).Add(scale16(m1, w.W[1]))))
	}
	w0, w1, w2, w3 := mix2ScalarWords(m0, m1, w)
	return Dist16{w0: w0, w1: w1, w2: w2, w3: w3}
}

func Mix3(m0, m1, m2 *Cdf16, w *Weights) Dist16 {
	if hasAVX2 {
		return packDist16AVX2(floor16(scale16(m0, w.W[0]).Add(scale16(m1, w.W[1])).Add(scale16(m2, w.W[2]))))
	}
	w0, w1, w2, w3 := mix3ScalarWords(m0, m1, m2, w)
	return Dist16{w0: w0, w1: w1, w2: w2, w3: w3}
}

func Mix4(m0, m1, m2, m3 *Cdf16, w *Weights) Dist16 {
	if hasAVX2 {
		return packDist16AVX2(floor16(scale16(m0, w.W[0]).Add(scale16(m1, w.W[1])).Add(scale16(m2, w.W[2])).Add(scale16(m3, w.W[3]))))
	}
	w0, w1, w2, w3 := mix4ScalarWords(m0, m1, m2, m3, w)
	return Dist16{w0: w0, w1: w1, w2: w2, w3: w3}
}

func DecodeDist(d Dist16, v uint32) (s, start, freq uint32) {
	if hasAVX2 {
		return decodeVecAVX2(unpackDist16AVX2(d), v)
	}
	return decodeScalarWords(d.w0, d.w1, d.w2, d.w3, v)
}

func decodeAlone(m *Cdf16, v uint32) (s, start, freq uint32) {
	if hasAVX2 {
		return decodeVecAVX2(floor16(scale16(m, WeightSum)), v)
	}
	return decodeAloneScalar(m, v)
}

func decodeMix2(m0, m1 *Cdf16, w *Weights, v uint32) (s, start, freq uint32) {
	if hasAVX2 {
		return decodeVecAVX2(floor16(scale16(m0, w.W[0]).Add(scale16(m1, w.W[1]))), v)
	}
	return decodeMix2Scalar(m0, m1, w, v)
}

func decodeMix3(m0, m1, m2 *Cdf16, w *Weights, v uint32) (s, start, freq uint32) {
	if hasAVX2 {
		return decodeVecAVX2(floor16(scale16(m0, w.W[0]).Add(scale16(m1, w.W[1])).Add(scale16(m2, w.W[2]))), v)
	}
	return decodeMix3Scalar(m0, m1, m2, w, v)
}

func decodeMix4(m0, m1, m2, m3 *Cdf16, w *Weights, v uint32) (s, start, freq uint32) {
	if hasAVX2 {
		return decodeVecAVX2(floor16(scale16(m0, w.W[0]).Add(scale16(m1, w.W[1])).Add(scale16(m2, w.W[2])).Add(scale16(m3, w.W[3]))), v)
	}
	return decodeMix4Scalar(m0, m1, m2, m3, w, v)
}

func (r *RansReader) DecodeAlone(state int, m *Cdf16) uint32 {
	st := state & 3
	x := r.X[st]
	v := x & (ProbOne - 1)
	s, start, freq := decodeAlone(m, v)
	r.refill(st, freq*(x>>ProbBits)+v-start)
	return s
}

func (r *RansReader) DecodeAloneAdaptWarm(state int, m *Cdf16, steady uint8) uint32 {
	st := state & 3
	x := r.X[st]
	v := x & (ProbOne - 1)
	if hasAVX2 {
		rate := rateShifts[steady&7][(m.C[0]>>10)&31]
		if rate > 0 {
			mv := archsimd.LoadUint16x16Array(&m.C)
			res := floor16(mv.MulHigh(archsimd.BroadcastUint16x16(WeightSum)))
			s, start, freq := decodeVecAVX2(res, v)
			r.refill(st, freq*(x>>ProbBits)+v-start)
			stp := archsimd.LoadInt16x16Array(&stepTable[s&15])
			iv := mv.AsInt16x16()
			iv.Add(shiftRightWarmAVX2(stp.Sub(iv), rate)).StoreArray((*[16]int16)(unsafe.Pointer(&m.C[0])))
			return s
		}
	}
	s, start, freq := decodeAloneScalar(m, v)
	r.refill(st, freq*(x>>ProbBits)+v-start)
	AdaptWarmScalar(m, s, steady)
	return s
}

func (r *RansReader) DecodeMix2(state int, m0, m1 *Cdf16, w *Weights) uint32 {
	st := state & 3
	x := r.X[st]
	v := x & (ProbOne - 1)
	s, start, freq := decodeMix2(m0, m1, w, v)
	r.refill(st, freq*(x>>ProbBits)+v-start)
	return s
}

func (r *RansReader) DecodeMix2AdaptWarm2(state int, m0, m1 *Cdf16, w *Weights, steady uint8) uint32 {
	st := state & 3
	x := r.X[st]
	v := x & (ProbOne - 1)
	if hasAVX2 {
		rs := &rateShifts[steady&7]
		r0 := rs[(m0.C[0]>>10)&31]
		r1 := rs[(m1.C[0]>>10)&31]
		if r0 > 0 && r1 > 0 {
			v0 := archsimd.LoadUint16x16Array(&m0.C)
			v1 := archsimd.LoadUint16x16Array(&m1.C)
			res := floor16(v0.MulHigh(archsimd.BroadcastUint16x16(w.W[0])).Add(v1.MulHigh(archsimd.BroadcastUint16x16(w.W[1]))))
			s, start, freq := decodeVecAVX2(res, v)
			r.refill(st, freq*(x>>ProbBits)+v-start)
			stp := archsimd.LoadInt16x16Array(&stepTable[s&15])
			iv0 := v0.AsInt16x16()
			iv1 := v1.AsInt16x16()
			iv0.Add(shiftRightWarmAVX2(stp.Sub(iv0), r0)).StoreArray((*[16]int16)(unsafe.Pointer(&m0.C[0])))
			iv1.Add(shiftRightWarmAVX2(stp.Sub(iv1), r1)).StoreArray((*[16]int16)(unsafe.Pointer(&m1.C[0])))
			return s
		}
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
	s, start, freq := decodeMix3(m0, m1, m2, w, v)
	r.refill(st, freq*(x>>ProbBits)+v-start)
	return s
}

func (r *RansReader) DecodeMix3Adapt1(state int, m0, m1, m2 *Cdf16, w *Weights, rate uint64) uint32 {
	st := state & 3
	x := r.X[st]
	v := x & (ProbOne - 1)
	if hasAVX2 {
		v2 := archsimd.LoadUint16x16Array(&m2.C)
		res := floor16(
			scale16(m0, w.W[0]).
				Add(scale16(m1, w.W[1])).
				Add(v2.MulHigh(archsimd.BroadcastUint16x16(w.W[2]))),
		)
		s, start, freq := decodeVecAVX2(res, v)
		r.refill(st, freq*(x>>ProbBits)+v-start)
		stp := archsimd.LoadInt16x16Array(&stepTable[s&15])
		iv2 := v2.AsInt16x16()
		iv2.Add(shiftRightGenAVX2(stp.Sub(iv2), rate)).StoreArray((*[16]int16)(unsafe.Pointer(&m2.C[0])))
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
		rs := &rateShifts[steady&7]
		r0 := rs[(m0.C[0]>>10)&31]
		r1 := rs[(m1.C[0]>>10)&31]
		r2 := rs[(m2.C[0]>>10)&31]
		if r0 > 0 && r1 > 0 && r2 > 0 {
			v0 := archsimd.LoadUint16x16Array(&m0.C)
			v1 := archsimd.LoadUint16x16Array(&m1.C)
			v2 := archsimd.LoadUint16x16Array(&m2.C)
			res := floor16(
				v0.MulHigh(archsimd.BroadcastUint16x16(w.W[0])).
					Add(v1.MulHigh(archsimd.BroadcastUint16x16(w.W[1]))).
					Add(v2.MulHigh(archsimd.BroadcastUint16x16(w.W[2]))),
			)
			s, start, freq := decodeVecAVX2(res, v)
			r.refill(st, freq*(x>>ProbBits)+v-start)
			stp := archsimd.LoadInt16x16Array(&stepTable[s&15])
			iv0 := v0.AsInt16x16()
			iv1 := v1.AsInt16x16()
			iv2 := v2.AsInt16x16()
			iv0.Add(shiftRightWarmAVX2(stp.Sub(iv0), r0)).StoreArray((*[16]int16)(unsafe.Pointer(&m0.C[0])))
			iv1.Add(shiftRightWarmAVX2(stp.Sub(iv1), r1)).StoreArray((*[16]int16)(unsafe.Pointer(&m1.C[0])))
			iv2.Add(shiftRightWarmAVX2(stp.Sub(iv2), r2)).StoreArray((*[16]int16)(unsafe.Pointer(&m2.C[0])))
			return s
		}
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
	s, start, freq := decodeMix4(m0, m1, m2, m3, w, v)
	r.refill(st, freq*(x>>ProbBits)+v-start)
	return s
}

func (r *RansReader) DecodeMix4Adapt2(state int, m0, m1, m2, m3 *Cdf16, w *Weights, rate uint64) uint32 {
	st := state & 3
	x := r.X[st]
	v := x & (ProbOne - 1)
	if hasAVX2 {
		v2 := archsimd.LoadUint16x16Array(&m2.C)
		v3 := archsimd.LoadUint16x16Array(&m3.C)
		res := floor16(
			scale16(m0, w.W[0]).
				Add(scale16(m1, w.W[1])).
				Add(v2.MulHigh(archsimd.BroadcastUint16x16(w.W[2]))).
				Add(v3.MulHigh(archsimd.BroadcastUint16x16(w.W[3]))),
		)
		s, start, freq := decodeVecAVX2(res, v)
		r.refill(st, freq*(x>>ProbBits)+v-start)
		stp := archsimd.LoadInt16x16Array(&stepTable[s&15])
		iv2 := v2.AsInt16x16()
		iv3 := v3.AsInt16x16()
		iv2.Add(shiftRightGenAVX2(stp.Sub(iv2), rate)).StoreArray((*[16]int16)(unsafe.Pointer(&m2.C[0])))
		iv3.Add(shiftRightGenAVX2(stp.Sub(iv3), rate)).StoreArray((*[16]int16)(unsafe.Pointer(&m3.C[0])))
		return s
	}
	s, start, freq := decodeMix4Scalar(m0, m1, m2, m3, w, v)
	r.refill(st, freq*(x>>ProbBits)+v-start)
	AdaptScalar(m2, s, rate)
	AdaptScalar(m3, s, rate)
	return s
}
