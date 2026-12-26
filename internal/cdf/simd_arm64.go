//go:build go1.27 && goexperiment.simd && arm64

package cdf

import (
	"simd/archsimd"
	"unsafe"
)

func SIMDEnabled() bool {
	return true
}

// Dist16 holds 16 cumulative probability lanes in two 128-bit NEON registers.
type Dist16 struct {
	lo archsimd.Uint16x8
	hi archsimd.Uint16x8
}

var (
	rampAddLo  = [8]uint16{0 * Floor, 1 * Floor, 2 * Floor, 3 * Floor, 4 * Floor, 5 * Floor, 6 * Floor, 7 * Floor}
	rampAddHi  = [8]uint16{8 * Floor, 9 * Floor, 10 * Floor, 11 * Floor, 12 * Floor, 13 * Floor, 14 * Floor, 15 * Floor}
	rampMaskLo = [8]uint16{0x0000, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff}
	probOneVec = [8]uint16{ProbOne, ProbOne, ProbOne, ProbOne, ProbOne, ProbOne, ProbOne, ProbOne}
	weightSumV = [8]uint16{WeightSum, WeightSum, WeightSum, WeightSum, WeightSum, WeightSum, WeightSum, WeightSum}

	negShiftTable = [8][8]int16{
		{0, 0, 0, 0, 0, 0, 0, 0},
		{-1, -1, -1, -1, -1, -1, -1, -1},
		{-2, -2, -2, -2, -2, -2, -2, -2},
		{-3, -3, -3, -3, -3, -3, -3, -3},
		{-4, -4, -4, -4, -4, -4, -4, -4},
		{-5, -5, -5, -5, -5, -5, -5, -5},
		{-6, -6, -6, -6, -6, -6, -6, -6},
		{-7, -7, -7, -7, -7, -7, -7, -7},
	}
)

func scale8v(p *[8]uint16, wv archsimd.Uint16x8) archsimd.Uint16x8 {
	a := archsimd.LoadUint16x8Array(p)
	return a.MulWidenLo(wv).ReshapeToUint16s().ConcatOdd(a.HiToLo().MulWidenLo(wv).ReshapeToUint16s())
}

func floorLo(lo archsimd.Uint16x8) archsimd.Uint16x8 {
	return lo.Add(archsimd.LoadUint16x8Array(&rampAddLo)).And(archsimd.LoadUint16x8Array(&rampMaskLo))
}

func floorHi(hi archsimd.Uint16x8) archsimd.Uint16x8 {
	return hi.Add(archsimd.LoadUint16x8Array(&rampAddHi))
}

func adaptVecShift(m *Cdf16, st0, st1, sh archsimd.Int16x8) {
	p0 := (*[8]int16)(unsafe.Pointer(&m.C[0]))
	p1 := (*[8]int16)(unsafe.Pointer(&m.C[8]))
	v0 := archsimd.LoadInt16x8Array(p0)
	v1 := archsimd.LoadInt16x8Array(p1)
	v0.Add(st0.Sub(v0).Shift(sh)).StoreArray(p0)
	v1.Add(st1.Sub(v1).Shift(sh)).StoreArray(p1)
}

func Adapt(m *Cdf16, s uint32, rate uint64) {
	st := &stepTable[s&15]
	st0 := archsimd.LoadInt16x8Array((*[8]int16)(unsafe.Pointer(&st[0])))
	st1 := archsimd.LoadInt16x8Array((*[8]int16)(unsafe.Pointer(&st[8])))
	p0 := (*[8]int16)(unsafe.Pointer(&m.C[0]))
	p1 := (*[8]int16)(unsafe.Pointer(&m.C[8]))
	v0 := archsimd.LoadInt16x8Array(p0)
	v1 := archsimd.LoadInt16x8Array(p1)
	if rate < 8 {
		sh := archsimd.LoadInt16x8Array(&negShiftTable[rate])
		v0.Add(st0.Sub(v0).Shift(sh)).StoreArray(p0)
		v1.Add(st1.Sub(v1).Shift(sh)).StoreArray(p1)
		return
	}
	v0.Add(st0.Sub(v0).ShiftAllRight(rate)).StoreArray(p0)
	v1.Add(st1.Sub(v1).ShiftAllRight(rate)).StoreArray(p1)
}

func Adapt2(m0, m1 *Cdf16, s uint32, rate uint64) {
	st := &stepTable[s&15]
	st0 := archsimd.LoadInt16x8Array((*[8]int16)(unsafe.Pointer(&st[0])))
	st1 := archsimd.LoadInt16x8Array((*[8]int16)(unsafe.Pointer(&st[8])))
	if rate < 8 {
		sh := archsimd.LoadInt16x8Array(&negShiftTable[rate])
		adaptVecShift(m0, st0, st1, sh)
		adaptVecShift(m1, st0, st1, sh)
		return
	}
	Adapt(m0, s, rate)
	Adapt(m1, s, rate)
}

func AdaptPair(m0 *Cdf16, rate0 uint64, m1 *Cdf16, rate1 uint64, s uint32) {
	st := &stepTable[s&15]
	st0 := archsimd.LoadInt16x8Array((*[8]int16)(unsafe.Pointer(&st[0])))
	st1 := archsimd.LoadInt16x8Array((*[8]int16)(unsafe.Pointer(&st[8])))
	if rate0 < 8 && rate1 < 8 {
		adaptVecShift(m0, st0, st1, archsimd.LoadInt16x8Array(&negShiftTable[rate0]))
		adaptVecShift(m1, st0, st1, archsimd.LoadInt16x8Array(&negShiftTable[rate1]))
		return
	}
	Adapt(m0, s, rate0)
	Adapt(m1, s, rate1)
}

func AdaptWarm(m *Cdf16, s uint32, steady uint8) {
	r := rateShifts[steady&7][(m.C[0]>>10)&31]
	st := &stepTable[s&15]
	st0 := archsimd.LoadInt16x8Array((*[8]int16)(unsafe.Pointer(&st[0])))
	st1 := archsimd.LoadInt16x8Array((*[8]int16)(unsafe.Pointer(&st[8])))
	sh := archsimd.LoadInt16x8Array(&negShiftTable[r&7])
	adaptVecShift(m, st0, st1, sh)
}

func AdaptWarm2(m0, m1 *Cdf16, s uint32, steady uint8) {
	rs := &rateShifts[steady&7]
	r0 := rs[(m0.C[0]>>10)&31] & 7
	r1 := rs[(m1.C[0]>>10)&31] & 7
	st := &stepTable[s&15]
	st0 := archsimd.LoadInt16x8Array((*[8]int16)(unsafe.Pointer(&st[0])))
	st1 := archsimd.LoadInt16x8Array((*[8]int16)(unsafe.Pointer(&st[8])))
	adaptVecShift(m0, st0, st1, archsimd.LoadInt16x8Array(&negShiftTable[r0]))
	adaptVecShift(m1, st0, st1, archsimd.LoadInt16x8Array(&negShiftTable[r1]))
}

func AdaptWarm3(m0, m1, m2 *Cdf16, s uint32, steady uint8) {
	rs := &rateShifts[steady&7]
	r0 := rs[(m0.C[0]>>10)&31] & 7
	r1 := rs[(m1.C[0]>>10)&31] & 7
	r2 := rs[(m2.C[0]>>10)&31] & 7
	st := &stepTable[s&15]
	st0 := archsimd.LoadInt16x8Array((*[8]int16)(unsafe.Pointer(&st[0])))
	st1 := archsimd.LoadInt16x8Array((*[8]int16)(unsafe.Pointer(&st[8])))
	adaptVecShift(m0, st0, st1, archsimd.LoadInt16x8Array(&negShiftTable[r0]))
	adaptVecShift(m1, st0, st1, archsimd.LoadInt16x8Array(&negShiftTable[r1]))
	adaptVecShift(m2, st0, st1, archsimd.LoadInt16x8Array(&negShiftTable[r2]))
}

func Alone(m *Cdf16) Dist16 {
	wv := archsimd.LoadUint16x8Array(&weightSumV)
	return Dist16{
		lo: floorLo(scale8v((*[8]uint16)(unsafe.Pointer(&m.C[0])), wv)),
		hi: floorHi(scale8v((*[8]uint16)(unsafe.Pointer(&m.C[8])), wv)),
	}
}

func Mix2(m0, m1 *Cdf16, w *Weights) Dist16 {
	w0 := archsimd.BroadcastUint16x8(w.W[0])
	w1 := archsimd.BroadcastUint16x8(w.W[1])
	lo := scale8v((*[8]uint16)(unsafe.Pointer(&m0.C[0])), w0).Add(scale8v((*[8]uint16)(unsafe.Pointer(&m1.C[0])), w1))
	hi := scale8v((*[8]uint16)(unsafe.Pointer(&m0.C[8])), w0).Add(scale8v((*[8]uint16)(unsafe.Pointer(&m1.C[8])), w1))
	return Dist16{lo: floorLo(lo), hi: floorHi(hi)}
}

func Mix3(m0, m1, m2 *Cdf16, w *Weights) Dist16 {
	w0 := archsimd.BroadcastUint16x8(w.W[0])
	w1 := archsimd.BroadcastUint16x8(w.W[1])
	w2 := archsimd.BroadcastUint16x8(w.W[2])
	lo := scale8v((*[8]uint16)(unsafe.Pointer(&m0.C[0])), w0).Add(scale8v((*[8]uint16)(unsafe.Pointer(&m1.C[0])), w1)).Add(scale8v((*[8]uint16)(unsafe.Pointer(&m2.C[0])), w2))
	hi := scale8v((*[8]uint16)(unsafe.Pointer(&m0.C[8])), w0).Add(scale8v((*[8]uint16)(unsafe.Pointer(&m1.C[8])), w1)).Add(scale8v((*[8]uint16)(unsafe.Pointer(&m2.C[8])), w2))
	return Dist16{lo: floorLo(lo), hi: floorHi(hi)}
}

func Mix4(m0, m1, m2, m3 *Cdf16, w *Weights) Dist16 {
	w0 := archsimd.BroadcastUint16x8(w.W[0])
	w1 := archsimd.BroadcastUint16x8(w.W[1])
	w2 := archsimd.BroadcastUint16x8(w.W[2])
	w3 := archsimd.BroadcastUint16x8(w.W[3])
	lo := scale8v((*[8]uint16)(unsafe.Pointer(&m0.C[0])), w0).Add(scale8v((*[8]uint16)(unsafe.Pointer(&m1.C[0])), w1)).Add(scale8v((*[8]uint16)(unsafe.Pointer(&m2.C[0])), w2)).Add(scale8v((*[8]uint16)(unsafe.Pointer(&m3.C[0])), w3))
	hi := scale8v((*[8]uint16)(unsafe.Pointer(&m0.C[8])), w0).Add(scale8v((*[8]uint16)(unsafe.Pointer(&m1.C[8])), w1)).Add(scale8v((*[8]uint16)(unsafe.Pointer(&m2.C[8])), w2)).Add(scale8v((*[8]uint16)(unsafe.Pointer(&m3.C[8])), w3))
	return Dist16{lo: floorLo(lo), hi: floorHi(hi)}
}

func DecodeDist(d Dist16, v uint32) (s, start, freq uint32) {
	vv := archsimd.BroadcastUint16x8(uint16(v))
	mLo := vv.GreaterEqual(d.lo)
	mHi := vv.GreaterEqual(d.hi)
	s = uint32(^mLo.ToInt16x8().Add(mHi.ToInt16x8()).ReduceSum()) & 15

	start = uint32(d.lo.Masked(mLo).Max(d.hi.Masked(mHi)).ReduceMax())
	p1 := archsimd.LoadUint16x8Array(&probOneVec)
	end := uint32(p1.IfElse(mLo, d.lo).Min(p1.IfElse(mHi, d.hi)).ReduceMin())
	return s, start, end - start
}

func scaleVec(a, wv archsimd.Uint16x8) archsimd.Uint16x8 {
	return a.MulWidenLo(wv).ReshapeToUint16s().ConcatOdd(a.HiToLo().MulWidenLo(wv).ReshapeToUint16s())
}

func (r *RansReader) DecodeAlone(state int, m *Cdf16) uint32 {
	st := state & 3
	x := r.X[st]
	v := x & (ProbOne - 1)
	wv := archsimd.LoadUint16x8Array(&weightSumV)
	lo := floorLo(scale8v((*[8]uint16)(unsafe.Pointer(&m.C[0])), wv))
	hi := floorHi(scale8v((*[8]uint16)(unsafe.Pointer(&m.C[8])), wv))
	vv := archsimd.BroadcastUint16x8(uint16(v))
	mLo := vv.GreaterEqual(lo)
	mHi := vv.GreaterEqual(hi)
	s := uint32(^mLo.ToInt16x8().Add(mHi.ToInt16x8()).ReduceSum()) & 15
	start := uint32(lo.Masked(mLo).Max(hi.Masked(mHi)).ReduceMax())
	p1 := archsimd.LoadUint16x8Array(&probOneVec)
	end := uint32(p1.IfElse(mLo, lo).Min(p1.IfElse(mHi, hi)).ReduceMin())
	r.refill(st, (end-start)*(x>>ProbBits)+v-start)
	return s
}

func (r *RansReader) DecodeAloneAdaptWarm(state int, m *Cdf16, steady uint8) uint32 {
	st := state & 3
	x := r.X[st]
	v := x & (ProbOne - 1)
	a0 := archsimd.LoadUint16x8Array((*[8]uint16)(unsafe.Pointer(&m.C[0])))
	a1 := archsimd.LoadUint16x8Array((*[8]uint16)(unsafe.Pointer(&m.C[8])))
	wv := archsimd.LoadUint16x8Array(&weightSumV)
	lo := floorLo(scaleVec(a0, wv))
	hi := floorHi(scaleVec(a1, wv))
	vv := archsimd.BroadcastUint16x8(uint16(v))
	mLo := vv.GreaterEqual(lo)
	mHi := vv.GreaterEqual(hi)
	s := uint32(^mLo.ToInt16x8().Add(mHi.ToInt16x8()).ReduceSum()) & 15
	start := uint32(lo.Masked(mLo).Max(hi.Masked(mHi)).ReduceMax())
	p1 := archsimd.LoadUint16x8Array(&probOneVec)
	end := uint32(p1.IfElse(mLo, lo).Min(p1.IfElse(mHi, hi)).ReduceMin())
	r.refill(st, (end-start)*(x>>ProbBits)+v-start)

	rate := rateShifts[steady&7][(m.C[0]>>10)&31] & 7
	stp := &stepTable[s]
	st0 := archsimd.LoadInt16x8Array((*[8]int16)(unsafe.Pointer(&stp[0])))
	st1 := archsimd.LoadInt16x8Array((*[8]int16)(unsafe.Pointer(&stp[8])))
	sh := archsimd.LoadInt16x8Array(&negShiftTable[rate])
	v0 := a0.BitsToInt16()
	v1 := a1.BitsToInt16()
	v0.Add(st0.Sub(v0).Shift(sh)).StoreArray((*[8]int16)(unsafe.Pointer(&m.C[0])))
	v1.Add(st1.Sub(v1).Shift(sh)).StoreArray((*[8]int16)(unsafe.Pointer(&m.C[8])))
	return s
}

func (r *RansReader) DecodeMix2(state int, m0, m1 *Cdf16, w *Weights) uint32 {
	st := state & 3
	x := r.X[st]
	v := x & (ProbOne - 1)
	w0 := archsimd.BroadcastUint16x8(w.W[0])
	w1 := archsimd.BroadcastUint16x8(w.W[1])
	lo := floorLo(scale8v((*[8]uint16)(unsafe.Pointer(&m0.C[0])), w0).Add(scale8v((*[8]uint16)(unsafe.Pointer(&m1.C[0])), w1)))
	hi := floorHi(scale8v((*[8]uint16)(unsafe.Pointer(&m0.C[8])), w0).Add(scale8v((*[8]uint16)(unsafe.Pointer(&m1.C[8])), w1)))
	vv := archsimd.BroadcastUint16x8(uint16(v))
	mLo := vv.GreaterEqual(lo)
	mHi := vv.GreaterEqual(hi)
	s := uint32(^mLo.ToInt16x8().Add(mHi.ToInt16x8()).ReduceSum()) & 15
	start := uint32(lo.Masked(mLo).Max(hi.Masked(mHi)).ReduceMax())
	p1 := archsimd.LoadUint16x8Array(&probOneVec)
	end := uint32(p1.IfElse(mLo, lo).Min(p1.IfElse(mHi, hi)).ReduceMin())
	r.refill(st, (end-start)*(x>>ProbBits)+v-start)
	return s
}

func (r *RansReader) DecodeMix2AdaptWarm2(state int, m0, m1 *Cdf16, w *Weights, steady uint8) uint32 {
	st := state & 3
	x := r.X[st]
	v := x & (ProbOne - 1)
	a00 := archsimd.LoadUint16x8Array((*[8]uint16)(unsafe.Pointer(&m0.C[0])))
	a01 := archsimd.LoadUint16x8Array((*[8]uint16)(unsafe.Pointer(&m0.C[8])))
	a10 := archsimd.LoadUint16x8Array((*[8]uint16)(unsafe.Pointer(&m1.C[0])))
	a11 := archsimd.LoadUint16x8Array((*[8]uint16)(unsafe.Pointer(&m1.C[8])))
	w0 := archsimd.BroadcastUint16x8(w.W[0])
	w1 := archsimd.BroadcastUint16x8(w.W[1])
	lo := floorLo(scaleVec(a00, w0).Add(scaleVec(a10, w1)))
	hi := floorHi(scaleVec(a01, w0).Add(scaleVec(a11, w1)))
	vv := archsimd.BroadcastUint16x8(uint16(v))
	mLo := vv.GreaterEqual(lo)
	mHi := vv.GreaterEqual(hi)
	s := uint32(^mLo.ToInt16x8().Add(mHi.ToInt16x8()).ReduceSum()) & 15
	start := uint32(lo.Masked(mLo).Max(hi.Masked(mHi)).ReduceMax())
	p1 := archsimd.LoadUint16x8Array(&probOneVec)
	end := uint32(p1.IfElse(mLo, lo).Min(p1.IfElse(mHi, hi)).ReduceMin())
	r.refill(st, (end-start)*(x>>ProbBits)+v-start)

	rs := &rateShifts[steady&7]
	r0 := rs[(m0.C[0]>>10)&31] & 7
	r1 := rs[(m1.C[0]>>10)&31] & 7
	stp := &stepTable[s]
	st0 := archsimd.LoadInt16x8Array((*[8]int16)(unsafe.Pointer(&stp[0])))
	st1 := archsimd.LoadInt16x8Array((*[8]int16)(unsafe.Pointer(&stp[8])))
	sh0 := archsimd.LoadInt16x8Array(&negShiftTable[r0])
	v00, v01 := a00.BitsToInt16(), a01.BitsToInt16()
	v00.Add(st0.Sub(v00).Shift(sh0)).StoreArray((*[8]int16)(unsafe.Pointer(&m0.C[0])))
	v01.Add(st1.Sub(v01).Shift(sh0)).StoreArray((*[8]int16)(unsafe.Pointer(&m0.C[8])))
	sh1 := archsimd.LoadInt16x8Array(&negShiftTable[r1])
	v10, v11 := a10.BitsToInt16(), a11.BitsToInt16()
	v10.Add(st0.Sub(v10).Shift(sh1)).StoreArray((*[8]int16)(unsafe.Pointer(&m1.C[0])))
	v11.Add(st1.Sub(v11).Shift(sh1)).StoreArray((*[8]int16)(unsafe.Pointer(&m1.C[8])))
	return s
}

func (r *RansReader) DecodeMix3(state int, m0, m1, m2 *Cdf16, w *Weights) uint32 {
	st := state & 3
	x := r.X[st]
	v := x & (ProbOne - 1)
	w0 := archsimd.BroadcastUint16x8(w.W[0])
	w1 := archsimd.BroadcastUint16x8(w.W[1])
	w2 := archsimd.BroadcastUint16x8(w.W[2])
	lo := floorLo(scale8v((*[8]uint16)(unsafe.Pointer(&m0.C[0])), w0).Add(scale8v((*[8]uint16)(unsafe.Pointer(&m1.C[0])), w1)).Add(scale8v((*[8]uint16)(unsafe.Pointer(&m2.C[0])), w2)))
	hi := floorHi(scale8v((*[8]uint16)(unsafe.Pointer(&m0.C[8])), w0).Add(scale8v((*[8]uint16)(unsafe.Pointer(&m1.C[8])), w1)).Add(scale8v((*[8]uint16)(unsafe.Pointer(&m2.C[8])), w2)))
	vv := archsimd.BroadcastUint16x8(uint16(v))
	mLo := vv.GreaterEqual(lo)
	mHi := vv.GreaterEqual(hi)
	s := uint32(^mLo.ToInt16x8().Add(mHi.ToInt16x8()).ReduceSum()) & 15
	start := uint32(lo.Masked(mLo).Max(hi.Masked(mHi)).ReduceMax())
	p1 := archsimd.LoadUint16x8Array(&probOneVec)
	end := uint32(p1.IfElse(mLo, lo).Min(p1.IfElse(mHi, hi)).ReduceMin())
	r.refill(st, (end-start)*(x>>ProbBits)+v-start)
	return s
}

func (r *RansReader) DecodeMix3Adapt1(state int, m0, m1, m2 *Cdf16, w *Weights, rate uint64) uint32 {
	st := state & 3
	x := r.X[st]
	v := x & (ProbOne - 1)
	a20 := archsimd.LoadUint16x8Array((*[8]uint16)(unsafe.Pointer(&m2.C[0])))
	a21 := archsimd.LoadUint16x8Array((*[8]uint16)(unsafe.Pointer(&m2.C[8])))
	w0 := archsimd.BroadcastUint16x8(w.W[0])
	w1 := archsimd.BroadcastUint16x8(w.W[1])
	w2 := archsimd.BroadcastUint16x8(w.W[2])
	lo := floorLo(scale8v((*[8]uint16)(unsafe.Pointer(&m0.C[0])), w0).Add(scale8v((*[8]uint16)(unsafe.Pointer(&m1.C[0])), w1)).Add(scaleVec(a20, w2)))
	hi := floorHi(scale8v((*[8]uint16)(unsafe.Pointer(&m0.C[8])), w0).Add(scale8v((*[8]uint16)(unsafe.Pointer(&m1.C[8])), w1)).Add(scaleVec(a21, w2)))
	vv := archsimd.BroadcastUint16x8(uint16(v))
	mLo := vv.GreaterEqual(lo)
	mHi := vv.GreaterEqual(hi)
	s := uint32(^mLo.ToInt16x8().Add(mHi.ToInt16x8()).ReduceSum()) & 15
	start := uint32(lo.Masked(mLo).Max(hi.Masked(mHi)).ReduceMax())
	p1 := archsimd.LoadUint16x8Array(&probOneVec)
	end := uint32(p1.IfElse(mLo, lo).Min(p1.IfElse(mHi, hi)).ReduceMin())
	r.refill(st, (end-start)*(x>>ProbBits)+v-start)

	stp := &stepTable[s]
	st0 := archsimd.LoadInt16x8Array((*[8]int16)(unsafe.Pointer(&stp[0])))
	st1 := archsimd.LoadInt16x8Array((*[8]int16)(unsafe.Pointer(&stp[8])))
	v20, v21 := a20.BitsToInt16(), a21.BitsToInt16()
	if rate < 8 {
		sh := archsimd.LoadInt16x8Array(&negShiftTable[rate])
		v20.Add(st0.Sub(v20).Shift(sh)).StoreArray((*[8]int16)(unsafe.Pointer(&m2.C[0])))
		v21.Add(st1.Sub(v21).Shift(sh)).StoreArray((*[8]int16)(unsafe.Pointer(&m2.C[8])))
	} else {
		v20.Add(st0.Sub(v20).ShiftAllRight(rate)).StoreArray((*[8]int16)(unsafe.Pointer(&m2.C[0])))
		v21.Add(st1.Sub(v21).ShiftAllRight(rate)).StoreArray((*[8]int16)(unsafe.Pointer(&m2.C[8])))
	}
	return s
}

func (r *RansReader) DecodeMix3AdaptWarm3(state int, m0, m1, m2 *Cdf16, w *Weights, steady uint8) uint32 {
	st := state & 3
	x := r.X[st]
	v := x & (ProbOne - 1)
	a00 := archsimd.LoadUint16x8Array((*[8]uint16)(unsafe.Pointer(&m0.C[0])))
	a01 := archsimd.LoadUint16x8Array((*[8]uint16)(unsafe.Pointer(&m0.C[8])))
	a10 := archsimd.LoadUint16x8Array((*[8]uint16)(unsafe.Pointer(&m1.C[0])))
	a11 := archsimd.LoadUint16x8Array((*[8]uint16)(unsafe.Pointer(&m1.C[8])))
	a20 := archsimd.LoadUint16x8Array((*[8]uint16)(unsafe.Pointer(&m2.C[0])))
	a21 := archsimd.LoadUint16x8Array((*[8]uint16)(unsafe.Pointer(&m2.C[8])))

	w0 := archsimd.BroadcastUint16x8(w.W[0])
	w1 := archsimd.BroadcastUint16x8(w.W[1])
	w2 := archsimd.BroadcastUint16x8(w.W[2])
	lo := floorLo(scaleVec(a00, w0).Add(scaleVec(a10, w1)).Add(scaleVec(a20, w2)))
	hi := floorHi(scaleVec(a01, w0).Add(scaleVec(a11, w1)).Add(scaleVec(a21, w2)))
	vv := archsimd.BroadcastUint16x8(uint16(v))
	mLo := vv.GreaterEqual(lo)
	mHi := vv.GreaterEqual(hi)
	s := uint32(^mLo.ToInt16x8().Add(mHi.ToInt16x8()).ReduceSum()) & 15
	start := uint32(lo.Masked(mLo).Max(hi.Masked(mHi)).ReduceMax())
	p1 := archsimd.LoadUint16x8Array(&probOneVec)
	end := uint32(p1.IfElse(mLo, lo).Min(p1.IfElse(mHi, hi)).ReduceMin())
	r.refill(st, (end-start)*(x>>ProbBits)+v-start)

	rs := &rateShifts[steady&7]
	r0 := rs[(m0.C[0]>>10)&31] & 7
	r1 := rs[(m1.C[0]>>10)&31] & 7
	r2 := rs[(m2.C[0]>>10)&31] & 7
	stp := &stepTable[s]
	st0 := archsimd.LoadInt16x8Array((*[8]int16)(unsafe.Pointer(&stp[0])))
	st1 := archsimd.LoadInt16x8Array((*[8]int16)(unsafe.Pointer(&stp[8])))

	sh0 := archsimd.LoadInt16x8Array(&negShiftTable[r0])
	v00, v01 := a00.BitsToInt16(), a01.BitsToInt16()
	v00.Add(st0.Sub(v00).Shift(sh0)).StoreArray((*[8]int16)(unsafe.Pointer(&m0.C[0])))
	v01.Add(st1.Sub(v01).Shift(sh0)).StoreArray((*[8]int16)(unsafe.Pointer(&m0.C[8])))

	sh1 := archsimd.LoadInt16x8Array(&negShiftTable[r1])
	v10, v11 := a10.BitsToInt16(), a11.BitsToInt16()
	v10.Add(st0.Sub(v10).Shift(sh1)).StoreArray((*[8]int16)(unsafe.Pointer(&m1.C[0])))
	v11.Add(st1.Sub(v11).Shift(sh1)).StoreArray((*[8]int16)(unsafe.Pointer(&m1.C[8])))

	sh2 := archsimd.LoadInt16x8Array(&negShiftTable[r2])
	v20, v21 := a20.BitsToInt16(), a21.BitsToInt16()
	v20.Add(st0.Sub(v20).Shift(sh2)).StoreArray((*[8]int16)(unsafe.Pointer(&m2.C[0])))
	v21.Add(st1.Sub(v21).Shift(sh2)).StoreArray((*[8]int16)(unsafe.Pointer(&m2.C[8])))
	return s
}

func (r *RansReader) DecodeMix4(state int, m0, m1, m2, m3 *Cdf16, w *Weights) uint32 {
	st := state & 3
	x := r.X[st]
	v := x & (ProbOne - 1)
	w0 := archsimd.BroadcastUint16x8(w.W[0])
	w1 := archsimd.BroadcastUint16x8(w.W[1])
	w2 := archsimd.BroadcastUint16x8(w.W[2])
	w3 := archsimd.BroadcastUint16x8(w.W[3])
	lo := floorLo(scale8v((*[8]uint16)(unsafe.Pointer(&m0.C[0])), w0).Add(scale8v((*[8]uint16)(unsafe.Pointer(&m1.C[0])), w1)).Add(scale8v((*[8]uint16)(unsafe.Pointer(&m2.C[0])), w2)).Add(scale8v((*[8]uint16)(unsafe.Pointer(&m3.C[0])), w3)))
	hi := floorHi(scale8v((*[8]uint16)(unsafe.Pointer(&m0.C[8])), w0).Add(scale8v((*[8]uint16)(unsafe.Pointer(&m1.C[8])), w1)).Add(scale8v((*[8]uint16)(unsafe.Pointer(&m2.C[8])), w2)).Add(scale8v((*[8]uint16)(unsafe.Pointer(&m3.C[8])), w3)))
	vv := archsimd.BroadcastUint16x8(uint16(v))
	mLo := vv.GreaterEqual(lo)
	mHi := vv.GreaterEqual(hi)
	s := uint32(^mLo.ToInt16x8().Add(mHi.ToInt16x8()).ReduceSum()) & 15
	start := uint32(lo.Masked(mLo).Max(hi.Masked(mHi)).ReduceMax())
	p1 := archsimd.LoadUint16x8Array(&probOneVec)
	end := uint32(p1.IfElse(mLo, lo).Min(p1.IfElse(mHi, hi)).ReduceMin())
	r.refill(st, (end-start)*(x>>ProbBits)+v-start)
	return s
}

func (r *RansReader) DecodeMix4Adapt2(state int, m0, m1, m2, m3 *Cdf16, w *Weights, rate uint64) uint32 {
	st := state & 3
	x := r.X[st]
	v := x & (ProbOne - 1)
	a20 := archsimd.LoadUint16x8Array((*[8]uint16)(unsafe.Pointer(&m2.C[0])))
	a21 := archsimd.LoadUint16x8Array((*[8]uint16)(unsafe.Pointer(&m2.C[8])))
	a30 := archsimd.LoadUint16x8Array((*[8]uint16)(unsafe.Pointer(&m3.C[0])))
	a31 := archsimd.LoadUint16x8Array((*[8]uint16)(unsafe.Pointer(&m3.C[8])))
	w0 := archsimd.BroadcastUint16x8(w.W[0])
	w1 := archsimd.BroadcastUint16x8(w.W[1])
	w2 := archsimd.BroadcastUint16x8(w.W[2])
	w3 := archsimd.BroadcastUint16x8(w.W[3])
	lo := floorLo(scale8v((*[8]uint16)(unsafe.Pointer(&m0.C[0])), w0).Add(scale8v((*[8]uint16)(unsafe.Pointer(&m1.C[0])), w1)).Add(scaleVec(a20, w2)).Add(scaleVec(a30, w3)))
	hi := floorHi(scale8v((*[8]uint16)(unsafe.Pointer(&m0.C[8])), w0).Add(scale8v((*[8]uint16)(unsafe.Pointer(&m1.C[8])), w1)).Add(scaleVec(a21, w2)).Add(scaleVec(a31, w3)))
	vv := archsimd.BroadcastUint16x8(uint16(v))
	mLo := vv.GreaterEqual(lo)
	mHi := vv.GreaterEqual(hi)
	s := uint32(^mLo.ToInt16x8().Add(mHi.ToInt16x8()).ReduceSum()) & 15
	start := uint32(lo.Masked(mLo).Max(hi.Masked(mHi)).ReduceMax())
	p1 := archsimd.LoadUint16x8Array(&probOneVec)
	end := uint32(p1.IfElse(mLo, lo).Min(p1.IfElse(mHi, hi)).ReduceMin())
	r.refill(st, (end-start)*(x>>ProbBits)+v-start)

	stp := &stepTable[s]
	st0 := archsimd.LoadInt16x8Array((*[8]int16)(unsafe.Pointer(&stp[0])))
	st1 := archsimd.LoadInt16x8Array((*[8]int16)(unsafe.Pointer(&stp[8])))
	v20, v21 := a20.BitsToInt16(), a21.BitsToInt16()
	v30, v31 := a30.BitsToInt16(), a31.BitsToInt16()
	if rate < 8 {
		sh := archsimd.LoadInt16x8Array(&negShiftTable[rate])
		v20.Add(st0.Sub(v20).Shift(sh)).StoreArray((*[8]int16)(unsafe.Pointer(&m2.C[0])))
		v21.Add(st1.Sub(v21).Shift(sh)).StoreArray((*[8]int16)(unsafe.Pointer(&m2.C[8])))
		v30.Add(st0.Sub(v30).Shift(sh)).StoreArray((*[8]int16)(unsafe.Pointer(&m3.C[0])))
		v31.Add(st1.Sub(v31).Shift(sh)).StoreArray((*[8]int16)(unsafe.Pointer(&m3.C[8])))
	} else {
		v20.Add(st0.Sub(v20).ShiftAllRight(rate)).StoreArray((*[8]int16)(unsafe.Pointer(&m2.C[0])))
		v21.Add(st1.Sub(v21).ShiftAllRight(rate)).StoreArray((*[8]int16)(unsafe.Pointer(&m2.C[8])))
		v30.Add(st0.Sub(v30).ShiftAllRight(rate)).StoreArray((*[8]int16)(unsafe.Pointer(&m3.C[0])))
		v31.Add(st1.Sub(v31).ShiftAllRight(rate)).StoreArray((*[8]int16)(unsafe.Pointer(&m3.C[8])))
	}
	return s
}

func decodeAlone(m *Cdf16, v uint32) (s, start, freq uint32) {
	return DecodeDist(Alone(m), v)
}

func decodeMix2(m0, m1 *Cdf16, w *Weights, v uint32) (s, start, freq uint32) {
	return DecodeDist(Mix2(m0, m1, w), v)
}

func decodeMix3(m0, m1, m2 *Cdf16, w *Weights, v uint32) (s, start, freq uint32) {
	return DecodeDist(Mix3(m0, m1, m2, w), v)
}

func decodeMix4(m0, m1, m2, m3 *Cdf16, w *Weights, v uint32) (s, start, freq uint32) {
	return DecodeDist(Mix4(m0, m1, m2, m3, w), v)
}
