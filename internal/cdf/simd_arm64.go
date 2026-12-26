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
)

func scale8(p *[8]uint16, w uint16) archsimd.Uint16x8 {
	a := archsimd.LoadUint16x8Array(p)
	wv := archsimd.BroadcastUint16x8(w)
	return a.MulWidenLo(wv).ReshapeToUint16s().ConcatOdd(a.HiToLo().MulWidenLo(wv).ReshapeToUint16s())
}

func floorLo(lo archsimd.Uint16x8) archsimd.Uint16x8 {
	return lo.Add(archsimd.LoadUint16x8Array(&rampAddLo)).And(archsimd.LoadUint16x8Array(&rampMaskLo))
}

func floorHi(hi archsimd.Uint16x8) archsimd.Uint16x8 {
	return hi.Add(archsimd.LoadUint16x8Array(&rampAddHi))
}

func adapt8(p, st *[8]int16, rate uint64) {
	v := archsimd.LoadInt16x8Array(p)
	v.Add(archsimd.LoadInt16x8Array(st).Sub(v).ShiftAllRight(rate)).StoreArray(p)
}

func Adapt(m *Cdf16, s uint32, rate uint64) {
	st := &stepTable[s&15]
	adapt8((*[8]int16)(unsafe.Pointer(&m.C[0])), (*[8]int16)(unsafe.Pointer(&st[0])), rate)
	adapt8((*[8]int16)(unsafe.Pointer(&m.C[8])), (*[8]int16)(unsafe.Pointer(&st[8])), rate)
}

func AdaptWarm(m *Cdf16, s uint32, steady uint8) {
	r := uint64(rateShifts[steady&7][(m.C[0]>>10)&31])
	Adapt(m, s, r)
}

func Alone(m *Cdf16) Dist16 {
	return Dist16{
		lo: floorLo(scale8((*[8]uint16)(unsafe.Pointer(&m.C[0])), WeightSum)),
		hi: floorHi(scale8((*[8]uint16)(unsafe.Pointer(&m.C[8])), WeightSum)),
	}
}

func Mix2(m0, m1 *Cdf16, w *Weights) Dist16 {
	w0, w1 := w.W[0], w.W[1]
	lo := scale8((*[8]uint16)(unsafe.Pointer(&m0.C[0])), w0).Add(scale8((*[8]uint16)(unsafe.Pointer(&m1.C[0])), w1))
	hi := scale8((*[8]uint16)(unsafe.Pointer(&m0.C[8])), w0).Add(scale8((*[8]uint16)(unsafe.Pointer(&m1.C[8])), w1))
	return Dist16{lo: floorLo(lo), hi: floorHi(hi)}
}

func Mix3(m0, m1, m2 *Cdf16, w *Weights) Dist16 {
	w0, w1, w2 := w.W[0], w.W[1], w.W[2]
	lo := scale8((*[8]uint16)(unsafe.Pointer(&m0.C[0])), w0).Add(scale8((*[8]uint16)(unsafe.Pointer(&m1.C[0])), w1)).Add(scale8((*[8]uint16)(unsafe.Pointer(&m2.C[0])), w2))
	hi := scale8((*[8]uint16)(unsafe.Pointer(&m0.C[8])), w0).Add(scale8((*[8]uint16)(unsafe.Pointer(&m1.C[8])), w1)).Add(scale8((*[8]uint16)(unsafe.Pointer(&m2.C[8])), w2))
	return Dist16{lo: floorLo(lo), hi: floorHi(hi)}
}

func Mix4(m0, m1, m2, m3 *Cdf16, w *Weights) Dist16 {
	w0, w1, w2, w3 := w.W[0], w.W[1], w.W[2], w.W[3]
	lo := scale8((*[8]uint16)(unsafe.Pointer(&m0.C[0])), w0).Add(scale8((*[8]uint16)(unsafe.Pointer(&m1.C[0])), w1)).Add(scale8((*[8]uint16)(unsafe.Pointer(&m2.C[0])), w2)).Add(scale8((*[8]uint16)(unsafe.Pointer(&m3.C[0])), w3))
	hi := scale8((*[8]uint16)(unsafe.Pointer(&m0.C[8])), w0).Add(scale8((*[8]uint16)(unsafe.Pointer(&m1.C[8])), w1)).Add(scale8((*[8]uint16)(unsafe.Pointer(&m2.C[8])), w2)).Add(scale8((*[8]uint16)(unsafe.Pointer(&m3.C[8])), w3))
	return Dist16{lo: floorLo(lo), hi: floorHi(hi)}
}

func DecodeDist(d Dist16, v uint32) (s, start, freq uint32) {
	vv := archsimd.BroadcastUint16x8(uint16(v))
	mLo := vv.GreaterEqual(d.lo).ToInt16x8()
	mHi := vv.GreaterEqual(d.hi).ToInt16x8()
	s = uint32(^mLo.Add(mHi).ReduceSum()) & 15

	var spread [17]uint16
	d.lo.StoreArray((*[8]uint16)(unsafe.Pointer(&spread[0])))
	d.hi.StoreArray((*[8]uint16)(unsafe.Pointer(&spread[8])))
	spread[16] = ProbOne

	st := uint32(spread[s])
	return s, st, uint32(spread[s+1]) - st
}
