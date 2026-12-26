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

// Dist16 holds 17 cumulative probability borders (0..15 loaded into AVX2 YMM on AVX2 hosts,
// with seamless runtime fallback on pre-AVX2 x86-64 CPUs and Rosetta 2).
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

//go:noinline
func adaptAVX2(m *Cdf16, s uint32, rate uint64) {
	p := (*[16]int16)(unsafe.Pointer(&m.C[0]))
	st := &stepTable[s&15]
	v := archsimd.LoadInt16x16Array(p)
	v.Add(archsimd.LoadInt16x16Array(st).Sub(v).ShiftAllRight(rate)).StoreArray(p)
}

func Adapt(m *Cdf16, s uint32, rate uint64) {
	if hasAVX2 {
		adaptAVX2(m, s, rate)
		return
	}
	AdaptScalar(m, s, rate)
}

func AdaptWarm(m *Cdf16, s uint32, steady uint8) {
	r := uint64(rateShifts[steady&7][(m.C[0]>>10)&31])
	Adapt(m, s, r)
}

func scale16(m *Cdf16, w uint16) archsimd.Uint16x16 {
	return archsimd.LoadUint16x16Array(&m.C).MulHigh(archsimd.BroadcastUint16x16(w))
}

func storeFloor16(v archsimd.Uint16x16, out *Dist16) {
	res := v.Add(archsimd.LoadUint16x16Array(&rampAdd16)).And(archsimd.LoadUint16x16Array(&rampMask16))
	res.StoreArray((*[16]uint16)(unsafe.Pointer(&out[0])))
	out[16] = ProbOne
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
	// Pure AVX2: VPCMPGTW + VPMOVMSKB + POPCNT (zero AVX-512 instructions!)
	dv := archsimd.LoadInt16x16Array((*[16]int16)(unsafe.Pointer(&d[0])))
	gtMask32 := dv.Greater(archsimd.BroadcastInt16x16(int16(v))).ToInt16x16().AsInt8x32().ToMask().ToBits()
	return uint32(15-(bits.OnesCount32(gtMask32)>>1)) & 15
}

func DecodeDist(d Dist16, v uint32) (s, start, freq uint32) {
	if hasAVX2 {
		s = decodeAVX2(&d, v)
		st := uint32(d[s])
		return s, st, uint32(d[s+1]) - st
	}
	return DecodeScalar((*[17]uint16)(&d), v)
}
