package lz

import (
	"math"
	"math/rand"
	"testing"
)

func TestLog2FracQ4MatchesMathLog2(t *testing.T) {
	for k := range 64 {
		want := math.Round(16 * math.Log2(1+float64(k)/64))
		if got := float64(log2FracQ4[k]); math.Abs(got-want) > 1 {
			t.Errorf("log2FracQ4[%d] = %v, want %v", k, got, want)
		}
	}
}

func TestLog2Q4MatchesMathLog2(t *testing.T) {
	check := func(x uint32) {
		t.Helper()
		got := float64(log2Q4(x)) / 16.0
		want := math.Log2(float64(x))
		// 64 table steps per octave gives step width <= 1/64 octave (~0.0225 bits); rounded Q4 is within 0.07 bits.
		if math.Abs(got-want) > 0.07 {
			t.Errorf("log2Q4(%d) = %.4f bits, want %.4f", x, got, want)
		}
	}
	for x := uint32(2); x < 1<<12; x++ {
		check(x)
	}
	rng := rand.New(rand.NewSource(11))
	for e := 12; e < 32; e++ {
		check(1 << e)
		check(1<<e + 1)
		check(1<<e | (1<<e - 1))
		for range 100 {
			check(1<<e | uint32(rng.Int63())&(1<<e-1))
		}
	}
}
