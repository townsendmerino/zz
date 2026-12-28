package delta

import (
	"math"
	"math/rand"
	"testing"
)

// The table was built with a 64-bit square that overflowed, leaving 255 of its 256 entries
// zero, so every entropy estimate collapsed to the integer part of log2. Nothing compared the
// integer helpers with floating point, and the golden hashes pinned the broken output.

func TestLog2FracTableMatchesMathLog2(t *testing.T) {
	for k := range 256 {
		want := math.Floor(65536 * math.Log2(1+float64(k)/256))
		if got := float64(log2FracQ16[k]); math.Abs(got-want) > 1 {
			t.Errorf("log2FracQ16[%d] = %v, want %v", k, got, want)
		}
	}
}

func TestUlog2Q16MatchesMathLog2(t *testing.T) {
	check := func(x uint32) {
		t.Helper()
		got := float64(ulog2Q16(x)) / 65536
		want := math.Log2(float64(x))
		// Linear interpolation between 256 table points per octave is good to ~1e-5 bits.
		if math.Abs(got-want) > 1e-4 {
			t.Errorf("ulog2Q16(%d) = %.6f bits, want %.6f", x, got, want)
		}
	}
	for x := uint32(2); x < 1<<12; x++ {
		check(x)
	}
	// Values of 2^17 and above used to take a shift by a negative amount.
	rng := rand.New(rand.NewSource(1))
	for e := 12; e < 32; e++ {
		check(1 << e)
		check(1<<e + 1)
		check(1<<e | (1<<e - 1))
		for range 200 {
			check(1<<e | uint32(rng.Int63())&(1<<e-1))
		}
	}
}

func TestEntropyQ16MatchesShannon(t *testing.T) {
	rng := rand.New(rand.NewSource(2))
	for _, tc := range []struct {
		name    string
		symbols int
		total   int
	}{
		{"two symbols", 2, 4096},
		{"160 symbols", 160, 1 << 20},
		{"256 symbols", 256, 1 << 16},
		{"skewed", 0, 1 << 18},
		{"large total", 97, 1 << 26},
	} {
		var hist [256]int
		total := 0
		if tc.symbols == 0 {
			for i := range 256 {
				hist[i] = 1 + tc.total>>(uint(i%18)+1)
				total += hist[i]
			}
		} else {
			for i := range tc.symbols {
				hist[i] = tc.total/tc.symbols/2 + rng.Intn(tc.total/tc.symbols)
				total += hist[i]
			}
		}
		var want float64
		for _, c := range hist {
			if c > 0 {
				p := float64(c) / float64(total)
				want -= p * math.Log2(p)
			}
		}
		got := float64(EntropyQ16(&hist, total)) / 65536
		if math.Abs(got-want) > 0.001 {
			t.Errorf("%s: EntropyQ16 = %.4f bits/byte, Shannon entropy is %.4f", tc.name, got, want)
		}
	}
}
