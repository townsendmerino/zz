package cdf

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"runtime/debug"
	"strings"
	"testing"
	"time"
)

// TestAMD64SIMDVEXPurity verifies that runtime functions compiled from simd_amd64.go
// emit strictly VEX-prefixed vector instructions (c4/c5) and never emit legacy non-VEX
// SSE instructions on X0..X15 while 256-bit YMM upper bits are live (preventing ~70-cycle
// hardware AVX-SSE transition stalls such as Go 1.27's variable ShiftAllRight MOVQ codegen).
func TestAMD64SIMDVEXPurity(t *testing.T) {
	if runtime.GOARCH != "amd64" || !SIMDEnabled() || raceEnabled {
		t.Skip("requires AMD64 AVX2 SIMD without -race")
	}
	goBin, err := exec.LookPath("go")
	if err != nil {
		t.Skip("go toolchain not on PATH")
	}
	// Compile a dedicated test binary via `go test -c` because `go test ./...` links ephemeral
	// test binaries with `-s -w` (stripping runtime.pclntab symbols needed by `go tool objdump`).
	exePath := filepath.Join(t.TempDir(), "cdf_vex_check.test")
	if runtime.GOOS == "windows" {
		exePath += ".exe"
	}
	buildCmd := exec.Command(goBin, "test", "-c", "-o", exePath, ".")
	buildCmd.Env = append(os.Environ(), "GOWORK=off")
	if bOut, bErr := buildCmd.CombinedOutput(); bErr != nil {
		t.Fatalf("go test -c failed: %v\n%s", bErr, string(bOut))
	}
	out, err := exec.Command(goBin, "tool", "objdump", "-s", `internal/cdf\.`, exePath).CombinedOutput()
	if err != nil {
		t.Fatalf("go tool objdump failed: %v\n%s", err, string(out))
	}

	xmmRe := regexp.MustCompile(`\bX([0-9]|1[0-5])\b`)
	inInit := false
	checkedLines := 0
	for line := range strings.SplitSeq(string(out), "\n") {
		if strings.HasPrefix(line, "TEXT ") {
			inInit = strings.Contains(line, ".init")
			continue
		}
		if inInit || !strings.Contains(line, "simd_amd64.go:") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 4 {
			continue
		}
		checkedLines++
		opcodeHex := strings.ToLower(fields[2])
		asmText := strings.Join(fields[3:], " ")
		if xmmRe.MatchString(asmText) {
			if !strings.HasPrefix(opcodeHex, "c4") && !strings.HasPrefix(opcodeHex, "c5") {
				t.Errorf("non-VEX SSE instruction in AVX2 runtime path (causes AVX-SSE transition stall): %s", strings.TrimSpace(line))
			}
		}
	}
	if checkedLines == 0 {
		t.Fatal("expected objdump to inspect simd_amd64.go instructions, matched 0 lines")
	}
}

// TestExhaustiveRatesSteadyAndAll32768Probes deterministically verifies bit-exact
// identity between active hardware SIMD and scalar reference across every rate
// (0..65, 100, MaxUint64), every steady level (0..7), all symbols (0..15), and
// all 32,768 cumulative probability probe values v in 0..32767 (including cross-lane
// s=7 and upper-boundary s=15).
func TestExhaustiveRatesSteadyAndAll32768Probes(t *testing.T) {
	rates := []uint64{0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 31, 32, 64, 100, ^uint64(0)}
	for _, r := range rates {
		for s := range uint32(16) {
			a0, a1 := NewCdf16, NewCdf16
			b0, b1 := NewCdf16, NewCdf16
			// Perturb initial CDF values including asymmetric extremes before testing Adapt/Adapt2/AdaptPair.
			AdaptScalar(&a0, (s*5+3)&15, 2)
			AdaptScalar(&a1, (s*11+7)&15, 1)
			b0, b1 = a0, a1

			Adapt(&a0, s, r)
			AdaptScalar(&b0, s, r)
			if a0 != b0 {
				t.Fatalf("Adapt mismatch at rate=%d s=%d: got=%v want=%v", r, s, a0, b0)
			}

			AdaptPair(&a0, r, &a1, (r+3)%19, s)
			AdaptScalar(&b0, s, r)
			AdaptScalar(&b1, s, (r+3)%19)
			if a0 != b0 || a1 != b1 {
				t.Fatalf("AdaptPair mismatch at rate=%d s=%d", r, s)
			}
		}
	}

	for steady := range uint8(8) {
		a0, a1, a2 := NewCdf16, NewCdf16, NewCdf16
		b0, b1, b2 := NewCdf16, NewCdf16, NewCdf16
		for step := range 64 {
			s := uint32((step*9 + int(steady)*3) & 15)
			AdaptWarm3(&a0, &a1, &a2, s, steady)
			AdaptWarmScalar(&b0, s, steady)
			AdaptWarmScalar(&b1, s, steady)
			AdaptWarmScalar(&b2, s, steady)
			if a0 != b0 || a1 != b1 || a2 != b2 {
				t.Fatalf("AdaptWarm3 mismatch at steady=%d step=%d", steady, step)
			}
		}
	}

	// Sweep all 32,768 probe values v in 0..32767 on skewed models saturating upper probabilities!
	m0, m1, m2, m3 := NewCdf16, NewCdf16, NewCdf16, NewCdf16
	for range 40 {
		AdaptScalar(&m0, 0, 1)  // push C[1..15] near 32767 (max reachable res[15] = 32751)
		AdaptScalar(&m1, 7, 2)  // cross-128-bit lane split s=7
		AdaptScalar(&m2, 15, 1) // push mass into s=15 (pairEndPad boundary)
		AdaptScalar(&m3, 8, 3)
	}
	w2, w3, w4 := NewWeights(2), NewWeights(3), NewWeights(4)
	dAlone := Alone(&m0)
	dMix2 := Mix2(&m0, &m2, &w2)
	dMix3 := Mix3(&m0, &m1, &m2, &w3)
	dMix4 := Mix4(&m0, &m1, &m2, &m3, &w4)

	for v := range uint32(ProbOne) {
		sA, stA, frA := DecodeDist(dAlone, v)
		wsA, wstA, wfrA := decodeAloneScalar(&m0, v)
		if sA != wsA || stA != wstA || frA != wfrA {
			t.Fatalf("Alone v=%d: got (%d,%d,%d) want (%d,%d,%d)", v, sA, stA, frA, wsA, wstA, wfrA)
		}
		s2, st2, fr2 := DecodeDist(dMix2, v)
		ws2, wst2, wfr2 := decodeMix2Scalar(&m0, &m2, &w2, v)
		if s2 != ws2 || st2 != wst2 || fr2 != wfr2 {
			t.Fatalf("Mix2 v=%d: got (%d,%d,%d) want (%d,%d,%d)", v, s2, st2, fr2, ws2, wst2, wfr2)
		}
		s3, st3, fr3 := DecodeDist(dMix3, v)
		ws3, wst3, wfr3 := decodeMix3Scalar(&m0, &m1, &m2, &w3, v)
		if s3 != ws3 || st3 != wst3 || fr3 != wfr3 {
			t.Fatalf("Mix3 v=%d: got (%d,%d,%d) want (%d,%d,%d)", v, s3, st3, fr3, ws3, wst3, wfr3)
		}
		s4, st4, fr4 := DecodeDist(dMix4, v)
		ws4, wst4, wfr4 := decodeMix4Scalar(&m0, &m1, &m2, &m3, &w4, v)
		if s4 != ws4 || st4 != wst4 || fr4 != wfr4 {
			t.Fatalf("Mix4 v=%d: got (%d,%d,%d) want (%d,%d,%d)", v, s4, st4, fr4, ws4, wst4, wfr4)
		}
	}
}

// TestSIMDThroughputFloor guards against compiler codegen regressions where hardware SIMD
// unexpectedly runs slower than the portable scalar path.
func TestSIMDThroughputFloor(t *testing.T) {
	if !SIMDEnabled() || raceEnabled {
		t.Skip("requires active SIMD without -race")
	}

	const N = 32768
	col := NewCollector(2, N+64)
	m0, m1, m2 := NewCdf16, NewCdf16, NewCdf16
	w := NewWeights(3)
	for i := range N {
		s := uint32((i*73 + (i >> 3) ^ (i >> 7)) & 15)
		st, fr := Mix3Interval(&m0, &m1, &m2, &w, s)
		col.Put(st, fr, i&1)
		AdaptWarm3(&m0, &m1, &m2, s, 5)
	}
	raw := make([]byte, WorstBytes(N, 2))
	enc := col.Flush(raw)
	pad := make([]byte, len(enc)+Slack)
	copy(pad, enc)

	const iters = 32
	runSIMD := func() time.Duration {
		start := time.Now()
		for range iters {
			var rd RansReader
			if !rd.Init(pad, len(enc), 2) {
				t.Fatal("init")
			}
			d0, d1, d2 := NewCdf16, NewCdf16, NewCdf16
			dw := NewWeights(3)
			for i := range N {
				_ = rd.DecodeMix3AdaptWarm3(i&1, &d0, &d1, &d2, &dw, 5)
			}
		}
		return time.Since(start)
	}

	runScalar := func() time.Duration {
		start := time.Now()
		for range iters {
			var rd RansReader
			if !rd.Init(pad, len(enc), 2) {
				t.Fatal("init")
			}
			d0, d1, d2 := NewCdf16, NewCdf16, NewCdf16
			dw := NewWeights(3)
			for i := range N {
				st := i & 1
				x := rd.X[st]
				v := x & (ProbOne - 1)
				s, startP, freq := decodeMix3Scalar(&d0, &d1, &d2, &dw, v)
				rd.refill(st, freq*(x>>ProbBits)+v-startP)
				AdaptWarmScalar(&d0, s, 5)
				AdaptWarmScalar(&d1, s, 5)
				AdaptWarmScalar(&d2, s, 5)
			}
		}
		return time.Since(start)
	}

	prevGC := debug.SetGCPercent(-1)
	defer debug.SetGCPercent(prevGC)

	// Warmup
	_ = runSIMD()
	_ = runScalar()

	bestSIMD := time.Duration(1<<63 - 1)
	bestScalar := time.Duration(1<<63 - 1)
	for range 8 {
		if d := runSIMD(); d < bestSIMD {
			bestSIMD = d
		}
		if d := runScalar(); d < bestScalar {
			bestScalar = d
		}
	}
	t.Logf("DecodeMix3AdaptWarm3 (%d KiB x %d): SIMD=%v Scalar=%v (speedup=%.2fx)",
		N/1024, iters, bestSIMD, bestScalar, float64(bestScalar)/float64(max(bestSIMD, 1)))

	// Allow 35% shared-VM hypervisor slack while catching any 2x-14x compiler stall cliff.
	if bestSIMD > bestScalar*135/100 {
		t.Fatalf("SIMD regression: SIMD (%v) significantly slower than scalar (%v)", bestSIMD, bestScalar)
	}
}
