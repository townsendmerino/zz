package cdf

import "testing"

func TestBackendBitIdentity(t *testing.T) {
	m0, m1, m2 := NewCdf16, NewCdf16, NewCdf16
	s0, s1, s2 := NewCdf16, NewCdf16, NewCdf16
	w := NewWeights(3)

	for step := range 2048 {
		sym := uint32((step*73 + step/7) & 15)
		d := Mix3(&m0, &m1, &m2, &w)
		var sc [17]uint16
		Mix3Scalar(&s0, &s1, &s2, &w, &sc)

		// Verify every probe point 0..32767 decodes identically on active backend and scalar reference
		for _, v := range []uint32{0, 15, 16, uint32(step*17) & 32767, 32767} {
			gotS, gotSt, gotFr := DecodeDist(d, v)
			wantS, wantSt, wantFr := DecodeScalar(&sc, v)
			if gotS != wantS || gotSt != wantSt || gotFr != wantFr {
				t.Fatalf("step %d v=%d: got (%d,%d,%d) want (%d,%d,%d)", step, v, gotS, gotSt, gotFr, wantS, wantSt, wantFr)
			}
		}

		// Verify encoder scalar border mixer matches DecodeDist interval
		estSt, estFr := Mix3Interval(&m0, &m1, &m2, &w, sym)
		if estSt != uint32(sc[sym]) || estFr != uint32(sc[sym+1]-sc[sym]) {
			t.Fatalf("step %d sym=%d: interval (%d,%d) != (%d,%d)", step, sym, estSt, estFr, sc[sym], sc[sym+1]-sc[sym])
		}

		w.Learn3(&m0, &m1, &m2, sym, 4)
		AdaptWarm(&m0, sym, 5)
		Adapt(&m1, sym, 3)
		AdaptWarm(&m2, sym, 6)

		AdaptWarmScalar(&s0, sym, 5)
		AdaptScalar(&s1, sym, 3)
		AdaptWarmScalar(&s2, sym, 6)

		if m0 != s0 || m1 != s1 || m2 != s2 {
			t.Fatalf("step %d: Adapt diverged between active backend and scalar", step)
		}
	}
}

func TestRansRoundTrip(t *testing.T) {
	const N = 16384
	col := NewCollector(4, N+64)
	m := [4]Cdf16{NewCdf16, NewCdf16, NewCdf16, NewCdf16}
	syms := make([]uint32, N)
	for i := range N {
		st := i & 3
		s := uint32((i*31 + (i >> 3)) & 15)
		syms[i] = s
		start, freq := AloneInterval(&m[st], s)
		col.Put(start, freq, st)
		AdaptWarm(&m[st], s, 5)
	}
	raw := make([]byte, WorstBytes(N, 4))
	enc := col.Flush(raw)
	pad := make([]byte, len(enc)+Slack)
	copy(pad, enc)

	var rd RansReader
	if !rd.Init(pad, len(enc), 4) {
		t.Fatal("Init failed")
	}
	dm := [4]Cdf16{NewCdf16, NewCdf16, NewCdf16, NewCdf16}
	for i := range N {
		st := i & 3
		got := rd.Decode(st, Alone(&dm[st]))
		if got != syms[i] {
			t.Fatalf("pos %d: got %d want %d", i, got, syms[i])
		}
		AdaptWarm(&dm[st], got, 5)
	}
	if !rd.FinishedCleanly() {
		t.Fatal("did not finish cleanly")
	}
}

func TestFusedOpsBitIdentity(t *testing.T) {
	m0, m1, m2, m3 := NewCdf16, NewCdf16, NewCdf16, NewCdf16
	s0, s1, s2, s3 := NewCdf16, NewCdf16, NewCdf16, NewCdf16
	w2 := NewWeights(2)
	w3 := NewWeights(3)
	w4 := NewWeights(4)

	for step := range 2048 {
		sym := uint32((step*73 + step/7) & 15)
		dA := Alone(&m0)
		d2 := Mix2(&m0, &m1, &w2)
		d3 := Mix3(&m0, &m1, &m2, &w3)
		d4 := Mix4(&m0, &m1, &m2, &m3, &w4)

		for _, v := range []uint32{0, 1, 15, 16, uint32(step*19) & 32767, 32766, 32767} {
			gS, gSt, gFr := decodeAlone(&m0, v)
			wS, wSt, wFr := DecodeDist(dA, v)
			if gS != wS || gSt != wSt || gFr != wFr {
				t.Fatalf("Alone step %d v=%d: got (%d,%d,%d) want (%d,%d,%d)", step, v, gS, gSt, gFr, wS, wSt, wFr)
			}
			gS, gSt, gFr = decodeMix2(&m0, &m1, &w2, v)
			wS, wSt, wFr = DecodeDist(d2, v)
			if gS != wS || gSt != wSt || gFr != wFr {
				t.Fatalf("Mix2 step %d v=%d: got (%d,%d,%d) want (%d,%d,%d)", step, v, gS, gSt, gFr, wS, wSt, wFr)
			}
			gS, gSt, gFr = decodeMix3(&m0, &m1, &m2, &w3, v)
			wS, wSt, wFr = DecodeDist(d3, v)
			if gS != wS || gSt != wSt || gFr != wFr {
				t.Fatalf("Mix3 step %d v=%d: got (%d,%d,%d) want (%d,%d,%d)", step, v, gS, gSt, gFr, wS, wSt, wFr)
			}
			gS, gSt, gFr = decodeMix4(&m0, &m1, &m2, &m3, &w4, v)
			wS, wSt, wFr = DecodeDist(d4, v)
			if gS != wS || gSt != wSt || gFr != wFr {
				t.Fatalf("Mix4 step %d v=%d: got (%d,%d,%d) want (%d,%d,%d)", step, v, gS, gSt, gFr, wS, wSt, wFr)
			}
		}

		w2.Learn2(&m0, &m1, sym, 4)
		w3.Learn3(&m0, &m1, &m2, sym, 4)
		w4.Learn4(&m0, &m1, &m2, &m3, sym, 4)

		switch step % 4 {
		case 0:
			AdaptWarm3(&m0, &m1, &m2, sym, 5)
			AdaptWarmScalar(&s0, sym, 5)
			AdaptWarmScalar(&s1, sym, 5)
			AdaptWarmScalar(&s2, sym, 5)
		case 1:
			AdaptWarm2(&m1, &m3, sym, 6)
			AdaptWarmScalar(&s1, sym, 6)
			AdaptWarmScalar(&s3, sym, 6)
		case 2:
			Adapt2(&m0, &m2, sym, 5)
			AdaptScalar(&s0, sym, 5)
			AdaptScalar(&s2, sym, 5)
		case 3:
			AdaptPair(&m0, 6, &m3, 2, sym)
			AdaptScalar(&s0, sym, 6)
			AdaptScalar(&s3, sym, 2)
		}
		if m0 != s0 || m1 != s1 || m2 != s2 || m3 != s3 {
			t.Fatalf("step %d: fused Adapt diverged from scalar", step)
		}
	}
}

func TestRansFusedRoundTripAndOverrun(t *testing.T) {
	const N = 8192
	col := NewCollector(4, N*4+64)
	m := [4]Cdf16{NewCdf16, NewCdf16, NewCdf16, NewCdf16}
	w2, w3, w4 := NewWeights(2), NewWeights(3), NewWeights(4)
	syms := make([]uint32, N*4)
	for i := range N {
		s0 := uint32((i*17 + 3) & 15)
		s1 := uint32((i*31 + 5) & 15)
		s2 := uint32((i*47 + 7) & 15)
		s3 := uint32((i*61 + 11) & 15)
		syms[4*i+0], syms[4*i+1], syms[4*i+2], syms[4*i+3] = s0, s1, s2, s3

		st, fr := AloneInterval(&m[0], s0)
		col.Put(st, fr, 0)
		st, fr = Mix2Interval(&m[0], &m[1], &w2, s1)
		col.Put(st, fr, 1)
		st, fr = Mix3Interval(&m[0], &m[1], &m[2], &w3, s2)
		col.Put(st, fr, 2)
		st, fr = Mix4Interval(&m[0], &m[1], &m[2], &m[3], &w4, s3)
		col.Put(st, fr, 3)

		AdaptWarm3(&m[0], &m[1], &m[2], s2, 5)
		AdaptWarm(&m[3], s3, 6)
	}
	raw := make([]byte, WorstBytes(N*4, 4))
	enc := col.Flush(raw)
	pad := make([]byte, len(enc)+Slack)
	copy(pad, enc)

	var rd RansReader
	if !rd.Init(pad, len(enc), 4) {
		t.Fatal("Init failed")
	}
	dm := [4]Cdf16{NewCdf16, NewCdf16, NewCdf16, NewCdf16}
	dw2, dw3, dw4 := NewWeights(2), NewWeights(3), NewWeights(4)
	for i := range N {
		g0 := rd.DecodeAlone(0, &dm[0])
		g1 := rd.DecodeMix2(1, &dm[0], &dm[1], &dw2)
		g2 := rd.DecodeMix3(2, &dm[0], &dm[1], &dm[2], &dw3)
		g3 := rd.DecodeMix4(3, &dm[0], &dm[1], &dm[2], &dm[3], &dw4)
		if g0 != syms[4*i+0] || g1 != syms[4*i+1] || g2 != syms[4*i+2] || g3 != syms[4*i+3] {
			t.Fatalf("step %d mismatch", i)
		}
		AdaptWarm3(&dm[0], &dm[1], &dm[2], g2, 5)
		AdaptWarm(&dm[3], g3, 6)
	}
	if !rd.FinishedCleanly() {
		t.Fatal("did not finish cleanly")
	}

	// Verify DecodeMix2AdaptWarm2, DecodeMix3Adapt1, DecodeMix4Adapt2, DecodeMix3AdaptWarm3, DecodeAloneAdaptWarm bit-identity
	col2 := NewCollector(4, N*5+64)
	e0, e1, e2, e3, e4, e5 := NewCdf16, NewCdf16, NewCdf16, NewCdf16, NewCdf16, NewCdf16
	ew2, ew3, ew4 := NewWeights(2), NewWeights(3), NewWeights(4)
	sA := make([]uint32, N)
	sB := make([]uint32, N)
	sC := make([]uint32, N)
	sD := make([]uint32, N)
	sE := make([]uint32, N)
	for i := range N {
		a := uint32((i*29 + 1) & 15)
		b := uint32((i*53 + 9) & 15)
		c := uint32((i*41 + 3) & 15)
		d := uint32((i*19 + 7) & 15)
		e := uint32((i*67 + 13) & 15)
		sA[i], sB[i], sC[i], sD[i], sE[i] = a, b, c, d, e
		st, fr := Mix3Interval(&e0, &e1, &e2, &ew3, a)
		col2.Put(st, fr, 0)
		AdaptWarmScalar(&e0, a, 5)
		AdaptWarmScalar(&e1, a, 5)
		AdaptWarmScalar(&e2, a, 5)
		st, fr = AloneInterval(&e3, b)
		col2.Put(st, fr, 1)
		AdaptWarmScalar(&e3, b, 5)
		st, fr = Mix2Interval(&e4, &e5, &ew2, c)
		col2.Put(st, fr, 2)
		AdaptWarmScalar(&e4, c, 6)
		AdaptWarmScalar(&e5, c, 6)
		st, fr = Mix3Interval(&e0, &e1, &e4, &ew3, d)
		col2.Put(st, fr, 3)
		AdaptScalar(&e4, d, 5)
		st, fr = Mix4Interval(&e0, &e1, &e4, &e5, &ew4, e)
		col2.Put(st, fr, 0)
		AdaptScalar(&e4, e, 5)
		AdaptScalar(&e5, e, 5)
	}
	raw2 := make([]byte, WorstBytes(N*5, 4))
	enc2 := col2.Flush(raw2)
	pad2 := make([]byte, len(enc2)+Slack)
	copy(pad2, enc2)
	var rd2 RansReader
	if !rd2.Init(pad2, len(enc2), 4) {
		t.Fatal("Init2 failed")
	}
	d0, d1, d2, d3, d4, d5 := NewCdf16, NewCdf16, NewCdf16, NewCdf16, NewCdf16, NewCdf16
	fw2, fw3, fw4 := NewWeights(2), NewWeights(3), NewWeights(4)
	for i := range N {
		ga := rd2.DecodeMix3AdaptWarm3(0, &d0, &d1, &d2, &fw3, 5)
		gb := rd2.DecodeAloneAdaptWarm(1, &d3, 5)
		gc := rd2.DecodeMix2AdaptWarm2(2, &d4, &d5, &fw2, 6)
		gd := rd2.DecodeMix3Adapt1(3, &d0, &d1, &d4, &fw3, 5)
		ge := rd2.DecodeMix4Adapt2(0, &d0, &d1, &d4, &d5, &fw4, 5)
		if ga != sA[i] || gb != sB[i] || gc != sC[i] || gd != sD[i] || ge != sE[i] {
			t.Fatalf("fused adapt step %d mismatch", i)
		}
	}
	if !rd2.FinishedCleanly() || d0 != e0 || d1 != e1 || d2 != e2 || d3 != e3 || d4 != e4 || d5 != e5 {
		t.Fatal("fused adapt round-trip or final model state mismatch")
	}

	// Verify overrun detection on truncated buffer without panic
	trunc := make([]byte, 16+8)
	copy(trunc, enc[:16])
	var bad RansReader
	if !bad.Init(trunc, 16, 4) {
		t.Fatal("trunc init failed")
	}
	for range 64 {
		_ = bad.DecodeAlone(0, &dm[0])
	}
	if !bad.Overrun() {
		t.Fatal("expected overrun on truncated stream")
	}
}

func BenchmarkMix3DecodeAdaptWarm3(b *testing.B) {
	const N = 32768
	col := NewCollector(2, N+64)
	m0, m1, m2 := NewCdf16, NewCdf16, NewCdf16
	w := NewWeights(3)
	for i := range N {
		s := uint32((i*73 + (i >> 3) ^ (i >> 7)) & 15)
		st, fr := Mix3Interval(&m0, &m1, &m2, &w, s)
		col.Put(st, fr, i&1)
		if (i & 7) == 0 {
			w.Learn3(&m0, &m1, &m2, s, 4)
		}
		AdaptWarm3(&m0, &m1, &m2, s, 5)
	}
	raw := make([]byte, WorstBytes(N, 2))
	enc := col.Flush(raw)
	pad := make([]byte, len(enc)+Slack)
	copy(pad, enc)

	b.SetBytes(N)
	b.ResetTimer()
	for b.Loop() {
		var rd RansReader
		if !rd.Init(pad, len(enc), 2) {
			b.Fatal("init")
		}
		dm0, dm1, dm2 := NewCdf16, NewCdf16, NewCdf16
		dw := NewWeights(3)
		for i := range N {
			if (i & 7) == 0 {
				s := rd.DecodeMix3(i&1, &dm0, &dm1, &dm2, &dw)
				dw.Learn3(&dm0, &dm1, &dm2, s, 4)
				AdaptWarm3(&dm0, &dm1, &dm2, s, 5)
			} else {
				_ = rd.DecodeMix3AdaptWarm3(i&1, &dm0, &dm1, &dm2, &dw, 5)
			}
		}
		if !rd.FinishedCleanly() {
			b.Fatal("not clean")
		}
	}
}

func TestReciprocalDivTableExactness(t *testing.T) {
	rng := uint64(0x9E3779B97F4A7C15)
	for f := uint32(1); f <= ProbOne; f++ {
		rcp := rcpTable[f]
		maxRansY := uint32((uint64(f) << 17) - 1)
		edges := []uint32{0, 1, f - 1, f, f + 1, maxRansY - 1, maxRansY, 0x7FFFFFFF, 0xFFFFFFFF}
		for _, y := range edges {
			q64, _ := uint64MulHi(uint64(y)<<1, rcp)
			if uint32(q64) != y/f {
				t.Fatalf("f=%d y=%d: got %d, want %d", f, y, uint32(q64), y/f)
			}
		}
		for range 8 {
			rng ^= rng << 13
			rng ^= rng >> 7
			rng ^= rng << 17
			y := uint32(rng)
			q64, _ := uint64MulHi(uint64(y)<<1, rcp)
			if uint32(q64) != y/f {
				t.Fatalf("f=%d rand y=%d: got %d, want %d", f, y, uint32(q64), y/f)
			}
		}
	}
}

func uint64MulHi(a, b uint64) (uint64, uint64) {
	// Mirror bits.Mul64 without altering existing test imports if bits not imported.
	const mask32 = (1 << 32) - 1
	a0, a1 := a&mask32, a>>32
	b0, b1 := b&mask32, b>>32
	w0 := a0 * b0
	t := a1*b0 + (w0 >> 32)
	w1 := t & mask32
	w2 := t >> 32
	w1 += a0 * b1
	hi := a1*b1 + w2 + (w1 >> 32)
	lo := a * b
	return hi, lo
}
