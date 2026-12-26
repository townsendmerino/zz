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
