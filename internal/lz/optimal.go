package lz

import (
	"encoding/binary"
	"math/bits"
)

const (
	optLimit     = 2048
	optMaxMatch  = 512
	optCap       = optLimit + optMaxMatch + 8
	optNiceLen   = 112
	optFastExit  = 112
	optInfPrice  = uint32(1) << 30
	chainRelBits = 25
	chainRelMask = (1 << chainRelBits) - 1
	chainTagMask = ^uint32(chainRelMask)
)

// log2FracQ4[k] = round(16 * log2(1 + k/64)) computed via pure integer binary squaring.
var log2FracQ4 = func() [64]uint8 {
	var tab [64]uint8
	for k := range 64 {
		m := uint64(64+k) << 26
		var frac uint32
		for b := 7; b >= 0; b-- {
			m = (m * m) >> 32
			if m >= (uint64(2) << 32) {
				frac |= 1 << uint(b)
				m >>= 1
			}
		}
		tab[k] = uint8((frac + 8) >> 4)
	}
	return tab
}()

func log2Q4(x uint32) uint32 {
	if x <= 1 {
		return 0
	}
	e := uint32(31 - bits.LeadingZeros32(x))
	var idx uint32
	if e >= 6 {
		idx = (x >> (e - 6)) & 63
	} else {
		idx = (x << (6 - e)) & 63
	}
	return (e << 4) + uint32(log2FracQ4[idx])
}

func probPriceQ4(cnt, tot uint32, minP, maxP uint16) uint16 {
	if cnt == 0 {
		return maxP
	}
	if cnt >= tot {
		return minP
	}
	p := log2Q4(tot) - log2Q4(cnt)
	if p < uint32(minP) {
		return minP
	}
	if p > uint32(maxP) {
		return maxP
	}
	return uint16(p)
}

type optNode struct {
	rep      [4]uint32
	dist     uint32
	back     uint16
	splitLen uint16
	litRun   uint16
	kind     uint8
	gap      uint8
}

type optMatch struct {
	length uint32
	dist   uint32
}

type optPrices struct {
	litPrice      [4][256]uint16
	befHiP        [256][16]uint8
	befLoP        [256][16]uint8
	expMatchPrice uint16
	abvMatchPrice uint16
	tokPrice      [4][4][4]uint16
	litExtraP     [16]uint16
	litLogP       [16]uint16
	repOlderP     [2]uint16
	matLenP       [5][4][16]uint16
	matLenFullP   [5][4][65]uint16
	matLogP       [2][16]uint16
	distLowP      [4][4][16]uint16
	distSlotP     [4][64]uint16

	litCnt      [4][256]uint32
	litTot      [4]uint32
	befHiCnt    [256][16]uint16
	befHiTot    [256]uint32
	befLoCnt    [256][16]uint16
	befLoTot    [256]uint32
	expMatchCnt uint32
	expMatchTot uint32
	abvMatchCnt uint32
	abvMatchTot uint32
	tokCnt      [4][4][4]uint32
	tokTot      [4]uint32
	litExtraCnt [16]uint32
	litExtraTot uint32
	litLogCnt   [16]uint32
	litLogTot   uint32
	repOlderCnt [2]uint32
	matLenCnt   [5][4][16]uint32
	matLenTot   [5][4]uint32
	matLogCnt   [2][16]uint32
	matLogTot   [2]uint32
	distLowCnt  [4][4][16]uint32
	distLowTot  [4][4]uint32
	distSlotCnt [4][16]uint32
	distSlotTot [4]uint32
	distS2Cnt   [3][16]uint32
	distS2Tot   [3]uint32
}

func (pr *optPrices) initFromBlock(block []byte, useOrder1 bool) {
	*pr = optPrices{}

	n := len(block)
	step := max(1, (n/16384)&^3)
	if step == 0 {
		step = 1
	}
	for i := 0; i < n; i += step {
		end := min(n, i+8)
		for k := i; k < end; k++ {
			b := block[k]
			al := k & 3
			pr.litCnt[al][b]++
			pr.litTot[al]++
			if useOrder1 && k > 0 {
				bef := block[k-1]
				hi := b >> 4
				lo := b & 15
				if pr.befHiCnt[bef][hi] < 65000 {
					pr.befHiCnt[bef][hi]++
					pr.befHiTot[bef]++
				}
				lctx := (b & 0xF0) | (bef >> 4)
				if pr.befLoCnt[lctx][lo] < 65000 {
					pr.befLoCnt[lctx][lo]++
					pr.befLoTot[lctx]++
				}
			}
		}
	}
	for al := range 4 {
		var newTot uint32
		for b := range 256 {
			c := (pr.litCnt[al][b] >> 4) + 1
			pr.litCnt[al][b] = c
			newTot += c
		}
		pr.litTot[al] = newTot
	}
	if useOrder1 {
		for c := range 256 {
			var ht, lt uint32
			for s := range 16 {
				hc := (pr.befHiCnt[c][s] >> 3) + 1
				pr.befHiCnt[c][s] = hc
				ht += uint32(hc)
				lc := (pr.befLoCnt[c][s] >> 3) + 1
				pr.befLoCnt[c][s] = lc
				lt += uint32(lc)
			}
			pr.befHiTot[c] = ht
			pr.befLoTot[c] = lt
		}
	}

	pr.expMatchCnt = 8
	pr.expMatchTot = 64
	pr.abvMatchCnt = 6
	pr.abvMatchTot = 64

	for al := range 4 {
		for lh := range 4 {
			for mg := range 4 {
				pr.tokCnt[al][lh][mg] = 4
				pr.tokTot[al] += 4
			}
		}
		pr.tokCnt[al][0][0] = 16
		pr.tokCnt[al][0][1] = 10
		pr.tokCnt[al][1][0] = 10
		pr.tokCnt[al][3][0] = 12
		pr.tokTot[al] += 32
	}

	for i := range 16 {
		pr.litExtraCnt[i] = 2
		pr.litExtraTot += 2
		pr.litLogCnt[i] = 2
		pr.litLogTot += 2
	}
	pr.litExtraCnt[0] = 8
	pr.litExtraCnt[1] = 6
	pr.litExtraTot += 10

	pr.repOlderCnt[0] = 4
	pr.repOlderCnt[1] = 4

	for k := range 5 {
		for al := range 4 {
			for i := range 16 {
				c := uint32(2)
				if i < 6 {
					c = uint32(10 - i)
				}
				pr.matLenCnt[k][al][i] = c
				pr.matLenTot[k][al] += c
			}
		}
	}
	for r := range 2 {
		for i := range 16 {
			pr.matLogCnt[r][i] = 2
			pr.matLogTot[r] += 2
		}
	}
	for lc := range 4 {
		for al := range 4 {
			for i := range 16 {
				pr.distLowCnt[lc][al][i] = 2
				pr.distLowTot[lc][al] += 2
			}
		}
		for i := range 16 {
			pr.distSlotCnt[lc][i] = 2
			pr.distSlotTot[lc] += 2
		}
		pr.distSlotCnt[lc][15] = 8
		pr.distSlotTot[lc] += 6
	}
	for t := range 3 {
		for i := range 16 {
			pr.distS2Cnt[t][i] = 2
			pr.distS2Tot[t] += 2
		}
	}
	pr.recompute(useOrder1)
}

func (pr *optPrices) recompute(useOrder1 bool) {
	for al := range 4 {
		tot := pr.litTot[al]
		for b := range 256 {
			raw := probPriceQ4(pr.litCnt[al][b], tot, 20, 152)
			if raw > 8 {
				raw -= 8
			}
			pr.litPrice[al][b] = raw
		}
	}
	if useOrder1 {
		for c := range 256 {
			ht := pr.befHiTot[c]
			lt := pr.befLoTot[c]
			for s := range 16 {
				pr.befHiP[c][s] = uint8(probPriceQ4(uint32(pr.befHiCnt[c][s]), ht, 4, 112))
				pr.befLoP[c][s] = uint8(probPriceQ4(uint32(pr.befLoCnt[c][s]), lt, 4, 112))
			}
		}
	}
	pr.expMatchPrice = probPriceQ4(pr.expMatchCnt, pr.expMatchTot, 16, 72) + 8
	pr.abvMatchPrice = probPriceQ4(pr.abvMatchCnt, pr.abvMatchTot, 20, 88) + 8

	for al := range 4 {
		tot := pr.tokTot[al]
		for lh := range 4 {
			for mg := range 4 {
				pr.tokPrice[al][lh][mg] = probPriceQ4(pr.tokCnt[al][lh][mg], tot, 8, 112)
			}
		}
	}
	for i := range 16 {
		pr.litExtraP[i] = probPriceQ4(pr.litExtraCnt[i], pr.litExtraTot, 8, 112)
		pr.litLogP[i] = probPriceQ4(pr.litLogCnt[i], pr.litLogTot, 8, 112)
	}
	roTot := pr.repOlderCnt[0] + pr.repOlderCnt[1]
	pr.repOlderP[0] = probPriceQ4(pr.repOlderCnt[0], roTot, 4, 64)
	pr.repOlderP[1] = probPriceQ4(pr.repOlderCnt[1], roTot, 4, 64)

	for k := range 5 {
		for al := range 4 {
			tot := pr.matLenTot[k][al]
			for i := range 16 {
				pr.matLenP[k][al][i] = probPriceQ4(pr.matLenCnt[k][al][i], tot, 8, 112)
			}
		}
	}
	for r := range 2 {
		for i := range 16 {
			pr.matLogP[r][i] = probPriceQ4(pr.matLogCnt[r][i], pr.matLogTot[r], 8, 112)
		}
	}
	for k := range 5 {
		for al := range 4 {
			for l := minMatch; l <= 64; l++ {
				pr.matLenFullP[k][al][l] = uint16(pr.matLenCost(uint8(k), al, uint32(l)))
			}
		}
	}
	var s2P [3][16]uint16
	for t := range 3 {
		for i := range 16 {
			s2P[t][i] = probPriceQ4(pr.distS2Cnt[t][i], pr.distS2Tot[t], 8, 112)
		}
	}
	for lc := range 4 {
		for al := range 4 {
			tot := pr.distLowTot[lc][al]
			for i := range 16 {
				pr.distLowP[lc][al][i] = probPriceQ4(pr.distLowCnt[lc][al][i], tot, 8, 112)
			}
		}
		esc0 := probPriceQ4(pr.distSlotCnt[lc][15], pr.distSlotTot[lc], 8, 112)
		for s := range 15 {
			pr.distSlotP[lc][s] = probPriceQ4(pr.distSlotCnt[lc][s], pr.distSlotTot[lc], 8, 112)
		}
		esc1 := esc0 + s2P[0][15]
		for s := range 15 {
			pr.distSlotP[lc][15+s] = esc0 + s2P[0][s]
		}
		esc2 := esc1 + s2P[1][15]
		for s := range 15 {
			pr.distSlotP[lc][30+s] = esc1 + s2P[1][s]
		}
		for s := range 16 {
			pr.distSlotP[lc][45+s] = esc2 + s2P[2][s]
		}
	}
}

func (pr *optPrices) decayAndRecompute(useOrder1 bool) {
	for al := range 4 {
		var tot uint32
		for b := range 256 {
			c := (pr.litCnt[al][b] >> 1) + 1
			pr.litCnt[al][b] = c
			tot += c
		}
		pr.litTot[al] = tot
	}
	if useOrder1 {
		for c := range 256 {
			var ht, lt uint32
			for s := range 16 {
				hc := (pr.befHiCnt[c][s] >> 1) + 1
				pr.befHiCnt[c][s] = hc
				ht += uint32(hc)
				lc := (pr.befLoCnt[c][s] >> 1) + 1
				pr.befLoCnt[c][s] = lc
				lt += uint32(lc)
			}
			pr.befHiTot[c] = ht
			pr.befLoTot[c] = lt
		}
	}
	pr.expMatchCnt = (pr.expMatchCnt >> 1) + 1
	pr.expMatchTot = (pr.expMatchTot >> 1) + 4
	pr.abvMatchCnt = (pr.abvMatchCnt >> 1) + 1
	pr.abvMatchTot = (pr.abvMatchTot >> 1) + 4

	for al := range 4 {
		var tokTot uint32
		for lh := range 4 {
			for mg := range 4 {
				c := (pr.tokCnt[al][lh][mg] >> 1) + 1
				pr.tokCnt[al][lh][mg] = c
				tokTot += c
			}
		}
		pr.tokTot[al] = tokTot
	}

	var leTot, llTot uint32
	for i := range 16 {
		pr.litExtraCnt[i] = (pr.litExtraCnt[i] >> 1) + 1
		leTot += pr.litExtraCnt[i]
		pr.litLogCnt[i] = (pr.litLogCnt[i] >> 1) + 1
		llTot += pr.litLogCnt[i]
	}
	pr.litExtraTot = leTot
	pr.litLogTot = llTot
	pr.repOlderCnt[0] = (pr.repOlderCnt[0] >> 1) + 1
	pr.repOlderCnt[1] = (pr.repOlderCnt[1] >> 1) + 1

	for k := range 5 {
		for al := range 4 {
			var tot uint32
			for i := range 16 {
				c := (pr.matLenCnt[k][al][i] >> 1) + 1
				pr.matLenCnt[k][al][i] = c
				tot += c
			}
			pr.matLenTot[k][al] = tot
		}
	}
	for r := range 2 {
		var tot uint32
		for i := range 16 {
			c := (pr.matLogCnt[r][i] >> 1) + 1
			pr.matLogCnt[r][i] = c
			tot += c
		}
		pr.matLogTot[r] = tot
	}
	for lc := range 4 {
		for al := range 4 {
			var dlTot uint32
			for i := range 16 {
				pr.distLowCnt[lc][al][i] = (pr.distLowCnt[lc][al][i] >> 1) + 1
				dlTot += pr.distLowCnt[lc][al][i]
			}
			pr.distLowTot[lc][al] = dlTot
		}
		var dsTot uint32
		for i := range 16 {
			pr.distSlotCnt[lc][i] = (pr.distSlotCnt[lc][i] >> 1) + 1
			dsTot += pr.distSlotCnt[lc][i]
		}
		pr.distSlotTot[lc] = dsTot
	}
	for t := range 3 {
		var tot uint32
		for i := range 16 {
			c := (pr.distS2Cnt[t][i] >> 1) + 1
			pr.distS2Cnt[t][i] = c
			tot += c
		}
		pr.distS2Tot[t] = tot
	}
	pr.recompute(useOrder1)
}

func (pr *optPrices) recordLiteral(stream []byte, absPos, blockStart, stride int, rep0 uint32, useOrder1 bool) {
	b := stream[absPos]
	al := (absPos - blockStart) & 3
	pr.litCnt[al][b]++
	pr.litTot[al]++
	if useOrder1 && absPos > blockStart {
		bef := stream[absPos-1]
		hi := b >> 4
		lo := b & 15
		if pr.befHiCnt[bef][hi] < 65000 {
			pr.befHiCnt[bef][hi]++
			pr.befHiTot[bef]++
		}
		lctx := (b & 0xF0) | (bef >> 4)
		if pr.befLoCnt[lctx][lo] < 65000 {
			pr.befLoCnt[lctx][lo]++
			pr.befLoTot[lctx]++
		}
	}
	if absPos >= blockStart+int(rep0) {
		pr.expMatchTot++
		if b == stream[absPos-int(rep0)] {
			pr.expMatchCnt++
		}
	}
	if absPos >= blockStart+stride {
		pr.abvMatchTot++
		if b == stream[absPos-stride] {
			pr.abvMatchCnt++
		}
	}
}

func (pr *optPrices) recordSeq(s Sequence, tokPosRel, matPosRel int) {
	tokAl := tokPosRel & 3
	matAl := matPosRel & 3
	lh := min(s.litLen, 3)
	mg := s.kind
	if mg > 3 {
		mg = 3
	}
	pr.tokCnt[tokAl][lh][mg]++
	pr.tokTot[tokAl]++

	if s.litLen >= 3 {
		extra := s.litLen - 3
		if extra < 15 {
			pr.litExtraCnt[extra]++
			pr.litExtraTot++
		} else {
			pr.litExtraCnt[15]++
			pr.litExtraTot++
			g := min(log2Floor(extra-14), 15)
			pr.litLogCnt[g]++
			pr.litLogTot++
		}
	}

	if s.kind >= 3 {
		pr.repOlderCnt[s.kind-3]++
	}

	mlOff := s.matLen - minMatch
	if mlOff < 15 {
		pr.matLenCnt[s.kind][matAl][mlOff]++
		pr.matLenTot[s.kind][matAl]++
	} else {
		pr.matLenCnt[s.kind][matAl][15]++
		pr.matLenTot[s.kind][matAl]++
		isRep := uint32(0)
		if s.kind > 0 {
			isRep = 1
		}
		g := min(log2Floor(mlOff-14), 15)
		pr.matLogCnt[isRep][g]++
		pr.matLogTot[isRep]++
	}

	if s.kind == 0 {
		dm1 := s.dist - 1
		lenCl := min(s.matLen-minMatch, 3)
		pr.distLowCnt[lenCl][matAl][dm1&15]++
		pr.distLowTot[lenCl][matAl]++
		hiPart := dm1 >> 4
		var slot uint32
		if hiPart < 4 {
			slot = hiPart
		} else {
			g := log2Floor(hiPart)
			slot = 2*g + ((hiPart >> (g - 1)) & 1)
		}
		if slot < 15 {
			pr.distSlotCnt[lenCl][slot]++
			pr.distSlotTot[lenCl]++
		} else {
			pr.distSlotCnt[lenCl][15]++
			pr.distSlotTot[lenCl]++
			hiSlot := slot - 15
			if hiSlot < 15 {
				pr.distS2Cnt[0][hiSlot]++
				pr.distS2Tot[0]++
			} else {
				pr.distS2Cnt[0][15]++
				pr.distS2Tot[0]++
				hi2 := hiSlot - 15
				if hi2 < 15 {
					pr.distS2Cnt[1][hi2]++
					pr.distS2Tot[1]++
				} else {
					pr.distS2Cnt[1][15]++
					pr.distS2Tot[1]++
					sub := min(hi2-15, 15)
					pr.distS2Cnt[2][sub]++
					pr.distS2Tot[2]++
				}
			}
		}
	}
}

func (pr *optPrices) litExtraCost(litRun uint16) uint32 {
	if litRun < 3 {
		return 0
	}
	extra := uint32(litRun - 3)
	if extra < 15 {
		return uint32(pr.litExtraP[extra])
	}
	g := log2Floor(extra - 14)
	gSym := min(g, 15)
	c := uint32(pr.litExtraP[15]) + uint32(pr.litLogP[gSym]) + (g << 4)
	if gSym == 15 {
		c += 64
	}
	return c
}

func (pr *optPrices) matLenCost(kind uint8, matAl int, ml uint32) uint32 {
	mlOff := ml - minMatch
	if mlOff < 15 {
		return uint32(pr.matLenP[kind][matAl][mlOff])
	}
	isRep := uint32(0)
	if kind > 0 {
		isRep = 1
	}
	g := log2Floor(mlOff - 14)
	gSym := min(g, 15)
	c := uint32(pr.matLenP[kind][matAl][15]) + uint32(pr.matLogP[isRep][gSym]) + (g << 4)
	if gSym == 15 {
		c += 64
	}
	return c
}

func (pr *optPrices) matchCost(kind uint8, tokAl, matAl int, lh uint32, ml, dist uint32) uint32 {
	var mlCost uint32
	if ml <= 64 {
		mlCost = uint32(pr.matLenFullP[kind][matAl][ml])
	} else {
		mlCost = pr.matLenCost(kind, matAl, ml)
	}
	if kind == 0 {
		low4, slot, extraBits := distSlotAndExtra(dist)
		lc := min(ml-minMatch, 3)
		return uint32(pr.tokPrice[tokAl][lh][0]) + mlCost +
			uint32(pr.distLowP[lc][matAl][low4]) + uint32(pr.distSlotP[lc][slot]) + (extraBits << 4)
	}
	mg := kind
	var extra uint32
	if mg >= 3 {
		mg = 3
		extra = uint32(pr.repOlderP[kind-3])
	}
	return uint32(pr.tokPrice[tokAl][lh][mg]) + extra + mlCost
}

func distSlotAndExtra(dist uint32) (low4, slot, extraBits uint32) {
	dm1 := dist - 1
	low4 = dm1 & 15
	hiPart := dm1 >> 4
	if hiPart < 4 {
		return low4, hiPart, 0
	}
	g := log2Floor(hiPart)
	return low4, 2*g + ((hiPart >> (g - 1)) & 1), g - 1
}

func nextRepState(r [4]uint32, dist uint32, kind uint8) [4]uint32 {
	switch kind {
	case 0:
		return [4]uint32{dist, r[0], r[1], r[2]}
	case 1:
		return r
	case 2:
		return [4]uint32{r[1], r[0], r[2], r[3]}
	case 3:
		return [4]uint32{r[2], r[0], r[1], r[3]}
	default:
		return [4]uint32{r[3], r[0], r[1], r[2]}
	}
}

// EstimateWindowBytes returns a fast approximate compressed byte length for stream[blockStart:blockEnd]
// using effort-1 LZ matching and Q4 symbol prices without running the rANS entropy coder.
func EstimateWindowBytes(stream []byte, blockStart, blockEnd int, far *FarIndex, ws *Workspace) int {
	n := blockEnd - blockStart
	if n == 0 {
		return 0
	}
	if ws == nil {
		ws = AcquireWorkspace()
		defer ReleaseWorkspace(ws)
	}
	block := stream[blockStart:blockEnd]
	stride := chooseStride(block)
	seqs := findSequencesStream(stream, blockStart, blockEnd, far, ws, 1)
	if ws.prices == nil {
		ws.prices = &optPrices{}
	}
	pr := ws.prices
	pr.initFromBlock(block, false)

	s := stream[:blockEnd]
	rep := [4]uint32{1, 4, 8, 16}
	pos := blockStart
	var totalQ4 uint64
	nextUpd := blockStart + 8192

	for _, sq := range seqs {
		if pos >= nextUpd {
			pr.decayAndRecompute(false)
			nextUpd = pos + 32768
		}
		tokAl := (pos - blockStart) & 3
		litLen := int(sq.litLen)
		lh := min(sq.litLen, 3)
		if sq.litLen >= 3 {
			totalQ4 += uint64(pr.litExtraCost(uint16(min(sq.litLen, 65535))))
		}
		r0 := int(rep[0])
		expStart := blockStart + r0
		abvStart := blockStart + stride
		expP := pr.expMatchPrice
		abvP := pr.abvMatchPrice
		for range litLen {
			b := s[pos]
			lp := pr.litPrice[(pos-blockStart)&3][b]
			if pos >= expStart {
				exp := s[pos-r0]
				if b == exp {
					if expP < lp {
						lp = expP
					}
				} else if (b>>4) == (exp>>4) && lp > 24 {
					lp -= 8
				}
			}
			if pos >= abvStart && b == s[pos-stride] {
				if abvP < lp {
					lp = abvP
				}
			}
			totalQ4 += uint64(lp)
			pr.recordLiteral(s, pos, blockStart, stride, rep[0], false)
			pos++
		}
		matAl := (pos - blockStart) & 3
		totalQ4 += uint64(pr.matchCost(uint8(sq.kind), tokAl, matAl, lh, sq.matLen, sq.dist))
		pr.recordSeq(sq, pos-litLen-blockStart, pos-blockStart)
		rep = nextRepState(rep, sq.dist, uint8(sq.kind))
		pos += int(sq.matLen)
	}
	for pos < blockEnd {
		b := s[pos]
		totalQ4 += uint64(pr.litPrice[(pos-blockStart)&3][b])
		pos++
	}
	return int((totalQ4 + 127) >> 7)
}

// findSequencesGuided runs a fast price-guided 2-step lazy + rep0-lookahead parser for LevelDefault (-2).
func findSequencesGuided(stream []byte, blockStart, blockEnd int, far *FarIndex, ws *Workspace, stride int) []Sequence {
	n := blockEnd - blockStart
	if cap(ws.seqs) < n/10 {
		ws.seqs = make([]Sequence, 0, n/10+64)
	}
	seqs := ws.seqs[:0]
	if n < 16 {
		ws.seqs = seqs
		return seqs
	}

	const warmTarget = 256 << 10
	winEst := n + min(blockStart, warmTarget)
	bLen := bits.Len(uint(winEst))
	h3Bits := uint(min(15, max(10, bLen-2)))
	h4Bits := uint(min(17, max(10, bLen-3)))
	h8Bits := uint(min(16, max(10, bLen-2)))

	warmStart := max(0, blockStart-warmTarget)
	if blockEnd-warmStart >= chainRelMask {
		return findSequencesStream(stream, blockStart, blockEnd, far, ws, 2)
	}

	s := stream[:blockEnd]
	base := warmStart

	h3 := ensureClearU32(&ws.h3, 2<<h3Bits)
	head4 := ensureClearU8(&ws.head4b, 1<<h4Bits)
	h8 := ensureClearU32(&ws.h8, 2<<h8Bits)
	bSize := 1 << (h4Bits + 4)
	if cap(ws.chain4) < bSize {
		ws.chain4 = make([]uint32, bSize)
	} else {
		ws.chain4 = ws.chain4[:bSize]
	}
	bucket4 := ws.chain4

	if ws.prices == nil {
		ws.prices = &optPrices{}
	}
	pr := ws.prices
	pr.initFromBlock(s[blockStart:blockEnd], false)

	h3Shift := 32 - h3Bits
	h4Shift := 32 - h4Bits
	h8Shift := 64 - h8Bits
	limit := blockEnd - 8

	insert := func(absPos int) {
		if absPos >= limit {
			return
		}
		u4 := binary.LittleEndian.Uint32(s[absPos:])
		u8 := binary.LittleEndian.Uint64(s[absPos:])
		rel1 := uint32(absPos - base + 1)
		h3Hash := (u4 & 0xFFFFFF) * 0x1E35A7BD
		b3 := (h3Hash >> h3Shift) << 1
		h3[b3+1] = h3[b3]
		h3[b3] = (h3Hash << chainRelBits) | rel1
		h4 := u4 * 0x9E3779B1
		k4 := h4 >> h4Shift
		cnt := head4[k4]
		bucket4[(k4<<4)|uint32(cnt&15)] = (h4 << chainRelBits) | rel1
		nextCnt := cnt + 1
		if nextCnt >= 32 {
			nextCnt = 16
		}
		head4[k4] = nextCnt
		h8Hash := u8 * 0xBF58476D1CE4E5B9
		b8 := uint32(h8Hash>>h8Shift) << 1
		h8[b8+1] = h8[b8]
		h8[b8] = (uint32(h8Hash) << chainRelBits) | rel1
	}

	denseStart := max(warmStart, blockStart-65536)
	for p := warmStart; p < denseStart; p += 2 {
		insert(p)
	}
	for p := denseStart; p < blockStart; p++ {
		insert(p)
	}

	var litPref [33]int
	var litPrefLim, litPrefMax, litP, litR0, litExpStart int
	litAbvStart := blockStart + stride
	litSumAt := func(ml int) int {
		need := ml
		if need > litPrefMax {
			need = litPrefMax
		}
		if need > litPrefLim {
			expP := pr.expMatchPrice
			abvP := pr.abvMatchPrice
			acc := litPref[litPrefLim]
			for k := litPrefLim; k < need; k++ {
				ap := litP + k
				b := s[ap]
				lp := pr.litPrice[(ap-blockStart)&3][b]
				if ap >= litExpStart {
					exp := s[ap-litR0]
					if b == exp {
						if expP < lp {
							lp = expP
						}
					} else if (b>>4) == (exp>>4) && lp > 24 {
						lp -= 8
					}
				}
				if ap >= litAbvStart && b == s[ap-stride] {
					if abvP < lp {
						lp = abvP
					}
				}
				acc += int(lp)
				litPref[k+1] = acc
			}
			litPrefLim = need
		}
		if ml <= litPrefMax {
			return litPref[ml]
		}
		if litPrefMax == 0 {
			return ml * 88
		}
		avg := litPref[litPrefMax] / litPrefMax
		return litPref[litPrefMax] + (ml-litPrefMax)*avg
	}

	rep := [4]uint32{1, 4, 8, 16}
	litStart := blockStart
	pos := blockStart
	priceStage := 0
	nextPriceUpdate := blockStart + 4096

	// bestMatchAt scores candidates in Q4 net gain (litSaved - matchCost), inserting p in-place.
	bestMatchAt := func(p int, curRep [4]uint32, curLitRun int, doInsert bool) (bestLen int, bestDist uint32, bestKind uint8, bestGain int) {
		if p >= limit {
			return 0, 0, 0, 0
		}
		u4 := binary.LittleEndian.Uint32(s[p:])
		u8 := binary.LittleEndian.Uint64(s[p:])
		rel1 := uint32(p - base + 1)
		u3 := u4 & 0xFFFFFF

		h3Hash := u3 * 0x1E35A7BD
		b3 := (h3Hash >> h3Shift) << 1
		tag3 := h3Hash << chainRelBits
		c3a, c3b := h3[b3], h3[b3+1]

		h4 := u4 * 0x9E3779B1
		k4 := h4 >> h4Shift
		tag4 := h4 << chainRelBits
		cnt := head4[k4]
		bOff := k4 << 4

		h8Hash := u8 * 0xBF58476D1CE4E5B9
		b8 := uint32(h8Hash>>h8Shift) << 1
		tag8 := uint32(h8Hash) << chainRelBits
		h8a, h8b := h8[b8], h8[b8+1]

		if doInsert {
			h3[b3+1] = c3a
			h3[b3] = tag3 | rel1
			h8[b8+1] = h8a
			h8[b8] = tag8 | rel1
		}

		litPrefLim = 0
		litPrefMax = min(32, blockEnd-p)
		litP = p
		litR0 = int(curRep[0])
		litExpStart = blockStart + litR0

		lh := min(uint32(curLitRun), 3)
		matAl := (p - blockStart) & 3
		tokAl := (p - curLitRun - blockStart) & 3

		for rIdx := range 4 {
			d := int(curRep[rIdx])
			if d > 0 && p >= d {
				cand := p - d
				if ((binary.LittleEndian.Uint32(s[cand:]) ^ u4) & 0xFFFFFF) == 0 {
					ml := 3 + matchLenStream(s, cand+3, p+3, blockEnd)
					kind := uint8(rIdx + 1)
					gain := litSumAt(ml) - int(pr.matchCost(kind, tokAl, matAl, lh, uint32(ml), uint32(d)))
					if gain > bestGain {
						bestLen = ml
						bestDist = uint32(d)
						bestKind = kind
						bestGain = gain
					}
				}
			}
		}
		if bestLen >= 64 {
			if doInsert {
				bucket4[bOff|uint32(cnt&15)] = tag4 | rel1
				nextCnt := cnt + 1
				if nextCnt >= 32 {
					nextCnt = 16
				}
				head4[k4] = nextCnt
			}
			return
		}

		c3Found := bestKind == 1 && bestLen >= 4
		rel1m1 := rel1 - 1
		if !c3Found {
			if x := (c3a ^ tag3) - 1; x < rel1m1 {
				if d := int(rel1m1 - x); d <= 16384 && (binary.LittleEndian.Uint32(s[p-d:])&0xFFFFFF) == u3 {
					ml := 3 + matchLenStream(s, p-d+3, p+3, blockEnd)
					gain := litSumAt(ml) - int(pr.matchCost(0, tokAl, matAl, lh, uint32(ml), uint32(d)))
					if gain > bestGain {
						bestLen = ml
						bestDist = uint32(d)
						bestKind = 0
						bestGain = gain
					}
					c3Found = true
				}
			}
		}
		if !c3Found {
			if x := (c3b ^ tag3) - 1; x < rel1m1 {
				if d2 := int(rel1m1 - x); d2 <= 16384 && (binary.LittleEndian.Uint32(s[p-d2:])&0xFFFFFF) == u3 {
					ml := 3 + matchLenStream(s, p-d2+3, p+3, blockEnd)
					gain := litSumAt(ml) - int(pr.matchCost(0, tokAl, matAl, lh, uint32(ml), uint32(d2)))
					if gain > bestGain {
						bestLen = ml
						bestDist = uint32(d2)
						bestKind = 0
						bestGain = gain
					}
				}
			}
		}

		if cnt > 0 {
			bkt := bucket4[bOff : bOff+16 : bOff+16]
			_ = bkt[15]
			maxLenSeen := 3
			if bestKind == 1 && bestLen >= 4 && p+bestLen < blockEnd {
				maxLenSeen = bestLen
			}
			tailByte := s[p+maxLenSeen]
			start := int((cnt - 1) & 15)
			n1 := start + 1
			n2 := 0
			if cnt >= 16 {
				n2 = 16 - n1
			}
			for i := start; i >= 0; i-- {
				if x := (bkt[i] ^ tag4) - 1; x < rel1m1 {
					cand := base + int(x)
					if s[cand+maxLenSeen] == tailByte && binary.LittleEndian.Uint32(s[cand:]) == u4 {
						ml := 4 + matchLenStream(s, cand+4, p+4, blockEnd)
						if ml > maxLenSeen {
							maxLenSeen = ml
							d := uint32(p - cand)
							gain := litSumAt(ml) - int(pr.matchCost(0, tokAl, matAl, lh, uint32(ml), d))
							if gain > bestGain {
								bestLen = ml
								bestDist = d
								bestKind = 0
								bestGain = gain
							}
							if maxLenSeen >= 64 || p+maxLenSeen >= blockEnd {
								n2 = 0
								break
							}
							tailByte = s[p+maxLenSeen]
						}
					}
				}
			}
			for i := 15; i >= 16-n2; i-- {
				if x := (bkt[i] ^ tag4) - 1; x < rel1m1 {
					cand := base + int(x)
					if s[cand+maxLenSeen] == tailByte && binary.LittleEndian.Uint32(s[cand:]) == u4 {
						ml := 4 + matchLenStream(s, cand+4, p+4, blockEnd)
						if ml > maxLenSeen {
							maxLenSeen = ml
							d := uint32(p - cand)
							gain := litSumAt(ml) - int(pr.matchCost(0, tokAl, matAl, lh, uint32(ml), d))
							if gain > bestGain {
								bestLen = ml
								bestDist = d
								bestKind = 0
								bestGain = gain
							}
							if maxLenSeen >= 64 || p+maxLenSeen >= blockEnd {
								break
							}
							tailByte = s[p+maxLenSeen]
						}
					}
				}
			}
		}
		if doInsert {
			bucket4[bOff|uint32(cnt&15)] = tag4 | rel1
			nextCnt := cnt + 1
			if nextCnt >= 32 {
				nextCnt = 16
			}
			head4[k4] = nextCnt
		}

		if bestLen < 64 {
			if x := (h8a ^ tag8) - 1; x < rel1m1 {
				cand := base + int(x)
				if binary.LittleEndian.Uint64(s[cand:]) == u8 {
					ml := 8 + matchLenStream(s, cand+8, p+8, blockEnd)
					d := uint32(p - cand)
					gain := litSumAt(ml) - int(pr.matchCost(0, tokAl, matAl, lh, uint32(ml), d))
					if gain > bestGain {
						bestLen = ml
						bestDist = d
						bestKind = 0
						bestGain = gain
					}
				}
			}
			if bestLen < 64 {
				if x := (h8b ^ tag8) - 1; x < rel1m1 {
					cand := base + int(x)
					if binary.LittleEndian.Uint64(s[cand:]) == u8 {
						ml := 8 + matchLenStream(s, cand+8, p+8, blockEnd)
						d := uint32(p - cand)
						gain := litSumAt(ml) - int(pr.matchCost(0, tokAl, matAl, lh, uint32(ml), d))
						if gain > bestGain {
							bestLen = ml
							bestDist = d
							bestKind = 0
							bestGain = gain
						}
					}
				}
			}
		}

		if far != nil && bestLen < 128 {
			fh := hashFar8(u8)
			if (fh & far.sampleMask) == 0 {
				fIdx := uint32(fh >> far.shift)
				lo := far.offs[fIdx]
				hi := far.offs[fIdx+1]
				if hi > lo && far.positions[lo] < uint32(p) {
					end := hi
					if far.positions[hi-1] >= uint32(p) {
						if hi-lo > 8 {
							l, r := lo, hi
							for l < r {
								mid := (l + r) >> 1
								if far.positions[mid] < uint32(p) {
									l = mid + 1
								} else {
									r = mid
								}
							}
							end = l
						} else {
							end--
							for end > lo && far.positions[end-1] >= uint32(p) {
								end--
							}
						}
					}
					checked := 0
					for idx := end; idx > lo && checked < 6; idx-- {
						cand := int(far.positions[idx-1])
						if binary.LittleEndian.Uint64(s[cand:]) != u8 {
							continue
						}
						checked++
						ml := 8 + matchLenStream(s, cand+8, p+8, blockEnd)
						maxBack := min(p-litStart, cand)
						if maxBack > 64 {
							maxBack = 64
						}
						back := backMatchLenStream(s, cand, p, maxBack)
						d := uint32(p - cand)
						effML := ml + back
						saved := litSumAt(ml) + back*80
						gain := saved - int(pr.matchCost(0, tokAl, (p-back-blockStart)&3, min(uint32(curLitRun-back), 3), uint32(effML), d))
						if gain > bestGain {
							bestLen = ml
							bestDist = d
							bestKind = 0
							bestGain = gain
							if ml >= 128 {
								break
							}
						}
					}
				}
			}
		}
		return
	}

	// repBonus estimates net Q4 gain from a gap 0..4 rep[0] continuation after match (p, ml, dist).
	repBonus := func(p, ml int, dist uint32) int {
		d := int(dist)
		mid := p + ml
		if mid+4 > blockEnd || mid < d {
			return 0
		}
		maxG := min(4, blockEnd-mid-minMatch)
		if maxG < 0 {
			return 0
		}
		gFound := -1
		if mid+8 <= blockEnd {
			x0 := binary.LittleEndian.Uint64(s[mid:]) ^ binary.LittleEndian.Uint64(s[mid-d:])
			for g := 0; g <= maxG; g++ {
				if (x0 & 0xFFFFFF) == 0 {
					gFound = g
					break
				}
				x0 >>= 8
			}
		} else {
			for g := 0; g <= maxG; g++ {
				p2 := mid + g
				c2 := p2 - d
				if s[c2] == s[p2] && s[c2+1] == s[p2+1] && s[c2+2] == s[p2+2] {
					gFound = g
					break
				}
			}
		}
		if gFound >= 0 {
			p2 := mid + gFound
			c2 := p2 - d
			ml2 := 3 + matchLenStream(s, c2+3, p2+3, min(blockEnd, p2+32))
			saved := ml2 * 82
			cost := int(pr.matchCost(1, (mid-blockStart)&3, (p2-blockStart)&3, min(uint32(gFound), 3), uint32(ml2), dist))
			if saved > cost {
				return saved - cost
			}
		}
		return 0
	}

	for pos < limit {
		if pos >= nextPriceUpdate {
			pr.decayAndRecompute(false)
			priceStage++
			if priceStage == 1 {
				nextPriceUpdate = pos + 8192
			} else {
				nextPriceUpdate = pos + 32768
			}
		}

		ml, dist, kind, gain := bestMatchAt(pos, rep, pos-litStart, true)
		if ml == 0 || gain <= 8 {
			pr.recordLiteral(s, pos, blockStart, stride, rep[0], false)
			pos++
			continue
		}

		insertedNext := false
		if ml < 48 && pos+1 < limit {
			g1 := gain + repBonus(pos, ml, dist)
			ins1 := ml <= 32
			ml2, dist2, kind2, gain2 := bestMatchAt(pos+1, rep, pos+1-litStart, ins1)
			insertedNext = ins1
			if ml2 > 0 {
				g2 := gain2 + repBonus(pos+1, ml2, dist2)
				if g2 > g1+12 {
					pr.recordLiteral(s, pos, blockStart, stride, rep[0], false)
					pos++
					if !ins1 {
						insert(pos)
					}
					ml, dist, kind, gain = ml2, dist2, kind2, gain2
					g1 = g2
					insertedNext = false
					if ml < 48 && pos+1 < limit {
						ins2 := ml <= 32
						ml3, dist3, kind3, gain3 := bestMatchAt(pos+1, rep, pos+1-litStart, ins2)
						insertedNext = ins2
						if ml3 > 0 && gain3+repBonus(pos+1, ml3, dist3) > g1+12 {
							pr.recordLiteral(s, pos, blockStart, stride, rep[0], false)
							pos++
							if !ins2 {
								insert(pos)
							}
							ml, dist, kind = ml3, dist3, kind3
							insertedNext = false
						}
					}
				}
			}
		}

		origPos := pos
		for pos > litStart && pos > int(dist) && s[pos-1] == s[pos-int(dist)-1] {
			pos--
			ml++
		}

		seq := Sequence{
			litLen: uint32(pos - litStart),
			matLen: uint32(ml),
			dist:   dist,
			kind:   uint32(kind),
		}
		seqs = append(seqs, seq)
		pr.recordSeq(seq, litStart-blockStart, pos-blockStart)
		rep = nextRepState(rep, dist, kind)

		step := 1
		if ml > 96 {
			step = 4
		} else if ml > 32 {
			step = 2
		}
		startK := 1
		if insertedNext && step == 1 && pos == origPos {
			startK = 2
		}
		for k := startK; k < ml; k += step {
			insert(pos + k)
		}
		pos += ml
		litStart = pos
	}

	ws.seqs = seqs
	return seqs
}

// findSequencesOptimal runs a chunked forward-DP optimal LZ parser with adaptive Q4 symbol
// prices and 1..8-byte gap rep[0] bridging for LevelBest (-3).
func findSequencesOptimal(stream []byte, blockStart, blockEnd int, far *FarIndex, ws *Workspace, stride int) []Sequence {
	n := blockEnd - blockStart
	if cap(ws.seqs) < n/7 {
		ws.seqs = make([]Sequence, 0, n/7+64)
	}
	seqs := ws.seqs[:0]
	if n < 16 {
		ws.seqs = seqs
		return seqs
	}

	const warmTarget = 512 << 10
	winEst := n + min(blockStart, warmTarget)
	bLen := bits.Len(uint(winEst))
	h3Bits := uint(min(15, max(10, bLen-2)))
	h4Bits := uint(min(17, max(10, bLen-4)))
	h8Bits := uint(min(16, max(10, bLen-2)))

	warmStart := max(0, blockStart-warmTarget)
	if blockEnd-warmStart >= chainRelMask {
		return findSequencesStream(stream, blockStart, blockEnd, far, ws, 3)
	}

	s := stream[:blockEnd]
	base := warmStart

	h3 := ensureClearU32(&ws.h3, 2<<h3Bits)
	head4 := ensureClearU8(&ws.head4b, 1<<h4Bits)
	h8 := ensureClearU32(&ws.h8, 4<<h8Bits)
	bSize := 1 << (h4Bits + 5)
	if cap(ws.chain4) < bSize {
		ws.chain4 = make([]uint32, bSize)
	} else {
		ws.chain4 = ws.chain4[:bSize]
	}
	bucket4 := ws.chain4

	if cap(ws.opt) < optCap {
		ws.opt = make([]optNode, optCap)
	} else {
		ws.opt = ws.opt[:optCap]
	}
	opt := ws.opt
	var optPrice [optCap]uint32

	if ws.prices == nil {
		ws.prices = &optPrices{}
	}
	pr := ws.prices
	pr.initFromBlock(s[blockStart:blockEnd], true)

	h3Shift := 32 - h3Bits
	h4Shift := 32 - h4Bits
	h8Shift := 64 - h8Bits

	limit := blockEnd - 8

	insertOnly := func(absPos int) {
		if absPos >= limit {
			return
		}
		u4 := binary.LittleEndian.Uint32(s[absPos:])
		u8 := binary.LittleEndian.Uint64(s[absPos:])
		rel1 := uint32(absPos - base + 1)
		h3Hash := (u4 & 0xFFFFFF) * 0x1E35A7BD
		b3 := (h3Hash >> h3Shift) << 1
		h3[b3+1] = h3[b3]
		h3[b3] = (h3Hash << chainRelBits) | rel1
		h4 := u4 * 0x9E3779B1
		k4 := h4 >> h4Shift
		cnt := head4[k4]
		bucket4[(k4<<5)|uint32(cnt&31)] = (h4 << chainRelBits) | rel1
		nextCnt := cnt + 1
		if nextCnt >= 64 {
			nextCnt = 32
		}
		head4[k4] = nextCnt
		h8Hash := u8 * 0xBF58476D1CE4E5B9
		b8 := uint32(h8Hash>>h8Shift) << 2
		h8[b8+3] = h8[b8+2]
		h8[b8+2] = h8[b8+1]
		h8[b8+1] = h8[b8]
		h8[b8] = (uint32(h8Hash) << chainRelBits) | rel1
	}

	insertRange := func(from, to int) {
		if to-from <= 512 {
			for p := from; p < to; p++ {
				insertOnly(p)
			}
			return
		}
		for p := from; p < min(to, from+64); p++ {
			insertOnly(p)
		}
		for p := max(from+64, to-64); p < to; p++ {
			insertOnly(p)
		}
	}

	for p := warmStart; p < blockStart; p++ {
		insertOnly(p)
	}

	var matchBuf [64]optMatch

	findAndInsert := func(p int, maxML int, chainLimit int, doSearch bool) (nMatch int, farDist uint32, farFwd int, farBack int) {
		if p >= limit {
			return 0, 0, 0, 0
		}
		u4 := binary.LittleEndian.Uint32(s[p:])
		u8 := binary.LittleEndian.Uint64(s[p:])
		rel1 := uint32(p - base + 1)
		u3 := u4 & 0xFFFFFF

		h3Hash := u3 * 0x1E35A7BD
		b3 := (h3Hash >> h3Shift) << 1
		tag3 := h3Hash << chainRelBits
		c3a, c3b := h3[b3], h3[b3+1]
		h3[b3+1] = c3a
		h3[b3] = tag3 | rel1

		h4 := u4 * 0x9E3779B1
		k4 := h4 >> h4Shift
		tag4 := h4 << chainRelBits
		cnt := head4[k4]
		bOff := k4 << 5

		h8Hash := u8 * 0xBF58476D1CE4E5B9
		b8 := uint32(h8Hash>>h8Shift) << 2
		tag8 := uint32(h8Hash) << chainRelBits
		h8a, h8b, h8c, h8d := h8[b8], h8[b8+1], h8[b8+2], h8[b8+3]
		h8[b8+3] = h8c
		h8[b8+2] = h8b
		h8[b8+1] = h8a
		h8[b8] = tag8 | rel1

		if !doSearch || maxML < minMatch {
			bucket4[bOff|uint32(cnt&31)] = tag4 | rel1
			nextCnt := cnt + 1
			if nextCnt >= 64 {
				nextCnt = 32
			}
			head4[k4] = nextCnt
			return 0, 0, 0, 0
		}
		mEnd := min(blockEnd, p+maxML)
		stopLen := min(optNiceLen, maxML)
		rel1m1 := rel1 - 1

		if x := (c3a ^ tag3) - 1; x < rel1m1 {
			if d := int(rel1m1 - x); d <= 16384 && (binary.LittleEndian.Uint32(s[p-d:])&0xFFFFFF) == u3 {
				matchBuf[0] = optMatch{length: 3, dist: uint32(d)}
				nMatch = 1
			}
		}
		if nMatch == 0 {
			if x := (c3b ^ tag3) - 1; x < rel1m1 {
				if d2 := int(rel1m1 - x); d2 <= 16384 && (binary.LittleEndian.Uint32(s[p-d2:])&0xFFFFFF) == u3 {
					matchBuf[0] = optMatch{length: 3, dist: uint32(d2)}
					nMatch = 1
				}
			}
		}

		bestLen := 3
		if cnt > 0 && bestLen < stopLen {
			avail := int(cnt)
			if avail > 32 {
				avail = 32
			}
			effLimit := min(avail, chainLimit)
			bkt := bucket4[bOff : bOff+32 : bOff+32]
			_ = bkt[31]
			tailByte := s[p+3]
			start := int((cnt - 1) & 31)
			n1 := min(start+1, effLimit)
			stop1 := start - n1 + 1
			steps := 0
			for i := start; i >= stop1; i-- {
				if x := (bkt[i] ^ tag4) - 1; x < rel1m1 {
					cand := base + int(x)
					if s[cand+bestLen] == tailByte && binary.LittleEndian.Uint32(s[cand:]) == u4 {
						ml := 4 + matchLenStream(s, cand+4, p+4, mEnd)
						if ml > bestLen {
							d := uint32(p - cand)
							if nMatch < len(matchBuf) {
								matchBuf[nMatch] = optMatch{length: uint32(ml), dist: d}
								nMatch++
							}
							bestLen = ml
							if bestLen >= stopLen {
								effLimit = 0
								break
							}
							tailByte = s[p+bestLen]
							if bestLen >= 32 && effLimit > steps+8 {
								effLimit = steps + 8
								stop1 = max(stop1, start-effLimit+1)
							} else if bestLen >= 16 && effLimit > steps+16 {
								effLimit = steps + 16
								stop1 = max(stop1, start-effLimit+1)
							}
						}
					}
				}
				steps++
			}
			if steps < effLimit {
				rem := effLimit - steps
				stop2 := 32 - rem
				for i := 31; i >= stop2; i-- {
					if x := (bkt[i] ^ tag4) - 1; x < rel1m1 {
						cand := base + int(x)
						if s[cand+bestLen] == tailByte && binary.LittleEndian.Uint32(s[cand:]) == u4 {
							ml := 4 + matchLenStream(s, cand+4, p+4, mEnd)
							if ml > bestLen {
								d := uint32(p - cand)
								if nMatch < len(matchBuf) {
									matchBuf[nMatch] = optMatch{length: uint32(ml), dist: d}
									nMatch++
								}
								bestLen = ml
								if bestLen >= stopLen {
									break
								}
								tailByte = s[p+bestLen]
								if bestLen >= 32 && effLimit > steps+8 {
									effLimit = steps + 8
									stop2 = max(stop2, i-(effLimit-steps-1))
								} else if bestLen >= 16 && effLimit > steps+16 {
									effLimit = steps + 16
									stop2 = max(stop2, i-(effLimit-steps-1))
								}
							}
						}
					}
					steps++
				}
			}
		}
		bucket4[bOff|uint32(cnt&31)] = tag4 | rel1
		nextCnt := cnt + 1
		if nextCnt >= 64 {
			nextCnt = 32
		}
		head4[k4] = nextCnt

		if bestLen < stopLen {
			if x := (h8a ^ tag8) - 1; x < rel1m1 {
				cand := base + int(x)
				if binary.LittleEndian.Uint64(s[cand:]) == u8 {
					ml := 8 + matchLenStream(s, cand+8, p+8, mEnd)
					if ml > bestLen {
						if nMatch < len(matchBuf) {
							matchBuf[nMatch] = optMatch{length: uint32(ml), dist: uint32(p - cand)}
							nMatch++
						}
						bestLen = ml
					}
				}
			}
			if bestLen < stopLen {
				if x := (h8b ^ tag8) - 1; x < rel1m1 {
					cand := base + int(x)
					if binary.LittleEndian.Uint64(s[cand:]) == u8 {
						ml := 8 + matchLenStream(s, cand+8, p+8, mEnd)
						if ml > bestLen {
							if nMatch < len(matchBuf) {
								matchBuf[nMatch] = optMatch{length: uint32(ml), dist: uint32(p - cand)}
								nMatch++
							}
							bestLen = ml
						}
					}
				}
			}
			if bestLen < stopLen {
				if x := (h8c ^ tag8) - 1; x < rel1m1 {
					cand := base + int(x)
					if binary.LittleEndian.Uint64(s[cand:]) == u8 {
						ml := 8 + matchLenStream(s, cand+8, p+8, mEnd)
						if ml > bestLen {
							if nMatch < len(matchBuf) {
								matchBuf[nMatch] = optMatch{length: uint32(ml), dist: uint32(p - cand)}
								nMatch++
							}
							bestLen = ml
						}
					}
				}
			}
			if bestLen < stopLen {
				if x := (h8d ^ tag8) - 1; x < rel1m1 {
					cand := base + int(x)
					if binary.LittleEndian.Uint64(s[cand:]) == u8 {
						ml := 8 + matchLenStream(s, cand+8, p+8, mEnd)
						if ml > bestLen {
							if nMatch < len(matchBuf) {
								matchBuf[nMatch] = optMatch{length: uint32(ml), dist: uint32(p - cand)}
								nMatch++
							}
							bestLen = ml
						}
					}
				}
			}
		}

		if far != nil && bestLen < stopLen {
			fh := hashFar8(u8)
			if (fh & far.sampleMask) == 0 {
				fIdx := uint32(fh >> far.shift)
				lo := far.offs[fIdx]
				hi := far.offs[fIdx+1]
				if hi > lo && far.positions[lo] < uint32(p) {
					end := hi
					if far.positions[hi-1] >= uint32(p) {
						if hi-lo > 8 {
							l, r := lo, hi
							for l < r {
								mid := (l + r) >> 1
								if far.positions[mid] < uint32(p) {
									l = mid + 1
								} else {
									r = mid
								}
							}
							end = l
						} else {
							end--
							for end > lo && far.positions[end-1] >= uint32(p) {
								end--
							}
						}
					}
					checked := 0
					bestFarEff := bestLen
					for idx := end; idx > lo && checked < 12; idx-- {
						cand := int(far.positions[idx-1])
						if binary.LittleEndian.Uint64(s[cand:]) != u8 {
							continue
						}
						checked++
						ml := 8 + matchLenStream(s, cand+8, p+8, mEnd)
						maxBack := min(p-blockStart, cand)
						if maxBack > 64 {
							maxBack = 64
						}
						back := backMatchLenStream(s, cand, p, maxBack)
						if ml+back > bestFarEff {
							bestFarEff = ml + back
							farDist = uint32(p - cand)
							farFwd = ml
							farBack = back
							if ml >= stopLen {
								break
							}
						}
					}
					if farFwd > bestLen && nMatch < len(matchBuf) {
						matchBuf[nMatch] = optMatch{length: uint32(farFwd), dist: farDist}
						nMatch++
					}
				}
			}
		}
		return nMatch, farDist, farFwd, farBack
	}

	var backtrackBuf [optCap]uint16

	rep := [4]uint32{1, 4, 8, 16}
	litStart := blockStart
	chunkStart := blockStart
	priceStage := 0
	nextPriceUpdate := blockStart + 2048

	flushPrefix := func(endPos int) {
		nSteps := 0
		for p := endPos; p > 0; {
			b := opt[p].back
			backtrackBuf[nSteps] = b
			nSteps++
			p -= int(b)
		}
		curPos := 0
		for i := nSteps - 1; i >= 0; i-- {
			step := int(backtrackBuf[i])
			nextPos := curPos + step
			nd := opt[nextPos]
			if nd.gap > 0 {
				ml1 := int(nd.splitLen)
				g := int(nd.gap)
				ml2 := step - ml1 - g
				absMatch1 := chunkStart + curPos
				seq1 := Sequence{
					litLen: uint32(absMatch1 - litStart),
					matLen: uint32(ml1),
					dist:   nd.dist,
					kind:   uint32(nd.kind),
				}
				seqs = append(seqs, seq1)
				pr.recordSeq(seq1, litStart-blockStart, absMatch1-blockStart)
				for k := range g {
					pr.recordLiteral(s, absMatch1+ml1+k, blockStart, stride, nd.dist, true)
				}
				absMatch2 := absMatch1 + ml1 + g
				seq2 := Sequence{
					litLen: uint32(g),
					matLen: uint32(ml2),
					dist:   nd.dist,
					kind:   1,
				}
				seqs = append(seqs, seq2)
				pr.recordSeq(seq2, (absMatch1+ml1)-blockStart, absMatch2-blockStart)
				litStart = absMatch1 + step
			} else if step == 1 {
				pr.recordLiteral(s, chunkStart+curPos, blockStart, stride, opt[curPos].rep[0], true)
			} else {
				absMatch := chunkStart + curPos
				seq := Sequence{
					litLen: uint32(absMatch - litStart),
					matLen: uint32(step),
					dist:   nd.dist,
					kind:   uint32(nd.kind),
				}
				seqs = append(seqs, seq)
				pr.recordSeq(seq, litStart-blockStart, absMatch-blockStart)
				litStart = absMatch + step
			}
			curPos = nextPos
		}
		rep = opt[endPos].rep
	}

	for chunkStart < limit {
		if chunkStart >= nextPriceUpdate {
			pr.decayAndRecompute(true)
			priceStage++
			if priceStage == 1 {
				nextPriceUpdate = chunkStart + 4096
			} else if priceStage == 2 {
				nextPriceUpdate = chunkStart + 8192
			} else {
				nextPriceUpdate = chunkStart + 16384
			}
		}

		var fastLen int
		var fastDist uint32
		var fastKind uint8
		u4Chunk := binary.LittleEndian.Uint32(s[chunkStart:])
		for rIdx := range 4 {
			d := int(rep[rIdx])
			if chunkStart >= d {
				cand := chunkStart - d
				if ((binary.LittleEndian.Uint32(s[cand:]) ^ u4Chunk) & 0xFFFFFF) == 0 {
					ml := 3 + matchLenStream(s, cand+3, chunkStart+3, blockEnd)
					if ml > fastLen {
						fastLen = ml
						fastDist = uint32(d)
						fastKind = uint8(rIdx + 1)
					}
				}
			}
		}
		if fastLen >= optFastExit {
			seq := Sequence{
				litLen: uint32(chunkStart - litStart),
				matLen: uint32(fastLen),
				dist:   fastDist,
				kind:   uint32(fastKind),
			}
			seqs = append(seqs, seq)
			pr.recordSeq(seq, litStart-blockStart, chunkStart-blockStart)
			rep = nextRepState(rep, fastDist, fastKind)
			insertRange(chunkStart, chunkStart+fastLen)
			chunkStart += fastLen
			litStart = chunkStart
			continue
		}

		nM0, farD0, farFwd0, farBack0 := findAndInsert(chunkStart, blockEnd-chunkStart, 48, true)
		if nM0 > 0 && int(matchBuf[nM0-1].length) >= optFastExit {
			m := matchBuf[nM0-1]
			ml := int(m.length)
			dist := m.dist
			pos := chunkStart
			for pos > litStart && pos > int(dist) && s[pos-1] == s[pos-int(dist)-1] {
				pos--
				ml++
			}
			seq := Sequence{
				litLen: uint32(pos - litStart),
				matLen: uint32(ml),
				dist:   dist,
				kind:   0,
			}
			seqs = append(seqs, seq)
			pr.recordSeq(seq, litStart-blockStart, pos-blockStart)
			rep = nextRepState(rep, dist, 0)
			skipEnd := pos + ml
			insertRange(chunkStart+1, skipEnd)
			chunkStart = skipEnd
			litStart = chunkStart
			continue
		}

		initLitRun := uint16(min(chunkStart-litStart, 65535))
		optPrice[0] = 0
		optPrice[1] = optInfPrice
		opt[0] = optNode{
			back:   0,
			litRun: initLitRun,
			rep:    rep,
		}
		end := 0

		// tryGapRep0 bridges 1..8 byte mismatches (e.g., ARM64 BL or ADRP+ADD pairs) via rep[0].
		tryGapRep0 := func(cur, absPos, maxStep, ml1 int, match1Price uint32, dist uint32, kind uint8, nRep [4]uint32) {
			d := int(dist)
			absMid := absPos + ml1
			if absMid+4 > blockEnd || cur+ml1+4 > optCap-1 {
				return
			}
			maxG := min(8, min(blockEnd-absMid-minMatch, maxStep-ml1-minMatch))
			if maxG < 1 {
				return
			}
			gFound := 0
			if absMid+11 <= blockEnd {
				x0 := binary.LittleEndian.Uint64(s[absMid+1:]) ^ binary.LittleEndian.Uint64(s[absMid+1-d:])
				z := (x0 | (x0 >> 8) | (x0 >> 16)) | 0xFFFF000000000000
				if m := (z - 0x0101010101010101) &^ z & 0x8080808080808080; m != 0 {
					g := (bits.TrailingZeros64(m) >> 3) + 1
					if g <= maxG {
						gFound = g
					}
				} else if maxG > 6 {
					x1 := binary.LittleEndian.Uint32(s[absMid+7:]) ^ binary.LittleEndian.Uint32(s[absMid+7-d:])
					if (x1 & 0xFFFFFF) == 0 {
						gFound = 7
					} else if maxG >= 8 && (x1>>8) == 0 {
						gFound = 8
					}
				}
			} else {
				for g := 1; g <= maxG; g++ {
					p2 := absMid + g
					c2 := p2 - d
					if s[c2] == s[p2] && s[c2+1] == s[p2+1] && s[c2+2] == s[p2+2] {
						gFound = g
						break
					}
				}
			}
			if gFound == 0 {
				return
			}
			p2 := absMid + gFound
			c2 := p2 - d
			remMax := min(blockEnd-p2, maxStep-ml1-gFound)
			ml2 := 3 + matchLenStream(s, c2+3, p2+3, p2+remMax)
			totL := ml1 + gFound + ml2
			target := cur + totL
			for end < target {
				end++
				optPrice[end] = optInfPrice
			}
			var gapLitPrice uint32
			expStart := blockStart + d
			abvStart := blockStart + stride
			expP := pr.expMatchPrice
			abvP := pr.abvMatchPrice
			for k := range gFound {
				ap := absMid + k
				b := s[ap]
				lp := pr.litPrice[(ap-blockStart)&3][b]
				if ap >= expStart {
					exp := s[ap-d]
					if b == exp {
						if expP < lp {
							lp = expP
						}
					} else if (b>>4) == (exp>>4) && lp > 24 {
						lp -= 8
					}
				}
				if ap >= abvStart && b == s[ap-stride] {
					if abvP < lp {
						lp = abvP
					}
				}
				gapLitPrice += uint32(lp)
			}
			var gapExtra uint32
			if gFound >= 3 {
				gapExtra = uint32(pr.litExtraP[gFound-3])
			}
			lh2 := min(gFound, 3)
			tokAl2 := (absMid - blockStart) & 3
			matAl2 := (p2 - blockStart) & 3
			var ml2Cost uint32
			if ml2 <= 64 {
				ml2Cost = uint32(pr.matLenFullP[1][matAl2][ml2])
			} else {
				ml2Cost = pr.matLenCost(1, matAl2, uint32(ml2))
			}
			cPrice := match1Price + gapLitPrice + gapExtra + uint32(pr.tokPrice[tokAl2][lh2][1]) + ml2Cost
			if cPrice < optPrice[target] {
				optPrice[target] = cPrice
				opt[target] = optNode{
					dist:     dist,
					rep:      nRep,
					back:     uint16(totL),
					splitLen: uint16(ml1),
					litRun:   0,
					kind:     kind,
					gap:      uint8(gFound),
				}
			}
		}

		cur := 0
		fastExited := false
		for {
			absPos := chunkStart + cur
			nodePrice := optPrice[cur]
			if nodePrice == optInfPrice {
				if cur > 0 {
					insertOnly(absPos)
				}
				cur++
				if cur >= end {
					break
				}
				continue
			}
			node := opt[cur]

			maxStep := min(blockEnd-absPos, optCap-1-cur)
			if cur >= optLimit {
				maxStep = min(maxStep, end-cur)
			}
			if maxStep <= 0 {
				break
			}

			nextLR := node.litRun
			if nextLR < 65535 {
				nextLR++
			}
			bCur := s[absPos]
			lpCur := pr.litPrice[(absPos-blockStart)&3][bCur]
			if absPos > blockStart {
				bef := s[absPos-1]
				p1 := uint16(pr.befHiP[bef][bCur>>4]) + uint16(pr.befLoP[(bCur&0xF0)|(bef>>4)][bCur&15])
				if p1 < lpCur {
					lpCur = (lpCur + p1) >> 1
				}
			}
			if r0 := int(node.rep[0]); absPos >= blockStart+r0 {
				exp := s[absPos-r0]
				if bCur == exp {
					if pr.expMatchPrice < lpCur {
						lpCur = pr.expMatchPrice
					}
				} else if (bCur>>4) == (exp>>4) && lpCur > 24 {
					lpCur -= 8
				}
			}
			if absPos >= blockStart+stride && bCur == s[absPos-stride] {
				if pr.abvMatchPrice < lpCur {
					lpCur = pr.abvMatchPrice
				}
			}
			litStep := uint32(lpCur)
			if nextLR >= 3 {
				cNew := pr.litExtraCost(nextLR)
				cOld := pr.litExtraCost(node.litRun)
				if cNew > cOld {
					litStep += cNew - cOld
				}
			}
			if cur+1 > end {
				end = cur + 1
				optPrice[end] = optInfPrice
			}
			if lp := nodePrice + litStep; lp < optPrice[cur+1] {
				optPrice[cur+1] = lp
				opt[cur+1] = optNode{
					rep:    node.rep,
					back:   1,
					litRun: nextLR,
				}
			}

			if absPos < limit && maxStep >= minMatch {
				lh := min(uint32(node.litRun), 3)
				matAl := (absPos - blockStart) & 3
				tokAl := (absPos - int(node.litRun) - blockStart) & 3
				bestRepML := 0
				u4Cur := binary.LittleEndian.Uint32(s[absPos:])

				for rIdx := range 4 {
					d := int(node.rep[rIdx])
					if d > 0 && absPos >= d {
						cand := absPos - d
						if ((binary.LittleEndian.Uint32(s[cand:]) ^ u4Cur) & 0xFFFFFF) == 0 {
							fullML := 3 + matchLenStream(s, cand+3, absPos+3, blockEnd)
							kind := uint8(rIdx + 1)
							if cur > 0 && fullML >= optFastExit && cur+fullML > end+24 {
								flushPrefix(cur)
								seq := Sequence{
									litLen: uint32(absPos - litStart),
									matLen: uint32(fullML),
									dist:   uint32(d),
									kind:   uint32(kind),
								}
								seqs = append(seqs, seq)
								pr.recordSeq(seq, litStart-blockStart, absPos-blockStart)
								rep = nextRepState(rep, uint32(d), kind)
								insertRange(absPos, absPos+fullML)
								chunkStart = absPos + fullML
								litStart = chunkStart
								fastExited = true
								break
							}
							ml := min(fullML, maxStep)
							if ml > bestRepML {
								bestRepML = ml
							}
							mg := kind
							var baseC uint32
							if mg >= 3 {
								mg = 3
								baseC = uint32(pr.repOlderP[kind-3])
							}
							baseP := nodePrice + baseC + uint32(pr.tokPrice[tokAl][lh][mg])
							nRep := nextRepState(node.rep, uint32(d), kind)
							for end < cur+ml {
								end++
								optPrice[end] = optInfPrice
							}
							mlTab := &pr.matLenFullP[kind][matAl]
							lim := min(ml, 24)
							for l := 3; l <= lim; l++ {
								cPrice := baseP + uint32(mlTab[l])
								if cPrice < optPrice[cur+l] {
									optPrice[cur+l] = cPrice
									opt[cur+l] = optNode{dist: uint32(d), rep: nRep, back: uint16(l), kind: kind}
								}
							}
							var endPrice uint32
							if ml > lim {
								if ml <= 64 {
									endPrice = baseP + uint32(mlTab[ml])
								} else {
									endPrice = baseP + pr.matLenCost(kind, matAl, uint32(ml))
								}
								if endPrice < optPrice[cur+ml] {
									optPrice[cur+ml] = endPrice
									opt[cur+ml] = optNode{dist: uint32(d), rep: nRep, back: uint16(ml), kind: kind}
								}
							} else {
								endPrice = baseP + uint32(mlTab[ml])
							}
							tryGapRep0(cur, absPos, maxStep, ml, endPrice, uint32(d), kind, nRep)
						}
					}
				}
				if fastExited {
					break
				}

				var nM int
				var farD uint32
				var farFwd, farBack int
				if cur == 0 {
					nM, farD, farFwd, farBack = nM0, farD0, farFwd0, farBack0
				} else if bestRepML >= 64 {
					insertOnly(absPos)
				} else {
					chLim := 32
					if bestRepML >= 20 {
						chLim = 20
					}
					nM, farD, farFwd, farBack = findAndInsert(absPos, maxStep, chLim, true)
				}

				if bestRepML < 64 {
					if cur > 0 && nM > 0 && int(matchBuf[nM-1].length) >= optFastExit {
						m := matchBuf[nM-1]
						d := int(m.dist)
						fullML := int(m.length)
						if absPos+fullML < blockEnd {
							fullML += matchLenStream(s, absPos-d+fullML, absPos+fullML, blockEnd)
						}
						if cur+fullML > end+24 {
							flushPrefix(cur)
							seq := Sequence{
								litLen: uint32(absPos - litStart),
								matLen: uint32(fullML),
								dist:   m.dist,
								kind:   0,
							}
							seqs = append(seqs, seq)
							pr.recordSeq(seq, litStart-blockStart, absPos-blockStart)
							rep = nextRepState(rep, m.dist, 0)
							insertRange(absPos+1, absPos+fullML)
							chunkStart = absPos + fullML
							litStart = chunkStart
							fastExited = true
							break
						}
					}

					baseNew := nodePrice + uint32(pr.tokPrice[tokAl][lh][0])
					mlTab0 := &pr.matLenFullP[0][matAl]
					prevLen := 2
					for mi := range nM {
						m := matchBuf[mi]
						ml := min(int(m.length), maxStep)
						if ml <= prevLen {
							continue
						}
						d := m.dist
						low4, slot, extraBits := distSlotAndExtra(d)
						baseExtra := baseNew + (extraBits << 4)
						nRep := nextRepState(node.rep, d, 0)
						for end < cur+ml {
							end++
							optPrice[end] = optInfPrice
						}
						lStart := prevLen + 1
						lim := min(ml, max(lStart+4, 24))
						var endPrice uint32
						shortEnd := min(lim, 5)
						for l := lStart; l <= shortEnd; l++ {
							lc := uint32(l - minMatch)
							cPrice := baseExtra + uint32(pr.distLowP[lc][matAl][low4]) + uint32(pr.distSlotP[lc][slot]) + uint32(mlTab0[l])
							if cPrice < optPrice[cur+l] {
								optPrice[cur+l] = cPrice
								opt[cur+l] = optNode{dist: d, rep: nRep, back: uint16(l), kind: 0}
							}
							endPrice = cPrice
						}
						if lim >= 6 || ml > lim {
							base3 := baseExtra + uint32(pr.distLowP[3][matAl][low4]) + uint32(pr.distSlotP[3][slot])
							l6 := max(lStart, 6)
							fastLim := min(lim, 64)
							for l := l6; l <= fastLim; l++ {
								cPrice := base3 + uint32(mlTab0[l])
								if cPrice < optPrice[cur+l] {
									optPrice[cur+l] = cPrice
									opt[cur+l] = optNode{dist: d, rep: nRep, back: uint16(l), kind: 0}
								}
								endPrice = cPrice
							}
							for l := max(l6, 65); l <= lim; l++ {
								cPrice := base3 + pr.matLenCost(0, matAl, uint32(l))
								if cPrice < optPrice[cur+l] {
									optPrice[cur+l] = cPrice
									opt[cur+l] = optNode{dist: d, rep: nRep, back: uint16(l), kind: 0}
								}
								endPrice = cPrice
							}
							if ml > lim {
								var mlCost uint32
								if ml <= 64 {
									mlCost = uint32(mlTab0[ml])
								} else {
									mlCost = pr.matLenCost(0, matAl, uint32(ml))
								}
								endPrice = base3 + mlCost
								if endPrice < optPrice[cur+ml] {
									optPrice[cur+ml] = endPrice
									opt[cur+ml] = optNode{dist: d, rep: nRep, back: uint16(ml), kind: 0}
								}
							}
						}
						if ml >= 4 {
							tryGapRep0(cur, absPos, maxStep, ml, endPrice, d, 0, nRep)
						}
						prevLen = ml
					}

					if farBack > 0 && farFwd >= 8 && cur > 0 {
						bk := min(farBack, cur)
						start := cur - bk
						fwd := min(farFwd, maxStep)
						fullLen := bk + fwd
						if fullLen >= 8 && start < cur && optPrice[start] < optInfPrice {
							sNode := opt[start]
							sAbs := chunkStart + start
							sMatAl := (sAbs - blockStart) & 3
							sTokAl := (sAbs - int(sNode.litRun) - blockStart) & 3
							sLH := min(uint32(sNode.litRun), 3)
							low4, slot, extraBits := distSlotAndExtra(farD)
							lc := min(uint32(fullLen-minMatch), 3)
							dCost := uint32(pr.distLowP[lc][sMatAl][low4]) + uint32(pr.distSlotP[lc][slot]) + (extraBits << 4)
							var mlCost uint32
							if fullLen <= 64 {
								mlCost = uint32(pr.matLenFullP[0][sMatAl][fullLen])
							} else {
								mlCost = pr.matLenCost(0, sMatAl, uint32(fullLen))
							}
							cPrice := optPrice[start] + uint32(pr.tokPrice[sTokAl][sLH][0]) + mlCost + dCost
							nRep := nextRepState(sNode.rep, farD, 0)
							for end < cur+fwd {
								end++
								optPrice[end] = optInfPrice
							}
							if cPrice < optPrice[cur+fwd] {
								optPrice[cur+fwd] = cPrice
								opt[cur+fwd] = optNode{dist: farD, rep: nRep, back: uint16(fullLen), kind: 0}
							}
							tryGapRep0(start, sAbs, maxStep+bk, fullLen, cPrice, farD, 0, nRep)
						}
					}
				}
			} else if cur > 0 {
				insertOnly(absPos)
			}

			cur++
			if cur >= end {
				if opt[cur].litRun == 0 || cur >= 512 || chunkStart+cur >= limit {
					break
				}
			}
		}

		if fastExited {
			continue
		}

		flushPrefix(end)
		chunkStart += end
	}

	ws.seqs = seqs
	return seqs
}
