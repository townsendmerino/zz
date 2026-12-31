// Package lz implements a context-mixed LZ77 + 4-state rANS codec combining
// 3/4/8-byte hash tables, circular hash chains, 2-step lazy lookahead, a 4-entry
// repeat-offset cache, stream-wide 8-byte FarIndex anchors, and stride-correlated
// nibble context mixing via internal/cdf.
package lz

import (
	"bytes"
	"encoding/binary"
	"math/bits"
	"sync"
	"sync/atomic"
	"unsafe"

	"github.com/townsendmerino/zz/internal/cdf"
)

const (
	stateHigh = 0
	stateLow  = 1
	stateTokA = 2
	stateTokB = 3
	numStates = 4

	minMatch     = 3
	maxHash3Bits = 16
	maxHash4Bits = 18
	maxHash8Bits = 18
	maxChainBits = 21
	maxStride    = 32
	weightEvery  = 8
)

// FarIndex indexes content-defined 8-byte anchors across a multi-block stream for long-range LZ matches.
type FarIndex struct {
	offs       []uint32
	positions  []uint32
	shift      uint
	sampleMask uint64
}

func hashFar8(v uint64) uint64 {
	h := v * 0xBF58476D1CE4E5B9
	h ^= h >> 31
	h *= 0x94D049BB133111EB
	return h ^ (h >> 31)
}

func BuildFarIndex(stream []byte) *FarIndex {
	return BuildFarIndexEffort(stream, 1, 2)
}

func BuildFarIndexEffort(stream []byte, workers int, effort int) *FarIndex {
	n := len(stream)
	if n < 65536 {
		return nil
	}
	var sampleMask uint64
	if effort >= 3 {
		if n <= 192<<20 {
			sampleMask = 3
		} else {
			sampleMask = 7
		}
	} else {
		if n <= 96<<20 {
			sampleMask = 3
		} else {
			sampleMask = 7
		}
	}
	maxBucket := uint32(24)
	if effort >= 3 {
		maxBucket = 32
	}
	targetBuckets := max(4096, n/32)
	bBits := uint(min(21, max(12, bits.Len(uint(targetBuckets)))))
	size := 1 << bBits
	shift := 64 - bBits

	const (
		shardSize = 2 << 20
		numParts  = 8
		partBits  = 3
		subShift  = 14
		subSize   = 1 << subShift
		subMask   = subSize - 1
	)
	localBits := bBits - partBits
	localSize := 1 << localBits
	localMask := uint32(localSize - 1)

	limit := n - 8
	numShards := (limit + shardSize - 1) / shardSize

	type farShard struct {
		start   int
		numSubs int
		parts   [numParts][]uint32
		subOffs [numParts][]uint32
	}
	shards := make([]farShard, numShards)

	scanShard := func(s int) {
		a := s * shardSize
		b := min(limit, a+shardSize)
		numSubs := (b - a + subSize - 1) / subSize
		estPart := (b-a)/(int(sampleMask+1)*numParts) + 32
		sh := &shards[s]
		sh.start = a
		sh.numSubs = numSubs
		for p := range numParts {
			sh.parts[p] = make([]uint32, 0, estPart)
			sh.subOffs[p] = make([]uint32, numSubs+1)
		}
		for sub := range numSubs {
			subA := a + sub*subSize
			subB := min(b, subA+subSize)
			for p := range numParts {
				sh.subOffs[p][sub] = uint32(len(sh.parts[p]))
			}
			for pos := subA; pos < subB; pos++ {
				h := hashFar8(binary.LittleEndian.Uint64(stream[pos:]))
				if (h & sampleMask) == 0 {
					bkt := uint32(h >> shift)
					p := bkt >> localBits
					sh.parts[p] = append(sh.parts[p], ((bkt&localMask)<<subShift)|uint32(pos-subA))
				}
			}
		}
		for p := range numParts {
			sh.subOffs[p][numSubs] = uint32(len(sh.parts[p]))
		}
	}

	if numShards == 1 || workers <= 1 {
		for s := range numShards {
			scanShard(s)
		}
	} else {
		ch := make(chan int, numShards)
		for s := range numShards {
			ch <- s
		}
		close(ch)
		nW := min(workers, numShards)
		var wg sync.WaitGroup
		wg.Add(nW)
		for range nW {
			go func() {
				defer wg.Done()
				for s := range ch {
					scanShard(s)
				}
			}()
		}
		wg.Wait()
	}

	var partRawCnt [numParts][]uint32
	var partTotals [numParts]uint32
	countPart := func(p int) {
		cnt := make([]uint32, localSize)
		for s := range shards {
			for _, v := range shards[s].parts[p] {
				cnt[v>>subShift]++
			}
		}
		var tot uint32
		for i := range localSize {
			c := cnt[i]
			if c > maxBucket {
				c = maxBucket
			}
			tot += c
		}
		partRawCnt[p] = cnt
		partTotals[p] = tot
	}

	if workers <= 1 {
		for p := range numParts {
			countPart(p)
		}
	} else {
		var wg sync.WaitGroup
		nW := min(workers, numParts)
		ch := make(chan int, numParts)
		for p := range numParts {
			ch <- p
		}
		close(ch)
		wg.Add(nW)
		for range nW {
			go func() {
				defer wg.Done()
				for p := range ch {
					countPart(p)
				}
			}()
		}
		wg.Wait()
	}

	var partBase [numParts]uint32
	var total uint32
	for p := range numParts {
		partBase[p] = total
		total += partTotals[p]
	}

	offs := make([]uint32, size+1)
	offs[size] = total
	positions := make([]uint32, total)

	scatterPart := func(p int) {
		bStart := p << localBits
		cnt := partRawCnt[p]
		cur := partBase[p]
		offSlice := offs[bStart : bStart+localSize]
		for i := range localSize {
			offSlice[i] = cur
			c := cnt[i]
			if c > maxBucket {
				c = maxBucket
			}
			cur += c
		}
		seen := make([]uint32, localSize)
		written := make([]uint32, localSize)
		for s := range shards {
			sh := &shards[s]
			buf := sh.parts[p]
			so := sh.subOffs[p]
			for sub := range sh.numSubs {
				subA := uint32(sh.start + sub*subSize)
				endOff := so[sub+1]
				for k := so[sub]; k < endOff; k++ {
					v := buf[k]
					lb := v >> subShift
					pos := subA + (v & subMask)
					c := cnt[lb]
					w := written[lb]
					if c <= maxBucket {
						positions[offSlice[lb]+w] = pos
						written[lb] = w + 1
						continue
					}
					sn := seen[lb]
					seen[lb] = sn + 1
					if w < maxBucket && uint64(sn)*uint64(maxBucket) >= uint64(w)*uint64(c) {
						positions[offSlice[lb]+w] = pos
						written[lb] = w + 1
					}
				}
			}
		}
	}

	if workers <= 1 {
		for p := range numParts {
			scatterPart(p)
		}
	} else {
		var wg sync.WaitGroup
		nW := min(workers, numParts)
		ch := make(chan int, numParts)
		for p := range numParts {
			ch <- p
		}
		close(ch)
		wg.Add(nW)
		for range nW {
			go func() {
				defer wg.Done()
				for p := range ch {
					scatterPart(p)
				}
			}()
		}
		wg.Wait()
	}

	return &FarIndex{
		offs:       offs,
		positions:  positions,
		shift:      shift,
		sampleMask: sampleMask,
	}
}

type DeferredCopy struct {
	Dst uint32
	Src uint32
	Len uint32
}

func appendDeferred(defs []DeferredCopy, dst, src, length uint32, budget *atomic.Int64) ([]DeferredCopy, bool) {
	if len(defs) > 0 {
		last := &defs[len(defs)-1]
		if uint64(last.Dst)+uint64(last.Len) == uint64(dst) && uint64(last.Src)+uint64(last.Len) == uint64(src) {
			last.Len += length
			return defs, true
		}
	}
	if budget != nil && budget.Add(-12) < 0 {
		return defs, false
	}
	return append(defs, DeferredCopy{Dst: dst, Src: src, Len: length}), true
}

type Sequence struct {
	litLen uint32
	matLen uint32
	dist   uint32
	kind   uint32 // 0 = new distance, 1..4 = rep[0..3]
}

type LzModels struct {
	expHigh [4 * 16]cdf.Cdf16
	expLow  [2 * 64]cdf.Cdf16
	befHigh [4 * 256]cdf.Cdf16
	befLow  [16 * 16]cdf.Cdf16
	abvHigh [4 * 16]cdf.Cdf16
	abvLow  [4 * 32]cdf.Cdf16

	tokModel  [8 * 4]cdf.Cdf16
	tokModel2 [8 * 8]cdf.Cdf16
	repOlder  cdf.Cdf16
	litExtra  [4]cdf.Cdf16
	litLog    cdf.Cdf16
	matLenMod [5 * 4]cdf.Cdf16
	matLog    [2]cdf.Cdf16
	distSlot  [4 * 16]cdf.Cdf16
	distSlot2 [3]cdf.Cdf16
	distLow   [4 * 8]cdf.Cdf16
}

func (m *LzModels) Reset() {
	cdf.ResetSlice(m.expHigh[:])
	cdf.ResetSlice(m.expLow[:])
	cdf.ResetSlice(m.befHigh[:])
	cdf.ResetSlice(m.befLow[:])
	cdf.ResetSlice(m.abvHigh[:])
	cdf.ResetSlice(m.abvLow[:])
	cdf.ResetSlice(m.tokModel[:])
	cdf.ResetSlice(m.tokModel2[:])
	m.repOlder = cdf.NewCdf16
	cdf.ResetSlice(m.litExtra[:])
	m.litLog = cdf.NewCdf16
	cdf.ResetSlice(m.matLenMod[:])
	cdf.ResetSlice(m.matLog[:])
	cdf.ResetSlice(m.distSlot[:])
	cdf.ResetSlice(m.distSlot2[:])
	cdf.ResetSlice(m.distLow[:])
}

type Workspace struct {
	SharedU32 *[]uint32
	models    LzModels
	h3        []uint32
	head4     []uint32
	head4b    []uint8
	chain4    []uint32
	h8        []uint32
	pass1     []byte
	taintBits []uint64
	seqs      []Sequence
	col       cdf.Collector
	raw       []byte
	pad       []byte
	out       []byte
	opt       []optNode
	prices    *optPrices
	staticWS  *staticANSWorkspace
}

var wsPool = sync.Pool{
	New: func() any { return &Workspace{} },
}

func AcquireWorkspace() *Workspace {
	return wsPool.Get().(*Workspace)
}

func (ws *Workspace) Trim(maxBytes int) {
	for _, u := range []*[]uint32{&ws.h3, &ws.head4, &ws.chain4, &ws.h8} {
		if cap(*u)*4 > maxBytes {
			*u = nil
		}
	}
	if cap(ws.head4b) > maxBytes {
		ws.head4b = nil
	}
	if cap(ws.pass1) > maxBytes {
		ws.pass1 = nil
	}
	if cap(ws.taintBits)*8 > maxBytes {
		ws.taintBits = nil
	}
	if cap(ws.seqs)*16 > maxBytes {
		ws.seqs = nil
	}
	ws.col.Trim(maxBytes)
	if cap(ws.raw) > maxBytes {
		ws.raw = nil
	}
	if cap(ws.pad) > maxBytes {
		ws.pad = nil
	}
	if cap(ws.out) > maxBytes {
		ws.out = nil
	}
	if cap(ws.opt)*32 > maxBytes {
		ws.opt = nil
	}
	if ws.staticWS != nil {
		ws.staticWS.trim(maxBytes)
	}
}

func ReleaseWorkspace(ws *Workspace) {
	if ws != nil {
		ws.Trim(8 << 20)
		wsPool.Put(ws)
	}
}

func log2Floor(v uint32) uint32 {
	if v == 0 {
		return 0
	}
	return uint32(31 - bits.LeadingZeros32(v))
}

func sizeClass(v uint32) uint32 {
	if v < 3 {
		return v
	}
	if v > 32 {
		return 7
	}
	return 2 + log2Floor(v-1)
}

func matchLenStream(stream []byte, a, b, endPos int) int {
	maxL := endPos - b
	if maxL <= 0 || a < 0 || b < 0 || endPos > len(stream) || a+maxL > len(stream) {
		return 0
	}
	base := unsafe.Pointer(unsafe.SliceData(stream))
	pa := unsafe.Add(base, uintptr(a))
	pb := unsafe.Add(base, uintptr(b))
	l := 0
	for l+8 <= maxL {
		diff := loadU64LE(pa, uintptr(l)) ^ loadU64LE(pb, uintptr(l))
		if diff != 0 {
			return l + (bits.TrailingZeros64(diff) >> 3)
		}
		l += 8
	}
	for l < maxL && *(*byte)(unsafe.Add(pa, uintptr(l))) == *(*byte)(unsafe.Add(pb, uintptr(l))) {
		l++
	}
	return l
}

func backMatchLenStream(stream []byte, a, b, maxBack int) int {
	if maxBack <= 0 || a < maxBack || b < maxBack || a > len(stream) || b > len(stream) {
		return 0
	}
	base := unsafe.Pointer(unsafe.SliceData(stream))
	back := 0
	for back+8 <= maxBack {
		diff := loadU64LE(base, uintptr(a-back-8)) ^ loadU64LE(base, uintptr(b-back-8))
		if diff != 0 {
			return back + (bits.LeadingZeros64(diff) >> 3)
		}
		back += 8
	}
	for back < maxBack && *(*byte)(unsafe.Add(base, uintptr(a-back-1))) == *(*byte)(unsafe.Add(base, uintptr(b-back-1))) {
		back++
	}
	return back
}

func chooseStride(data []byte) int {
	if len(data) < 128 {
		return 4
	}
	var scores [maxStride + 1]int
	step := max(1, len(data)/4096)
	for i := maxStride; i < len(data); i += step {
		b := data[i]
		if b == data[i-1] {
			continue
		}
		hi := b & 0xF0
		for s := 2; s <= maxStride; s++ {
			prev := data[i-s]
			if prev == b {
				scores[s] += 2
			} else if (prev & 0xF0) == hi {
				scores[s]++
			}
		}
	}
	best := 4
	bestScore := scores[4]
	for s := 2; s <= maxStride; s++ {
		if scores[s] > bestScore {
			best = s
			bestScore = scores[s]
		}
	}
	return best
}

func ensureClearU32(buf *[]uint32, size int) []uint32 {
	if cap(*buf) < size {
		*buf = make([]uint32, size)
		return *buf
	}
	s := (*buf)[:size]
	clear(s)
	*buf = s
	return s
}

func ensureClearU8(buf *[]uint8, size int) []uint8 {
	if cap(*buf) < size {
		*buf = make([]uint8, size)
		return *buf
	}
	s := (*buf)[:size]
	clear(s)
	*buf = s
	return s
}

func allocTablesU32(ws *Workspace, nH3, nHead4, nH8, nChain4 int) (h3, head4, h8, chain4 []uint32) {
	if ws.SharedU32 != nil {
		tot := nH3 + nHead4 + nH8 + nChain4
		buf := *ws.SharedU32
		if cap(buf) < tot {
			allocCap := tot
			// Pre-size 8 MiB LevelBest shared arena (>3M uint32s) to 8M uint32s so subsequent BWT SA reuses it without inflating LevelDefault (2.19M uint32s).
			if tot > 3<<20 && tot < 8<<20 {
				allocCap = 8 << 20
			}
			buf = make([]uint32, tot, allocCap)
		} else {
			buf = buf[:tot]
		}
		*ws.SharedU32 = buf
		clearEnd := nH3 + nHead4 + nH8
		clear(buf[:clearEnd])
		o1 := nH3
		o2 := o1 + nHead4
		o3 := o2 + nH8
		return buf[:o1:o1], buf[o1:o2:o2], buf[o2:o3:o3], buf[o3:tot:tot]
	}
	h3 = ensureClearU32(&ws.h3, nH3)
	if nHead4 > 0 {
		head4 = ensureClearU32(&ws.head4, nHead4)
	}
	h8 = ensureClearU32(&ws.h8, nH8)
	if cap(ws.chain4) < nChain4 {
		ws.chain4 = make([]uint32, nChain4)
	} else {
		ws.chain4 = ws.chain4[:nChain4]
	}
	return h3, head4, h8, ws.chain4
}

func findSequencesStream(stream []byte, blockStart, blockEnd int, far *FarIndex, ws *Workspace, effort int) []Sequence {
	seqs := ws.seqs[:0]
	n := blockEnd - blockStart
	if n < 16 {
		ws.seqs = seqs
		return seqs
	}

	warmTarget := 65536
	if effort == 2 {
		warmTarget = 256 << 10
	} else if effort >= 3 {
		warmTarget = 512 << 10
	}
	winEst := n + min(blockStart, warmTarget)
	bLen := bits.Len(uint(winEst))
	h3Bits := uint(min(maxHash3Bits, max(10, bLen-1)))
	h4Bits := uint(min(maxHash4Bits, max(10, bLen)))
	h8Bits := uint(min(maxHash8Bits, max(10, bLen)))
	chainCap := maxChainBits
	if effort >= 3 {
		chainCap = 22
	}
	cBits := uint(min(chainCap, max(11, bLen)))

	cSize := 1 << cBits
	cMask := cSize - 1
	h3, head4, h8, chain4 := allocTablesU32(ws, 1<<h3Bits, 1<<h4Bits, 1<<h8Bits, cSize)

	h3Shift := 32 - h3Bits
	h4Shift := 32 - h4Bits
	h8Shift := 64 - h8Bits

	hash3 := func(v uint32) uint32 { return ((v & 0xFFFFFF) * 0x1E35A7BD) >> h3Shift }
	hash4 := func(v uint32) uint32 { return (v * 0x9E3779B1) >> h4Shift }
	hash8 := func(v uint64) uint32 { return uint32((v * 0xBF58476D1CE4E5B9) >> h8Shift) }

	maxChain := 16
	if effort == 1 {
		maxChain = 4
	} else if effort >= 3 {
		maxChain = 96
	}

	limit := blockEnd - 8

	warmStart := max(0, blockStart-min(warmTarget, cSize/2))
	insert := func(absPos int) {
		if absPos >= limit {
			return
		}
		u4 := binary.LittleEndian.Uint32(stream[absPos:])
		u8 := binary.LittleEndian.Uint64(stream[absPos:])
		h3[hash3(u4)] = uint32(absPos + 1)
		k4 := hash4(u4)
		chain4[absPos&cMask] = head4[k4]
		head4[k4] = uint32(absPos + 1)
		h8[hash8(u8)] = uint32(absPos + 1)
	}
	if effort >= 3 {
		for p := warmStart; p < blockStart; p++ {
			insert(p)
		}
	} else if effort == 2 {
		denseStart := max(warmStart, blockStart-65536)
		for p := warmStart; p < denseStart; p += 2 {
			insert(p)
		}
		for p := denseStart; p < blockStart; p++ {
			insert(p)
		}
	} else {
		for p := warmStart; p < blockStart; p += 4 {
			insert(p)
		}
	}

	rep := [4]int{1, 4, 8, 16}
	litStart := blockStart
	pos := blockStart

	bestMatchAt := func(p int, curRep [4]int) (bestLen int, bestDist int, bestKind uint32, bestScore int) {
		if p >= limit {
			return 0, 0, 0, 0
		}
		u4 := binary.LittleEndian.Uint32(stream[p:])
		u8 := binary.LittleEndian.Uint64(stream[p:])

		for rIdx, d := range curRep {
			if p >= d {
				cand := p - d
				if stream[cand] == stream[p] && stream[cand+1] == stream[p+1] && stream[cand+2] == stream[p+2] {
					ml := 3 + matchLenStream(stream, cand+3, p+3, blockEnd)
					sc := ml*6 - 3 - rIdx
					if sc > bestScore {
						bestLen = ml
						bestDist = d
						bestKind = uint32(rIdx + 1)
						bestScore = sc
					}
				}
			}
		}
		if bestLen >= 128 {
			return
		}

		if effort >= 2 {
			if c3 := h3[hash3(u4)]; c3 != 0 {
				cand := int(c3 - 1)
				d := p - cand
				if d > 0 && d <= 16384 && (binary.LittleEndian.Uint32(stream[cand:])&0xFFFFFF) == (u4&0xFFFFFF) {
					ml := 3 + matchLenStream(stream, cand+3, p+3, blockEnd)
					distCost := int(log2Floor(uint32(d))) + 5
					sc := ml*6 - distCost
					if sc > bestScore {
						bestLen = ml
						bestDist = d
						bestKind = 0
						bestScore = sc
					}
				}
			}
		}

		tryCand := func(cand1 uint32, minLen int, checkTail bool) {
			if cand1 == 0 {
				return
			}
			cand := int(cand1 - 1)
			if cand >= p || cand < 0 {
				return
			}
			if checkTail && bestLen >= 4 && p+bestLen < blockEnd && stream[cand+bestLen] != stream[p+bestLen] {
				return
			}
			if binary.LittleEndian.Uint32(stream[cand:]) != u4 {
				return
			}
			ml := 4 + matchLenStream(stream, cand+4, p+4, blockEnd)
			if ml < minLen {
				return
			}
			d := p - cand
			distCost := int(log2Floor(uint32(d))) + 5
			sc := ml*6 - distCost
			if sc > bestScore {
				bestLen = ml
				bestDist = d
				bestKind = 0
				bestScore = sc
			}
		}

		minChainCand := max(0, p-(cSize-64))
		cur := head4[hash4(u4)]
		for steps := 0; cur != 0 && steps < maxChain; steps++ {
			cand := int(cur - 1)
			if cand < minChainCand {
				break
			}
			tryCand(cur, 4, true)
			if bestLen >= 128 {
				break
			}
			next := chain4[cand&cMask]
			if next >= cur {
				break
			}
			cur = next
		}

		if bestLen < 128 {
			if c8 := h8[hash8(u8)]; c8 != 0 {
				d8 := p - int(c8-1)
				tryCand(c8, 4, bestKind != 0 || d8 >= bestDist)
			}
		}

		if far != nil && bestLen < 256 {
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
					maxProbes := 8
					if effort >= 3 {
						maxProbes = 16
					}
					checked := 0
					for idx := end; idx > lo && checked < maxProbes; idx-- {
						cand := int(far.positions[idx-1])
						if binary.LittleEndian.Uint64(stream[cand:]) != u8 {
							continue
						}
						checked++
						ml := 8 + matchLenStream(stream, cand+8, p+8, blockEnd)
						maxBack := min(p-litStart, cand)
						back := backMatchLenStream(stream, cand, p, maxBack)
						d := p - cand
						distCost := int(log2Floor(uint32(d))) + 6
						sc := (ml+back)*6 - distCost
						if sc > bestScore {
							bestLen = ml
							bestDist = d
							bestKind = 0
							bestScore = sc
							if ml >= 256 {
								break
							}
						}
					}
				}
			}
		}
		return
	}

	for pos < limit {
		ml, dist, kind, sc := bestMatchAt(pos, rep)
		insert(pos)

		if ml == 0 || sc <= 8 {
			pos++
			continue
		}

		if effort >= 2 && ml < 48 && pos+1 < limit {
			ml2, dist2, kind2, sc2 := bestMatchAt(pos+1, rep)
			if sc2 > sc+5 {
				pos++
				insert(pos)
				ml, dist, kind, sc = ml2, dist2, kind2, sc2
				if effort >= 3 && ml < 48 && pos+1 < limit {
					ml3, dist3, kind3, sc3 := bestMatchAt(pos+1, rep)
					if sc3 > sc+5 {
						pos++
						insert(pos)
						ml, dist, kind = ml3, dist3, kind3
					}
				}
			}
		}

		for pos > litStart && pos > dist && stream[pos-1] == stream[pos-dist-1] {
			pos--
			ml++
		}

		litLen := pos - litStart
		seqs = append(seqs, Sequence{
			litLen: uint32(litLen),
			matLen: uint32(ml),
			dist:   uint32(dist),
			kind:   kind,
		})

		a, b, c, d := rep[0], rep[1], rep[2], rep[3]
		switch kind {
		case 0:
			rep = [4]int{dist, a, b, c}
		case 1:
		case 2:
			rep = [4]int{b, a, c, d}
		case 3:
			rep = [4]int{c, a, b, d}
		case 4:
			rep = [4]int{d, a, b, c}
		}

		step := 1
		if effort == 1 {
			step = max(2, ml/4)
		} else if ml > 64 && effort < 3 {
			step = 4
		}
		for k := 1; k < ml; k += step {
			insert(pos + k)
		}
		pos += ml
		litStart = pos
	}

	ws.seqs = seqs
	return seqs
}

func encodeExtraLen(col *cdf.Collector, mod *[4]cdf.Cdf16, logMod *cdf.Cdf16, extra uint32, state int) {
	if extra < 15 {
		st, fr := cdf.AloneInterval(&mod[0], extra)
		col.Put(st, fr, state)
		cdf.AdaptWarm(&mod[0], extra, 5)
		return
	}
	st, fr := cdf.AloneInterval(&mod[0], 15)
	col.Put(st, fr, state)
	cdf.AdaptWarm(&mod[0], 15, 5)

	rem := extra - 15 + 1
	g := log2Floor(rem)
	gSym := min(g, 15)
	stG, frG := cdf.AloneInterval(logMod, gSym)
	col.Put(stG, frG, state)
	cdf.AdaptWarm(logMod, gSym, 5)
	if gSym == 15 {
		col.Bits(g-15, 4, state)
	}
	rest := rem - (uint32(1) << g)
	if g > 12 {
		col.Bits(rest>>12, g-12, state)
	}
	if g > 0 {
		low := min(g, 12)
		col.Bits(rest&((uint32(1)<<low)-1), low, state)
	}
}

func decodeExtraLen(rd *cdf.RansReader, mod *[4]cdf.Cdf16, logMod *cdf.Cdf16, state int) (uint32, bool) {
	sym := rd.DecodeAloneAdaptWarm(state, &mod[0], 5)
	if sym < 15 {
		return sym, true
	}
	g := rd.DecodeAloneAdaptWarm(state, logMod, 5)
	if g == 15 {
		g += rd.Bits(state, 4)
	}
	if g > 25 {
		return 0, false
	}
	var rest uint32
	if g > 12 {
		rest = rd.Bits(state, g-12) << 12
	}
	if g > 0 {
		rest |= rd.Bits(state, min(g, 12))
	}
	return 15 + ((uint32(1) << g) - 1) + rest, true
}

func Encode(data []byte, ws *Workspace, effort int) []byte {
	return EncodeWindow(data, 0, len(data), nil, ws, effort)
}

func EncodeScratch(data []byte, ws *Workspace, effort int) []byte {
	return EncodeWindowScratch(data, 0, len(data), nil, ws, effort)
}

func EncodeWindow(stream []byte, blockStart, blockEnd int, far *FarIndex, ws *Workspace, effort int) []byte {
	s := EncodeWindowScratch(stream, blockStart, blockEnd, far, ws, effort)
	if len(s) == 0 {
		return nil
	}
	return bytes.Clone(s)
}

func EncodeWindowScratch(stream []byte, blockStart, blockEnd int, far *FarIndex, ws *Workspace, effort int) []byte {
	n := blockEnd - blockStart
	if n == 0 {
		return nil
	}
	if ws == nil {
		ws = AcquireWorkspace()
		defer ReleaseWorkspace(ws)
	}
	block := stream[blockStart:blockEnd]
	stride := chooseStride(block)
	var seqs []Sequence
	if effort >= 3 {
		seqs = findSequencesOptimal(stream, blockStart, blockEnd, far, ws, stride)
	} else if effort == 2 {
		seqs = findSequencesGuided(stream, blockStart, blockEnd, far, ws, stride)
	} else {
		seqs = findSequencesStream(stream, blockStart, blockEnd, far, ws, effort)
	}

	hasCrossBlock := false
	if blockStart > 0 {
		p := 0
		for _, sq := range seqs {
			p += int(sq.litLen)
			if int(sq.dist) > p {
				hasCrossBlock = true
				break
			}
			p += int(sq.matLen)
		}
	}
	ctxBuf := block
	if hasCrossBlock {
		if cap(ws.pass1) < n {
			ws.pass1 = make([]byte, n)
		} else {
			ws.pass1 = ws.pass1[:n]
		}
		ctxBuf = ws.pass1
	}
	ctx := ctxBuf
	cross := hasCrossBlock

	m := &ws.models
	m.Reset()

	wHi := [2]cdf.Weights{cdf.NewWeights(3), cdf.NewWeights(3)}
	wLo := [2]cdf.Weights{cdf.NewWeights(3), cdf.NewWeights(3)}
	wTok := cdf.NewWeights(2)

	segCap := min(256*1024, max(4096, n*2+256))
	ws.col.States = numStates
	ws.col.Reset()
	ws.col.EnsureCap(segCap)
	worst := cdf.WorstBytes(segCap, numStates)
	if len(ws.raw) < worst {
		ws.raw = make([]byte, worst)
	}

	needOutCap := min(n/3+1024, 2<<20)
	if cap(ws.out) < needOutCap {
		ws.out = make([]byte, 1, needOutCap)
	} else {
		ws.out = ws.out[:1]
	}
	out := ws.out
	out[0] = byte(stride)

	rep := [4]int{1, 4, 8, 16}
	var lastKind, lastLitClass, lastLenClass uint32
	var litCount uint32

	pos := 0
	seqIdx := 0

	segOverflow := false
	flushSeg := func(nSeqs uint32, tailLits uint32) {
		seg := ws.col.Flush(ws.raw)
		sz := len(seg)
		if sz >= 1<<24 {
			segOverflow = true
			return
		}
		var hdr [11]byte
		hdr[0] = byte(sz)
		hdr[1] = byte(sz >> 8)
		hdr[2] = byte(sz >> 16)
		binary.LittleEndian.PutUint32(hdr[3:7], nSeqs)
		binary.LittleEndian.PutUint32(hdr[7:11], tailLits)
		out = append(out, hdr[:]...)
		out = append(out, seg...)
	}

	codeLiteralRun := func(startPos, count int) {
		if count <= 0 {
			return
		}
		r0 := rep[0]
		if !cross && startPos > 0 && startPos >= stride && startPos >= r0 && startPos+count <= len(block) {
			blkBase := unsafe.Pointer(unsafe.SliceData(block))
			evPos := ws.col.Pos
			_ = ws.col.Events[evPos+count*2-1]
			evBase := unsafe.Pointer(unsafe.SliceData(ws.col.Events))
			for i := range count {
				at := startPos + i
				actual := *(*byte)(unsafe.Add(blkBase, uintptr(at)))
				b := uint32(actual)
				before := uint32(*(*byte)(unsafe.Add(blkBase, uintptr(at-1))))
				above := uint32(*(*byte)(unsafe.Add(blkBase, uintptr(at-stride))))
				expected := uint32(*(*byte)(unsafe.Add(blkBase, uintptr(at-r0))))

				al := uint32(at & 3)
				pl := uint32(min(i, 3))
				first := uint32(0)
				if i == 0 {
					first = 1
				}
				hi, lo := b>>4, b&15

				mExpH := &m.expHigh[(pl<<4)|(expected>>4)]
				mBefH := &m.befHigh[(al<<8)|before]
				mAbvH := &m.abvHigh[(al<<4)|(above>>4)]
				stH, frH := cdf.Mix3Interval(mExpH, mBefH, mAbvH, &wHi[first], hi)

				fits := uint32(0)
				expCtx := hi
				if (expected >> 4) == hi {
					fits = 1
					expCtx = 32 | (expected & 15)
				}
				abvCtx := hi
				if (above >> 4) == hi {
					abvCtx = 16 | (above & 15)
				}
				mExpL := &m.expLow[(first<<6)|expCtx]
				mBefL := &m.befLow[(hi<<4)|(before>>4)]
				mAbvL := &m.abvLow[(al<<5)|abvCtx]
				stL, frL := cdf.Mix3Interval(mExpL, mBefL, mAbvL, &wLo[fits], lo)

				*(*cdf.Coded)(unsafe.Add(evBase, uintptr(evPos)<<2)) = cdf.NewCoded(stH, frH, stateHigh)
				*(*cdf.Coded)(unsafe.Add(evBase, uintptr(evPos+1)<<2)) = cdf.NewCoded(stL, frL, stateLow)
				evPos += 2

				litCount++
				if (litCount & (weightEvery - 1)) == 0 {
					wHi[first].Learn3(mExpH, mBefH, mAbvH, hi, 4)
					wLo[fits].Learn3(mExpL, mBefL, mAbvL, lo, 4)
				}
				cdf.AdaptWarm3(mExpH, mBefH, mAbvH, hi, 5)
				cdf.AdaptWarm3(mExpL, mBefL, mAbvL, lo, 5)
			}
			ws.col.Pos = evPos
			return
		}
		for i := range count {
			at := startPos + i
			actual := block[at]
			b := uint32(actual)
			var before, above, expected uint32
			if at > 0 {
				before = uint32(ctx[at-1])
			}
			if at >= stride {
				above = uint32(ctx[at-stride])
			}
			if at >= r0 {
				expected = uint32(ctx[at-r0])
			}
			if cross {
				ctx[at] = actual
			}

			al := uint32(at & 3)
			pl := uint32(min(i, 3))
			first := uint32(0)
			if i == 0 {
				first = 1
			}
			hi, lo := b>>4, b&15

			mExpH := &m.expHigh[(pl<<4)|(expected>>4)]
			mBefH := &m.befHigh[(al<<8)|before]
			mAbvH := &m.abvHigh[(al<<4)|(above>>4)]
			stH, frH := cdf.Mix3Interval(mExpH, mBefH, mAbvH, &wHi[first], hi)
			ws.col.Put(stH, frH, stateHigh)

			fits := uint32(0)
			expCtx := hi
			if (expected >> 4) == hi {
				fits = 1
				expCtx = 32 | (expected & 15)
			}
			abvCtx := hi
			if (above >> 4) == hi {
				abvCtx = 16 | (above & 15)
			}
			mExpL := &m.expLow[(first<<6)|expCtx]
			mBefL := &m.befLow[(hi<<4)|(before>>4)]
			mAbvL := &m.abvLow[(al<<5)|abvCtx]
			stL, frL := cdf.Mix3Interval(mExpL, mBefL, mAbvL, &wLo[fits], lo)
			ws.col.Put(stL, frL, stateLow)

			litCount++
			if (litCount & (weightEvery - 1)) == 0 {
				wHi[first].Learn3(mExpH, mBefH, mAbvH, hi, 4)
				wLo[fits].Learn3(mExpL, mBefL, mAbvL, lo, 4)
			}
			cdf.AdaptWarm3(mExpH, mBefH, mAbvH, hi, 5)
			cdf.AdaptWarm3(mExpL, mBefL, mAbvL, lo, 5)
		}
	}

	hasBlockTaint := false
	var segSeqs uint32
	const flushCap = 256 * 1024
	const maxLitChunk = 65536
	for seqIdx < len(seqs) {
		s := seqs[seqIdx]
		for s.litLen > maxLitChunk {
			if ws.col.Len() > 0 || segSeqs > 0 {
				flushSeg(segSeqs, 0)
				segSeqs = 0
				if segOverflow {
					return nil
				}
			}
			needChunk := maxLitChunk*2 + 32
			if needChunk > len(ws.col.Events) {
				ws.col.EnsureCap(needChunk)
				w := cdf.WorstBytes(needChunk, numStates)
				if len(ws.raw) < w {
					ws.raw = make([]byte, w)
				}
			}
			codeLiteralRun(pos, maxLitChunk)
			pos += maxLitChunk
			s.litLen -= maxLitChunk
			flushSeg(0, maxLitChunk)
			if segOverflow {
				return nil
			}
		}
		needEv := int(s.litLen)*2 + 32
		if ws.col.Len() > 0 && ws.col.Len()+needEv > flushCap-64 {
			flushSeg(segSeqs, 0)
			segSeqs = 0
			if segOverflow {
				return nil
			}
		}
		if ws.col.Len()+needEv > len(ws.col.Events)-32 {
			newCap := ws.col.Len() + needEv + 4096
			ws.col.EnsureCap(newCap)
			worst = cdf.WorstBytes(newCap, numStates)
			if len(ws.raw) < worst {
				ws.raw = make([]byte, worst)
			}
		}

		seqIdx++
		segSeqs++

		litHead := min(s.litLen, 3)
		var matGroup uint32
		switch s.kind {
		case 0:
			matGroup = 0
		case 1:
			matGroup = 1
		case 2:
			matGroup = 2
		default:
			matGroup = 3
		}
		tok := (litHead << 2) | matGroup
		al := uint32(pos & 3)
		tm1 := &m.tokModel[lastKind*4+al]
		tm2 := &m.tokModel2[lastLenClass*8+lastLitClass]
		stT, frT := cdf.Mix2Interval(tm1, tm2, &wTok, tok)
		ws.col.Put(stT, frT, stateTokA)
		if (segSeqs & 7) == 0 {
			wTok.Learn2(tm1, tm2, tok, 4)
		}
		cdf.AdaptWarm2(tm1, tm2, tok, 5)

		if s.litLen >= 3 {
			encodeExtraLen(&ws.col, &m.litExtra, &m.litLog, s.litLen-3, stateTokB)
		}

		codeLiteralRun(pos, int(s.litLen))
		pos += int(s.litLen)

		if matGroup == 3 {
			olderSym := s.kind - 3
			stO, frO := cdf.AloneInterval(&m.repOlder, olderSym)
			ws.col.Put(stO, frO, stateTokB)
			cdf.AdaptWarm(&m.repOlder, olderSym, 5)
		}

		matAlign := uint32(pos & 3)
		mm := &m.matLenMod[s.kind*4+matAlign]
		mlOff := s.matLen - minMatch
		if mlOff < 15 {
			stM, frM := cdf.AloneInterval(mm, mlOff)
			ws.col.Put(stM, frM, stateTokA)
			cdf.AdaptWarm(mm, mlOff, 5)
		} else {
			stM, frM := cdf.AloneInterval(mm, 15)
			ws.col.Put(stM, frM, stateTokA)
			cdf.AdaptWarm(mm, 15, 5)

			rem := mlOff - 15 + 1
			g := log2Floor(rem)
			gSym := min(g, 15)
			isRep := uint32(0)
			if s.kind > 0 {
				isRep = 1
			}
			stG, frG := cdf.AloneInterval(&m.matLog[isRep], gSym)
			ws.col.Put(stG, frG, stateTokB)
			cdf.AdaptWarm(&m.matLog[isRep], gSym, 5)
			if gSym == 15 {
				ws.col.Bits(g-15, 4, stateTokB)
			}
			rest := rem - (uint32(1) << g)
			if g > 12 {
				ws.col.Bits(rest>>12, g-12, stateTokB)
			}
			if g > 0 {
				low := min(g, 12)
				ws.col.Bits(rest&((uint32(1)<<low)-1), low, stateTokB)
			}
		}

		if s.kind == 0 {
			dm1 := s.dist - 1
			lenCl := min(s.matLen-minMatch, 3)
			low4 := dm1 & 15
			mLow := &m.distLow[lenCl*8+uint32(pos&7)]
			stDL, frDL := cdf.AloneInterval(mLow, low4)
			ws.col.Put(stDL, frDL, stateTokB)
			cdf.AdaptWarm(mLow, low4, 5)

			hiPart := dm1 >> 4
			var slot, extraBits uint32
			if hiPart < 4 {
				slot = hiPart
			} else {
				g := log2Floor(hiPart)
				slot = 2*g + ((hiPart >> (g - 1)) & 1)
				extraBits = g - 1
			}
			mSlot := &m.distSlot[lenCl*16]
			if slot < 15 {
				stS, frS := cdf.AloneInterval(mSlot, slot)
				ws.col.Put(stS, frS, stateTokA)
				cdf.AdaptWarm(mSlot, slot, 5)
			} else {
				stS, frS := cdf.AloneInterval(mSlot, 15)
				ws.col.Put(stS, frS, stateTokA)
				cdf.AdaptWarm(mSlot, 15, 5)
				hiSlot := slot - 15
				if hiSlot < 15 {
					stS2, frS2 := cdf.AloneInterval(&m.distSlot2[0], hiSlot)
					ws.col.Put(stS2, frS2, stateTokA)
					cdf.AdaptWarm(&m.distSlot2[0], hiSlot, 5)
				} else {
					stS2, frS2 := cdf.AloneInterval(&m.distSlot2[0], 15)
					ws.col.Put(stS2, frS2, stateTokA)
					cdf.AdaptWarm(&m.distSlot2[0], 15, 5)
					hi2 := hiSlot - 15
					if hi2 < 15 {
						stS3, frS3 := cdf.AloneInterval(&m.distSlot2[1], hi2)
						ws.col.Put(stS3, frS3, stateTokA)
						cdf.AdaptWarm(&m.distSlot2[1], hi2, 5)
					} else {
						stS3, frS3 := cdf.AloneInterval(&m.distSlot2[1], 15)
						ws.col.Put(stS3, frS3, stateTokA)
						cdf.AdaptWarm(&m.distSlot2[1], 15, 5)
						sub := min(hi2-15, 15)
						stS4, frS4 := cdf.AloneInterval(&m.distSlot2[2], sub)
						ws.col.Put(stS4, frS4, stateTokA)
						cdf.AdaptWarm(&m.distSlot2[2], sub, 5)
					}
				}
			}
			if extraBits > 0 {
				rem := hiPart & ((uint32(1) << extraBits) - 1)
				if extraBits > 24 {
					ws.col.Bits(rem>>24, extraBits-24, stateTokB)
				}
				if extraBits > 12 {
					midBits := min(extraBits-12, 12)
					ws.col.Bits((rem>>12)&((uint32(1)<<midBits)-1), midBits, stateTokB)
				}
				low := min(extraBits, 12)
				ws.col.Bits(rem&((uint32(1)<<low)-1), low, stateTokB)
			}
		}

		dist := int(s.dist)
		ml := int(s.matLen)
		if cross {
			if dist > pos {
				hasBlockTaint = true
				clear(ctx[pos : pos+ml])
			} else if !hasBlockTaint {
				copy(ctx[pos:pos+ml], block[pos:pos+ml])
			} else {
				copyOverlapBytes(ctx, pos, dist, ml)
			}
		}

		a, b, c, d := rep[0], rep[1], rep[2], rep[3]
		switch s.kind {
		case 0:
			rep = [4]int{dist, a, b, c}
		case 1:
		case 2:
			rep = [4]int{b, a, c, d}
		case 3:
			rep = [4]int{c, a, b, d}
		case 4:
			rep = [4]int{d, a, b, c}
		}
		lastKind = s.kind
		lastLitClass = sizeClass(s.litLen)
		lastLenClass = sizeClass(s.matLen)
		pos += ml
	}

	tail := n - pos
	if tail > 0 || segSeqs > 0 {
		for {
			batch := min(tail, maxLitChunk)
			needEv := batch*2 + 16
			if segSeqs > 0 && ws.col.Len()+needEv > flushCap-64 {
				flushSeg(segSeqs, 0)
				segSeqs = 0
				if segOverflow {
					return nil
				}
			}
			if ws.col.Len()+needEv > len(ws.col.Events)-32 {
				newCap := ws.col.Len() + needEv + 1024
				ws.col.EnsureCap(newCap)
				worst = cdf.WorstBytes(newCap, numStates)
				if len(ws.raw) < worst {
					ws.raw = make([]byte, worst)
				}
			}
			codeLiteralRun(pos, batch)
			pos += batch
			tail -= batch
			flushSeg(segSeqs, uint32(batch))
			segSeqs = 0
			if segOverflow {
				return nil
			}
			if tail == 0 {
				break
			}
		}
	}
	ws.out = out
	return out
}

func Decode(src []byte, outLen int, dst []byte, ws *Workspace) ([]byte, bool) {
	out, def, ok, _ := DecodeWindowBudget(src, 0, outLen, dst, ws, nil)
	if !ok || len(def) != 0 {
		return nil, false
	}
	return out, true
}

func DecodeWindow(src []byte, blockStart, outLen int, dst []byte, ws *Workspace) ([]byte, []DeferredCopy, bool) {
	out, def, ok, _ := DecodeWindowBudget(src, blockStart, outLen, dst, ws, nil)
	return out, def, ok
}

func DecodeWindowBudget(src []byte, blockStart, outLen int, dst []byte, ws *Workspace, defBudget *atomic.Int64) (out []byte, deferred []DeferredCopy, ok bool, limitExceeded bool) {
	if outLen == 0 {
		return dst[:0], nil, len(src) == 0, false
	}
	if len(src) < 12 {
		return nil, nil, false, false
	}
	if ws == nil {
		ws = AcquireWorkspace()
		defer ReleaseWorkspace(ws)
	}
	stride := int(src[0])
	if stride < 1 || stride > maxStride {
		return nil, nil, false, false
	}
	if cap(dst) < outLen {
		dst = make([]byte, outLen)
	} else {
		dst = dst[:outLen]
	}

	var tBits []uint64

	m := &ws.models
	m.Reset()

	wHi := [2]cdf.Weights{cdf.NewWeights(3), cdf.NewWeights(3)}
	wLo := [2]cdf.Weights{cdf.NewWeights(3), cdf.NewWeights(3)}
	wTok := cdf.NewWeights(2)

	rep := [4]int{1, 4, 8, 16}
	var lastKind, lastLitClass, lastLenClass uint32
	var litCount uint32

	inPos := 1
	inEnd := len(src)
	outPos := 0
	var rd cdf.RansReader

	decodeLiteralRun := func(startPos, count int) bool {
		if count == 0 {
			return true
		}
		endPos := startPos + count
		if endPos > outLen {
			return false
		}
		_ = dst[endPos-1]
		dstBase := unsafe.Pointer(unsafe.SliceData(dst))
		r0 := rep[0]
		fastBounds := startPos >= stride && startPos >= r0 && startPos > 0
		for i := range count {
			at := startPos + i
			var before, above, expected uint32
			if fastBounds {
				before = uint32(*(*byte)(unsafe.Add(dstBase, uintptr(at-1))))
				above = uint32(*(*byte)(unsafe.Add(dstBase, uintptr(at-stride))))
				expected = uint32(*(*byte)(unsafe.Add(dstBase, uintptr(at-r0))))
			} else {
				if at > 0 {
					before = uint32(dst[at-1])
				}
				if at >= stride {
					above = uint32(dst[at-stride])
				}
				if at >= r0 {
					expected = uint32(dst[at-r0])
				}
			}
			al := uint32(at & 3)
			pl := uint32(min(i, 3))
			first := uint32(0)
			if i == 0 {
				first = 1
			}

			mExpH := &m.expHigh[(pl<<4)|(expected>>4)]
			mBefH := &m.befHigh[(al<<8)|before]
			mAbvH := &m.abvHigh[(al<<4)|(above>>4)]
			expAlt := 32 | (expected & 15)
			abvAlt := 16 | (above & 15)

			litCount++
			if (litCount & (weightEvery - 1)) != 0 {
				hi := rd.DecodeMix3AdaptWarm3(stateHigh, mExpH, mBefH, mAbvH, &wHi[first], 5)
				expMatch := (expected >> 4) == hi
				fits := uint32(0)
				expCtx := hi
				if expMatch {
					fits = 1
					expCtx = expAlt
				}
				abvCtx := hi
				if (above >> 4) == hi {
					abvCtx = abvAlt
				}
				mExpL := &m.expLow[(first<<6)|expCtx]
				mBefL := &m.befLow[(hi<<4)|(before>>4)]
				mAbvL := &m.abvLow[(al<<5)|abvCtx]
				lo := rd.DecodeMix3AdaptWarm3(stateLow, mExpL, mBefL, mAbvL, &wLo[fits], 5)
				*(*byte)(unsafe.Add(dstBase, uintptr(at))) = byte((hi << 4) | lo)
			} else {
				hi := rd.DecodeMix3(stateHigh, mExpH, mBefH, mAbvH, &wHi[first])
				expMatch := (expected >> 4) == hi
				fits := uint32(0)
				expCtx := hi
				if expMatch {
					fits = 1
					expCtx = expAlt
				}
				abvCtx := hi
				if (above >> 4) == hi {
					abvCtx = abvAlt
				}
				mExpL := &m.expLow[(first<<6)|expCtx]
				mBefL := &m.befLow[(hi<<4)|(before>>4)]
				mAbvL := &m.abvLow[(al<<5)|abvCtx]
				lo := rd.DecodeMix3(stateLow, mExpL, mBefL, mAbvL, &wLo[fits])
				*(*byte)(unsafe.Add(dstBase, uintptr(at))) = byte((hi << 4) | lo)
				wHi[first].Learn3(mExpH, mBefH, mAbvH, hi, 4)
				wLo[fits].Learn3(mExpL, mBefL, mAbvL, lo, 4)
				cdf.AdaptWarm3(mExpH, mBefH, mAbvH, hi, 5)
				cdf.AdaptWarm3(mExpL, mBefL, mAbvL, lo, 5)
				if rd.Overrun() {
					return false
				}
			}
		}
		return !rd.Overrun()
	}

	hasBlockTaint := false
	for inPos < inEnd {
		if inEnd-inPos < 11 {
			return nil, nil, false, false
		}
		segSize := int(src[inPos]) | int(src[inPos+1])<<8 | int(src[inPos+2])<<16
		nSeqs := binary.LittleEndian.Uint32(src[inPos+3 : inPos+7])
		tailLits := binary.LittleEndian.Uint32(src[inPos+7 : inPos+11])
		inPos += 11
		if inEnd-inPos < segSize {
			return nil, nil, false, false
		}
		if uint64(nSeqs)*uint64(minMatch)+uint64(tailLits) > uint64(outLen-outPos) {
			return nil, nil, false, false
		}
		segBuf := src[inPos:]
		if inEnd-inPos < segSize+cdf.Slack {
			needPad := segSize + cdf.Slack
			if cap(ws.pad) < needPad {
				ws.pad = make([]byte, needPad)
			} else {
				ws.pad = ws.pad[:needPad]
			}
			copy(ws.pad, src[inPos:inPos+segSize])
			clear(ws.pad[segSize:])
			segBuf = ws.pad
		}
		if !rd.Init(segBuf, segSize, numStates) {
			return nil, nil, false, false
		}
		inPos += segSize

		for seqNum := uint32(1); seqNum <= nSeqs; seqNum++ {
			al := uint32(outPos & 3)
			tm1 := &m.tokModel[lastKind*4+al]
			tm2 := &m.tokModel2[lastLenClass*8+lastLitClass]
			var tok uint32
			if (seqNum & 7) != 0 {
				tok = rd.DecodeMix2AdaptWarm2(stateTokA, tm1, tm2, &wTok, 5)
			} else {
				tok = rd.DecodeMix2(stateTokA, tm1, tm2, &wTok)
				wTok.Learn2(tm1, tm2, tok, 4)
				cdf.AdaptWarm2(tm1, tm2, tok, 5)
			}

			litLen := tok >> 2
			matGroup := tok & 3
			if litLen == 3 {
				sym := rd.DecodeAloneAdaptWarm(stateTokB, &m.litExtra[0], 5)
				if sym < 15 {
					litLen += sym
				} else {
					g := rd.DecodeAloneAdaptWarm(stateTokB, &m.litLog, 5)
					if g == 15 {
						g += rd.Bits(stateTokB, 4)
					}
					if g > 25 {
						return nil, nil, false, false
					}
					var rest uint32
					if g > 12 {
						rest = rd.Bits(stateTokB, g-12) << 12
					}
					if g > 0 {
						rest |= rd.Bits(stateTokB, min(g, 12))
					}
					litLen += 15 + ((uint32(1) << g) - 1) + rest
				}
			}
			if uint64(litLen) > uint64(outLen-outPos) {
				return nil, nil, false, false
			}
			if litLen > 0 {
				if !decodeLiteralRun(outPos, int(litLen)) {
					return nil, nil, false, false
				}
				outPos += int(litLen)
			}

			kind := matGroup
			if matGroup == 3 {
				olderSym := rd.DecodeAloneAdaptWarm(stateTokB, &m.repOlder, 5)
				if olderSym > 1 {
					return nil, nil, false, false
				}
				kind = 3 + olderSym
			}

			matAlign := uint32(outPos & 3)
			mm := &m.matLenMod[kind*4+matAlign]
			mlSym := rd.DecodeAloneAdaptWarm(stateTokA, mm, 5)

			matLen := minMatch + mlSym
			if mlSym == 15 {
				isRep := uint32(0)
				if kind > 0 {
					isRep = 1
				}
				g := rd.DecodeAloneAdaptWarm(stateTokB, &m.matLog[isRep], 5)
				if g == 15 {
					g += rd.Bits(stateTokB, 4)
				}
				if g > 25 {
					return nil, nil, false, false
				}
				var rest uint32
				if g > 12 {
					rest = rd.Bits(stateTokB, g-12) << 12
				}
				if g > 0 {
					rest |= rd.Bits(stateTokB, min(g, 12))
				}
				matLen = minMatch + 15 + ((uint32(1) << g) - 1) + rest
			}

			absPos := blockStart + outPos
			var dist int
			if kind == 0 {
				lenCl := min(matLen-minMatch, 3)
				mLow := &m.distLow[lenCl*8+uint32(outPos&7)]
				low4 := rd.DecodeAloneAdaptWarm(stateTokB, mLow, 5)

				mSlot := &m.distSlot[lenCl*16]
				slot := rd.DecodeAloneAdaptWarm(stateTokA, mSlot, 5)
				if slot == 15 {
					s2 := rd.DecodeAloneAdaptWarm(stateTokA, &m.distSlot2[0], 5)
					if s2 < 15 {
						slot = 15 + s2
					} else {
						s3 := rd.DecodeAloneAdaptWarm(stateTokA, &m.distSlot2[1], 5)
						if s3 < 15 {
							slot = 30 + s3
						} else {
							s4 := rd.DecodeAloneAdaptWarm(stateTokA, &m.distSlot2[2], 5)
							slot = 45 + s4
						}
					}
				}
				var hiPart uint32
				if slot < 4 {
					hiPart = slot
				} else {
					extraBits := (slot >> 1) - 1
					if extraBits > 26 {
						return nil, nil, false, false
					}
					var rem uint32
					if extraBits > 24 {
						rem = rd.Bits(stateTokB, extraBits-24) << 24
					}
					if extraBits > 12 {
						midBits := min(extraBits-12, 12)
						rem |= rd.Bits(stateTokB, midBits) << 12
					}
					low := min(extraBits, 12)
					rem |= rd.Bits(stateTokB, low)
					hiPart = ((2 | (slot & 1)) << extraBits) | rem
				}
				dist64 := ((uint64(hiPart) << 4) | uint64(low4)) + 1
				if dist64 == 0 || dist64 > uint64(absPos) {
					return nil, nil, false, false
				}
				dist = int(dist64)
			} else {
				dist = rep[kind-1]
			}

			if dist <= 0 || dist > absPos || uint64(matLen) > uint64(outLen-outPos) || rd.Overrun() {
				return nil, nil, false, false
			}

			ml := int(matLen)
			if dist > outPos {
				if !hasBlockTaint {
					hasBlockTaint = true
					nw := taintWordsFor(outLen)
					if cap(ws.taintBits) < nw {
						ws.taintBits = make([]uint64, nw)
					} else {
						ws.taintBits = ws.taintBits[:nw]
						clear(ws.taintBits)
					}
					tBits = ws.taintBits
				}
				clear(dst[outPos : outPos+ml])
				setTaintBits(tBits, outPos, ml)
				var okB bool
				deferred, okB = appendDeferred(deferred, uint32(absPos), uint32(absPos-dist), uint32(ml), defBudget)
				if !okB {
					return nil, nil, false, true
				}
			} else if !hasBlockTaint {
				copyMatchFast(dst, outPos, dist, ml, outLen)
			} else {
				from := outPos - dist
				copyMatchFast(dst, outPos, dist, ml, outLen)
				checkLen := min(dist, ml)
				if hasTaintBits(tBits, from, checkLen) {
					copyOverlapTaintBits(tBits, outPos, dist, ml)
					var okB bool
					deferred, okB = appendDeferred(deferred, uint32(absPos), uint32(absPos-dist), uint32(ml), defBudget)
					if !okB {
						return nil, nil, false, true
					}
				}
			}

			a, b, c, d := rep[0], rep[1], rep[2], rep[3]
			switch kind {
			case 0:
				rep = [4]int{dist, a, b, c}
			case 1:
			case 2:
				rep = [4]int{b, a, c, d}
			case 3:
				rep = [4]int{c, a, b, d}
			case 4:
				rep = [4]int{d, a, b, c}
			}
			lastKind = kind
			lastLitClass = sizeClass(litLen)
			lastLenClass = sizeClass(matLen)
			outPos += ml
		}

		if uint64(tailLits) > uint64(outLen-outPos) {
			return nil, nil, false, false
		}
		if tailLits > 0 {
			if !decodeLiteralRun(outPos, int(tailLits)) {
				return nil, nil, false, false
			}
			outPos += int(tailLits)
		}

		if !rd.FinishedCleanly() {
			return nil, nil, false, false
		}
	}

	if outPos != outLen {
		return nil, nil, false, false
	}
	return dst, deferred, true, false
}
