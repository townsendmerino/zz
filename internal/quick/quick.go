// Package quick implements the high-speed LevelFast (-1) compression codec:
// a step-skipping, repeat-offset LZ77 parser paired with 4-way interleaved
// 11-bit canonical table-Huffman coding over columnar token/literal/distance streams.
package quick

import (
	"cmp"
	"encoding/binary"
	"math/bits"
	"slices"
	"sync"
)

const (
	MaxBlock    = 2 << 20  // 2 MiB max standalone quick block
	segmentSize = 256 << 10 // 256 KiB Huffman adaptation segment
	huffMaxBits = 11
	huffTabSize = 1 << huffMaxBits // 2048 entries (4 KiB L1-resident)
	huffTabMask = huffTabSize - 1
	minNewMatch = 4
	minRepMatch = 3
	distClasses = 84 // covers distances up to 4 MiB with 2-bit alignment preserved
	padSlack    = 16
)

type distInfo struct {
	base uint32
	bits uint8
}

var distTable = func() [256]distInfo {
	var t [256]distInfo
	for c := range distClasses {
		k := uint32(c)
		if k < 4 {
			t[c] = distInfo{base: k, bits: 0}
		} else {
			g := (k - 4) >> 2
			t[c] = distInfo{
				base: ((uint32(1) << g) << 2) | (k & 3),
				bits: uint8(g),
			}
		}
	}
	return t
}()

func distClassOf(dm1 uint32) (cls uint8, extraVal uint32, extraBits uint8) {
	hi := dm1 >> 2
	if hi == 0 {
		return uint8(dm1), 0, 0
	}
	g := uint32(31 - bits.LeadingZeros32(hi))
	cls = uint8(4 + (g << 2) + (dm1 & 3))
	extraVal = hi - (uint32(1) << g)
	extraBits = uint8(g)
	return cls, extraVal, extraBits
}

type Workspace struct {
	hashTab     [][2]uint32
	outBuf      []byte
	tokens      []byte
	litRests    []byte
	lenRests    []byte
	literals    []byte
	distCls     []byte
	extraBytes  []byte
	huffScratch []byte
	decPad      []byte
	decToks     []byte
	decLitR     []byte
	decLenR     []byte
	decLits     []byte
	decDCls     []byte
	decTab      [huffTabSize]uint16
}

var wsPool = sync.Pool{
	New: func() any { return &Workspace{} },
}

func AcquireWorkspace() *Workspace {
	return wsPool.Get().(*Workspace)
}

func ReleaseWorkspace(ws *Workspace) {
	if ws != nil {
		wsPool.Put(ws)
	}
}

func putUvar(dst []byte, v uint32) []byte {
	for v >= 0x80 {
		dst = append(dst, byte(v)|0x80)
		v >>= 7
	}
	return append(dst, byte(v))
}

func getUvar(src []byte, pos int) (uint32, int, bool) {
	var v uint32
	var shift uint
	for i := range 5 {
		if pos+i >= len(src) {
			return 0, pos, false
		}
		b := src[pos+i]
		v |= uint32(b&0x7F) << shift
		if b < 0x80 {
			return v, pos + i + 1, true
		}
		shift += 7
	}
	return 0, pos, false
}

func appendRest(dst []byte, rest uint32) []byte {
	for rest >= 255 {
		dst = append(dst, 255)
		rest -= 255
	}
	return append(dst, byte(rest))
}

func readRest(src []byte, pos int) (uint32, int, bool) {
	var sum uint32
	for pos < len(src) {
		b := src[pos]
		pos++
		sum += uint32(b)
		if b < 255 {
			return sum, pos, true
		}
		if sum > MaxBlock {
			return 0, pos, false
		}
	}
	return 0, pos, false
}

// buildLimitedLengths computes 1..11-bit Huffman code lengths satisfying sum(2^(11-L)) == 2048.
func buildLimitedLengths(hist *[256]uint32, lengths *[256]uint8) (activeCount int, totalBits uint64) {
	type symFreq struct {
		sym  uint16
		freq uint32
	}
	var syms [256]symFreq
	n := 0
	for s, f := range hist {
		if f > 0 {
			syms[n] = symFreq{sym: uint16(s), freq: f}
			n++
		}
	}
	clear(lengths[:])
	if n <= 1 {
		if n == 1 {
			lengths[syms[0].sym] = 1
		}
		return n, 0
	}

	// Sort ascending by freq for linear-time 2-queue Huffman tree construction
	active := syms[:n]
	slices.SortFunc(active, func(a, b symFreq) int {
		if c := cmp.Compare(a.freq, b.freq); c != 0 {
			return c
		}
		return cmp.Compare(a.sym, b.sym)
	})

	// Build parent pointers over 2*n - 1 nodes using two monotone queues (O(n))
	var parent [512]uint16
	var leafFreq [256]uint64
	for i, sf := range active {
		leafFreq[i] = uint64(sf.freq)
	}
	var intFreq [256]uint64
	leafIdx := 0
	intHead, intTail := 0, 0

	popMin := func() (node uint16, freq uint64) {
		takeLeaf := false
		if leafIdx < n {
			if intHead >= intTail || leafFreq[leafIdx] <= intFreq[intHead] {
				takeLeaf = true
			}
		}
		if takeLeaf {
			f := leafFreq[leafIdx]
			nd := uint16(leafIdx)
			leafIdx++
			return nd, f
		}
		f := intFreq[intHead]
		nd := uint16(n + intHead)
		intHead++
		return nd, f
	}

	for range n - 1 {
		a, fa := popMin()
		b, fb := popMin()
		pNode := uint16(n + intTail)
		intFreq[intTail] = fa + fb
		intTail++
		parent[a] = pNode
		parent[b] = pNode
	}

	root := uint16(n + intTail - 1)
	var depth [512]uint8
	maxD := uint8(0)
	// Process internal nodes top-down from root-1 down to 0
	for nd := int(root) - 1; nd >= n; nd-- {
		d := depth[parent[nd]] + 1
		depth[nd] = d
	}
	var rawLen [256]uint8
	for i := range n {
		d := depth[parent[i]] + 1
		rawLen[i] = d
		if d > maxD {
			maxD = d
		}
	}

	if maxD > huffMaxBits {
		// Clamp to huffMaxBits and rebalance Kraft sum == 2048
		kraft := 0
		for i := range n {
			if rawLen[i] > huffMaxBits {
				rawLen[i] = huffMaxBits
			}
			kraft += 1 << (huffMaxBits - rawLen[i])
		}
		// active is sorted ascending (0 = least frequent, n-1 = most frequent)
		// 1. Reduce excess Kraft weight by lengthening least-frequent symbols first
		for kraft > huffTabSize {
			changed := false
			for i := 0; i < n && kraft > huffTabSize; i++ {
				if rawLen[i] < huffMaxBits {
					rawLen[i]++
					kraft -= 1 << (huffMaxBits - rawLen[i])
					changed = true
				}
			}
			if !changed {
				break
			}
		}
		// 2. Fill remaining Kraft slack by shortening most-frequent symbols first
		for kraft < huffTabSize {
			for i := n - 1; i >= 0 && kraft < huffTabSize; i-- {
				if rawLen[i] > 1 {
					delta := 1 << (huffMaxBits - rawLen[i])
					if kraft+delta <= huffTabSize {
						rawLen[i]--
						kraft += delta
					}
				}
			}
		}
	}

	for i, sf := range active {
		l := rawLen[i]
		lengths[sf.sym] = l
		totalBits += uint64(sf.freq) * uint64(l)
	}
	return n, totalBits
}

func buildCanonicalCodes(lengths *[256]uint8, codes *[256]uint16) {
	var blCount [huffMaxBits + 1]int
	for _, l := range lengths {
		if l > 0 {
			blCount[l]++
		}
	}
	var nextCode [huffMaxBits + 1]int
	code := 0
	for b := 1; b <= huffMaxBits; b++ {
		code = (code + blCount[b-1]) << 1
		nextCode[b] = code
	}
	for sym, l := range lengths {
		if l > 0 {
			c := uint16(nextCode[l])
			nextCode[l]++
			codes[sym] = bits.Reverse16(c) >> (16 - l)
		}
	}
}

func buildDecodeTable(lengths *[256]uint8, tab *[huffTabSize]uint16) bool {
	var blCount [huffMaxBits + 1]int
	kraft := 0
	for _, l := range lengths {
		if l > huffMaxBits {
			return false
		}
		if l > 0 {
			blCount[l]++
			kraft += 1 << (huffMaxBits - l)
		}
	}
	if kraft != huffTabSize {
		return false
	}
	var nextCode [huffMaxBits + 1]int
	code := 0
	for b := 1; b <= huffMaxBits; b++ {
		code = (code + blCount[b-1]) << 1
		nextCode[b] = code
	}
	for sym, l := range lengths {
		if l > 0 {
			c := uint16(nextCode[l])
			nextCode[l]++
			rev := int(bits.Reverse16(c) >> (16 - l))
			entry := uint16(sym) | (uint16(l) << 8)
			step := 1 << l
			for idx := rev; idx < huffTabSize; idx += step {
				tab[idx] = entry
			}
		}
	}
	return true
}

func encodeBitSlice(dst []byte, src []byte, codes *[256]uint16, lengths *[256]uint8) []byte {
	var acc uint64
	var nbits uint
	for _, b := range src {
		acc |= uint64(codes[b]) << nbits
		nbits += uint(lengths[b])
		if nbits >= 32 {
			dst = append(dst, byte(acc), byte(acc>>8), byte(acc>>16), byte(acc>>24))
			acc >>= 32
			nbits -= 32
		}
	}
	for nbits > 0 {
		dst = append(dst, byte(acc))
		acc >>= 8
		if nbits >= 8 {
			nbits -= 8
		} else {
			nbits = 0
		}
	}
	return dst
}

// encodeHuffStream appends a compressed representation of src to dst:
//   tag = (len(src) << 2) | mode
//   mode 0: raw uncompressed bytes
//   mode 1: single RLE byte (1 byte follows when len(src) > 0)
//   mode 2: single-stream 11-bit canonical Huffman
//   mode 3: 4-way interleaved 11-bit canonical Huffman (for len(src) >= 256)
func encodeHuffStream(dst []byte, src []byte, scratch *[]byte) []byte {
	n := len(src)
	if n < 32 {
		dst = putUvar(dst, uint32(n<<2)|0)
		return append(dst, src...)
	}

	var h0, h1, h2, h3 [256]uint32
	i := 0
	for ; i+4 <= n; i += 4 {
		h0[src[i]]++
		h1[src[i+1]]++
		h2[src[i+2]]++
		h3[src[i+3]]++
	}
	for ; i < n; i++ {
		h0[src[i]]++
	}
	for k := range 256 {
		h0[k] += h1[k] + h2[k] + h3[k]
	}

	var lengths [256]uint8
	active, totalBits := buildLimitedLengths(&h0, &lengths)
	if active == 1 {
		dst = putUvar(dst, uint32(n<<2)|1)
		return append(dst, src[0])
	}

	hdrCost := 129
	if active < 64 {
		hdrCost = 1 + 2*active
	}
	estBytes := int((totalBits+7)>>3) + hdrCost + 8
	if estBytes >= n-(n>>6)-4 {
		dst = putUvar(dst, uint32(n<<2)|0)
		return append(dst, src...)
	}

	var codes [256]uint16
	buildCanonicalCodes(&lengths, &codes)

	mode := uint32(2)
	if n >= 256 {
		mode = 3
	}
	dst = putUvar(dst, uint32(n<<2)|mode)

	if active < 64 {
		dst = append(dst, byte(active))
		for sym, l := range lengths {
			if l > 0 {
				dst = append(dst, byte(sym), l)
			}
		}
	} else {
		dst = append(dst, 0)
		for k := 0; k < 256; k += 2 {
			dst = append(dst, lengths[k]|(lengths[k+1]<<4))
		}
	}

	sc := (*scratch)[:0]
	if mode == 2 {
		sc = encodeBitSlice(sc, src, &codes, &lengths)
		*scratch = sc
		dst = putUvar(dst, uint32(len(sc)))
		return append(dst, sc...)
	}

	q := n / 4
	sc = encodeBitSlice(sc, src[:q], &codes, &lengths)
	e0 := len(sc)
	sc = encodeBitSlice(sc, src[q:2*q], &codes, &lengths)
	e1 := len(sc)
	sc = encodeBitSlice(sc, src[2*q:3*q], &codes, &lengths)
	e2 := len(sc)
	sc = encodeBitSlice(sc, src[3*q:], &codes, &lengths)
	e3 := len(sc)
	*scratch = sc

	dst = putUvar(dst, uint32(e0))
	dst = putUvar(dst, uint32(e1-e0))
	dst = putUvar(dst, uint32(e2-e1))
	dst = putUvar(dst, uint32(e3-e2))
	return append(dst, sc...)
}

func decodeSingleBitSlice(padded []byte, start, compLen int, out []byte, tab *[huffTabSize]uint16) bool {
	p := start
	end := start + compLen
	var acc uint64
	var nbits uint
	n := len(out)
	i := 0
	// Fast interior path when >= 4 bytes remain in this substream
	for ; i+2 <= n && p+4 <= end; i += 2 {
		if nbits < 32 {
			acc |= uint64(binary.LittleEndian.Uint32(padded[p:])) << nbits
			p += 4
			nbits += 32
		}
		e0 := tab[acc&huffTabMask]
		out[i] = byte(e0)
		s0 := uint(e0 >> 8)
		acc >>= s0
		nbits -= s0

		e1 := tab[acc&huffTabMask]
		out[i+1] = byte(e1)
		s1 := uint(e1 >> 8)
		acc >>= s1
		nbits -= s1
	}
	// Exact bounded tail path (never reads past end, fixes C2!)
	for ; i < n; i++ {
		for p < end && nbits <= 56 {
			acc |= uint64(padded[p]) << nbits
			p++
			nbits += 8
		}
		e0 := tab[acc&huffTabMask]
		s0 := uint(e0 >> 8)
		if nbits < s0 {
			return false
		}
		out[i] = byte(e0)
		acc >>= s0
		nbits -= s0
	}
	consumedEnd := p - int(nbits>>3)
	return consumedEnd <= end && consumedEnd >= start
}

// decodeHuffStream decodes one stream written by encodeHuffStream from padded[pos:srcLen].
// len(padded) must be >= srcLen + padSlack.
func decodeHuffStream(padded []byte, pos, srcLen int, maxOut int, outBuf *[]byte, tab *[huffTabSize]uint16) ([]byte, int, bool) {
	tag, nextPos, ok := getUvar(padded[:srcLen], pos)
	if !ok {
		return nil, pos, false
	}
	pos = nextPos
	nU := uint64(tag >> 2)
	mode := tag & 3
	if maxOut < 0 || nU > uint64(maxOut) {
		return nil, pos, false
	}
	n := int(nU)
	if cap(*outBuf) < n+padSlack {
		*outBuf = make([]byte, n, n+padSlack)
	} else {
		*outBuf = (*outBuf)[:n]
	}
	out := *outBuf
	if n == 0 {
		return out, pos, mode == 0
	}

	switch mode {
	case 0:
		if srcLen-pos < n {
			return nil, pos, false
		}
		copy(out, padded[pos:pos+n])
		return out, pos + n, true

	case 1:
		if pos >= srcLen {
			return nil, pos, false
		}
		b := padded[pos]
		pos++
		for i := range out {
			out[i] = b
		}
		return out, pos, true

	case 2, 3:
		if pos >= srcLen {
			return nil, pos, false
		}
		hdrType := int(padded[pos])
		pos++
		var lengths [256]uint8
		if hdrType == 0 {
			if srcLen-pos < 128 {
				return nil, pos, false
			}
			for k := range 128 {
				v := padded[pos+k]
				lengths[2*k] = v & 0x0F
				lengths[2*k+1] = v >> 4
			}
			pos += 128
		} else if hdrType < 64 {
			if srcLen-pos < 2*hdrType {
				return nil, pos, false
			}
			for k := range hdrType {
				sym := padded[pos+2*k]
				l := padded[pos+2*k+1]
				if lengths[sym] != 0 || l == 0 {
					return nil, pos, false
				}
				lengths[sym] = l
			}
			pos += 2 * hdrType
		} else {
			return nil, pos, false
		}

		if !buildDecodeTable(&lengths, tab) {
			return nil, pos, false
		}

		if mode == 2 {
			cLenU, np, ok := getUvar(padded[:srcLen], pos)
			if !ok || uint64(cLenU) > uint64(srcLen-np) {
				return nil, pos, false
			}
			cLen := int(cLenU)
			pos = np
			if !decodeSingleBitSlice(padded, pos, cLen, out, tab) {
				return nil, pos, false
			}
			return out, pos + cLen, true
		}

		// mode 3: 4-way interleaved 2-symbols-per-refill hot loop (8 Huffman symbols per iteration!)
		if n < 256 {
			return nil, pos, false
		}
		l0U, p, ok0 := getUvar(padded[:srcLen], pos)
		l1U, p, ok1 := getUvar(padded[:srcLen], p)
		l2U, p, ok2 := getUvar(padded[:srcLen], p)
		l3U, p, ok3 := getUvar(padded[:srcLen], p)
		if !ok0 || !ok1 || !ok2 || !ok3 {
			return nil, pos, false
		}
		rem := uint64(srcLen - p)
		if uint64(l0U)+uint64(l1U)+uint64(l2U)+uint64(l3U) > rem {
			return nil, pos, false
		}
		l0, l1, l2, l3 := int(l0U), int(l1U), int(l2U), int(l3U)
		s0Start := p
		s1Start := s0Start + l0
		s2Start := s1Start + l1
		s3Start := s2Start + l2
		nextAfter := s3Start + l3

		q := n / 4
		out0 := out[:q]
		out1 := out[q : 2*q]
		out2 := out[2*q : 3*q]
		out3 := out[3*q:]

		p0, p1, p2, p3 := s0Start, s1Start, s2Start, s3Start
		var a0, a1, a2, a3 uint64
		var b0, b1, b2, b3 uint

		i := 0
		// Fast 4-way unrolled interior loop only while >= 4 bytes remain in EVERY substream (fixes C2!)
		for ; i+2 <= q && p0+4 <= s1Start && p1+4 <= s2Start && p2+4 <= s3Start && p3+4 <= nextAfter; i += 2 {
			if b0 < 32 {
				a0 |= uint64(binary.LittleEndian.Uint32(padded[p0:])) << b0
				p0 += 4
				b0 += 32
			}
			if b1 < 32 {
				a1 |= uint64(binary.LittleEndian.Uint32(padded[p1:])) << b1
				p1 += 4
				b1 += 32
			}
			if b2 < 32 {
				a2 |= uint64(binary.LittleEndian.Uint32(padded[p2:])) << b2
				p2 += 4
				b2 += 32
			}
			if b3 < 32 {
				a3 |= uint64(binary.LittleEndian.Uint32(padded[p3:])) << b3
				p3 += 4
				b3 += 32
			}

			e0a := tab[a0&huffTabMask]
			out0[i] = byte(e0a)
			sh0a := uint(e0a >> 8)
			a0 >>= sh0a
			b0 -= sh0a
			e0b := tab[a0&huffTabMask]
			out0[i+1] = byte(e0b)
			sh0b := uint(e0b >> 8)
			a0 >>= sh0b
			b0 -= sh0b

			e1a := tab[a1&huffTabMask]
			out1[i] = byte(e1a)
			sh1a := uint(e1a >> 8)
			a1 >>= sh1a
			b1 -= sh1a
			e1b := tab[a1&huffTabMask]
			out1[i+1] = byte(e1b)
			sh1b := uint(e1b >> 8)
			a1 >>= sh1b
			b1 -= sh1b

			e2a := tab[a2&huffTabMask]
			out2[i] = byte(e2a)
			sh2a := uint(e2a >> 8)
			a2 >>= sh2a
			b2 -= sh2a
			e2b := tab[a2&huffTabMask]
			out2[i+1] = byte(e2b)
			sh2b := uint(e2b >> 8)
			a2 >>= sh2b
			b2 -= sh2b

			e3a := tab[a3&huffTabMask]
			out3[i] = byte(e3a)
			sh3a := uint(e3a >> 8)
			a3 >>= sh3a
			b3 -= sh3a
			e3b := tab[a3&huffTabMask]
			out3[i+1] = byte(e3b)
			sh3b := uint(e3b >> 8)
			a3 >>= sh3b
			b3 -= sh3b
		}

		// Exact bounded tail decode for each of the 4 substreams
		finishSub := func(curP, endP int, acc uint64, nb uint, dstSub []byte, fromIdx int) bool {
			for k := fromIdx; k < len(dstSub); k++ {
				for curP < endP && nb <= 56 {
					acc |= uint64(padded[curP]) << nb
					curP++
					nb += 8
				}
				e := tab[acc&huffTabMask]
				sh := uint(e >> 8)
				if nb < sh {
					return false
				}
				dstSub[k] = byte(e)
				acc >>= sh
				nb -= sh
			}
			cEnd := curP - int(nb>>3)
			return cEnd <= endP
		}
		if !finishSub(p0, s1Start, a0, b0, out0, i) ||
			!finishSub(p1, s2Start, a1, b1, out1, i) ||
			!finishSub(p2, s3Start, a2, b2, out2, i) ||
			!finishSub(p3, nextAfter, a3, b3, out3, i) {
			return nil, pos, false
		}
		return out, nextAfter, true
	}
	return nil, pos, false
}

func hash4(u uint32, shift uint) uint32 {
	return (u * 0x9E3779B1) >> shift
}

// Encode compresses src (len <= MaxBlock) into a newly allocated standalone slice, returning nil if incompressible.
func Encode(src []byte, ws *Workspace) []byte {
	res := EncodeScratch(src, ws)
	if len(res) == 0 {
		return nil
	}
	return append([]byte(nil), res...)
}

// EncodeScratch compresses src into ws.outBuf (valid until ws is next used), returning nil if incompressible.
func EncodeScratch(src []byte, ws *Workspace) []byte {
	n := len(src)
	if n < 32 || n > MaxBlock {
		return nil
	}
	if ws == nil {
		ws = AcquireWorkspace()
		defer ReleaseWorkspace(ws)
	}

	// Dynamic 2-way L1/L2-friendly hash table (up to 32K x 2 entries = 256 KiB L2-resident on 1-2 MiB blocks)
	tBits := min(15, max(9, bits.Len(uint(n))-2))
	tSize := 1 << tBits
	if cap(ws.hashTab) < tSize {
		ws.hashTab = make([][2]uint32, tSize)
	} else {
		ws.hashTab = ws.hashTab[:tSize]
		clear(ws.hashTab)
	}
	table := ws.hashTab
	hashShift := uint(32 - tBits)

	if cap(ws.outBuf) < n/2+64 {
		ws.outBuf = make([]byte, 0, n/2+64)
	}
	out := ws.outBuf[:0]
	rep := [3]int{1, 4, 8}

	for segStart := 0; segStart < n; segStart += segmentSize {
		segEnd := min(n, segStart+segmentSize)
		tokens := ws.tokens[:0]
		litRests := ws.litRests[:0]
		lenRests := ws.lenRests[:0]
		literals := ws.literals[:0]
		distCls := ws.distCls[:0]
		extraBytes := ws.extraBytes[:0]
		var extraAcc uint64
		var extraBits uint

		nextEmit := segStart
		s := max(segStart, 1)
		sLimit := segEnd - 12

		if s <= sLimit {
			for s <= sLimit {
				cv := binary.LittleEndian.Uint64(src[s:])

				// 1. Fast check 3-byte repeat offset rep[0] at s+1 (minRepMatch == 3!)
				if s+1 >= rep[0] && (uint32(cv>>8)&0xFFFFFF) == (binary.LittleEndian.Uint32(src[s+1-rep[0]:])&0xFFFFFF) {
					base := s + 1
					cand := base - rep[0]
					for base > nextEmit && cand > 0 && src[base-1] == src[cand-1] {
						base--
						cand--
					}
					ml := 3 + (s + 1 - base)
					maxL := segEnd - base
					for ml+8 <= maxL {
						diff := binary.LittleEndian.Uint64(src[base+ml:]) ^ binary.LittleEndian.Uint64(src[cand+ml:])
						if diff != 0 {
							ml += bits.TrailingZeros64(diff) >> 3
							goto emitRep0
						}
						ml += 8
					}
					for ml < maxL && src[base+ml] == src[cand+ml] {
						ml++
					}
				emitRep0:
					litLen := uint32(base - nextEmit)
					literals = append(literals, src[nextEmit:base]...)
					lh := min(litLen, 3)
					mh := min(uint32(ml-minRepMatch), 15)
					tokens = append(tokens, byte(lh|(1<<2)|(mh<<4)))
					if lh == 3 {
						litRests = appendRest(litRests, litLen-3)
					}
					if mh == 15 {
						lenRests = appendRest(lenRests, uint32(ml-minRepMatch)-15)
					}
					// Update 2-way bucket at match start and end-2 for continuity
					hb := hash4(binary.LittleEndian.Uint32(src[base:]), hashShift)
					table[hb] = [2]uint32{table[hb][1], uint32(base)}
					s = base + ml
					if s-2 > base && s-2 <= sLimit {
						he := hash4(binary.LittleEndian.Uint32(src[s-2:]), hashShift)
						table[he] = [2]uint32{table[he][1], uint32(s - 2)}
					}
					nextEmit = s
					continue
				}

				// 2. Multi-offset 2-way 4-byte hash lookup from single 64-bit load cv (zero extra cache misses!)
				u0 := uint32(cv)
				u1 := uint32(cv >> 8)
				h0 := hash4(u0, hashShift)
				h1 := hash4(u1, hashShift)
				b0 := table[h0]
				table[h0] = [2]uint32{b0[1], uint32(s)}
				b1 := table[h1]
				table[h1] = [2]uint32{b1[1], uint32(s + 1)}

				var matchBase, matchCand int
				matched := false

				pickBest := func(at int, u uint32, bk [2]uint32, nextByte byte) (int, bool) {
					cNear := int(bk[1])
					cFar := int(bk[0])
					okNear := cNear > 0 && at-cNear < (4<<20) && binary.LittleEndian.Uint32(src[cNear:]) == u
					okFar := cFar > 0 && cFar != cNear && at-cFar < (4<<20) && binary.LittleEndian.Uint32(src[cFar:]) == u
					if okNear {
						if okFar && src[cNear+4] != nextByte && src[cFar+4] == nextByte {
							return cFar, true
						}
						return cNear, true
					}
					if okFar {
						return cFar, true
					}
					return 0, false
				}

				cand0, m0 := pickBest(s, u0, b0, byte(cv>>32))
				cand1, m1 := pickBest(s+1, u1, b1, byte(cv>>40))
				if m0 {
					matchBase, matchCand, matched = s, cand0, true
					if m1 && src[cand0+4] != byte(cv>>32) && src[cand1+4] == byte(cv>>40) {
						matchBase, matchCand = s+1, cand1
					}
				} else if m1 {
					matchBase, matchCand, matched = s+1, cand1, true
				}

				if !matched {
					// Step 2 bytes normally, accelerating cleanly through incompressible runs!
					s += 2 + ((s - nextEmit) >> 6)
					continue
				}

				dist := matchBase - matchCand
				// Backward extend up to nextEmit!
				for matchBase > nextEmit && matchCand > 0 && src[matchBase-1] == src[matchCand-1] {
					matchBase--
					matchCand--
				}

				// Forward extend 8 bytes at a time via XOR + TrailingZeros64!
				ml := 4
				maxL := segEnd - matchBase
				for ml+8 <= maxL {
					diff := binary.LittleEndian.Uint64(src[matchBase+ml:]) ^ binary.LittleEndian.Uint64(src[matchCand+ml:])
					if diff != 0 {
						ml += bits.TrailingZeros64(diff) >> 3
						goto gotMatch
					}
					ml += 8
				}
				for ml < maxL && src[matchBase+ml] == src[matchCand+ml] {
					ml++
				}

			gotMatch:
				// Skip noisy 4-byte matches > 24 KiB away that cost more bits than 4 literals
				if ml == 4 && dist > 24576 {
					s += 2
					continue
				}

				var kind uint32
				var minM int
				switch dist {
				case rep[0]:
					kind, minM = 1, minRepMatch
				case rep[1]:
					kind, minM = 2, minRepMatch
					rep[0], rep[1] = rep[1], rep[0]
				case rep[2]:
					kind, minM = 3, minRepMatch
					rep[0], rep[1], rep[2] = rep[2], rep[0], rep[1]
				default:
					kind, minM = 0, minNewMatch
					rep[0], rep[1], rep[2] = dist, rep[0], rep[1]
				}

				litLen := uint32(matchBase - nextEmit)
				literals = append(literals, src[nextEmit:matchBase]...)
				lh := min(litLen, 3)
				mh := min(uint32(ml-minM), 15)
				tokens = append(tokens, byte(lh|(kind<<2)|(mh<<4)))
				if lh == 3 {
					litRests = appendRest(litRests, litLen-3)
				}
				if mh == 15 {
					lenRests = appendRest(lenRests, uint32(ml-minM)-15)
				}
				if kind == 0 {
					cls, ebVal, ebCnt := distClassOf(uint32(dist - 1))
					distCls = append(distCls, cls)
					if ebCnt > 0 {
						extraAcc |= uint64(ebVal) << extraBits
						extraBits += uint(ebCnt)
						if extraBits >= 32 {
							extraBytes = append(extraBytes, byte(extraAcc), byte(extraAcc>>8), byte(extraAcc>>16), byte(extraAcc>>24))
							extraAcc >>= 32
							extraBits -= 32
						}
					}
				}

				s = matchBase + ml
				if s-2 > matchBase && s-2 <= sLimit {
					he := hash4(binary.LittleEndian.Uint32(src[s-2:]), hashShift)
					table[he] = [2]uint32{table[he][1], uint32(s - 2)}
				}
				nextEmit = s
			}
		}

		if nextEmit < segEnd {
			literals = append(literals, src[nextEmit:segEnd]...)
		}
		for extraBits > 0 {
			extraBytes = append(extraBytes, byte(extraAcc))
			extraAcc >>= 8
			if extraBits >= 8 {
				extraBits -= 8
			} else {
				extraBits = 0
			}
		}

		ws.tokens = tokens
		ws.litRests = litRests
		ws.lenRests = lenRests
		ws.literals = literals
		ws.distCls = distCls
		ws.extraBytes = extraBytes

		out = encodeHuffStream(out, tokens, &ws.huffScratch)
		out = encodeHuffStream(out, litRests, &ws.huffScratch)
		out = encodeHuffStream(out, lenRests, &ws.huffScratch)
		out = encodeHuffStream(out, literals, &ws.huffScratch)
		out = encodeHuffStream(out, distCls, &ws.huffScratch)
		out = putUvar(out, uint32(len(extraBytes)))
		out = append(out, extraBytes...)

		if len(out) >= n {
			return nil
		}
	}

	if len(out) >= n {
		return nil
	}
	ws.outBuf = out
	return out
}

// Decode decompresses a standalone quick block into dst[:outLen].
func Decode(src []byte, outLen int, dst []byte, ws *Workspace) ([]byte, bool) {
	if outLen == 0 {
		return dst[:0], len(src) == 0
	}
	if outLen < 0 || outLen > MaxBlock || len(src) == 0 {
		return nil, false
	}
	if ws == nil {
		ws = AcquireWorkspace()
		defer ReleaseWorkspace(ws)
	}
	if cap(dst) < outLen {
		dst = make([]byte, outLen)
	} else {
		dst = dst[:outLen]
	}

	srcLen := len(src)
	if cap(ws.decPad) < srcLen+padSlack {
		ws.decPad = make([]byte, srcLen+padSlack)
	} else {
		ws.decPad = ws.decPad[:srcLen+padSlack]
	}
	padded := ws.decPad
	copy(padded, src)
	clear(padded[srcLen:])

	inPos := 0
	outPos := 0
	rep := [3]int{1, 4, 8}

	for outPos < outLen {
		segEnd := min(outLen, outPos+segmentSize)
		segLen := segEnd - outPos

		toks, p1, ok1 := decodeHuffStream(padded, inPos, srcLen, segLen/2+1, &ws.decToks, &ws.decTab)
		if !ok1 {
			return nil, false
		}
		litR, p2, ok2 := decodeHuffStream(padded, p1, srcLen, segLen+16, &ws.decLitR, &ws.decTab)
		if !ok2 {
			return nil, false
		}
		lenR, p3, ok3 := decodeHuffStream(padded, p2, srcLen, segLen+16, &ws.decLenR, &ws.decTab)
		if !ok3 {
			return nil, false
		}
		lits, p4, ok4 := decodeHuffStream(padded, p3, srcLen, segLen, &ws.decLits, &ws.decTab)
		if !ok4 {
			return nil, false
		}
		dCls, p5, ok5 := decodeHuffStream(padded, p4, srcLen, len(toks), &ws.decDCls, &ws.decTab)
		if !ok5 {
			return nil, false
		}
		extraLenU, p6, ok6 := getUvar(padded[:srcLen], p5)
		if !ok6 || uint64(extraLenU) > uint64(srcLen-p6) {
			return nil, false
		}
		extraLen := int(extraLenU)
		extraStart := p6
		inPos = extraStart + extraLen

		litPos := 0
		litRPos := 0
		lenRPos := 0
		dClsPos := 0
		extraBitPos := 0
		maxExtraBits := extraLen * 8

		for _, tk := range toks {
			litLen := int(tk & 3)
			kind := (tk >> 2) & 3
			matHead := int(tk >> 4)

			if litLen == 3 {
				rest, np, ok := readRest(litR, litRPos)
				if !ok {
					return nil, false
				}
				litRPos = np
				litLen += int(rest)
			}
			minM := minRepMatch
			if kind == 0 {
				minM = minNewMatch
			}
			matLen := minM + matHead
			if matHead == 15 {
				rest, np, ok := readRest(lenR, lenRPos)
				if !ok {
					return nil, false
				}
				lenRPos = np
				matLen += int(rest)
			}

			var dist int
			switch kind {
			case 0:
				if dClsPos >= len(dCls) {
					return nil, false
				}
				cls := dCls[dClsPos]
				dClsPos++
				if int(cls) >= distClasses {
					return nil, false
				}
				info := distTable[cls]
				var ebVal uint32
				if info.bits > 0 {
					nb := int(info.bits)
					if extraBitPos+nb > maxExtraBits {
						return nil, false
					}
					byteOff := extraStart + (extraBitPos >> 3)
					bitOff := uint(extraBitPos & 7)
					ebVal = uint32(binary.LittleEndian.Uint64(padded[byteOff:])>>bitOff) & ((uint32(1) << uint(nb)) - 1)
					extraBitPos += nb
				}
				dist = int(info.base+(ebVal<<2)) + 1
				rep[0], rep[1], rep[2] = dist, rep[0], rep[1]
			case 1:
				dist = rep[0]
			case 2:
				dist = rep[1]
				rep[0], rep[1] = rep[1], rep[0]
			case 3:
				dist = rep[2]
				rep[0], rep[1], rep[2] = rep[2], rep[0], rep[1]
			}

			if litLen > len(lits)-litPos || litLen > segEnd-outPos {
				return nil, false
			}
			if litLen > 0 {
				copy(dst[outPos:outPos+litLen], lits[litPos:litPos+litLen])
				outPos += litLen
				litPos += litLen
			}

			if dist <= 0 || dist > outPos || matLen > segEnd-outPos {
				return nil, false
			}
			from := outPos - dist
			if dist >= matLen {
				copy(dst[outPos:outPos+matLen], dst[from:from+matLen])
			} else {
				// Geometric doubling non-overlapping SIMD copy (O(log(matLen/dist)) memcpys!)
				copied := copy(dst[outPos:outPos+matLen], dst[from:outPos])
				for copied < matLen {
					copied += copy(dst[outPos+copied:outPos+matLen], dst[outPos:outPos+copied])
				}
			}
			outPos += matLen
		}

		tailLits := len(lits) - litPos
		if tailLits != segEnd-outPos || litRPos != len(litR) || lenRPos != len(lenR) || dClsPos != len(dCls) {
			return nil, false
		}
		if (extraBitPos+7)>>3 != extraLen {
			return nil, false
		}
		if tailLits > 0 {
			copy(dst[outPos:outPos+tailLits], lits[litPos:])
			outPos += tailLits
		}
	}

	if inPos != srcLen || outPos != outLen {
		return nil, false
	}
	return dst, true
}
