// Package quick implements the LevelFast (-1) codec: a 2-way associative 4-byte hash
// LZ77 match finder with a 3-entry repeat-offset cache and 2-queue length-limited
// (11-bit) canonical table-Huffman coding over 4-way interleaved symbol streams.
package quick

import (
	"cmp"
	"encoding/binary"
	"math/bits"
	"slices"
	"sync"
	"unsafe"
)

const (
	MaxBlock    = 2 << 20
	segmentSize = 256 << 10
	huffMaxBits = 11
	huffTabSize = 1 << huffMaxBits
	huffTabMask = huffTabSize - 1
	minNewMatch = 4
	minRepMatch = 3
	distClasses = 84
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
	hashTab4    [][4]uint32
	hash8       [][2]uint32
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

func (ws *Workspace) Trim(maxBytes int) {
	if cap(ws.hashTab)*8 > maxBytes {
		ws.hashTab = nil
	}
	if cap(ws.hashTab4)*16 > maxBytes {
		ws.hashTab4 = nil
	}
	if cap(ws.hash8)*8 > maxBytes {
		ws.hash8 = nil
	}
	for _, sp := range []*[]byte{
		&ws.outBuf, &ws.tokens, &ws.litRests, &ws.lenRests,
		&ws.literals, &ws.distCls, &ws.extraBytes, &ws.huffScratch,
		&ws.decPad, &ws.decToks, &ws.decLitR, &ws.decLenR, &ws.decLits, &ws.decDCls,
	} {
		if cap(*sp) > maxBytes {
			*sp = nil
		}
	}
}

func ReleaseWorkspace(ws *Workspace) {
	if ws != nil {
		ws.Trim(8 << 20)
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

	active := syms[:n]
	slices.SortFunc(active, func(a, b symFreq) int {
		if c := cmp.Compare(a.freq, b.freq); c != 0 {
			return c
		}
		return cmp.Compare(a.sym, b.sym)
	})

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
		kraft := 0
		for i := range n {
			if rawLen[i] > huffMaxBits {
				rawLen[i] = huffMaxBits
			}
			kraft += 1 << (huffMaxBits - rawLen[i])
		}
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
	n := len(src)
	base := len(dst)
	need := base + (n*huffMaxBits+7)/8 + 8
	if cap(dst) < need {
		grown := make([]byte, need, max(need, cap(dst)*2))
		copy(grown, dst)
		dst = grown
	} else {
		dst = dst[:need]
	}
	out := dst[base:]
	pos := 0
	var acc uint64
	var nbits uint
	i := 0
	if n >= 2 {
		srcBase := unsafe.Pointer(unsafe.SliceData(src))
		outBase := unsafe.Pointer(unsafe.SliceData(out))
		for ; i+2 <= n; i += 2 {
			b0 := *(*byte)(unsafe.Add(srcBase, uintptr(i)))
			acc |= uint64(codes[b0]) << nbits
			nbits += uint(lengths[b0])
			b1 := *(*byte)(unsafe.Add(srcBase, uintptr(i+1)))
			acc |= uint64(codes[b1]) << nbits
			nbits += uint(lengths[b1])
			if nbits >= 32 {
				storeU32LE(outBase, uintptr(pos), uint32(acc))
				pos += 4
				acc >>= 32
				nbits -= 32
			}
		}
	}
	if i < n {
		b := src[i]
		acc |= uint64(codes[b]) << nbits
		nbits += uint(lengths[b])
	}
	for nbits >= 32 {
		binary.LittleEndian.PutUint32(out[pos:], uint32(acc))
		pos += 4
		acc >>= 32
		nbits -= 32
	}
	for nbits > 0 {
		out[pos] = byte(acc)
		pos++
		acc >>= 8
		if nbits >= 8 {
			nbits -= 8
		} else {
			nbits = 0
		}
	}
	return dst[:base+pos]
}

// encodeHuffStream appends a compressed representation of src to dst:
//
//	tag = (len(src) << 2) | mode
//	mode 0: raw uncompressed bytes
//	mode 1: single RLE byte (1 byte follows when len(src) > 0)
//	mode 2: single-stream 11-bit canonical Huffman
//	mode 3: 4-way interleaved 11-bit canonical Huffman (for len(src) >= 256)
func encodeHuffStream(dst []byte, src []byte, scratch *[]byte) []byte {
	n := len(src)
	if n < 32 {
		dst = putUvar(dst, uint32(n<<2)|0)
		return append(dst, src...)
	}

	var h0 [256]uint32
	srcBase := unsafe.Pointer(unsafe.SliceData(src))
	if n < 1024 {
		for i := range n {
			h0[*(*byte)(unsafe.Add(srcBase, uintptr(i)))]++
		}
	} else {
		var h1, h2, h3 [256]uint32
		i := 0
		for ; i+4 <= n; i += 4 {
			u := loadU32LE(srcBase, uintptr(i))
			h0[byte(u)]++
			h1[byte(u>>8)]++
			h2[byte(u>>16)]++
			h3[byte(u>>24)]++
		}
		for ; i < n; i++ {
			h0[*(*byte)(unsafe.Add(srcBase, uintptr(i)))]++
		}
		for k := range 256 {
			h0[k] += h1[k] + h2[k] + h3[k]
		}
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

func decodeSingleBitSlice(src []byte, start, compLen int, out []byte, tab *[huffTabSize]uint16) bool {
	p := start
	end := start + compLen
	sBuf := src[:end]
	var bitOff uint
	n := len(out)
	i := 0
	if n >= 4 && end > 0 {
		sBase := unsafe.Pointer(unsafe.SliceData(sBuf))
		outBase := unsafe.Pointer(unsafe.SliceData(out))
		for ; i+4 <= n && p+8 <= end; i += 4 {
			a := loadU64LE(sBase, uintptr(p)) >> (bitOff & 7)
			e0 := tab[a&huffTabMask]
			s0 := uint(e0 >> 8)
			a >>= s0
			e1 := tab[a&huffTabMask]
			s1 := uint(e1 >> 8)
			a >>= s1
			e2 := tab[a&huffTabMask]
			s2 := uint(e2 >> 8)
			a >>= s2
			e3 := tab[a&huffTabMask]
			s3 := uint(e3 >> 8)
			storeU32LE(outBase, uintptr(i), uint32(byte(e0))|uint32(byte(e1))<<8|uint32(byte(e2))<<16|uint32(byte(e3))<<24)
			c := (bitOff & 7) + s0 + s1 + s2 + s3
			p += int(c >> 3)
			bitOff = c
		}
	}
	var acc uint64
	var nbits uint
	if rem := bitOff & 7; rem != 0 {
		acc = uint64(sBuf[p]) >> rem
		nbits = 8 - rem
		p++
	}
	for ; i < n; i++ {
		for p < end && nbits <= 56 {
			acc |= uint64(sBuf[p]) << nbits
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

// decodeHuffStream decodes one stream written by encodeHuffStream from src[pos:srcLen].
func decodeHuffStream(src []byte, pos, srcLen int, maxOut int, outBuf *[]byte, tab *[huffTabSize]uint16) ([]byte, int, bool) {
	tag, nextPos, ok := getUvar(src[:srcLen], pos)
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
		copy(out, src[pos:pos+n])
		return out, pos + n, true

	case 1:
		if pos >= srcLen {
			return nil, pos, false
		}
		b := src[pos]
		pos++
		pat := uint64(b) * 0x0101010101010101
		k := 0
		for ; k+8 <= n; k += 8 {
			binary.LittleEndian.PutUint64(out[k:], pat)
		}
		for ; k < n; k++ {
			out[k] = b
		}
		return out, pos, true

	case 2, 3:
		if pos >= srcLen {
			return nil, pos, false
		}
		hdrType := int(src[pos])
		pos++
		var lengths [256]uint8
		if hdrType == 0 {
			if srcLen-pos < 128 {
				return nil, pos, false
			}
			for k := range 128 {
				v := src[pos+k]
				lengths[2*k] = v & 0x0F
				lengths[2*k+1] = v >> 4
			}
			pos += 128
		} else if hdrType < 64 {
			if srcLen-pos < 2*hdrType {
				return nil, pos, false
			}
			for k := range hdrType {
				sym := src[pos+2*k]
				l := src[pos+2*k+1]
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
			cLenU, np, ok := getUvar(src[:srcLen], pos)
			if !ok || uint64(cLenU) > uint64(srcLen-np) {
				return nil, pos, false
			}
			cLen := int(cLenU)
			pos = np
			if !decodeSingleBitSlice(src, pos, cLen, out, tab) {
				return nil, pos, false
			}
			return out, pos + cLen, true
		}

		if n < 256 {
			return nil, pos, false
		}
		l0U, p, ok0 := getUvar(src[:srcLen], pos)
		l1U, p, ok1 := getUvar(src[:srcLen], p)
		l2U, p, ok2 := getUvar(src[:srcLen], p)
		l3U, p, ok3 := getUvar(src[:srcLen], p)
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
		sBuf := src[:nextAfter]

		q := n / 4
		out0 := out[:q:q]
		out1 := out[q : 2*q : 2*q]
		out2 := out[2*q : 3*q : 3*q]
		out3 := out[3*q:]

		p0, p1, p2, p3 := s0Start, s1Start, s2Start, s3Start
		var b0, b1, b2, b3 uint

		i := 0
		if q >= 4 && nextAfter > 0 {
			sBase := unsafe.Pointer(unsafe.SliceData(sBuf))
			oBase0 := unsafe.Pointer(unsafe.SliceData(out))
			oBase1 := unsafe.Add(oBase0, uintptr(q))
			oBase2 := unsafe.Add(oBase0, uintptr(2*q))
			oBase3 := unsafe.Add(oBase0, uintptr(3*q))
			for ; i+4 <= q && p0+8 <= s1Start && p1+8 <= s2Start && p2+8 <= s3Start && p3+8 <= nextAfter; i += 4 {
				a0 := loadU64LE(sBase, uintptr(p0)) >> (b0 & 7)
				a1 := loadU64LE(sBase, uintptr(p1)) >> (b1 & 7)
				a2 := loadU64LE(sBase, uintptr(p2)) >> (b2 & 7)
				a3 := loadU64LE(sBase, uintptr(p3)) >> (b3 & 7)

				e0a := tab[a0&huffTabMask]
				s0a := uint(e0a >> 8)
				a0 >>= s0a
				e1a := tab[a1&huffTabMask]
				s1a := uint(e1a >> 8)
				a1 >>= s1a
				e2a := tab[a2&huffTabMask]
				s2a := uint(e2a >> 8)
				a2 >>= s2a
				e3a := tab[a3&huffTabMask]
				s3a := uint(e3a >> 8)
				a3 >>= s3a

				e0b := tab[a0&huffTabMask]
				s0b := uint(e0b >> 8)
				a0 >>= s0b
				e1b := tab[a1&huffTabMask]
				s1b := uint(e1b >> 8)
				a1 >>= s1b
				e2b := tab[a2&huffTabMask]
				s2b := uint(e2b >> 8)
				a2 >>= s2b
				e3b := tab[a3&huffTabMask]
				s3b := uint(e3b >> 8)
				a3 >>= s3b

				e0c := tab[a0&huffTabMask]
				s0c := uint(e0c >> 8)
				a0 >>= s0c
				e1c := tab[a1&huffTabMask]
				s1c := uint(e1c >> 8)
				a1 >>= s1c
				e2c := tab[a2&huffTabMask]
				s2c := uint(e2c >> 8)
				a2 >>= s2c
				e3c := tab[a3&huffTabMask]
				s3c := uint(e3c >> 8)
				a3 >>= s3c

				e0d := tab[a0&huffTabMask]
				s0d := uint(e0d >> 8)
				e1d := tab[a1&huffTabMask]
				s1d := uint(e1d >> 8)
				e2d := tab[a2&huffTabMask]
				s2d := uint(e2d >> 8)
				e3d := tab[a3&huffTabMask]
				s3d := uint(e3d >> 8)

				ui := uintptr(i)
				storeU32LE(oBase0, ui, uint32(byte(e0a))|uint32(byte(e0b))<<8|uint32(byte(e0c))<<16|uint32(byte(e0d))<<24)
				storeU32LE(oBase1, ui, uint32(byte(e1a))|uint32(byte(e1b))<<8|uint32(byte(e1c))<<16|uint32(byte(e1d))<<24)
				storeU32LE(oBase2, ui, uint32(byte(e2a))|uint32(byte(e2b))<<8|uint32(byte(e2c))<<16|uint32(byte(e2d))<<24)
				storeU32LE(oBase3, ui, uint32(byte(e3a))|uint32(byte(e3b))<<8|uint32(byte(e3c))<<16|uint32(byte(e3d))<<24)

				c0 := (b0 & 7) + s0a + s0b + s0c + s0d
				p0 += int(c0 >> 3)
				b0 = c0

				c1 := (b1 & 7) + s1a + s1b + s1c + s1d
				p1 += int(c1 >> 3)
				b1 = c1

				c2 := (b2 & 7) + s2a + s2b + s2c + s2d
				p2 += int(c2 >> 3)
				b2 = c2

				c3 := (b3 & 7) + s3a + s3b + s3c + s3d
				p3 += int(c3 >> 3)
				b3 = c3
			}
		}

		finishSub := func(curP, endP int, bitOff uint, dstSub []byte, fromIdx int) bool {
			var acc uint64
			var nb uint
			if rem := bitOff & 7; rem != 0 {
				acc = uint64(sBuf[curP]) >> rem
				nb = 8 - rem
				curP++
			}
			for k := fromIdx; k < len(dstSub); k++ {
				for curP < endP && nb <= 56 {
					acc |= uint64(sBuf[curP]) << nb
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
		if !finishSub(p0, s1Start, b0, out0, i) ||
			!finishSub(p1, s2Start, b1, out1, i) ||
			!finishSub(p2, s3Start, b2, out2, i) ||
			!finishSub(p3, nextAfter, b3, out3, i) {
			return nil, pos, false
		}
		return out, nextAfter, true
	}
	return nil, pos, false
}

func hash4(u uint32, shift uint) uint32 {
	return (u * 0x9E3779B1) >> shift
}

func hash8Quick(u uint64, shift uint) uint32 {
	return uint32((u * 0xBF58476D1CE4E5B9) >> shift)
}

func qByte(base unsafe.Pointer, idx int) byte {
	return *(*byte)(unsafe.Add(base, uintptr(idx)))
}

func qTab2(base unsafe.Pointer, h uint32) *[2]uint32 {
	return (*[2]uint32)(unsafe.Add(base, uintptr(h)<<3))
}

func qTab4(base unsafe.Pointer, h uint32) *[4]uint32 {
	return (*[4]uint32)(unsafe.Add(base, uintptr(h)<<4))
}

// Encode compresses src (len <= MaxBlock) into a newly allocated standalone slice, returning nil if incompressible.
func Encode(src []byte, ws *Workspace) []byte {
	return EncodeEffort(src, ws, 1)
}

// EncodeEffort compresses src (len <= MaxBlock) at effort 1 (fast 2-step) or 2 (4-way + 8B + lazy lookahead,
// emitting 100% wire-compatible quick tokens/Huffman streams), returning nil if incompressible.
func EncodeEffort(src []byte, ws *Workspace, effort int) []byte {
	res := EncodeScratchEffort(src, ws, effort)
	if len(res) == 0 {
		return nil
	}
	return append([]byte(nil), res...)
}

// EncodeScratchEffort compresses src into ws.outBuf at the requested effort (1 or 2).
func EncodeScratchEffort(src []byte, ws *Workspace, effort int) []byte {
	if effort >= 2 {
		return encodeScratchEffort2(src, ws)
	}
	return EncodeScratch(src, ws)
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
			srcBase := unsafe.Pointer(unsafe.SliceData(src))
			tabBase := unsafe.Pointer(unsafe.SliceData(table))

			for s <= sLimit {
				cv := loadU64LE(srcBase, uintptr(s))

				if s+1 >= rep[0] && (uint32(cv>>8)&0xFFFFFF) == (loadU32LE(srcBase, uintptr(s+1-rep[0]))&0xFFFFFF) {
					base := s + 1
					cand := base - rep[0]
					for base > nextEmit && cand > 0 && qByte(srcBase, base-1) == qByte(srcBase, cand-1) {
						base--
						cand--
					}
					ml := 3 + (s + 1 - base)
					maxL := segEnd - base
					for ml+8 <= maxL {
						diff := loadU64LE(srcBase, uintptr(base+ml)) ^ loadU64LE(srcBase, uintptr(cand+ml))
						if diff != 0 {
							ml += bits.TrailingZeros64(diff) >> 3
							goto emitRep0
						}
						ml += 8
					}
					for ml < maxL && qByte(srcBase, base+ml) == qByte(srcBase, cand+ml) {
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
					hb := hash4(loadU32LE(srcBase, uintptr(base)), hashShift)
					tb := qTab2(tabBase, hb)
					*tb = [2]uint32{tb[1], uint32(base)}
					s = base + ml
					if s-2 > base && s-2 <= sLimit {
						he := hash4(loadU32LE(srcBase, uintptr(s-2)), hashShift)
						te := qTab2(tabBase, he)
						*te = [2]uint32{te[1], uint32(s - 2)}
					}
					nextEmit = s
					continue
				}

				u0 := uint32(cv)
				u1 := uint32(cv >> 8)
				h0 := hash4(u0, hashShift)
				h1 := hash4(u1, hashShift)
				t0 := qTab2(tabBase, h0)
				b0 := *t0
				*t0 = [2]uint32{b0[1], uint32(s)}
				t1 := qTab2(tabBase, h1)
				b1 := *t1
				*t1 = [2]uint32{b1[1], uint32(s + 1)}

				var cand0 int
				m0 := false
				if cNear := int(b0[1]); cNear > 0 && loadU32LE(srcBase, uintptr(cNear)) == u0 {
					cand0, m0 = cNear, true
					if cFar := int(b0[0]); cFar > 0 && cFar != cNear && qByte(srcBase, cNear+4) != byte(cv>>32) && loadU32LE(srcBase, uintptr(cFar)) == u0 && qByte(srcBase, cFar+4) == byte(cv>>32) {
						cand0 = cFar
					}
				} else if cFar := int(b0[0]); cFar > 0 && cFar != cNear && loadU32LE(srcBase, uintptr(cFar)) == u0 {
					cand0, m0 = cFar, true
				}

				var matchBase, matchCand int
				matched := false
				if m0 {
					matchBase, matchCand, matched = s, cand0, true
					if qByte(srcBase, cand0+4) != byte(cv>>32) {
						var cand1 int
						m1 := false
						if cNear := int(b1[1]); cNear > 0 && loadU32LE(srcBase, uintptr(cNear)) == u1 {
							cand1, m1 = cNear, true
							if cFar := int(b1[0]); cFar > 0 && cFar != cNear && qByte(srcBase, cNear+4) != byte(cv>>40) && loadU32LE(srcBase, uintptr(cFar)) == u1 && qByte(srcBase, cFar+4) == byte(cv>>40) {
								cand1 = cFar
							}
						} else if cFar := int(b1[0]); cFar > 0 && cFar != cNear && loadU32LE(srcBase, uintptr(cFar)) == u1 {
							cand1, m1 = cFar, true
						}
						if m1 && qByte(srcBase, cand1+4) == byte(cv>>40) {
							matchBase, matchCand = s+1, cand1
						}
					}
				} else {
					if cNear := int(b1[1]); cNear > 0 && loadU32LE(srcBase, uintptr(cNear)) == u1 {
						cand1 := cNear
						if cFar := int(b1[0]); cFar > 0 && cFar != cNear && qByte(srcBase, cNear+4) != byte(cv>>40) && loadU32LE(srcBase, uintptr(cFar)) == u1 && qByte(srcBase, cFar+4) == byte(cv>>40) {
							cand1 = cFar
						}
						matchBase, matchCand, matched = s+1, cand1, true
					} else if cFar := int(b1[0]); cFar > 0 && cFar != cNear && loadU32LE(srcBase, uintptr(cFar)) == u1 {
						matchBase, matchCand, matched = s+1, cFar, true
					}
				}

				if !matched {
					s += 2 + ((s - nextEmit) >> 6)
					continue
				}

				dist := matchBase - matchCand
				for matchBase > nextEmit && matchCand > 0 && qByte(srcBase, matchBase-1) == qByte(srcBase, matchCand-1) {
					matchBase--
					matchCand--
				}

				ml := 4
				maxL := segEnd - matchBase
				for ml+8 <= maxL {
					diff := loadU64LE(srcBase, uintptr(matchBase+ml)) ^ loadU64LE(srcBase, uintptr(matchCand+ml))
					if diff != 0 {
						ml += bits.TrailingZeros64(diff) >> 3
						goto gotMatch
					}
					ml += 8
				}
				for ml < maxL && qByte(srcBase, matchBase+ml) == qByte(srcBase, matchCand+ml) {
					ml++
				}

			gotMatch:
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
					he := hash4(loadU32LE(srcBase, uintptr(s-2)), hashShift)
					te := qTab2(tabBase, he)
					*te = [2]uint32{te[1], uint32(s - 2)}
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

func extendQuickMatch(srcBase unsafe.Pointer, a, b, startLen, maxL int) int {
	ml := startLen
	for ml+8 <= maxL {
		diff := loadU64LE(srcBase, uintptr(a+ml)) ^ loadU64LE(srcBase, uintptr(b+ml))
		if diff != 0 {
			return ml + (bits.TrailingZeros64(diff) >> 3)
		}
		ml += 8
	}
	for ml < maxL && qByte(srcBase, a+ml) == qByte(srcBase, b+ml) {
		ml++
	}
	return ml
}

// encodeScratchEffort2 runs a deeper 4-way 4-byte + 2-way 8-byte + rep[0..2] + 1-step lazy matchfinder
// while emitting standard quick 4-way 11-bit Huffman streams (100% readable by all v1.0 decoders).
func encodeScratchEffort2(src []byte, ws *Workspace) []byte {
	n := len(src)
	if n < 32 || n > MaxBlock {
		return nil
	}
	if ws == nil {
		ws = AcquireWorkspace()
		defer ReleaseWorkspace(ws)
	}

	t4Bits := min(16, max(10, bits.Len(uint(n))-1))
	t4Size := 1 << t4Bits
	if cap(ws.hashTab4) < t4Size {
		ws.hashTab4 = make([][4]uint32, t4Size)
	} else {
		ws.hashTab4 = ws.hashTab4[:t4Size]
		clear(ws.hashTab4)
	}
	tab4 := ws.hashTab4
	shift4 := uint(32 - t4Bits)

	t8Bits := min(15, max(10, bits.Len(uint(n))-2))
	t8Size := 1 << t8Bits
	if cap(ws.hash8) < t8Size {
		ws.hash8 = make([][2]uint32, t8Size)
	} else {
		ws.hash8 = ws.hash8[:t8Size]
		clear(ws.hash8)
	}
	tab8 := ws.hash8
	shift8 := uint(64 - t8Bits)

	if cap(ws.outBuf) < n/2+64 {
		ws.outBuf = make([]byte, 0, n/2+64)
	}
	out := ws.outBuf[:0]
	rep := [3]int{1, 4, 8}

	srcBase := unsafe.Pointer(unsafe.SliceData(src))
	tab4Base := unsafe.Pointer(unsafe.SliceData(tab4))
	tab8Base := unsafe.Pointer(unsafe.SliceData(tab8))

	insertPos := func(p int) {
		u8 := loadU64LE(srcBase, uintptr(p))
		p1 := uint32(p + 1)
		t4 := qTab4(tab4Base, hash4(uint32(u8), shift4))
		b4 := *t4
		*t4 = [4]uint32{b4[1], b4[2], b4[3], p1}
		t8 := qTab2(tab8Base, hash8Quick(u8, shift8))
		b8 := *t8
		*t8 = [2]uint32{b8[1], p1}
	}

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
		s := segStart
		if s == 0 {
			insertPos(0)
			s = 1
		}
		sLimit := segEnd - 12

		bestAt := func(p int, curRep [3]int) (bestLen int, bestDist int, bestScore int) {
			u8 := loadU64LE(srcBase, uintptr(p))
			u4 := uint32(u8)
			u3 := u4 & 0xFFFFFF
			maxL := segEnd - p
			p1 := uint32(p + 1)

			t4 := qTab4(tab4Base, hash4(u4, shift4))
			b4 := *t4
			*t4 = [4]uint32{b4[1], b4[2], b4[3], p1}

			t8 := qTab2(tab8Base, hash8Quick(u8, shift8))
			b8 := *t8
			*t8 = [2]uint32{b8[1], p1}

			for rIdx := range 3 {
				d := curRep[rIdx]
				if p >= d && (loadU32LE(srcBase, uintptr(p-d))&0xFFFFFF) == u3 {
					ml := extendQuickMatch(srcBase, p-d, p, 3, maxL)
					sc := ml*5 - 4 - rIdx
					if sc > bestScore {
						bestLen = ml
						bestDist = d
						bestScore = sc
						if ml >= 48 {
							return
						}
					}
				}
			}

			guardLen := max(3, bestLen)
			var guardByte byte
			if guardLen < maxL {
				guardByte = qByte(srcBase, p+guardLen)
			}

			for slot := 3; slot >= 0; slot-- {
				c1 := b4[slot]
				if c1 == 0 {
					break
				}
				cand := int(c1 - 1)
				if guardLen < maxL && qByte(srcBase, cand+guardLen) != guardByte {
					continue
				}
				if loadU32LE(srcBase, uintptr(cand)) != u4 {
					continue
				}
				ml := extendQuickMatch(srcBase, cand, p, 4, maxL)
				d := p - cand
				if ml == 4 && d > 32768 {
					continue
				}
				sc := ml*5 - 8 - (bits.Len32(uint32(d)) >> 1)
				if sc > bestScore {
					bestLen = ml
					bestDist = d
					bestScore = sc
					if ml >= 48 {
						return
					}
					if ml > guardLen {
						guardLen = ml
						if guardLen < maxL {
							guardByte = qByte(srcBase, p+guardLen)
						}
					}
				}
			}

			if bestLen < 48 {
				for slot := 1; slot >= 0; slot-- {
					c1 := b8[slot]
					if c1 == 0 {
						break
					}
					cand := int(c1 - 1)
					if loadU64LE(srcBase, uintptr(cand)) == u8 {
						ml := extendQuickMatch(srcBase, cand, p, 8, maxL)
						d := p - cand
						sc := ml*5 - 8 - (bits.Len32(uint32(d)) >> 1)
						if sc > bestScore {
							bestLen = ml
							bestDist = d
							bestScore = sc
							if ml >= 48 {
								return
							}
						}
					}
				}
			}
			return
		}

		for s <= sLimit {
			ml, dist, sc := bestAt(s, rep)
			if ml == 0 {
				s += 1 + ((s - nextEmit) >> 5)
				continue
			}

			insertedNext := false
			if ml < 24 && s+1 <= sLimit {
				ml1, dist1, sc1 := bestAt(s+1, rep)
				insertedNext = true
				if ml1 > 0 && sc1 > sc+4 {
					s++
					ml, dist = ml1, dist1
					insertedNext = false
				}
			}

			matchBase := s
			matchCand := s - dist
			for matchBase > nextEmit && matchCand > 0 && qByte(srcBase, matchBase-1) == qByte(srcBase, matchCand-1) {
				matchBase--
				matchCand--
				ml++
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

			endPos := matchBase + ml
			firstIns := s + 1
			if insertedNext {
				firstIns = s + 2
			}
			if ml <= 16 {
				for p := firstIns; p < endPos && p <= sLimit; p += 2 {
					insertPos(p)
				}
			} else {
				if firstIns < endPos && firstIns <= sLimit {
					insertPos(firstIns)
				}
				if endPos-2 > firstIns && endPos-2 <= sLimit {
					insertPos(endPos - 2)
				}
			}
			s = endPos
			nextEmit = s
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
	inPos := 0
	outPos := 0
	rep := [3]int{1, 4, 8}

	for outPos < outLen {
		segEnd := min(outLen, outPos+segmentSize)
		segLen := segEnd - outPos

		toks, p1, ok1 := decodeHuffStream(src, inPos, srcLen, segLen/2+1, &ws.decToks, &ws.decTab)
		if !ok1 {
			return nil, false
		}
		litR, p2, ok2 := decodeHuffStream(src, p1, srcLen, segLen+16, &ws.decLitR, &ws.decTab)
		if !ok2 {
			return nil, false
		}
		lenR, p3, ok3 := decodeHuffStream(src, p2, srcLen, segLen+16, &ws.decLenR, &ws.decTab)
		if !ok3 {
			return nil, false
		}
		lits, p4, ok4 := decodeHuffStream(src, p3, srcLen, segLen, &ws.decLits, &ws.decTab)
		if !ok4 {
			return nil, false
		}
		dCls, p5, ok5 := decodeHuffStream(src, p4, srcLen, len(toks), &ws.decDCls, &ws.decTab)
		if !ok5 {
			return nil, false
		}
		extraLenU, p6, ok6 := getUvar(src[:srcLen], p5)
		if !ok6 || uint64(extraLenU) > uint64(srcLen-p6) {
			return nil, false
		}
		extraLen := int(extraLenU)
		extraStart := p6
		inPos = extraStart + extraLen

		extraBuf := src[extraStart:]
		if srcLen-extraStart < extraLen+padSlack {
			needPad := extraLen + padSlack
			if cap(ws.decPad) < needPad {
				ws.decPad = make([]byte, needPad)
			} else {
				ws.decPad = ws.decPad[:needPad]
			}
			copy(ws.decPad, src[extraStart:extraStart+extraLen])
			clear(ws.decPad[extraLen:])
			extraBuf = ws.decPad
		}
		litsFull := lits[:len(lits)+padSlack]
		var okSeg bool
		outPos, okSeg = executeQuickSegment(
			dst, outPos, segEnd,
			toks, litR, lenR, lits, litsFull, dCls, extraBuf,
			extraLen, &rep,
		)
		if !okSeg {
			return nil, false
		}
	}

	if inPos != srcLen || outPos != outLen {
		return nil, false
	}
	return dst, true
}

func wildcopyQuickMatch(dstBase unsafe.Pointer, outPos, dist, ml int) {
	from := outPos - dist
	if dist >= 8 {
		storeU64LE(dstBase, uintptr(outPos), loadU64LE(dstBase, uintptr(from)))
		if ml <= 8 {
			return
		}
		storeU64LE(dstBase, uintptr(outPos+8), loadU64LE(dstBase, uintptr(from+8)))
		if ml <= 16 {
			return
		}
		if dist >= 16 {
			for k := 16; k < ml; k += 16 {
				storeU64LE(dstBase, uintptr(outPos+k), loadU64LE(dstBase, uintptr(from+k)))
				storeU64LE(dstBase, uintptr(outPos+k+8), loadU64LE(dstBase, uintptr(from+k+8)))
			}
			return
		}
		for k := 16; k < ml; k += 8 {
			storeU64LE(dstBase, uintptr(outPos+k), loadU64LE(dstBase, uintptr(from+k)))
		}
		return
	}
	switch dist {
	case 1:
		pat := uint64(*(*byte)(unsafe.Add(dstBase, uintptr(from)))) * 0x0101010101010101
		storeU64LE(dstBase, uintptr(outPos), pat)
		storeU64LE(dstBase, uintptr(outPos+8), pat)
		for k := 16; k < ml; k += 16 {
			storeU64LE(dstBase, uintptr(outPos+k), pat)
			storeU64LE(dstBase, uintptr(outPos+k+8), pat)
		}
	case 2:
		u16 := uint64(uint16(loadU32LE(dstBase, uintptr(from))))
		pat := u16 * 0x0001000100010001
		storeU64LE(dstBase, uintptr(outPos), pat)
		storeU64LE(dstBase, uintptr(outPos+8), pat)
		for k := 16; k < ml; k += 16 {
			storeU64LE(dstBase, uintptr(outPos+k), pat)
			storeU64LE(dstBase, uintptr(outPos+k+8), pat)
		}
	case 4:
		u32 := uint64(loadU32LE(dstBase, uintptr(from)))
		pat := u32 | (u32 << 32)
		storeU64LE(dstBase, uintptr(outPos), pat)
		storeU64LE(dstBase, uintptr(outPos+8), pat)
		for k := 16; k < ml; k += 16 {
			storeU64LE(dstBase, uintptr(outPos+k), pat)
			storeU64LE(dstBase, uintptr(outPos+k+8), pat)
		}
	case 3:
		storeU64LE(dstBase, uintptr(outPos), loadU64LE(dstBase, uintptr(from)))
		storeU64LE(dstBase, uintptr(outPos+3), loadU64LE(dstBase, uintptr(from)))
		for k := 9; k < ml; k += 8 {
			storeU64LE(dstBase, uintptr(outPos+k), loadU64LE(dstBase, uintptr(outPos+k-9)))
		}
	default: // dist == 5, 6, 7
		storeU64LE(dstBase, uintptr(outPos), loadU64LE(dstBase, uintptr(from)))
		storeU64LE(dstBase, uintptr(outPos+dist), loadU64LE(dstBase, uintptr(from)))
		period := dist << 1
		for k := period; k < ml; k += 8 {
			storeU64LE(dstBase, uintptr(outPos+k), loadU64LE(dstBase, uintptr(outPos+k-period)))
		}
	}
}

// executeQuickSegment is outlined from Decode so Go's SSA register allocator dedicates its full
// GP register budget to the LZ77 token/literal/match loop without spilling across decodeHuffStream.
func executeQuickSegment(
	dst []byte,
	outPos, segEnd int,
	toks, litR, lenR, lits, litsFull, dCls, extraBuf []byte,
	extraLen int,
	rep *[3]int,
) (int, bool) {
	litPos := 0
	litRPos := 0
	lenRPos := 0
	dClsPos := 0
	extraBitPos := 0
	maxExtraBits := extraLen * 8
	litsLen := len(lits)
	litRLen := len(litR)
	lenRLen := len(lenR)
	dClsLen := len(dCls)

	dstBase := unsafe.Pointer(unsafe.SliceData(dst))
	litsBase := unsafe.Pointer(unsafe.SliceData(litsFull))
	extraBase := unsafe.Pointer(unsafe.SliceData(extraBuf))
	dClsBase := unsafe.Pointer(unsafe.SliceData(dCls))
	r0, r1, r2 := rep[0], rep[1], rep[2]

	for _, tk := range toks {
		litLen := int(tk & 3)
		kind := (tk >> 2) & 3
		matHead := int(tk >> 4)

		// Fast common-token path: litLen in 0..2, matHead in 0..14 (total write <= 20 B <= 36 B slack).
		if litLen < 3 && matHead < 15 && outPos+36 <= segEnd && litPos+8 <= litsLen {
			var dist int
			var matLen int
			if kind == 0 {
				if dClsPos >= dClsLen {
					return outPos, false
				}
				cls := *(*byte)(unsafe.Add(dClsBase, uintptr(dClsPos)))
				dClsPos++
				if int(cls) >= distClasses {
					return outPos, false
				}
				info := distTable[cls]
				var ebVal uint32
				if info.bits > 0 {
					nb := int(info.bits)
					if extraBitPos+nb > maxExtraBits {
						return outPos, false
					}
					ebVal = uint32(loadU64LE(extraBase, uintptr(extraBitPos>>3))>>uint(extraBitPos&7)) & ((uint32(1) << uint(nb)) - 1)
					extraBitPos += nb
				}
				dist = int(info.base+(ebVal<<2)) + 1
				r0, r1, r2 = dist, r0, r1
				matLen = minNewMatch + matHead
			} else {
				switch kind {
				case 1:
					dist = r0
				case 2:
					dist = r1
					r0, r1 = r1, r0
				default:
					dist = r2
					r0, r1, r2 = r2, r0, r1
				}
				matLen = minRepMatch + matHead
			}

			if litLen > 0 {
				storeU64LE(dstBase, uintptr(outPos), loadU64LE(litsBase, uintptr(litPos)))
				outPos += litLen
				litPos += litLen
			}
			if dist <= 0 || dist > outPos {
				return outPos, false
			}
			from := outPos - dist
			if dist >= 8 {
				storeU64LE(dstBase, uintptr(outPos), loadU64LE(dstBase, uintptr(from)))
				if matLen > 8 {
					storeU64LE(dstBase, uintptr(outPos+8), loadU64LE(dstBase, uintptr(from+8)))
					if matLen > 16 {
						storeU32LE(dstBase, uintptr(outPos+16), loadU32LE(dstBase, uintptr(from+16)))
					}
				}
			} else {
				wildcopyQuickMatch(dstBase, outPos, dist, matLen)
			}
			outPos += matLen
			continue
		}

		if litLen == 3 {
			if litRPos >= litRLen {
				return outPos, false
			}
			b := litR[litRPos]
			litRPos++
			litLen += int(b)
			if b == 255 {
				rest, np, ok := readRest(litR, litRPos)
				if !ok {
					return outPos, false
				}
				litRPos = np
				litLen += int(rest)
			}
		}
		minM := minRepMatch
		if kind == 0 {
			minM = minNewMatch
		}
		matLen := minM + matHead
		if matHead == 15 {
			if lenRPos >= lenRLen {
				return outPos, false
			}
			b := lenR[lenRPos]
			lenRPos++
			matLen += int(b)
			if b == 255 {
				rest, np, ok := readRest(lenR, lenRPos)
				if !ok {
					return outPos, false
				}
				lenRPos = np
				matLen += int(rest)
			}
		}

		var dist int
		switch kind {
		case 0:
			if dClsPos >= dClsLen {
				return outPos, false
			}
			cls := *(*byte)(unsafe.Add(dClsBase, uintptr(dClsPos)))
			dClsPos++
			if int(cls) >= distClasses {
				return outPos, false
			}
			info := distTable[cls]
			var ebVal uint32
			if info.bits > 0 {
				nb := int(info.bits)
				if extraBitPos+nb > maxExtraBits {
					return outPos, false
				}
				ebVal = uint32(loadU64LE(extraBase, uintptr(extraBitPos>>3))>>uint(extraBitPos&7)) & ((uint32(1) << uint(nb)) - 1)
				extraBitPos += nb
			}
			dist = int(info.base+(ebVal<<2)) + 1
			r0, r1, r2 = dist, r0, r1
		case 1:
			dist = r0
		case 2:
			dist = r1
			r0, r1 = r1, r0
		case 3:
			dist = r2
			r0, r1, r2 = r2, r0, r1
		}

		if litLen > litsLen-litPos || litLen > segEnd-outPos {
			return outPos, false
		}
		if litLen > 0 {
			if litLen <= 128 && outPos+litLen+16 <= segEnd {
				storeU64LE(dstBase, uintptr(outPos), loadU64LE(litsBase, uintptr(litPos)))
				if litLen > 8 {
					storeU64LE(dstBase, uintptr(outPos+8), loadU64LE(litsBase, uintptr(litPos+8)))
					for k := 16; k < litLen; k += 16 {
						storeU64LE(dstBase, uintptr(outPos+k), loadU64LE(litsBase, uintptr(litPos+k)))
						storeU64LE(dstBase, uintptr(outPos+k+8), loadU64LE(litsBase, uintptr(litPos+k+8)))
					}
				}
			} else {
				copy(dst[outPos:outPos+litLen], lits[litPos:litPos+litLen])
			}
			outPos += litLen
			litPos += litLen
		}

		if dist <= 0 || dist > outPos || matLen > segEnd-outPos {
			return outPos, false
		}
		if outPos+matLen+16 <= segEnd {
			wildcopyQuickMatch(dstBase, outPos, dist, matLen)
		} else {
			from := outPos - dist
			if dist >= matLen {
				copy(dst[outPos:outPos+matLen], dst[from:from+matLen])
			} else {
				for k := range matLen {
					*(*byte)(unsafe.Add(dstBase, uintptr(outPos+k))) = *(*byte)(unsafe.Add(dstBase, uintptr(from+k)))
				}
			}
		}
		outPos += matLen
	}

	tailLits := litsLen - litPos
	if tailLits != segEnd-outPos || litRPos != litRLen || lenRPos != lenRLen || dClsPos != dClsLen {
		return outPos, false
	}
	if (extraBitPos+7)>>3 != extraLen {
		return outPos, false
	}
	if tailLits > 0 {
		copy(dst[outPos:outPos+tailLits], lits[litPos:])
		outPos += tailLits
	}
	rep[0], rep[1], rep[2] = r0, r1, r2
	return outPos, true
}
