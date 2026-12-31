package lz

import (
	"bytes"
	"cmp"
	"encoding/binary"
	"math/bits"
	"slices"
	"sync/atomic"
	"unsafe"
)

const (
	tansLog          = 11
	tansSize         = 1 << tansLog // 2048 states
	tansMask         = tansSize - 1
	tansStep         = (tansSize >> 1) + (tansSize >> 3) + 3 // 1283, coprime to 2048
	staticSegTarget  = 256 << 10                             // 256 KiB adaptive static-table window
	staticPadSlack   = 16
	staticRestDirect = 231 // 231..255 encode nb=0..24 extra bits (up to 33.5 MiB)
	staticMaxDistCls = 124
	staticMagicByte  = 0x5A
)

var tansBitMask = [16]uint32{
	0, 0x1, 0x3, 0x7, 0xF, 0x1F, 0x3F, 0x7F,
	0xFF, 0x1FF, 0x3FF, 0x7FF, 0xFFF, 0x1FFF, 0x3FFF, 0x7FFF,
}

type staticTokDec struct {
	litHead uint8
	kind    uint8
	matHead uint8
	valid   uint8
}

var staticTokDecTab = func() [256]staticTokDec {
	var t [256]staticTokDec
	for mh := range 12 {
		for k := range 5 {
			for lh := range 4 {
				tk := ((mh*5 + k) << 2) | lh
				t[tk] = staticTokDec{
					litHead: uint8(lh),
					kind:    uint8(k),
					matHead: uint8(mh),
					valid:   1,
				}
			}
		}
	}
	return t
}()

type staticDistInfo struct {
	base uint32
	bits uint8
}

var staticDistTab = func() [staticMaxDistCls]staticDistInfo {
	var t [staticMaxDistCls]staticDistInfo
	for c := range staticMaxDistCls {
		k := uint32(c)
		if k < 4 {
			t[c] = staticDistInfo{base: k, bits: 0}
		} else {
			g := (k - 4) >> 2
			t[c] = staticDistInfo{
				base: ((uint32(1) << g) << 2) | (k & 3),
				bits: uint8(g),
			}
		}
	}
	return t
}()

func staticDistCodeOf(dm1 uint32) (cls uint8, extraVal uint32, extraBits uint8) {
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

type tansSymTT struct {
	deltaNb   uint32
	deltaFind int32
}

type tansEncTable struct {
	stateTab [tansSize]uint16
	tt       [256]tansSymTT
}

type staticANSWorkspace struct {
	tokens     []byte
	litRests   []byte
	lenRests   []byte
	literals   []byte
	litAlign   [4][]byte
	litSpans   [][2]uint32
	distCls    []byte
	extraBytes []byte
	bitScratch []byte
	decToks    []byte
	decLitR    []byte
	decLenR    []byte
	decLits    []byte
	decLitsA   [4][]byte
	decDCls    []byte
	decPad     []byte
	encTabs    [4]tansEncTable
	decTabs    [4][tansSize]uint32
}

func (sw *staticANSWorkspace) trim(maxBytes int) {
	for _, sp := range []*[]byte{
		&sw.tokens, &sw.litRests, &sw.lenRests, &sw.literals,
		&sw.litAlign[0], &sw.litAlign[1], &sw.litAlign[2], &sw.litAlign[3],
		&sw.distCls, &sw.extraBytes, &sw.bitScratch,
		&sw.decToks, &sw.decLitR, &sw.decLenR, &sw.decLits,
		&sw.decLitsA[0], &sw.decLitsA[1], &sw.decLitsA[2], &sw.decLitsA[3],
		&sw.decDCls, &sw.decPad,
	} {
		if cap(*sp) > maxBytes {
			*sp = nil
		}
	}
	if cap(sw.litSpans)*8 > maxBytes {
		sw.litSpans = nil
	}
}

func ensureStaticWS(ws *Workspace) *staticANSWorkspace {
	if ws.staticWS == nil {
		ws.staticWS = &staticANSWorkspace{}
	}
	return ws.staticWS
}

func staticPutUvar(dst []byte, v uint32) []byte {
	for v >= 0x80 {
		dst = append(dst, byte(v)|0x80)
		v >>= 7
	}
	return append(dst, byte(v))
}

func staticGetUvar(src []byte, pos int) (uint32, int, bool) {
	var v uint32
	var shift uint
	for i := range 5 {
		if pos+i >= len(src) {
			return 0, pos, false
		}
		b := src[pos+i]
		if i == 4 && b >= 0x10 {
			return 0, pos, false
		}
		v |= uint32(b&0x7F) << shift
		if b < 0x80 {
			return v, pos + i + 1, true
		}
		shift += 7
	}
	return 0, pos, false
}

// tansNormalize scales hist[0..255] deterministically across all ISAs so sum(norm) == 2048.
func tansNormalize(hist *[256]uint32, norm *[256]uint16) (active int, estBits uint64) {
	type symCnt struct {
		sym uint16
		cnt uint32
	}
	var act [256]symCnt
	var total uint64
	n := 0
	for s, c := range hist {
		if c > 0 {
			act[n] = symCnt{sym: uint16(s), cnt: c}
			n++
			total += uint64(c)
		}
	}
	clear(norm[:])
	if n == 0 {
		return 0, 0
	}
	if n == 1 {
		norm[act[0].sym] = tansSize
		return 1, 0
	}

	sub := act[:n]
	slices.SortFunc(sub, func(a, b symCnt) int {
		if c := cmp.Compare(b.cnt, a.cnt); c != 0 {
			return c
		}
		return cmp.Compare(a.sym, b.sym)
	})

	sum := 0
	maxAllow := tansSize - (n - 1)
	for i := range n {
		f := int((uint64(sub[i].cnt)*tansSize + total/2) / total)
		if f < 1 {
			f = 1
		} else if f > maxAllow {
			f = maxAllow
		}
		norm[sub[i].sym] = uint16(f)
		sum += f
	}

	diff := tansSize - sum
	for diff > 0 {
		for i := 0; i < n && diff > 0; i++ {
			norm[sub[i].sym]++
			diff--
		}
	}
	if diff < 0 {
		topSym := sub[0].sym
		second := int(norm[sub[1].sym])
		if int(norm[topSym])+diff >= max(2, second) {
			norm[topSym] = uint16(int(norm[topSym]) + diff)
			diff = 0
		}
		for diff < 0 {
			for i := 0; i < n && diff < 0; i++ {
				if norm[sub[i].sym] > 1 {
					norm[sub[i].sym]--
					diff++
				}
			}
		}
	}

	var estQ4 uint64
	for i := range n {
		f := uint32(norm[sub[i].sym])
		lg := uint32(31 - bits.LeadingZeros32(f))
		fracIdx := ((f << 6) >> lg) & 63
		bitsQ4 := ((tansLog - lg) << 4) - uint32(log2FracQ4[fracIdx])
		estQ4 += uint64(sub[i].cnt) * uint64(bitsQ4)
	}
	return n, (estQ4 + 15) >> 4
}

func buildTANSEncTable(norm *[256]uint16, enc *tansEncTable) {
	var cum [257]int32
	for s := range 256 {
		f := uint32(norm[s])
		cum[s+1] = cum[s] + int32(f)
		if f > 0 {
			k := uint32(tansLog) - uint32(31-bits.LeadingZeros32(f))
			enc.tt[s] = tansSymTT{
				deltaNb:   (k << 16) - (f << k),
				deltaFind: cum[s] - int32(f),
			}
		}
	}
	var spread [tansSize]uint8
	pos := 0
	for s := range 256 {
		f := int(norm[s])
		for range f {
			spread[pos] = uint8(s)
			pos = (pos + tansStep) & tansMask
		}
	}
	var cur [256]int32
	for s := range 256 {
		cur[s] = cum[s]
	}
	for st := range tansSize {
		s := spread[st]
		enc.stateTab[cur[s]] = uint16(tansSize + st)
		cur[s]++
	}
}

func buildTANSDecTable(norm *[256]uint16, dec *[tansSize]uint32) bool {
	var sum int
	var nextSt [256]uint16
	for s := range 256 {
		f := int(norm[s])
		if f < 0 || f >= tansSize {
			return false
		}
		sum += f
		nextSt[s] = uint16(f)
	}
	if sum != tansSize {
		return false
	}
	var spread [tansSize]uint8
	pos := 0
	for s := range 256 {
		f := int(norm[s])
		for range f {
			spread[pos] = uint8(s)
			pos = (pos + tansStep) & tansMask
		}
	}
	for st := range tansSize {
		s := spread[st]
		sub := uint32(nextSt[s])
		nextSt[s] = uint16(sub + 1)
		nb := uint32(tansLog) - uint32(31-bits.LeadingZeros32(sub))
		newBase := (sub << nb) - tansSize
		dec[st] = uint32(s) | (nb << 8) | (newBase << 16)
	}
	return true
}

func appendTANSTableHeader(dst []byte, norm *[256]uint16, active int) []byte {
	if active < 64 {
		dst = append(dst, byte(active))
		for s, f := range norm {
			if f > 0 {
				dst = append(dst, byte(s))
				dst = staticPutUvar(dst, uint32(f))
			}
		}
		return dst
	}
	dst = append(dst, 0)
	var bitmap [32]byte
	for s, f := range norm {
		if f > 0 {
			bitmap[s>>3] |= 1 << (uint(s) & 7)
		}
	}
	dst = append(dst, bitmap[:]...)
	for _, f := range norm {
		if f > 0 {
			dst = staticPutUvar(dst, uint32(f-1))
		}
	}
	return dst
}

func readTANSTableHeader(src []byte, pos, srcLen int, norm *[256]uint16) (int, bool) {
	if pos >= srcLen {
		return pos, false
	}
	clear(norm[:])
	hdr := int(src[pos])
	pos++
	sum := 0
	if hdr == 0 {
		if srcLen-pos < 32 {
			return pos, false
		}
		var bitmap [32]byte
		copy(bitmap[:], src[pos:pos+32])
		pos += 32
		active := 0
		for s := range 256 {
			if (bitmap[s>>3] & (1 << (uint(s) & 7))) != 0 {
				fm1, np, ok := staticGetUvar(src[:srcLen], pos)
				if !ok || fm1 >= tansSize-1 {
					return pos, false
				}
				pos = np
				f := int(fm1) + 1
				norm[s] = uint16(f)
				sum += f
				active++
				if sum > tansSize {
					return pos, false
				}
			}
		}
		if active < 2 || sum != tansSize {
			return pos, false
		}
		return pos, true
	}
	if hdr < 2 || hdr >= 64 {
		return pos, false
	}
	for range hdr {
		if pos >= srcLen {
			return pos, false
		}
		sym := src[pos]
		pos++
		if norm[sym] != 0 {
			return pos, false
		}
		f, np, ok := staticGetUvar(src[:srcLen], pos)
		if !ok || f == 0 || f >= tansSize {
			return pos, false
		}
		pos = np
		norm[sym] = uint16(f)
		sum += int(f)
		if sum > tansSize {
			return pos, false
		}
	}
	return pos, sum == tansSize
}

func encodeTANS4Bitstream(
	scratch []byte,
	src []byte,
	t0, t1, t2, t3 *tansEncTable,
) (bitstream []byte, st0, st1, st2, st3 uint16) {
	n := len(src)
	maxBytes := (n*tansLog+7)/8 + 16
	if cap(scratch) < maxBytes {
		scratch = make([]byte, maxBytes)
	} else {
		scratch = scratch[:maxBytes]
	}

	x0 := uint32(tansSize)
	x1 := uint32(tansSize)
	x2 := uint32(tansSize)
	x3 := uint32(tansSize)

	var acc uint64
	var nbits uint
	pos := 0
	outBase := unsafe.Pointer(unsafe.SliceData(scratch))
	srcBase := unsafe.Pointer(unsafe.SliceData(src))

	n4 := n &^ 3
	for k := n - 1; k >= n4; k-- {
		s := src[k]
		tt := t0.tt[s]
		nb := (x0 + tt.deltaNb) >> 16
		acc |= uint64(x0&tansBitMask[nb]) << nbits
		nbits += uint(nb)
		if nbits >= 32 {
			storeU32LE(outBase, uintptr(pos), uint32(acc))
			pos += 4
			acc >>= 32
			nbits -= 32
		}
		x0 = uint32(t0.stateTab[tt.deltaFind+int32(x0>>nb)])
	}

	for i := n4 - 4; i >= 0; i -= 4 {
		u := loadU32LE(srcBase, uintptr(i))
		s0 := byte(u)
		s1 := byte(u >> 8)
		s2 := byte(u >> 16)
		s3 := byte(u >> 24)

		tt3 := t3.tt[s3]
		nb3 := (x3 + tt3.deltaNb) >> 16
		acc |= uint64(x3&tansBitMask[nb3]) << nbits
		nbits += uint(nb3)
		x3 = uint32(t3.stateTab[tt3.deltaFind+int32(x3>>nb3)])

		tt2 := t2.tt[s2]
		nb2 := (x2 + tt2.deltaNb) >> 16
		acc |= uint64(x2&tansBitMask[nb2]) << nbits
		nbits += uint(nb2)
		x2 = uint32(t2.stateTab[tt2.deltaFind+int32(x2>>nb2)])

		if nbits >= 32 {
			storeU32LE(outBase, uintptr(pos), uint32(acc))
			pos += 4
			acc >>= 32
			nbits -= 32
		}

		tt1 := t1.tt[s1]
		nb1 := (x1 + tt1.deltaNb) >> 16
		acc |= uint64(x1&tansBitMask[nb1]) << nbits
		nbits += uint(nb1)
		x1 = uint32(t1.stateTab[tt1.deltaFind+int32(x1>>nb1)])

		tt0 := t0.tt[s0]
		nb0 := (x0 + tt0.deltaNb) >> 16
		acc |= uint64(x0&tansBitMask[nb0]) << nbits
		nbits += uint(nb0)
		x0 = uint32(t0.stateTab[tt0.deltaFind+int32(x0>>nb0)])

		if nbits >= 32 {
			storeU32LE(outBase, uintptr(pos), uint32(acc))
			pos += 4
			acc >>= 32
			nbits -= 32
		}
	}

	// Sentinel bit marks exact top of stream.
	acc |= uint64(1) << nbits
	nbits++
	for nbits > 0 {
		scratch[pos] = byte(acc)
		pos++
		acc >>= 8
		if nbits >= 8 {
			nbits -= 8
		} else {
			nbits = 0
		}
	}

	return scratch[:pos], uint16(x0 - tansSize), uint16(x1 - tansSize), uint16(x2 - tansSize), uint16(x3 - tansSize)
}

// encodeStaticStream encodes src using raw (0), RLE (1), 1-table 4-state tANS (2), or 4-stripe 4-state tANS (3).
func encodeStaticStream(dst []byte, src []byte, allow4Stripe bool, sw *staticANSWorkspace) []byte {
	n := len(src)
	if n < 32 {
		dst = staticPutUvar(dst, uint32(n<<2)|0)
		return append(dst, src...)
	}

	var h [4][256]uint32
	i := 0
	srcBase := unsafe.Pointer(unsafe.SliceData(src))
	for ; i+4 <= n; i += 4 {
		u := loadU32LE(srcBase, uintptr(i))
		h[0][byte(u)]++
		h[1][byte(u>>8)]++
		h[2][byte(u>>16)]++
		h[3][byte(u>>24)]++
	}
	for ; i < n; i++ {
		h[0][src[i]]++
	}
	var hAll [256]uint32
	for k := range 256 {
		hAll[k] = h[0][k] + h[1][k] + h[2][k] + h[3][k]
	}

	var norm0 [256]uint16
	activeAll, estBitsAll := tansNormalize(&hAll, &norm0)
	if activeAll == 1 {
		dst = staticPutUvar(dst, uint32(n<<2)|1)
		return append(dst, src[0])
	}

	hdrEst1 := 240
	if activeAll < 64 {
		hdrEst1 = 10 + 3*activeAll
	}
	estBytes1 := int((estBitsAll+7)>>3) + hdrEst1

	use4 := false
	var norms4 [4][256]uint16
	var actives4 [4]int
	if allow4Stripe && n >= 2048 {
		var estBits4 uint64
		allMulti := true
		hdrEst4 := 12
		for lane := range 4 {
			actL, bL := tansNormalize(&h[lane], &norms4[lane])
			if actL < 2 {
				allMulti = false
				break
			}
			actives4[lane] = actL
			estBits4 += bL
			if actL < 64 {
				hdrEst4 += 1 + 3*actL
			} else {
				hdrEst4 += 240
			}
		}
		if allMulti {
			estBytes4 := int((estBits4+7)>>3) + hdrEst4
			if estBytes4+256 < estBytes1 && estBytes4 < n-(n>>6)-8 {
				use4 = true
			}
		}
	}

	if !use4 && estBytes1 >= n-(n>>6)-8 {
		dst = staticPutUvar(dst, uint32(n<<2)|0)
		return append(dst, src...)
	}

	rawFallbackPos := len(dst)
	if use4 {
		dst = staticPutUvar(dst, uint32(n<<2)|3)
		for lane := range 4 {
			dst = appendTANSTableHeader(dst, &norms4[lane], actives4[lane])
			buildTANSEncTable(&norms4[lane], &sw.encTabs[lane])
		}
		bs, s0, s1, s2, s3 := encodeTANS4Bitstream(
			sw.bitScratch[:0], src,
			&sw.encTabs[0], &sw.encTabs[1], &sw.encTabs[2], &sw.encTabs[3],
		)
		sw.bitScratch = bs
		var stHdr [8]byte
		binary.LittleEndian.PutUint16(stHdr[0:2], s0)
		binary.LittleEndian.PutUint16(stHdr[2:4], s1)
		binary.LittleEndian.PutUint16(stHdr[4:6], s2)
		binary.LittleEndian.PutUint16(stHdr[6:8], s3)
		dst = append(dst, stHdr[:]...)
		dst = staticPutUvar(dst, uint32(len(bs)))
		dst = append(dst, bs...)
	} else {
		dst = staticPutUvar(dst, uint32(n<<2)|2)
		dst = appendTANSTableHeader(dst, &norm0, activeAll)
		buildTANSEncTable(&norm0, &sw.encTabs[0])
		bs, s0, s1, s2, s3 := encodeTANS4Bitstream(
			sw.bitScratch[:0], src,
			&sw.encTabs[0], &sw.encTabs[0], &sw.encTabs[0], &sw.encTabs[0],
		)
		sw.bitScratch = bs
		var stHdr [8]byte
		binary.LittleEndian.PutUint16(stHdr[0:2], s0)
		binary.LittleEndian.PutUint16(stHdr[2:4], s1)
		binary.LittleEndian.PutUint16(stHdr[4:6], s2)
		binary.LittleEndian.PutUint16(stHdr[6:8], s3)
		dst = append(dst, stHdr[:]...)
		dst = staticPutUvar(dst, uint32(len(bs)))
		dst = append(dst, bs...)
	}

	// Guarantee tANS mode never expands past raw storage.
	if len(dst)-rawFallbackPos >= n+5 {
		dst = dst[:rawFallbackPos]
		dst = staticPutUvar(dst, uint32(n<<2)|0)
		return append(dst, src...)
	}
	return dst
}

func decodeStaticStream(src []byte, pos, srcLen int, maxOut int, outBuf *[]byte, sw *staticANSWorkspace) ([]byte, int, bool) {
	tag, nextPos, ok := staticGetUvar(src[:srcLen], pos)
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
	if cap(*outBuf) < n+staticPadSlack {
		*outBuf = make([]byte, n, n+staticPadSlack)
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
		var norm [256]uint16
		var tab0, tab1, tab2, tab3 *[tansSize]uint32
		if mode == 2 {
			np, okH := readTANSTableHeader(src, pos, srcLen, &norm)
			if !okH || !buildTANSDecTable(&norm, &sw.decTabs[0]) {
				return nil, pos, false
			}
			pos = np
			tab0, tab1, tab2, tab3 = &sw.decTabs[0], &sw.decTabs[0], &sw.decTabs[0], &sw.decTabs[0]
		} else {
			if n < 2048 {
				return nil, pos, false
			}
			for lane := range 4 {
				np, okH := readTANSTableHeader(src, pos, srcLen, &norm)
				if !okH || !buildTANSDecTable(&norm, &sw.decTabs[lane]) {
					return nil, pos, false
				}
				pos = np
			}
			tab0, tab1, tab2, tab3 = &sw.decTabs[0], &sw.decTabs[1], &sw.decTabs[2], &sw.decTabs[3]
		}

		if srcLen-pos < 8 {
			return nil, pos, false
		}
		st0 := uint32(binary.LittleEndian.Uint16(src[pos : pos+2]))
		st1 := uint32(binary.LittleEndian.Uint16(src[pos+2 : pos+4]))
		st2 := uint32(binary.LittleEndian.Uint16(src[pos+4 : pos+6]))
		st3 := uint32(binary.LittleEndian.Uint16(src[pos+6 : pos+8]))
		pos += 8
		if (st0 | st1 | st2 | st3) >= tansSize {
			return nil, pos, false
		}

		compLenU, np, okL := staticGetUvar(src[:srcLen], pos)
		if !okL || compLenU == 0 || uint64(compLenU) > uint64(srcLen-np) {
			return nil, pos, false
		}
		compLen := int(compLenU)
		pos = np
		nextAfter := pos + compLen

		lastByte := src[nextAfter-1]
		if lastByte == 0 {
			return nil, pos, false
		}
		sentinelBit := 31 - bits.LeadingZeros32(uint32(lastByte))
		bitCursor := (compLen-1)*8 + sentinelBit

		compBuf := src[pos:]
		if srcLen-pos < compLen+staticPadSlack {
			needPad := compLen + staticPadSlack
			if cap(sw.decPad) < needPad {
				sw.decPad = make([]byte, needPad)
			} else {
				sw.decPad = sw.decPad[:needPad]
			}
			copy(sw.decPad, src[pos:nextAfter])
			clear(sw.decPad[compLen:])
			compBuf = sw.decPad
		}

		sBase := unsafe.Pointer(unsafe.SliceData(compBuf))
		outBase := unsafe.Pointer(unsafe.SliceData(out))

		i := 0
		for ; i+4 <= n && bitCursor >= 44; i += 4 {
			e0 := tab0[st0]
			e1 := tab1[st1]
			e2 := tab2[st2]
			e3 := tab3[st3]

			storeU32LE(outBase, uintptr(i), (e0&0xFF)|((e1&0xFF)<<8)|((e2&0xFF)<<16)|((e3&0xFF)<<24))

			nb0 := (e0 >> 8) & 0xFF
			nb1 := (e1 >> 8) & 0xFF
			nb2 := (e2 >> 8) & 0xFF
			nb3 := (e3 >> 8) & 0xFF
			bitCursor -= int(nb0 + nb1 + nb2 + nb3)

			w := loadU64LE(sBase, uintptr(bitCursor>>3)) >> uint(bitCursor&7)
			st3 = (e3 >> 16) + (uint32(w) & tansBitMask[nb3])
			w >>= nb3
			st2 = (e2 >> 16) + (uint32(w) & tansBitMask[nb2])
			w >>= nb2
			st1 = (e1 >> 16) + (uint32(w) & tansBitMask[nb1])
			w >>= nb1
			st0 = (e0 >> 16) + (uint32(w) & tansBitMask[nb0])
		}

		for ; i+4 <= n; i += 4 {
			e0 := tab0[st0]
			e1 := tab1[st1]
			e2 := tab2[st2]
			e3 := tab3[st3]

			nb0 := (e0 >> 8) & 0xFF
			nb1 := (e1 >> 8) & 0xFF
			nb2 := (e2 >> 8) & 0xFF
			nb3 := (e3 >> 8) & 0xFF
			tot := int(nb0 + nb1 + nb2 + nb3)
			if bitCursor < tot {
				return nil, pos, false
			}
			bitCursor -= tot

			storeU32LE(outBase, uintptr(i), (e0&0xFF)|((e1&0xFF)<<8)|((e2&0xFF)<<16)|((e3&0xFF)<<24))

			w := loadU64LE(sBase, uintptr(bitCursor>>3)) >> uint(bitCursor&7)
			st3 = (e3 >> 16) + (uint32(w) & tansBitMask[nb3])
			w >>= nb3
			st2 = (e2 >> 16) + (uint32(w) & tansBitMask[nb2])
			w >>= nb2
			st1 = (e1 >> 16) + (uint32(w) & tansBitMask[nb1])
			w >>= nb1
			st0 = (e0 >> 16) + (uint32(w) & tansBitMask[nb0])
		}

		for ; i < n; i++ {
			e0 := tab0[st0]
			nb0 := int((e0 >> 8) & 0xFF)
			if bitCursor < nb0 {
				return nil, pos, false
			}
			bitCursor -= nb0
			w := loadU64LE(sBase, uintptr(bitCursor>>3)) >> uint(bitCursor&7)
			out[i] = byte(e0)
			st0 = (e0 >> 16) + (uint32(w) & tansBitMask[nb0])
		}

		if bitCursor != 0 || (st0|st1|st2|st3) != 0 {
			return nil, pos, false
		}
		return out, nextAfter, true
	}
	return nil, pos, false
}

// findSequencesStatic runs a fast L2-resident tag-filtered 3/4/8-byte + FarIndex + rep[0..3]
// matchfinder tuned directly for StaticANS token/distance bit costs (without adaptive nibble-mixer pricing).
func findSequencesStatic(stream []byte, blockStart, blockEnd int, far *FarIndex, ws *Workspace, effort int) []Sequence {
	seqs := ws.seqs[:0]
	n := blockEnd - blockStart
	if n < 16 {
		ws.seqs = seqs
		return seqs
	}

	const maxWindowRadius = 2 << 20
	base := max(0, blockEnd-max(n+65536, maxWindowRadius))
	warmStart := max(base, blockStart-(256<<10))
	s := stream[:blockEnd]

	const (
		h3Bits = 15
		h4Bits = 16
		h8Bits = 15
	)
	// h3: 32K*2 uint32 (256 KiB), bucket4: 64K*4 uint32 (1 MiB), h8: 32K*2 uint32 (256 KiB) -> 1.5 MiB total.
	h3, _, h8, bucket4 := allocTablesU32(ws, 1<<(h3Bits+1), 0, 1<<(h8Bits+1), 1<<(h4Bits+2))
	clear(bucket4)

	h3Shift := uint(32 - h3Bits)
	h4Shift := uint(32 - h4Bits)
	h8Shift := uint(64 - h8Bits)
	limit := blockEnd - 8

	sBase := unsafe.Pointer(unsafe.SliceData(s))
	h3Base := unsafe.Pointer(unsafe.SliceData(h3))
	h8Base := unsafe.Pointer(unsafe.SliceData(h8))
	bkt4Base := unsafe.Pointer(unsafe.SliceData(bucket4))

	insert := func(absPos int) {
		if absPos >= limit {
			return
		}
		u8 := loadU64LE(sBase, uintptr(absPos))
		u4 := uint32(u8)
		rel1 := uint32(absPos - base + 1)

		h3Hash := (u4 & 0xFFFFFF) * 0x1E35A7BD
		b3 := (h3Hash >> h3Shift) << 1
		p3 := ptrU32(h3Base, b3)
		*ptrU32(h3Base, b3+1) = *p3
		*p3 = (h3Hash << chainRelBits) | rel1

		h4 := u4 * 0x9E3779B1
		bOff := (h4 >> h4Shift) << 2
		bktPtr := (*[4]uint32)(unsafe.Pointer(ptrU32(bkt4Base, bOff)))
		b := *bktPtr
		*bktPtr = [4]uint32{b[1], b[2], b[3], (h4 << chainRelBits) | rel1}

		h8Hash := u8 * 0xBF58476D1CE4E5B9
		b8 := uint32(h8Hash>>h8Shift) << 1
		p8 := ptrU32(h8Base, b8)
		*ptrU32(h8Base, b8+1) = *p8
		*p8 = (uint32(h8Hash) << chainRelBits) | rel1
	}

	denseStart := max(warmStart, blockStart-32768)
	for p := (warmStart + 3) &^ 3; p < denseStart; p += 4 {
		insert(p)
	}
	for p := denseStart; p < blockStart; p += 2 {
		insert(p)
	}

	lenExtraCostQ2 := func(ml int) int {
		if ml < 14 {
			return 0
		}
		rem := ml - 14
		if rem < staticRestDirect {
			return 16
		}
		return 20 + bits.Len32(uint32(rem-staticRestDirect+1))*4
	}

	rep := [4]uint32{1, 4, 8, 16}
	litStart := blockStart
	pos := blockStart

	bestAt := func(p int, curRep [4]uint32) (bestLen int, bestDist uint32, bestKind uint8, bestGain int) {
		if p >= limit {
			return 0, 0, 0, 0
		}
		u8 := loadU64LE(sBase, uintptr(p))
		u4 := uint32(u8)
		u3 := u4 & 0xFFFFFF
		rel1 := uint32(p - base + 1)
		rel1m1 := rel1 - 1

		h3Hash := u3 * 0x1E35A7BD
		b3 := (h3Hash >> h3Shift) << 1
		tag3 := h3Hash << chainRelBits
		p3 := ptrU32(h3Base, b3)
		c3a, c3b := *p3, *ptrU32(h3Base, b3+1)
		*ptrU32(h3Base, b3+1) = c3a
		*p3 = tag3 | rel1

		h4 := u4 * 0x9E3779B1
		bOff := (h4 >> h4Shift) << 2
		tag4 := h4 << chainRelBits
		bktPtr := (*[4]uint32)(unsafe.Pointer(ptrU32(bkt4Base, bOff)))
		b4 := *bktPtr
		*bktPtr = [4]uint32{b4[1], b4[2], b4[3], tag4 | rel1}

		h8Hash := u8 * 0xBF58476D1CE4E5B9
		b8 := uint32(h8Hash>>h8Shift) << 1
		tag8 := uint32(h8Hash) << chainRelBits
		p8 := ptrU32(h8Base, b8)
		h8a, h8b := *p8, *ptrU32(h8Base, b8+1)
		*ptrU32(h8Base, b8+1) = h8a
		*p8 = tag8 | rel1

		for rIdx := range 4 {
			d := int(curRep[rIdx])
			if d > 0 && p >= d && ((loadU32LE(sBase, uintptr(p-d))^u4)&0xFFFFFF) == 0 {
				ml := 3 + matchLenStream(s, p-d+3, p+3, blockEnd)
				gain := ml*22 - (16 + rIdx*3 + lenExtraCostQ2(ml))
				if gain > bestGain {
					bestLen = ml
					bestDist = uint32(d)
					bestKind = uint8(rIdx + 1)
					bestGain = gain
					if ml >= 48 {
						return
					}
				}
			}
		}

		if bestLen < 4 {
			if x := (c3a ^ tag3) - 1; x < rel1m1 {
				if d := int(rel1m1 - x); d <= 12288 && (loadU32LE(sBase, uintptr(p-d))&0xFFFFFF) == u3 {
					ml := 3 + matchLenStream(s, p-d+3, p+3, blockEnd)
					gain := ml*22 - (32 + bits.Len32(uint32(d))*4 + lenExtraCostQ2(ml))
					if gain > bestGain {
						bestLen = ml
						bestDist = uint32(d)
						bestKind = 0
						bestGain = gain
					}
				}
			}
			if bestLen < 4 {
				if x := (c3b ^ tag3) - 1; x < rel1m1 {
					if d := int(rel1m1 - x); d <= 12288 && (loadU32LE(sBase, uintptr(p-d))&0xFFFFFF) == u3 {
						ml := 3 + matchLenStream(s, p-d+3, p+3, blockEnd)
						gain := ml*22 - (32 + bits.Len32(uint32(d))*4 + lenExtraCostQ2(ml))
						if gain > bestGain {
							bestLen = ml
							bestDist = uint32(d)
							bestKind = 0
							bestGain = gain
						}
					}
				}
			}
		}

		guardLen := max(3, bestLen)
		var guardByte byte
		if p+guardLen < blockEnd {
			guardByte = ptrByte(sBase, p+guardLen)
		}
		for slot := 3; slot >= 0; slot-- {
			v := b4[slot]
			if x := (v ^ tag4) - 1; x < rel1m1 {
				cand := base + int(x)
				if p+guardLen < blockEnd && ptrByte(sBase, cand+guardLen) != guardByte {
					continue
				}
				if loadU32LE(sBase, uintptr(cand)) == u4 {
					ml := 4 + matchLenStream(s, cand+4, p+4, blockEnd)
					d := uint32(p - cand)
					gain := ml*22 - (32 + bits.Len32(d)*4 + lenExtraCostQ2(ml))
					if gain > bestGain {
						bestLen = ml
						bestDist = d
						bestKind = 0
						bestGain = gain
						if ml >= 48 {
							return
						}
						if ml > guardLen {
							guardLen = ml
							if p+guardLen < blockEnd {
								guardByte = ptrByte(sBase, p+guardLen)
							}
						}
					}
				}
			}
		}

		if bestLen < 48 {
			if x := (h8a ^ tag8) - 1; x < rel1m1 {
				cand := base + int(x)
				if loadU64LE(sBase, uintptr(cand)) == u8 {
					ml := 8 + matchLenStream(s, cand+8, p+8, blockEnd)
					d := uint32(p - cand)
					gain := ml*22 - (32 + bits.Len32(d)*4 + lenExtraCostQ2(ml))
					if gain > bestGain {
						bestLen = ml
						bestDist = d
						bestKind = 0
						bestGain = gain
					}
				}
			}
			if bestLen < 32 {
				if x := (h8b ^ tag8) - 1; x < rel1m1 {
					cand := base + int(x)
					if loadU64LE(sBase, uintptr(cand)) == u8 {
						ml := 8 + matchLenStream(s, cand+8, p+8, blockEnd)
						d := uint32(p - cand)
						gain := ml*22 - (32 + bits.Len32(d)*4 + lenExtraCostQ2(ml))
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

		if far != nil && bestLen < 64 {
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
					for idx := end; idx > lo && checked < 4; idx-- {
						cand := int(far.positions[idx-1])
						if loadU64LE(sBase, uintptr(cand)) != u8 {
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
						gain := (ml+back)*22 - (32 + bits.Len32(d)*4 + lenExtraCostQ2(ml+back))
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

	for pos < limit {
		ml, dist, kind, gain := bestAt(pos, rep)
		if ml == 0 || gain <= 12 {
			pos += 1 + ((pos - litStart) >> 5)
			continue
		}

		insertedNext := false
		if effort >= 2 && ml < 20 && pos+1 < limit {
			ml2, dist2, kind2, gain2 := bestAt(pos+1, rep)
			insertedNext = true
			if ml2 > 0 && gain2 > gain+10 {
				pos++
				ml, dist, kind = ml2, dist2, kind2
				insertedNext = false
			}
		}

		origPos := pos
		for pos > litStart && pos > int(dist) && ptrByte(sBase, pos-1) == ptrByte(sBase, pos-int(dist)-1) {
			pos--
			ml++
		}

		// Re-check rep match in case a hash/FarIndex match equals a repeat offset.
		if kind == 0 {
			for rIdx := range 4 {
				if dist == rep[rIdx] {
					kind = uint8(rIdx + 1)
					break
				}
			}
		}

		seqs = append(seqs, Sequence{
			litLen: uint32(pos - litStart),
			matLen: uint32(ml),
			dist:   dist,
			kind:   uint32(kind),
		})
		rep = nextRepState(rep, dist, kind)

		endP := pos + ml
		firstIns := origPos + 1
		if insertedNext {
			firstIns = origPos + 2
		}
		if ml <= 16 {
			for p := firstIns; p < endP; p += 2 {
				insert(p)
			}
		} else if ml <= 64 {
			minP := firstIns
			if (minP&3) != 0 && minP < endP {
				insert(minP)
				minP = (minP + 3) &^ 3
			}
			for p := minP; p < endP; p += 4 {
				insert(p)
			}
		} else {
			if firstIns < endP {
				insert(firstIns)
			}
			if endP-2 > firstIns {
				insert(endP - 2)
			}
		}
		pos = endP
		litStart = pos
	}

	ws.seqs = seqs
	return seqs
}

func EncodeStatic(data []byte, ws *Workspace, effort int) []byte {
	return EncodeStaticWindow(data, 0, len(data), nil, ws, effort)
}

func EncodeStaticScratch(data []byte, ws *Workspace, effort int) []byte {
	return EncodeStaticWindowScratch(data, 0, len(data), nil, ws, effort)
}

func EncodeStaticWindow(stream []byte, blockStart, blockEnd int, far *FarIndex, ws *Workspace, effort int) []byte {
	res := EncodeStaticWindowScratch(stream, blockStart, blockEnd, far, ws, effort)
	if len(res) == 0 {
		return nil
	}
	return bytes.Clone(res)
}

// EncodeStaticWindowScratch compresses stream[blockStart:blockEnd] into ws.out using the StaticANS
// 4-state/4-stripe tANS entropy backend over full 32-bit cross-block window + FarIndex LZ sequences.
func EncodeStaticWindowScratch(stream []byte, blockStart, blockEnd int, far *FarIndex, ws *Workspace, effort int) []byte {
	n := blockEnd - blockStart
	if n < 32 {
		return nil
	}
	if ws == nil {
		ws = AcquireWorkspace()
		defer ReleaseWorkspace(ws)
	}
	sw := ensureStaticWS(ws)
	block := stream[blockStart:blockEnd]

	seqs := findSequencesStatic(stream, blockStart, blockEnd, far, ws, effort)

	needOut := min(n/2+256, 2<<20)
	if cap(ws.out) < needOut {
		ws.out = make([]byte, 1, needOut)
	} else {
		ws.out = ws.out[:1]
	}
	out := ws.out
	out[0] = staticMagicByte

	pos := 0
	seqIdx := 0

	appendRestBits := func(rests []byte, rest uint32, extraAcc *uint64, extraBits *uint, extraBytes *[]byte) []byte {
		if rest < staticRestDirect {
			return append(rests, byte(rest))
		}
		v := rest - staticRestDirect + 1
		nb := uint32(31 - bits.LeadingZeros32(v))
		if nb > 24 {
			return nil
		}
		rests = append(rests, byte(staticRestDirect+nb))
		if nb > 0 {
			low := v & ((uint32(1) << nb) - 1)
			*extraAcc |= uint64(low) << *extraBits
			*extraBits += uint(nb)
			if *extraBits >= 32 {
				*extraBytes = append(*extraBytes, byte(*extraAcc), byte(*extraAcc>>8), byte(*extraAcc>>16), byte(*extraAcc>>24))
				*extraAcc >>= 32
				*extraBits -= 32
			}
		}
		return rests
	}

	for pos < n || seqIdx < len(seqs) {
		tokens := sw.tokens[:0]
		litRests := sw.litRests[:0]
		lenRests := sw.lenRests[:0]
		literals := sw.literals[:0]
		litSpans := sw.litSpans[:0]
		distCls := sw.distCls[:0]
		extraBytes := sw.extraBytes[:0]
		var extraAcc uint64
		var extraBits uint

		segStart := pos
		for seqIdx < len(seqs) {
			sq := &seqs[seqIdx]
			if pos > segStart && (pos-segStart)+int(sq.litLen)+int(sq.matLen) > staticSegTarget && len(tokens) > 0 {
				break
			}

			litLen := sq.litLen
			if litLen > 0 {
				literals = append(literals, block[pos:pos+int(litLen)]...)
				litSpans = append(litSpans, [2]uint32{uint32(pos), litLen})
				pos += int(litLen)
			}

			lh := min(litLen, 3)
			mh := min(sq.matLen-minMatch, 11)
			tokens = append(tokens, byte(((mh*5+sq.kind)<<2)|lh))
			if lh == 3 {
				litRests = appendRestBits(litRests, litLen-3, &extraAcc, &extraBits, &extraBytes)
				if litRests == nil {
					return nil
				}
			}
			if mh == 11 {
				lenRests = appendRestBits(lenRests, sq.matLen-14, &extraAcc, &extraBits, &extraBytes)
				if lenRests == nil {
					return nil
				}
			}

			if sq.kind == 0 {
				cls, ebVal, ebCnt := staticDistCodeOf(sq.dist - 1)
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

			pos += int(sq.matLen)
			seqIdx++
			if pos-segStart >= staticSegTarget {
				break
			}
		}

		if seqIdx == len(seqs) && pos < n {
			rem := n - pos
			if pos == segStart {
				take := min(rem, staticSegTarget)
				literals = append(literals, block[pos:pos+take]...)
				litSpans = append(litSpans, [2]uint32{uint32(pos), uint32(take)})
				pos += take
			} else if (pos-segStart)+rem <= staticSegTarget*2 {
				literals = append(literals, block[pos:n]...)
				litSpans = append(litSpans, [2]uint32{uint32(pos), uint32(n - pos)})
				pos = n
			}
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

		useAlign4 := uint32(0)
		segRawLen := uint32(pos - segStart)
		if len(literals) >= 2048 && segRawLen >= 2048 {
			// Sample 4-byte-aligned words from block[segStart:pos] to test true (pos & 3) entropy separation.
			var sh [4][256]uint32
			var shAll [256]uint32
			aStart := (segStart + 3) &^ 3
			aEnd := pos &^ 3
			span := aEnd - aStart
			step := max(4, ((span / 2048) &^ 3))
			if step >= 4 && span >= 256 {
				blkBase := unsafe.Pointer(unsafe.SliceData(block))
				for off := aStart; off+4 <= aEnd; off += step {
					u := loadU32LE(blkBase, uintptr(off))
					sh[0][byte(u)]++
					sh[1][byte(u>>8)]++
					sh[2][byte(u>>16)]++
					sh[3][byte(u>>24)]++
				}
				for k := range 256 {
					shAll[k] = sh[0][k] + sh[1][k] + sh[2][k] + sh[3][k]
				}
				var tmpN [256]uint16
				_, bAll := tansNormalize(&shAll, &tmpN)
				var bSum uint64
				ok4 := true
				for lane := range 4 {
					actL, bL := tansNormalize(&sh[lane], &tmpN)
					if actL == 0 {
						ok4 = false
						break
					}
					bSum += bL
				}
				// Require >= 2.5% bit savings on the aligned sample so 4-table overhead always pays off.
				if ok4 && bSum*1000 < bAll*975 {
					useAlign4 = 1
				}
			}
		}

		out = staticPutUvar(out, (segRawLen<<1)|useAlign4)

		sw.tokens = tokens
		sw.litRests = litRests
		sw.lenRests = lenRests
		sw.literals = literals
		sw.litSpans = litSpans
		sw.distCls = distCls
		sw.extraBytes = extraBytes

		out = encodeStaticStream(out, tokens, false, sw)
		out = encodeStaticStream(out, litRests, false, sw)
		out = encodeStaticStream(out, lenRests, false, sw)
		if useAlign4 == 1 {
			la0 := sw.litAlign[0][:0]
			la1 := sw.litAlign[1][:0]
			la2 := sw.litAlign[2][:0]
			la3 := sw.litAlign[3][:0]
			for _, sp := range litSpans {
				st := int(sp[0])
				ln := int(sp[1])
				for k := range ln {
					at := st + k
					b := block[at]
					switch at & 3 {
					case 0:
						la0 = append(la0, b)
					case 1:
						la1 = append(la1, b)
					case 2:
						la2 = append(la2, b)
					default:
						la3 = append(la3, b)
					}
				}
			}
			sw.litAlign[0], sw.litAlign[1], sw.litAlign[2], sw.litAlign[3] = la0, la1, la2, la3
			out = encodeStaticStream(out, la0, false, sw)
			out = encodeStaticStream(out, la1, false, sw)
			out = encodeStaticStream(out, la2, false, sw)
			out = encodeStaticStream(out, la3, false, sw)
		} else {
			out = encodeStaticStream(out, literals, false, sw)
		}
		out = encodeStaticStream(out, distCls, false, sw)
		out = staticPutUvar(out, uint32(len(extraBytes)))
		out = append(out, extraBytes...)

		if len(out) >= n {
			return nil
		}
	}

	if len(out) >= n {
		return nil
	}
	ws.out = out
	return out
}

func DecodeStatic(src []byte, outLen int, dst []byte, ws *Workspace) ([]byte, bool) {
	out, defs, ok := DecodeStaticWindow(src, 0, outLen, dst, ws)
	if !ok || len(defs) != 0 {
		return nil, false
	}
	return out, true
}

func DecodeStaticWindow(src []byte, blockStart, outLen int, dst []byte, ws *Workspace) ([]byte, []DeferredCopy, bool) {
	out, def, ok, _ := DecodeStaticWindowBudget(src, blockStart, outLen, dst, ws, nil)
	return out, def, ok
}

func DecodeStaticWindowBudget(src []byte, blockStart, outLen int, dst []byte, ws *Workspace, defBudget *atomic.Int64) (out []byte, deferred []DeferredCopy, ok bool, limitExceeded bool) {
	if outLen == 0 {
		return dst[:0], nil, len(src) == 0, false
	}
	if outLen < 0 || len(src) < 2 || src[0] != staticMagicByte {
		return nil, nil, false, false
	}
	if ws == nil {
		ws = AcquireWorkspace()
		defer ReleaseWorkspace(ws)
	}
	sw := ensureStaticWS(ws)
	if cap(dst) < outLen {
		dst = make([]byte, outLen)
	} else {
		dst = dst[:outLen]
	}

	var tBits []uint64
	hasBlockTaint := false
	rep := [4]int{1, 4, 8, 16}

	srcLen := len(src)
	inPos := 1
	outPos := 0

	for outPos < outLen {
		segTagU, p0, ok0 := staticGetUvar(src[:srcLen], inPos)
		segLenU := segTagU >> 1
		useAlign4 := (segTagU & 1) != 0
		if !ok0 || segLenU == 0 || uint64(segLenU) > uint64(outLen-outPos) {
			return nil, nil, false, false
		}
		segLen := int(segLenU)
		segEnd := outPos + segLen

		toks, p1, ok1 := decodeStaticStream(src, p0, srcLen, segLen/3+1, &sw.decToks, sw)
		if !ok1 {
			return nil, nil, false, false
		}
		litR, p2, ok2 := decodeStaticStream(src, p1, srcLen, len(toks), &sw.decLitR, sw)
		if !ok2 {
			return nil, nil, false, false
		}
		lenR, p3, ok3 := decodeStaticStream(src, p2, srcLen, len(toks), &sw.decLenR, sw)
		if !ok3 {
			return nil, nil, false, false
		}
		var lits []byte
		var litsA [4][]byte
		var p4 int
		if useAlign4 {
			maxLane := segLen/4 + 2
			curP := p3
			var totA int
			for lane := range 4 {
				la, np, okA := decodeStaticStream(src, curP, srcLen, maxLane, &sw.decLitsA[lane], sw)
				if !okA {
					return nil, nil, false, false
				}
				litsA[lane] = la
				totA += len(la)
				curP = np
			}
			if totA > segLen {
				return nil, nil, false, false
			}
			p4 = curP
		} else {
			var ok4 bool
			lits, p4, ok4 = decodeStaticStream(src, p3, srcLen, segLen, &sw.decLits, sw)
			if !ok4 {
				return nil, nil, false, false
			}
		}
		dCls, p5, ok5 := decodeStaticStream(src, p4, srcLen, len(toks), &sw.decDCls, sw)
		if !ok5 {
			return nil, nil, false, false
		}
		extraLenU, p6, ok6 := staticGetUvar(src[:srcLen], p5)
		if !ok6 || uint64(extraLenU) > uint64(srcLen-p6) {
			return nil, nil, false, false
		}
		extraLen := int(extraLenU)
		extraStart := p6
		inPos = extraStart + extraLen

		extraBuf := src[extraStart:]
		if srcLen-extraStart < extraLen+staticPadSlack {
			needPad := extraLen + staticPadSlack
			if cap(sw.decPad) < needPad {
				sw.decPad = make([]byte, needPad)
			} else {
				sw.decPad = sw.decPad[:needPad]
			}
			copy(sw.decPad, src[extraStart:inPos])
			clear(sw.decPad[extraLen:])
			extraBuf = sw.decPad
		}

		litPos := 0
		var lpA [4]int
		lLenA := [4]int{len(litsA[0]), len(litsA[1]), len(litsA[2]), len(litsA[3])}
		litRPos := 0
		lenRPos := 0
		dClsPos := 0
		extraBitPos := 0
		maxExtraBits := extraLen * 8
		litsLen := len(lits)
		if useAlign4 {
			litsLen = lLenA[0] + lLenA[1] + lLenA[2] + lLenA[3]
		}

		dstBase := unsafe.Pointer(unsafe.SliceData(dst))
		var litsBase unsafe.Pointer
		if !useAlign4 {
			litsFull := lits[:len(lits)+staticPadSlack]
			litsBase = unsafe.Pointer(unsafe.SliceData(litsFull))
		}
		extraBase := unsafe.Pointer(unsafe.SliceData(extraBuf))

		copyAlign4Lits := func(curOut, count int) bool {
			end := curOut + count
			for curOut < end && (curOut&3) != 0 {
				a := curOut & 3
				if lpA[a] >= lLenA[a] {
					return false
				}
				*(*byte)(unsafe.Add(dstBase, uintptr(curOut))) = litsA[a][lpA[a]]
				lpA[a]++
				curOut++
			}
			q := (end - curOut) >> 2
			if q > 0 {
				p0, p1, p2, p3 := lpA[0], lpA[1], lpA[2], lpA[3]
				if p0+q > lLenA[0] || p1+q > lLenA[1] || p2+q > lLenA[2] || p3+q > lLenA[3] {
					return false
				}
				b0 := unsafe.Pointer(unsafe.SliceData(litsA[0]))
				b1 := unsafe.Pointer(unsafe.SliceData(litsA[1]))
				b2 := unsafe.Pointer(unsafe.SliceData(litsA[2]))
				b3 := unsafe.Pointer(unsafe.SliceData(litsA[3]))
				for k := range q {
					v := uint32(*(*byte)(unsafe.Add(b0, uintptr(p0+k)))) |
						uint32(*(*byte)(unsafe.Add(b1, uintptr(p1+k))))<<8 |
						uint32(*(*byte)(unsafe.Add(b2, uintptr(p2+k))))<<16 |
						uint32(*(*byte)(unsafe.Add(b3, uintptr(p3+k))))<<24
					storeU32LE(dstBase, uintptr(curOut+k*4), v)
				}
				lpA[0], lpA[1], lpA[2], lpA[3] = p0+q, p1+q, p2+q, p3+q
				curOut += q * 4
			}
			for curOut < end {
				a := curOut & 3
				if lpA[a] >= lLenA[a] {
					return false
				}
				*(*byte)(unsafe.Add(dstBase, uintptr(curOut))) = litsA[a][lpA[a]]
				lpA[a]++
				curOut++
			}
			return true
		}

		for _, tk := range toks {
			td := staticTokDecTab[tk]
			if td.valid == 0 {
				return nil, nil, false, false
			}
			litLen := int(td.litHead)
			kind := td.kind
			matHead := int(td.matHead)

			// Fast common-token path when no cross-block taint is active.
			if !hasBlockTaint && litLen < 3 && matHead < 11 && outPos+24 <= segEnd && (!useAlign4 && litPos+8 <= litsLen || useAlign4) {
				var dist int
				if kind == 0 {
					if dClsPos >= len(dCls) {
						return nil, nil, false, false
					}
					cls := dCls[dClsPos]
					dClsPos++
					if int(cls) >= staticMaxDistCls {
						return nil, nil, false, false
					}
					info := staticDistTab[cls]
					var ebVal uint32
					if info.bits > 0 {
						nb := int(info.bits)
						if extraBitPos+nb > maxExtraBits {
							return nil, nil, false, false
						}
						ebVal = uint32(loadU64LE(extraBase, uintptr(extraBitPos>>3))>>uint(extraBitPos&7)) & ((uint32(1) << uint(nb)) - 1)
						extraBitPos += nb
					}
					dist64 := uint64(info.base) + (uint64(ebVal) << 2) + 1
					if dist64 > uint64(blockStart+outPos+litLen) {
						return nil, nil, false, false
					}
					dist = int(dist64)
					rep[0], rep[1], rep[2], rep[3] = dist, rep[0], rep[1], rep[2]
				} else {
					a, b, c, d := rep[0], rep[1], rep[2], rep[3]
					switch kind {
					case 1:
						dist = a
					case 2:
						dist = b
						rep = [4]int{b, a, c, d}
					case 3:
						dist = c
						rep = [4]int{c, a, b, d}
					default:
						dist = d
						rep = [4]int{d, a, b, c}
					}
				}

				if litLen > 0 {
					if !useAlign4 {
						storeU64LE(dstBase, uintptr(outPos), loadU64LE(litsBase, uintptr(litPos)))
					} else {
						a0 := outPos & 3
						if lpA[a0] >= lLenA[a0] {
							return nil, nil, false, false
						}
						*(*byte)(unsafe.Add(dstBase, uintptr(outPos))) = litsA[a0][lpA[a0]]
						lpA[a0]++
						if litLen == 2 {
							a1 := (outPos + 1) & 3
							if lpA[a1] >= lLenA[a1] {
								return nil, nil, false, false
							}
							*(*byte)(unsafe.Add(dstBase, uintptr(outPos+1))) = litsA[a1][lpA[a1]]
							lpA[a1]++
						}
					}
					outPos += litLen
					litPos += litLen
				}
				matLen := minMatch + matHead // 3..13
				if dist <= 0 {
					return nil, nil, false, false
				}
				if dist <= outPos {
					from := outPos - dist
					if dist >= 8 {
						storeU64LE(dstBase, uintptr(outPos), loadU64LE(dstBase, uintptr(from)))
						if matLen > 8 {
							storeU64LE(dstBase, uintptr(outPos+8), loadU64LE(dstBase, uintptr(from+8)))
						}
					} else if dist == 1 {
						pat := uint64(*(*byte)(unsafe.Add(dstBase, uintptr(from)))) * 0x0101010101010101
						storeU64LE(dstBase, uintptr(outPos), pat)
						if matLen > 8 {
							storeU64LE(dstBase, uintptr(outPos+8), pat)
						}
					} else if dist == 4 {
						u32 := loadU32LE(dstBase, uintptr(from))
						pat := uint64(u32) | (uint64(u32) << 32)
						storeU64LE(dstBase, uintptr(outPos), pat)
						if matLen > 8 {
							storeU64LE(dstBase, uintptr(outPos+8), pat)
						}
					} else {
						for k := range matLen {
							*(*byte)(unsafe.Add(dstBase, uintptr(outPos+k))) = *(*byte)(unsafe.Add(dstBase, uintptr(from+k)))
						}
					}
					outPos += matLen
					continue
				}
				// Fall into cross-block deferred taint creation below (`litLen` already copied!).
				absPos := blockStart + outPos
				if dist > absPos {
					return nil, nil, false, false
				}
				hasBlockTaint = true
				nw := taintWordsFor(outLen)
				if cap(ws.taintBits) < nw {
					ws.taintBits = make([]uint64, nw)
				} else {
					ws.taintBits = ws.taintBits[:nw]
					clear(ws.taintBits)
				}
				tBits = ws.taintBits
				clear(dst[outPos : outPos+matLen])
				setTaintBits(tBits, outPos, matLen)
				var okB bool
				deferred, okB = appendDeferred(deferred, uint32(absPos), uint32(absPos-dist), uint32(matLen), defBudget)
				if !okB {
					return nil, nil, false, true
				}
				outPos += matLen
				continue
			}

			if litLen == 3 {
				if litRPos >= len(litR) {
					return nil, nil, false, false
				}
				rb := litR[litRPos]
				litRPos++
				if rb < staticRestDirect {
					litLen += int(rb)
				} else {
					nb := int(rb - staticRestDirect)
					var low uint32
					if nb > 0 {
						if extraBitPos+nb > maxExtraBits {
							return nil, nil, false, false
						}
						low = uint32(loadU64LE(extraBase, uintptr(extraBitPos>>3))>>uint(extraBitPos&7)) & ((uint32(1) << uint(nb)) - 1)
						extraBitPos += nb
					}
					litLen += staticRestDirect + int((uint32(1)<<uint(nb))+low) - 1
				}
			}

			matLen := minMatch + matHead
			if matHead == 11 {
				if lenRPos >= len(lenR) {
					return nil, nil, false, false
				}
				rb := lenR[lenRPos]
				lenRPos++
				if rb < staticRestDirect {
					matLen += int(rb)
				} else {
					nb := int(rb - staticRestDirect)
					var low uint32
					if nb > 0 {
						if extraBitPos+nb > maxExtraBits {
							return nil, nil, false, false
						}
						low = uint32(loadU64LE(extraBase, uintptr(extraBitPos>>3))>>uint(extraBitPos&7)) & ((uint32(1) << uint(nb)) - 1)
						extraBitPos += nb
					}
					matLen += staticRestDirect + int((uint32(1)<<uint(nb))+low) - 1
				}
			}

			if litLen > litsLen-litPos || litLen > segEnd-outPos {
				return nil, nil, false, false
			}
			if litLen > 0 {
				if !useAlign4 {
					if litLen <= 8 && outPos+8 <= segEnd {
						storeU64LE(dstBase, uintptr(outPos), loadU64LE(litsBase, uintptr(litPos)))
					} else {
						copy(dst[outPos:outPos+litLen], lits[litPos:litPos+litLen])
					}
				} else if !copyAlign4Lits(outPos, litLen) {
					return nil, nil, false, false
				}
				outPos += litLen
				litPos += litLen
			}

			absPos := blockStart + outPos
			var dist int
			if kind == 0 {
				if dClsPos >= len(dCls) {
					return nil, nil, false, false
				}
				cls := dCls[dClsPos]
				dClsPos++
				if int(cls) >= staticMaxDistCls {
					return nil, nil, false, false
				}
				info := staticDistTab[cls]
				var ebVal uint32
				if info.bits > 0 {
					nb := int(info.bits)
					if extraBitPos+nb > maxExtraBits {
						return nil, nil, false, false
					}
					ebVal = uint32(loadU64LE(extraBase, uintptr(extraBitPos>>3))>>uint(extraBitPos&7)) & ((uint32(1) << uint(nb)) - 1)
					extraBitPos += nb
				}
				dist64 := uint64(info.base) + (uint64(ebVal) << 2) + 1
				if dist64 == 0 || dist64 > uint64(absPos) {
					return nil, nil, false, false
				}
				dist = int(dist64)
				rep[0], rep[1], rep[2], rep[3] = dist, rep[0], rep[1], rep[2]
			} else {
				a, b, c, d := rep[0], rep[1], rep[2], rep[3]
				switch kind {
				case 1:
					dist = a
				case 2:
					dist = b
					rep = [4]int{b, a, c, d}
				case 3:
					dist = c
					rep = [4]int{c, a, b, d}
				default:
					dist = d
					rep = [4]int{d, a, b, c}
				}
			}

			if dist <= 0 || dist > absPos || matLen > segEnd-outPos {
				return nil, nil, false, false
			}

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
				clear(dst[outPos : outPos+matLen])
				setTaintBits(tBits, outPos, matLen)
				var okB bool
				deferred, okB = appendDeferred(deferred, uint32(absPos), uint32(absPos-dist), uint32(matLen), defBudget)
				if !okB {
					return nil, nil, false, true
				}
			} else if !hasBlockTaint {
				copyMatchFast(dst, outPos, dist, matLen, outLen)
			} else {
				from := outPos - dist
				copyMatchFast(dst, outPos, dist, matLen, outLen)
				checkLen := min(dist, matLen)
				if hasTaintBits(tBits, from, checkLen) {
					copyOverlapTaintBits(tBits, outPos, dist, matLen)
					var okB bool
					deferred, okB = appendDeferred(deferred, uint32(absPos), uint32(absPos-dist), uint32(matLen), defBudget)
					if !okB {
						return nil, nil, false, true
					}
				}
			}
			outPos += matLen
		}

		tailLits := litsLen - litPos
		if tailLits != segEnd-outPos || litRPos != len(litR) || lenRPos != len(lenR) || dClsPos != len(dCls) {
			return nil, nil, false, false
		}
		if (extraBitPos+7)>>3 != extraLen {
			return nil, nil, false, false
		}
		if tailLits > 0 {
			if !useAlign4 {
				copy(dst[outPos:outPos+tailLits], lits[litPos:])
			} else if !copyAlign4Lits(outPos, tailLits) {
				return nil, nil, false, false
			}
			outPos += tailLits
		}
		if useAlign4 && (lpA[0] != lLenA[0] || lpA[1] != lLenA[1] || lpA[2] != lLenA[2] || lpA[3] != lLenA[3]) {
			return nil, nil, false, false
		}
	}

	if inPos != srcLen || outPos != outLen {
		return nil, nil, false, false
	}
	return dst, deferred, true, false
}
