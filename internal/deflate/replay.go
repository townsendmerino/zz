// Package deflate implements lossless RFC-1951 .zip DEFLATE container decomposition
// and bit-exact stream reconstruction using deterministic lazy-LZ77 prediction and
// hash-chain hop-rank distance residual coding.
package deflate

import (
	"archive/zip"
	"bytes"
	"encoding/binary"
	"io"
	"math"
	"math/bits"
)

var (
	lenBase = [29]int{
		3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31,
		35, 43, 51, 59, 67, 83, 99, 115, 131, 163, 195, 227, 258,
	}
	lenExtra = [29]uint8{
		0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2,
		3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0,
	}
	distBase = [30]int{
		1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193,
		257, 385, 513, 769, 1025, 1537, 2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577,
	}
	distExtra = [30]uint8{
		0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6,
		7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13, 13,
	}
	clOrder = [19]int{16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15}

	fixedLitHuff  huffCodec
	fixedDistHuff huffCodec
)

func init() {
	var fl [288]uint8
	for i := 0; i <= 143; i++ {
		fl[i] = 8
	}
	for i := 144; i <= 255; i++ {
		fl[i] = 9
	}
	for i := 256; i <= 279; i++ {
		fl[i] = 7
	}
	for i := 280; i <= 287; i++ {
		fl[i] = 8
	}
	fixedLitHuff, _ = buildHuff(fl[:])

	var fd [32]uint8
	for i := range 32 {
		fd[i] = 5
	}
	fixedDistHuff, _ = buildHuff(fd[:])
}

type bitReader struct {
	data   []byte
	bitPos int
}

func (r *bitReader) remBits() int {
	return len(r.data)*8 - r.bitPos
}

func (r *bitReader) peek16() uint32 {
	byteIdx := r.bitPos >> 3
	bitIdx := uint(r.bitPos & 7)
	var v uint32
	rem := len(r.data) - byteIdx
	if rem >= 4 {
		v = binary.LittleEndian.Uint32(r.data[byteIdx:]) >> bitIdx
	} else {
		for k := range rem {
			v |= uint32(r.data[byteIdx+k]) << uint(8*k)
		}
		v >>= bitIdx
	}
	return v
}

func (r *bitReader) readBits(n int) (uint32, bool) {
	if n == 0 {
		return 0, true
	}
	if r.bitPos+n > len(r.data)*8 {
		return 0, false
	}
	v := r.peek16() & ((uint32(1) << uint(n)) - 1)
	r.bitPos += n
	return v, true
}

func (r *bitReader) alignByte() (padBits uint8, padCount uint8) {
	rem := r.bitPos & 7
	if rem == 0 {
		return 0, 0
	}
	need := 8 - rem
	v, _ := r.readBits(need)
	return uint8(v), uint8(need)
}

type bitWriter struct {
	buf    []byte
	acc    uint64
	nbits  uint
	bitLen int
}

func (w *bitWriter) writeBits(val uint32, n int) {
	if n == 0 {
		return
	}
	w.acc |= uint64(val) << w.nbits
	w.nbits += uint(n)
	w.bitLen += n
	for w.nbits >= 8 {
		w.buf = append(w.buf, byte(w.acc))
		w.acc >>= 8
		w.nbits -= 8
	}
}

func (w *bitWriter) flushBytes() []byte {
	if w.nbits > 0 {
		w.buf = append(w.buf, byte(w.acc))
		w.acc = 0
		w.nbits = 0
	}
	return w.buf
}

func (w *bitWriter) copyBitRange(src []byte, startBit, count int) {
	r := bitReader{data: src, bitPos: startBit}
	left := count
	for left >= 16 {
		v, _ := r.readBits(16)
		w.writeBits(v, 16)
		left -= 16
	}
	if left > 0 {
		v, _ := r.readBits(left)
		w.writeBits(v, left)
	}
}

func bitReverse16(code uint16, length uint8) uint16 {
	return bits.Reverse16(code) >> (16 - length)
}

const fastBits = 9
const fastMask = (1 << fastBits) - 1

type huffCodec struct {
	codes   [288]uint16
	lengths [288]uint8
	nSyms   int
	fast    [1 << fastBits]uint16
	count   [16]int
	first   [16]int
	offs    [16]int
	syms    [288]uint16
	maxLen  int
}

func buildHuff(lengths []uint8) (huffCodec, bool) {
	var h huffCodec
	n := len(lengths)
	h.nSyms = n
	copy(h.lengths[:n], lengths)

	for _, l := range lengths {
		if l > 15 {
			return h, false
		}
		if l > 0 {
			h.count[l]++
			if int(l) > h.maxLen {
				h.maxLen = int(l)
			}
		}
	}
	if h.maxLen == 0 {
		return h, true
	}

	var nextCode [16]int
	code := 0
	totalSyms := 0
	for b := 1; b <= 15; b++ {
		code = (code + h.count[b-1]) << 1
		if code+h.count[b] > (1 << uint(b)) {
			return h, false
		}
		nextCode[b] = code
		h.first[b] = code
		h.offs[b] = totalSyms
		totalSyms += h.count[b]
	}
	var curOff [16]int
	copy(curOff[:], h.offs[:])
	for sym, l := range lengths {
		if l != 0 {
			c := nextCode[l]
			nextCode[l]++
			rev := bitReverse16(uint16(c), l)
			h.codes[sym] = rev
			h.syms[curOff[l]] = uint16(sym)
			curOff[l]++
			if l <= fastBits {
				entry := (uint16(sym) << 5) | uint16(l)
				step := 1 << l
				for idx := int(rev); idx < (1 << fastBits); idx += step {
					h.fast[idx] = entry
				}
			}
		}
	}
	return h, true
}

func (h *huffCodec) decode(r *bitReader) (uint16, bool) {
	if h.maxLen == 0 {
		return 0, false
	}
	rem := r.remBits()
	if rem >= fastBits {
		v := r.peek16()
		entry := h.fast[v&fastMask]
		if entry != 0 {
			bl := int(entry & 31)
			r.bitPos += bl
			return entry >> 5, true
		}
	}
	code := 0
	limit := min(h.maxLen, rem)
	v := r.peek16()
	for b := 1; b <= limit; b++ {
		code = (code << 1) | int((v>>uint(b-1))&1)
		first := h.first[b]
		cnt := h.count[b]
		if code >= first && code-first < cnt {
			r.bitPos += b
			return h.syms[h.offs[b]+(code-first)], true
		}
	}
	return 0, false
}

func (h *huffCodec) encode(w *bitWriter, sym uint16) bool {
	if int(sym) >= h.nSyms || h.lengths[sym] == 0 {
		return false
	}
	w.writeBits(uint32(h.codes[sym]), int(h.lengths[sym]))
	return true
}

func lenToCode(length int) (sym uint16, extra uint32, nbits int) {
	if length == 258 {
		return 285, 0, 0
	}
	for i := 28; i >= 0; i-- {
		if length >= lenBase[i] {
			return uint16(257 + i), uint32(length - lenBase[i]), int(lenExtra[i])
		}
	}
	return 257, 0, 0
}

func distToCode(dist int) (sym uint16, extra uint32, nbits int) {
	for i := 29; i >= 0; i-- {
		if dist >= distBase[i] {
			return uint16(i), uint32(dist - distBase[i]), int(distExtra[i])
		}
	}
	return 0, 0, 0
}

// lzPredictor models deterministic lazy-lookahead LZ77 with 1..15 hash-chain hop-rank residuals.
type lzPredictor struct {
	head       [32768]int32
	prev       [32768]int32
	insertedTo int
	cachePos   int
	cacheL     int
	cacheD     int
	manner     uint8
}

func (p *lzPredictor) reset(manner uint8) {
	p.manner = manner
	for i := range p.head {
		p.head[i] = -1
	}
	p.insertedTo = -1
	p.cachePos = -1
}

func (p *lzPredictor) hashAt(raw []byte, pos int) (uint32, bool) {
	if p.manner == 0 {
		if pos+4 > len(raw) {
			return 0, false
		}
		u := binary.LittleEndian.Uint32(raw[pos:])
		return (u * 0x1e35a7bd) >> (32 - 15), true
	}
	if pos+3 > len(raw) {
		return 0, false
	}
	return ((uint32(raw[pos]) << 10) ^ (uint32(raw[pos+1]) << 5) ^ uint32(raw[pos+2])) & 0x7FFF, true
}

func (p *lzPredictor) insertOnce(raw []byte, pos int) {
	if pos <= p.insertedTo {
		return
	}
	for cur := p.insertedTo + 1; cur <= pos; cur++ {
		h, ok := p.hashAt(raw, cur)
		if ok {
			p.prev[cur&0x7FFF] = p.head[h]
			p.head[h] = int32(cur)
		}
	}
	p.insertedTo = pos
}

func (p *lzPredictor) bestAt(raw []byte, pos int) (bestL, bestD int) {
	h, ok := p.hashAt(raw, pos)
	if !ok {
		return 0, 0
	}
	n := len(raw)
	minM := 4
	if p.manner == 1 {
		minM = 3
	}
	maxL := min(258, n-pos)
	if maxL < minM {
		return 0, 0
	}
	minPos := max(0, pos-32768)
	cur := int(p.head[h])
	steps := 0
	for cur >= minPos && steps < 64 {
		steps++
		if raw[cur+bestL] == raw[pos+bestL] && raw[cur] == raw[pos] && raw[cur+1] == raw[pos+1] {
			l := 2
			for l+8 <= maxL {
				diff := binary.LittleEndian.Uint64(raw[cur+l:]) ^ binary.LittleEndian.Uint64(raw[pos+l:])
				if diff != 0 {
					l += bits.TrailingZeros64(diff) >> 3
					goto checkCand
				}
				l += 8
			}
			for l < maxL && raw[cur+l] == raw[pos+l] {
				l++
			}
		checkCand:
			if l >= minM && l > bestL {
				bestL = l
				bestD = pos - cur
				if bestL == maxL {
					break
				}
			}
		}
		cur = int(p.prev[cur&0x7FFF])
	}
	return bestL, bestD
}

func (p *lzPredictor) findHop(raw []byte, pos, targetDist int) int {
	h, ok := p.hashAt(raw, pos)
	if !ok {
		return 0
	}
	minPos := max(0, pos-32768)
	cur := int(p.head[h])
	for hop := 1; hop <= 15 && cur >= minPos; hop++ {
		if pos-cur == targetDist {
			return hop
		}
		cur = int(p.prev[cur&0x7FFF])
	}
	return 0
}

func (p *lzPredictor) distAtHop(raw []byte, pos, hop int) (int, bool) {
	h, ok := p.hashAt(raw, pos)
	if !ok {
		return 0, false
	}
	minPos := max(0, pos-32768)
	cur := int(p.head[h])
	for step := 1; step < hop && cur >= minPos; step++ {
		cur = int(p.prev[cur&0x7FFF])
	}
	if cur < minPos || cur >= pos {
		return 0, false
	}
	return pos - cur, true
}

func (p *lzPredictor) predictAt(raw []byte, pos int) (int, int) {
	if pos > 0 {
		p.insertOnce(raw, pos-1)
	}
	var l, d int
	if p.cachePos == pos {
		l, d = p.cacheL, p.cacheD
	} else {
		l, d = p.bestAt(raw, pos)
	}
	minM := 4
	if p.manner == 1 {
		minM = 3
	}
	if l < minM || (l == 3 && d > 4096) {
		return 1, 0
	}
	return l, d
}

func (p *lzPredictor) finishPredict(raw []byte, pos, l0, d0 int) (int, int) {
	p.insertOnce(raw, pos)
	if l0 == 1 {
		return 1, 0
	}
	if l0 < 32 && pos+5 <= len(raw) {
		l2, d2 := p.bestAt(raw, pos+1)
		p.cachePos = pos + 1
		p.cacheL = l2
		p.cacheD = d2
		if l2 > l0+1 {
			return 1, 0
		}
	}
	return l0, d0
}

func (p *lzPredictor) advance(raw []byte, pos, count int) {
	if count <= 0 {
		return
	}
	p.insertOnce(raw, pos+count-1)
	if count > 1 {
		p.cachePos = -1
	}
}

func putUvarint(buf *bytes.Buffer, v uint64) {
	var tmp [10]byte
	n := binary.PutUvarint(tmp[:], v)
	buf.Write(tmp[:n])
}

func readUvarint(r *bytes.Reader) (uint64, bool) {
	v, err := binary.ReadUvarint(r)
	return v, err == nil
}

type blockEv struct {
	btype     uint8
	bfinal    uint8
	padBits   uint8
	padCount  uint8
	storedLen uint16
	hdrBitOff int
	hdrBitLen int
}

type tokenEv struct {
	length uint16
	dist   uint16
	use284 bool
}

// CrackDeflate parses a raw DEFLATE stream into uncompressed raw bytes + compact replay notes.
func CrackDeflate(comp []byte, expectedRawLen int, pred *lzPredictor) (rawOut []byte, notes []byte, ok bool) {
	return CrackDeflateCtx(comp, expectedRawLen, pred, nil)
}

// CrackDeflateCtx parses a raw DEFLATE stream into uncompressed raw bytes + compact replay notes,
// aborting promptly if cancelFn reports cancellation.
func CrackDeflateCtx(comp []byte, expectedRawLen int, pred *lzPredictor, cancelFn func() bool) (rawOut []byte, notes []byte, ok bool) {
	if expectedRawLen < 0 || expectedRawLen > 16*1024*1024 {
		return nil, nil, false
	}
	r := bitReader{data: comp}
	raw := make([]byte, 0, min(expectedRawLen, max(1024, len(comp)*2)))
	blocks := make([]blockEv, 0, 8)
	events := make([]tokenEv, 0, min(expectedRawLen/3+16, max(256, len(comp))))
	hasLen3 := false

	for {
		if cancelFn != nil && cancelFn() {
			return nil, nil, false
		}
		hdrStart := r.bitPos
		bfinal, ok1 := r.readBits(1)
		btype, ok2 := r.readBits(2)
		if !ok1 || !ok2 || btype == 3 {
			return nil, nil, false
		}

		if btype == 0 {
			padB, padC := r.alignByte()
			lenVal, ok1 := r.readBits(16)
			nlenVal, ok2 := r.readBits(16)
			if !ok1 || !ok2 || (lenVal^0xFFFF) != nlenVal {
				return nil, nil, false
			}
			byteOff := r.bitPos >> 3
			if int(lenVal) > len(comp)-byteOff || int(lenVal) > expectedRawLen-len(raw) {
				return nil, nil, false
			}
			raw = append(raw, comp[byteOff:byteOff+int(lenVal)]...)
			r.bitPos += int(lenVal) * 8
			blocks = append(blocks, blockEv{
				btype:     0,
				bfinal:    uint8(bfinal),
				padBits:   padB,
				padCount:  padC,
				storedLen: uint16(lenVal),
			})
			events = append(events, tokenEv{length: 0})
		} else {
			var litH, distH *huffCodec
			var dynLit, dynDist huffCodec
			if btype == 1 {
				litH = &fixedLitHuff
				distH = &fixedDistHuff
			} else {
				hlit, ok1 := r.readBits(5)
				hdist, ok2 := r.readBits(5)
				hclen, ok3 := r.readBits(4)
				if !ok1 || !ok2 || !ok3 {
					return nil, nil, false
				}
				numLit := int(hlit) + 257
				numDist := int(hdist) + 1
				numCL := int(hclen) + 4
				if numLit > 286 || numDist > 32 {
					return nil, nil, false
				}
				var clLengths [19]uint8
				for i := range numCL {
					v, okB := r.readBits(3)
					if !okB {
						return nil, nil, false
					}
					clLengths[clOrder[i]] = uint8(v)
				}
				clH, okH := buildHuff(clLengths[:])
				if !okH {
					return nil, nil, false
				}
				var allLengths [320]uint8
				got := 0
				need := numLit + numDist
				for got < need {
					sym, okS := clH.decode(&r)
					if !okS {
						return nil, nil, false
					}
					switch {
					case sym <= 15:
						allLengths[got] = uint8(sym)
						got++
					case sym == 16:
						if got == 0 {
							return nil, nil, false
						}
						rep, okR := r.readBits(2)
						if !okR || got+int(rep)+3 > need {
							return nil, nil, false
						}
						prev := allLengths[got-1]
						for range int(rep) + 3 {
							allLengths[got] = prev
							got++
						}
					case sym == 17:
						rep, okR := r.readBits(3)
						if !okR || got+int(rep)+3 > need {
							return nil, nil, false
						}
						got += int(rep) + 3
					case sym == 18:
						rep, okR := r.readBits(7)
						if !okR || got+int(rep)+11 > need {
							return nil, nil, false
						}
						got += int(rep) + 11
					default:
						return nil, nil, false
					}
				}
				dynLit, okH = buildHuff(allLengths[:numLit])
				if !okH {
					return nil, nil, false
				}
				dynDist, okH = buildHuff(allLengths[numLit:need])
				if !okH {
					return nil, nil, false
				}
				litH = &dynLit
				distH = &dynDist
			}
			hdrEnd := r.bitPos
			blocks = append(blocks, blockEv{
				btype:     uint8(btype),
				bfinal:    uint8(bfinal),
				hdrBitOff: hdrStart,
				hdrBitLen: hdrEnd - hdrStart,
			})
			events = append(events, tokenEv{length: 0})

			for {
				if (len(events)&2047) == 0 && cancelFn != nil && cancelFn() {
					return nil, nil, false
				}
				sym, okS := litH.decode(&r)
				if !okS {
					return nil, nil, false
				}
				if sym < 256 {
					if 1 > expectedRawLen-len(raw) {
						return nil, nil, false
					}
					raw = append(raw, byte(sym))
					events = append(events, tokenEv{length: 1})
				} else if sym == 256 {
					break
				} else {
					idx := int(sym) - 257
					if idx < 0 || idx >= 29 {
						return nil, nil, false
					}
					eb, okE := r.readBits(int(lenExtra[idx]))
					if !okE {
						return nil, nil, false
					}
					ml := lenBase[idx] + int(eb)
					if ml == 3 {
						hasLen3 = true
					}
					use284 := (sym == 284 && eb == 31)

					dSym, okD := distH.decode(&r)
					if !okD || int(dSym) >= 30 {
						return nil, nil, false
					}
					deb, okDE := r.readBits(int(distExtra[dSym]))
					if !okDE {
						return nil, nil, false
					}
					dist := distBase[dSym] + int(deb)
					if dist <= 0 || dist > len(raw) || dist > 32768 || ml > expectedRawLen-len(raw) {
						return nil, nil, false
					}
					o := len(raw)
					if cap(raw)-o < ml {
						grow := make([]byte, o, max(o*2, o+ml+1024))
						copy(grow, raw)
						raw = grow
					}
					raw = raw[:o+ml]
					from := o - dist
					if dist >= ml {
						copy(raw[o:o+ml], raw[from:from+ml])
					} else {
						for k := range ml {
							raw[o+k] = raw[from+k]
						}
					}
					events = append(events, tokenEv{length: uint16(ml), dist: uint16(dist), use284: use284})
				}
			}
		}

		if bfinal != 0 {
			break
		}
	}

	tailPad, tailCount := r.alignByte()
	if r.remBits() != 0 || len(raw) != expectedRawLen {
		return nil, nil, false
	}

	manner := uint8(0)
	if hasLen3 {
		manner = 1
	}
	pred.reset(manner)

	var nb bytes.Buffer
	nb.WriteByte(manner)
	putUvarint(&nb, uint64(len(blocks)))

	rawPos := 0
	evIdx := 0
	blkIdx := 0
	for evIdx < len(events) {
		blk := blocks[blkIdx]
		blkIdx++
		evIdx++
		nb.WriteByte((blk.bfinal & 1) | ((blk.btype & 3) << 1))
		if blk.btype == 0 {
			nb.WriteByte(blk.padCount)
			nb.WriteByte(blk.padBits)
			var sl [2]byte
			binary.LittleEndian.PutUint16(sl[:], blk.storedLen)
			nb.Write(sl[:])
			pred.advance(raw, rawPos, int(blk.storedLen))
			rawPos += int(blk.storedLen)
			continue
		}

		putUvarint(&nb, uint64(blk.hdrBitLen))
		var hdrW bitWriter
		hdrW.copyBitRange(comp, blk.hdrBitOff, blk.hdrBitLen)
		nb.Write(hdrW.flushBytes())

		tokStart := evIdx
		for evIdx < len(events) && events[evIdx].length != 0 {
			evIdx++
		}
		blockToks := events[tokStart:evIdx]
		putUvarint(&nb, uint64(len(blockToks)))

		var okRun uint64
		var mismatchBuf bytes.Buffer
		var mismatchCnt uint64

		for tokIdx, tk := range blockToks {
			if (tokIdx&2047) == 0 && cancelFn != nil && cancelFn() {
				return nil, nil, false
			}
			tkLen := int(tk.length)
			tkDist := int(tk.dist)
			l0, d0 := pred.predictAt(raw, rawPos)
			hop := 0
			if tkLen > 1 {
				hop = pred.findHop(raw, rawPos, tkDist)
			}
			pLen, pDist := pred.finishPredict(raw, rawPos, l0, d0)

			if !tk.use284 && tkLen == pLen && (tkLen == 1 || tkDist == pDist) {
				okRun++
			} else {
				mismatchCnt++
				putUvarint(&mismatchBuf, okRun)
				okRun = 0
				encodeDistCode := func() {
					if tkDist == d0 && d0 != 0 {
						putUvarint(&mismatchBuf, 0)
					} else if hop > 0 {
						putUvarint(&mismatchBuf, uint64(hop))
					} else {
						putUvarint(&mismatchBuf, uint64(15+tkDist))
					}
				}
				if tkLen == 1 {
					putUvarint(&mismatchBuf, 0)
				} else if tk.use284 {
					putUvarint(&mismatchBuf, 1)
					encodeDistCode()
				} else {
					putUvarint(&mismatchBuf, uint64(tkLen-1))
					encodeDistCode()
				}
			}
			pred.advance(raw, rawPos, tkLen)
			rawPos += tkLen
		}
		putUvarint(&nb, mismatchCnt)
		nb.Write(mismatchBuf.Bytes())
	}

	nb.WriteByte(tailCount)
	nb.WriteByte(tailPad)
	notesBytes := nb.Bytes()
	if len(notesBytes)*20 >= len(comp)*11 {
		return nil, nil, false
	}

	rebuilt, okR := ReplayDeflate(raw, notesBytes, len(comp), pred, cancelFn)
	if !okR || !bytes.Equal(rebuilt, comp) {
		return nil, nil, false
	}
	return raw, notesBytes, true
}

// ReplayDeflate reconstructs the bit-exact original DEFLATE stream from raw bytes + notes.
func ReplayDeflate(raw []byte, notes []byte, maxCompBytes int, pred *lzPredictor, cancelFn func() bool) ([]byte, bool) {
	nr := bytes.NewReader(notes)
	manner, err := nr.ReadByte()
	if err != nil || manner > 1 {
		return nil, false
	}
	numBlocks, ok := readUvarint(nr)
	if !ok || numBlocks > 1<<20 {
		return nil, false
	}

	pred.reset(manner)
	var w bitWriter
	initCap := len(raw)/2 + 64
	if maxCompBytes > 0 && initCap > maxCompBytes+16 {
		initCap = maxCompBytes + 16
	}
	w.buf = make([]byte, 0, initCap)
	rawPos := 0

	for range numBlocks {
		if cancelFn != nil && cancelFn() {
			return nil, false
		}
		tag, err := nr.ReadByte()
		if err != nil {
			return nil, false
		}
		bfinal := tag & 1
		btype := (tag >> 1) & 3
		if btype == 3 {
			return nil, false
		}
		if btype == 0 {
			padCByte, err1 := nr.ReadByte()
			padBByte, err2 := nr.ReadByte()
			if err1 != nil || err2 != nil || padCByte > 7 {
				return nil, false
			}
			var sl [2]byte
			if _, err := io.ReadFull(nr, sl[:]); err != nil {
				return nil, false
			}
			sLen := int(binary.LittleEndian.Uint16(sl[:]))
			if sLen > len(raw)-rawPos {
				return nil, false
			}
			w.writeBits(uint32(bfinal), 1)
			w.writeBits(0, 2)
			if padCByte > 0 {
				w.writeBits(uint32(padBByte), int(padCByte))
			}
			w.writeBits(uint32(sLen), 16)
			w.writeBits(uint32(sLen)^0xFFFF, 16)
			_ = w.flushBytes()
			if maxCompBytes > 0 && sLen > maxCompBytes-len(w.buf) {
				return nil, false
			}
			w.buf = append(w.buf, raw[rawPos:rawPos+sLen]...)
			w.bitLen += sLen * 8
			pred.advance(raw, rawPos, sLen)
			rawPos += sLen
			continue
		}

		hdrBitLenU, ok := readUvarint(nr)
		if !ok || hdrBitLenU < 3 || hdrBitLenU > 65536 {
			return nil, false
		}
		hdrBitLen := int(hdrBitLenU)
		hdrBytes := make([]byte, (hdrBitLen+7)>>3)
		if _, err := io.ReadFull(nr, hdrBytes); err != nil {
			return nil, false
		}

		w.copyBitRange(hdrBytes, 0, hdrBitLen)
		var litH, distH *huffCodec
		var dynLit, dynDist huffCodec
		if btype == 1 {
			litH = &fixedLitHuff
			distH = &fixedDistHuff
		} else {
			hr := bitReader{data: hdrBytes, bitPos: 3}
			hlit, ok1 := hr.readBits(5)
			hdist, ok2 := hr.readBits(5)
			hclen, ok3 := hr.readBits(4)
			if !ok1 || !ok2 || !ok3 {
				return nil, false
			}
			numLit := int(hlit) + 257
			numDist := int(hdist) + 1
			numCL := int(hclen) + 4
			if numLit > 286 || numDist > 32 {
				return nil, false
			}
			var clLengths [19]uint8
			for i := range numCL {
				v, okB := hr.readBits(3)
				if !okB {
					return nil, false
				}
				clLengths[clOrder[i]] = uint8(v)
			}
			clH, okH := buildHuff(clLengths[:])
			if !okH {
				return nil, false
			}
			var allLengths [320]uint8
			got := 0
			need := numLit + numDist
			for got < need {
				sym, okS := clH.decode(&hr)
				if !okS {
					return nil, false
				}
				switch {
				case sym <= 15:
					allLengths[got] = uint8(sym)
					got++
				case sym == 16:
					rep, okR := hr.readBits(2)
					if !okR || got == 0 || got+int(rep)+3 > need {
						return nil, false
					}
					prev := allLengths[got-1]
					for range int(rep) + 3 {
						allLengths[got] = prev
						got++
					}
				case sym == 17:
					rep, okR := hr.readBits(3)
					if !okR || got+int(rep)+3 > need {
						return nil, false
					}
					got += int(rep) + 3
				case sym == 18:
					rep, okR := hr.readBits(7)
					if !okR || got+int(rep)+11 > need {
						return nil, false
					}
					got += int(rep) + 11
				}
			}
			dynLit, okH = buildHuff(allLengths[:numLit])
			if !okH {
				return nil, false
			}
			dynDist, okH = buildHuff(allLengths[numLit:need])
			if !okH {
				return nil, false
			}
			litH = &dynLit
			distH = &dynDist
		}

		numToks, ok1 := readUvarint(nr)
		numMis, ok2 := readUvarint(nr)
		if !ok1 || !ok2 || numMis > numToks || numToks > uint64(len(raw)-rawPos) {
			return nil, false
		}

		misLeft := numMis
		var skipUntilMis uint64
		hasNextMis := false
		if misLeft > 0 {
			skipUntilMis, ok = readUvarint(nr)
			if !ok {
				return nil, false
			}
			hasNextMis = true
		}

		for tokIdx := range numToks {
			if (tokIdx & 2047) == 0 {
				if cancelFn != nil && cancelFn() {
					return nil, false
				}
				if maxCompBytes > 0 && len(w.buf) > maxCompBytes {
					return nil, false
				}
			}
			if rawPos >= len(raw) {
				return nil, false
			}
			l0, d0 := pred.predictAt(raw, rawPos)
			var useLen, useDist int
			use284 := false

			if hasNextMis && skipUntilMis == 0 {
				code, okC := readUvarint(nr)
				if !okC {
					return nil, false
				}
				decodeDistCode := func() (int, bool) {
					dc, okD := readUvarint(nr)
					if !okD {
						return 0, false
					}
					if dc == 0 {
						if d0 <= 0 {
							return 0, false
						}
						return d0, true
					}
					if dc <= 15 {
						return pred.distAtHop(raw, rawPos, int(dc))
					}
					d := dc - 15
					if d > 32768 {
						return 0, false
					}
					return int(d), true
				}
				if code == 0 {
					useLen = 1
				} else if code == 1 {
					useLen = 258
					use284 = true
					d, okD := decodeDistCode()
					if !okD {
						return nil, false
					}
					useDist = d
				} else {
					if code > 257 {
						return nil, false
					}
					useLen = int(code) + 1
					d, okD := decodeDistCode()
					if !okD {
						return nil, false
					}
					useDist = d
				}
				_, _ = pred.finishPredict(raw, rawPos, l0, d0)
				misLeft--
				if misLeft > 0 {
					skipUntilMis, ok = readUvarint(nr)
					if !ok {
						return nil, false
					}
				} else {
					hasNextMis = false
				}
			} else {
				pLen, pDist := pred.finishPredict(raw, rawPos, l0, d0)
				if hasNextMis {
					skipUntilMis--
				}
				useLen, useDist = pLen, pDist
			}

			if useLen == 1 {
				if !litH.encode(&w, uint16(raw[rawPos])) {
					return nil, false
				}
			} else {
				if useLen > len(raw)-rawPos || useDist <= 0 || useDist > rawPos {
					return nil, false
				}
				var lSym uint16
				var lExt uint32
				var lBits int
				if use284 {
					lSym, lExt, lBits = 284, 31, 5
				} else {
					lSym, lExt, lBits = lenToCode(useLen)
				}
				if !litH.encode(&w, lSym) {
					return nil, false
				}
				if lBits > 0 {
					w.writeBits(lExt, lBits)
				}
				dSym, dExt, dBits := distToCode(useDist)
				if !distH.encode(&w, dSym) {
					return nil, false
				}
				if dBits > 0 {
					w.writeBits(dExt, dBits)
				}
			}
			pred.advance(raw, rawPos, useLen)
			rawPos += useLen
		}
		if !litH.encode(&w, 256) {
			return nil, false
		}
	}

	tailCByte, err1 := nr.ReadByte()
	tailBByte, err2 := nr.ReadByte()
	if err1 != nil || err2 != nil || tailCByte > 7 || nr.Len() != 0 || rawPos != len(raw) {
		return nil, false
	}
	if tailCByte > 0 {
		w.writeBits(uint32(tailBByte), int(tailCByte))
	}
	out := w.flushBytes()
	if maxCompBytes > 0 && len(out) > maxCompBytes {
		return nil, false
	}
	return out, true
}

// MemberRecord records one cracked DEFLATE stream inside a .zip file.
type MemberRecord struct {
	CompOffset uint32
	CompSize   uint32
	RawOffset  uint32
	RawSize    uint32
	NoteOffset uint32
	NoteSize   uint32
}

const MaxZipMembers = 1 << 18

type OpenedZip struct {
	Skeleton []byte
	RawData  []byte
	Notes    []byte
	Members  []MemberRecord
	OrigSize uint32
}

func maxZipSafeBytes() int64 {
	return int64(min(uint64(math.MaxUint32), uint64(math.MaxInt)) - (1 << 20))
}

// EstimateZipRawBytes scans zipBytes's central directory and returns the maximum raw+working
// byte budget needed to crack eligible DEFLATE members (up to capBytes), or 0 if ineligible.
func EstimateZipRawBytes(zipBytes []byte, capBytes int64) (rawCap int64, peakExtra int64) {
	if capBytes <= 0 || len(zipBytes) < 30 || uint64(len(zipBytes)) > 1<<30 || binary.LittleEndian.Uint32(zipBytes[:4]) != 0x04034b50 {
		return 0, 0
	}
	capBytes = min(capBytes, maxZipSafeBytes())
	zr, err := zip.NewReader(bytes.NewReader(zipBytes), int64(len(zipBytes)))
	if err != nil || len(zr.File) == 0 {
		return 0, 0
	}
	var sumRaw int64
	var maxMember int64
	count := 0
	for _, f := range zr.File {
		if count >= MaxZipMembers {
			break
		}
		if f.Method != zip.Deflate || f.CompressedSize64 < 48 || f.UncompressedSize64 > 16*1024*1024 {
			continue
		}
		u := int64(f.UncompressedSize64)
		// Each member uses u bytes in RawData plus ~6 bytes/token transient during CrackDeflate.
		if sumRaw+u > capBytes {
			break
		}
		sumRaw += u
		if u > maxMember {
			maxMember = u
		}
		count++
	}
	if sumRaw == 0 {
		return 0, 0
	}
	// Peak retained + transient budget: RawData (sumRaw) + Notes (~len(zip)) + transient tokenEv (~maxMember*6)
	peak := sumRaw + int64(len(zipBytes)) + maxMember*6
	return sumRaw, peak
}

func TryOpenZip(zipBytes []byte, maxRawBudget int64) (*OpenedZip, bool) {
	return TryOpenZipCtx(zipBytes, maxRawBudget, nil)
}

func TryOpenZipCtx(zipBytes []byte, maxRawBudget int64, cancelFn func() bool) (*OpenedZip, bool) {
	if len(zipBytes) < 30 || uint64(len(zipBytes)) > 1<<30 || binary.LittleEndian.Uint32(zipBytes[:4]) != 0x04034b50 {
		return nil, false
	}
	safeCap := maxZipSafeBytes()
	if maxRawBudget <= 0 || maxRawBudget > safeCap {
		maxRawBudget = safeCap
	}
	zr, err := zip.NewReader(bytes.NewReader(zipBytes), int64(len(zipBytes)))
	if err != nil || len(zr.File) == 0 {
		return nil, false
	}

	var (
		members []MemberRecord
		rawBuf  bytes.Buffer
		noteBuf bytes.Buffer
		pred    lzPredictor
		prevEnd uint64
	)

	for _, f := range zr.File {
		if cancelFn != nil && cancelFn() {
			return nil, false
		}
		if len(members) >= MaxZipMembers {
			break
		}
		if f.Method != zip.Deflate || f.CompressedSize64 < 48 || f.UncompressedSize64 > 16*1024*1024 {
			continue
		}
		if maxRawBudget > 0 && int64(rawBuf.Len())+int64(f.UncompressedSize64) > maxRawBudget {
			break
		}
		dataOff, err := f.DataOffset()
		if err != nil || dataOff < 0 {
			continue
		}
		cStart := uint64(dataOff)
		if cStart < prevEnd || cStart > uint64(len(zipBytes)) || f.CompressedSize64 > uint64(len(zipBytes))-cStart {
			continue
		}
		cEnd := cStart + f.CompressedSize64
		// Advance prevEnd even if CrackDeflate declines this member so crafted central
		// directories with thousands of entries pointing at the same offset fail in O(1).
		prevEnd = cEnd
		compSlice := zipBytes[cStart:cEnd]

		rawBytes, notes, ok := CrackDeflateCtx(compSlice, int(f.UncompressedSize64), &pred, cancelFn)
		if !ok {
			continue
		}

		rawOff := uint32(rawBuf.Len())
		rawBuf.Write(rawBytes)
		noteOff := uint32(noteBuf.Len())
		noteBuf.Write(notes)

		members = append(members, MemberRecord{
			CompOffset: uint32(cStart),
			CompSize:   uint32(f.CompressedSize64),
			RawOffset:  rawOff,
			RawSize:    uint32(len(rawBytes)),
			NoteOffset: noteOff,
			NoteSize:   uint32(len(notes)),
		})
	}

	if len(members) == 0 {
		return nil, false
	}

	var skel bytes.Buffer
	cursor := uint32(0)
	for _, m := range members {
		if m.CompOffset > cursor {
			skel.Write(zipBytes[cursor:m.CompOffset])
		}
		cursor = m.CompOffset + m.CompSize
	}
	if int(cursor) < len(zipBytes) {
		skel.Write(zipBytes[cursor:])
	}

	return &OpenedZip{
		Skeleton: skel.Bytes(),
		RawData:  rawBuf.Bytes(),
		Notes:    noteBuf.Bytes(),
		Members:  members,
		OrigSize: uint32(len(zipBytes)),
	}, true
}

func ReconstructZip(oz *OpenedZip, cancelFn func() bool) ([]byte, bool) {
	out := make([]byte, 0, oz.OrigSize)
	skelPos := 0
	origCursor := uint32(0)
	var pred lzPredictor

	for _, m := range oz.Members {
		if cancelFn != nil && cancelFn() {
			return nil, false
		}
		if m.CompOffset < origCursor || m.CompOffset > oz.OrigSize || m.CompSize > oz.OrigSize-m.CompOffset {
			return nil, false
		}
		gap := int(m.CompOffset - origCursor)
		if gap > len(oz.Skeleton)-skelPos {
			return nil, false
		}
		out = append(out, oz.Skeleton[skelPos:skelPos+gap]...)
		skelPos += gap

		if m.RawOffset > uint32(len(oz.RawData)) || m.RawSize > uint32(len(oz.RawData))-m.RawOffset ||
			m.NoteOffset > uint32(len(oz.Notes)) || m.NoteSize > uint32(len(oz.Notes))-m.NoteOffset {
			return nil, false
		}
		rawSlice := oz.RawData[m.RawOffset : m.RawOffset+m.RawSize]
		noteSlice := oz.Notes[m.NoteOffset : m.NoteOffset+m.NoteSize]

		compBytes, ok := ReplayDeflate(rawSlice, noteSlice, int(m.CompSize), &pred, cancelFn)
		if !ok || uint64(len(compBytes)) != uint64(m.CompSize) {
			return nil, false
		}
		out = append(out, compBytes...)
		origCursor = m.CompOffset + m.CompSize
	}

	rem := int(oz.OrigSize - origCursor)
	if rem != len(oz.Skeleton)-skelPos {
		return nil, false
	}
	out = append(out, oz.Skeleton[skelPos:]...)
	if uint64(len(out)) != uint64(oz.OrigSize) {
		return nil, false
	}
	return out, true
}
