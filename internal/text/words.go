package text

import (
	"bytes"
	"cmp"
	"encoding/binary"
	"slices"
)

const (
	decKindLit    uint8 = 0
	decKindSingle uint8 = 1
	decKindPrefix uint8 = 2
	decKindEsc    uint8 = 3
)

var wordChar = func() [256]uint8 {
	var t [256]uint8
	for b := 'a'; b <= 'z'; b++ {
		t[b] = 3
	}
	for b := 'A'; b <= 'Z'; b++ {
		t[b] = 3
	}
	t['_'] = 3
	for b := '0'; b <= '9'; b++ {
		t[b] = 2
	}
	return t
}()

type encSlot struct {
	hash  uint64
	word  []byte
	code0 byte
	code1 byte
	cLen  uint8
}

// WordDict replaces frequent identifier/prose tokens with unused 1-byte and 2-byte codes,
// including implied trailing-space variants for top tokens. 100% lossless on arbitrary bytes.
type WordDict struct {
	single    [][]byte
	singleTok []byte
	twoPrefix []byte
	twoWords  [][256][]byte
	escByte   byte
	hasEsc    bool

	encSlots []encSlot
	encMask  uint64
	special  [256]bool

	decKind      [256]uint8
	singleLookup [256][]byte
	prefIdx      [256]uint8
}

func isWordStart(b byte) bool { return (wordChar[b] & 1) != 0 }
func isWordCont(b byte) bool  { return (wordChar[b] & 2) != 0 }

const (
	fnvOffset64 = 14695981039346656037
	fnvPrime64  = 1099511628211
)

func hashBytes64(b []byte) uint64 {
	h := uint64(fnvOffset64)
	for _, c := range b {
		h ^= uint64(c)
		h *= fnvPrime64
	}
	return h
}

type wordCand struct {
	off   uint32
	wlen  uint16
	count int
	gain  int
}

type countSlot struct {
	hash  uint64
	off   uint32
	wlen  uint16
	count uint32
}

func BuildWordDict(sample []byte) (*WordDict, []byte) {
	if len(sample) < 512 {
		return nil, nil
	}
	var h0, h1, h2, h3 [256]uint32
	n := len(sample)
	hi := 0
	for ; hi+4 <= n; hi += 4 {
		u := binary.LittleEndian.Uint32(sample[hi:])
		h0[byte(u)]++
		h1[byte(u>>8)]++
		h2[byte(u>>16)]++
		h3[byte(u>>24)]++
	}
	for ; hi < n; hi++ {
		h0[sample[hi]]++
	}
	var unused []byte
	for b := range 256 {
		if h0[b]+h1[b]+h2[b]+h3[b] == 0 && !isWordCont(byte(b)) {
			unused = append(unused, byte(b))
		}
	}
	if len(unused) < 24 {
		return nil, nil
	}

	tabSize := 16384
	slots := make([]countSlot, tabSize)
	mask := uint64(tabSize - 1)
	used := 0

	growTable := func() {
		newSize := len(slots) * 2
		newMask := uint64(newSize - 1)
		ns := make([]countSlot, newSize)
		for i := range slots {
			sl := slots[i]
			if sl.count == 0 {
				continue
			}
			idx := sl.hash & newMask
			for ns[idx].count != 0 {
				idx = (idx + 1) & newMask
			}
			ns[idx] = sl
		}
		slots = ns
		mask = newMask
	}

	addTok := func(start, end int, h uint64) {
		wlen := end - start
		tok := sample[start:end]
		idx := h & mask
		for {
			sl := &slots[idx]
			if sl.count == 0 {
				sl.hash = h
				sl.off = uint32(start)
				sl.wlen = uint16(wlen)
				sl.count = 1
				used++
				if used*2 >= len(slots) {
					growTable()
				}
				return
			}
			if sl.hash == h && int(sl.wlen) == wlen && bytes.Equal(sample[sl.off:int(sl.off)+wlen], tok) {
				sl.count++
				return
			}
			idx = (idx + 1) & mask
		}
	}

	stepChunk := 65536
	stride := 1
	if n > 2*1024*1024 {
		stride = n / (2 * 1024 * 1024)
	}
	for chunkStart := 0; chunkStart < n; chunkStart += stepChunk * stride {
		chunkEnd := min(chunkStart+stepChunk, n)
		i := chunkStart
		for i < chunkEnd {
			b := sample[i]
			if (wordChar[b] & 1) == 0 {
				i++
				continue
			}
			start := i
			h := (uint64(fnvOffset64) ^ uint64(b)) * fnvPrime64
			i++
			limit := min(chunkEnd, start+32)
			for i < limit {
				c := sample[i]
				if (wordChar[c] & 2) == 0 {
					break
				}
				h = (h ^ uint64(c)) * fnvPrime64
				i++
			}
			wLen := i - start
			if wLen >= 2 {
				if i < chunkEnd && sample[i] == ' ' && wLen <= 24 {
					h = (h ^ ' ') * fnvPrime64
					addTok(start, i+1, h)
				} else {
					addTok(start, i, h)
				}
			}
		}
	}

	escByte := unused[0]
	rem := unused[1:]
	numPrefix := min(12, len(rem)/4)
	prefixes := rem[:numPrefix]
	singles := rem[numPrefix:]

	cands := make([]wordCand, 0, min(used, 4096))
	for i := range slots {
		sl := &slots[i]
		if sl.count == 0 {
			continue
		}
		scaledCnt := int(sl.count) * stride
		if scaledCnt < 4 {
			continue
		}
		wLen := int(sl.wlen)
		gain1 := scaledCnt*(wLen-1) - (wLen + 2)
		if gain1 > 16 {
			cands = append(cands, wordCand{
				off:   sl.off,
				wlen:  sl.wlen,
				count: scaledCnt,
				gain:  gain1,
			})
		}
	}
	slices.SortFunc(cands, func(a, b wordCand) int {
		if c := cmp.Compare(b.gain, a.gain); c != 0 {
			return c
		}
		return bytes.Compare(sample[a.off:int(a.off)+int(a.wlen)], sample[b.off:int(b.off)+int(b.wlen)])
	})
	if len(cands) < 16 {
		return nil, nil
	}

	d := &WordDict{
		escByte:  escByte,
		hasEsc:   true,
		twoWords: make([][256][]byte, len(prefixes)),
	}
	d.special[escByte] = true
	d.decKind[escByte] = decKindEsc

	nSingle := min(len(singles), len(cands))
	maxTotal := min(len(cands), nSingle+len(prefixes)*256)
	encSize := 64
	for encSize < maxTotal*2 {
		encSize <<= 1
	}
	d.encSlots = make([]encSlot, encSize)
	d.encMask = uint64(encSize - 1)
	insertEnc := func(w []byte, c0, c1 byte, cLen uint8) {
		h := hashBytes64(w)
		idx := h & d.encMask
		for d.encSlots[idx].cLen != 0 {
			idx = (idx + 1) & d.encMask
		}
		d.encSlots[idx] = encSlot{hash: h, word: w, code0: c0, code1: c1, cLen: cLen}
	}

	arenaCap := 0
	for i := range nSingle {
		arenaCap += int(cands[i].wlen)
	}
	for i := nSingle; i < len(cands); i++ {
		wLen := int(cands[i].wlen)
		if wLen >= 3 && cands[i].count*(wLen-2)-(wLen+2) > 16 {
			arenaCap += wLen
		}
	}
	arena := make([]byte, 0, arenaCap)
	allocWord := func(src []byte) []byte {
		st := len(arena)
		arena = append(arena, src...)
		return arena[st:len(arena):len(arena)]
	}

	d.single = make([][]byte, nSingle)
	d.singleTok = make([]byte, nSingle)
	for i := range nSingle {
		code := singles[i]
		c := cands[i]
		w := allocWord(sample[c.off : int(c.off)+int(c.wlen)])
		d.single[i] = w
		d.singleTok[i] = code
		d.special[code] = true
		d.decKind[code] = decKindSingle
		d.singleLookup[code] = w
		insertEnc(w, code, 0, 1)
	}

	d.twoPrefix = append([]byte(nil), prefixes...)
	for i, p := range prefixes {
		d.special[p] = true
		d.decKind[p] = decKindPrefix
		d.prefIdx[p] = uint8(i)
	}
	pIdx, sIdx := 0, 0
	var twoList [][]byte
	for i := nSingle; i < len(cands) && pIdx < len(prefixes); i++ {
		c := cands[i]
		wLen := int(c.wlen)
		if wLen < 3 {
			continue
		}
		gain2 := c.count*(wLen-2) - (wLen + 2)
		if gain2 <= 16 {
			continue
		}
		wb := allocWord(sample[c.off : int(c.off)+wLen])
		d.twoWords[pIdx][sIdx] = wb
		insertEnc(wb, prefixes[pIdx], byte(sIdx), 2)
		twoList = append(twoList, wb)
		sIdx++
		if sIdx == 256 {
			sIdx = 0
			pIdx++
		}
	}

	var buf bytes.Buffer
	buf.WriteByte(escByte)
	buf.WriteByte(byte(len(d.single)))
	buf.Write(d.singleTok)
	for _, w := range d.single {
		buf.WriteByte(byte(len(w)))
		buf.Write(w)
	}
	buf.WriteByte(byte(len(d.twoPrefix)))
	buf.Write(d.twoPrefix)
	var cntBuf [2]byte
	binary.LittleEndian.PutUint16(cntBuf[:], uint16(len(twoList)))
	buf.Write(cntBuf[:])
	for _, w := range twoList {
		buf.WriteByte(byte(len(w)))
		buf.Write(w)
	}
	return d, buf.Bytes()
}

func ParseWordDict(raw []byte) (*WordDict, bool) {
	if len(raw) < 3 {
		return nil, false
	}
	arena := make([]byte, len(raw))
	copy(arena, raw)

	pos := 0
	esc := arena[pos]
	nSingle := int(arena[pos+1])
	pos += 2
	if len(arena)-pos < nSingle {
		return nil, false
	}
	d := &WordDict{
		escByte:   esc,
		hasEsc:    true,
		single:    make([][]byte, nSingle),
		singleTok: arena[pos : pos+nSingle : pos+nSingle],
	}
	d.special[esc] = true
	d.decKind[esc] = decKindEsc
	pos += nSingle
	for i := range nSingle {
		if pos >= len(arena) {
			return nil, false
		}
		wl := int(arena[pos])
		pos++
		if wl == 0 || len(arena)-pos < wl {
			return nil, false
		}
		tok := d.singleTok[i]
		if d.special[tok] {
			return nil, false
		}
		w := arena[pos : pos+wl : pos+wl]
		d.single[i] = w
		d.special[tok] = true
		d.decKind[tok] = decKindSingle
		d.singleLookup[tok] = w
		pos += wl
	}
	if pos >= len(arena) {
		return nil, false
	}
	nPref := int(arena[pos])
	pos++
	if len(arena)-pos < nPref+2 {
		return nil, false
	}
	d.twoPrefix = arena[pos : pos+nPref : pos+nPref]
	for i, p := range d.twoPrefix {
		if d.special[p] {
			return nil, false
		}
		d.special[p] = true
		d.decKind[p] = decKindPrefix
		d.prefIdx[p] = uint8(i)
	}
	pos += nPref
	nTwo := int(binary.LittleEndian.Uint16(arena[pos:]))
	pos += 2
	if nTwo > nPref*256 {
		return nil, false
	}
	needPref := (nTwo + 255) / 256
	d.twoWords = make([][256][]byte, needPref)
	pIdx, sIdx := 0, 0
	for range nTwo {
		if pos >= len(arena) {
			return nil, false
		}
		wl := int(arena[pos])
		pos++
		if wl == 0 || len(arena)-pos < wl {
			return nil, false
		}
		d.twoWords[pIdx][sIdx] = arena[pos : pos+wl : pos+wl]
		pos += wl
		sIdx++
		if sIdx == 256 {
			sIdx = 0
			pIdx++
		}
	}
	if pos != len(arena) {
		return nil, false
	}
	return d, true
}

func (d *WordDict) lookupEnc(tok []byte, h uint64) (code0, code1 byte, cLen uint8) {
	slots := d.encSlots
	mask := d.encMask
	idx := h & mask
	for {
		sl := &slots[idx]
		if sl.cLen == 0 {
			return 0, 0, 0
		}
		if sl.hash == h && len(sl.word) == len(tok) && bytes.Equal(sl.word, tok) {
			return sl.code0, sl.code1, sl.cLen
		}
		idx = (idx + 1) & mask
	}
}

func (d *WordDict) Encode(src []byte, dst []byte) []byte {
	n := len(src)
	if cap(dst) < n {
		dst = make([]byte, 0, n)
	}
	out := dst[:0]
	i := 0
	for i < n {
		b := src[i]
		if (wordChar[b] & 1) != 0 {
			start := i
			h := (uint64(fnvOffset64) ^ uint64(b)) * fnvPrime64
			i++
			limit := min(n, start+32)
			for i < limit {
				c := src[i]
				if (wordChar[c] & 2) == 0 {
					break
				}
				h = (h ^ uint64(c)) * fnvPrime64
				i++
			}
			wLen := i - start
			if wLen >= 2 {
				if i < n && src[i] == ' ' && wLen <= 24 {
					hSp := (h ^ ' ') * fnvPrime64
					if c0, c1, cLen := d.lookupEnc(src[start:i+1], hSp); cLen != 0 {
						if cLen == 1 {
							out = append(out, c0)
						} else {
							out = append(out, c0, c1)
						}
						i++
						continue
					}
				}
				if c0, c1, cLen := d.lookupEnc(src[start:i], h); cLen != 0 {
					if cLen == 1 {
						out = append(out, c0)
					} else {
						out = append(out, c0, c1)
					}
					continue
				}
			}
			out = append(out, src[start:i]...)
			continue
		}
		if d.special[b] {
			out = append(out, d.escByte, b)
			i++
			continue
		}
		litStart := i
		i++
		for i < n && (wordChar[src[i]]&1) == 0 && !d.special[src[i]] {
			i++
		}
		out = append(out, src[litStart:i]...)
	}
	return out
}

func (d *WordDict) Decode(src []byte, dst []byte, maxOutLen int) ([]byte, bool) {
	if maxOutLen < 0 {
		return nil, false
	}
	if cap(dst) < maxOutLen {
		dst = make([]byte, maxOutLen)
	} else {
		dst = dst[:maxOutLen]
	}

	n := len(src)
	i := 0
	outPos := 0
	decKind := &d.decKind
	singleLookup := &d.singleLookup
	prefIdx := &d.prefIdx
	twoWords := d.twoWords

	for i < n {
		b := src[i]
		k := decKind[b]
		if k == decKindLit {
			start := i
			i++
			for i < n && decKind[src[i]] == decKindLit {
				i++
			}
			litLen := i - start
			if litLen > maxOutLen-outPos {
				return nil, false
			}
			copy(dst[outPos:outPos+litLen], src[start:i])
			outPos += litLen
			continue
		}
		i++
		switch k {
		case decKindSingle:
			w := singleLookup[b]
			wl := len(w)
			if wl > maxOutLen-outPos {
				return nil, false
			}
			copy(dst[outPos:outPos+wl], w)
			outPos += wl
		case decKindPrefix:
			pRow := int(prefIdx[b])
			if i >= n || pRow >= len(twoWords) {
				return nil, false
			}
			w := twoWords[pRow][src[i]]
			i++
			wl := len(w)
			if w == nil || wl > maxOutLen-outPos {
				return nil, false
			}
			copy(dst[outPos:outPos+wl], w)
			outPos += wl
		default: // decKindEsc
			if i >= n || outPos >= maxOutLen {
				return nil, false
			}
			dst[outPos] = src[i]
			outPos++
			i++
		}
	}
	return dst[:outPos], true
}
