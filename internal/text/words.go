package text

import (
	"bytes"
	"cmp"
	"encoding/binary"
	"slices"
)

// WordDict replaces frequent identifier/prose tokens with unused 1-byte and 2-byte codes,
// including implied trailing-space variants for top tokens. 100% lossless on arbitrary bytes.
type WordDict struct {
	single    [][]byte
	singleTok []byte
	twoPrefix []byte
	twoWords  [][256][]byte
	escByte   byte
	hasEsc    bool

	encMap   map[string][]byte
	inSingle [256]bool
	inPrefix [256]bool
}

func isWordStart(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || b == '_'
}

func isWordCont(b byte) bool {
	return isWordStart(b) || (b >= '0' && b <= '9')
}

type wordCand struct {
	tok   string
	count int
	gain  int
}

func BuildWordDict(sample []byte) (*WordDict, []byte) {
	if len(sample) < 512 {
		return nil, nil
	}
	var hist [256]int
	for _, b := range sample {
		hist[b]++
	}
	var unused []byte
	for b := range 256 {
		if hist[b] == 0 && !isWordCont(byte(b)) {
			unused = append(unused, byte(b))
		}
	}
	if len(unused) < 24 {
		return nil, nil
	}

	counts := make(map[string]int, 8192)
	n := len(sample)
	stepChunk := 65536
	stride := 1
	if n > 2*1024*1024 {
		stride = n / (2 * 1024 * 1024)
	}
	for chunkStart := 0; chunkStart < n; chunkStart += stepChunk * stride {
		chunkEnd := min(chunkStart+stepChunk, n)
		i := chunkStart
		for i < chunkEnd {
			if !isWordStart(sample[i]) {
				i++
				continue
			}
			start := i
			i++
			for i < chunkEnd && i-start < 32 && isWordCont(sample[i]) {
				i++
			}
			wLen := i - start
			if wLen >= 2 {
				if i < chunkEnd && sample[i] == ' ' && wLen <= 24 {
					counts[string(sample[start:i+1])]++
				} else {
					counts[string(sample[start:i])]++
				}
			}
		}
	}

	escByte := unused[0]
	rem := unused[1:]
	numPrefix := min(12, len(rem)/4)
	prefixes := rem[:numPrefix]
	singles := rem[numPrefix:]

	cands := make([]wordCand, 0, len(counts))
	for tok, cnt := range counts {
		scaledCnt := cnt * stride
		if scaledCnt < 4 {
			continue
		}
		gain1 := scaledCnt*(len(tok)-1) - (len(tok) + 2)
		if gain1 > 16 {
			cands = append(cands, wordCand{tok: tok, count: scaledCnt, gain: gain1})
		}
	}
	slices.SortFunc(cands, func(a, b wordCand) int {
		if c := cmp.Compare(b.gain, a.gain); c != 0 {
			return c
		}
		return cmp.Compare(a.tok, b.tok)
	})
	if len(cands) < 16 {
		return nil, nil
	}

	d := &WordDict{
		escByte:  escByte,
		hasEsc:   true,
		encMap:   make(map[string][]byte, min(len(cands), len(singles)+len(prefixes)*256)),
		twoWords: make([][256][]byte, len(prefixes)),
	}
	d.inPrefix[escByte] = true

	nSingle := min(len(singles), len(cands))
	d.single = make([][]byte, nSingle)
	d.singleTok = make([]byte, nSingle)
	for i := range nSingle {
		code := singles[i]
		w := []byte(cands[i].tok)
		d.single[i] = w
		d.singleTok[i] = code
		d.inSingle[code] = true
		d.encMap[cands[i].tok] = []byte{code}
	}

	d.twoPrefix = append([]byte(nil), prefixes...)
	for _, p := range prefixes {
		d.inPrefix[p] = true
	}
	pIdx, sIdx := 0, 0
	var twoList [][]byte
	for i := nSingle; i < len(cands) && pIdx < len(prefixes); i++ {
		tok := cands[i].tok
		if len(tok) < 3 {
			continue
		}
		gain2 := cands[i].count*(len(tok)-2) - (len(tok) + 2)
		if gain2 <= 16 {
			continue
		}
		wb := []byte(tok)
		d.twoWords[pIdx][sIdx] = wb
		d.encMap[tok] = []byte{prefixes[pIdx], byte(sIdx)}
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
	pos := 0
	esc := raw[pos]
	nSingle := int(raw[pos+1])
	pos += 2
	if len(raw)-pos < nSingle {
		return nil, false
	}
	d := &WordDict{
		escByte:   esc,
		hasEsc:    true,
		single:    make([][]byte, nSingle),
		singleTok: append([]byte(nil), raw[pos:pos+nSingle]...),
	}
	d.inPrefix[esc] = true
	pos += nSingle
	for i := range nSingle {
		if pos >= len(raw) {
			return nil, false
		}
		wl := int(raw[pos])
		pos++
		if wl == 0 || len(raw)-pos < wl {
			return nil, false
		}
		tok := d.singleTok[i]
		if d.inSingle[tok] || d.inPrefix[tok] {
			return nil, false
		}
		d.single[i] = append([]byte(nil), raw[pos:pos+wl]...)
		d.inSingle[tok] = true
		pos += wl
	}
	if pos >= len(raw) {
		return nil, false
	}
	nPref := int(raw[pos])
	pos++
	if len(raw)-pos < nPref+2 {
		return nil, false
	}
	d.twoPrefix = append([]byte(nil), raw[pos:pos+nPref]...)
	for _, p := range d.twoPrefix {
		if d.inSingle[p] || d.inPrefix[p] {
			return nil, false
		}
		d.inPrefix[p] = true
	}
	pos += nPref
	nTwo := int(binary.LittleEndian.Uint16(raw[pos:]))
	pos += 2
	if nTwo > nPref*256 {
		return nil, false
	}
	d.twoWords = make([][256][]byte, nPref)
	pIdx, sIdx := 0, 0
	for range nTwo {
		if pos >= len(raw) {
			return nil, false
		}
		wl := int(raw[pos])
		pos++
		if wl == 0 || len(raw)-pos < wl {
			return nil, false
		}
		d.twoWords[pIdx][sIdx] = append([]byte(nil), raw[pos:pos+wl]...)
		pos += wl
		sIdx++
		if sIdx == 256 {
			sIdx = 0
			pIdx++
		}
	}
	if pos != len(raw) {
		return nil, false
	}
	return d, true
}

func (d *WordDict) Encode(src []byte, dst []byte) []byte {
	out := dst[:0]
	n := len(src)
	i := 0
	for i < n {
		b := src[i]
		if isWordStart(b) {
			start := i
			i++
			for i < n && i-start < 32 && isWordCont(src[i]) {
				i++
			}
			wLen := i - start
			if wLen >= 2 {
				if i < n && src[i] == ' ' && wLen <= 24 {
					if code, ok := d.encMap[string(src[start:i+1])]; ok {
						out = append(out, code...)
						i++
						continue
					}
				}
				if code, ok := d.encMap[string(src[start:i])]; ok {
					out = append(out, code...)
					continue
				}
			}
			out = append(out, src[start:i]...)
			continue
		}
		if d.inSingle[b] || d.inPrefix[b] {
			out = append(out, d.escByte, b)
		} else {
			out = append(out, b)
		}
		i++
	}
	return out
}

func (d *WordDict) Decode(src []byte, dst []byte, maxOutLen int) ([]byte, bool) {
	if maxOutLen < 0 {
		return nil, false
	}
	var singleLookup [256][]byte
	for i, code := range d.singleTok {
		singleLookup[code] = d.single[i]
	}
	var prefIdx [256]int
	for i := range 256 {
		prefIdx[i] = -1
	}
	for i, p := range d.twoPrefix {
		prefIdx[p] = i
	}

	out := dst[:0]
	n := len(src)
	i := 0
	for i < n {
		b := src[i]
		i++
		if b == d.escByte {
			if i >= n || len(out)+1 > maxOutLen {
				return nil, false
			}
			out = append(out, src[i])
			i++
			continue
		}
		if w := singleLookup[b]; w != nil {
			if len(out)+len(w) > maxOutLen {
				return nil, false
			}
			out = append(out, w...)
			continue
		}
		if pi := prefIdx[b]; pi >= 0 {
			if i >= n {
				return nil, false
			}
			w := d.twoWords[pi][src[i]]
			if w == nil || len(out)+len(w) > maxOutLen {
				return nil, false
			}
			i++
			out = append(out, w...)
			continue
		}
		if len(out)+1 > maxOutLen {
			return nil, false
		}
		out = append(out, b)
	}
	return out, true
}
