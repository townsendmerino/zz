// Package runs implements a post-BWT run-length and order-1/order-2 recency-mixed
// 3-state rANS entropy coder (high nibble, conditional low nibble, and run-length class).
package runs

import (
	"math/bits"

	"github.com/townsendmerino/zz/internal/cdf"
)

const (
	stateHigh = 0
	stateLow  = 1
	stateLen  = 2
	numStates = 3

	latelyRate  = 6
	nowRate     = 2
	afterRate   = 5
	lenRate     = 6
	weightRate  = 4
	weightEvery = 8
	segmentRuns = 16 * 1024

	directMax = 11
)

var lenBase = [5]uint32{12, 16, 24, 40, 72}

type RunModels struct {
	lately   cdf.CdfByte
	justNow  cdf.CdfByte
	after    [256]cdf.CdfByte
	after2   [256]cdf.Cdf16
	lenByte  [256 * 4]cdf.Cdf16
	lenUsual [16 * 32]cdf.Cdf16
	lenMore  [4]cdf.Cdf16
	lenLog   cdf.Cdf16
}

func (m *RunModels) Reset() {
	m.lately.Reset()
	m.justNow.Reset()
	for i := range 256 {
		m.after[i].Reset()
		m.after2[i].Reset()
	}
	cdf.ResetSlice(m.lenByte[:])
	cdf.ResetSlice(m.lenUsual[:])
	cdf.ResetSlice(m.lenMore[:])
	m.lenLog = cdf.NewCdf16
}

type Workspace struct {
	models RunModels
	col    cdf.Collector
	raw    []byte
	pad    []byte
}

func (ws *Workspace) Trim(maxBytes int) {
	ws.col.Trim(maxBytes)
	if cap(ws.raw) > maxBytes {
		ws.raw = nil
	}
	if cap(ws.pad) > maxBytes {
		ws.pad = nil
	}
}

func log2Floor(v uint32) uint32 {
	if v == 0 {
		return 0
	}
	return uint32(31 - bits.LeadingZeros32(v))
}

func runLength(data []byte) int {
	b := data[0]
	n := len(data)
	i := 1
	for i < n && data[i] == b {
		i++
	}
	return i
}

func Encode(data []byte, ws *Workspace) []byte {
	if len(data) == 0 {
		return nil
	}
	m := &ws.models
	m.Reset()

	wHigh := cdf.NewWeights(4)
	wLow := cdf.NewWeights(3)
	wLen := cdf.NewWeights(2)

	maxEv := segmentRuns*8 + 64
	ws.col.States = numStates
	ws.col.Reset()
	ws.col.EnsureCap(maxEv)
	worst := cdf.WorstBytes(maxEv, numStates)
	if len(ws.raw) < worst {
		ws.raw = make([]byte, worst)
	}

	out := make([]byte, 1, len(data)/2+64)
	impossibleFirst := data[0] ^ 1
	out[0] = impossibleFirst

	var usual [256]uint8
	var seen [256]uint32
	last := uint32(impossibleFirst)
	before := uint32(impossibleFirst)
	runNum := uint32(1)
	wasShort := uint32(0)

	pos := 0
	n := len(data)
	for pos < n {
		ws.col.Reset()
		stop := runNum + segmentRuns
		for runNum < stop && pos < n {
			rByte := uint32(data[pos])
			rLen := uint32(runLength(data[pos:]))
			pos += int(rLen)

			learn := (runNum % weightEvery) == 0
			af := &m.after[last&255]
			af2 := &m.after2[before&255]

			hi := rByte >> 4
			lo := rByte & 15

			stH, frH := cdf.Mix4Interval(&m.lately.High, &m.justNow.High, &af.High, af2, &wHigh, hi)
			ws.col.Put(stH, frH, stateHigh)

			stL, frL := cdf.Mix3Interval(&m.lately.Low[hi], &m.justNow.Low[hi], &af.Low[hi], &wLow, lo)
			ws.col.Put(stL, frL, stateLow)

			if learn {
				wHigh.Learn4(&m.lately.High, &m.justNow.High, &af.High, af2, hi, weightRate)
				wLow.Learn3(&m.lately.Low[hi], &m.justNow.Low[hi], &af.Low[hi], lo, weightRate)
			}
			cdf.Adapt(&af.High, hi, afterRate)
			cdf.Adapt(af2, hi, afterRate)
			cdf.Adapt(&af.Low[hi], lo, afterRate)

			ph, pl := last>>4, last&15
			cdf.Adapt(&m.lately.High, ph, latelyRate)
			cdf.Adapt(&m.lately.Low[ph], pl, latelyRate)
			cdf.Adapt(&m.justNow.High, ph, nowRate)
			cdf.Adapt(&m.justNow.Low[ph], pl, nowRate)

			b := rByte & 255
			u := uint32(usual[b])
			age := min(log2Floor(runNum-seen[b]+1), 15)
			byByte := &m.lenByte[b*4+min(u>>1, 3)]
			byUsual := &m.lenUsual[(u<<5|age<<1|wasShort)&511]

			var ls uint32
			switch {
			case rLen <= directMax:
				ls = rLen - 1
			case rLen < 16:
				ls = 11
			case rLen < 24:
				ls = 12
			case rLen < 40:
				ls = 13
			case rLen < 72:
				ls = 14
			default:
				ls = 15
			}
			stLen, frLen := cdf.Mix2Interval(byByte, byUsual, &wLen, ls)
			ws.col.Put(stLen, frLen, stateLen)
			if learn {
				wLen.Learn2(byByte, byUsual, ls, weightRate)
			}
			cdf.AdaptWarm(byByte, ls, lenRate)
			cdf.AdaptWarm(byUsual, ls, lenRate)

			if ls >= directMax {
				c := min(ls-directMax, 4)
				e := rLen - lenBase[c]
				if c < 3 {
					sM, fM := cdf.AloneInterval(&m.lenMore[c], e)
					ws.col.Put(sM, fM, stateLen)
					cdf.AdaptWarm(&m.lenMore[c], e, 5)
				} else if c == 3 {
					top := e >> 1
					sM, fM := cdf.AloneInterval(&m.lenMore[3], top)
					ws.col.Put(sM, fM, stateLen)
					cdf.AdaptWarm(&m.lenMore[3], top, 5)
					ws.col.Bits(e&1, 1, stateLen)
				} else {
					ep1 := e + 1
					g := log2Floor(ep1)
					gSym := min(g, 15)
					sM, fM := cdf.AloneInterval(&m.lenLog, gSym)
					ws.col.Put(sM, fM, stateLen)
					cdf.AdaptWarm(&m.lenLog, gSym, 5)
					if gSym == 15 {
						ws.col.Bits(g-15, 4, stateLen)
					}
					rest := ep1 - (uint32(1) << g)
					if g > 12 {
						ws.col.Bits(rest>>12, g-12, stateLen)
					}
					if g > 0 {
						lowBits := min(g, 12)
						ws.col.Bits(rest&((uint32(1)<<lowBits)-1), lowBits, stateLen)
					}
				}
			}

			var class uint32
			if rLen <= 6 {
				class = rLen - 1
			} else {
				class = min(4+log2Floor(rLen), 15)
			}
			usual[b] = uint8((u + class + 1) >> 1)
			seen[b] = runNum
			runNum++
			if rLen < 3 {
				wasShort = 1
			} else {
				wasShort = 0
			}
			before = last
			last = rByte
		}

		seg := ws.col.Flush(ws.raw)
		sz := len(seg)
		out = append(out, byte(sz), byte(sz>>8), byte(sz>>16))
		out = append(out, seg...)
	}
	return out
}

func Decode(src []byte, outLen int, dst []byte, ws *Workspace) ([]byte, bool) {
	if outLen == 0 {
		return dst[:0], len(src) == 0
	}
	if len(src) < 1 {
		return nil, false
	}
	if cap(dst) < outLen {
		dst = make([]byte, outLen)
	} else {
		dst = dst[:outLen]
	}

	if cap(ws.pad) < len(src)+cdf.Slack {
		ws.pad = make([]byte, len(src)+cdf.Slack)
	} else {
		ws.pad = ws.pad[:len(src)+cdf.Slack]
	}
	copy(ws.pad, src)
	clear(ws.pad[len(src):])

	m := &ws.models
	m.Reset()

	wHigh := cdf.NewWeights(4)
	wLow := cdf.NewWeights(3)
	wLen := cdf.NewWeights(2)

	impossibleFirst := src[0]
	var usual [256]uint8
	var seen [256]uint32
	last := uint32(impossibleFirst)
	before := uint32(impossibleFirst)
	runNum := uint32(1)
	wasShort := uint32(0)

	inPos := 1
	inEnd := len(src)
	outPos := 0
	var rd cdf.RansReader

	for outPos < outLen {
		if inEnd-inPos < 3 {
			return nil, false
		}
		segSize := int(ws.pad[inPos]) | int(ws.pad[inPos+1])<<8 | int(ws.pad[inPos+2])<<16
		inPos += 3
		if inEnd-inPos < segSize {
			return nil, false
		}
		if !rd.Init(ws.pad[inPos:], segSize, numStates) {
			return nil, false
		}
		inPos += segSize

		stop := runNum + segmentRuns
		for runNum < stop && outPos < outLen {
			learn := (runNum % weightEvery) == 0
			af := &m.after[last&255]
			af2 := &m.after2[before&255]

			hi := rd.Decode(stateHigh, cdf.Mix4(&m.lately.High, &m.justNow.High, &af.High, af2, &wHigh))
			lo := rd.Decode(stateLow, cdf.Mix3(&m.lately.Low[hi], &m.justNow.Low[hi], &af.Low[hi], &wLow))
			rByte := (hi << 4) | lo

			if learn {
				wHigh.Learn4(&m.lately.High, &m.justNow.High, &af.High, af2, hi, weightRate)
				wLow.Learn3(&m.lately.Low[hi], &m.justNow.Low[hi], &af.Low[hi], lo, weightRate)
			}
			cdf.Adapt(&af.High, hi, afterRate)
			cdf.Adapt(af2, hi, afterRate)
			cdf.Adapt(&af.Low[hi], lo, afterRate)

			ph, pl := last>>4, last&15
			cdf.Adapt(&m.lately.High, ph, latelyRate)
			cdf.Adapt(&m.lately.Low[ph], pl, latelyRate)
			cdf.Adapt(&m.justNow.High, ph, nowRate)
			cdf.Adapt(&m.justNow.Low[ph], pl, nowRate)

			b := rByte & 255
			u := uint32(usual[b])
			age := min(log2Floor(runNum-seen[b]+1), 15)
			byByte := &m.lenByte[b*4+min(u>>1, 3)]
			byUsual := &m.lenUsual[(u<<5|age<<1|wasShort)&511]

			ls := rd.Decode(stateLen, cdf.Mix2(byByte, byUsual, &wLen))
			if learn {
				wLen.Learn2(byByte, byUsual, ls, weightRate)
			}
			cdf.AdaptWarm(byByte, ls, lenRate)
			cdf.AdaptWarm(byUsual, ls, lenRate)

			rLen := ls + 1
			if ls >= directMax {
				c := min(ls-directMax, 4)
				if c < 3 {
					v := rd.Decode(stateLen, cdf.Alone(&m.lenMore[c]))
					cdf.AdaptWarm(&m.lenMore[c], v, 5)
					rLen = lenBase[c] + v
				} else if c == 3 {
					top := rd.Decode(stateLen, cdf.Alone(&m.lenMore[3]))
					cdf.AdaptWarm(&m.lenMore[3], top, 5)
					bit := rd.Bits(stateLen, 1)
					rLen = lenBase[c] + ((top << 1) | bit)
				} else {
					g := rd.Decode(stateLen, cdf.Alone(&m.lenLog))
					cdf.AdaptWarm(&m.lenLog, g, 5)
					if g == 15 {
						g += rd.Bits(stateLen, 4)
					}
					if g > 25 {
						return nil, false
					}
					var v uint32
					if g > 12 {
						v = rd.Bits(stateLen, g-12) << 12
					}
					if g > 0 {
						v |= rd.Bits(stateLen, min(g, 12))
					}
					rLen = lenBase[c] + v + (uint32(1) << g) - 1
				}
			}

			if int(rLen) > outLen-outPos || rd.Overrun() {
				return nil, false
			}
			end := outPos + int(rLen)
			fillByte := byte(rByte)
			for k := outPos; k < end; k++ {
				dst[k] = fillByte
			}
			outPos = end

			var class uint32
			if rLen <= 6 {
				class = rLen - 1
			} else {
				class = min(4+log2Floor(rLen), 15)
			}
			usual[b] = uint8((u + class + 1) >> 1)
			seen[b] = runNum
			runNum++
			if rLen < 3 {
				wasShort = 1
			} else {
				wasShort = 0
			}
			before = last
			last = rByte
		}
		if !rd.FinishedCleanly() {
			return nil, false
		}
	}
	if inPos != inEnd {
		return nil, false
	}
	return dst, true
}
