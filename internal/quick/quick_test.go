package quick

import (
	"bytes"
	"testing"
)

func TestQuickRoundTripEdgeCases(t *testing.T) {
	ws := AcquireWorkspace()
	defer ReleaseWorkspace(ws)

	// Overlapping small distances (1..17), multi-segment boundary, RLE, single-stream, 4-way Huffman
	var mixed bytes.Buffer
	for d := 1; d <= 17; d++ {
		pat := make([]byte, d)
		for i := range pat {
			pat[i] = byte('A' + (i+d)%26)
		}
		for range 40 {
			mixed.Write(pat)
		}
		mixed.Write([]byte{0x01, 0x02, 0x03, byte(d)})
	}
	// Grow past 256 KiB segment boundary
	base := mixed.Bytes()
	big := make([]byte, 0, segmentSize+1337)
	for len(big) < segmentSize+1337 {
		take := min(len(base), segmentSize+1337-len(big))
		big = append(big, base[:take]...)
	}

	cases := [][]byte{
		bytes.Repeat([]byte{'Z'}, 4096),
		bytes.Repeat([]byte("hello world 1234567890 "), 100),
		base,
		big[:segmentSize-1],
		big[:segmentSize],
		big[:segmentSize+1],
		big,
	}

	for idx, tc := range cases {
		enc := Encode(tc, ws)
		if len(enc) == 0 {
			t.Fatalf("case %d: Encode returned nil", idx)
		}
		dec, ok := Decode(enc, len(tc), nil, ws)
		if !ok || !bytes.Equal(dec, tc) {
			t.Fatalf("case %d (len=%d): Decode mismatch ok=%v", idx, len(tc), ok)
		}
		// Truncated input must return ok=false without panicking
		if len(enc) > 4 {
			if _, okT := Decode(enc[:len(enc)/2], len(tc), nil, ws); okT {
				t.Fatalf("case %d: truncated input unexpectedly succeeded", idx)
			}
		}
	}
}
