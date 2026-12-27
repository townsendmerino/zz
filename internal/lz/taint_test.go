package lz

import (
	"bytes"
	"sync/atomic"
	"testing"
)

func TestDecodeWindowTaintAndDeferredCopy(t *testing.T) {
	// Build a 2-block stream where block 1 triggers cross-block taint,
	// intra-block clean matches, intra-block tainted matches, and overlapping matches.
	const blkSize = 128 * 1024
	stream := make([]byte, 2*blkSize)
	for i := range blkSize {
		stream[i] = byte((i*37 + (i >> 5)) & 255)
	}
	// Block 1 starts with cross-block copy from block 0 (sets hasBlockTaint=true),
	// followed by clean intra-block repeating pattern, tainted re-copy, and overlapping repeats.
	b1 := stream[blkSize:]
	copy(b1[0:4096], stream[1024:1024+4096])
	for i := 4096; i < 16384; i++ {
		b1[i] = byte("abcdef0123456789"[i&15])
	}
	// Copy clean region into another region (should NOT propagate taint)
	copy(b1[16384:24576], b1[4096:12288])
	// Copy tainted region into another region (MUST propagate taint + emit DeferredCopy)
	copy(b1[24576:28672], b1[0:4096])
	// Overlapping repeat of a tainted 6-byte slice (dist=6 < ml=600)
	for k := 0; k < 600; k++ {
		b1[28672+k] = b1[28672-6+k]
	}
	// Overlapping repeat of a clean 5-byte slice (dist=5 < ml=600)
	copy(b1[30000:30005], []byte("HELLO"))
	for k := 0; k < 600; k++ {
		b1[30005+k] = b1[30000+k]
	}
	// Fill rest with multi-segment compressible + high-entropy mix
	for i := 31000; i < blkSize; i++ {
		if (i & 1023) < 512 {
			b1[i] = b1[4096+(i&511)]
		} else {
			b1[i] = byte((i*131 + (i >> 7)) & 255)
		}
	}

	far := BuildFarIndex(stream)
	ws := AcquireWorkspace()
	defer ReleaseWorkspace(ws)

	comp := EncodeWindow(stream, blkSize, 2*blkSize, far, ws, 2)
	if len(comp) == 0 {
		t.Fatal("EncodeWindow returned empty")
	}

	full := make([]byte, 2*blkSize)
	copy(full[:blkSize], stream[:blkSize])
	dec, defs, ok, exceeded := DecodeWindowBudget(comp, blkSize, blkSize, full[blkSize:], ws, nil)
	if !ok || exceeded || len(dec) != blkSize {
		t.Fatalf("DecodeWindowBudget failed: ok=%v exceeded=%v len=%d", ok, exceeded, len(dec))
	}
	if len(defs) == 0 {
		t.Fatal("expected non-empty DeferredCopy list for cross-block matches")
	}
	for _, dc := range defs {
		for k := range dc.Len {
			full[dc.Dst+k] = full[dc.Src+k]
		}
	}
	if !bytes.Equal(full[blkSize:], stream[blkSize:]) {
		t.Fatal("replayed tainted window mismatch")
	}

	// Verify budget enforcement returns limitExceeded=true
	var tiny atomic.Int64
	tiny.Store(1)
	_, _, ok2, exceeded2 := DecodeWindowBudget(comp, blkSize, blkSize, nil, ws, &tiny)
	if ok2 || !exceeded2 {
		t.Fatalf("expected budget exceeded: ok=%v exceeded=%v", ok2, exceeded2)
	}

	// Verify bitset boundary alignments (0, 1, 63, 64, 65, 127, 128, overlapping & non-overlapping)
	const nBits = 512
	bits := make([]uint64, taintWordsFor(nBits))
	ref := make([]byte, nBits)
	for _, sp := range [][2]int{{0, 1}, {63, 1}, {63, 2}, {64, 64}, {130, 73}} {
		setTaintBits(bits, sp[0], sp[1])
		for i := sp[0]; i < sp[0]+sp[1]; i++ {
			ref[i] = 1
		}
	}
	for _, cp := range [][3]int{{220, 90, 150}, {380, 7, 110}, {492, 65, 18}} {
		copyOverlapTaintBits(bits, cp[0], cp[1], cp[2])
		copyOverlapBytes(ref, cp[0], cp[1], cp[2])
	}
	for start := 0; start < nBits; start += 7 {
		for ln := 1; start+ln <= nBits; ln += 13 {
			want := bytes.IndexByte(ref[start:start+ln], 1) >= 0
			if got := hasTaintBits(bits, start, ln); got != want {
				t.Fatalf("taint bitset mismatch at [%d:%d]: got %v want %v", start, start+ln, got, want)
			}
		}
	}

	// Poisoned SharedU32 arena test across efforts 1..3 to verify zero stale-state reads.
	poisoned := make([]uint32, 4<<20)
	for i := range poisoned {
		poisoned[i] = 0xDEADBEEF
	}
	ws.SharedU32 = &poisoned
	sample := stream[:96*1024]
	for effort := 1; effort <= 3; effort++ {
		for i := range poisoned {
			poisoned[i] = 0xDEADBEEF
		}
		enc := Encode(sample, ws, effort)
		if len(enc) == 0 {
			t.Fatalf("Encode effort=%d with poisoned SharedU32 returned empty", effort)
		}
		got, ok := Decode(enc, len(sample), nil, ws)
		if !ok || !bytes.Equal(got, sample) {
			t.Fatalf("Decode effort=%d with poisoned SharedU32 mismatch", effort)
		}
	}
}
