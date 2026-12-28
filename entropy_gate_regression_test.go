package zz_test

import (
	"bytes"
	"math/rand"
	"testing"

	"github.com/townsendmerino/zz"
)

// Uniform bytes over 160 symbols carry log2(160) = 7.32 bits each, so they compress to about
// 92%. The entropy estimate used to round that up to 8 bits and the encoder stored the data raw.
func TestCompressibleHighEntropyDataIsNotStored(t *testing.T) {
	src := make([]byte, 1<<20)
	rng := rand.New(rand.NewSource(7))
	for i := range src {
		src[i] = byte(rng.Intn(160))
	}
	for _, lv := range []int{zz.LevelFast, zz.LevelDefault, zz.LevelBest} {
		enc, err := zz.Compress(nil, src, zz.WithLevel(lv))
		if err != nil {
			t.Fatal(err)
		}
		if dec, err := zz.Decompress(nil, enc); err != nil || !bytes.Equal(dec, src) {
			t.Fatalf("level %d: round trip failed: %v", lv, err)
		}
		if limit := len(src) * 95 / 100; len(enc) > limit {
			t.Errorf("level %d: %d bytes compressed to %d, want at most %d", lv, len(src), len(enc), limit)
		}
	}
}
