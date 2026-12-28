//go:build go1.27 && goexperiment.simd && amd64

package cdf

import "testing"

func TestAMD64NonAVX2RuntimeFallback(t *testing.T) {
	orig := hasAVX2
	hasAVX2 = false
	defer func() { hasAVX2 = orig }()

	if SIMDEnabled() {
		t.Fatal("expected SIMDEnabled() == false when hasAVX2 is false")
	}
	TestBackendBitIdentity(t)
	TestFusedOpsBitIdentity(t)
}
