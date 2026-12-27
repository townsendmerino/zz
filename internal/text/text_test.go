package text

import (
	"bytes"
	"testing"
)

func TestBWTWordDictLZPEdgeCases(t *testing.T) {
	var bws BWTWorkspace
	for _, tc := range [][]byte{
		nil,
		[]byte("a"),
		[]byte("ab"),
		[]byte("banana"),
		bytes.Repeat([]byte{'x'}, 100),
		bytes.Repeat([]byte("func Handle(ctx context.Context) error { return nil }\n"), 500),
	} {
		enc := BWTEncode(tc, nil, &bws)
		dec, ok := BWTDecode(enc, nil, &bws)
		if !ok || !bytes.Equal(dec, tc) {
			t.Fatalf("BWT round-trip failed for len=%d ok=%v", len(tc), ok)
		}
	}

	sample := bytes.Repeat([]byte(
		"package server\nimport (\"context\"\n\"encoding/json\"\n\"fmt\"\n\"net/http\")\n"+
			"func HandleRequest(ctx context.Context, writer http.ResponseWriter, request *http.Request) error {\n"+
			"\tif request.Method != http.MethodPost {\n\t\treturn fmt.Errorf(\"invalid method\")\n\t}\n"+
			"\tvar payload map[string]any\n\treturn json.NewEncoder(writer).Encode(payload)\n}\n"), 200)
	wd, raw := BuildWordDict(sample)
	if wd == nil || len(raw) == 0 {
		t.Fatal("BuildWordDict returned nil")
	}
	// Determinism check
	_, raw2 := BuildWordDict(sample)
	if !bytes.Equal(raw, raw2) {
		t.Fatal("BuildWordDict non-deterministic")
	}
	encW := wd.Encode(sample, nil)
	parsed, ok := ParseWordDict(raw)
	if !ok {
		t.Fatal("ParseWordDict failed")
	}
	decW, ok := parsed.Decode(encW, nil, len(sample))
	if !ok || !bytes.Equal(decW, sample) {
		t.Fatalf("WordDict round-trip failed ok=%v", ok)
	}

	var lws LZPWorkspace
	encL, okL := LZPEncode(sample, 48, nil, &lws)
	if !okL {
		t.Fatal("LZPEncode expected match")
	}
	decL, okD := LZPDecode(encL, len(sample), nil, &lws)
	if !okD || !bytes.Equal(decL, sample) {
		t.Fatalf("LZPDecode mismatch ok=%v", okD)
	}
	if _, okTooSmall := LZPDecode(encL, len(sample)-1, nil, &lws); okTooSmall {
		t.Fatal("LZPDecode did not enforce maxOutLen")
	}

	// Poisoned SharedU32 arena test for BWTEncode and BWTDecodeParts.
	poisoned := make([]uint32, len(sample)+1024)
	for i := range poisoned {
		poisoned[i] = 0xDEADBEEF
	}
	bws.SharedU32 = &poisoned
	bwtEnc := BWTEncode(sample, nil, &bws)
	for i := range poisoned {
		poisoned[i] = 0xFEEDFACE
	}
	bwtDec, okB := BWTDecodeParts(bwtEnc[:20], bwtEnc[20:], nil, &bws)
	if !okB || !bytes.Equal(bwtDec, sample) {
		t.Fatalf("BWTDecodeParts with poisoned SharedU32 failed ok=%v", okB)
	}
}
