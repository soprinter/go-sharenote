package snp04

import (
	"encoding/hex"
	"encoding/json"
	"math/big"
	"os"
	"testing"
)

// loadVector unmarshals a conformance vector from snp04/testdata into v. The
// vectors are byte-identical copies of nips/vectors/*.json.
func loadVector(t *testing.T, name string, v any) {
	t.Helper()
	data, err := os.ReadFile("testdata/" + name)
	if err != nil {
		t.Fatalf("read vector %s: %v", name, err)
	}
	if err := json.Unmarshal(data, v); err != nil {
		t.Fatalf("unmarshal vector %s: %v", name, err)
	}
}

func mustHexBytes(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatalf("bad hex %q: %v", s, err)
	}
	return b
}

func hashInt(t *testing.T, hexstr string) *big.Int {
	t.Helper()
	n, ok := new(big.Int).SetString(hexstr, 16)
	if !ok {
		t.Fatalf("bad hash hex %q", hexstr)
	}
	return n
}
