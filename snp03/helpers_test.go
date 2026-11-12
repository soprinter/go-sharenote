package snp03

import (
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"
)

// loadVector unmarshals a conformance vector from snp03/testdata into v. The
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

func toTags(raw [][]string) [][]string {
	tags := make([][]string, len(raw))
	for i, t := range raw {
		tags[i] = append([]string(nil), t...)
	}
	return tags
}
