package snp02

import (
	"encoding/json"
	"os"
	"testing"
)

// loadVector unmarshals a conformance vector from snp02/testdata into v. The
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
