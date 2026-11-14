package main

import (
	"bytes"
	"os"
	"testing"
)

// TestExtraUpToDate: the committed extra.json is what the generator writes, byte for byte.
func TestExtraUpToDate(t *testing.T) {
	var buf bytes.Buffer
	if err := generate(&buf); err != nil {
		t.Fatal(err)
	}
	have, err := os.ReadFile("../extra.json")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(buf.Bytes(), have) {
		t.Fatal("scripts/parity/extra.json is stale: go run ./scripts/parity/genextra > scripts/parity/extra.json")
	}
}
