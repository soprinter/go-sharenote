package snp07_test

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/soprinter/go-sharenote/v3/internal/vectors"
	"github.com/soprinter/go-sharenote/v3/snp07/snp07test"
)

func vectorFile(t *testing.T) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(vectors.Dir(), "snp07.json"))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// TestVectorsGenerated: testdata/vectors/snp07.json is what the generator writes (go run ./snp07/snp07test/gen),
// and every declared intent held while generating it.
func TestVectorsGenerated(t *testing.T) {
	f, err := snp07test.Build()
	if err != nil {
		t.Fatal(err)
	}
	b, err := snp07test.Encode(f)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(b, vectorFile(t)) {
		t.Fatal("testdata/vectors/snp07.json is stale: run go run ./snp07/snp07test/gen")
	}
}

// TestVectors re-derives every case's outcome from its input and compares it with expect.
func TestVectors(t *testing.T) {
	file := vectorFile(t)
	got, err := snp07test.Run(file)
	if err != nil {
		t.Fatal(err)
	}
	var want map[string]json.RawMessage
	if err := json.Unmarshal(file, &want); err != nil {
		t.Fatal(err)
	}
	total := 0
	for _, sec := range snp07test.Sections() {
		var cases []snp07test.Case
		if err := json.Unmarshal(want[sec], &cases); err != nil {
			t.Fatal(err)
		}
		outs := got[sec].([]any)
		if len(outs) != len(cases) {
			t.Fatalf("%s: %d outcomes for %d cases", sec, len(outs), len(cases))
		}
		for i, c := range cases {
			var w, g any
			_ = json.Unmarshal(c.Expect, &w)
			raw, _ := json.Marshal(outs[i].(map[string]any)["outcome"])
			_ = json.Unmarshal(raw, &g)
			if !reflect.DeepEqual(g, w) {
				t.Errorf("%s / %s:\n got  %s\n want %s", sec, c.Case, raw, c.Expect)
			}
			total++
		}
	}
	t.Logf("%d SNP-07 vector cases", total)
}

// TestVectorDigestOrder: the state digest of the same entries in another order is the same.
func TestVectorDigestOrder(t *testing.T) {
	got, err := snp07test.Run(vectorFile(t))
	if err != nil {
		t.Fatal(err)
	}
	d := got["digest"].([]any)
	a := d[0].(map[string]any)["outcome"].(map[string]any)["digest"]
	b := d[1].(map[string]any)["outcome"].(map[string]any)["digest"]
	if a != b {
		t.Fatalf("digest depends on order: %v %v", a, b)
	}
}
