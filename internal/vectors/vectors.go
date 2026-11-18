// Package vectors loads the SNP conformance vectors copied from the snps repository into testdata/vectors.
package vectors

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

// Dir is the absolute path of testdata/vectors in this module.
func Dir() string {
	_, file, _, _ := runtime.Caller(0)
	return filepath.Join(filepath.Dir(file), "..", "..", "testdata", "vectors")
}

// P3Dir is the absolute path of testdata/vectors-p3: the vector files this SDK generates (internal/vectors/p3gen) for
// rules the snps vector files do not hold yet. They are not copies of snps, so TestInSyncWithSNPs does not cover them.
func P3Dir() string { return filepath.Join(Dir(), "..", "vectors-p3") }

// Load decodes the vector file name (e.g. "snp01.json") into v, failing the test on any error.
func Load(t testing.TB, name string, v any) {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(Dir(), name))
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(b, v); err != nil {
		t.Fatalf("%s: %v", name, err)
	}
}
