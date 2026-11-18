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

// P3Dir is the absolute path of testdata/vectors-p3: the vector files this SDK generates (internal/vectors/p3gen).
// snps ships them under its own names (snp04.json for snp04-pricing.json, …); testdata/vectors holds those copies,
// kept equal to these files by TestGeneratedCopies.
func P3Dir() string { return filepath.Join(Dir(), "..", "vectors-p3") }

// LegacyDir is the absolute path of internal/vectors/legacy: the snps vector files for SNP-04, SNP-05, SNP-06 and
// SNP-08 as they stood before the P3 specs (offers without the pricing tag, quotes with an invoice, reports with the
// mining tag), frozen. internal/vectors/p3gen
// ports their cases to the current rules, and the packages' tests read them migrated; they are never synced.
func LegacyDir() string {
	return filepath.Join(filepath.Dir(Dir()), "..", "internal", "vectors", "legacy")
}

// LoadLegacy decodes the frozen pre-P3 file name (LegacyDir) into v, failing the test on any error.
func LoadLegacy(t testing.TB, name string, v any) {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(LegacyDir(), name))
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(b, v); err != nil {
		t.Fatalf("%s: %v", name, err)
	}
}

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
