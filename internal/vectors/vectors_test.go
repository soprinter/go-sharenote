package vectors

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

// TestInSyncWithSNPs fails when the copied vectors differ from the snps repository checked out at $SNPS_DIR, else
// next to this one. It is skipped only when that checkout is absent; scripts/check-vectors.sh is the same check for CI.
func TestInSyncWithSNPs(t *testing.T) {
	snps := os.Getenv("SNPS_DIR")
	if snps == "" {
		snps = filepath.Join(Dir(), "..", "..", "..", "snps")
	}
	src := filepath.Join(snps, "vectors")
	if _, err := os.Stat(src); err != nil {
		t.Skipf("snps checkout not found at %s", src)
	}
	theirs, _ := filepath.Glob(filepath.Join(src, "*.json"))
	ours, _ := filepath.Glob(filepath.Join(Dir(), "*.json"))
	if len(theirs) != len(ours) || len(ours) == 0 {
		t.Fatalf("snps has %d vector files, testdata/vectors %d", len(theirs), len(ours))
	}
	for _, f := range theirs {
		a, _ := os.ReadFile(f)
		b, err := os.ReadFile(filepath.Join(Dir(), filepath.Base(f)))
		switch {
		case (err != nil || !bytes.Equal(a, b)) && filepath.Base(f) == "snp07.json":
			t.Errorf("snp07.json differs from snps: it is generated here (go run ./snp07/snp07test/gen) — copy testdata/vectors/snp07.json to snps/vectors")
		case err != nil || !bytes.Equal(a, b):
			t.Errorf("%s differs from snps; run scripts/check-vectors.sh --sync", filepath.Base(f))
		}
	}
}
