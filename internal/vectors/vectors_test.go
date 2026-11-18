package vectors

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

// generated maps each file of testdata/vectors that this SDK generates to its source: snps ships them under these
// names (INT-2), so testdata/vectors holds a copy that must equal the source byte for byte. The other files of
// testdata/vectors (snp01, snp02-merged, snp03, snp09) are built in snps and copied here.
var generated = map[string]string{
	"descriptors.json":  filepath.Join("testdata", "vectors-p3", "descriptors.json"),
	"snp01-events.json": filepath.Join("testdata", "vectors-p3", "snp01-events.json"),
	"snp03-nsp.json":    filepath.Join("testdata", "vectors-p3", "snp03-nsp.json"),
	"snp04.json":        filepath.Join("testdata", "vectors-p3", "snp04-pricing.json"),
	"snp05.json":        filepath.Join("testdata", "vectors-p3", "snp05-zaps.json"),
	"snp06.json":        filepath.Join("testdata", "vectors-p3", "snp06-zap.json"),
	"snp07.json":        filepath.Join("testdata", "vectors", "snp07.json"),
	"snp08.json":        filepath.Join("testdata", "vectors-p3", "snp08-reports.json"),
	"snp08-asks.json":   filepath.Join("testdata", "vectors-p3", "snp08-asks.json"),
	"types.json":        filepath.Join("types", "testdata", "vectors", "types.json"),
}

// TestGeneratedCopies fails when a generated file's copy in testdata/vectors differs from its source.
func TestGeneratedCopies(t *testing.T) {
	root := filepath.Join(Dir(), "..", "..")
	for name, src := range generated {
		a, err := os.ReadFile(filepath.Join(root, src))
		if err != nil {
			t.Fatal(err)
		}
		if b, err := os.ReadFile(filepath.Join(Dir(), name)); err != nil || !bytes.Equal(a, b) {
			t.Errorf("testdata/vectors/%s differs from %s: copy it (scripts/check-vectors.sh --sync does)", name, src)
		}
	}
}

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
		switch _, gen := generated[filepath.Base(f)]; {
		case (err != nil || !bytes.Equal(a, b)) && gen:
			t.Errorf("%s differs from snps: it is generated here — copy testdata/vectors/%s to snps/vectors", filepath.Base(f), filepath.Base(f))
		case err != nil || !bytes.Equal(a, b):
			t.Errorf("%s differs from snps; run scripts/check-vectors.sh --sync", filepath.Base(f))
		}
	}
}
