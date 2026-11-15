package snp07

import (
	"bytes"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

// TestProtoInSyncWithSNPs fails when proto/snp07.proto differs from the snps repository's proto/snp07.proto checked
// out at $SNPS_DIR, else next to this module, as internal/vectors' sync test; it is skipped only when that checkout
// is absent (scripts/check-vectors.sh checks the same).
func TestProtoInSyncWithSNPs(t *testing.T) {
	_, file, _, _ := runtime.Caller(0)
	dir := filepath.Dir(file)
	snps := os.Getenv("SNPS_DIR")
	if snps == "" {
		snps = filepath.Join(dir, "..", "..", "snps")
	}
	theirs := filepath.Join(snps, "proto", "snp07.proto")
	want, err := os.ReadFile(theirs)
	if err != nil {
		t.Skipf("snps checkout not found at %s", theirs)
	}
	got, err := os.ReadFile(filepath.Join(dir, "proto", "snp07.proto"))
	if err != nil || !bytes.Equal(got, want) {
		t.Fatalf("snp07/proto/snp07.proto differs from %s; copy it and run go generate ./snp07", theirs)
	}
}
