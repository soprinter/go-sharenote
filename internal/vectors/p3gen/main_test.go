package main

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"github.com/soprinter/go-sharenote/v3/internal/vectors"
)

// TestP3UpToDate: the committed P3 vector files are what the generator writes, byte for byte.
func TestP3UpToDate(t *testing.T) {
	dir := t.TempDir()
	for name, f := range map[string]*file{"snp03-nsp.json": snp03File(), "snp04-pricing.json": snp04File(), "snp05-zaps.json": snp05File(),
		"snp06-zap.json": snp06File(), "snp08-reports.json": snp08File(), "snp08-asks.json": snp08AsksFile(),
		"snp01-events.json": snp01EventsFile()} {
		f.write(dir, name)
		got, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		have, err := os.ReadFile(filepath.Join(vectors.P3Dir(), name))
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got, have) {
			t.Errorf("testdata/vectors-p3/%s is stale: go run ./internal/vectors/p3gen testdata/vectors-p3", name)
		}
	}
	writeDescriptors(dir)
	got, _ := os.ReadFile(filepath.Join(dir, "descriptors.json"))
	have, err := os.ReadFile(filepath.Join(vectors.P3Dir(), "descriptors.json"))
	if err != nil || !bytes.Equal(got, have) {
		t.Errorf("testdata/vectors-p3/descriptors.json is stale: go run ./internal/vectors/p3gen testdata/vectors-p3 (%v)", err)
	}
}
