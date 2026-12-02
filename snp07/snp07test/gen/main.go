// Command gen writes the SNP-07 vector file, testdata/vectors/snp07.json of this module: go run ./snp07/snp07test/gen.
package main

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"

	"github.com/soprinter/go-sharenote/v2/snp07/snp07test"
)

func main() {
	_, file, _, _ := runtime.Caller(0)
	path := filepath.Join(filepath.Dir(file), "..", "..", "..", "testdata", "vectors", "snp07.json")
	f, err := snp07test.Build()
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	b, err := snp07test.Encode(f)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	if err := os.WriteFile(path, b, 0o600); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
