// Command sharenote-vectors runs this SDK over one SNP vector file (or the parity harness's extra.json) and prints
// the canonical JSON of what it computes, for the cross-SDK parity check in scripts/parity (see its README for the
// output of each file).
//
//	sharenote-vectors testdata/vectors/snp01.json
package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

func main() {
	if len(os.Args) != 2 {
		fmt.Fprintln(os.Stderr, "usage: sharenote-vectors <vector file>")
		os.Exit(2)
	}
	out, err := run(os.Args[1])
	if err != nil {
		fmt.Fprintln(os.Stderr, "sharenote-vectors:", err)
		os.Exit(1)
	}
	b, err := canonical(out)
	if err != nil {
		fmt.Fprintln(os.Stderr, "sharenote-vectors:", err)
		os.Exit(1)
	}
	if _, err := os.Stdout.Write(b); err != nil {
		fmt.Fprintln(os.Stderr, "sharenote-vectors:", err)
		os.Exit(1)
	}
}

// run dispatches on the file's base name.
func run(path string) (obj, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	name := strings.TrimSuffix(filepath.Base(path), ".json")
	f, ok := files[name]
	if !ok {
		return nil, fmt.Errorf("no outcomes defined for %s", filepath.Base(path))
	}
	return f(b)
}

type obj = map[string]any

var files = map[string]func([]byte) (obj, error){
	"snp01":        snp01File,
	"snp02-merged": snp02File,
	"snp03":        snp03File,
	"snp04":        snp04File,
	"snp05":        snp05File,
	"snp06":        snp06File,
	"snp07":        snp07File,
	"snp08":        snp08File,
	"snp09":        snp09File,
	"extra":        extraFile,
}

// canonical marshals v with sorted keys, no whitespace and no HTML escaping, and a trailing newline. Maps sort their
// keys; v is re-decoded first so struct values follow the same rule.
func canonical(v any) ([]byte, error) {
	b, err := marshal(v)
	if err != nil {
		return nil, err
	}
	var generic any
	d := json.NewDecoder(bytes.NewReader(b))
	d.UseNumber()
	if err := d.Decode(&generic); err != nil {
		return nil, err
	}
	return marshal(generic)
}

func marshal(v any) ([]byte, error) {
	var buf bytes.Buffer
	e := json.NewEncoder(&buf)
	e.SetEscapeHTML(false)
	if err := e.Encode(v); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}
