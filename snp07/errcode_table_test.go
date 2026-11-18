package snp07

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/soprinter/go-sharenote/v3/internal/vectors"
)

// TestErrorCodeTable: the codes ErrorCode returns are exactly SNP-07 §Error codes (P3F3REP-4; P3R4-PAR-04/05,
// UX-L01): no listed code that nothing returns, no returned code the table lacks. It reads SNP-07.md from the snps
// checkout at $SNPS_DIR (else next to this module) and is skipped only when that checkout is absent.
func TestErrorCodeTable(t *testing.T) {
	snps := os.Getenv("SNPS_DIR")
	if snps == "" {
		snps = filepath.Join(vectors.Dir(), "..", "..", "..", "snps")
	}
	b, err := os.ReadFile(filepath.Join(snps, "SNP-07.md"))
	if err != nil {
		t.Skipf("snps checkout not found: %v", err)
	}
	text := string(b)
	i := strings.Index(text, "### Error codes")
	j := -1
	if i >= 0 {
		j = strings.Index(text[i:], "\n## ")
	}
	if i < 0 || j < 0 {
		t.Fatal("SNP-07 §Error codes not found")
	}
	listed := map[string]bool{}
	code := regexp.MustCompile("`([a-z0-9-]+)`")
	for _, line := range strings.Split(text[i:i+j], "\n") {
		cols := strings.Split(line, "|")
		if len(cols) < 4 || strings.HasPrefix(strings.TrimSpace(cols[1]), "Where") || strings.HasPrefix(strings.TrimSpace(cols[1]), "---") {
			continue
		}
		for _, m := range code.FindAllStringSubmatch(cols[2], -1) {
			listed[m[1]] = true
		}
	}
	returned := map[string]bool{}
	for _, c := range errorCodes {
		returned[c.code] = true
		if !listed[c.code] {
			t.Errorf("code %q returned, not in SNP-07 §Error codes", c.code)
		}
	}
	for c := range listed {
		if !returned[c] {
			t.Errorf("code %q listed in SNP-07 §Error codes, never returned", c)
		}
	}
}
