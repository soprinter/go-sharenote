package snp04

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/soprinter/go-sharenote/v2/internal/vectors"
)

// TestHelpTextsAreTheSpecs (P3R5-UX-L02): the SHOULD texts are SNP-04's, word for word, in the snps checkout at
// $SNPS_DIR (else next to this repository); skipped only when that checkout is absent.
func TestHelpTextsAreTheSpecs(t *testing.T) {
	snps := os.Getenv("SNPS_DIR")
	if snps == "" {
		snps = filepath.Join(vectors.Dir(), "..", "..", "..", "snps")
	}
	b, err := os.ReadFile(filepath.Join(snps, "SNP-04.md"))
	if err != nil {
		t.Skipf("snps checkout not found at %s", snps)
	}
	spec := strings.Join(strings.Fields(string(b)), " ")
	for _, h := range []string{HelpPoolUsername, HelpNIP05Root} {
		if !strings.Contains(spec, `"`+h+`"`) {
			t.Errorf("not SNP-04's text: %q", h)
		}
	}
}
