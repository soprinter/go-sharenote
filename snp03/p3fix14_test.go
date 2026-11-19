package snp03

import (
	"testing"

	"github.com/ohstr/nmilat/nip01"
)

// N2SF-1 (SNPS-0038, deletion): a Pay announcement has no min. The smallest zap is the payee server's minSendable
// (SNP-05 §Settling), so a `min` tag is a tag of no meaning: ignored, whatever it holds, never a reason the
// announcement is not valid.
func TestPayMinIgnored(t *testing.T) {
	v := load(t)
	for _, m := range [][]string{{"min", "1", "usd"}, {"min", "1e3"}, {"min"}, {"min", "100", "sat"}} {
		e := mutate(t, v.Pay, aliceSK, func(e *nip01.Event) { e.Tags = append(e.Tags, m, m) })
		p, err := ParsePay(&e)
		if err != nil {
			t.Fatalf("%v: %v", m, err)
		}
		for _, tag := range p.Event().Tags {
			if tag[0] == "min" {
				t.Fatalf("%v rebuilt: %v", m, tag)
			}
		}
	}
}
