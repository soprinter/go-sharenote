package snp03

import (
	"errors"
	"strings"
	"testing"

	"github.com/ohstr/nmilat/nip01"
)

// P3F13-3 (P3R13-EXT-01): a v1 Pay announcement's d is lightning and only that. A chain's genesis id (once a
// per-chain Pay), a re-cased lightning, an empty or missing d, or two d tags make it not valid, so no payer or rig
// reads a destination a later version would silently activate. Attack: a payee (or an impostor) publishing a chain
// announcement that a v1 reader takes as where to pay.
func TestPayDIsLightningOnly(t *testing.T) {
	v := load(t)
	rest := func() [][]string {
		var out [][]string
		for _, tg := range v.Pay.Tags {
			if tg[0] != "d" {
				out = append(out, tg)
			}
		}
		return out
	}
	for name, d := range map[string][][]string{
		"a chain's genesis id":   {{"d", strings.Repeat("ab", 32)}},
		"Lightning":              {{"d", "Lightning"}},
		"LIGHTNING":              {{"d", "LIGHTNING"}},
		"lightning with a space": {{"d", "lightning "}},
		"empty":                  {{"d", ""}},
		"no value":               {{"d"}},
		"none":                   nil,
		"two lightning d":        {{"d", "lightning"}, {"d", "lightning"}},
	} {
		ev := mutate(t, v.Pay, aliceSK, func(e *nip01.Event) { e.Tags = append(append([][]string{}, d...), rest()...) })
		if _, err := ParsePay(&ev); !errors.Is(err, ErrD) {
			t.Errorf("%s: %v, want ErrD", name, err)
		}
	}
	p, err := ParsePay(&v.Pay)
	if err != nil {
		t.Fatal(err)
	}
	if ev := p.Event(); ev.Tags[0][0] != "d" || ev.Tags[0][1] != Lightning {
		t.Fatal("the builder writes d = lightning", ev.Tags[0])
	}
	if f := Filter(v.Pay.PubKey); len(f.Tags["d"]) != 1 || f.Tags["d"][0] != Lightning || len(f.Tags) != 1 {
		t.Fatal("the filter asks for the lightning announcement only", f)
	}
}
