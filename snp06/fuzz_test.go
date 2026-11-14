package snp06

import (
	"encoding/json"
	"testing"

	"github.com/soprinter/go-sharenote/v2/snp01"
)

// FuzzParseOrder: decoding never panics, and a decoded order re-encodes and decodes to itself; Validate never panics.
func FuzzParseOrder(f *testing.F) {
	f.Add([]byte(`{"g":"sha256d","z":"12z00","identity":"a64db41e2968c849c2a5615ba0d6e816734a6d3e6ea6ecd6f3acb7d59daa9102","binding":"ab","count":3,"relays":["wss://r.example"],"quote":"q7"}`))
	f.Add([]byte(`{"count":1e3}`))
	tm := Terms{Largest: map[string]snp01.ZBit{"sha256d": {Z: 24}}, Max: 100}
	f.Fuzz(func(t *testing.T, b []byte) {
		o, err := ParseOrder(b)
		if err != nil {
			return
		}
		_ = o.Validate(tm)
		out, _ := json.Marshal(&o)
		again, err := ParseOrder(out)
		if err != nil || again.Scope("k") != o.Scope("k") || again.Quote != o.Quote {
			t.Fatalf("round trip %s → %s", b, out)
		}
	})
}
