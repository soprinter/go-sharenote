package snp06

import (
	"testing"

	"github.com/ohstr/nmilat/nip01"
	"github.com/soprinter/go-sharenote/v2/snp01"
)

// FuzzParse: parsing and deciding never panic; a parsed order, quote or status rebuilds to a rumor that parses to
// itself.
func FuzzParse(f *testing.F) {
	f.Add("a", "31724:ab9bff441ca232e62f6efea11d971b239b895e5c1b5c6fcb218552fdba7e17c7:main", "count", "3", "z", "12z00", "expiration", "1731003600")
	f.Add("state", "failed", "reason", "stopped", "part", "1", "note", "ab")
	cfg := &Config{PubKey: "ab9bff441ca232e62f6efea11d971b239b895e5c1b5c6fcb218552fdba7e17c7",
		Services: map[string]Terms{"main": {Largest: map[string]snp01.ZBit{"sha256d": {Z: 24}}, Max: 100}}}
	f.Fuzz(func(t *testing.T, a, b, c, d, e, g, h, i string) {
		tags := [][]string{{a, b}, {c, d}, {e, g}, {h, i}, {"e", "e072ac44922b0d8da1a1b1d0bfeb1c94b5a7a0c41a9c13c93fe32fbc4bd4b0c7"},
			{"g", "sha256d"}, {"identity", "a64db41e2968c849c2a5615ba0d6e816734a6d3e6ea6ecd6f3acb7d59daa9102"}, {"amount", "1000"}}
		for _, kind := range []int{KindOrder, KindQuote, KindStatus} {
			r := nip01.Event{Kind: kind, Tags: tags, PubKey: cfg.PubKey}
			_ = Decide(cfg, false, &r, 1731000000, 0)
			if o, err := ParseOrder(&r); err == nil {
				_ = o.Validate(cfg.PubKey, cfg.Services)
				again := o.Rumor()
				if p, err := ParseOrder(&again); err != nil || p.ID != o.ID {
					t.Fatalf("order round trip: %v", err)
				}
			}
			if q, err := ParseQuote(&r); err == nil {
				again, err := q.Rumor()
				if err != nil {
					t.Fatal("a quote read back does not build:", err)
				}
				if p, err := ParseQuote(&again); err != nil || p.ID != q.ID {
					t.Fatal("quote round trip")
				}
			}
			if s, err := ParseStatus(&r); err == nil {
				again := s.Rumor()
				if p, err := ParseStatus(&again); err != nil || p.ID != s.ID {
					t.Fatal("status round trip")
				}
			}
		}
	})
}
