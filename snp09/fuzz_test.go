package snp09

import (
	"context"
	"strings"
	"testing"
	"time"
)

// FuzzParsePrice: parsing never panics; a parsed header formats to a header that parses to the same offer.
func FuzzParsePrice(f *testing.F) {
	f.Add("g=sha256d;z=12z00;epoch=7;until=1731003600;period=3600;max=16")
	f.Add("g=scrypt-aux;z=4z00;epoch=0;until=1;period=1;max=16;size=2048;keyed=1;session=60, g=sha256d-aux;z=1z00;epoch=0;until=1;period=1;max=16;size=2048;keyed=1;session=60")
	f.Add(" ; , ;=;")
	f.Fuzz(func(t *testing.T, h string) {
		o, err := ParsePrice(h)
		if err != nil {
			return
		}
		if err := o.Validate(); err != nil {
			t.Fatalf("parsed offer invalid: %v", err)
		}
		again, err := ParsePrice(o.String())
		if err != nil || again.String() != o.String() {
			t.Fatalf("%q → %q → %v", h, o.String(), err)
		}
	})
}

// FuzzPayment: any Sharenote header value goes through the service checks without panicking, and anything refused
// before check 10 leaves the spent-set untouched.
func FuzzPayment(f *testing.F) {
	f.Add("534e3455010007736861323536640000,zz")
	f.Add("")
	o, _ := ParsePrice("g=sha256d;z=1z00;epoch=7;until=1;period=3600;max=16")
	f.Fuzz(func(t *testing.T, h string) {
		notes := ParsePayment(h)
		for _, n := range notes {
			if n == "" || strings.Trim(n, " \t") != n { // OWS is space and tab only
				t.Fatalf("element %q", n)
			}
		}
		spent := &memSpent{}
		v := &Verifier{Origin: origin, Spent: spent}
		_, err := v.Pay(context.Background(), &o, Window{Epoch: 7, Accepting: true}, &Call{Notes: notes}, time.Unix(0, 0))
		if r, ok := err.(*Refusal); ok && r.Check < 10 && len(spent.m) != 0 {
			t.Fatal("recorded on an early refusal")
		}
	})
}
