package snp03

import (
	"math/big"
	"testing"
)

// P3R14-EXT-01 (SNPS-0003): the builder refuses a min in a unit other than msat or sat, so no signed announcement
// carries one; msat and sat build, and Due compares a payment in msat with either.
func TestPayMinUnitBuilder(t *testing.T) {
	for unit, ok := range map[string]bool{"msat": true, "sat": true, "usd": false, "btc": false, "SAT": false, "lightning-msat": false, "": false} {
		p := Pay{Destinations: []Destination{{Method: Lightning, Destination: "alice@ln.example"}}, Min: &Min{Amount: "2", Unit: unit}, CreatedAt: 1731000000}
		_, err := p.Build(sk(aliceSK))
		if (err == nil) != ok {
			t.Errorf("min in %q: %v", unit, err)
		}
	}
	sat := Pay{Min: &Min{Amount: "2", Unit: "sat"}}
	if sat.Due(big.NewInt(1999)) != DueCarry || sat.Due(big.NewInt(2000)) != DuePay || sat.Due(big.NewInt(0)) != DueNone {
		t.Fatal("2 sat")
	}
	ms := Pay{Min: &Min{Amount: "2", Unit: "msat"}}
	if ms.Due(big.NewInt(1)) != DueCarry || ms.Due(big.NewInt(2)) != DuePay {
		t.Fatal("2 msat")
	}
	if (&Pay{Min: &Min{Amount: "1", Unit: "usd"}}).Due(big.NewInt(5)) != DueNone {
		t.Fatal("a min no reader reads pays nothing")
	}
}
