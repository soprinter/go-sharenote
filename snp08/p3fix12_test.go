package snp08

import (
	"errors"
	"math/big"
	"strings"
	"testing"

	"github.com/soprinter/go-sharenote/v3/types"
)

// tenTo is 10^n.
func tenTo(n int64) *big.Int { return new(big.Int).Exp(big.NewInt(10), big.NewInt(n), nil) }

// P3F12-2 (P3R12-UX-01): the builders apply the readers' digit bounds (SNP-01 §Decimals): a rate of 21 digits (a
// 200 EH/s report) or a balance amount of 41 digits is the builder's error, never a report every reader refuses. At
// the bounds (20 and 40 digits) the report is written and reads back.
func TestBuildersApplyTheReadersBounds(t *testing.T) {
	max20 := new(big.Int).Sub(tenTo(20), big.NewInt(1)) // 20 nines
	max40 := new(big.Int).Sub(tenTo(40), big.NewInt(1))
	owner := func(rate *big.Int) Report {
		return Report{Scope: ScopeOwner, E: eID, State: StateMining, Work: WorkUsual, Rates: []AlgorithmRate{{"sha256d-aux", rate}}}
	}
	guest := func(earned *big.Int) Report {
		return Report{Scope: ScopeGuest, E: eID, State: StateMining, Balances: []Balance{{Offer: offA, Unit: types.UnitLightningMsat,
			Earned: earned, Paid: new(big.Int), Unpaid: new(big.Int).Set(earned)}}}
	}
	worker := func(rate *big.Int) Report {
		rp := owner(rate)
		rp.Workers, rp.Count = []Worker{{Name: "w1", Algorithm: "sha256d-aux", Rate: rate, LastShare: 1}}, 1
		return rp
	}
	for name, rp := range map[string]Report{"rate of 20 digits": owner(max20), "balance of 40 digits": guest(max40), "worker rate of 20 digits": worker(max20)} {
		rs, err := rp.Rumors(bob, 1, 0)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		for _, r := range rs {
			if _, err := ParseReport(&r, rp.Scope); err != nil {
				t.Fatalf("%s: written but not read: %v", name, err)
			}
		}
	}
	for name, rp := range map[string]Report{"rate of 21 digits": owner(new(big.Int).Mul(big.NewInt(2), tenTo(20))),
		"balance of 41 digits": guest(tenTo(40)), "worker rate of 21 digits": worker(tenTo(20)),
		"rate of 4400 digits": owner(tenTo(4399))} {
		if _, err := rp.Rumors(bob, 1, 0); !errors.Is(err, ErrReport) {
			t.Errorf("%s: %v, want the report error", name, err)
		}
		if err := rp.Check(); !errors.Is(err, ErrReport) {
			t.Errorf("%s: Check %v", name, err)
		}
	}
	// The status builder: a rate past 20 digits is ErrStatus, at 20 digits the status is written.
	run := Status{D: dA, E: strings.Repeat("e", 64), State: Running, G: "sha256d-aux", Z: "12z00"}
	run.Rate = max20
	if _, err := run.Rumor(bob, 5); err != nil {
		t.Fatal(err)
	}
	for _, rate := range []*big.Int{tenTo(20), tenTo(4399)} {
		run.Rate = rate
		if _, err := run.Rumor(bob, 5); !errors.Is(err, ErrStatus) {
			t.Errorf("status rate of %d digits: %v", len(rate.String()), err)
		}
	}
}
