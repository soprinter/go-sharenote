package snp01_test

import (
	"fmt"
	"math/big"
	"time"

	"github.com/soprinter/go-sharenote/snp01"
)

func ExampleParseLabel() {
	n, _ := snp01.ParseLabel("34.10Z")
	fmt.Println(n.Label(), n.Z(), n.Cents())
	// Output: 34z10 34 10
}

func ExampleSum() {
	// Notes aggregate in linear difficulty space, not by label: two 29Z50
	// notes double the difficulty, adding exactly one whole Z.
	total, _ := snp01.Sum(
		snp01.MustParseLabel("29Z50"),
		snp01.MustParseLabel("29Z50"),
	)
	fmt.Println(total.Label())
	// Output: 30z50
}

func ExampleNote_Scale() {
	// Scaling multiplies the continuous difficulty: 10Z00 x 8 = 2^10 * 8 = 2^13.
	n, _ := snp01.MustParseLabel("10Z00").Scale(8)
	fmt.Println(n.Label())
	// Output: 13z00
}

func ExampleWork() {
	// A pool sums each address's shares exactly and slices the block reward by
	// the proportional law, with no float64 drift.
	alpha := new(snp01.Work).Add(snp01.MustParseLabel("30Z00"))
	beta := new(snp01.Work).Add(snp01.MustParseLabel("30Z00"))

	var pool snp01.Work
	pool.AddRat(alpha.Rat()).AddRat(beta.Rat())

	reward := big.NewInt(1_000_000)
	payout, _ := alpha.Payout(&pool, reward)
	fmt.Println(payout)
	// Output: 500000
}

func ExampleFromHashrate() {
	// The hardest note a 1 TH/s rig can expect to mint every 5 seconds.
	n, _ := snp01.FromHashrate(1e12, 5*time.Second)
	fmt.Println(n.Label())
	// Output: 42z18
}

func ExampleFormatHashrate() {
	n := snp01.MustParseLabel("20Z00")
	hps, _ := n.RequiredHashrate(1 * time.Second)
	fmt.Println(snp01.FormatHashrate(hps))
	// Output: 1.05 MH/s
}
