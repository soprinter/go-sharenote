package snp05

import (
	"fmt"
	"math/big"
	"slices"
	"testing"
)

// periodsOf is the period of each due.
func periodsOf(ds []Due) []uint64 {
	out := []uint64{}
	for _, d := range ds {
		out = append(out, d.Period)
	}
	return out
}

// N2SF-1 (SNPS-0038): the planners take the server's minSendable. A plan whose sum is below it restarts after its
// oldest period, so a period that cannot reach minSendable never stalls the ones that can.
func TestPlanSettlesMinSendable(t *testing.T) {
	// minSendable 1 000 000, maxSendable 1 500 000, owed [600 000, 1 200 000]: [600 000] alone is below the least
	// (and 1 800 000 is over the most), so the plan restarts at period 1 and pays it; period 0 waits.
	l, due := owing(map[uint64]int64{0: 600000, 1: 1200000})
	ss, rest, held, err := PlanSettles(due, nil, l, big.NewInt(1000000), big.NewInt(1500000))
	if err != nil || len(ss) != 1 || ss[0].First != rid(1) || !slices.Equal(periodsOf(rest), []uint64{0}) || len(held) != 0 {
		t.Fatal(ss, rest, held, err)
	}
	// minSendable 95 000, maxSendable 100 000, a first period of 90 000 then five of 20 000: the five are one zap.
	l, due = owing(map[uint64]int64{0: 90000, 1: 20000, 2: 20000, 3: 20000, 4: 20000, 5: 20000})
	ss, rest, _, err = PlanSettles(due, nil, l, big.NewInt(95000), big.NewInt(100000))
	if err != nil || len(ss) != 5 || sumOf(ss) != 100000 || !slices.Equal(periodsOf(rest), []uint64{0}) {
		t.Fatal(ss, rest, err)
	}
	// Everything owed is below minSendable: nothing planned, every period waits (SNP-08 below-min), nothing held.
	l, due = owing(map[uint64]int64{0: 10, 1: 0, 2: 20})
	ss, rest, held, err = PlanSettles(due, nil, l, big.NewInt(31), big.NewInt(1000))
	if err != nil || len(ss) != 0 || !slices.Equal(periodsOf(rest), []uint64{0, 2}) || len(held) != 0 {
		t.Fatal(ss, rest, held, err)
	}
	// At minSendable exactly it pays; a nil or 0 minSendable is 1 msat.
	for _, mn := range []*big.Int{big.NewInt(30), nil, big.NewInt(0), big.NewInt(-5)} {
		if ss, rest, _, err := PlanSettles(due, nil, l, mn, big.NewInt(1000)); err != nil || len(ss) != 2 || len(rest) != 0 {
			t.Fatal(mn, ss, rest, err)
		}
	}
	// A minSendable above maxSendable: no zap can reach that server, every period is held (no-pay-address).
	if ss, rest, held, err := PlanSettles(due, nil, l, big.NewInt(2000), big.NewInt(1000)); err != nil || len(ss) != 0 || len(rest) != 0 ||
		!slices.Equal(periodsOf(held), []uint64{0, 2}) {
		t.Fatal(ss, rest, held, err)
	}
}

// N2SF-3 (SNPS-0040): a period owing more than the bound on its own is held and splits its run like a paid period,
// so the run behind it still folds into one range.
func TestPlanSettlesHeldIsAGap(t *testing.T) {
	// zapMax 100, period 0 owes 200, periods 1..48 owe 1: one range over 1..48, period 0 held.
	h := map[uint64]int64{0: 200}
	for k := uint64(1); k <= 48; k++ {
		h[k] = 1
	}
	l, due := owing(h)
	ss, rest, held, err := PlanSettles(due, nil, l, nil, big.NewInt(100))
	if err != nil || len(ss) != 1 || !ss[0].IsRange() || ss[0].First != rid(1) || ss[0].Last != rid(48) || sumOf(ss) != 48 ||
		len(rest) != 0 || !slices.Equal(periodsOf(held), []uint64{0}) {
		t.Fatal(ss, rest, held, err)
	}
	// The review's input: zapMax 10^8, period 1 owes 10^9, periods 2..100 owe 30: one range of 2970, not 24 singles
	// of 720 that a minSendable of 1000 would refuse for ever.
	h = map[uint64]int64{1: 1e9}
	for k := uint64(2); k <= 100; k++ {
		h[k] = 30
	}
	l, due = owing(h)
	ss, rest, held, err = PlanSettles(due, nil, l, big.NewInt(1000), big.NewInt(1e8))
	if err != nil || len(ss) != 1 || !ss[0].IsRange() || sumOf(ss) != 2970 || len(rest) != 0 || !slices.Equal(periodsOf(held), []uint64{1}) {
		t.Fatal(ss, rest, held, err)
	}
	if v := judge(l, zapWith(sumOf(ss), ss)); v.Err != nil || len(v.Refused) != 0 {
		t.Fatal(v)
	}
	// A held period in the middle of a run splits it: the longer side folds.
	h = map[uint64]int64{}
	for k := range uint64(60) {
		h[k] = 1
	}
	h[20] = 1000
	l, due = owing(h)
	ss, _, held, err = PlanSettles(due, nil, l, nil, big.NewInt(100))
	if err != nil || !ss[0].IsRange() || ss[0].First != rid(21) || ss[0].Last != rid(59) || !slices.Equal(periodsOf(held), []uint64{20}) {
		t.Fatal(ss, held, err)
	}
}

// N2SF-4 (SNPS-0041): the planners say which periods are held at the destination. E-SNP05-76's third guest: one period
// of 2·10^8 beside 23 small ones at maxSendable 10^8 — the small ones are paid, the big one is held, never in rest.
func TestPlanSettlesHeldList(t *testing.T) {
	h := map[uint64]int64{0: 2e8}
	for k := uint64(1); k <= 23; k++ {
		h[k] = 1000
	}
	l, due := owing(h)
	ss, rest, held, err := PlanSettles(due, nil, l, nil, big.NewInt(1e8))
	if err != nil || len(ss) != 23 || len(rest) != 0 || !slices.Equal(periodsOf(held), []uint64{0}) {
		t.Fatal(len(ss), rest, held, err)
	}
	// A server that answers no maxSendable holds everything: the payee's action, not an issuer error.
	ss, rest, held, err = PlanSettles(due, nil, l, nil, nil)
	if err != nil || len(ss) != 0 || len(rest) != 0 || len(held) != 24 {
		t.Fatal(len(ss), len(rest), len(held), err)
	}
	// A period owing nothing is never held, even at bound 0.
	l, due = owing(map[uint64]int64{0: 0, 1: 5})
	if _, rest, held, err := PlanSettles(due, nil, l, nil, big.NewInt(0)); err != nil || len(rest) != 0 || !slices.Equal(periodsOf(held), []uint64{1}) {
		t.Fatal(rest, held, err)
	}
}

// Attack (a payee server whose bounds are tight, a ledger of uneven periods): retrying the plan after each payout
// never plans a zap outside [minSendable, maxSendable], never a period twice, ends with every period paid, held or
// below minSendable together with every period after it, and the held ones are exactly those over the bound.
func TestPlanSettlesBoundsProgress(t *testing.T) {
	for _, bounds := range [][2]int64{{1, 30000}, {25000, 30000}, {29000, 30000}, {30000, 30000}} {
		h := map[uint64]int64{}
		for k := range uint64(120) {
			h[k] = int64(k%11+1) * 1000
		}
		h[50], h[51] = 1e9, 0
		l, due := owing(h)
		lo, hi := big.NewInt(bounds[0]), big.NewInt(bounds[1])
		var sent []Sent
		paid := map[uint64]bool{}
		for round := 0; ; round++ {
			if round > 400 {
				t.Fatal(bounds, "no end")
			}
			ss, rest, held, err := PlanSettles(due, sent, l, lo, hi)
			if err != nil {
				t.Fatal(err)
			}
			if !slices.Equal(periodsOf(held), []uint64{50}) {
				t.Fatal(bounds, "held:", held)
			}
			if len(ss) == 0 {
				var tail int64
				for _, d := range rest {
					tail += h[d.Period]
				}
				if tail >= bounds[0] && len(rest) <= MaxSettles && tail <= bounds[1] {
					t.Fatal(bounds, "an empty plan while the rest would pay:", rest)
				}
				for k := range uint64(120) {
					if h[k] > 0 && k != 50 && !paid[k] && !slices.Contains(periodsOf(rest), k) {
						t.Fatal(bounds, "period neither paid nor left", k)
					}
				}
				break
			}
			if s := sumOf(ss); s < bounds[0] || s > bounds[1] {
				t.Fatal(bounds, "outside the bounds", s)
			}
			got, _ := planned(t, ss, nil, l)
			for _, p := range got {
				if paid[p] && h[p] > 0 {
					t.Fatal(bounds, "period planned twice", p)
				}
				paid[p] = true
			}
			z, err := PayoutZap(payeeKey, testOffer, ss, []string{"wss://r.example"}, 1)
			if err != nil {
				t.Fatal(err)
			}
			z.Signer, z.ID = issuerKey, fmt.Sprintf("%064x", 0xd000+round)
			sent = append(sent, sentOf(z, SentSettled, uint64(round+1)))
		}
	}
}

// N2SF-1/4 for an ln: guest: the same bounds, restart and held list.
func TestPlanLnPeriodsBounds(t *testing.T) {
	offer := rid(500)
	l := &lnLedger{offer: offer, periods: map[uint64][2]int64{
		0: {3600, 90000}, 3600: {7200, 20000}, 7200: {10800, 20000}, 10800: {14400, 20000}, 14400: {18000, 20000},
		18000: {21600, 20000}, 21600: {25200, 5e8},
	}}
	var due []LnDue
	for _, s := range []uint64{0, 3600, 7200, 10800, 14400, 18000, 21600} {
		due = append(due, LnDue{Offer: offer, Start: s})
	}
	ps, rest, held, err := PlanLnPeriods(due, nil, "alice@ln.example", l, big.NewInt(95000), big.NewInt(100000))
	if err != nil || len(ps) != 5 || ps[0].Start != 3600 || len(rest) != 1 || rest[0].Start != 0 || len(held) != 1 || held[0].Start != 21600 {
		t.Fatal(ps, rest, held, err)
	}
	if _, err := LnGuestZap("alice@ln.example", serverKey, ps, []string{"wss://r.example"}, 1); err != nil {
		t.Fatal(err)
	}
	// Below minSendable however it is planned: nothing, everything waits.
	ps, rest, held, err = PlanLnPeriods(due[:1], nil, "alice@ln.example", l, big.NewInt(95000), big.NewInt(100000))
	if err != nil || len(ps) != 0 || len(rest) != 1 || len(held) != 0 {
		t.Fatal(ps, rest, held, err)
	}
}
