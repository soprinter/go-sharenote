package snp05

import (
	"errors"
	"fmt"
	"math/big"
	"testing"
)

// P3R14-MON-01 (SNPS-0001): one zap carries at most the payee server's maxSendable and MaxZapMsat. Two periods of
// 5·10^17 msat: one planned, one left (their sum is past MaxZapMsat); 24 hourly periods of 5 000 000 msat at a
// maxSendable of 100 000 000: 20 planned, 4 left.
func TestPlanSettlesZapCap(t *testing.T) {
	big2 := map[uint64]int64{0: 5e17, 1: 5e17}
	l, due := owing(big2)
	ss, rest, _, _, err := PlanSettles(due, nil, l, nil, noCap)
	if err != nil || len(ss) != 1 || ss[0].First != rid(0) || len(rest) != 1 || rest[0].Period != 1 {
		t.Fatal(ss, rest, err)
	}
	if _, err := PayoutZap(payeeKey, testOffer, ss, []string{"wss://r.example"}, 1); err != nil {
		t.Fatal("the planned zap builds:", err)
	}
	h := map[uint64]int64{}
	for k := range uint64(24) {
		h[k] = 5000000
	}
	l, due = owing(h)
	ss, rest, _, _, err = PlanSettles(due, nil, l, nil, big.NewInt(100000000))
	if err != nil || len(ss) != 20 || sumOf(ss) != 100000000 || len(rest) != 4 || rest[0].Period != 20 {
		t.Fatal(len(ss), sumOf(ss), rest, err)
	}
	// Exactly at the bound plans, one msat below it leaves the last period.
	if ss, _, _, _, _ := PlanSettles(due, nil, l, nil, big.NewInt(99999999)); len(ss) != 19 {
		t.Fatal(len(ss))
	}
	// A maxSendable past MaxZapMsat is capped at it.
	l, due = owing(big2)
	if ss, rest, _, _, err := PlanSettles(due, nil, l, nil, new(big.Int).Lsh(big.NewInt(1), 200)); err != nil || len(ss) != 1 || len(rest) != 1 {
		t.Fatal(ss, rest, err)
	}
	// N2SF-4: a missing or non-positive maxSendable is bound 0: every period held at the destination, no error.
	for name, mx := range map[string]*big.Int{"nil": nil, "0": big.NewInt(0), "-1": big.NewInt(-1)} {
		if ss, rest, held, _, err := PlanSettles(due, nil, l, nil, mx); err != nil || len(ss) != 0 || len(rest) != 0 || len(held) != 2 {
			t.Errorf("maxSendable %s: %v %v %v %v", name, ss, rest, held, err)
		}
	}
}

// The range is cut at its last period that keeps the zap within the bound; what is cut waits. 72 hourly periods of
// 2·10^16: the range folds 46 (9.2·10^17 ≤ MaxZapMsat), the other 26 wait. A period owing more than the bound on its
// own never blocks the others: it is left, the rest are planned.
func TestPlanSettlesRangeCut(t *testing.T) {
	h := map[uint64]int64{}
	for k := range uint64(72) {
		h[k] = 2e16
	}
	l, due := owing(h)
	ss, rest, _, _, err := PlanSettles(due, nil, l, nil, noCap)
	if err != nil || len(ss) != 1 || !ss[0].IsRange() || ss[0].First != rid(0) || ss[0].Last != rid(45) ||
		ss[0].Msat.Cmp(big.NewInt(46*2e16)) != 0 || len(rest) != 26 || rest[0].Period != 46 {
		t.Fatal(ss, len(rest), err)
	}
	if v := judge(l, zapWith(sumOf(ss), ss)); v.Err != nil || len(v.Refused) != 0 {
		t.Fatal(v)
	}
	// Too small for even two periods of the run: no range, singles that fit.
	if ss, rest, _, _, err := PlanSettles(due, nil, l, nil, big.NewInt(3e16)); err != nil || len(ss) != 1 || ss[0].IsRange() || len(rest) != 71 {
		t.Fatal(ss, len(rest), err)
	}
	// The oldest period owes more than the server takes: held; the 3 others planned.
	l, due = owing(map[uint64]int64{0: 1000, 1: 10, 2: 10, 3: 10})
	ss, rest, held, _, err := PlanSettles(due, nil, l, nil, big.NewInt(500))
	if err != nil || len(ss) != 3 || ss[0].First != rid(1) || len(rest) != 0 || len(held) != 1 || held[0].Period != 0 {
		t.Fatal(ss, rest, held, err)
	}
}

// Attack (malicious or low-cap payee server): retrying the plan after each payout pays every period that fits on its
// own, never past the bound, never a period twice; only a period past the bound on its own stays held.
func TestPlanSettlesCapProgress(t *testing.T) {
	h := map[uint64]int64{}
	for k := range uint64(100) {
		h[k] = int64(k%7+1) * 1000
	}
	h[50] = 1e9 // past the server's bound on its own
	l, due := owing(h)
	maxSendable := big.NewInt(30000)
	var sent []Sent
	paid := map[uint64]bool{}
	for round := range 200 {
		ss, rest, held, _, err := PlanSettles(due, sent, l, nil, maxSendable)
		if err != nil {
			t.Fatal(err)
		}
		if len(held) != 1 || held[0].Period != 50 {
			t.Fatal("held:", held)
		}
		if len(ss) == 0 {
			if len(rest) != 0 {
				t.Fatal("left:", rest)
			}
			if len(paid) != 99 {
				t.Fatal("paid", len(paid))
			}
			return
		}
		if big.NewInt(sumOf(ss)).Cmp(maxSendable) > 0 {
			t.Fatal("over the bound", sumOf(ss))
		}
		got, _ := planned(t, ss, nil, l)
		for _, p := range got {
			if paid[p] && h[p] > 0 {
				t.Fatal("period planned twice", p)
			}
			paid[p] = true
		}
		z, err := PayoutZap(payeeKey, testOffer, ss, []string{"wss://r.example"}, 1)
		if err != nil {
			t.Fatal(err)
		}
		z.Signer, z.ID = issuerKey, fmt.Sprintf("%064x", 0xc000+round)
		sent = append(sent, sentOf(z, SentSettled, uint64(round+1)))
	}
	t.Fatal("no end")
}

// P3R14-AUD-01: the builders write only what a reader reads: a sum past MaxZapMsat is refused, at it built.
func TestPayoutZapAmountBound(t *testing.T) {
	half := new(big.Int).Rsh(maxZapMsat, 1) // 461168601842738790
	over := []Settles{{First: rid(0), Msat: half}, {First: rid(1), Msat: new(big.Int).Add(half, big.NewInt(1))}}
	if _, err := PayoutZap(payeeKey, testOffer, over, []string{"wss://r.example"}, 1); !errors.Is(err, ErrZapAmount) {
		t.Fatal("…581:", err)
	}
	at := []Settles{{First: rid(0), Msat: half}, {First: rid(1), Msat: new(big.Int).Set(half)}}
	if z, err := PayoutZap(payeeKey, testOffer, at, []string{"wss://r.example"}, 1); err != nil || z.AmountMsat.Cmp(maxZapMsat) != 0 {
		t.Fatal("…580:", err)
	}
	offer := rid(500)
	ps := []LnPeriod{{offer, 0, 3600, half}, {offer, 3600, 7200, new(big.Int).Add(half, big.NewInt(1))}}
	if _, err := LnGuestZap("alice@ln.example", serverKey, ps, []string{"wss://r.example"}, 1); !errors.Is(err, ErrZapAmount) {
		t.Fatal("ln …581:", err)
	}
	ps[1].Msat = new(big.Int).Set(half)
	if _, err := LnGuestZap("alice@ln.example", serverKey, ps, []string{"wss://r.example"}, 1); err != nil {
		t.Fatal("ln …580:", err)
	}
}

// P3R14-MON-01 + P3R10-MON-02 (SNPS-0022): an ln: guest's plan takes the end and the msat from the ledger, drops a
// period owing 0 (as PlanSettles does), and stays within the guest server's maxSendable.
func TestPlanLnPeriodsLedger(t *testing.T) {
	offer := rid(500)
	l := &lnLedger{offer: offer, periods: map[uint64][2]int64{}}
	var due []LnDue
	for k := range uint64(24) {
		l.periods[k*3600] = [2]int64{int64(k+1) * 3600, 5000000}
		due = append(due, LnDue{Offer: offer, Start: k * 3600, End: (k + 1) * 3600})
	}
	l.periods[3*3600] = [2]int64{4 * 3600, 0} // owes nothing: dropped, no error
	ps, rest, _, _, err := PlanLnPeriods(due, nil, "alice@ln.example", l, nil, big.NewInt(100000000))
	if err != nil || len(ps) != 20 || len(rest) != 3 || ps[3].Start != 4*3600 || ps[0].End != 3600 || ps[0].Msat.Int64() != 5000000 {
		t.Fatal(len(ps), len(rest), err)
	}
	for _, p := range append(ps, rest...) {
		if p.Start == 3*3600 {
			t.Fatal("a period owing nothing is never planned nor left")
		}
	}
	if _, err := LnGuestZap("alice@ln.example", serverKey, ps, []string{"wss://r.example"}, 1); err != nil {
		t.Fatal(err)
	}
	// A period past the bound on its own is held; the others go.
	l.periods[0] = [2]int64{3600, 2e8}
	ps, rest, held, _, err := PlanLnPeriods(due, nil, "alice@ln.example", l, nil, big.NewInt(100000000))
	if err != nil || len(ps) != 20 || ps[0].Start != 3600 || len(rest) != 2 || len(held) != 1 || held[0].Start != 0 {
		t.Fatal(len(ps), rest, held, err)
	}
	// N2SF-4: no usable maxSendable holds every open period, no error.
	for name, mx := range map[string]*big.Int{"nil": nil, "0": big.NewInt(0)} {
		if ps, rest, held, _, err := PlanLnPeriods(due, nil, "alice@ln.example", l, nil, mx); err != nil || len(ps) != 0 || len(rest) != 0 || len(held) != 23 {
			t.Errorf("maxSendable %s: %d %d %d %v", name, len(ps), len(rest), len(held), err)
		}
	}
	// Two periods of 5·10^17 at noCap: one planned, one left.
	l2 := &lnLedger{offer: offer, periods: map[uint64][2]int64{0: {3600, 5e17}, 3600: {7200, 5e17}}}
	ps, rest, _, _, err = PlanLnPeriods([]LnDue{{offer, 0, 3600}, {offer, 3600, 7200}}, nil, "alice@ln.example", l2, nil, noCap)
	if err != nil || len(ps) != 1 || len(rest) != 1 {
		t.Fatal(ps, rest, err)
	}
}
