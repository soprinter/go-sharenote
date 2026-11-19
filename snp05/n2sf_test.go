package snp05

import (
	"errors"
	"fmt"
	"math/big"
	"slices"
	"testing"
	"time"
)

// periodsOf is the period of each due.
func periodsOf(ds []Due) []uint64 {
	out := []uint64{}
	for _, d := range ds {
		out = append(out, d.Period)
	}
	return out
}

// N2SF-1, N2SF-10, N2SF-14 (SNPS-0038, SNPS-0043, SNPS-0046): the planners take the server's minSendable in one
// linear pass: a plan reaching it is sent; all owed below it is carried (below-min); a plan below it is planned again
// from the oldest period owing it alone, the periods before it held; with none, everything is held (no-pay-address).
func TestPlanSettlesMinSendable(t *testing.T) {
	// minSendable 1 000 000, maxSendable 1 500 000, owed [600 000, 1 200 000]: [600 000] alone is below the least
	// (and 1 800 000 is over the most), so the zap pays period 1 and period 0 is held: no zap within the server's
	// range carries it beside what is owed now (SNP-08 no-pay-address, the payee's action).
	l, due := owing(map[uint64]int64{0: 600000, 1: 1200000})
	ss, rest, held, carried, err := PlanSettles(due, nil, l, big.NewInt(1000000), big.NewInt(1500000))
	if err != nil || len(ss) != 1 || ss[0].First != rid(1) || len(rest) != 0 || !slices.Equal(periodsOf(held), []uint64{0}) || len(carried) != 0 {
		t.Fatal(ss, rest, held, carried, err)
	}
	// minSendable 95 000, maxSendable 100 000, a first period of 90 000 then five of 20 000: the oldest-first plan is
	// [90 000], no period owes 95 000 alone: everything is held — the server's range is too narrow for what is owed.
	l, due = owing(map[uint64]int64{0: 90000, 1: 20000, 2: 20000, 3: 20000, 4: 20000, 5: 20000})
	ss, rest, held, carried, err = PlanSettles(due, nil, l, big.NewInt(95000), big.NewInt(100000))
	if err != nil || len(ss) != 0 || len(rest) != 0 || len(held) != 6 || len(carried) != 0 {
		t.Fatal(ss, rest, held, carried, err)
	}
	// Everything owed is below minSendable: nothing planned, every period carried (SNP-08 below-min), nothing held.
	l, due = owing(map[uint64]int64{0: 10, 1: 0, 2: 20})
	ss, rest, held, carried, err = PlanSettles(due, nil, l, big.NewInt(31), big.NewInt(1000))
	if err != nil || len(ss) != 0 || len(rest) != 0 || len(held) != 0 || !slices.Equal(periodsOf(carried), []uint64{0, 2}) {
		t.Fatal(ss, rest, held, carried, err)
	}
	// At minSendable exactly it pays; a nil or 0 minSendable is 1 msat.
	for _, mn := range []*big.Int{big.NewInt(30), nil, big.NewInt(0), big.NewInt(-5)} {
		if ss, rest, _, _, err := PlanSettles(due, nil, l, mn, big.NewInt(1000)); err != nil || len(ss) != 2 || len(rest) != 0 {
			t.Fatal(mn, ss, rest, err)
		}
	}
	// A minSendable above maxSendable: no zap can reach that server, every period is held (no-pay-address).
	if ss, rest, held, _, err := PlanSettles(due, nil, l, big.NewInt(2000), big.NewInt(1000)); err != nil || len(ss) != 0 || len(rest) != 0 ||
		!slices.Equal(periodsOf(held), []uint64{0, 2}) {
		t.Fatal(ss, rest, held, err)
	}
}

// N2SDKR2-ATT-02 (SNPS-0044): past 24 periods the range is planned first and pushes out an older period that fits the
// bounds alone; the plan below the least is planned again, without a range, from that period: [950, 10 × 5] = 1000.
func TestPlanSettlesRangePushesOut(t *testing.T) {
	h := map[uint64]int64{1: 950}
	for k := uint64(3); k <= 32; k++ {
		h[k] = 10
	}
	l, due := owing(h)
	ss, rest, held, carried, err := PlanSettles(due, nil, l, big.NewInt(900), big.NewInt(1000))
	if err != nil || len(ss) != 6 || ss[0].First != rid(1) || sumOf(ss) != 1000 || len(rest) != 25 || len(held) != 0 || len(carried) != 0 {
		t.Fatal(ss, rest, held, carried, err)
	}
	if v := judge(l, zapWith(sumOf(ss), ss)); v.Err != nil || len(v.Refused) != 0 {
		t.Fatal(v)
	}
}

// N2SDKR2-ATT-01 (SNPS-0043), attack: a payee whose own server answers minSendable = maxSendable and who is owed just
// below it in each of 10 000 periods never stalls the issuer's payout run: one plan is linear (formerly a restart per
// period, ~10 s at 8 760 periods). Everything is held (enough is owed, no zap fits the range).
func TestPlanSettlesTightBoundsLinear(t *testing.T) {
	const n = 10000
	h := map[uint64]int64{}
	for k := range uint64(n) {
		h[k] = 999
	}
	l, due := owing(h)
	start := time.Now()
	ss, rest, held, carried, err := PlanSettles(due, nil, l, big.NewInt(1000), big.NewInt(1000))
	if d := time.Since(start); d > 2*time.Second {
		t.Fatal("plan took", d)
	}
	if err != nil || len(ss) != 0 || len(rest) != 0 || len(held) != n || len(carried) != 0 {
		t.Fatal(len(ss), len(rest), len(held), len(carried), err)
	}
	lnl := &lnLedger{offer: rid(500), periods: map[uint64][2]int64{}}
	var lnDue []LnDue
	for k := range uint64(n) {
		lnl.periods[k*3600] = [2]int64{int64(k+1) * 3600, 999}
		lnDue = append(lnDue, LnDue{Offer: rid(500), Start: k * 3600})
	}
	start = time.Now()
	ps, lrest, lheld, lcarried, err := PlanLnPeriods(lnDue, nil, "alice@ln.example", lnl, big.NewInt(1000), big.NewInt(1000))
	if d := time.Since(start); d > 2*time.Second {
		t.Fatal("ln plan took", d)
	}
	// An ln: guest's run folds (N2SF-11): one range of one period is no range, so with min = max = 1000 no zap fits
	// 999-msat periods either: all held.
	if err != nil || len(ps) != 0 || len(lrest) != 0 || len(lheld) != n || len(lcarried) != 0 {
		t.Fatal(len(ps), len(lrest), len(lheld), len(lcarried), err)
	}
	// At [1998, 1998] two consecutive periods are one zap: the range folds the run and is cut at two periods.
	ps, lrest, lheld, _, err = PlanLnPeriods(lnDue, nil, "alice@ln.example", lnl, big.NewInt(1998), big.NewInt(1998))
	if err != nil || len(ps) != 1 || ps[0].Msat.Int64() != 1998 || ps[0].End-ps[0].Start != 7200 || len(lrest) != n-2 || len(lheld) != 0 {
		t.Fatal(ps, len(lrest), len(lheld), err)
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
	ss, rest, held, _, err := PlanSettles(due, nil, l, nil, big.NewInt(100))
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
	ss, rest, held, _, err = PlanSettles(due, nil, l, big.NewInt(1000), big.NewInt(1e8))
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
	ss, _, held, _, err = PlanSettles(due, nil, l, nil, big.NewInt(100))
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
	ss, rest, held, _, err := PlanSettles(due, nil, l, nil, big.NewInt(1e8))
	if err != nil || len(ss) != 23 || len(rest) != 0 || !slices.Equal(periodsOf(held), []uint64{0}) {
		t.Fatal(len(ss), rest, held, err)
	}
	// A server that answers no maxSendable holds everything: the payee's action, not an issuer error.
	ss, rest, held, _, err = PlanSettles(due, nil, l, nil, nil)
	if err != nil || len(ss) != 0 || len(rest) != 0 || len(held) != 24 {
		t.Fatal(len(ss), len(rest), len(held), err)
	}
	// A period owing nothing is never held, even at bound 0.
	l, due = owing(map[uint64]int64{0: 0, 1: 5})
	if _, rest, held, _, err := PlanSettles(due, nil, l, nil, big.NewInt(0)); err != nil || len(rest) != 0 || !slices.Equal(periodsOf(held), []uint64{1}) {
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
			ss, rest, held, carried, err := PlanSettles(due, sent, l, lo, hi)
			if err != nil {
				t.Fatal(err)
			}
			if !slices.Contains(periodsOf(held), 50) {
				t.Fatal(bounds, "held:", held)
			}
			if len(ss) == 0 {
				// The end: nothing waits; what is left is carried (all of it below the least) or held (enough owed, no
				// zap within the range carries it, no open period owing the least alone).
				if len(rest) != 0 {
					t.Fatal(bounds, "an empty plan leaves periods waiting:", rest)
				}
				var owed int64
				for _, d := range carried {
					owed += h[d.Period]
				}
				if len(carried) > 0 && owed >= bounds[0] {
					t.Fatal(bounds, "carried while the least is owed:", carried)
				}
				for _, d := range held {
					if d.Period != 50 && h[d.Period] >= bounds[0] {
						t.Fatal(bounds, "held a period that pays alone:", d.Period)
					}
				}
				for k := range uint64(120) {
					if h[k] > 0 && !paid[k] && !slices.Contains(periodsOf(held), k) && !slices.Contains(periodsOf(carried), k) {
						t.Fatal(bounds, "period neither paid, held nor carried", k)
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

// N2SF-1/4/10/14 for an ln: guest: the same bounds and lists.
func TestPlanLnPeriodsBounds(t *testing.T) {
	offer := rid(500)
	l := &lnLedger{offer: offer, periods: map[uint64][2]int64{
		0: {3600, 90000}, 3600: {7200, 20000}, 7200: {10800, 20000}, 10800: {14400, 20000}, 14400: {18000, 20000},
		18000: {21600, 20000}, 21600: {25200, 5e8}, 25200: {28800, 96000},
	}}
	var due []LnDue
	for _, s := range []uint64{0, 3600, 7200, 10800, 14400, 18000, 21600, 25200} {
		due = append(due, LnDue{Offer: offer, Start: s})
	}
	// [95000, 100000]: the oldest-first plan [90000] is below the least; 25200 owes 96000 alone, so the zap pays it and
	// every older period owing something is held; 21600 is held over the most.
	ps, rest, held, carried, err := PlanLnPeriods(due, nil, "alice@ln.example", l, big.NewInt(95000), big.NewInt(100000))
	if err != nil || len(ps) != 1 || ps[0].Start != 25200 || len(rest) != 0 || len(held) != 7 || len(carried) != 0 {
		t.Fatal(ps, rest, held, carried, err)
	}
	if _, err := LnGuestZap("alice@ln.example", serverKey, ps, []string{"wss://r.example"}, 1); err != nil {
		t.Fatal(err)
	}
	// Below minSendable however it is planned: nothing, everything carried.
	ps, rest, held, carried, err = PlanLnPeriods(due[:1], nil, "alice@ln.example", l, big.NewInt(95000), big.NewInt(100000))
	if err != nil || len(ps) != 0 || len(rest) != 0 || len(held) != 0 || len(carried) != 1 {
		t.Fatal(ps, rest, held, carried, err)
	}
}

// N2SF-11 (SNPS-0045): an ln: period tag may name a range of consecutive periods — its start the first one's, its end
// the last one's, its msat their sum — judged as one tag: all of it settles or none of it.
func TestLnRangeJudge(t *testing.T) {
	offer := rid(500)
	ledger := func() *lnLedger {
		l := &lnLedger{offer: offer, periods: map[uint64][2]int64{}}
		for k := range int64(6) {
			l.periods[uint64(k*3600)] = [2]int64{(k + 1) * 3600, 30}
		}
		l.periods[2*3600] = [2]int64{3 * 3600, 0} // owes nothing: only ever inside a range
		return l
	}
	zap := func(n int, ps ...LnPeriod) *ZapRequest {
		z, err := LnGuestZap("alice@ln.example", serverKey, ps, []string{"wss://r.example"}, 1)
		if err != nil {
			t.Fatal(err)
		}
		z.Signer, z.ID = issuerKey, fmt.Sprintf("%064x", 0xe000+n)
		return z
	}
	all := LnPeriod{offer, 0, 6 * 3600, big.NewInt(150)}
	if v := judgeLn(zap(1, all), "alice@ln.example", ledger()); v.Err != nil || len(v.Refused) != 0 || v.PaidMsat.Int64() != 150 {
		t.Fatal("a range over six periods", v)
	}
	for name, c := range map[string]struct {
		p      LnPeriod
		reason string
	}{
		"end inside a period":     {LnPeriod{offer, 0, 6*3600 - 1, big.NewInt(150)}, TagUnknown},
		"end past the last":       {LnPeriod{offer, 0, 7 * 3600, big.NewInt(150)}, TagUnknown},
		"start inside a period":   {LnPeriod{offer, 1, 6 * 3600, big.NewInt(150)}, TagUnknown},
		"1 msat short":            {LnPeriod{offer, 0, 6 * 3600, big.NewInt(149)}, TagAmount},
		"1 msat over":             {LnPeriod{offer, 0, 6 * 3600, big.NewInt(151)}, TagAmount},
		"another offer's periods": {LnPeriod{rid(501), 0, 6 * 3600, big.NewInt(150)}, TagUnknown},
	} {
		if v := judgeLn(zap(2, c.p), "alice@ln.example", ledger()); v.Err != nil || !slices.Equal(v.Refused, []TagRefusal{{0, c.reason}}) || v.PaidMsat.Sign() != 0 {
			t.Errorf("%s: %v", name, v)
		}
	}
	// A range with one period paid before is refused whole (already-paid), and blocks nothing: the periods it names
	// that were not paid stay owed.
	one := zap(3, LnPeriod{offer, 3 * 3600, 4 * 3600, big.NewInt(30)})
	if v := judgeLn(zap(4, all), "alice@ln.example", ledger(), one); !slices.Equal(v.Refused, []TagRefusal{{0, TagAlreadyPaid}}) {
		t.Fatal("a range over a paid period", v)
	}
	// Attack: two tags of one zap sharing a second name one period twice: refused at the zap level.
	for _, tags := range [][][]string{
		{{"period", offer, "0", "7200", "60"}, {"period", offer, "3600", "10800", "30"}},
		{{"period", offer, "0", "21600", "150"}, {"period", offer, "7200", "10800", "1"}},
		{{"period", offer, "0", "3600", "30"}, {"period", offer, "0", "3600", "30"}},
	} {
		var sum int64
		for _, x := range tags {
			m, _ := new(big.Int).SetString(x[4], 10)
			sum += m.Int64()
		}
		if _, err := ParseLnPeriods(append(tags, []string{"e", offer}), big.NewInt(sum)); !errors.Is(err, ErrSettles) {
			t.Fatal("overlapping period tags", tags, err)
		}
	}
	// Adjacent tags do not overlap.
	if _, err := ParseLnPeriods([][]string{{"period", offer, "0", "7200", "60"}, {"period", offer, "7200", "21600", "90"}, {"e", offer}}, big.NewInt(150)); err != nil {
		t.Fatal(err)
	}
	// The plan folds an ln: guest's tiny periods (30 msat each at minSendable 1000): 40 consecutive periods are one
	// range of 1200 msat, paid, judged without refusal; at 24 or fewer periods the sum is 720, all carried.
	l := &lnLedger{offer: offer, periods: map[uint64][2]int64{}}
	var due []LnDue
	for k := range uint64(40) {
		l.periods[k*3600] = [2]int64{int64(k+1) * 3600, 30}
		due = append(due, LnDue{offer, k * 3600})
	}
	ps, rest, held, carried, err := PlanLnPeriods(due, nil, "alice@ln.example", l, big.NewInt(1000), noCap)
	if err != nil || len(ps) != 1 || ps[0].Start != 0 || ps[0].End != 40*3600 || ps[0].Msat.Int64() != 1200 || len(rest)+len(held)+len(carried) != 0 {
		t.Fatal(ps, rest, held, carried, err)
	}
	if v := judgeLn(zap(5, ps...), "alice@ln.example", l); v.Err != nil || len(v.Refused) != 0 {
		t.Fatal(v)
	}
	ps, _, _, carried, err = PlanLnPeriods(due[:24], nil, "alice@ln.example", l, big.NewInt(1000), noCap)
	if err != nil || len(ps) != 0 || len(carried) != 24 {
		t.Fatal(ps, carried, err)
	}
	// The issuer's books: after that range is paid, nothing is owed; a pending range keeps all of its periods out.
	paid := sentOf(zap(6, LnPeriod{offer, 0, 40 * 3600, big.NewInt(1200)}), SentSettled, 1)
	if ps, rest, _, _, err := PlanLnPeriods(due, []Sent{paid}, "alice@ln.example", l, big.NewInt(1000), noCap); err != nil || len(ps)+len(rest) != 0 {
		t.Fatal(ps, rest, err)
	}
	pending := sentOf(zap(7, LnPeriod{offer, 0, 30 * 3600, big.NewInt(900)}), SentPending, 0)
	if ps, _, _, carried, err := PlanLnPeriods(due, []Sent{pending}, "alice@ln.example", l, big.NewInt(1000), noCap); err != nil || len(ps) != 0 || len(carried) != 10 || carried[0].Start != 30*3600 {
		t.Fatal(ps, carried, err)
	}
}

// FuzzPlanLnPeriods (N2SF-10/11/14): any ledger of consecutive periods and bounds — the planned ln: zap is within the
// bounds and MaxSettles tags, its tags never overlap and are judged without refusal, and the tags and the rest, held
// and carried lists cover exactly the periods owing something.
func FuzzPlanLnPeriods(f *testing.F) {
	f.Add([]byte{1, 1, 0, 3, 2, 1}, uint16(0), uint16(0))
	f.Add([]byte{30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30}, uint16(1000), uint16(800))
	f.Fuzz(func(t *testing.T, owed []byte, capMsat, minMsat uint16) {
		if len(owed) > 200 {
			return
		}
		offer := rid(500)
		l := &lnLedger{offer: offer, periods: map[uint64][2]int64{}}
		var due []LnDue
		some := 0
		for k, b := range owed {
			s := uint64(k) * 3600
			m := int64(b)
			if b >= 0xf0 {
				m = 1 << 20
			}
			l.periods[s] = [2]int64{int64(s) + 3600, m}
			if b%7 != 3 { // some periods not due: gaps
				due = append(due, LnDue{offer, s})
				if m > 0 {
					some++
				}
			}
		}
		maxSendable := noCap
		if capMsat > 0 {
			maxSendable = big.NewInt(int64(capMsat))
		}
		ps, rest, held, carried, err := PlanLnPeriods(due, nil, "alice@ln.example", l, big.NewInt(int64(minMsat)), maxSendable)
		if err != nil {
			t.Fatal(err)
		}
		if len(ps) > 0 {
			z, err := LnGuestZap("alice@ln.example", serverKey, ps, []string{"wss://r.example"}, 1)
			if err != nil {
				t.Fatal(err)
			}
			if z.AmountMsat.Cmp(maxSendable) > 0 || z.AmountMsat.Cmp(big.NewInt(max(int64(minMsat), 1))) < 0 {
				t.Fatal("outside the bounds", z.AmountMsat)
			}
			z.Signer, z.ID = issuerKey, fmt.Sprintf("%064x", 1)
			if v := judgeLn(z, "alice@ln.example", l); v.Err != nil || len(v.Refused) != 0 {
				t.Fatal(v)
			}
		}
		covered := 0
		for _, p := range ps {
			for s := p.Start; s < p.End; s += 3600 {
				if l.periods[s][1] > 0 {
					covered++
				}
			}
		}
		if covered+len(rest)+len(held)+len(carried) != some {
			t.Fatal(covered, len(rest), len(held), len(carried), some)
		}
	})
}
