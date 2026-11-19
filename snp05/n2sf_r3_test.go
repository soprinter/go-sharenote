package snp05

import (
	"fmt"
	"math/big"
	"slices"
	"sort"
	"testing"
	"time"
)

// gridLedger is an LnLedger as SNP-05 asks a reader to keep one (N2SF-17): the offer's period grid (created, length)
// up to its last ended period, and the guest's pay in the few periods that owe something. Owed answers by grid
// arithmetic and a binary search over the periods with pay — never one step per period.
type gridLedger struct {
	offer           string
	created, length uint64
	ended           uint64           // the end of the last ended period
	pay             map[uint64]int64 // period start → msat, only periods owing something
}

func (g *gridLedger) Issuer() string          { return issuerKey }
func (g *gridLedger) ServerKey(k string) bool { return k == serverKey }
func (g *gridLedger) Owed(offer string, start, end uint64) (*big.Int, bool) {
	if offer != g.offer || start >= end || start < g.created || end > g.ended ||
		(start-g.created)%g.length != 0 || (end-g.created)%g.length != 0 {
		return nil, false
	}
	starts := make([]uint64, 0, len(g.pay))
	for s := range g.pay {
		starts = append(starts, s)
	}
	slices.Sort(starts)
	sum := new(big.Int)
	for i := sort.Search(len(starts), func(i int) bool { return starts[i] >= start }); i < len(starts) && starts[i] < end; i++ {
		sum.Add(sum, big.NewInt(g.pay[starts[i]]))
	}
	return sum, true
}

func (g *gridLedger) PeriodEnd(offer string, start uint64) (uint64, bool) {
	if offer != g.offer || start < g.created || (start-g.created)%g.length != 0 || start+g.length > g.ended {
		return 0, false
	}
	return start + g.length, true
}

func lnZapN(t *testing.T, n int, ps ...LnPeriod) *ZapRequest {
	t.Helper()
	z, err := LnGuestZap("alice@ln.example", serverKey, ps, []string{"wss://r.example"}, 1)
	if err != nil {
		t.Fatal(err)
	}
	z.Signer, z.ID = issuerKey, fmt.Sprintf("%064x", 0xf000+n)
	return z
}

// N2SF-17 (SNPS-0048), attack: one paid issuer-signed ln: zap naming a range of 2^40 hourly periods is resolved in one
// step by every reader and by the issuer's books: a range ending past the last ended period is unknown (a future
// period has no pay), one within the ended periods is judged by its sum; neither walks the periods.
func TestLnRangeNeverWalks(t *testing.T) {
	const hour = 3600
	far := uint64(1) << 40
	g := &gridLedger{offer: rid(500), created: 0, length: hour, ended: 10 * hour, pay: map[uint64]int64{0: 30, 5 * hour: 40}}
	past := lnZapN(t, 1, LnPeriod{g.offer, 0, far * hour, big.NewInt(70)})
	start := time.Now()
	v := judgeLn(past, "alice@ln.example", g)
	if v.Err != nil || !slices.Equal(v.Refused, []TagRefusal{{0, TagUnknown}}) || v.PaidMsat.Sign() != 0 {
		t.Fatal("a range past the last ended period", v)
	}
	// The same range once all of it has ended: one sum, judged good, paid.
	g.ended = far * hour
	if v := judgeLn(past, "alice@ln.example", g); v.Err != nil || len(v.Refused) != 0 || v.PaidMsat.Int64() != 70 {
		t.Fatal("a range of 2^40 ended periods", v)
	}
	// The issuer's books: that settled range keeps its periods out; a new one is planned past it.
	g.pay[far*hour-hour] = 0
	due := []LnDue{{g.offer, 0}, {g.offer, 5 * hour}, {g.offer, far*hour - hour}}
	if ps, rest, held, carried, err := PlanLnPeriods(due, []Sent{sentOf(past, SentSettled, 1)}, "alice@ln.example", g, nil, noCap); err != nil ||
		len(ps)+len(rest)+len(held)+len(carried) != 0 {
		t.Fatal(ps, rest, held, carried, err)
	}
	if d := time.Since(start); d > time.Second {
		t.Fatal("a 2^40-period range took", d)
	}
}

// N2SF-18 (SNPS-0049), N2SF-24: a wallet that paid B alone, then crashed and settled a range A..C, sent the guest A, B
// and C's pay and B's again: readers refuse the range already-paid, and the issuer's books keep A and C paid — never
// paid a third time. A settled range short or over its periods' pay keeps them out too: the issuer never re-judges
// its own settled payment (fail closed).
func TestLnRangeGift(t *testing.T) {
	offer := rid(500)
	l := &lnLedger{offer: offer, periods: map[uint64][2]int64{0: {3600, 100}, 3600: {7200, 100}, 7200: {10800, 100}}}
	due := []LnDue{{offer, 0}, {offer, 3600}, {offer, 7200}}
	b := lnZapN(t, 1, LnPeriod{offer, 3600, 7200, big.NewInt(100)})
	for _, c := range []struct {
		msat int64
		open []uint64
	}{{300, nil}, {299, nil}, {301, nil}} {
		ac := lnZapN(t, 2, LnPeriod{offer, 0, 10800, big.NewInt(c.msat)})
		if v := judgeLn(ac, "alice@ln.example", l, b); !slices.Equal(v.Refused, []TagRefusal{{0, TagAlreadyPaid}}) {
			t.Fatal(c.msat, v)
		}
		ps, rest, _, _, err := PlanLnPeriods(due, []Sent{sentOf(b, SentSettled, 10), sentOf(ac, SentSettled, 11)}, "alice@ln.example", l, nil, noCap)
		got := []uint64{}
		for _, p := range append(ps, rest...) {
			got = append(got, p.Start)
		}
		if err != nil || !slices.Equal(got, append([]uint64{}, c.open...)) {
			t.Fatal(c.msat, "planned again:", ps, rest, err)
		}
	}
}

// N2SF-19, N2SF-27 (SNPS-0050, SNPS-0056): a payee owed in alternate periods is folded: 30 periods of 40 msat in the
// odd periods 1..59 at [1000, 10^8] are one range of 1200, whether due lists the periods owing nothing or not — the
// planner asks the ledger about the gap between two due periods.
func TestPlanAlternatePeriodsFold(t *testing.T) {
	h := map[uint64]int64{}
	for k := uint64(1); k <= 59; k++ {
		h[k] = 40 * int64(k%2)
	}
	l, due := owing(h)
	ss, rest, held, carried, err := PlanSettles(due, nil, l, big.NewInt(1000), big.NewInt(1e8))
	if err != nil || len(ss) != 1 || !ss[0].IsRange() || ss[0].First != rid(1) || ss[0].Last != rid(59) || sumOf(ss) != 1200 ||
		len(rest)+len(held)+len(carried) != 0 {
		t.Fatal(ss, rest, held, carried, err)
	}
	if v := judge(l, zapWith(sumOf(ss), ss)); v.Err != nil || len(v.Refused) != 0 {
		t.Fatal(v)
	}
	var odd []Due
	for _, d := range due {
		if h[d.Period] > 0 {
			odd = append(odd, d)
		}
	}
	if ss2, rest, held, carried, err := PlanSettles(odd, nil, l, big.NewInt(1000), big.NewInt(1e8)); err != nil || len(ss2) != 1 || ss2[0].First != rid(1) || ss2[0].Last != rid(59) || sumOf(ss2) != 1200 ||
		len(rest)+len(held)+len(carried) != 0 {
		t.Fatal(ss2, rest, held, carried, err)
	}
	// ln: every ended period listed, the even ones owing nothing.
	offer := rid(500)
	lnl := &lnLedger{offer: offer, periods: map[uint64][2]int64{}}
	var lnDue []LnDue
	for k := uint64(1); k <= 59; k++ {
		lnl.periods[k*3600] = [2]int64{int64(k+1) * 3600, h[k]}
		lnDue = append(lnDue, LnDue{offer, k * 3600})
	}
	ps, lrest, lheld, lcarried, err := PlanLnPeriods(lnDue, nil, "alice@ln.example", lnl, big.NewInt(1000), big.NewInt(1e8))
	if err != nil || len(ps) != 1 || ps[0].Start != 3600 || ps[0].End != 60*3600 || ps[0].Msat.Int64() != 1200 || len(lrest)+len(lheld)+len(lcarried) != 0 {
		t.Fatal(ps, lrest, lheld, lcarried, err)
	}
	var lnOdd []LnDue
	for _, d := range lnDue {
		if h[d.Start/3600] > 0 {
			lnOdd = append(lnOdd, d)
		}
	}
	ps, lrest, lheld, lcarried, err = PlanLnPeriods(lnOdd, nil, "alice@ln.example", lnl, big.NewInt(1000), big.NewInt(1e8))
	if err != nil || len(ps) != 1 || ps[0].Start != 3600 || ps[0].End != 60*3600 || ps[0].Msat.Int64() != 1200 || len(lrest)+len(lheld)+len(lcarried) != 0 {
		t.Fatal("odd periods only", ps, lrest, lheld, lcarried, err)
	}
}

// N2SF-21 (SNPS-0052): whether a period is held depends only on its own msat and the server's bounds. At [10^6,
// 1.5·10^6] a period of 600 000 is carried alone, beside a 1 200 000 that is paid, and again alone: never held (the
// payee's action) between two runs where it is carried. Only a period over the most, or a server taking no zap, holds.
func TestHeldFlagStable(t *testing.T) {
	lo, hi := big.NewInt(1e6), big.NewInt(15e5)
	for _, owed := range []map[uint64]int64{{0: 600000}, {0: 600000, 1: 1200000}, {0: 600000, 1: 1200000, 2: 1200000}} {
		l, due := owing(owed)
		ss, _, held, carried, err := PlanSettles(due, nil, l, lo, hi)
		if err != nil || len(held) != 0 || !slices.Contains(periodsOf(carried), 0) || len(ss) > 0 && ss[0].First == rid(0) {
			t.Fatal(owed, ss, held, carried, err)
		}
	}
	// [600000, 1200000, 400000]: 600000 and 400000 reach the least together and are paid; 1200000 waits.
	l, due := owing(map[uint64]int64{0: 600000, 1: 1200000, 2: 400000})
	ss, rest, held, carried, err := PlanSettles(due, nil, l, lo, hi)
	if err != nil || sumOf(ss) != 1e6 || !slices.Equal(periodsOf(rest), []uint64{1}) || len(held)+len(carried) != 0 {
		t.Fatal(ss, rest, held, carried, err)
	}
	// min = max = 1000, periods of 600 and 500: no zap fits, both carried — the server takes zaps, so it is no
	// destination fault; a 2000 period beside them is held (over the most).
	l, due = owing(map[uint64]int64{0: 600, 1: 500, 2: 2000})
	ss, _, held, carried, err = PlanSettles(due, nil, l, big.NewInt(1000), big.NewInt(1000))
	if err != nil || len(ss) != 0 || !slices.Equal(periodsOf(held), []uint64{2}) || !slices.Equal(periodsOf(carried), []uint64{0, 1}) {
		t.Fatal(ss, held, carried, err)
	}
}
