package snp05

import (
	"errors"
	"math/big"
	"slices"
	"testing"
)

const hr = 3600

// hourGrid is a gridLedger of n hourly periods of offer rid(500) from 0, each owing msat, all ended.
func hourGrid(n uint64, msat int64) *gridLedger {
	g := &gridLedger{offer: rid(500), length: hr, ended: n * hr, pay: map[uint64]int64{}}
	for k := range n {
		g.pay[k*hr] = msat
	}
	return g
}

// starts is the due list of every period start in [from, to) hours.
func starts(offer string, from, to uint64) []LnDue {
	var out []LnDue
	for k := from; k < to; k++ {
		out = append(out, LnDue{offer, k * hr})
	}
	return out
}

func lnStarts(ps []LnPeriod) []uint64 {
	out := []uint64{}
	for _, p := range ps {
		out = append(out, p.Start/hr)
	}
	return out
}

// N2SF-24 (SNPS-0053), attack: the issuer's own settled ln: range is never re-judged against a ledger that answers
// differently later. 24 hourly periods of 30 msat paid by one settled range of 720; then (a) a share the guest aimed
// at the edge of period 23 lands after its end and raises its pay by 1 msat, (b) the planner runs on a replica or a
// restore whose ledger has ended only 4 periods, (c) both. Readers now refuse the tag (amount / unknown) — a ledger
// breaking the SNP-04 rule is the caller's fault, never an SDK path — but the issuer's books keep every period of it
// paid: nothing is planned again, and a period that ends later is planned alone.
func TestLnSettledNeverRejudged(t *testing.T) {
	g := hourGrid(24, 30)
	paid := lnZapN(t, 1, LnPeriod{g.offer, 0, 24 * hr, big.NewInt(720)})
	sent := []Sent{sentOf(paid, SentSettled, 1)}
	due := starts(g.offer, 0, 24)
	plan := func(name string, due []LnDue) {
		t.Helper()
		ps, rest, held, carried, err := PlanLnPeriods(due, sent, "alice@ln.example", g, nil, noCap)
		if err != nil || len(ps)+len(rest)+len(held)+len(carried) != 0 {
			t.Fatal(name, ": paid again", ps, rest, held, carried, err)
		}
	}
	plan("as paid", due)
	g.pay[23*hr] = 31 // (a) the late share
	if v := judgeLn(paid, "alice@ln.example", g); !slices.Equal(v.Refused, []TagRefusal{{0, TagAmount}}) {
		t.Fatal("a reader sees the changed period", v)
	}
	plan("a late share", due)
	g.pay[23*hr], g.ended = 30, 4*hr // (b) the ledger behind the clock
	if v := judgeLn(paid, "alice@ln.example", g); !slices.Equal(v.Refused, []TagRefusal{{0, TagUnknown}}) {
		t.Fatal("a reader behind the clock", v)
	}
	plan("ended behind", due[:4])
	g.pay[3*hr] = 31 // (c) both
	plan("both", due[:4])
	// The ledger catches up and period 24 ends: only it is planned, once.
	g.pay[3*hr], g.ended, g.pay[24*hr] = 30, 25*hr, 30
	ps, rest, _, _, err := PlanLnPeriods(starts(g.offer, 0, 25), sent, "alice@ln.example", g, nil, noCap)
	if err != nil || !slices.Equal(lnStarts(ps), []uint64{24}) || len(rest) != 0 {
		t.Fatal(ps, rest, err)
	}
	// A failed payment still names nothing: the same zap failed leaves all 24 periods owed (24 tags of 30).
	ps, _, _, _, err = PlanLnPeriods(starts(g.offer, 0, 24), []Sent{sentOf(paid, SentFailed, 0)}, "alice@ln.example", g, nil, noCap)
	if err != nil || len(ps) != 24 {
		t.Fatal("failed:", ps, err)
	}
	// A zap that is not the issuer's, or not this guest's, blocks nothing, settled or not.
	stranger := lnZapN(t, 2, LnPeriod{g.offer, 0, 24 * hr, big.NewInt(720)})
	stranger.Signer = serverKey
	ps, _, _, _, err = PlanLnPeriods(starts(g.offer, 0, 24), []Sent{sentOf(stranger, SentSettled, 1)}, "alice@ln.example", g, nil, noCap)
	if err != nil || len(ps) != 24 {
		t.Fatal("stranger:", ps, err)
	}
	ps, _, _, _, err = PlanLnPeriods(starts(g.offer, 0, 24), sent, "bob@ln.example", g, nil, noCap)
	if err != nil || len(ps) != 24 {
		t.Fatal("another guest:", ps, err)
	}
}

// N2SF-25 (SNPS-0054), attack: a due entry is one period, its end the ledger's. A, B, C at 100 msat with B paid alone:
// A and C are planned (the R4 input that hid them as one due span). A start inside a period, past the last ended one,
// of another offer, or twice is the caller's error.
func TestLnDueIsOnePeriod(t *testing.T) {
	g := hourGrid(3, 100)
	b := lnZapN(t, 1, LnPeriod{g.offer, hr, 2 * hr, big.NewInt(100)})
	ps, rest, held, carried, err := PlanLnPeriods(starts(g.offer, 0, 3), []Sent{sentOf(b, SentSettled, 1)}, "alice@ln.example", g, nil, noCap)
	if err != nil || !slices.Equal(lnStarts(ps), []uint64{0, 2}) || len(rest)+len(held)+len(carried) != 0 {
		t.Fatal(ps, rest, held, carried, err)
	}
	// Nothing paid, max 250: each period fits alone, so none is held; two go, one waits.
	ps, rest, held, _, err = PlanLnPeriods(starts(g.offer, 0, 3), nil, "alice@ln.example", g, nil, big.NewInt(250))
	if err != nil || len(held) != 0 || len(ps) != 2 || len(rest) != 1 {
		t.Fatal(ps, rest, held, err)
	}
	for name, due := range map[string][]LnDue{
		"inside a period": {{g.offer, hr / 2}}, "not ended": {{g.offer, 3 * hr}}, "another offer": {{rid(501), 0}},
		"twice": {{g.offer, 0}, {g.offer, 0}}, "descending": {{g.offer, hr}, {g.offer, 0}},
	} {
		if _, _, _, _, err := PlanLnPeriods(due, nil, "alice@ln.example", g, nil, noCap); !errors.Is(err, ErrSettles) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// countingGrid counts its Owed calls.
type countingGrid struct {
	*gridLedger
	calls int
}

func (c *countingGrid) Owed(offer string, start, end uint64) (*big.Int, bool) {
	c.calls++
	return c.gridLedger.Owed(offer, start, end)
}

// N2SF-27 (SNPS-0056), attack: the planners fold across a gap between two due periods only when the ledger answers it
// as owing nothing, final (ln: ended) and unpaid — never across a paid, pending, held or not-final period — with a
// constant number of ledger calls per due period.
func TestPlannersFoldAcrossGaps(t *testing.T) {
	// ln: 40 msat in the odd hours 1..59, due the odd ones only: one range of 1200.
	g := &gridLedger{offer: rid(500), length: hr, ended: 60 * hr, pay: map[uint64]int64{}}
	var odd []LnDue
	for k := uint64(1); k < 60; k += 2 {
		g.pay[k*hr] = 40
		odd = append(odd, LnDue{g.offer, k * hr})
	}
	c := &countingGrid{gridLedger: g}
	ps, rest, held, carried, err := PlanLnPeriods(odd, nil, "alice@ln.example", c, big.NewInt(1000), noCap)
	if err != nil || len(ps) != 1 || ps[0].Start != hr || ps[0].End != 60*hr || ps[0].Msat.Int64() != 1200 || len(rest)+len(held)+len(carried) != 0 {
		t.Fatal(ps, rest, held, carried, err)
	}
	if c.calls > 8*len(odd) {
		t.Fatal("ledger calls per due period:", c.calls, len(odd))
	}
	if v := judgeLn(lnZapN(t, 1, ps...), "alice@ln.example", g); v.Err != nil || len(v.Refused) != 0 {
		t.Fatal(v)
	}
	// An even period owing nothing but named by an issuer zap (settled or pending: N2SF-24) splits the run: no range
	// spans a paid period.
	for _, st := range []SentState{SentSettled, SentPending} {
		gap := lnZapN(t, 2, LnPeriod{g.offer, 30 * hr, 31 * hr, big.NewInt(1)})
		ps, _, _, _, err := PlanLnPeriods(odd, []Sent{sentOf(gap, st, 1)}, "alice@ln.example", g, big.NewInt(1000), noCap)
		for _, p := range ps {
			if p.Start < 30*hr && p.End > 30*hr {
				t.Fatal(st, "a range over a paid period", ps)
			}
		}
		if err != nil {
			t.Fatal(err)
		}
	}
	// A gap owing something (a period not listed, or held) is no fold.
	g.pay[30*hr] = 1 << 40
	ps, _, held, _, err = PlanLnPeriods(odd, nil, "alice@ln.example", g, big.NewInt(1000), big.NewInt(1<<30))
	for _, p := range ps {
		if p.Start < 30*hr && p.End > 30*hr {
			t.Fatal("a range over a period owing something", ps)
		}
	}
	if err != nil || len(held) != 0 {
		t.Fatal(held, err)
	}

	// settles: the same, across final periods owing nothing; a not-final or paid period in the gap is no fold.
	h := map[uint64]int64{}
	for k := uint64(1); k < 60; k += 2 {
		h[k] = 40
	}
	l, due := owing(h)
	ss, rest2, held2, carried2, err := PlanSettles(due, nil, l, big.NewInt(1000), noCap)
	if err != nil || len(ss) != 1 || ss[0].First != rid(1) || ss[0].Last != rid(59) || sumOf(ss) != 1200 || len(rest2)+len(held2)+len(carried2) != 0 {
		t.Fatal(ss, rest2, held2, carried2, err)
	}
	if v := judge(l, zapWith(1200, ss)); v.Err != nil || len(v.Refused) != 0 {
		t.Fatal(v)
	}
	l.notFinal[30] = true
	ss, _, _, _, _ = PlanSettles(due, nil, l, big.NewInt(1000), noCap)
	for _, s := range ss {
		if s.IsRange() && s.First <= rid(30) && s.Last >= rid(30) {
			t.Fatal("a range over a not-final period", ss)
		}
	}
	delete(l.notFinal, 30)
	// A period owing nothing that a pending zap names (its outcome unknown) is no fold either.
	l.refs[rid(30)] = ReceiptRef{Offer: testOffer, Period: 30, Final: true}
	ss, _, _, _, err = PlanSettles(due, []Sent{sentOf(zapN(3, Settles{First: rid(30), Msat: big.NewInt(5)}), SentPending, 0)}, l, big.NewInt(1000), noCap)
	for _, s := range ss {
		if s.IsRange() && s.First <= rid(30) && s.Last >= rid(30) {
			t.Fatal("a range over a pending period", ss)
		}
	}
	if err != nil {
		t.Fatal(err)
	}
}
