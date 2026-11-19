package snp05

import (
	"cmp"
	"errors"
	"fmt"
	"math/big"
	"math/rand/v2"
	"slices"
	"strings"
	"testing"
	"time"
)

func rid(k uint64) string { return fmt.Sprintf("%064x", k+1) }

// ledger is an in-memory Ledger: receipt ids → refs, msat owed per (offer, period).
type ledger struct {
	refs map[string]ReceiptRef
	owed map[uint64]int64 // period → msat (offer "o")
	pot  int64
	// notFinal are periods whose final part is not published.
	notFinal map[uint64]bool
}

func (l *ledger) Receipt(id string) (ReceiptRef, bool) { r, ok := l.refs[id]; return r, ok }

// payeeKey is the identity every test ledger is kept for.
var payeeKey = fmt.Sprintf("%064x", 0xa11ce)

func (l *ledger) Payee() string { return payeeKey }

// issuerKey signs every test payout; strangerKey is anyone else.
var issuerKey, strangerKey = fmt.Sprintf("%064x", 0x155e), fmt.Sprintf("%064x", 0xbad)

func (l *ledger) Issuer() string { return issuerKey }

func (l *ledger) ServerKey(k string) bool { return k == serverKey }

// owing is a ledger whose periods (each a final part rid(k)) owe the msat given, and the dues over them, ascending.
func owing(msat map[uint64]int64) (*ledger, []Due) {
	l := &ledger{refs: map[string]ReceiptRef{}, owed: map[uint64]int64{}, notFinal: map[uint64]bool{}}
	var ks []uint64
	for k, m := range msat {
		l.refs[rid(k)] = ReceiptRef{Offer: testOffer, Period: k, Final: true}
		l.owed[k] = m
		ks = append(ks, k)
	}
	slices.Sort(ks)
	var due []Due
	for _, k := range ks {
		due = append(due, Due{Receipt: rid(k), Period: k})
	}
	return l, due
}

// sparse is owing(msat) where every period between the listed ones has no final part yet: a gap no run spans
// (N2SF-27 folds only across a gap that is final, owes nothing and is unpaid).
func sparse(msat map[uint64]int64) (*ledger, []Due) {
	l, due := owing(msat)
	for p := due[0].Period; p < due[len(due)-1].Period; p++ {
		if _, ok := msat[p]; !ok {
			l.notFinal[p] = true
		}
	}
	return l, due
}

// AllFinal: a period is final when some receipt id names it as its final part (notFinal lists exceptions).
func (l *ledger) AllFinal(s Span) bool {
	for p := range l.notFinal {
		if p >= s.From && p <= s.To {
			return false
		}
	}
	return true
}

func (l *ledger) Owed(s Span) *big.Int {
	if s.Pot {
		return big.NewInt(l.pot)
	}
	sum := int64(0)
	for p := s.From; p <= s.To; p++ {
		sum += l.owed[p]
	}
	return big.NewInt(sum)
}

// hourly is a ledger of n hourly periods, each owing 100 msat, each with a final part rid(k).
func hourly(n uint64) *ledger {
	l := &ledger{refs: map[string]ReceiptRef{}, owed: map[uint64]int64{}, notFinal: map[uint64]bool{}}
	for k := uint64(0); k < n; k++ {
		l.refs[rid(k)] = ReceiptRef{Offer: testOffer, Period: k, Final: true}
		l.owed[k] = 100
	}
	return l
}

// serverKey is the payee's LNURL server's nostrPubkey: the signer of every test receipt.
var serverKey = fmt.Sprintf("%064x", 0xb0b)

// testOffer and otherOffer are the test ledger's offers (64 lowercase hex: a payout zap's e tag names one, P3F10-5).
var testOffer, otherOffer = fmt.Sprintf("%064x", 0xf00), fmt.Sprintf("%064x", 0xf01)

// hashOf is the test payment hash of the payment a receipt id records (one payment per receipt).
func hashOf(receiptID string) string { return "c" + receiptID[1:] }

func zapWith(amount int64, ss []Settles) *ZapRequest {
	z := &ZapRequest{Signer: issuerKey, Payee: payeeKey, AmountMsat: big.NewInt(amount), Tags: [][]string{{"payee", payeeKey}, {"e", testOffer}}, CreatedAt: 1000,
		ID: fmt.Sprintf("%064x", 0xfeed)}
	for _, s := range ss {
		z.Tags = append(z.Tags, s.Tag())
	}
	return z
}

// paidBefore is one earlier issuer zap per period (receipt rid(k), its owed amount), or for the pot (1<<63) one
// settling the pot: the history that makes those periods paid.
func paidBefore(l *ledger, periods ...uint64) []*ZapRequest {
	var out []*ZapRequest
	for i, k := range periods {
		s := Settles{First: rid(k), Msat: big.NewInt(l.owed[k])}
		if k == 1<<63 {
			s = Settles{First: rid(50), Msat: big.NewInt(l.pot)}
		}
		z := zapWith(s.Msat.Int64(), []Settles{s})
		z.CreatedAt, z.ID = uint64(1+i), fmt.Sprintf("%064x", i+1)
		out = append(out, z)
	}
	return out
}

// paidOf is one payment per zap, its receipt at the zap request's created_at under the zap request's id: the payment
// order of these tests is the zaps' (created_at, id).
func paidOf(zs ...*ZapRequest) []PaidZap {
	out := make([]PaidZap, 0, len(zs))
	for _, z := range zs {
		out = append(out, PaidZap{Zap: z, PaymentHash: hashOf(z.ID), ReceiptID: z.ID, ReceiptPubkey: serverKey, ReceiptCreatedAt: z.CreatedAt})
	}
	return out
}

// judge is z's verdict after the prior zaps (all judged before it: paid earlier).
func judge(l Ledger, z *ZapRequest, prior ...*ZapRequest) PayoutVerdict {
	vs := JudgePayouts(paidOf(append(prior, z)...), l)
	return vs[len(vs)-1]
}

// SNP-05 §Example: a payout for 72 hourly periods each below the payee's min is one zap: one range tag over the 72.
func TestPlanSettles72(t *testing.T) {
	var owed []Due
	for k := uint64(0); k < 72; k++ {
		owed = append(owed, Due{Receipt: rid(k), Period: k})
	}
	ss, rest, _, _, err := PlanSettles(owed, nil, hourly(200), nil, noCap)
	if err != nil || len(rest) != 0 || len(ss) != 1 || !ss[0].IsRange() || ss[0].First != rid(0) || ss[0].Last != rid(71) || ss[0].Msat.Int64() != 7200 {
		t.Fatal(ss, rest, err)
	}
	if v := judge(hourly(72), zapWith(7200, ss)); v.Err != nil || len(v.Refused) != 0 || len(v.Spans) != 1 || v.Spans[0].To != 71 {
		t.Fatal(v)
	}
	// 24 or fewer: one tag each.
	ss, _, _, _, _ = PlanSettles(owed[:24], nil, hourly(200), nil, noCap)
	if len(ss) != 24 || ss[0].IsRange() {
		t.Fatal(ss)
	}
	// P3F9-5: nothing owed is no error.
	if ss, rest, _, _, err := PlanSettles(nil, nil, hourly(200), nil, noCap); err != nil || len(ss) != 0 || len(rest) != 0 {
		t.Fatal("nothing owed", ss, rest, err)
	}
	if _, _, _, _, err := PlanSettles([]Due{owed[1], owed[0]}, nil, hourly(200), nil, noCap); !errors.Is(err, ErrSettles) {
		t.Fatal("not ascending")
	}
	neg := hourly(2)
	neg.owed[0] = -1
	if _, _, _, _, err := PlanSettles([]Due{owed[0]}, nil, neg, nil, noCap); !errors.Is(err, ErrSettles) {
		t.Fatal("below 0")
	}
	// P3R2-COR-01: owed {3, 31…102}: the isolated oldest period does not stall the plan; the run behind it folds.
	// One zap: a range over 31…102 and a single for 3, nothing left.
	gapOwed := map[uint64]int64{3: 1}
	for k := uint64(31); k <= 102; k++ {
		gapOwed[k] = 1
	}
	l, gap := sparse(gapOwed)
	ss, rest, _, _, err = PlanSettles(gap, nil, l, nil, noCap)
	if err != nil || len(rest) != 0 || len(ss) != 2 || ss[0].First != rid(31) || ss[0].Last != rid(102) || ss[1].First != rid(3) {
		t.Fatal(ss, rest, err)
	}
	// N2SF-27: the same periods with 4…30 final and owing nothing: the run spans them, one range 3…102.
	if l, gap := owing(gapOwed); true {
		ss, rest, _, _, err := PlanSettles(gap, nil, l, nil, noCap)
		if err != nil || len(rest) != 0 || len(ss) != 1 || ss[0].First != rid(3) || ss[0].Last != rid(102) || sumOf(ss) != 73 {
			t.Fatal(ss, rest, err)
		}
		if v := judge(l, zapWith(73, ss)); v.Err != nil || len(v.Refused) != 0 {
			t.Fatal(v)
		}
	}
	if v := judge(l, zapWith(73, ss)); v.Err != nil || len(v.Refused) != 0 || len(v.Spans) != 2 {
		t.Fatal(v)
	}
	// 30 isolated periods then a run of 40: the run folds, the 23 oldest isolated ones follow, 7 left.
	isoOwed := map[uint64]int64{}
	for k := uint64(0); k < 60; k += 2 {
		isoOwed[k] = 5
	}
	for k := uint64(100); k < 140; k++ {
		isoOwed[k] = 5
	}
	isoL, iso := sparse(isoOwed)
	ss, rest, _, _, err = PlanSettles(iso, nil, isoL, nil, noCap)
	if err != nil || len(ss) != 24 || ss[0].First != rid(100) || ss[0].Last != rid(139) || ss[0].Msat.Int64() != 200 ||
		ss[23].First != rid(44) || len(rest) != 7 || rest[0].Period != 46 {
		t.Fatal(ss, rest, err)
	}
	// Two runs: the longer folds, the oldest on a tie.
	two := append(append([]Due{}, owed[0:30]...), owed[40:72]...)
	ss, rest, _, _, err = PlanSettles(two, nil, hourly(200), nil, noCap)
	if err != nil || ss[0].First != rid(40) || ss[0].Last != rid(71) || len(ss) != 24 || len(rest) != 30-23 {
		t.Fatal(ss[0], len(ss), len(rest), err)
	}
	tie := append(append([]Due{}, owed[0:30]...), owed[40:70]...)
	if ss, _, _, _, _ = PlanSettles(tie, nil, hourly(200), nil, noCap); ss[0].First != rid(0) || ss[0].Last != rid(29) {
		t.Fatal(ss[0])
	}
}

// P3R2-COR-03: periods owing the payee nothing join runs only inside a range: never a single tag, never a range end,
// never left over.
func TestPlanSettlesZeros(t *testing.T) {
	zs := map[uint64]int64{}
	for k := uint64(0); k < 40; k++ {
		m := int64(10)
		if k%5 == 0 || k == 39 { // 0, 5, …, 35 and the newest owe nothing
			m = 0
		}
		zs[k] = m
	}
	l, owed := owing(zs)
	ss, rest, _, _, err := PlanSettles(owed, nil, l, nil, noCap)
	if err != nil || len(rest) != 0 || len(ss) != 1 || ss[0].First != rid(1) || ss[0].Last != rid(38) || ss[0].Msat.Int64() != 310 {
		t.Fatal(ss, rest, err)
	}
	// ≤ 24 owed something: singles only, the zeros dropped.
	ss, _, _, _, _ = PlanSettles(owed[:10], nil, l, nil, noCap)
	for _, s := range ss {
		if s.Msat.Sign() == 0 || s.IsRange() {
			t.Fatal(ss)
		}
	}
	if len(ss) != 8 {
		t.Fatal(len(ss))
	}
	if ss, rest, _, _, err := PlanSettles(owed[:1], nil, l, nil, noCap); err != nil || len(ss) != 0 || len(rest) != 0 {
		t.Fatal("only a period owing nothing: no tag, no error (P3F9-5)", ss, rest, err)
	}
}

// FuzzPlanSettles: whatever is owed and whatever the payee server's minSendable and maxSendable, the plan is at most
// MaxSettles tags with at most one range and a sum within maxSendable (P3R14-MON-01) and at least minSendable
// (N2SF-1), every tag and range end owes something, the tags and the rest, held and carried lists cover exactly the
// periods owed something, held is exactly the periods over the bound and every carried period owes less than
// minSendable alone (N2SF-21), and the zap checks.
func FuzzPlanSettles(f *testing.F) {
	f.Add([]byte{1, 1, 0, 1, 2, 1, 1, 1, 0, 0, 3}, uint16(0), uint16(0))
	f.Add([]byte{1, 5, 9, 13, 1, 5, 9, 13, 1, 5, 9, 13, 1, 5, 9, 13, 1, 5, 9, 13, 1, 5, 9, 13, 1, 5, 9, 13}, uint16(7), uint16(5))
	f.Fuzz(func(t *testing.T, gaps []byte, capMsat, minMsat uint16) {
		if len(gaps) > 200 {
			return
		}
		l := hourly(0)
		var owed []Due
		p := uint64(0)
		for _, g := range gaps {
			p += uint64(g%3) + 1 // 1: next, 2–3: a gap
			m := int64(g>>2) % 4
			if g >= 0xf0 {
				m = 1 << 20 // past any uint16 bound: held unless maxSendable is noCap
			}
			owed = append(owed, Due{Receipt: rid(p), Period: p})
			l.refs[rid(p)] = ReceiptRef{Offer: testOffer, Period: p, Final: true}
			l.owed[p] = m
		}
		maxSendable := noCap
		if capMsat > 0 {
			maxSendable = big.NewInt(int64(capMsat))
		}
		lo := max(int64(minMsat), 1)
		ss, rest, held, carried, err := PlanSettles(owed, nil, l, big.NewInt(int64(minMsat)), maxSendable)
		some := 0
		for _, d := range owed {
			if l.owed[d.Period] > 0 {
				some++
			}
		}
		if some == 0 {
			if err != nil || len(ss) != 0 || len(rest) != 0 || len(held) != 0 || len(carried) != 0 {
				t.Fatal("nothing owed: no tag, no error", ss, rest, held, carried, err)
			}
			return
		}
		if err != nil || len(ss) > MaxSettles || big.NewInt(sumOf(ss)).Cmp(maxSendable) > 0 {
			t.Fatal(err, len(ss), sumOf(ss))
		}
		over := func(d Due) bool {
			return big.NewInt(l.owed[d.Period]).Cmp(maxSendable) > 0 || lo > maxSendable.Int64() && maxSendable != noCap
		}
		for _, d := range slices.Concat(rest, carried) {
			if over(d) || l.owed[d.Period] == 0 {
				t.Fatal("left or carried but held or owing nothing", d)
			}
		}
		// N2SF-21: held is exactly the periods over the bound (all of them at a server taking no zap); every carried
		// period owes less than the least on its own; a sent zap reaches the least.
		for _, d := range owed {
			if over(d) && l.owed[d.Period] > 0 && !slices.Contains(held, d) {
				t.Fatal("over the bound but not held", d)
			}
		}
		for _, d := range held {
			if !over(d) {
				t.Fatal("held within the bound", d)
			}
		}
		for _, d := range carried {
			if l.owed[d.Period] >= lo {
				t.Fatal("carried a period owing the least alone", d)
			}
		}
		if len(ss) == 0 {
			if len(rest) != 0 || len(held)+len(carried) != some {
				t.Fatal(len(rest), len(held), len(carried), some)
			}
			return
		}
		if sumOf(ss) < lo {
			t.Fatal("a zap below minSendable", sumOf(ss), lo)
		}
		covered := 0
		v := judge(l, zapWith(sumOf(ss), ss))
		if v.Err != nil || len(v.Refused) != 0 {
			t.Fatal(v)
		}
		for _, sp := range v.Spans {
			for q := sp.From; q <= sp.To; q++ {
				if l.owed[q] > 0 {
					covered++
				}
			}
		}
		if covered+len(rest)+len(held)+len(carried) != some {
			t.Fatal(covered, len(rest), len(held), len(carried), some)
		}
	})
}

func TestParseSettles(t *testing.T) {
	one := []string{"settles", rid(0), "100"}
	rng := []string{"settles", rid(1), "200", rid(2)}
	for name, c := range map[string]struct {
		tags   [][]string
		amount int64
		ok     bool
	}{
		"one":                     {[][]string{one}, 100, true},
		"one and a range":         {[][]string{one, rng}, 300, true},
		"a sum below the amount":  {[][]string{one}, 101, false},
		"a sum above the amount":  {[][]string{one, rng}, 299, false},
		"no settles":              {[][]string{{"e", rid(0)}}, 0, false},
		"two ranges":              {[][]string{rng, {"settles", rid(3), "1", rid(4)}}, 201, false},
		"a receipt named twice":   {[][]string{one, one}, 200, false},
		"a range end named twice": {[][]string{rng, {"settles", rid(2), "0"}}, 200, false},
		"not hex":                 {[][]string{{"settles", "x", "1"}}, 1, false},
		"msat not decimal":        {[][]string{{"settles", rid(0), "1.0"}}, 1, false},
		"msat negative":           {[][]string{{"settles", rid(0), "-1"}}, -1, false},
		"short":                   {[][]string{{"settles", rid(0)}}, 0, false},
		"a range end not hex":     {[][]string{{"settles", rid(0), "1", "zz"}}, 1, false},
		"25 tags":                 {tags25(), 25, false},
		"24 tags":                 {tags25()[:24], 24, true},
	} {
		_, err := ParseSettles(c.tags, big.NewInt(c.amount))
		if (err == nil) != c.ok {
			t.Errorf("%s: %v", name, err)
		}
		if err != nil && !errors.Is(err, ErrSettles) {
			t.Errorf("%s: %T", name, err)
		}
	}
}

func tags25() [][]string {
	var out [][]string
	for k := uint64(0); k < 25; k++ {
		out = append(out, []string{"settles", rid(k), "1"})
	}
	return out
}

func sumOf(ss []Settles) int64 {
	n := int64(0)
	for _, s := range ss {
		n += s.Msat.Int64()
	}
	return n
}

func TestJudgePayouts(t *testing.T) {
	ss := func(tags ...Settles) []Settles { return tags }
	one := func(k uint64, msat int64) Settles { return Settles{First: rid(k), Msat: big.NewInt(msat)} }
	rng := func(a, b uint64, msat int64) Settles {
		return Settles{First: rid(a), Last: rid(b), Msat: big.NewInt(msat)}
	}
	// want: "zap" (refused whole), "ok" (every tag settles), or the refused tags as "<index>:<reason> …" (P3F5-4).
	// paid lists the periods (1<<63: the pot) earlier issuer zaps settled (P3F6-4: the history, not a ledger flag).
	cases := []struct {
		name string
		tags []Settles
		prep func(l *ledger)
		paid []uint64
		want string
	}{
		{"one period, its amount", ss(one(0, 100)), nil, nil, "ok"},
		{"one period, 1 msat short", ss(one(0, 99)), nil, nil, "0:amount"},
		{"one period, 1 msat over", ss(one(0, 101)), nil, nil, "0:amount"},
		{"one good tag and one short tag: the good one settles", ss(one(0, 100), one(1, 99)), nil, nil, "1:amount"},
		{"a crash retry: the paid period refused, the new one settles", ss(one(0, 100), one(1, 100)), nil, []uint64{1}, "1:already-paid"},
		{"a range", ss(rng(0, 4, 500)), nil, nil, "ok"},
		{"a range with a single tag inside it, cut out", ss(rng(0, 4, 400), one(2, 100)), nil, nil, "ok"},
		{"a range counting the single inside it again: the range settles nothing", ss(rng(0, 4, 500), one(2, 100)), nil, nil, "0:amount"},
		{"a range backwards", ss(rng(4, 0, 500)), nil, nil, "zap"},
		{"a range of one period", ss(rng(3, 3, 100)), nil, nil, "zap"},
		{"a period already paid", ss(one(1, 100)), nil, []uint64{1}, "0:already-paid"},
		{"a period already paid, named with another amount", ss(one(1, 7)), nil, []uint64{1}, "0:already-paid"},
		{"a range over a period already paid", ss(rng(0, 4, 500)), nil, []uint64{2}, "0:already-paid"},
		{"a range whose cut-out single was paid before: the range settles, the single is paid", ss(rng(0, 4, 400), one(2, 100)), nil, []uint64{2}, "1:already-paid"},
		{"a period named twice", ss(one(1, 100), one(1, 100)), nil, nil, "zap"},
		{"a part that is not final", ss(one(9, 100)), func(l *ledger) { l.refs[rid(9)] = ReceiptRef{Offer: testOffer, Period: 9} }, nil, "0:not-final"},
		{"receipts of two offers", ss(one(0, 100), one(8, 100)), func(l *ledger) { l.refs[rid(8)] = ReceiptRef{Offer: otherOffer, Period: 8, Final: true} }, nil, "zap"},
		{"an unknown receipt", ss(one(99, 1)), func(l *ledger) { delete(l.refs, rid(99)) }, nil, "0:unknown"},
		{"an unknown receipt beside a good tag", ss(one(0, 100), one(99, 1)), func(l *ledger) { delete(l.refs, rid(99)) }, nil, "1:unknown"},
		{"a range with an unknown end", ss(rng(0, 99, 1)), func(l *ledger) { delete(l.refs, rid(99)) }, nil, "0:unknown"},
		{"a range with a non-final end", ss(rng(0, 9, 900)), func(l *ledger) { l.refs[rid(9)] = ReceiptRef{Offer: testOffer, Period: 9} }, nil, "0:not-final"},
		{"a pot receipt", ss(Settles{First: rid(50), Msat: big.NewInt(445000)}), func(l *ledger) {
			l.refs[rid(50)] = ReceiptRef{Offer: testOffer, Pot: true}
			l.pot = 445000
		}, nil, "ok"},
		{"a pot receipt as a range end", ss(Settles{First: rid(50), Last: rid(1), Msat: big.NewInt(0)}), func(l *ledger) {
			l.refs[rid(50)] = ReceiptRef{Offer: testOffer, Pot: true}
		}, nil, "zap"},
		{"a pot paid twice", ss(Settles{First: rid(50), Msat: big.NewInt(1)}), func(l *ledger) {
			l.refs[rid(50)] = ReceiptRef{Offer: testOffer, Pot: true}
			l.pot = 1
		}, []uint64{1 << 63}, "0:already-paid"},
		// COR-03: a range over a period without its final part is refused.
		{"a range over a non-final middle period", ss(rng(0, 4, 500)), func(l *ledger) { l.notFinal[2] = true }, nil, "0:not-final"},
		// P3R6-COR-05: not-final (a period inside) comes before range-end.
		{"a range ending on a period owing nothing over a non-final period", ss(rng(0, 4, 400)), func(l *ledger) { l.notFinal[2] = true; l.owed[4] = 0 }, nil, "0:not-final"},
		// AUD-08: two ids of one re-signed final part resolve to one period: naming both pays it twice.
		{"two ids of one final part", ss(one(1, 100), Settles{First: rid(77), Msat: big.NewInt(100)}), func(l *ledger) {
			l.refs[rid(77)] = ReceiptRef{Offer: testOffer, Period: 1, Final: true}
		}, nil, "zap"},
		{"the other id of a period already paid", ss(Settles{First: rid(77), Msat: big.NewInt(100)}), func(l *ledger) {
			l.refs[rid(77)] = ReceiptRef{Offer: testOffer, Period: 1, Final: true}
		}, []uint64{1}, "0:already-paid"},
		// P3F6-4 (P3R6-COR-03, MON-03): a single names a period only through its final part; a non-final part names
		// nothing — never "named twice", never cut out of a range.
		{"a non-final part and the final part of one period", ss(one(78, 100), one(1, 100)), func(l *ledger) {
			l.refs[rid(78)] = ReceiptRef{Offer: testOffer, Period: 1}
		}, nil, "0:not-final"},
		{"two non-final parts of one period beside a good tag", ss(one(0, 100), one(78, 100), one(79, 100)), func(l *ledger) {
			l.refs[rid(78)] = ReceiptRef{Offer: testOffer, Period: 1}
			l.refs[rid(79)] = ReceiptRef{Offer: testOffer, Period: 1}
		}, nil, "1:not-final 2:not-final"},
		{"a non-final single inside a range: not cut out", ss(rng(0, 4, 500), one(78, 100)), func(l *ledger) {
			l.refs[rid(78)] = ReceiptRef{Offer: testOffer, Period: 2}
		}, nil, "1:not-final"},
		{"a non-final single inside a range whose msat leaves it out", ss(rng(0, 4, 400), one(78, 100)), func(l *ledger) {
			l.refs[rid(78)] = ReceiptRef{Offer: testOffer, Period: 2}
		}, nil, "1:not-final 0:amount"},
		// P3F6-4 (P3R6-AUD-03): a range end named by a single tag of the zap: the zap is not in form.
		{"a single on the range's first end", ss(rng(1, 4, 300), Settles{First: rid(77), Msat: big.NewInt(100)}), func(l *ledger) {
			l.refs[rid(77)] = ReceiptRef{Offer: testOffer, Period: 1, Final: true}
		}, nil, "zap"},
		{"a single on the range's last end", ss(rng(0, 4, 400), Settles{First: rid(77), Msat: big.NewInt(100)}), func(l *ledger) {
			l.refs[rid(77)] = ReceiptRef{Offer: testOffer, Period: 4, Final: true}
		}, nil, "zap"},
		{"a non-final single on a range end: not naming it", ss(rng(0, 4, 500), one(78, 100)), func(l *ledger) {
			l.refs[rid(78)] = ReceiptRef{Offer: testOffer, Period: 4}
		}, nil, "1:not-final"},
		// COR-03: a 0-msat single tag names nothing owed; a range never ends on a period owing nothing.
		{"a single tag of 0 msat", ss(one(0, 0)), func(l *ledger) { l.owed[0] = 0 }, nil, "zap"},
		{"a range ending on a period owing nothing", ss(rng(0, 4, 400)), func(l *ledger) { l.owed[4] = 0 }, nil, "0:range-end"},
		{"a range starting on a period owing nothing", ss(rng(0, 4, 400)), func(l *ledger) { l.owed[0] = 0 }, nil, "0:range-end"},
		{"a range with a period owing nothing inside", ss(rng(0, 4, 400)), func(l *ledger) { l.owed[2] = 0 }, nil, "ok"},
		{"a huge range checked by spans, not by walking", ss(rng(0, 1<<40, 1<<40+1)), func(l *ledger) {
			l.refs[rid(1<<40)] = ReceiptRef{Offer: testOffer, Period: 1 << 40, Final: true}
			l.owed = map[uint64]int64{}
		}, nil, "ok"},
	}
	for _, c := range cases {
		l := hourly(10)
		if c.prep != nil {
			c.prep(l)
		}
		var lg Ledger = l
		if c.name == "a huge range checked by spans, not by walking" {
			lg = &spanLedger{ledger: l}
		}
		v := judge(lg, zapWith(sum(c.tags), c.tags), paidBefore(l, c.paid...)...)
		if got := verdictOf(v); got != c.want {
			t.Errorf("%s: %s (%v)", c.name, got, v.Err)
			continue
		}
		// <paid> is the good tags' msat: the zap's amount less the refused tags' msat (P3F5-4).
		want := big.NewInt(sum(c.tags))
		if v.Err != nil {
			want.SetInt64(0)
		}
		for _, r := range v.Refused {
			want.Sub(want, c.tags[r.Index].Msat)
		}
		if v.PaidMsat.Cmp(want) != 0 {
			t.Errorf("%s: paid %s, want %s", c.name, v.PaidMsat, want)
		}
	}
}

func sum(s []Settles) int64 {
	n := int64(0)
	for _, x := range s {
		n += x.Msat.Int64()
	}
	return n
}

// verdictOf is "zap" (refused whole), "ok" (every tag settles) or the refused tags as "<index>:<reason> …".
func verdictOf(v PayoutVerdict) string {
	switch {
	case v.Err != nil:
		return "zap"
	case len(v.Refused) == 0:
		return "ok"
	}
	var out []string
	for _, r := range v.Refused {
		out = append(out, fmt.Sprintf("%d:%s", r.Index, r.Reason))
	}
	return strings.Join(out, " ")
}

// P3F6-4, P3F7-4 (P3R7-MON-01): the verdicts depend on the payment order — the zap receipts' (created_at, id) —,
// never on the order the reader met the payments nor on the zap requests' own created_at (here the reverse of the
// payment order). A crash retry replanned as a longer range, a range and an overlapping single, two payments of one
// receipt created_at (the lower receipt id first), one zap request paid twice, and a failed zap request paid after
// its retry, each in every arrival order.
func TestJudgePayoutsOrderFree(t *testing.T) {
	l := hourly(10)
	at := func(paid uint64, receipt int, amount int64, tags ...Settles) PaidZap {
		z := zapWith(amount, tags)
		z.CreatedAt, z.ID = 1000-paid, fmt.Sprintf("%064x", 0x100-receipt)
		id := fmt.Sprintf("%064x", receipt)
		return PaidZap{Zap: z, PaymentHash: hashOf(id), ReceiptID: id, ReceiptPubkey: serverKey, ReceiptCreatedAt: paid}
	}
	r := func(a, b uint64, msat int64) Settles {
		return Settles{First: rid(a), Last: rid(b), Msat: big.NewInt(msat)}
	}
	one := func(k uint64) Settles { return Settles{First: rid(k), Msat: big.NewInt(100)} }
	for name, c := range map[string]struct {
		zaps []PaidZap
		want []string // verdicts in the judging order
		paid int64
	}{
		"a retry replanned as a longer range": {[]PaidZap{at(10, 1, 300, r(5, 7, 300)), at(20, 2, 400, r(5, 8, 400))}, []string{"ok", "0:already-paid"}, 300},
		"a single, then a range over it":      {[]PaidZap{at(10, 1, 100, one(1)), at(20, 2, 300, r(0, 2, 300))}, []string{"ok", "0:already-paid"}, 100},
		"a range, then a single inside it":    {[]PaidZap{at(10, 1, 300, r(0, 2, 300)), at(20, 2, 100, one(1))}, []string{"ok", "0:already-paid"}, 300},
		"one created_at: the lower id first":  {[]PaidZap{at(10, 1, 300, r(0, 2, 300)), at(10, 2, 100, one(1))}, []string{"ok", "0:already-paid"}, 300},
		"one zap request paid twice": {func() []PaidZap {
			a := at(10, 1, 100, one(1))
			b := a
			b.ReceiptID, b.ReceiptCreatedAt = fmt.Sprintf("%064x", 2), 30
			b.PaymentHash = hashOf(b.ReceiptID)
			return []PaidZap{a, b}
		}(), []string{"ok", "0:already-paid"}, 100},
		// P3R7-MON-01: z1 (single 3) failed, its retry z2 (range 1..5) was paid; z1 paid late comes after z2.
		"a failed zap request paid after its retry": {func() []PaidZap {
			retry, late := at(20, 2, 500, r(1, 5, 500)), at(40, 1, 100, one(3))
			retry.Zap.CreatedAt, late.Zap.CreatedAt = 20, 10 // the late one's request is the older
			return []PaidZap{retry, late}
		}(), []string{"ok", "0:already-paid"}, 500},
		"a stranger's zap first blocks nothing": {[]PaidZap{func() PaidZap { z := at(5, 9, 100, one(1)); z.Zap.Signer = strangerKey; return z }(),
			at(10, 1, 100, one(1))}, []string{"zap", "ok"}, 100},
	} {
		for _, order := range [][]int{{0, 1}, {1, 0}} {
			in := []PaidZap{c.zaps[order[0]], c.zaps[order[1]]}
			vs := JudgePayouts(in, l)
			paid := new(big.Int)
			for i, v := range vs {
				if v.Paid.ReceiptID != c.zaps[i].ReceiptID || v.Paid.Zap != c.zaps[i].Zap {
					t.Errorf("%s %v: verdict %d is not the zap judged %d", name, order, i, i)
				}
				if got := verdictOf(v); got != c.want[i] {
					t.Errorf("%s %v: zap %d %s, want %s", name, order, i, got, c.want[i])
				}
				paid.Add(paid, v.PaidMsat)
			}
			if paid.Int64() != c.paid {
				t.Errorf("%s %v: <paid> %s, want %d", name, order, paid, c.paid)
			}
		}
	}
	if !PaidBefore(at(1, 9, 1), at(2, 1, 1)) || !PaidBefore(at(1, 1, 1), at(1, 2, 1)) || PaidBefore(at(1, 1, 1), at(1, 1, 1)) {
		t.Fatal("PaidBefore: the receipt's created_at, then its id")
	}
}

// spanLedger answers spans in O(1): nothing owed outside the 10 hourly periods.
type spanLedger struct{ *ledger }

func (l *spanLedger) Owed(s Span) *big.Int { return new(big.Int).SetUint64(s.To - s.From + 1) }
func (l *spanLedger) AllFinal(Span) bool   { return true }

// AUD-07: a payout names its payee; another payee's, none or two are refused.
func TestPayoutPayee(t *testing.T) {
	ss := []Settles{{First: rid(0), Msat: big.NewInt(100)}}
	for name, tags := range map[string][][]string{
		"none": {{"settles", rid(0), "100"}}, "another": {{"payee", fmt.Sprintf("%064x", 0xb0b)}, {"settles", rid(0), "100"}},
		"two": {{"payee", payeeKey}, {"payee", payeeKey}, {"settles", rid(0), "100"}}, "empty": {{"payee", ""}, {"settles", rid(0), "100"}},
	} {
		if v := judge(hourly(1), &ZapRequest{Signer: issuerKey, Payee: serverKey, ID: rid(900), AmountMsat: big.NewInt(100), Tags: tags}); !errors.Is(v.Err, ErrPayee) || v.PaidMsat.Sign() != 0 {
			t.Errorf("%s: %v", name, v.Err)
		}
	}
	if v := judge(hourly(1), zapWith(100, ss)); v.Err != nil {
		t.Fatal(v.Err)
	}
}

// EXT-12: a 4th element always makes a range; elements past it are ignored.
func TestSettlesExtraElements(t *testing.T) {
	got, err := ParseSettles([][]string{{"settles", rid(0), "5", rid(3), "future", "x"}}, big.NewInt(5))
	if err != nil || !got[0].IsRange() || got[0].Last != rid(3) {
		t.Fatal(got, err)
	}
	if _, err := ParseSettles([][]string{{"settles", rid(0), "5", "future"}}, big.NewInt(5)); err == nil {
		t.Fatal("a 4th element is a range end")
	}
}

// lnLedger: the issuer's periods of offer with the guest's pay.
type lnLedger struct {
	periods map[uint64][2]int64 // start → end, msat
	offer   string
}

func (l *lnLedger) Issuer() string { return issuerKey }

func (l *lnLedger) ServerKey(k string) bool { return k == serverKey }

// Owed follows the listed periods from start to end: each step needs a period of the map, so it costs what the map
// holds, never what the span does (N2SF-17).
func (l *lnLedger) Owed(o string, start, end uint64) (*big.Int, bool) {
	if o != l.offer {
		return nil, false
	}
	sum := new(big.Int)
	for s := start; s != end; {
		p, ok := l.periods[s]
		if !ok || uint64(p[0]) > end {
			return nil, false
		}
		sum.Add(sum, big.NewInt(p[1]))
		s = uint64(p[0])
	}
	return sum, start < end
}

func (l *lnLedger) PeriodEnd(o string, start uint64) (uint64, bool) {
	p, ok := l.periods[start]
	return uint64(p[0]), ok && o == l.offer
}

// judgeLn is z's verdict after the prior zaps.
func judgeLn(z *ZapRequest, guest string, l LnLedger, prior ...*ZapRequest) LnPayoutVerdict {
	vs := JudgeLnPayouts(paidOf(append(prior, z)...), guest, l)
	return vs[len(vs)-1]
}

// MON-04, P3R2-MON-06, AUD-04: an ln: guest's payout names each period by its exact bounds with exactly its pay,
// is signed by the issuer, and never settles a period twice.
func TestLnGuestPayout(t *testing.T) {
	offer := rid(500)
	ps := []LnPeriod{{offer, 0, 3600, big.NewInt(1200)}, {offer, 3600, 7200, big.NewInt(800)}}
	z, err := LnGuestZap("alice@ln.example", serverKey, ps, []string{"wss://r.example"}, 10)
	if err != nil || z.AmountMsat.Int64() != 2000 {
		t.Fatal(z, err)
	}
	z.Signer, z.ID = issuerKey, fmt.Sprintf("%064x", 2)
	ledger := func() *lnLedger {
		return &lnLedger{offer: offer, periods: map[uint64][2]int64{0: {3600, 1200}, 3600: {7200, 800}}}
	}
	if got := judgeLn(z, "alice@ln.example", ledger()); got.Err != nil || len(got.Periods) != 2 || len(got.Refused) != 0 || got.PaidMsat.Int64() != 2000 {
		t.Fatal(got)
	}
	if got := judgeLn(z, "bob@ln.example", ledger()); !errors.Is(got.Err, ErrPayee) {
		t.Fatal(got.Err)
	}
	// P3F5-4: a crash retry pays the new period and refuses the one paid before (by an earlier zap).
	before, _ := LnGuestZap("alice@ln.example", serverKey, ps[1:], []string{"wss://r.example"}, 5)
	before.Signer, before.ID = issuerKey, fmt.Sprintf("%064x", 1)
	for _, order := range [][]*ZapRequest{{before, z}, {z, before}} {
		vs := JudgeLnPayouts(paidOf(order...), "alice@ln.example", ledger())
		got := vs[1]
		if vs[0].Paid.Zap != before || got.Err != nil || len(got.Periods) != 1 || got.Periods[0].Start != 0 ||
			len(got.Refused) != 1 || got.Refused[0] != (TagRefusal{1, TagAlreadyPaid}) || got.PaidMsat.Int64() != 1200 {
			t.Fatal("a period paid before", got)
		}
	}
	stranger := *z
	stranger.Signer = strangerKey
	if got := judgeLn(&stranger, "alice@ln.example", ledger()); !errors.Is(got.Err, ErrPayoutSigner) || got.PaidMsat.Sign() != 0 {
		t.Fatal("a stranger's zap pays nothing", got.Err)
	}
	for name, c := range map[string]struct {
		l       *lnLedger
		refused []TagRefusal
	}{
		"owed 1 msat more":   {&lnLedger{offer: offer, periods: map[uint64][2]int64{0: {3600, 1201}, 3600: {7200, 800}}}, []TagRefusal{{0, TagAmount}}},
		"owed 1 msat less":   {&lnLedger{offer: offer, periods: map[uint64][2]int64{0: {3600, 1199}, 3600: {7200, 800}}}, []TagRefusal{{0, TagAmount}}},
		"another end":        {&lnLedger{offer: offer, periods: map[uint64][2]int64{0: {3601, 1200}, 3600: {7200, 800}}}, []TagRefusal{{0, TagUnknown}}},
		"not a period":       {&lnLedger{offer: offer, periods: map[uint64][2]int64{0: {3600, 1200}}}, []TagRefusal{{1, TagUnknown}}},
		"not issuer's offer": {&lnLedger{offer: rid(501), periods: map[uint64][2]int64{0: {3600, 1200}, 3600: {7200, 800}}}, []TagRefusal{{0, TagUnknown}, {1, TagUnknown}}},
	} {
		got := judgeLn(z, "alice@ln.example", c.l)
		if got.Err != nil || !slices.Equal(got.Refused, c.refused) || len(got.Periods)+len(got.Refused) != 2 {
			t.Errorf("%s: %v", name, got)
		}
	}
	// P3F5-5: an ln: payout's period tags name one offer.
	if _, err := ParseLnPeriods([][]string{{"period", offer, "0", "3600", "1"}, {"period", rid(501), "0", "3600", "1"}}, big.NewInt(2)); !errors.Is(err, ErrSettles) {
		t.Fatal("periods of two offers", err)
	}
	if _, err := LnGuestZap("alice@ln.example", payeeKey, []LnPeriod{{offer, 0, 3600, big.NewInt(0)}}, []string{"wss://r.example"}, 1); err == nil {
		t.Fatal("a period of 0 msat")
	}
	for name, tags := range map[string][][]string{
		"twice":        {{"period", offer, "0", "3600", "1"}, {"period", offer, "0", "3600", "1"}},
		"end <= start": {{"period", offer, "3600", "3600", "2"}},
		"with settles": {{"period", offer, "0", "3600", "1"}, {"settles", rid(0), "1"}},
		"bad msat":     {{"period", offer, "0", "3600", "01"}, {"period", offer, "3600", "7200", "1"}},
		"zero msat":    {{"period", offer, "0", "3600", "0"}, {"period", offer, "3600", "7200", "2"}},
		"none":         {},
	} {
		if _, err := ParseLnPeriods(tags, big.NewInt(2)); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	if _, err := ParseLnPeriods([][]string{{"period", offer, "0", "3600", "2"}}, big.NewInt(3)); err == nil {
		t.Fatal("sum differs from amount")
	}
}

// P3R2-AUD-04: a payout zap request signed by anyone but the issuer is a gift: it settles nothing.
func TestPayoutSigner(t *testing.T) {
	ss := []Settles{{First: rid(0), Msat: big.NewInt(100)}}
	for _, k := range []string{strangerKey, ""} {
		z := zapWith(100, ss)
		z.Signer = k
		if v := judge(hourly(1), z); !errors.Is(v.Err, ErrPayoutSigner) {
			t.Fatal(k, v.Err)
		}
	}
}

// FuzzJudgePayouts (P3F5-4, P3F6-4): a history of up to three zaps over a ledger of 10 hourly periods (one not final)
// never panics; each verdict refuses each tag at most once with a known reason and adds to <paid> exactly its amount
// less the refused tags' msat; no period is settled twice; and the verdicts are the same in every arrival order.
func FuzzJudgePayouts(f *testing.F) {
	f.Add(uint8(0), uint8(4), int64(500), uint8(2), int64(100), uint8(1), uint8(3), uint16(7))
	f.Add(uint8(0), uint8(0), int64(100), uint8(1), int64(99), uint8(0), uint8(0), uint16(0))
	f.Add(uint8(3), uint8(1), int64(7), uint8(9), int64(100), uint8(5), uint8(9), uint16(0x3ff))
	f.Fuzz(func(t *testing.T, a, b uint8, ma int64, c uint8, mc int64, d, e uint8, created uint16) {
		if ma < 0 || mc < 0 || ma > 1<<40 || mc > 1<<40 {
			return
		}
		l := hourly(10)
		l.refs[rid(9)] = ReceiptRef{Offer: testOffer, Period: 9}
		first := Settles{First: rid(uint64(a % 12)), Msat: big.NewInt(ma)}
		if b%2 == 1 {
			first.Last = rid(uint64(b % 12))
		}
		ss := []Settles{first, {First: rid(uint64(c % 12)), Msat: big.NewInt(mc)}}
		z1 := zapWith(ma+mc, ss)
		z1.CreatedAt, z1.ID = uint64(created%4), fmt.Sprintf("%064x", 1)
		z2 := zapWith(100, []Settles{{First: rid(uint64(d % 12)), Msat: big.NewInt(100)}})
		z2.CreatedAt, z2.ID = uint64(created>>2%4), fmt.Sprintf("%064x", 2)
		z3 := zapWith(300, []Settles{{First: rid(uint64(e % 12)), Msat: big.NewInt(300), Last: rid(uint64(e%12) + 2)}})
		z3.CreatedAt, z3.ID = uint64(created>>4%4), fmt.Sprintf("%064x", 3)
		var ref []string
		for n, in := range [][]*ZapRequest{{z1, z2, z3}, {z3, z2, z1}, {z2, z3, z1}} {
			vs := JudgePayouts(paidOf(in...), l)
			var got []string
			done := map[uint64]bool{}
			for _, v := range vs {
				got = append(got, v.Paid.ReceiptID+":"+verdictOf(v)+":"+v.PaidMsat.String())
				if v.Err != nil {
					continue
				}
				var tags []Settles
				tags, _ = ParseSettles(v.Paid.Zap.Tags, v.Paid.Zap.AmountMsat)
				want := new(big.Int).Set(v.Paid.Zap.AmountMsat)
				seen := map[int]bool{}
				for _, r := range v.Refused {
					if seen[r.Index] || r.Index < 0 || r.Index >= len(tags) || !slices.Contains([]string{TagUnknown, TagNotFinal, TagRangeEnd, TagAlreadyPaid, TagAmount}, r.Reason) {
						t.Fatalf("refused %v", v.Refused)
					}
					seen[r.Index] = true
					want.Sub(want, tags[r.Index].Msat)
				}
				for _, sp := range v.Spans {
					for p := sp.From; p <= sp.To && !sp.Pot; p++ {
						if done[p] {
							t.Fatalf("period %d settled twice", p)
						}
						done[p] = true
					}
				}
				if v.PaidMsat.Cmp(want) != 0 {
					t.Fatalf("paid %s, want %s (%+v)", v.PaidMsat, want, v)
				}
			}
			if n == 0 {
				ref = got
			} else if !slices.Equal(got, ref) {
				t.Fatalf("arrival order changed the verdicts: %v vs %v", got, ref)
			}
		}
	})
}

// P3F7-8 (P3R7-LAT-01), P3F10-6 (P3R10-LAT-02): the settled spans are kept sorted in a chunked list and searched by
// bisection; has agrees with a linear scan on random disjoint histories, small ones and ones that split blocks many
// times, and every block stays non-empty, at most spanBlock long and in order.
func TestSettledSpansBisect(t *testing.T) {
	rng := rand.New(rand.NewPCG(7, 8))
	for round := range 220 {
		s := newSettled()
		inserts, width := 64, uint64(200)
		if round >= 200 { // past spanBlock: blocks split, inserts land in the first, middle and last blocks
			inserts, width = 6000, 40000
		}
		var lin []Span
		linHas := func(sp Span) bool {
			for _, x := range lin {
				if sp.From <= x.To && x.From <= sp.To {
					return true
				}
			}
			return false
		}
		for k := range inserts {
			a := rng.Uint64N(width)
			sp := Span{Offer: testOffer, From: a, To: a + rng.Uint64N(6)}
			if k%7 == 0 || inserts == 64 {
				if got, want := s.has(sp), linHas(sp); got != want {
					t.Fatalf("has(%v) = %v, linear %v (spans %v)", sp, got, want, s.spans[testOffer].all())
				}
			}
			if !linHas(sp) {
				s.add(sp)
				lin = append(lin, sp)
			}
		}
		set := s.spans[testOffer]
		for _, blk := range set.blocks {
			if len(blk) == 0 || len(blk) > spanBlock {
				t.Fatalf("block of %d spans", len(blk))
			}
		}
		all := set.all()
		if len(all) != len(lin) || !slices.IsSortedFunc(all, func(a, b Span) int { return cmp.Compare(a.From, b.From) }) {
			t.Fatal("spans not sorted, or lost")
		}
		if round >= 200 && len(set.blocks) < 2 {
			t.Fatalf("no split at %d spans", len(all))
		}
	}
	if newSettled().has(Span{Offer: "none", From: 1, To: 1}) {
		t.Fatal("an unknown offer has a span")
	}
}

// P3F10-6 (P3R10-LAT-02): the issuer picks the order its payments settle periods in, so judging stays near-linear
// when every payment settles a period older than all before it (each insert at the front): doubling n from 40 000 to
// 80 000 must not quadruple the time (the single sorted slice took 42× from 10k to 80k). The best of three runs of
// each size is compared, so a busy host slows both alike.
func TestJudgePayoutsNewestFirstDoubling(t *testing.T) {
	if testing.Short() {
		t.Skip("scale test")
	}
	best := func(n uint64) time.Duration {
		ps, l := onePeriodPayouts(n)
		for k := range ps {
			ps[k].ReceiptCreatedAt = 1000 + n - 1 - uint64(k) // the newest period settled first
		}
		b := time.Duration(1 << 62)
		for range 3 {
			start := time.Now()
			vs := JudgePayouts(ps, l)
			b = min(b, time.Since(start))
			for i, v := range vs {
				if v.Err != nil || len(v.Refused) != 0 || len(v.Spans) != 1 || v.Spans[0].From != n-1-uint64(i) {
					t.Fatalf("n %d payout %d: %+v", n, i, v)
				}
			}
		}
		return b
	}
	small, large := best(40000), best(80000)
	t.Logf("newest first: 40k %v, 80k %v", small, large)
	if ratio := float64(large) / float64(small); ratio > 3.2 {
		t.Fatalf("newest first: 40k in %v, 80k in %v (×%.1f, quadratic is ×4)", small, large, ratio)
	}
}

func onePeriodPayouts(n uint64) ([]PaidZap, *ledger) {
	l := hourly(n)
	ps := make([]PaidZap, 0, n)
	for k := range n {
		z := zapWith(100, []Settles{{First: rid(k), Msat: big.NewInt(100)}})
		z.ID = fmt.Sprintf("%064x", k+1)
		ps = append(ps, PaidZap{Zap: z, PaymentHash: hashOf(z.ID), ReceiptID: z.ID, ReceiptPubkey: serverKey, ReceiptCreatedAt: 1000 + k})
	}
	return ps, l
}

func TestJudgePayoutsScale(t *testing.T) {
	ps, l := onePeriodPayouts(10000)
	start := time.Now()
	vs := JudgePayouts(ps, l)
	took := time.Since(start)
	for i, v := range vs {
		if v.Err != nil || len(v.Refused) != 0 || len(v.Spans) != 1 || v.Spans[0].From != uint64(i) {
			t.Fatalf("payout %d: %+v", i, v)
		}
	}
	if took > 500*time.Millisecond { // ≈ 20 ms on a quiet host; the quadratic scan took ≈ 90 ms, growing as n²
		t.Fatalf("10 000 payouts judged in %v", took)
	}
}

func BenchmarkJudgePayouts10k(b *testing.B) {
	ps, l := onePeriodPayouts(10000)
	for b.Loop() {
		JudgePayouts(ps, l)
	}
}

// P3F7-5 (P3R7-COR-01): a range end through a part that is not final, whose period a single tag names through its
// final part, is no zap-level conflict — the range is refused not-final and the single settles; the same with the
// ends swapped. P3R7-COR-03: a range with one end a pot and the other not held is judged at tag level (unknown).
func TestRangeEndThroughANonFinalPart(t *testing.T) {
	l := hourly(6)
	l.refs[rid(60)] = ReceiptRef{Offer: testOffer, Period: 2}
	l.refs[rid(61)] = ReceiptRef{Offer: testOffer, Period: 5}
	l.refs[rid(50)] = ReceiptRef{Offer: testOffer, Pot: true}
	l.pot = 445000
	for name, c := range map[string]struct {
		ss   []Settles
		want string
		paid int64
	}{
		"the first end non-final": {[]Settles{{First: rid(2), Msat: big.NewInt(100)}, {First: rid(60), Msat: big.NewInt(400), Last: rid(5)}}, "1:not-final", 100},
		"the last end non-final":  {[]Settles{{First: rid(5), Msat: big.NewInt(100)}, {First: rid(1), Msat: big.NewInt(400), Last: rid(61)}}, "1:not-final", 100},
		"a pot end, the other not held": {[]Settles{{First: rid(0), Msat: big.NewInt(100)}, {First: rid(50), Msat: big.NewInt(100), Last: rid(900)}},
			"1:unknown", 100},
	} {
		v := judge(l, zapWith(sumOf(c.ss), c.ss))
		if got := verdictOf(v); got != c.want || v.PaidMsat.Int64() != c.paid {
			t.Errorf("%s: %s paid %s, want %s paid %d", name, got, v.PaidMsat, c.want, c.paid)
		}
	}
}
