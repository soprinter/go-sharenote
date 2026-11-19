package snp05

import (
	"errors"
	"fmt"
	"math/big"
	"slices"
	"testing"
)

// sentOf is one wallet payment of z: its hash hashOf(z.ID), state st, settled at at.
func sentOf(z *ZapRequest, st SentState) Sent {
	return Sent{Zap: z, PaymentHash: hashOf(z.ID), State: st}
}

// zapN is an issuer payout zap with id n over ss.
func zapN(n int, ss ...Settles) *ZapRequest {
	z := zapWith(sumOf(ss), ss)
	z.ID = fmt.Sprintf("%064x", 0xa000+n)
	return z
}

func one100(k uint64) Settles { return Settles{First: rid(k), Msat: big.NewInt(100)} }
func rng(a, b uint64, msat int64) Settles {
	return Settles{First: rid(a), Last: rid(b), Msat: big.NewInt(msat)}
}

// dueAll is every period 0..n-1 at 100 msat.
func dueAll(n uint64) []Due {
	var out []Due
	for k := range n {
		out = append(out, Due{Receipt: rid(k), Period: k})
	}
	return out
}

// planned lists the periods a plan's tags name (a range from end to end) and those left.
func planned(t *testing.T, ss []Settles, rest []Due, l *ledger) ([]uint64, []uint64) {
	t.Helper()
	var got, left []uint64
	for _, s := range ss {
		a := l.refs[s.First].Period
		b := a
		if s.IsRange() {
			b = l.refs[s.Last].Period
		}
		for p := a; p <= b; p++ {
			got = append(got, p)
		}
	}
	for _, d := range rest {
		left = append(left, d.Period)
	}
	slices.Sort(got)
	return got, left
}

// P3F8-1 (P3R8-ATT-01, MON-01): a payee's LNURL server back-dates the receipt of a zap request whose invoice the
// issuer saw fail (or that the payee paid to itself), one second before the paid retry's. Every reader then judges
// the failed single first and refuses the retry's range already-paid: `<paid>` 100. The issuer judges its own wallet:
// the failed payment names nothing, the retry settles 1..5, and its next plan never names 1..5 again.
func TestBackDatedReceiptNeverRepaid(t *testing.T) {
	l := hourly(10)
	z1, z2 := zapN(1, one100(3)), zapN(2, rng(1, 5, 500))
	reader := []PaidZap{
		{Zap: z1, PaymentHash: hashOf(z1.ID), ReceiptID: rid(801), ReceiptPubkey: serverKey, ReceiptCreatedAt: 1700003604},
		{Zap: z2, PaymentHash: hashOf(z2.ID), ReceiptID: rid(802), ReceiptPubkey: serverKey, ReceiptCreatedAt: 1700003605},
	}
	paid := new(big.Int)
	for _, v := range JudgePayouts(reader, l) {
		paid.Add(paid, v.PaidMsat)
	}
	if paid.Int64() != 100 {
		t.Fatalf("a reader's <paid> %s, want 100 (the receipts' order)", paid)
	}
	for name, sent := range map[string][]Sent{
		"the single failed":            {sentOf(z1, SentFailed), sentOf(z2, SentSettled)},
		"the single paid by the payee": {sentOf(z2, SentSettled)},
	} {
		ss, rest, _, _, err := PlanSettles(dueAll(10), sent, l, nil, noCap)
		got, left := planned(t, ss, rest, l)
		if err != nil || !slices.Equal(got, []uint64{0, 6, 7, 8, 9}) || len(left) != 0 {
			t.Errorf("%s: planned %v left %v (%v), want 0 6 7 8 9", name, got, left, err)
		}
	}
}

// P3F8-1 (P3R8-AUD-03, MON-02): a crash retry replanned as a longer range, settling in either wallet order. The first
// settled settles its range; the other is refused already-paid, and its periods — 8 included — stay out of the plan:
// its msat reached the payee.
func TestAlreadyPaidIsNeverReopened(t *testing.T) {
	l := hourly(10)
	z1, z2 := zapN(1, rng(5, 7, 300)), zapN(2, rng(5, 8, 400))
	sent := []Sent{sentOf(z1, SentSettled), sentOf(z2, SentSettled)}
	ss, rest, _, _, err := PlanSettles(dueAll(10), sent, l, nil, noCap)
	if got, _ := planned(t, ss, rest, l); err != nil || !slices.Equal(got, []uint64{0, 1, 2, 3, 4, 9}) {
		t.Errorf("planned %v (%v), want 0..4 and 9", got, err)
	}
	// A single refused already-paid names its own period, which the earlier tag settled.
	sent = []Sent{sentOf(zapN(1, one100(2)), SentSettled), sentOf(zapN(2, one100(2), one100(3)), SentSettled)}
	ss, rest, _, _, err = PlanSettles(dueAll(5), sent, l, nil, noCap)
	if got, _ := planned(t, ss, rest, l); err != nil || !slices.Equal(got, []uint64{0, 1, 4}) {
		t.Fatal(got, err)
	}
}

// N2SF-29 (SNPS-0057): the issuer never judges its own payments. Every period a settled or pending payment names
// stays paid, whatever a judge answers for its tag (amount, not-final, range-end); a failed payment, a zap the
// issuer did not sign and one to another payee name nothing.
func TestOwnPaymentsNeverJudged(t *testing.T) {
	l := hourly(10)
	l.refs[rid(60)] = ReceiptRef{Offer: testOffer, Period: 4} // a part of period 4 that is not final
	stranger := zapN(7, one100(6))
	stranger.Signer = strangerKey
	anotherPayee := zapN(8, one100(7))
	anotherPayee.Tags[0] = []string{"payee", strangerKey}
	sent := []Sent{
		sentOf(zapN(1, rng(0, 2, 250)), SentSettled),                                 // amount: 0..2 stay paid
		sentOf(zapN(2, Settles{First: rid(60), Msat: big.NewInt(100)}), SentSettled), // not-final: 4 stays paid
		sentOf(zapN(4, one100(3)), SentFailed),                                       // failed: 3 open
		sentOf(zapN(5, rng(8, 9, 200)), SentPending),                                 // pending: 8, 9 out
		sentOf(stranger, SentPending),                                                // not the issuer's: names nothing
		sentOf(anotherPayee, SentSettled),                                            // another payee: 7 open
		sentOf(zapN(6, one100(5)), SentSettled),                                      // 5 paid
	}
	ss, rest, _, _, err := PlanSettles(dueAll(10), sent, l, nil, noCap)
	got, _ := planned(t, ss, rest, l)
	if err != nil || !slices.Equal(got, []uint64{3, 6, 7}) {
		t.Fatalf("planned %v (%v), want 3, 6, 7", got, err)
	}
	// Settled or pending alike; once it fails, it names nothing.
	sent[3].State = SentSettled
	ss, rest, _, _, _ = PlanSettles(dueAll(10), sent, l, nil, noCap)
	if got, _ = planned(t, ss, rest, l); slices.Contains(got, 8) || slices.Contains(got, 9) {
		t.Fatal(got)
	}
	sent[3].State = SentFailed
	ss, rest, _, _, _ = PlanSettles(dueAll(10), sent, l, nil, noCap)
	if got, _ = planned(t, ss, rest, l); !slices.Contains(got, 8) || !slices.Contains(got, 9) {
		t.Fatal(got)
	}
	// Everything paid: nothing owed, no error (P3F9-5).
	if ss, rest, _, _, err := PlanSettles(dueAll(2), []Sent{sentOf(zapN(1, rng(0, 1, 200)), SentSettled)}, l, nil, noCap); err != nil || len(ss) != 0 || len(rest) != 0 {
		t.Fatal("nothing owed planned", ss, rest, err)
	}
	// A tag naming a receipt the ledger does not hold (a ledger behind its own receipts) refuses the plan (N2SF-32),
	// before a due list that is not the ledger's and after books that are not a wallet's.
	behind := []Sent{sentOf(zapN(3, Settles{First: rid(300), Msat: big.NewInt(5)}), SentSettled)}
	mustBehind(t, func() error { _, _, _, _, err := PlanSettles(dueAll(10), behind, l, nil, noCap); return err }, []string{rid(300)}, nil)
	mustBehind(t, func() error {
		_, _, _, _, err := PlanSettles([]Due{{Receipt: rid(500), Period: 500}}, behind, l, nil, noCap)
		return err
	}, []string{rid(300)}, nil)
	if _, _, _, _, err := PlanSettles(dueAll(10), append(behind, behind[0]), l, nil, noCap); !errors.Is(err, ErrSent) || errors.Is(err, ErrBooksBehind) {
		t.Fatal("books not a wallet's:", err)
	}
}

// P3F8-1: the issuer's books are a wallet's — one payment per hash, a known state; due is the held final parts of one
// offer, or its pot alone (N2SF-29).
func TestPlanSettlesRefusesBadBooks(t *testing.T) {
	l := hourly(10)
	l.refs[rid(60)] = ReceiptRef{Offer: testOffer, Period: 4}
	l.refs[rid(90)] = ReceiptRef{Offer: otherOffer, Period: 5, Final: true}
	z := zapN(1, one100(1))
	for name, sent := range map[string][]Sent{
		"a hash twice":       {sentOf(z, SentSettled), sentOf(z, SentFailed)},
		"a short hash":       {{Zap: z, PaymentHash: "abc", State: SentSettled}},
		"an upper-case hash": {{Zap: z, PaymentHash: "C" + hashOf(z.ID)[1:], State: SentSettled}},
		"no zap request":     {{PaymentHash: hashOf(z.ID), State: SentSettled}},
		"an unknown state":   {{Zap: z, PaymentHash: hashOf(z.ID), State: 3}},
	} {
		if _, _, _, _, err := PlanSettles(dueAll(3), sent, l, nil, noCap); !errors.Is(err, ErrSent) {
			t.Errorf("%s: %v", name, err)
		}
	}
	l.refs[rid(50)] = ReceiptRef{Offer: testOffer, Pot: true}
	for name, due := range map[string][]Due{
		"not held":                    {{Receipt: rid(500), Period: 500}},
		"not final":                   {{Receipt: rid(60), Period: 4}},
		"another period":              {{Receipt: rid(3), Period: 4}},
		"two offers":                  {{Receipt: rid(3), Period: 3}, {Receipt: rid(90), Period: 5}},
		"not ascending":               {{Receipt: rid(3), Period: 3}, {Receipt: rid(2), Period: 2}},
		"the pot first, then periods": {{Receipt: rid(50)}, {Receipt: rid(1), Period: 1}},
		"a period, then the pot":      {{Receipt: rid(0), Period: 0}, {Receipt: rid(50), Period: 1}},
	} {
		if _, _, _, _, err := PlanSettles(due, nil, l, nil, noCap); !errors.Is(err, ErrSettles) {
			t.Errorf("%s: %v", name, err)
		}
	}
	// A pot is planned, and kept out once settled.
	l.pot = 445000
	pot := []Due{{Receipt: rid(50)}}
	if ss, _, _, _, err := PlanSettles(pot, nil, l, nil, noCap); err != nil || len(ss) != 1 || ss[0].Msat.Int64() != 445000 {
		t.Fatal(ss, err)
	}
	paidPot := zapN(1, Settles{First: rid(50), Msat: big.NewInt(445000)})
	if ss, _, _, _, err := PlanSettles(pot, []Sent{sentOf(paidPot, SentSettled)}, l, nil, noCap); err != nil || len(ss) != 0 {
		t.Fatal("a settled pot planned again", ss, err)
	}
	if ss, _, _, _, err := PlanSettles(pot, []Sent{sentOf(paidPot, SentPending)}, l, nil, noCap); err != nil || len(ss) != 0 {
		t.Fatal("a pending pot planned again", ss, err)
	}
	// A pot in a unit not settled by zap owes no msat: refused, never planned at 0 (P3F9-4).
	l.pot = 0
	if _, _, _, _, err := PlanSettles(pot, nil, l, nil, noCap); !errors.Is(err, ErrSettles) {
		t.Fatal("a pot of no msat", err)
	}
}

// FuzzPlanSettlesBooks (P3F8-1, N2SF-29): whatever the wallet shows, a plan never names a period that a settled or
// pending payment names — the issuer never judges its own payments —, and every due period no such payment names is
// planned or left.
func FuzzPlanSettlesBooks(f *testing.F) {
	f.Add([]byte{5, 7, 1, 1, 5, 8, 1, 0, 3, 3, 2, 2})
	f.Add([]byte{1, 5, 0, 9, 3, 3, 1, 1, 0, 2, 0, 3})
	f.Fuzz(func(t *testing.T, b []byte) {
		if len(b) > 40 {
			return
		}
		l := hourly(12)
		var sent []Sent
		for i := 0; i+2 < len(b); i += 3 {
			a, c := uint64(b[i]%12), uint64(b[i+1]%12)
			var s Settles
			switch {
			case c > a:
				s = rng(a, c, int64(c-a+1)*100-int64(b[i+2]>>6)) // sometimes short
			default:
				s = Settles{First: rid(a), Msat: big.NewInt(100 - int64(b[i+2]>>6))}
			}
			st := SentState(b[i+2] % 3)
			sent = append(sent, sentOf(zapN(i, s), st))
		}
		ss, rest, _, _, err := PlanSettles(dueAll(12), sent, l, nil, noCap)
		if err != nil {
			t.Fatal(err)
		}
		blocked := map[uint64]bool{}
		for _, s := range sent {
			if s.State == SentFailed {
				continue
			}
			for _, sp := range named(s, l, newBehind()) {
				for p := sp.From; p <= sp.To && p < 12; p++ {
					blocked[p] = true
				}
			}
		}
		got := map[uint64]bool{}
		for _, d := range append(slices.Clone(rest), dueOfTags(ss, l)...) {
			if blocked[d.Period] {
				t.Fatalf("period %d, named by the issuer's own payment, planned again", d.Period)
			}
			got[d.Period] = true
		}
		for p := uint64(0); p < 12; p++ {
			if !blocked[p] && !got[p] {
				t.Fatalf("open period %d neither planned nor left", p)
			}
		}
	})
}

// dueOfTags is the periods a plan's tags name, as Dues.
func dueOfTags(ss []Settles, l *ledger) []Due {
	var out []Due
	for _, s := range ss {
		a := l.refs[s.First].Period
		b := a
		if s.IsRange() {
			b = l.refs[s.Last].Period
		}
		for p := a; p <= b; p++ {
			out = append(out, Due{Period: p})
		}
	}
	return out
}

// P3F8-1: an ln: guest's plan follows the wallet too: settled periods and pending ones stay out — a settled one even
// when its tag is short (N2SF-24: the issuer never re-judges its own payment) —, a failed payment names nothing, past
// 24 open periods a run folds.
func TestPlanLnPeriods(t *testing.T) {
	offer := rid(500)
	l := &lnLedger{offer: offer, periods: map[uint64][2]int64{}}
	var due []LnPeriod
	for k := range uint64(30) {
		l.periods[k*3600] = [2]int64{int64(k+1) * 3600, 100}
		due = append(due, LnPeriod{offer, k * 3600, (k + 1) * 3600, big.NewInt(100)})
	}
	lnZap := func(n int, ps ...LnPeriod) *ZapRequest {
		z, err := LnGuestZap("alice@ln.example", serverKey, ps, []string{"wss://r.example"}, 1)
		if err != nil {
			t.Fatal(err)
		}
		z.Signer, z.ID = issuerKey, fmt.Sprintf("%064x", 0xb000+n)
		return z
	}
	short := due[2]
	short.Msat = big.NewInt(99)
	sent := []Sent{
		sentOf(lnZap(1, due[0], due[1]), SentSettled),
		sentOf(lnZap(2, short), SentSettled),  // settled: 2 out, whatever its amount (N2SF-24)
		sentOf(lnZap(3, due[3]), SentFailed),  // failed: 3 open
		sentOf(lnZap(4, due[4]), SentPending), // pending: 4 out
		sentOf(lnZap(5, due[0]), SentSettled), // already paid by 1
	}
	ds := lnDues(due)
	ps, rest, _, _, err := PlanLnPeriods(ds, sent, "alice@ln.example", l, nil, noCap)
	// 26 open periods (3, 5..29): past 24 the run 5..29 folds into one range tag (N2SF-11), 3 one tag.
	if err != nil || len(ps) != 2 || ps[0].Start != 5*3600 || ps[0].End != 30*3600 || ps[0].Msat.Int64() != 2500 ||
		ps[1].Start != 3*3600 || len(rest) != 0 {
		t.Fatal(ps, len(rest), err)
	}
	if z := lnZap(6, ps...); judgeLn(z, "alice@ln.example", l).Err != nil || len(judgeLn(z, "alice@ln.example", l).Refused) != 0 {
		t.Fatal(judgeLn(z, "alice@ln.example", l))
	}
	if ps, rest, _, _, err := PlanLnPeriods(ds[:2], sent, "alice@ln.example", l, nil, noCap); err != nil || len(ps) != 0 || len(rest) != 0 {
		t.Fatal("nothing owed: no periods, no error (P3F9-5)", ps, rest, err)
	}
	for name, d := range map[string][]LnDue{
		"not ascending": {ds[1], ds[0]}, "not a period": {{offer, 1}}, "another offer": {ds[0], {rid(501), 3600}},
		"twice": {ds[0], ds[0]}, "not ended": {{offer, 30 * 3600}}, "inside a period": {{offer, 1800}},
	} {
		if _, _, _, _, err := PlanLnPeriods(d, nil, "alice@ln.example", l, nil, noCap); !errors.Is(err, ErrSettles) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, _, _, _, err := PlanLnPeriods(ds, append(sent, sent[0]), "alice@ln.example", l, nil, noCap); !errors.Is(err, ErrSent) {
		t.Fatal(err)
	}
}

// P3F8-2 (P3R8-AUD-01, ATT-03, PAR-01, MON-04, COR-03): a payment counts only through its one zap receipt: signed by
// the zap request's p (the LNURL server's nostrPubkey), with a payment hash, created_at at most 2^53 − 1, and the
// first receipt of its hash in (created_at, id). A receipt that does not count leaves its payment unjudged: it settles
// nothing and blocks nothing.
func TestReceiptsThatCount(t *testing.T) {
	l := hourly(10)
	a1, a2 := zapN(1, rng(5, 7, 300)), zapN(2, rng(5, 8, 400))
	pz := func(z *ZapRequest, receipt int, at uint64) PaidZap {
		return PaidZap{Zap: z, PaymentHash: hashOf(z.ID), ReceiptID: fmt.Sprintf("%064x", 0xb000+receipt), ReceiptPubkey: serverKey, ReceiptCreatedAt: at}
	}
	base := []PaidZap{pz(a1, 1, 1700000005), pz(a2, 2, 1700003605)}
	strangerEarly := pz(a2, 3, 1700000001)
	strangerEarly.ReceiptPubkey = strangerKey
	serverLate := pz(a2, 4, 1700009000)
	serverEarly := pz(a2, 5, 1700000001)
	type want struct {
		receipt string
		err     error
		paid    int64
	}
	for name, c := range map[string]struct {
		extra []PaidZap
		want  []want // the verdicts in order
		paid  int64
	}{
		"the history alone": {nil, []want{{"b001", nil, 300}, {"b002", nil, 0}}, 300},
		"a stranger's earlier receipt of a002's hash": {[]PaidZap{strangerEarly},
			[]want{{"b003", ErrReceiptSigner, 0}, {"b001", nil, 300}, {"b002", nil, 0}}, 300},
		"the server's second, later receipt of a002's hash": {[]PaidZap{serverLate},
			[]want{{"b001", nil, 300}, {"b002", nil, 0}, {"b004", ErrReceiptDuplicate, 0}}, 300},
		"the server's earlier receipt of a002's hash: only its key can reorder": {[]PaidZap{serverEarly},
			[]want{{"b005", nil, 400}, {"b001", nil, 0}, {"b002", ErrReceiptDuplicate, 0}}, 400},
	} {
		in := append(slices.Clone(base), c.extra...)
		for _, rev := range []bool{false, true} {
			if rev {
				slices.Reverse(in)
			}
			vs := JudgePayouts(in, l)
			paid := int64(0)
			for i, v := range vs {
				w := c.want[i]
				if v.Paid.ReceiptID[60:] != w.receipt || !errors.Is(v.Err, w.err) || (w.err == nil) != (v.Err == nil || !isReceiptErr(v.Err)) ||
					v.PaidMsat.Int64() != w.paid {
					t.Errorf("%s (reversed %v): verdict %d %s %v %s, want %+v", name, rev, i, v.Paid.ReceiptID[60:], v.Err, v.PaidMsat, w)
				}
				paid += v.PaidMsat.Int64()
			}
			if paid != c.paid || len(vs) != len(c.want) {
				t.Errorf("%s: <paid> %d, want %d", name, paid, c.paid)
			}
		}
	}
	// The same rules for an ln: guest.
	offer := rid(500)
	ll := &lnLedger{offer: offer, periods: map[uint64][2]int64{0: {3600, 1200}}}
	z, _ := LnGuestZap("alice@ln.example", serverKey, []LnPeriod{{offer, 0, 3600, big.NewInt(1200)}}, []string{"wss://r.example"}, 1)
	z.Signer, z.ID = issuerKey, rid(77)
	stranger := pz(z, 8, 10)
	stranger.ReceiptPubkey = strangerKey
	vs := JudgeLnPayouts([]PaidZap{stranger, pz(z, 10, 20), pz(z, 11, 30)}, "alice@ln.example", ll)
	if !errors.Is(vs[0].Err, ErrReceiptSigner) || vs[1].Err != nil || vs[1].PaidMsat.Int64() != 1200 ||
		!errors.Is(vs[2].Err, ErrReceiptDuplicate) {
		t.Fatal(vs)
	}
}

func isReceiptErr(err error) bool {
	var r *ReceiptError
	return errors.As(err, &r)
}

// P3F8-3 (P3R8-UX-01, MON-03): one zap request paid twice with a retry between. A is refused amount, the retry C
// settles the period, and A's second payment is refused already-paid — never "the first's reason again".
func TestRepaidRequestAfterARetry(t *testing.T) {
	l := hourly(3)
	a := zapN(1, Settles{First: rid(1), Msat: big.NewInt(99)})
	c := zapN(2, one100(1))
	in := []PaidZap{
		{Zap: a, PaymentHash: hashOf(rid(901)), ReceiptID: rid(901), ReceiptPubkey: serverKey, ReceiptCreatedAt: 5},
		{Zap: c, PaymentHash: hashOf(rid(902)), ReceiptID: rid(902), ReceiptPubkey: serverKey, ReceiptCreatedAt: 200},
		{Zap: a, PaymentHash: hashOf(rid(903)), ReceiptID: rid(903), ReceiptPubkey: serverKey, ReceiptCreatedAt: 600},
	}
	vs := JudgePayouts(in, l)
	if verdictOf(vs[0]) != "0:amount" || verdictOf(vs[1]) != "ok" || verdictOf(vs[2]) != "0:already-paid" {
		t.Fatal(verdictOf(vs[0]), verdictOf(vs[1]), verdictOf(vs[2]))
	}
}

// FuzzReceiptsThatCount (P3F8-2): whatever receipts a reader holds — signers, payment hashes shared or malformed,
// created_at up to 2^64 − 1 — the verdicts do not depend on the order it met them, each payment hash is judged at most
// once, and a payment whose receipt does not count adds nothing.
func FuzzReceiptsThatCount(f *testing.F) {
	f.Add([]byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12})
	f.Add([]byte{0xff, 0, 0x80, 1, 0xff, 1, 0x7f, 2, 3, 0xfe, 9, 9})
	f.Fuzz(func(t *testing.T, b []byte) {
		if len(b) > 48 {
			return
		}
		l := hourly(6)
		var in []PaidZap
		for i := 0; i+3 < len(b); i += 4 {
			z := zapN(i, Settles{First: rid(uint64(b[i] % 6)), Msat: big.NewInt(100)})
			at := uint64(b[i+1]) * 1000
			if b[i+1] >= 0xf0 {
				at = 1<<53 - 2 + uint64(b[i+1]-0xf0)<<58 // around and far past 2^53 − 1
			}
			pz := PaidZap{Zap: z, PaymentHash: hashOf(rid(uint64(b[i+2] % 5))), ReceiptID: fmt.Sprintf("%064x", 0xd000+i), ReceiptPubkey: serverKey, ReceiptCreatedAt: at}
			switch b[i+3] % 5 {
			case 0:
				pz.ReceiptPubkey = strangerKey
			case 1:
				pz.PaymentHash = "x"
			}
			in = append(in, pz)
		}
		key := func(vs []PayoutVerdict) []string {
			var out []string
			for _, v := range vs {
				out = append(out, v.Paid.ReceiptID+":"+fmt.Sprint(v.Err)+":"+v.PaidMsat.String())
			}
			return out
		}
		vs := JudgePayouts(in, l)
		judged := map[string]bool{}
		for _, v := range vs {
			if isReceiptErr(v.Err) {
				if v.PaidMsat.Sign() != 0 || len(v.Spans) != 0 {
					t.Fatal("an unjudged payment settled", v)
				}
				continue
			}
			if judged[v.Paid.PaymentHash] {
				t.Fatal("a payment hash judged twice")
			}
			judged[v.Paid.PaymentHash] = true
		}
		rev := slices.Clone(in)
		slices.Reverse(rev)
		if !slices.Equal(key(vs), key(JudgePayouts(rev, l))) {
			t.Fatal("arrival order changed the verdicts")
		}
	})
}

// noCap is a payee server whose maxSendable is past every zap: a plan bounded by MaxZapMsat only.
var noCap = new(big.Int).Lsh(big.NewInt(1), 70)

// lnDues is the (offer, start) of each period, the due list PlanLnPeriods takes (P3R10-MON-02).
func lnDues(ps []LnPeriod) []LnDue {
	out := make([]LnDue, 0, len(ps))
	for _, p := range ps {
		out = append(out, LnDue{Offer: p.Offer, Start: p.Start})
	}
	return out
}
