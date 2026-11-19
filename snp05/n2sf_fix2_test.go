package snp05

import (
	"errors"
	"fmt"
	"maps"
	"math"
	"math/big"
	"slices"
	"strings"
	"testing"
)

// periodsOwing is a ledger of n hourly periods each owing msat, with a final part rid(k) each, and every period due.
func periodsOwing(n uint64, msat int64) (*ledger, []Due) {
	l := hourly(n)
	for k := range n {
		l.owed[k] = msat
	}
	return l, dueAll(n)
}

// N2SF-32 (SNPS-0062, N2FIX2R1-MON-01), attack: the issuer's ledger falls behind its own published receipts (a read
// replica not caught up, a restore from a backup). 40 periods of 100 msat paid by one settled range 0..39; the final
// parts of 30..39 are then missing from the ledger, and due is 0..29. The range's last receipt is unknown, so the plan
// is refused naming it (ErrBooksBehind), never empty like a paid-up payee: 0..29 are never paid twice, and the operator
// is told. Once the ledger holds the receipt, only newly final periods are planned.
func TestSettlesLedgerBehindItsReceipts(t *testing.T) {
	l, due := periodsOwing(40, 100)
	ss, _, _, _, err := PlanSettles(due, nil, l, nil, noCap)
	if err != nil || len(ss) != 1 || !ss[0].IsRange() || ss[0].Msat.Int64() != 4000 {
		t.Fatal(ss, err)
	}
	for _, st := range []SentState{SentSettled, SentPending} {
		sent := []Sent{sentOf(zapN(1, ss...), st)}
		if again, rest, _, _, err := PlanSettles(due, sent, l, nil, noCap); err != nil || len(again)+len(rest) != 0 {
			t.Fatal("as paid:", again, rest, err)
		}
		mustBehind(t, func() error { _, _, _, _, err := PlanSettles(due[:30], sent, hourly(30), nil, noCap); return err },
			[]string{rid(39)}, nil)
		// The ledger caught up and period 40 is final: only it is planned.
		ahead := hourly(41)
		again, rest, _, _, err := PlanSettles(dueAll(41), sent, ahead, nil, noCap)
		if got, _ := planned(t, again, rest, ahead); err != nil || !slices.Equal(got, []uint64{40}) {
			t.Fatal("caught up:", got, err)
		}
	}
	// The receipt never returns (a restore re-minted the part under a new id): the refusal lasts, for every offer of
	// the payee — never a silent stop, never a period paid twice.
	l.refs[rid(90)] = ReceiptRef{Offer: otherOffer, Period: 0, Final: true}
	gone := zapN(2, Settles{First: rid(1000), Msat: big.NewInt(100)})
	mustBehind(t, func() error {
		_, _, _, _, err := PlanSettles([]Due{{Receipt: rid(90)}}, []Sent{sentOf(gone, SentSettled)}, l, nil, noCap)
		return err
	}, []string{rid(1000)}, nil)
	// A failed payment names nothing, held or not.
	if again, _, _, _, err := PlanSettles([]Due{{Receipt: rid(90)}}, []Sent{sentOf(gone, SentFailed)}, l, nil, noCap); err != nil || len(again) != 1 {
		t.Fatal("a failed payment blocked:", again, err)
	}
}

// N2SF-32 (SNPS-0062, N2FIX2R1-MON-01), attack: the R1 probe — a settled issuer zap with no e tag naming a receipt the
// ledger does not hold (the old whole-offer block found no offer, so the period was planned again). Now refused,
// whatever its e tag; and a range whose 4th element is not 64-hex (N2FIX2R1-MON-02) is a tag not in form, so its
// msat is missing from the sum and the plan is refused rather than blocking only its first period.
func TestBooksBehindWithoutETag(t *testing.T) {
	l, due := periodsOwing(30, 100)
	noE := zapN(2, one100(1), Settles{First: rid(1000), Msat: big.NewInt(100)})
	noE.Tags = slices.DeleteFunc(slices.Clone(noE.Tags), func(t []string) bool { return t[0] == "e" })
	for _, st := range []SentState{SentSettled, SentPending} {
		mustBehind(t, func() error { _, _, _, _, err := PlanSettles(due, []Sent{sentOf(noE, st)}, l, nil, noCap); return err },
			[]string{rid(1000)}, nil)
	}
	upper := zapN(3, rng(0, 29, 3000))
	for _, tg := range upper.Tags {
		if tg[0] == "settles" {
			tg[3] = "R39-UPPERCASE"
		}
	}
	mustBehind(t, func() error {
		_, _, _, _, err := PlanSettles(due, []Sent{sentOf(upper, SentSettled)}, l, nil, noCap)
		return err
	},
		nil, []string{hashOf(upper.ID)})
}

// mustBehind runs plan and wants a *BooksBehindError naming exactly receipts and the payments (hashes) given.
func mustBehind(t *testing.T, plan func() error, receipts, payments []string) {
	t.Helper()
	err := plan()
	var bb *BooksBehindError
	if !errors.Is(err, ErrBooksBehind) || !errors.As(err, &bb) || errors.Is(err, ErrSettles) || errors.Is(err, ErrSent) {
		t.Fatalf("want ErrBooksBehind, got %v", err)
	}
	if !slices.Equal(bb.Receipts, receipts) || !slices.Equal(bb.Payments, payments) {
		t.Fatalf("names %v %v, want %v %v", bb.Receipts, bb.Payments, receipts, payments)
	}
}

// N2SF-29 (SNPS-0057, N2SDKR5-EXT-02), attack: a ledger whose "final" is an indexing watermark answers a period inside
// a settled range as not final. 30 final periods of 40 msat paid by one range of 1200; then period 12 is not final
// and due is the other 29: nothing is planned (the R5 probe planned 13 tags, 29 periods paid twice). The same for a
// range end owing nothing now (range-end) and a range whose sum the ledger answers otherwise (amount).
func TestSettlesOwnRangeNeverRejudged(t *testing.T) {
	l, due := periodsOwing(30, 40)
	ss, _, _, _, err := PlanSettles(due, nil, l, nil, noCap)
	if err != nil || len(ss) != 1 || ss[0].Msat.Int64() != 1200 {
		t.Fatal(ss, err)
	}
	sent := []Sent{sentOf(zapN(1, ss...), SentSettled)}
	z := sent[0].Zap
	for name, change := range map[string]func(){
		"a middle period not final": func() { l.notFinal[12] = true },
		"a range end owing nothing": func() { l.owed[29] = 0 },
		"a period owing more":       func() { l.owed[5] = 41 },
	} {
		change()
		v := JudgePayouts([]PaidZap{{Zap: z, PaymentHash: hashOf(z.ID), ReceiptID: rid(900), ReceiptPubkey: serverKey, ReceiptCreatedAt: 1}}, l)[0]
		if v.Err != nil || len(v.Refused) != 1 {
			t.Fatal(name, ": a reader still settles it", v)
		}
		var open []Due
		for _, d := range due {
			if !l.notFinal[d.Period] && l.owed[d.Period] > 0 {
				open = append(open, d)
			}
		}
		if again, rest, _, _, err := PlanSettles(open, sent, l, nil, noCap); err != nil || len(again)+len(rest) != 0 {
			t.Fatalf("%s: %d tags, %d left (%v) — paid twice", name, len(again), len(rest), err)
		}
	}
}

// N2SF-29, N2SF-32 (SNPS-0058, SNPS-0063), attack: a zap the issuer signed whose zap level the running SDK does not
// read still names every tag in form on its own — more than 24 tags, no e tag —, settled or pending. When its tags in
// form do not add up to its amount (a later version's tag such as settles2 or period2 carrying msat, a bonus tag, a
// tag not in form) the books cannot know what it paid: the plan is refused naming the payment (ErrBooksBehind), never
// planned again. A reader settles nothing of such a zap.
func TestOwnZapOfANewerFormBlocks(t *testing.T) {
	l := hourly(30)
	var many []Settles
	for k := uint64(4); k < 29; k++ {
		many = append(many, one100(k))
	}
	wide := zapN(2, many...) // 25 tags: past MaxSettles
	noE := zapN(3, one100(29))
	noE.Tags = slices.DeleteFunc(slices.Clone(noE.Tags), func(t []string) bool { return t[0] == "e" })
	for _, st := range []SentState{SentSettled, SentPending} {
		sent := []Sent{sentOf(zapN(1, one100(0), rng(1, 3, 300)), st), sentOf(wide, st), sentOf(noE, st)}
		if ss, rest, _, _, err := PlanSettles(dueAll(30), sent, l, nil, noCap); err != nil || len(ss)+len(rest) != 0 {
			t.Fatalf("state %d: %v %v (%v)", st, ss, rest, err)
		}
	}
	bonus := zapN(1, one100(0), rng(1, 3, 300))
	bonus.Tags = append(bonus.Tags, []string{"bonus", "50"})
	bonus.AmountMsat = big.NewInt(450)
	settles2 := zapN(4, one100(0))
	settles2.Tags = append(settles2.Tags, []string{"settles2", rid(1), "200", rid(2)})
	settles2.AmountMsat = big.NewInt(300)
	only2 := zapN(5, one100(0))
	only2.Tags = [][]string{{"payee", payeeKey}, {"settles2", rid(0), "300", rid(2)}}
	only2.AmountMsat = big.NewInt(300)
	for name, z := range map[string]*ZapRequest{"bonus": bonus, "settles2 beside settles": settles2, "settles2 alone": only2} {
		if v := JudgePayouts([]PaidZap{{Zap: z, PaymentHash: hashOf(z.ID), ReceiptID: rid(900), ReceiptPubkey: serverKey, ReceiptCreatedAt: 1}}, l)[0]; v.Err == nil && len(v.Spans) != 0 {
			t.Fatal(name, ": a reader settles a zap whose sum is not its amount", v)
		}
		for _, st := range []SentState{SentSettled, SentPending} {
			mustBehind(t, func() error {
				_, _, _, _, err := PlanSettles(dueAll(30), []Sent{sentOf(z, st), sentOf(noE, st)}, l, nil, noCap)
				return err
			}, nil, []string{hashOf(z.ID)})
		}
		if ss, _, _, _, err := PlanSettles(dueAll(30), []Sent{sentOf(z, SentFailed)}, l, nil, noCap); err != nil || len(ss) == 0 {
			t.Fatal(name, ": a failed payment refused the plan", ss, err)
		}
	}
	// ln: a period tag beside a future tag carrying msat, at amount 150; a period2 tag alone.
	g := hourGrid(2, 100)
	lz := lnZapN(t, 1, LnPeriod{g.offer, 0, hr, big.NewInt(100)})
	lz.Tags = append(lz.Tags, []string{"bonus", "50"})
	lz.AmountMsat = big.NewInt(150)
	if v := judgeLn(lz, "alice@ln.example", g); v.Err == nil {
		t.Fatal("a reader settles an ln: zap whose sum is not its amount", v)
	}
	l2 := lnZapN(t, 2, LnPeriod{g.offer, 0, hr, big.NewInt(100)})
	for _, tg := range l2.Tags {
		if tg[0] == "period" {
			tg[0] = "period2"
		}
	}
	for _, z := range []*ZapRequest{lz, l2} {
		for _, st := range []SentState{SentSettled, SentPending} {
			mustBehind(t, func() error {
				_, _, _, _, err := PlanLnPeriods(starts(g.offer, 0, 2), []Sent{sentOf(z, st)}, "alice@ln.example", g, nil, noCap)
				return err
			}, nil, []string{hashOf(z.ID)})
		}
	}
	// A failed one names nothing and reads nothing.
	if ps, _, _, _, err := PlanLnPeriods(starts(g.offer, 0, 2), []Sent{sentOf(lz, SentFailed)}, "alice@ln.example", g, nil, noCap); err != nil || len(ps) != 2 {
		t.Fatal("failed:", ps, err)
	}
	// Its own good tag beside it, at its amount: the period stays out, the other is planned.
	ok := lnZapN(t, 3, LnPeriod{g.offer, 0, hr, big.NewInt(100)})
	ps, rest, _, _, err := PlanLnPeriods(starts(g.offer, 0, 2), []Sent{sentOf(ok, SentSettled)}, "alice@ln.example", g, nil, noCap)
	if err != nil || !slices.Equal(lnStarts(ps), []uint64{1}) || len(rest) != 0 {
		t.Fatal("own good tag:", ps, rest, err)
	}
}

// N2SF-29 (SNPS-0061, N2SDKR5-PAR-01), attack: a due list holding a pot receipt and periods of one offer is refused
// (ErrSettles), in either order, so no range ever ends at a pot receipt and no zap readers refuse is paid every run.
func TestPotIsPlannedAlone(t *testing.T) {
	l := hourly(26)
	l.refs[rid(50)] = ReceiptRef{Offer: testOffer, Pot: true}
	l.pot = 445000
	periods := dueAll(26)[1:]
	for name, due := range map[string][]Due{
		"the pot first": append([]Due{{Receipt: rid(50)}}, periods...),
		"the pot last":  append(slices.Clone(periods), Due{Receipt: rid(50), Period: 26}),
		"pot and one":   {{Receipt: rid(50)}, {Receipt: rid(1), Period: 1}},
	} {
		if ss, _, _, _, err := PlanSettles(due, nil, l, nil, noCap); !errors.Is(err, ErrSettles) {
			t.Errorf("%s: %v %v", name, ss, err)
		}
	}
	if ss, _, _, _, err := PlanSettles([]Due{{Receipt: rid(50)}}, nil, l, nil, noCap); err != nil || len(ss) != 1 || ss[0].IsRange() {
		t.Fatal("the pot alone:", ss, err)
	}
	ss, _, _, _, err := PlanSettles(periods, nil, l, nil, noCap)
	if err != nil || len(ss) != 1 || ss[0].First != rid(1) || ss[0].Last != rid(25) {
		t.Fatal("the periods alone:", ss, err)
	}
}

// disjoint merges spans up to the last uint64 period without overflow: a span 0..2^64-1 beside any other span is one
// span, and every period and its neighbours are in it.
func TestDisjointAtTheBounds(t *testing.T) {
	all := Span{Offer: testOffer, From: 0, To: math.MaxUint64}
	for _, spans := range [][]Span{
		{all},
		{{Offer: testOffer, From: 3, To: 7}, all, {Offer: testOffer, From: math.MaxUint64, To: math.MaxUint64}},
		{{Offer: testOffer, From: 0, To: 0}, {Offer: testOffer, From: 1, To: math.MaxUint64 - 1}, {Offer: testOffer, From: math.MaxUint64, To: math.MaxUint64}},
	} {
		s := disjoint(spans)
		if all := s.spans[testOffer].all(); len(all) != 1 || all[0].From != 0 || all[0].To != math.MaxUint64 {
			t.Fatal(spans, all)
		}
		for _, p := range []uint64{0, 1, 1 << 40, math.MaxUint64} {
			if !s.has(Span{Offer: testOffer, From: p, To: p}) {
				t.Fatal(p)
			}
		}
		if s.has(Span{Offer: otherOffer, From: 0, To: 0}) {
			t.Fatal("another offer")
		}
	}
	s := disjoint([]Span{{Offer: testOffer, From: 0, To: 2}, {Offer: testOffer, From: 4, To: 5}})
	if all := s.spans[testOffer].all(); len(all) != 2 || s.has(Span{Offer: testOffer, From: 3, To: 3}) {
		t.Fatal(all)
	}
}

// FuzzNamed: the issuer's books name, for any tags of its own zap, spans whose ends are periods the ledger holds,
// never panic, list every receipt id a tag in form names that the ledger does not hold, list the payment when its tags
// in form do not add up to its amount, and name and list nothing for another signer or payee. An own zap whose payee
// tag the books cannot read (none, two, empty, renamed, mis-cased) names nothing and lists the payment alone (N2SF-34).
func FuzzNamed(f *testing.F) {
	f.Add([]byte{1, 3, 0, 5, 200, 9}, uint16(3), uint8(0))
	f.Add([]byte{40, 2, 1, 1, 0, 0}, uint16(0), uint8(0))
	f.Add([]byte{0, 3}, uint16(1), uint8(3))
	f.Fuzz(func(t *testing.T, b []byte, amount uint16, form uint8) {
		if len(b) > 60 {
			return
		}
		l := hourly(12)
		l.refs[rid(50)] = ReceiptRef{Offer: testOffer, Pot: true}
		tags := [][]string{{"payee", payeeKey}}
		lacks, sum := map[string]bool{}, 0
		ref := func(k uint64) string {
			if _, ok := l.refs[rid(k)]; !ok {
				lacks[rid(k)] = true
			}
			return rid(k)
		}
		for i := 0; i+1 < len(b); i += 2 {
			switch b[i] % 5 {
			case 0:
				tags = append(tags, []string{"settles", ref(uint64(b[i+1] % 64)), "1"})
				sum++
			case 1:
				tags = append(tags, []string{"settles", ref(uint64(b[i+1] % 16)), "1", ref(uint64(b[i+1] / 16))})
				sum++
			case 2:
				tags = append(tags, []string{"e", fmt.Sprintf("%064x", 0xf00+int(b[i+1]%2))})
			case 3:
				tags = append(tags, []string{"settles2", rid(uint64(b[i+1] % 64)), "1"})
			default:
				tags = append(tags, []string{"settles", rid(50), fmt.Sprint(b[i+1])})
				sum += int(b[i+1])
			}
		}
		payees := [][][]string{nil, {{"payee", strangerKey}}, {}, {{"payee", payeeKey}, {"payee", payeeKey}},
			{{"payee", strings.ToUpper(payeeKey)}}, {{"payee2", payeeKey}}, {{"payee", ""}}, {{"payee"}}}
		if pt := payees[int(form)%len(payees)]; pt != nil {
			tags = append(slices.Clone(pt), tags[1:]...)
			s := Sent{Zap: &ZapRequest{Signer: issuerKey, Tags: tags, AmountMsat: big.NewInt(int64(amount))}, PaymentHash: hashOf(rid(77))}
			own, err := SplitSent([]Sent{s}, issuerKey) // N2SF-37: the payee is read once, by SplitSent
			var be *BooksBehindError
			other := int(form)%len(payees) == 1
			if len(own[payeeKey]) != 0 || other != (err == nil) || !other && (!errors.As(err, &be) || !slices.Equal(be.Payments, []string{s.PaymentHash})) {
				t.Fatalf("payee %v: own %v, err %v", pt, own, err)
			}
			return
		}
		s := Sent{Zap: &ZapRequest{Signer: issuerKey, Tags: tags, AmountMsat: big.NewInt(int64(amount))}, PaymentHash: hashOf(rid(77))}
		bh := newBehind()
		for _, sp := range named(s, l, bh) {
			if !sp.Pot && (sp.From > sp.To || sp.To >= 12) {
				t.Fatal(sp)
			}
		}
		if !maps.Equal(bh.receipts, lacks) || bh.payments[s.PaymentHash] != (sum != int(amount)) {
			t.Fatalf("behind %v %v, want %v, sum %d amount %d", bh.receipts, bh.payments, lacks, sum, amount)
		}
		s.Zap.Signer = strangerKey
		if own, err := SplitSent([]Sent{s}, issuerKey); len(own) != 0 || err != nil {
			t.Fatal("a stranger's zap named something")
		}
	})
}
