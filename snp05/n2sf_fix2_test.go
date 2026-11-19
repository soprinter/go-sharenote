package snp05

import (
	"errors"
	"fmt"
	"math"
	"math/big"
	"slices"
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

// N2SF-29 (SNPS-0057, N2SDKR5-ATT-01), attack: the issuer's ledger falls behind its own published receipts (a read
// replica not caught up, a restore from a backup). 40 periods of 100 msat paid by one settled range 0..39; the final
// parts of 30..39 are then missing from the ledger, and due is 0..29. The range's last receipt is unknown, so the
// books keep the whole offer out until the ledger holds it again: 0..29 are never paid twice.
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
		behind := hourly(30)
		if again, rest, _, _, err := PlanSettles(due[:30], sent, behind, nil, noCap); err != nil || len(again)+len(rest) != 0 {
			t.Fatalf("state %d, ledger behind: %v %v (%v) — paid twice", st, again, rest, err)
		}
		// The ledger caught up and period 40 is final: only it is planned.
		ahead := hourly(41)
		again, rest, _, _, err := PlanSettles(dueAll(41), sent, ahead, nil, noCap)
		if got, _ := planned(t, again, rest, ahead); err != nil || !slices.Equal(got, []uint64{40}) {
			t.Fatal("caught up:", got, err)
		}
	}
	// The ledger never learns the receipt: the offer stays out, and another offer's periods are planned as ever.
	l.refs[rid(90)] = ReceiptRef{Offer: otherOffer, Period: 0, Final: true}
	gone := zapN(2, Settles{First: rid(1000), Msat: big.NewInt(100)})
	if again, _, _, _, err := PlanSettles([]Due{{Receipt: rid(90)}}, []Sent{sentOf(gone, SentSettled)}, l, nil, noCap); err != nil || len(again) != 1 {
		t.Fatal("another offer blocked:", again, err)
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

// N2SF-29 (SNPS-0058, N2SDKR5-EXT-01), attack: a zap the issuer signed whose zap level the running SDK does not read
// (a later version's tag, a sum that does not add up, more than 24 tags, no e tag) still names every tag that is in
// form on its own: a settled settles zap with a future tag and an amount of tags + 50, and an ln: zap with a period
// tag beside ["bonus", "50"] at amount 150, block their periods; a reader settles nothing of either.
func TestOwnZapOfANewerFormBlocks(t *testing.T) {
	l := hourly(30)
	z := zapN(1, one100(0), rng(1, 3, 300))
	z.Tags = append(z.Tags, []string{"bonus", "50"})
	z.AmountMsat = big.NewInt(450)
	if v := JudgePayouts([]PaidZap{{Zap: z, PaymentHash: hashOf(z.ID), ReceiptID: rid(900), ReceiptPubkey: serverKey, ReceiptCreatedAt: 1}}, l)[0]; v.Err == nil {
		t.Fatal("a reader settles a zap whose sum is not its amount", v)
	}
	var many []Settles
	for k := uint64(4); k < 29; k++ {
		many = append(many, one100(k))
	}
	wide := zapN(2, many...) // 25 tags: past MaxSettles
	noE := zapN(3, one100(29))
	noE.Tags = slices.DeleteFunc(slices.Clone(noE.Tags), func(t []string) bool { return t[0] == "e" })
	for _, st := range []SentState{SentSettled, SentPending} {
		sent := []Sent{sentOf(z, st), sentOf(wide, st), sentOf(noE, st)}
		if ss, rest, _, _, err := PlanSettles(dueAll(30), sent, l, nil, noCap); err != nil || len(ss)+len(rest) != 0 {
			t.Fatalf("state %d: %v %v (%v)", st, ss, rest, err)
		}
	}
	// ln: one period tag and a future tag, amount 150.
	g := hourGrid(2, 100)
	lz := lnZapN(t, 1, LnPeriod{g.offer, 0, hr, big.NewInt(100)})
	lz.Tags = append(lz.Tags, []string{"bonus", "50"})
	lz.AmountMsat = big.NewInt(150)
	if v := judgeLn(lz, "alice@ln.example", g); v.Err == nil {
		t.Fatal("a reader settles an ln: zap whose sum is not its amount", v)
	}
	for _, st := range []SentState{SentSettled, SentPending} {
		ps, rest, _, _, err := PlanLnPeriods(starts(g.offer, 0, 2), []Sent{sentOf(lz, st)}, "alice@ln.example", g, nil, noCap)
		if err != nil || !slices.Equal(lnStarts(ps), []uint64{1}) || len(rest) != 0 {
			t.Fatalf("ln state %d: %v %v (%v), want period 1 alone", st, ps, rest, err)
		}
	}
	// A failed one names nothing; a tag not in form on its own (start not below end, offer not hex) names nothing.
	if ps, _, _, _, err := PlanLnPeriods(starts(g.offer, 0, 2), []Sent{sentOf(lz, SentFailed)}, "alice@ln.example", g, nil, noCap); err != nil || len(ps) != 2 {
		t.Fatal("failed:", ps, err)
	}
	bad := lnZapN(t, 2, LnPeriod{g.offer, 0, hr, big.NewInt(100)})
	bad.Tags = [][]string{{"payee", "ln:alice@ln.example"}, {"period", g.offer, "3600", "3600", "100"}, {"period", "OFFER", "0", "3600", "100"}}
	if ps, _, _, _, err := PlanLnPeriods(starts(g.offer, 0, 2), []Sent{sentOf(bad, SentSettled)}, "alice@ln.example", g, nil, noCap); err != nil || len(ps) != 2 {
		t.Fatal("tags not in form named periods:", ps, err)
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

// disjoint merges spans up to the last period of an offer without overflow: a whole offer (0..2^64-1) beside any
// other span is one span, and every period and its neighbours are in it.
func TestDisjointWholeOffer(t *testing.T) {
	for _, spans := range [][]Span{
		{wholeOffer(testOffer)},
		{{Offer: testOffer, From: 3, To: 7}, wholeOffer(testOffer), {Offer: testOffer, From: math.MaxUint64, To: math.MaxUint64}},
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

// FuzzNamed: the issuer's books name, for any tags of its own zap, spans whose ends are periods the ledger holds or a
// whole offer, never panic, and name nothing for another signer or payee.
func FuzzNamed(f *testing.F) {
	f.Add([]byte{1, 3, 0, 5, 200, 9})
	f.Add([]byte{40, 2, 1, 1, 0, 0})
	f.Fuzz(func(t *testing.T, b []byte) {
		if len(b) > 60 {
			return
		}
		l := hourly(12)
		l.refs[rid(50)] = ReceiptRef{Offer: testOffer, Pot: true}
		tags := [][]string{{"payee", payeeKey}}
		for i := 0; i+1 < len(b); i += 2 {
			switch b[i] % 4 {
			case 0:
				tags = append(tags, []string{"settles", rid(uint64(b[i+1] % 64)), "1"})
			case 1:
				tags = append(tags, []string{"settles", rid(uint64(b[i+1] % 16)), "1", rid(uint64(b[i+1] / 16))})
			case 2:
				tags = append(tags, []string{"e", fmt.Sprintf("%064x", 0xf00+int(b[i+1]%2))})
			default:
				tags = append(tags, []string{"settles", rid(50), fmt.Sprint(b[i+1])})
			}
		}
		z := &ZapRequest{Signer: issuerKey, Tags: tags}
		for _, sp := range named(z, l) {
			if !sp.Pot && sp.From > sp.To {
				t.Fatal(sp)
			}
		}
		z.Signer = strangerKey
		if len(named(z, l)) != 0 {
			t.Fatal("a stranger's zap named something")
		}
	})
}
