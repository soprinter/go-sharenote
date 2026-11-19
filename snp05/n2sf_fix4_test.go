package snp05

import (
	"errors"
	"math/big"
	"slices"
	"strings"
	"testing"
)

// N2SF-34 (SNPS-0065, N2FIX3R1-ATT-01/EXT-01/PAR-01), attack: an issuer-signed, non-failed payment whose payee tag the
// books cannot read — none, two, renamed (a later version's payee2), empty, mis-cased — may have paid this payee, so
// it never counts as "another payee's": the plan is refused naming the payment (ErrBooksBehind), for every offer of
// the payee, never planned again. A payment naming exactly one other payee still names nothing; a failed one names
// nothing whatever its payee.
func TestOwnPaymentWithAnUnreadablePayee(t *testing.T) {
	l := hourly(3)
	l.refs[rid(90)] = ReceiptRef{Offer: otherOffer, Period: 0, Final: true}
	payees := map[string][][]string{
		"no payee":           {},
		"two payee":          {{"payee", payeeKey}, {"payee", payeeKey}},
		"payee2":             {{"payee2", payeeKey}},
		"empty payee":        {{"payee", ""}},
		"upper-case payee":   {{"payee", strings.ToUpper(payeeKey)}},
		"payee of 1 element": {{"payee"}},
	}
	with := func(n int, pt [][]string) *ZapRequest {
		z := zapN(n, rng(0, 2, 300))
		z.Tags = append(slices.Clone(pt), slices.DeleteFunc(slices.Clone(z.Tags), func(t []string) bool { return t[0] == "payee" })...)
		return z
	}
	for name, pt := range payees {
		z := with(1, pt)
		for _, st := range []SentState{SentSettled, SentPending} {
			mustBehind(t, func() error {
				_, _, _, _, err := PlanSettles(dueAll(3), []Sent{sentOf(z, st)}, l, nil, noCap)
				return err
			},
				nil, []string{hashOf(z.ID)})
			// Every offer of the payee stops: the books cannot tell which offer that payment paid.
			mustBehind(t, func() error {
				_, _, _, _, err := PlanSettles([]Due{{Receipt: rid(90)}}, []Sent{sentOf(z, st)}, l, nil, noCap)
				return err
			}, nil, []string{hashOf(z.ID)})
		}
		if ss, _, _, _, err := PlanSettles(dueAll(3), []Sent{sentOf(z, SentFailed)}, l, nil, noCap); err != nil || len(ss) != 3 {
			t.Fatal(name, ": a failed payment refused or blocked the plan", ss, err)
		}
	}
	other := with(2, [][]string{{"payee", strangerKey}})
	if ss, _, _, _, err := PlanSettles(dueAll(3), []Sent{sentOf(other, SentSettled)}, l, nil, noCap); err != nil || len(ss) != 3 {
		t.Fatal("another payee's zap:", ss, err)
	}
	stranger := with(3, nil)
	stranger.Signer = strangerKey
	if ss, _, _, _, err := PlanSettles(dueAll(3), []Sent{sentOf(stranger, SentSettled)}, l, nil, noCap); err != nil || len(ss) != 3 {
		t.Fatal("another signer's zap with no payee:", ss, err)
	}

	// ln: the same zap with two payee tags, an upper-case LN:, a mis-cased address, no payee.
	g := hourGrid(2, 100)
	for name, pt := range map[string][][]string{
		"two payee":     {{"payee", "ln:alice@ln.example"}, {"payee", "ln:alice@ln.example"}},
		"LN: upper":     {{"payee", "LN:ALICE@LN.EXAMPLE"}},
		"address cased": {{"payee", "ln:Alice@ln.example"}},
		"no payee":      {},
		"ln: alone":     {{"payee", "ln:"}},
	} {
		z := lnZapN(t, 1, LnPeriod{g.offer, 0, hr, big.NewInt(100)})
		z.Tags = append(slices.Clone(pt), slices.DeleteFunc(slices.Clone(z.Tags), func(t []string) bool { return t[0] == "payee" })...)
		for _, st := range []SentState{SentSettled, SentPending} {
			mustBehind(t, func() error {
				_, _, _, _, err := PlanLnPeriods(starts(g.offer, 0, 2), []Sent{sentOf(z, st)}, "alice@ln.example", g, nil, noCap)
				return err
			}, nil, []string{hashOf(z.ID)})
		}
		if ps, _, _, _, err := PlanLnPeriods(starts(g.offer, 0, 2), []Sent{sentOf(z, SentFailed)}, "alice@ln.example", g, nil, noCap); err != nil || len(ps) != 2 {
			t.Fatal(name, ": failed:", ps, err)
		}
	}
	bob := lnZapN(t, 2, LnPeriod{g.offer, 0, hr, big.NewInt(100)})
	for _, tg := range bob.Tags {
		if tg[0] == "payee" {
			tg[1] = "ln:bob@ln.example"
		}
	}
	if ps, _, _, _, err := PlanLnPeriods(starts(g.offer, 0, 2), []Sent{sentOf(bob, SentSettled)}, "alice@ln.example", g, nil, noCap); err != nil || len(ps) != 2 {
		t.Fatal("another guest's zap:", ps, err)
	}
}

// N2SF-34 (N2FIX3R1-ATT-01), attack: a Sent whose zap request a caller built from its wallet rows without the signer
// would drop every own payment and pay every period again; it is no wallet's list (ErrSent), in both planners.
func TestSentWithoutItsSigner(t *testing.T) {
	z := zapN(1, rng(0, 2, 300))
	z.Signer = ""
	if _, _, _, _, err := PlanSettles(dueAll(3), []Sent{sentOf(z, SentSettled)}, hourly(3), nil, noCap); !errors.Is(err, ErrSent) {
		t.Fatal("PlanSettles:", err)
	}
	g := hourGrid(2, 100)
	lz := lnZapN(t, 1, LnPeriod{g.offer, 0, hr, big.NewInt(100)})
	lz.Signer = ""
	if _, _, _, _, err := PlanLnPeriods(starts(g.offer, 0, 2), []Sent{sentOf(lz, SentFailed)}, "alice@ln.example", g, nil, noCap); !errors.Is(err, ErrSent) {
		t.Fatal("PlanLnPeriods:", err)
	}
}
