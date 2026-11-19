package snp05

import (
	"errors"
	"math/big"
	"strings"
	"testing"
)

// N2SF-44 (SNPS-0074, N2FIX4R2-UX-01), attack: the payee or guest form is checked before the books, in the order
// sent → settles (payee form) → books-behind → settles (due). A ledger payee ln:alice@… with a good settled ln: payout
// of its own (whose period tags PlanSettles' books read as short) is ErrSettles, never books-behind; a mis-cased ledger
// payee or guest beside an own payment whose payee tag cannot be read is ErrSettles too; books that are not a
// wallet's still come first; a payee in form beside unreadable books is still books-behind, before a bad due list.
func TestPayeeFormBeforeBooks(t *testing.T) {
	g := hourGrid(2, 100)
	lnPaid := sentOf(lnZapN(t, 1, LnPeriod{g.offer, 0, hr, big.NewInt(100)}), SentSettled)
	unreadable := sentOf(lnTagged(zapN(2, one100(1)), "LN:BOB@LN.EXAMPLE"), SentSettled)
	noWallet := sentOf(zapN(3, one100(2)), SentSettled)
	noWallet.Zap.Signer = strings.ToUpper(issuerKey)
	for _, c := range []struct {
		name  string
		payee string
		sent  []Sent
		want  error
	}{
		{"ln: ledger payee with its own good ln: payout", "ln:alice@ln.example", []Sent{lnPaid}, ErrSettles},
		{"upper-case ledger payee beside an unreadable own payment", strings.ToUpper(payeeKey), []Sent{unreadable}, ErrSettles},
		{"upper-case ledger payee beside a payment that is no wallet's", strings.ToUpper(payeeKey), []Sent{unreadable, noWallet}, ErrSent},
		{"a payee in form beside an unreadable own payment", payeeKey, []Sent{unreadable}, ErrBooksBehind},
	} {
		_, _, _, _, err := PlanSettles(dueAll(3), c.sent, payeeAs{hourly(3), c.payee}, nil, noCap)
		if !errors.Is(err, c.want) {
			t.Fatal("PlanSettles", c.name, err)
		}
	}
	// books-behind before a due list that is not the ledger's.
	if _, _, _, _, err := PlanSettles([]Due{{Receipt: strings.Repeat("f", 64), Period: 9}}, []Sent{unreadable}, hourly(3), nil, noCap); !errors.Is(err, ErrBooksBehind) {
		t.Fatal("PlanSettles due after books", err)
	}
	for _, c := range []struct {
		name  string
		guest string
		sent  []Sent
		want  error
	}{
		{"mis-cased guest beside an unreadable own payment", "Alice@ln.example", []Sent{lnPaid, unreadable}, ErrSettles},
		{"guest without @ beside an unreadable own payment", "alice", []Sent{unreadable}, ErrSettles},
		{"mis-cased guest beside a payment that is no wallet's", "Alice@ln.example", []Sent{noWallet}, ErrSent},
		{"a guest in form beside an unreadable own payment", "alice@ln.example", []Sent{lnPaid, unreadable}, ErrBooksBehind},
	} {
		_, _, _, _, err := PlanLnPeriods(starts(g.offer, 0, 2), c.sent, c.guest, g, nil, noCap)
		if !errors.Is(err, c.want) {
			t.Fatal("PlanLnPeriods", c.name, err)
		}
	}
	if _, _, _, _, err := PlanLnPeriods([]LnDue{{g.offer, 7}}, []Sent{unreadable}, "alice@ln.example", g, nil, noCap); !errors.Is(err, ErrBooksBehind) {
		t.Fatal("PlanLnPeriods due after books", err)
	}
}

// N2SF-43 (SNPS-0073, N2FIX4R2-LAT-01): a round reads the wallet once (SplitSent) and gives each planner its payee's
// bucket; a bucket, the whole wallet and an empty bucket of a payee never paid all plan alike, and the planners' own
// SplitSent over a bucket only guards it (a bucket holding another key's payment or a failed one plans as without it).
func TestOneSplitPerRound(t *testing.T) {
	l := hourly(3)
	g := hourGrid(3, 100)
	mine := sentOf(zapN(1, one100(0)), SentSettled)
	guest := sentOf(lnZapN(t, 2, LnPeriod{g.offer, 0, hr, big.NewInt(100)}), SentPending)
	failed := sentOf(zapN(3, one100(1)), SentFailed)
	wallet := []Sent{guest, mine, failed}
	own, err := SplitSent(wallet, issuerKey)
	if err != nil {
		t.Fatal(err)
	}
	for _, sent := range [][]Sent{wallet, own[payeeKey], append(own[payeeKey], failed)} {
		tags, _, _, _, err := PlanSettles(dueAll(3), sent, l, nil, noCap)
		if err != nil || len(tags) != 2 || tags[0].First != rid(1) {
			t.Fatal(tags, err)
		}
	}
	for _, sent := range [][]Sent{wallet, own["ln:alice@ln.example"]} {
		ps, _, _, _, err := PlanLnPeriods(starts(g.offer, 0, 3), sent, "alice@ln.example", g, nil, noCap)
		if err != nil || len(ps) != 2 || ps[0].Start != hr {
			t.Fatal(ps, err)
		}
	}
	// a guest never paid: its missing bucket is nil, every period planned.
	ps, _, _, _, err := PlanLnPeriods(starts(g.offer, 0, 3), own["ln:carol@ln.example"], "carol@ln.example", g, nil, noCap)
	if err != nil || len(ps) != 3 {
		t.Fatal(ps, err)
	}
}
