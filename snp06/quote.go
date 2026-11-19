package snp06

import (
	"errors"
	"math/big"
	"strconv"

	"github.com/ohstr/nmilat/nip01"
	"github.com/soprinter/go-sharenote/v3/internal/evt"
	"github.com/soprinter/go-sharenote/v3/snp05"
)

// Quote is a kind:1725 rumor: the provider's one quote for an order — its price in millisatoshis and the quote's
// expiration. It carries no invoice: the customer pays it by zap (SNP-05 §Zaps).
type Quote struct {
	ID         string // the rumor id, set by ParseQuote and Rumor
	Provider   string
	CreatedAt  uint64
	Order      string   // the order's id (e)
	AmountMsat *big.Int // positive, at most snp05.MaxZapMsat (SNP-06 step 1: the most one zap carries)
	Expiration int64
}

// Rumor returns the quote's kind:1725 rumor, its ID computed (and set on q). It refuses (ErrQuote) an amount that is
// not positive or past snp05.MaxZapMsat: ParseQuote would read it as not valid (SNP-06 step 1, N2SF-2), so no such
// quote is ever written.
func (q *Quote) Rumor() (nip01.Event, error) {
	if q.AmountMsat == nil || q.AmountMsat.Sign() <= 0 || q.AmountMsat.Cmp(big.NewInt(snp05.MaxZapMsat)) > 0 {
		return nip01.Event{}, ErrQuote
	}
	r := nip01.Event{PubKey: q.Provider, CreatedAt: q.CreatedAt, Kind: KindQuote, Content: "", Tags: [][]string{
		{"e", q.Order}, {"amount", q.AmountMsat.String()}, {"expiration", strconv.FormatInt(q.Expiration, 10)}}}
	r.ID = evt.ID(&r)
	q.ID = r.ID
	return r, nil
}

// ErrQuote is wrapped by every ParseQuote failure.
var ErrQuote = errors.New("snp06: not a valid quote")

// ParseQuote reads a kind:1725 rumor: exactly one e (64 lowercase hex), one amount (a positive decimal of msat
// without leading zeros, at most snp05.MaxZapMsat: a quote no zap can pay is not valid, P3R14-COR-01) and one valid
// expiration.
func ParseQuote(r *nip01.Event) (Quote, error) {
	if r.Kind != KindQuote {
		return Quote{}, ErrKind
	}
	if evt.CheckCreatedAt(r) != nil {
		return Quote{}, ErrCreatedAt
	}
	e, okE := oneValue(r, "e")
	a, okA := oneValue(r, "amount")
	exp, err := Expiration(r)
	if !okE || !evt.IsHex64(e) || !okA || !evt.IsPositiveDecimal(a) || err != nil {
		return Quote{}, ErrQuote
	}
	amount, _ := evt.ParseBig(a, evt.MaxDigits) // IsPositiveDecimal above: at most 20 digits
	if amount.Cmp(big.NewInt(snp05.MaxZapMsat)) > 0 {
		return Quote{}, ErrQuote
	}
	return Quote{ID: evt.ID(r), Provider: r.PubKey, CreatedAt: r.CreatedAt, Order: e, AmountMsat: amount, Expiration: exp}, nil
}

// QuoteError is a quote the customer does not pay (SNP-06 §Paying, step 2), with its reason.
type QuoteError struct{ Reason string }

func (e *QuoteError) Error() string { return "snp06: quote not paid: " + e.Reason }

// Is matches by reason.
func (e *QuoteError) Is(target error) bool {
	t, ok := target.(*QuoteError)
	return ok && t.Reason == e.Reason
}

// Why CheckQuote does not pay, in the order it checks.
var (
	ErrNotForOrder   = &QuoteError{Reason: "not-for-order"}  // another author, or naming another order: dropped
	ErrQuoteInvalid  = &QuoteError{Reason: "invalid"}        // not a valid quote rumor
	ErrPaidBefore    = &QuoteError{Reason: "paid-before"}    // a quote was paid for this order, or it is taken
	ErrQuoteExpiring = &QuoteError{Reason: "expiring"}       // within the margin of, or past, its expiration
	ErrQuoteUnit     = &QuoteError{Reason: "unit"}           // priced in a unit other than sat or msat
	ErrOverCap       = &QuoteError{Reason: "over-cap"}       // more than the announced cap
	ErrUnpriced      = &QuoteError{Reason: "unpriced"}       // the terms price nothing and the customer set no limit: ask the user
	ErrOverOwnLimit  = &QuoteError{Reason: "over-own-limit"} // more than the customer's own limit (0: every quote is): ask the user
)

// CapMsat returns the order's cap in millisatoshi under terms (the version the order names), and false when the
// terms do not price its algorithm. ErrQuoteUnit is returned for a price in a unit other than sat or msat.
func CapMsat(t Terms, o *Order) (*big.Int, bool, error) {
	c, unit, ok := t.Cap(o)
	if !ok {
		return nil, false, nil
	}
	switch unit {
	case "sat":
		return c.Mul(c, big.NewInt(1000)), true, nil
	case "msat":
		return c, true, nil
	}
	return nil, true, ErrQuoteUnit
}

// CheckQuote is the customer's check of a quote rumor for its order o before paying it (SNP-06 §Paying, step 2):
// from o's provider and naming o; a valid quote; no quote paid for o before (paidBefore); not within margin seconds
// of its expiration or past it; when terms — those of the announcement version o names — price o's algorithm, a
// price in sat or msat and an amount of at most the cap; and at most maxMsat, the limit the customer set before
// ordering (nil: none set; 0: a limit of 0, which no quote meets — never paid automatically, P3R2-COR-07). A quote whose terms price nothing is never paid without that limit (ErrUnpriced): its
// amount is the provider's word alone, so the UI asks the user, showing the amount (P3R1-ATT-03); one above the limit
// is ErrOverOwnLimit (named apart from the provider's order refusal over-limit). It returns the quote to pay by zap (OrderZap), or a *QuoteError; terms of another version than o
// names are refused first, with ErrTermsVersion (Terms.ForOrder).
func CheckQuote(r *nip01.Event, o *Order, t Terms, now, margin int64, paidBefore bool, maxMsat *big.Int) (Quote, error) {
	if err := t.ForOrder(o); err != nil {
		return Quote{}, err
	}
	if e, _ := oneValue(r, "e"); r.Kind != KindQuote || r.PubKey != o.Provider() || e != o.ID {
		return Quote{}, ErrNotForOrder
	}
	q, err := ParseQuote(r)
	if err != nil {
		return Quote{}, ErrQuoteInvalid
	}
	if paidBefore {
		return Quote{}, ErrPaidBefore
	}
	if now+margin >= q.Expiration {
		return Quote{}, ErrQuoteExpiring
	}
	ceiling, priced, err := CapMsat(t, o)
	if err != nil {
		return Quote{}, err
	}
	if priced && q.AmountMsat.Cmp(ceiling) > 0 {
		return Quote{}, ErrOverCap
	}
	limited := maxMsat != nil
	switch {
	case !priced && !limited:
		return Quote{}, ErrUnpriced
	case limited && q.AmountMsat.Cmp(maxMsat) > 0:
		return Quote{}, ErrOverOwnLimit
	}
	return q, nil
}
