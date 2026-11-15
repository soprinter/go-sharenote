package snp06

import (
	"errors"
	"math/big"
	"strconv"

	"github.com/ohstr/nmilat/nip01"
	"github.com/soprinter/go-sharenote/v3/internal/evt"
	"github.com/soprinter/go-sharenote/v3/snp05"
)

// Quote is a kind:1725 rumor: the provider's one quote for an order, a BOLT11 invoice and the quote's expiration.
type Quote struct {
	ID         string // the rumor id, set by ParseQuote and Rumor
	Provider   string
	CreatedAt  uint64
	Order      string // the order's id (e)
	Invoice    string
	Expiration int64
}

// Rumor returns the quote's kind:1725 rumor, its ID computed (and set on q).
func (q *Quote) Rumor() nip01.Event {
	r := nip01.Event{PubKey: q.Provider, CreatedAt: q.CreatedAt, Kind: KindQuote, Content: "", Tags: [][]string{
		{"e", q.Order}, {"invoice", q.Invoice}, {"expiration", strconv.FormatInt(q.Expiration, 10)}}}
	r.ID = evt.ID(&r)
	q.ID = r.ID
	return r
}

// ErrQuote is wrapped by every ParseQuote failure.
var ErrQuote = errors.New("snp06: not a valid quote")

// ParseQuote reads a kind:1725 rumor: exactly one e (64 lowercase hex), one non-empty invoice and one valid
// expiration.
func ParseQuote(r *nip01.Event) (Quote, error) {
	if r.Kind != KindQuote {
		return Quote{}, ErrKind
	}
	e, okE := oneValue(r, "e")
	inv, okI := oneValue(r, "invoice")
	exp, err := Expiration(r)
	if !okE || !evt.IsHex64(e) || !okI || inv == "" || err != nil {
		return Quote{}, ErrQuote
	}
	return Quote{ID: evt.ID(r), Provider: r.PubKey, CreatedAt: r.CreatedAt, Order: e, Invoice: inv, Expiration: exp}, nil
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
	ErrNotForOrder   = &QuoteError{Reason: "not-for-order"} // another author, or naming another order: dropped
	ErrQuoteInvalid  = &QuoteError{Reason: "invalid"}       // not a valid quote rumor
	ErrPaidBefore    = &QuoteError{Reason: "paid-before"}   // a quote was paid for this order, or it is taken
	ErrQuoteExpiring = &QuoteError{Reason: "expiring"}      // within the margin of, or past, its expiration
	ErrInvoice       = &QuoteError{Reason: "invoice"}       // no amount, another network, malformed, or expiring after the quote
	ErrQuoteUnit     = &QuoteError{Reason: "unit"}          // priced in a unit other than sat or msat
	ErrOverCap       = &QuoteError{Reason: "over-cap"}      // more than the announced cap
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
// of its expiration or past it; an invoice with an amount on network (a BOLT11 prefix: lnbc, lntb, lntbs, lnbcrt),
// in BOLT11 form and expiring no later than the quote (InvoiceWithin);
// and, when terms — those of the announcement version o names — price o's algorithm, a price in sat or msat and an
// amount of at most the cap. The amount is read from the invoice's human-readable part (snp05.InvoiceMsat). It
// returns the quote to pay, or a *QuoteError; terms of another version than o names are refused first, with
// ErrTermsVersion (Terms.ForOrder).
func CheckQuote(r *nip01.Event, o *Order, t Terms, now, margin int64, network string, paidBefore bool) (Quote, error) {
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
	msat, ok := snp05.InvoiceMsat(q.Invoice, network)
	if !ok || msat == nil || !InvoiceWithin(q.Invoice, q.Expiration) {
		return Quote{}, ErrInvoice
	}
	ceiling, priced, err := CapMsat(t, o)
	if err != nil {
		return Quote{}, err
	}
	if priced && msat.Cmp(ceiling) > 0 {
		return Quote{}, ErrOverCap
	}
	return q, nil
}
