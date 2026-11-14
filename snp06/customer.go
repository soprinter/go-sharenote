package snp06

import (
	"errors"

	"github.com/ohstr/nmilat/nip01"
	"github.com/soprinter/go-sharenote/v3/snp01"
)

// Phase is where one order stands for its customer: before any status (placed, quoted — a quote it decided to
// pay —, paid — payment not yet matched), then the provider's State.
type Phase string

// The phases before the first status; after it, a Phase is a State.
const (
	Placed Phase = "placed"
	Quoted Phase = "quoted"
	Paying Phase = "paid"
)

func (p Phase) rank() int { return State(p).rank() }

// NoteResult is one listed note's outcome: nil when counted, a *DeliveryError for a failed check, ErrOrderFilled
// for a passing note past count. A note listed again keeps its first result.
type NoteResult struct {
	Record []byte
	Note   snp01.Note
	Err    error
}

// StatusResult is what a status did to an order: its Phase after it, the reason when failed, and each listed
// note's result.
type StatusResult struct {
	Phase  Phase
	Reason Reason
	Notes  []NoteResult
}

// Customer is the customer's view of one order it placed (SNP-06 §Paying, §Statuses, §Checking a delivery): it
// decides whether to pay a quote, records the payment, and applies statuses — from the order's provider only,
// never moving the order back — checking every note once with a Checker over the shared received store. It is not
// safe for concurrent use.
type Customer struct {
	order   Order
	terms   Terms
	network string
	margin  int64
	phase   Phase
	reason  Reason
	checker *Checker
}

// NewCustomer returns the view of order o (its ID set, as by ParseOrder or Rumor) under terms — those of the
// announcement version o names — paying on network (a BOLT11 prefix: lnbc, lntb, lntbs, lnbcrt) only quotes not
// within margin seconds of their expiration. Delivered notes are recorded in r, shared across orders.
func NewCustomer(o *Order, terms Terms, r Received, network string, margin int64) (*Customer, error) {
	if o.ID == "" || o.Provider() == "" {
		return nil, errors.New("snp06: an order with its id and a provider service")
	}
	c, err := NewChecker(o, r)
	if err != nil {
		return nil, err
	}
	return &Customer{order: *o, terms: terms, network: network, margin: margin, phase: Placed, checker: c}, nil
}

// Phase returns where the order stands.
func (c *Customer) Phase() Phase { return c.phase }

// Reason returns the reason of a failed order.
func (c *Customer) Reason() Reason { return c.reason }

// Quote checks a quote rumor at now (CheckQuote): a nil error means pay its invoice, and the order is Quoted. Only
// one quote is ever paid per order: once one is accepted, every later quote, the same one resent included, gets
// ErrPaidBefore.
func (c *Customer) Quote(r *nip01.Event, now int64) (Quote, error) {
	q, err := CheckQuote(r, &c.order, c.terms, now, c.margin, c.network, c.phase != Placed)
	if err == nil {
		c.phase = Quoted
	}
	return q, err
}

// Paid records that the wallet paid the accepted quote: the payment is not yet matched until a status arrives.
func (c *Customer) Paid() {
	if c.phase == Quoted {
		c.phase = Paying
	}
}

// Status applies a status rumor (already unwrapped, its seal author checked). ok is false when it is dropped: not
// a valid status, not from the order's provider, or naming another order.
func (c *Customer) Status(r *nip01.Event) (res StatusResult, ok bool) {
	s, err := ParseStatus(r)
	if err != nil || r.PubKey != c.order.Provider() || s.Order != c.order.ID {
		return StatusResult{}, false
	}
	if c.phase.rank() < 3 && s.State.rank() >= c.phase.rank() {
		c.phase, c.reason = Phase(s.State), s.Reason
	}
	res.Notes = make([]NoteResult, 0, len(s.Notes))
	for _, rec := range s.Records() {
		n, err := c.checker.Check(rec)
		res.Notes = append(res.Notes, NoteResult{Record: rec, Note: n, Err: err})
	}
	res.Phase, res.Reason = c.phase, c.reason
	return res, true
}

// Passed returns the notes counted toward the order, at most count, in the order they passed.
func (c *Customer) Passed() []snp01.Note { return c.checker.Passed() }
