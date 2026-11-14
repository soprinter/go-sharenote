package snp06

import (
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
	"sort"
	"time"

	"github.com/ohstr/nmilat/nip01"
	"github.com/soprinter/go-sharenote/v3/internal/evt"
	"github.com/soprinter/go-sharenote/v3/snp03"
)

// Keep is how long a provider keeps a quoted or queued order after it is done or failed, at least.
const Keep = 30 * 24 * time.Hour

const keepSeconds = int64(Keep / time.Second)

// Config is a provider's settings.
type Config struct {
	// PubKey is the provider key: the author of its announcements, whose kind:10050 inbox receives orders.
	PubKey string
	// Services are the terms of its live provider announcements, by d.
	Services map[string]Terms
	// MaxOpen bounds the orders quoted or queued and not ended (0: no bound); one more is refused busy.
	MaxOpen int
	// QuoteTTL is how long a quote stays payable, in seconds: its expiration is now + QuoteTTL (at most the
	// invoice's own expiry).
	QuoteTTL int64
}

// Action is what Decide decided for one received order rumor.
type Action int

// The actions.
const (
	// Drop: no answer (another kind, no valid expiration, or received expired and not held).
	Drop Action = iota
	// Repeat: the order is held; answer with its latest message.
	Repeat
	// Refuse: answer a failed status with Decision.Reason.
	Refuse
	// QuoteIt: the order is taken and a payment is due; issue an invoice and answer with the quote.
	QuoteIt
	// Take: the order is taken and nothing is due; answer queued.
	Take
)

// Decision is Decide's result. Order is set for Refuse past check 1, QuoteIt and Take; Cap, in Unit, when the
// service prices the order's algorithm.
type Decision struct {
	Action Action
	Reason Reason
	Order  Order
	Cap    *big.Int
	Unit   string
}

// Decide decides what one received kind:1724 rumor does — SNP-06 §The order, §Expiration and §Answers: held is
// whether the provider holds an order with the rumor's id, open how many orders it has quoted or queued and not
// ended. It is pure.
func Decide(cfg *Config, held bool, r *nip01.Event, now int64, open int) Decision {
	if r.Kind != KindOrder {
		return Decision{Action: Drop}
	}
	if held {
		return Decision{Action: Repeat}
	}
	if exp, err := Expiration(r); err != nil || exp <= now {
		return Decision{Action: Drop} // §Expiration: before any check of §The order
	}
	o, err := ParseOrder(r)
	var re *RefusalError
	if errors.As(err, &re) {
		return Decision{Action: Refuse, Reason: re.Reason}
	}
	if err := o.Validate(cfg.PubKey, cfg.Services); errors.As(err, &re) {
		return Decision{Action: Refuse, Reason: re.Reason, Order: o}
	}
	if cfg.MaxOpen > 0 && open >= cfg.MaxOpen {
		return Decision{Action: Refuse, Reason: ReasonBusy, Order: o}
	}
	d := Decision{Action: QuoteIt, Order: o}
	a, _ := snp03.ParseAddress(o.Service) // Validate passed: a service of this provider
	if c, unit, ok := cfg.Services[a.D].Cap(&o); ok {
		d.Cap, d.Unit = c, unit
		if c.Sign() == 0 {
			d.Action = Take
		}
	}
	return d
}

// Message is one rumor a provider sends a customer: exactly one of Quote and Status.
type Message struct {
	Quote  *Quote
	Status *Status
}

// Rumor returns the message's rumor.
func (m Message) Rumor() nip01.Event {
	if m.Quote != nil {
		return m.Quote.Rumor()
	}
	return m.Status.Rumor()
}

// Entry is the provider's record of one order.
type Entry struct {
	ID         string
	Customer   string
	Expiration int64
	// Order is the order taken (zero for a refused one).
	Order Order
	// Taken is false for a refused order.
	Taken bool
	// State is "" while quoted and unpaid.
	State   State
	Reason  Reason
	Quote   *Quote
	Paid    bool
	Notes   []string
	Ended   int64 // when it became done or failed
	arrival int
}

func (e *Entry) open() bool { return e.Taken && !e.State.Final() }

// InvoiceFunc issues the invoice of a quote due for d.Order (d.Cap in d.Unit when the service prices it). An error
// leaves the order unanswered and not held: the customer's resend tries again.
type InvoiceFunc func(d Decision) (string, error)

// Provider is a provider's order book (SNP-06 §The order, §Paying, §Statuses): it applies received orders through
// Decide, issues quotes, matches payments, records notes and answers resends with the latest message. Methods
// return the messages to send, each gift-wrapped to the order's customer. It is not safe for concurrent use.
type Provider struct {
	cfg      Config
	orders   map[string]*Entry
	arrivals int
}

// NewProvider returns an order book for cfg.
func NewProvider(cfg Config) (*Provider, error) {
	if len(cfg.PubKey) != 64 || cfg.QuoteTTL < 0 || cfg.MaxOpen < 0 {
		return nil, fmt.Errorf("snp06: provider config: pubkey, quote TTL and max open")
	}
	return &Provider{cfg: cfg, orders: map[string]*Entry{}}, nil
}

func (p *Provider) openCount() int {
	n := 0
	for _, e := range p.orders {
		if e.open() {
			n++
		}
	}
	return n
}

func (p *Provider) status(e *Entry, now int64) Message {
	return Message{Status: &Status{Provider: p.cfg.PubKey, CreatedAt: uint64(now), Order: e.ID, State: e.State,
		Reason: e.Reason, Notes: append([]string{}, e.Notes...)}}
}

// latest is the order's latest message: its quote while unpaid, else its status.
func (p *Provider) latest(e *Entry, now int64) Message {
	if e.Quote != nil && !e.Paid && e.State == "" {
		q := *e.Quote
		return Message{Quote: &q}
	}
	return p.status(e, now)
}

func (p *Provider) end(e *Entry, state State, reason Reason, now int64) Message {
	e.State, e.Reason, e.Ended = state, reason, now
	return p.status(e, now)
}

func (p *Provider) byArrival() []*Entry {
	out := make([]*Entry, 0, len(p.orders))
	for _, e := range p.orders {
		out = append(out, e)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].arrival < out[j].arrival })
	return out
}

// Expire ends, at now, every order whose quote expired unpaid: failed, unpaid. Every other method runs it first.
func (p *Provider) Expire(now int64) []Message {
	var out []Message
	for _, e := range p.byArrival() {
		if e.Quote != nil && !e.Paid && e.State == "" && e.Quote.Expiration <= now {
			out = append(out, p.end(e, Failed, ReasonUnpaid, now))
		}
	}
	return out
}

// Receive applies a received kind:1724 rumor (already unwrapped, its seal author checked) at now. When a quote is
// due, issue makes its invoice; its error is returned with the messages so far, and the order is not held.
func (p *Provider) Receive(r *nip01.Event, now int64, issue InvoiceFunc) ([]Message, error) {
	out := p.Expire(now)
	id := evt.ID(r)
	e, held := p.orders[id]
	d := Decide(&p.cfg, held, r, now, p.openCount())
	exp, _ := Expiration(r)
	fresh := &Entry{ID: id, Customer: r.PubKey, Expiration: exp}
	switch d.Action {
	case Drop:
		return out, nil
	case Repeat:
		return append(out, p.latest(e, now)), nil
	case Refuse:
		p.add(fresh)
		return append(out, p.end(fresh, Failed, d.Reason, now)), nil
	case Take:
		fresh.Order, fresh.Taken, fresh.State = d.Order, true, Queued
		p.add(fresh)
		return append(out, p.status(fresh, now)), nil
	case QuoteIt:
		inv, err := issue(d)
		if err != nil {
			return out, fmt.Errorf("snp06: issue an invoice: %w", err)
		}
		fresh.Order, fresh.Taken = d.Order, true
		fresh.Quote = &Quote{Provider: p.cfg.PubKey, CreatedAt: uint64(now), Order: id, Invoice: inv, Expiration: now + p.cfg.QuoteTTL}
		fresh.Quote.Rumor()
		p.add(fresh)
		return append(out, p.latest(fresh, now)), nil
	}
	return out, fmt.Errorf("snp06: action %d", d.Action)
}

func (p *Provider) add(e *Entry) {
	p.arrivals++
	e.arrival = p.arrivals
	p.orders[e.ID] = e
}

// Paid records a payment matched to the order's invoice (by its payment hash): the order is queued. A payment for
// an order not quoted, already paid or ended changes nothing.
func (p *Provider) Paid(id string, now int64) []Message {
	out := p.Expire(now)
	e, ok := p.orders[id]
	if !ok || e.Quote == nil || e.Paid || e.State != "" {
		return out
	}
	e.Paid, e.State = true, Queued
	return append(out, p.status(e, now))
}

// Start marks a queued order as being mined.
func (p *Provider) Start(id string, now int64) []Message {
	out := p.Expire(now)
	e, ok := p.orders[id]
	if !ok || e.State != Queued {
		return out
	}
	e.State = Mining
	return append(out, p.status(e, now))
}

// Mined adds one note mined for an order being mined; with count notes it is done. Publish each note to the
// order's relays as kind:1723 too.
func (p *Provider) Mined(id string, record []byte, now int64) []Message {
	out := p.Expire(now)
	e, ok := p.orders[id]
	if !ok || e.State != Mining {
		return out
	}
	e.Notes = append(e.Notes, hex.EncodeToString(record))
	if uint64(len(e.Notes)) >= e.Order.Count {
		return append(out, p.end(e, Done, "", now))
	}
	return append(out, p.status(e, now))
}

// Stop ends a taken order that is not ended: failed with reason (stopped by the operator, or unavailable).
func (p *Provider) Stop(id string, reason Reason, now int64) []Message {
	out := p.Expire(now)
	e, ok := p.orders[id]
	if !ok || !e.Taken || e.State.Final() || (reason != ReasonStopped && reason != ReasonUnavailable) {
		return out
	}
	return append(out, p.end(e, Failed, reason, now))
}

// Forget drops every order whose expiration has come (at or before now), unless it was taken and is not ended, or
// ended less than Keep ago.
func (p *Provider) Forget(now int64) {
	for id, e := range p.orders {
		if e.Expiration <= now && (!e.Taken || e.State.Final() && e.Ended+keepSeconds <= now) {
			delete(p.orders, id)
		}
	}
}

// Get returns the provider's record of an order.
func (p *Provider) Get(id string) (Entry, bool) {
	e, ok := p.orders[id]
	if !ok {
		return Entry{}, false
	}
	return *e, true
}

// Open returns how many orders are quoted or queued and not ended.
func (p *Provider) Open() int { return p.openCount() }
