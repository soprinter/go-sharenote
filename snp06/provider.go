package snp06

import (
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
	"sort"
	"sync"
	"time"

	"github.com/ohstr/nmilat/nip01"
	"github.com/soprinter/go-sharenote/v2/internal/evt"
	"github.com/soprinter/go-sharenote/v2/snp03"
	"github.com/soprinter/go-sharenote/v2/snp05"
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
	// QuoteTTL is how long a quote stays payable, in seconds, at least 1: its expiration is now + QuoteTTL.
	QuoteTTL int64
	// Store keeps the order book; nil is a new MemoryProviderStore. A provider over a store resumes where the last
	// one over it stopped.
	Store ProviderStore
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
	// QuoteIt: the order is taken and a payment is due; price it and answer with the quote.
	QuoteIt
	// Take: the order is taken and nothing is due; answer queued.
	Take
)

// Decision is Decide's result. Order is set for Refuse past check 1, QuoteIt and Take; Cap, in Unit, when the
// service prices the order's algorithm; QuoteExpiration, for QuoteIt, is the quote's expiration (now + QuoteTTL).
type Decision struct {
	Action          Action
	Reason          Reason
	Order           Order
	Cap             *big.Int
	Unit            string
	QuoteExpiration int64
}

// Decide decides what one received kind:1724 rumor does — SNP-06 §The order (checks 1–10), §Expiration and §Answers: held is
// whether the provider holds an order with the rumor's id, open how many orders it has quoted or queued and not
// ended. It is pure.
func Decide(cfg *Config, held bool, r *nip01.Event, now int64, open int) Decision {
	if r.Kind != KindOrder {
		return Decision{Action: Drop}
	}
	if held {
		return Decision{Action: Repeat}
	}
	if exp, err := Expiration(r); err != nil || exp <= now || evt.CheckCreatedAt(r) != nil {
		return Decision{Action: Drop} // §Expiration, and created_at past 2^53 − 1: before any check of §The order
	}
	o, err := ParseOrder(r)
	var re *RefusalError
	if errors.As(err, &re) {
		return Decision{Action: Refuse, Reason: re.Reason}
	}
	if err := o.Validate(cfg.PubKey, cfg.Services); errors.As(err, &re) {
		return Decision{Action: Refuse, Reason: re.Reason, Order: o}
	}
	a, _ := snp03.ParseAddress(o.Service) // Validate passed: a service of this provider
	terms := cfg.Services[a.D]
	if err := o.CheckHorizon(terms, now); errors.As(err, &re) {
		return Decision{Action: Refuse, Reason: re.Reason, Order: o}
	}
	if cfg.MaxOpen > 0 && open >= cfg.MaxOpen {
		return Decision{Action: Refuse, Reason: ReasonBusy, Order: o}
	}
	d := Decision{Action: QuoteIt, Order: o, QuoteExpiration: now + cfg.QuoteTTL}
	if c, unit, ok := terms.Cap(&o); ok {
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

// Rumor returns the message's rumor; a Quote's refuses an amount no zap can pay (Quote.Rumor, N2SF-2) — a Provider
// never sends one.
func (m Message) Rumor() (nip01.Event, error) {
	if m.Quote != nil {
		return m.Quote.Rumor()
	}
	return m.Status.Rumor(), nil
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
	State  State
	Reason Reason
	Quote  *Quote
	Paid   bool
	Notes  []string
	Ended  int64 // when it became done or failed (refused orders: when refused)
	// Arrival orders the entries as they arrived (1, 2, …): expiring quotes end in that order.
	Arrival int64
}

func (e *Entry) open() bool { return e.Taken && !e.State.Final() }

// PriceFunc prices a quote due for d.Order, in msat: positive, and at most the cap (d.Cap in d.Unit) when the service
// prices the order's algorithm in sat or msat. An error leaves the order unanswered and not held: the customer's
// resend tries again.
type PriceFunc func(d Decision) (*big.Int, error)

// ErrAsk is a price that is not positive, above the announced cap, or past snp05.MaxZapMsat (no zap can pay it, so
// the quote would not be valid, N2SF-2): no quote is sent and the order is not held (SNP-06 §Pricing: a provider
// MUST NOT ask more).
var ErrAsk = errors.New("snp06: the price is not positive, above the announced cap, or past the most one zap carries")

// ProviderStore keeps a provider's order book: every Entry it holds and every PaymentRecord (by payment hash).
// Save writes an entry (new or changed), Delete forgets one, Load returns all of them when a Provider starts;
// SavePayment, DeletePayment and LoadPayments do the same for the payment records, which outlive their orders
// (SNP-06 §Paying, step 6).
type ProviderStore interface {
	Load() ([]Entry, error)
	Save(e Entry) error
	Delete(id string) error
	LoadPayments() ([]PaymentRecord, error)
	SavePayment(r PaymentRecord) error
	DeletePayment(hash [32]byte) error
}

// MemoryProviderStore is an in-memory ProviderStore. It is safe for concurrent use.
type MemoryProviderStore struct {
	mu       sync.Mutex
	entries  map[string]Entry
	payments map[[32]byte]PaymentRecord
}

// LoadPayments implements ProviderStore.
func (m *MemoryProviderStore) LoadPayments() ([]PaymentRecord, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]PaymentRecord, 0, len(m.payments))
	for _, r := range m.payments {
		out = append(out, cloneRecord(r))
	}
	return out, nil
}

// SavePayment implements ProviderStore.
func (m *MemoryProviderStore) SavePayment(r PaymentRecord) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.payments == nil {
		m.payments = map[[32]byte]PaymentRecord{}
	}
	m.payments[r.PaymentHash] = cloneRecord(r)
	return nil
}

// DeletePayment implements ProviderStore.
func (m *MemoryProviderStore) DeletePayment(h [32]byte) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.payments, h)
	return nil
}

// Load implements ProviderStore.
func (m *MemoryProviderStore) Load() ([]Entry, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]Entry, 0, len(m.entries))
	for _, e := range m.entries {
		out = append(out, cloneEntry(e))
	}
	return out, nil
}

// Save implements ProviderStore.
func (m *MemoryProviderStore) Save(e Entry) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.entries == nil {
		m.entries = map[string]Entry{}
	}
	m.entries[e.ID] = cloneEntry(e)
	return nil
}

// Delete implements ProviderStore.
func (m *MemoryProviderStore) Delete(id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.entries, id)
	return nil
}

func cloneEntry(e Entry) Entry {
	e.Notes = append([]string(nil), e.Notes...)
	e.Order.Relays = append([]string(nil), e.Order.Relays...)
	if e.Quote != nil {
		q := *e.Quote
		e.Quote = &q
	}
	return e
}

// Provider is a provider's order book (SNP-06 §The order, §Paying, §Statuses): it applies received orders through
// Decide, issues quotes, matches payments by their settle time, lists the expired quotes whose payment to look up,
// records notes and answers resends with the latest message. It writes every change to its store before returning,
// so a Provider over the same store resumes exactly. Methods return the messages to send, each gift-wrapped to the
// order's customer, and the store's error. It is not safe for concurrent use.
type Provider struct {
	cfg      Config
	store    ProviderStore
	orders   map[string]*Entry
	payments map[[32]byte]*PaymentRecord
	byOrder  map[string]map[[32]byte]struct{} // payment hashes by the order their zap request named
	arrivals int64
}

// NewProvider returns an order book for cfg, loaded from cfg.Store.
func NewProvider(cfg Config) (*Provider, error) {
	if len(cfg.PubKey) != 64 || cfg.QuoteTTL < 1 || cfg.MaxOpen < 0 {
		return nil, fmt.Errorf("snp06: provider config: pubkey, quote TTL (at least 1) and max open")
	}
	p := &Provider{cfg: cfg, store: cfg.Store, orders: map[string]*Entry{}, payments: map[[32]byte]*PaymentRecord{},
		byOrder: map[string]map[[32]byte]struct{}{}}
	if p.store == nil {
		p.store = &MemoryProviderStore{}
	}
	entries, err := p.store.Load()
	if err != nil {
		return nil, fmt.Errorf("snp06: load the order book: %w", err)
	}
	for i := range entries {
		e := cloneEntry(entries[i])
		p.orders[e.ID] = &e
		p.arrivals = max(p.arrivals, e.Arrival)
	}
	records, err := p.store.LoadPayments()
	if err != nil {
		return nil, fmt.Errorf("snp06: load the payment records: %w", err)
	}
	for i := range records {
		r := cloneRecord(records[i])
		p.index(&r)
	}
	return p, nil
}

func (p *Provider) save(e *Entry) error {
	if err := p.store.Save(cloneEntry(*e)); err != nil {
		return fmt.Errorf("snp06: save order %s: %w", e.ID, err)
	}
	return nil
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
	sort.Slice(out, func(i, j int) bool { return out[i].Arrival < out[j].Arrival })
	return out
}

// quoted is an order quoted and not paid or ended.
func (e *Entry) quoted() bool { return e.Quote != nil && !e.Paid && e.State == "" }

// Expired returns the orders whose quote has expired unpaid at now, in arrival order. Nothing ends them: look up
// each one's payment (in the wallet and among the zap receipts naming the order), then call Payment with its settle time if one was found, else
// Unpaid (SNP-06 §Paying, step 4). Until then each stays quoted, counts as open and is answered with its quote.
func (p *Provider) Expired(now int64) []string {
	var out []string
	for _, e := range p.byArrival() {
		if e.quoted() && e.Quote.Expiration <= now {
			out = append(out, e.ID)
		}
	}
	return out
}

// Unpaid ends an order whose quote has expired unpaid at now — its lookup found no payment settled by the quote's
// expiration: failed, unpaid, which is final. Any other order changes nothing.
func (p *Provider) Unpaid(id string, now int64) ([]Message, error) {
	e, ok := p.orders[id]
	if !ok || !e.quoted() || e.Quote.Expiration > now {
		return nil, nil
	}
	return []Message{p.end(e, Failed, ReasonUnpaid, now)}, p.save(e)
}

// Receive applies a received kind:1724 rumor (already unwrapped, its seal author checked) at now. When a quote is
// due, price sets its amount; on its error, or a price ErrAsk refuses, nothing is sent and the order is not held.
func (p *Provider) Receive(r *nip01.Event, now int64, price PriceFunc) ([]Message, error) {
	id := evt.ID(r)
	e, held := p.orders[id]
	d := Decide(&p.cfg, held, r, now, p.openCount())
	exp, _ := Expiration(r)
	fresh := &Entry{ID: id, Customer: r.PubKey, Expiration: exp}
	switch d.Action {
	case Drop:
		return nil, nil
	case Repeat:
		return []Message{p.latest(e, now)}, nil
	case Refuse:
		m := p.end(fresh, Failed, d.Reason, now)
		return []Message{m}, p.add(fresh)
	case Take:
		fresh.Order, fresh.Taken, fresh.State = d.Order, true, Queued
		return []Message{p.status(fresh, now)}, p.add(fresh)
	case QuoteIt:
		amount, err := price(d)
		if err != nil {
			return nil, fmt.Errorf("snp06: price the quote: %w", err)
		}
		if amount == nil || amount.Sign() <= 0 || amount.Cmp(big.NewInt(snp05.MaxZapMsat)) > 0 {
			return nil, ErrAsk
		}
		if ceiling, ok := capMsat(d); ok && amount.Cmp(ceiling) > 0 {
			return nil, ErrAsk
		}
		fresh.Order, fresh.Taken = d.Order, true
		fresh.Quote = &Quote{Provider: p.cfg.PubKey, CreatedAt: uint64(now), Order: id, AmountMsat: new(big.Int).Set(amount),
			Expiration: d.QuoteExpiration}
		if _, err := fresh.Quote.Rumor(); err != nil { // checked above: never refused
			return nil, err
		}
		return []Message{p.latest(fresh, now)}, p.add(fresh)
	}
	return nil, fmt.Errorf("snp06: action %d", d.Action)
}

func (p *Provider) add(e *Entry) error {
	p.arrivals++
	e.Arrival = p.arrivals
	p.orders[e.ID] = e
	return p.save(e)
}

// paid queues, at now, the order a payment just took (Payment, after its record is saved). It is not exported: an
// order queued without its payment's record would hold that payment, matched later, as a second one (P3R3-MON-03).
func (p *Provider) paid(id string, now int64) ([]Message, error) {
	e := p.orders[id]
	e.Paid, e.State = true, Queued
	return []Message{p.status(e, now)}, p.save(e)
}

// Start marks a queued order as being mined.
func (p *Provider) Start(id string, now int64) ([]Message, error) {
	e, ok := p.orders[id]
	if !ok || e.State != Queued {
		return nil, nil
	}
	e.State = Mining
	return []Message{p.status(e, now)}, p.save(e)
}

// Mined adds one note mined for an order being mined: its status lists only that note, From its index; with count
// notes it is done, and the done status lists every note (SNP-06 §Statuses). Publish each note to the order's
// relays as kind:1723 too. A status not yet sent may be replaced by a later one in the same state with
// Status.Merge.
func (p *Provider) Mined(id string, record []byte, now int64) ([]Message, error) {
	e, ok := p.orders[id]
	if !ok || e.State != Mining {
		return nil, nil
	}
	e.Notes = append(e.Notes, hex.EncodeToString(record))
	var m Message
	if uint64(len(e.Notes)) >= e.Order.Count {
		m = p.end(e, Done, "", now)
	} else {
		m = p.status(e, now)
		m.Status.From = uint64(len(e.Notes) - 1)
		m.Status.Notes = m.Status.Notes[m.Status.From:]
	}
	return []Message{m}, p.save(e)
}

// Stop ends a taken order that is not ended: failed with reason (stopped by the operator, or unavailable).
func (p *Provider) Stop(id string, reason Reason, now int64) ([]Message, error) {
	e, ok := p.orders[id]
	if !ok || !e.Taken || e.State.Final() || (reason != ReasonStopped && reason != ReasonUnavailable) {
		return nil, nil
	}
	m := p.end(e, Failed, reason, now)
	return []Message{m}, p.save(e)
}

// Forget drops every order it may forget at now (SNP-06 §Expiration): a refused one at its expiration or
// RefusedKeep seconds after its refusal, whichever comes first; a taken one once its expiration has come and it
// ended at least Keep ago; never one with a payment held for it and not refunded. A resend of a forgotten order is a
// new order. The payment records of a forgotten order are kept HashKeep longer (SNP-06 §Paying, step 6); a record
// whose order is gone, with nothing held unrefunded, is dropped once its Until has come.
func (p *Provider) Forget(now int64) error {
	for _, e := range p.byArrival() {
		refused := !e.Taken && min(e.Expiration, e.Ended+RefusedKeep) <= now
		ended := e.Taken && e.Expiration <= now && e.State.Final() && e.Ended+keepSeconds <= now
		if !refused && !ended || p.heldFor(e.ID) {
			continue
		}
		for h := range p.byOrder[e.ID] {
			if r := p.payments[h]; r.Until < now+hashKeepSeconds {
				c := cloneRecord(*r)
				c.Until = now + hashKeepSeconds
				if err := p.savePayment(&c); err != nil {
					return err
				}
			}
		}
		if err := p.store.Delete(e.ID); err != nil {
			return fmt.Errorf("snp06: forget order %s: %w", e.ID, err)
		}
		delete(p.orders, e.ID)
	}
	for h, r := range p.payments {
		if _, ok := p.orders[r.Order]; ok || r.Held() || r.Until > now {
			continue
		}
		if err := p.store.DeletePayment(h); err != nil {
			return fmt.Errorf("snp06: forget payment %x: %w", h, err)
		}
		p.unindex(r)
	}
	return nil
}

// PubKey returns the provider key: the payee its quotes' zap requests name.
func (p *Provider) PubKey() string { return p.cfg.PubKey }

// Get returns the provider's record of an order.
func (p *Provider) Get(id string) (Entry, bool) {
	e, ok := p.orders[id]
	if !ok {
		return Entry{}, false
	}
	return cloneEntry(*e), true
}

// Open returns how many orders are quoted or queued and not ended.
func (p *Provider) Open() int { return p.openCount() }
