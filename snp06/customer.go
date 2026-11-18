package snp06

import (
	"errors"
	"fmt"
	"math/big"
	"sync"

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
// note's result. Resend is set for a gap — the status's from is past the notes held (SNP-06 §Statuses): nothing of
// it was applied (no Notes, the Phase unchanged), and the order should be resent, whose answer lists every note.
type StatusResult struct {
	Phase  Phase
	Reason Reason
	Notes  []NoteResult
	Resend bool
}

// CustomerStore keeps a customer's orders: per order id its Phase and Reason, how many of its notes it holds by
// index, and the notes its Checker checked.
type CustomerStore interface {
	CheckerStore
	// Phase returns the order's phase and reason; ok is false for an order the store has not seen.
	Phase(orderID string) (phase Phase, reason Reason, ok bool, err error)
	SetPhase(orderID string, phase Phase, reason Reason) error
	// Held returns how many of the order's notes the customer holds by index (every index below it listed by an
	// applied status; 0 for an order the store has not seen).
	Held(orderID string) (uint64, error)
	SetHeld(orderID string, n uint64) error
}

// MemoryCustomerStore is an in-memory CustomerStore. It is safe for concurrent use.
type MemoryCustomerStore struct {
	MemoryCheckerStore
	mu     sync.Mutex
	phases map[string][2]string
	held   map[string]uint64
}

// Held implements CustomerStore.
func (m *MemoryCustomerStore) Held(orderID string) (uint64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.held[orderID], nil
}

// SetHeld implements CustomerStore.
func (m *MemoryCustomerStore) SetHeld(orderID string, n uint64) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.held == nil {
		m.held = map[string]uint64{}
	}
	m.held[orderID] = n
	return nil
}

// Phase implements CustomerStore.
func (m *MemoryCustomerStore) Phase(orderID string) (Phase, Reason, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	p, ok := m.phases[orderID]
	return Phase(p[0]), Reason(p[1]), ok, nil
}

// SetPhase implements CustomerStore.
func (m *MemoryCustomerStore) SetPhase(orderID string, phase Phase, reason Reason) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.phases == nil {
		m.phases = map[string][2]string{}
	}
	m.phases[orderID] = [2]string{string(phase), string(reason)}
	return nil
}

// Customer is the customer's view of one order it placed (SNP-06 §Paying, §Statuses, §Checking a delivery): it
// decides whether to pay a quote, records the payment, and applies statuses — from the order's provider only,
// never moving the order back, accumulating the notes by index and applying nothing of a status past them (a gap)
// — checking every note once with a Checker over the shared received store. It writes
// every change to its store, so a Customer over the same store resumes exactly. It is not safe for concurrent use.
type Customer struct {
	order   Order
	terms   Terms
	margin  int64
	limit   *big.Int // the customer's own most for one quote, in msat (SetLimit); nil: none
	phase   Phase
	reason  Reason
	held    uint64
	store   CustomerStore
	checker *Checker
}

// NewCustomer returns the view of order o (its ID set, as by ParseOrder or Rumor) under terms — those of the
// announcement version o names, else ErrTermsVersion (Terms.ForOrder) — paying only quotes not within margin seconds
// of their expiration. Delivered notes are recorded in r, shared across orders; the order's
// phase and checked notes in store (nil: a new MemoryCustomerStore), from which it resumes.
func NewCustomer(o *Order, terms Terms, r Received, margin int64, store CustomerStore) (*Customer, error) {
	if o.ID == "" || o.Provider() == "" {
		return nil, errors.New("snp06: an order with its id and a provider service")
	}
	if err := terms.ForOrder(o); err != nil {
		return nil, err
	}
	if store == nil {
		store = &MemoryCustomerStore{}
	}
	c, err := NewChecker(o, r, store)
	if err != nil {
		return nil, err
	}
	cu := &Customer{order: *o, terms: terms, margin: margin, phase: Placed, store: store, checker: c}
	ph, rs, ok, err := store.Phase(o.ID)
	if err != nil {
		return nil, fmt.Errorf("snp06: load the order's phase: %w", err)
	}
	if ok {
		cu.phase, cu.reason = ph, rs
	}
	if cu.held, err = store.Held(o.ID); err != nil {
		return nil, fmt.Errorf("snp06: load the notes held: %w", err)
	}
	return cu, nil
}

func (c *Customer) setPhase(p Phase, r Reason) error {
	if p == c.phase && r == c.reason {
		return nil
	}
	if err := c.store.SetPhase(c.order.ID, p, r); err != nil {
		return fmt.Errorf("snp06: save the order's phase: %w", err)
	}
	c.phase, c.reason = p, r
	return nil
}

// ErrNegativeLimit is a customer limit below 0: refused, never read as "no limit" (P3R3-COR-01).
var ErrNegativeLimit = errors.New("snp06: a negative auto-pay limit")

// SetLimit sets the most the customer pays for this order's quote, in msat, before it orders (CheckQuote's maxMsat):
// required to pay a provider whose terms price nothing, never above the announced cap otherwise. nil clears it (no
// limit set); 0 is a limit no quote meets — every quote is refused over-own-limit and nothing is paid automatically
// (SNP-06 §Paying, step 2; P3F3-3). A negative limit is ErrNegativeLimit, the limit unchanged.
func (c *Customer) SetLimit(maxMsat *big.Int) error {
	if maxMsat == nil {
		c.limit = nil
		return nil
	}
	if maxMsat.Sign() < 0 {
		return ErrNegativeLimit
	}
	c.limit = new(big.Int).Set(maxMsat)
	return nil
}

// Limit returns the customer's own limit in msat, nil when none is set.
func (c *Customer) Limit() *big.Int {
	if c.limit == nil {
		return nil
	}
	return new(big.Int).Set(c.limit)
}

// Phase returns where the order stands.
func (c *Customer) Phase() Phase { return c.phase }

// Reason returns the reason of a failed order.
func (c *Customer) Reason() Reason { return c.reason }

// Quote checks a quote rumor at now (CheckQuote): a nil error means pay it by zap (OrderZap), and the order is
// Quoted. Only
// one quote is ever paid per order: once one is accepted, every later quote, the same one resent included, gets
// ErrPaidBefore. A store error is returned as is (not a *QuoteError): do not pay.
func (c *Customer) Quote(r *nip01.Event, now int64) (Quote, error) {
	q, err := CheckQuote(r, &c.order, c.terms, now, c.margin, c.phase != Placed, c.limit)
	if err != nil {
		return q, err
	}
	if err := c.setPhase(Quoted, c.reason); err != nil {
		return Quote{}, err
	}
	return q, nil
}

// Paid records that the customer's wallet paid the zap for the accepted quote: the payment is not yet matched until a status arrives.
func (c *Customer) Paid() error {
	if c.phase == Quoted {
		return c.setPhase(Paying, c.reason)
	}
	return nil
}

// Status applies a status rumor (already unwrapped, its seal author checked). ok is false when it is dropped: not
// a valid status, not from the order's provider, or naming another order. A status whose From is past the notes
// held is a gap: res.Resend is set and nothing is applied — resend the order (SNP-06 §Statuses). Else its state is
// applied, its notes checked (one listed again keeps its first result) and the notes held grow to its End. err is
// a store's error.
func (c *Customer) Status(r *nip01.Event) (res StatusResult, ok bool, err error) {
	s, perr := ParseStatus(r)
	if perr != nil || r.PubKey != c.order.Provider() || s.Order != c.order.ID {
		return StatusResult{}, false, nil
	}
	if s.From > c.held {
		return StatusResult{Phase: c.phase, Reason: c.reason, Notes: []NoteResult{}, Resend: true}, true, nil
	}
	if c.phase.rank() < 3 && s.State.rank() >= c.phase.rank() {
		if err := c.setPhase(Phase(s.State), s.Reason); err != nil {
			return StatusResult{}, true, err
		}
	}
	res.Notes = make([]NoteResult, 0, len(s.Notes))
	for _, rec := range s.Records() {
		n, err := c.checker.Check(rec)
		var de *DeliveryError
		if err != nil && !errors.As(err, &de) && !errors.Is(err, ErrOrderFilled) {
			return res, true, err
		}
		res.Notes = append(res.Notes, NoteResult{Record: rec, Note: n, Err: err})
	}
	if end := s.End(); end > c.held {
		if err := c.store.SetHeld(c.order.ID, end); err != nil {
			return res, true, fmt.Errorf("snp06: save the notes held: %w", err)
		}
		c.held = end
	}
	res.Phase, res.Reason = c.phase, c.reason
	return res, true, nil
}

// Held returns how many of the order's notes the customer holds by index.
func (c *Customer) Held() uint64 { return c.held }

// Passed returns the notes counted toward the order, at most count, in the order they passed.
func (c *Customer) Passed() []snp01.Note { return c.checker.Passed() }
