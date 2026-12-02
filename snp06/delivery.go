package snp06

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"sync"

	"github.com/soprinter/go-sharenote/v2/snp01"
)

// DeliveryError is a delivered note failing check Check (1–4) of SNP-06 §Checking a delivery.
type DeliveryError struct {
	Check  int
	Reason string
	Err    error
}

func (e *DeliveryError) Error() string {
	s := fmt.Sprintf("snp06: delivery check %d: %s", e.Check, e.Reason)
	if e.Err != nil {
		s += ": " + e.Err.Error()
	}
	return s
}

func (e *DeliveryError) Unwrap() error { return e.Err }

// Is matches by check number.
func (e *DeliveryError) Is(target error) bool {
	t, ok := target.(*DeliveryError)
	return ok && t.Check == e.Check
}

// The four delivery checks, as errors.Is targets.
var (
	ErrNotAttributed = &DeliveryError{Check: 1, Reason: "SNP-01 record checks do not give ATTRIBUTED"}
	ErrNotOrdered    = &DeliveryError{Check: 2, Reason: "algorithm, identity or binding differs from the order's"}
	ErrTooSmall      = &DeliveryError{Check: 3, Reason: "Z-bit smaller than the order's z"}
	ErrRedelivered   = &DeliveryError{Check: 4, Reason: "(algorithm, H) was received before"}
	// ErrOrderFilled is a note that passes every check after count notes already passed: it is not counted.
	ErrOrderFilled = errors.New("snp06: the order already has count passing notes")
)

// Received is the customer's store of note keys received from providers, per credited identity and across ordering
// keys and orders.
type Received interface {
	// Seen reports whether k was received before for identity.
	Seen(identity [32]byte, k snp01.Key) (bool, error)
	// Add records k as received for identity.
	Add(identity [32]byte, k snp01.Key) error
}

// MemoryReceived is an in-memory Received.
type MemoryReceived struct {
	mu   sync.Mutex
	keys map[[32]byte]map[snp01.Key]struct{}
}

// Seen implements Received.
func (m *MemoryReceived) Seen(id [32]byte, k snp01.Key) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	_, ok := m.keys[id][k]
	return ok, nil
}

// Add implements Received.
func (m *MemoryReceived) Add(id [32]byte, k snp01.Key) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.keys == nil {
		m.keys = make(map[[32]byte]map[snp01.Key]struct{})
	}
	if m.keys[id] == nil {
		m.keys[id] = make(map[snp01.Key]struct{})
	}
	m.keys[id][k] = struct{}{}
	return nil
}

// CheckedNote is one delivered note a Checker has checked, as its store keeps it: the record and its result —
// Check 0 when it counted, 1–4 for the delivery check it failed, or Filled for a passing note past count.
type CheckedNote struct {
	Record []byte
	Check  int
	Filled bool
}

// CheckerStore keeps, per order id, the notes a Checker has checked, in the order it checked them.
type CheckerStore interface {
	Checked(orderID string) ([]CheckedNote, error)
	AddChecked(orderID string, n CheckedNote) error
}

// MemoryCheckerStore is an in-memory CheckerStore. It is safe for concurrent use.
type MemoryCheckerStore struct {
	mu    sync.Mutex
	notes map[string][]CheckedNote
}

// Checked implements CheckerStore.
func (m *MemoryCheckerStore) Checked(orderID string) ([]CheckedNote, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]CheckedNote(nil), m.notes[orderID]...), nil
}

// AddChecked implements CheckerStore.
func (m *MemoryCheckerStore) AddChecked(orderID string, n CheckedNote) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.notes == nil {
		m.notes = map[string][]CheckedNote{}
	}
	n.Record = append([]byte(nil), n.Record...)
	m.notes[orderID] = append(m.notes[orderID], n)
	return nil
}

// Checker checks the notes one order delivers, across every status of it, and records each result in its store:
// a Checker over the same store and received keys resumes exactly. It is safe for concurrent use.
type Checker struct {
	mu       sync.Mutex
	order    string
	alg      string
	identity [32]byte
	binding  []byte
	z        snp01.ZBit
	count    uint64
	received Received
	store    CheckerStore
	passed   []snp01.Note
	seen     map[[32]byte]error // by SHA-256 of the record: a note listed again is the same note, checked once
}

// NewChecker returns the checker of order o (its ID set), recording received keys in r and its results in store
// (nil: a new MemoryCheckerStore); it resumes from the results store holds for o.
func NewChecker(o *Order, r Received, store CheckerStore) (*Checker, error) {
	z, err := o.ZBit()
	if err != nil {
		return nil, err
	}
	id, ok := o.IdentityKey()
	if !ok {
		return nil, fmt.Errorf("snp06: order identity invalid")
	}
	b, ok := o.BindingBytes()
	if !ok {
		return nil, fmt.Errorf("snp06: order binding invalid")
	}
	if store == nil {
		store = &MemoryCheckerStore{}
	}
	c := &Checker{order: o.ID, alg: o.G, identity: id, binding: b, z: z, count: o.Count, received: r, store: store,
		seen: make(map[[32]byte]error)}
	done, err := store.Checked(o.ID)
	if err != nil {
		return nil, fmt.Errorf("snp06: load the checked notes: %w", err)
	}
	for _, n := range done {
		h := sha256.Sum256(n.Record)
		switch {
		case n.Filled:
			c.seen[h] = ErrOrderFilled
		case n.Check >= 1 && n.Check <= 4:
			c.seen[h] = []error{ErrNotAttributed, ErrNotOrdered, ErrTooSmall, ErrRedelivered}[n.Check-1]
		default:
			note, err := snp01.Verify(append([]byte(nil), n.Record...))
			if err != nil {
				return nil, fmt.Errorf("snp06: a counted note does not verify: %w", err)
			}
			c.seen[h] = nil
			c.passed = append(c.passed, note)
		}
	}
	return c, nil
}

// Check runs the delivery checks on one delivered record, in order: (1) SNP-01 record checks give ATTRIBUTED, (2)
// algorithm, identity and binding equal the order's, (3) its Z-bit is at least the order's z, by target, (4) its
// (algorithm, H) was never received before. A record seen before by this checker returns its first result and is
// not counted again; a passing note after count passing ones returns ErrOrderFilled. Every ATTRIBUTED note's key is
// recorded as received under its record's identity. An error of the stores is returned as is, and the note is not
// recorded as checked.
func (c *Checker) Check(raw []byte) (snp01.Note, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	h := sha256.Sum256(raw)
	if err, ok := c.seen[h]; ok {
		if err == nil {
			for _, n := range c.passed {
				if string(n.Raw) == string(raw) {
					return n, nil
				}
			}
		}
		return snp01.Note{}, err
	}
	n, err := c.check(append([]byte(nil), raw...)) // the note keeps its own copy of the bytes
	cn := CheckedNote{Record: append([]byte(nil), raw...)}
	var de *DeliveryError
	switch {
	case err == nil:
	case errors.Is(err, ErrOrderFilled):
		cn.Filled = true
	case errors.As(err, &de):
		cn.Check = de.Check
	default:
		return snp01.Note{}, err // a store error: nothing recorded
	}
	if serr := c.store.AddChecked(c.order, cn); serr != nil {
		return snp01.Note{}, fmt.Errorf("snp06: record a checked note: %w", serr)
	}
	c.seen[h] = err
	if err != nil {
		return snp01.Note{}, err
	}
	c.passed = append(c.passed, n)
	return n, nil
}

func (c *Checker) check(raw []byte) (snp01.Note, error) {
	n, err := snp01.Verify(raw)
	if err != nil {
		return n, &DeliveryError{Check: 1, Reason: ErrNotAttributed.Reason, Err: err}
	}
	k := n.Key()
	seen, err := c.received.Seen(n.Identity, k)
	if err != nil {
		return n, err
	}
	if !seen {
		if err := c.received.Add(n.Identity, k); err != nil {
			return n, err
		}
	}
	switch {
	case n.Algorithm != c.alg || n.Identity != c.identity || string(n.Binding) != string(c.binding):
		return n, ErrNotOrdered
	case !n.ZBit.AtLeast(c.z):
		return n, ErrTooSmall
	case seen:
		return n, ErrRedelivered
	case uint64(len(c.passed)) >= c.count:
		return n, ErrOrderFilled
	}
	return n, nil
}

// Passed returns the counted notes, at most count, in the order they passed.
func (c *Checker) Passed() []snp01.Note {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]snp01.Note(nil), c.passed...)
}

// Done reports whether count notes passed.
func (c *Checker) Done() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return uint64(len(c.passed)) >= c.count
}
