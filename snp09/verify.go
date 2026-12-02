package snp09

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"slices"
	"sync"
	"time"

	"github.com/soprinter/go-sharenote/v2/internal/evt"
	"github.com/soprinter/go-sharenote/v2/snp01"
)

// Refusal reasons: the Sharenote-Error values.
const (
	ReasonCount     = "count"
	ReasonSize      = "size"
	ReasonProof     = "proof"
	ReasonBinding   = "binding"
	ReasonAlgorithm = "algorithm"
	ReasonDuplicate = "duplicate"
	ReasonSpent     = "spent"
	ReasonAmount    = "amount"
	ReasonCaller    = "caller"
	ReasonSession   = "session"
)

// Refusal is a refused payment: a 402 with Sharenote-Price and Sharenote-Error: Reason. Check is the service check
// (1–10) that answered; 0 for the session refusal.
type Refusal struct {
	Reason string
	Check  int
	Err    error
}

func (r *Refusal) Error() string {
	s := fmt.Sprintf("snp09: payment refused at check %d: %s", r.Check, r.Reason)
	if r.Err != nil {
		s += ": " + r.Err.Error()
	}
	return s
}

func (r *Refusal) Unwrap() error { return r.Err }

// Is matches refusals by reason: errors.Is(err, &Refusal{Reason: ReasonSpent}).
func (r *Refusal) Is(target error) bool {
	t, ok := target.(*Refusal)
	return ok && t.Reason == r.Reason
}

func refuse(reason string, check int, err error) *Refusal {
	return &Refusal{Reason: reason, Check: check, Err: err}
}

// SpentEntry is one spent note: the SHA-256 of its record bytes and the epoch its binding names.
type SpentEntry struct {
	Key   [32]byte
	Epoch uint32
}

// SpentSet is the service's record of spent notes, keyed by SHA-256 of the record bytes. All acceptors at one origin
// share one. Implementations must make AddAll atomic.
type SpentSet interface {
	// ContainsAny reports whether any key is spent.
	ContainsAny(ctx context.Context, keys [][32]byte) (bool, error)
	// AddAll records every entry as spent, atomically: when any key is already spent it adds none and returns false.
	AddAll(ctx context.Context, entries []SpentEntry) (bool, error)
	// Drop forgets the entries whose epoch is at most through. A service calls it once every acceptor at its origin
	// reaches epoch through + 2 (SNP-09 §Epochs): those notes are refused at check 4 from then on.
	Drop(ctx context.Context, through uint32) error
}

// MemorySpentSet is an in-memory SpentSet for one acceptor. It is safe for concurrent use.
type MemorySpentSet struct {
	mu sync.Mutex
	m  map[[32]byte]uint32
}

// ContainsAny implements SpentSet.
func (s *MemorySpentSet) ContainsAny(_ context.Context, keys [][32]byte) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, k := range keys {
		if _, ok := s.m[k]; ok {
			return true, nil
		}
	}
	return false, nil
}

// AddAll implements SpentSet.
func (s *MemorySpentSet) AddAll(_ context.Context, entries []SpentEntry) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.m == nil {
		s.m = map[[32]byte]uint32{}
	}
	seen := make(map[[32]byte]bool, len(entries))
	for _, e := range entries {
		if _, ok := s.m[e.Key]; ok || seen[e.Key] {
			return false, nil
		}
		seen[e.Key] = true
	}
	for _, e := range entries {
		s.m[e.Key] = e.Epoch
	}
	return true, nil
}

// Drop implements SpentSet.
func (s *MemorySpentSet) Drop(_ context.Context, through uint32) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for k, e := range s.m {
		if e <= through {
			delete(s.m, k)
		}
	}
	return nil
}

// Len returns how many notes are recorded as spent.
func (s *MemorySpentSet) Len() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.m)
}

// Window is the epoch a service accepts payments in: notes bound to Epoch or Epoch−1, and none at all while it
// recovers from lost spent entries (Accepting false).
type Window struct {
	Epoch     uint32
	Until     uint64
	Accepting bool
}

// Call is one charged request as the service sees it.
type Call struct {
	Notes  []string // the Sharenote header's elements (ParsePayment)
	Auth   string   // the Sharenote-Auth value; used when keyed
	Target string   // the request target as sent
	Method string
	Body   []byte // nil without a body
}

// Payment is an accepted payment: its notes, all recorded as spent.
type Payment struct {
	Algorithm string
	Notes     []snp01.Note
	Weight    *big.Int
}

// Verifier runs the SNP-09 service checks for one origin.
type Verifier struct {
	Origin string // the configured public origin, never the Host header
	Spent  SpentSet
}

// StatusNoPrice is the HTTP status of a service with no price: 503 Service Unavailable, without Sharenote-Price.
const StatusNoPrice = http.StatusServiceUnavailable

// ErrNoPrice is a service with no price — no epoch left to advertise (Epochs.Window or Epochs.Recover returned
// ErrEpochRange): it accepts no payment and answers each charged call that no session covers StatusNoPrice, without
// Sharenote-Price; over MCP, NewMCPNoPrice (SNP-09 §Epochs). ParseMCPError returns it for that answer.
var ErrNoPrice = errors.New("snp09: no epoch left to advertise: no price, answer 503 without Sharenote-Price")

// ErrUnpaid is a call without Sharenote notes: it is unpaid, not refused, and gets a 402 with the price and no
// Sharenote-Error (SNP-09 §Service checks).
var ErrUnpaid = errors.New("snp09: no Sharenote notes: unpaid, answer 402 with the price and no Sharenote-Error")

// Pay returns ErrNoPrice for a nil offer: the service has no price, so the call is answered StatusNoPrice, paid or
// not, and nothing is spent. It returns ErrUnpaid for a call without notes. Otherwise it runs service checks 1–10 in order, stopping at the
// first failure, and on success records every note as spent atomically. Checks 1–9 hash no work and record
// nothing; when check 10 fails, the notes whose work already passed are recorded. A note taken by a concurrent call fails the whole payment with `spent`.
func (v *Verifier) Pay(ctx context.Context, o *Offer, w Window, c *Call, now time.Time) (*Payment, error) {
	if o == nil {
		return nil, ErrNoPrice
	}
	if len(c.Notes) == 0 {
		return nil, ErrUnpaid
	}
	// 1. count
	if uint64(len(c.Notes)) > o.Max {
		return nil, refuse(ReasonCount, 1, nil)
	}
	// 2. size, in hex characters
	for _, h := range c.Notes {
		if uint64(len(h)) > 2*o.Size {
			return nil, refuse(ReasonSize, 2, nil)
		}
	}
	// 3. lowercase hex, record checks 1–4
	raws := make([][]byte, len(c.Notes))
	recs := make([]snp01.Record, len(c.Notes))
	for i, h := range c.Notes {
		if !evt.IsLowerHex(h) {
			return nil, refuse(ReasonProof, 3, nil)
		}
		raws[i], _ = hex.DecodeString(h)
		r, err := snp01.ParseRecord(raws[i])
		if err != nil {
			return nil, refuse(ReasonProof, 3, err)
		}
		recs[i] = r
	}
	// 4. binding: SHA-256(origin) and the current or previous epoch
	cur, prev := Binding(v.Origin, w.Epoch), Binding(v.Origin, w.Epoch-1)
	for _, r := range recs {
		b := string(r.Binding)
		if !w.Accepting || b != string(cur[:]) && (w.Epoch == 0 || b != string(prev[:])) {
			return nil, refuse(ReasonBinding, 4, nil)
		}
	}
	// 5. one algorithm, priced
	var price Price
	for i, r := range recs {
		if i > 0 && r.Algorithm != recs[0].Algorithm {
			return nil, refuse(ReasonAlgorithm, 5, nil)
		}
	}
	price, ok := o.Price(recs[0].Algorithm)
	if !ok {
		return nil, refuse(ReasonAlgorithm, 5, nil)
	}
	// 6. no record twice
	entries := make([]SpentEntry, len(raws))
	keys := make([][32]byte, len(raws))
	seen := make(map[[32]byte]bool, len(raws))
	for i, r := range raws {
		keys[i] = sha256.Sum256(r)
		entries[i] = SpentEntry{Key: keys[i], Epoch: binary.BigEndian.Uint32(recs[i].Binding[32:])}
		if seen[keys[i]] {
			return nil, refuse(ReasonDuplicate, 6, nil)
		}
		seen[keys[i]] = true
	}
	// 7. none spent
	if spent, err := v.Spent.ContainsAny(ctx, keys); err != nil {
		return nil, err
	} else if spent {
		return nil, refuse(ReasonSpent, 7, nil)
	}
	// 8. total committed weight at least the price's
	total := new(big.Int)
	weights := make([]*big.Int, len(recs))
	for i, r := range recs {
		weights[i] = r.ZBit.Weight()
		total.Add(total, weights[i])
	}
	if total.Cmp(price.ZBit.Weight()) < 0 {
		return nil, refuse(ReasonAmount, 8, nil)
	}
	// 9. caller proof
	if o.Keyed {
		for _, r := range recs[1:] {
			if r.Identity != recs[0].Identity {
				return nil, refuse(ReasonCaller, 9, nil)
			}
		}
		req := AuthRequest{Origin: v.Origin, Target: c.Target, Method: c.Method, Body: c.Body}
		signer, err := VerifyAuth(c.Auth, req, raws, now)
		if err != nil {
			return nil, refuse(ReasonCaller, 9, err)
		}
		if signer != hex.EncodeToString(recs[0].Identity[:]) {
			return nil, refuse(ReasonCaller, 9, fmt.Errorf("signed by %s, not the notes' identity", signer))
		}
	}
	// 10. work, heaviest committed Z-bit first, ties in header order
	order := make([]int, len(recs))
	for i := range order {
		order[i] = i
	}
	slices.SortStableFunc(order, func(a, b int) int { return weights[b].Cmp(weights[a]) })
	notes := make([]snp01.Note, len(recs))
	var passed []SpentEntry
	for _, i := range order {
		n, err := snp01.Verify(raws[i])
		if err != nil {
			if len(passed) > 0 {
				if _, err := v.Spent.AddAll(ctx, passed); err != nil {
					return nil, err
				}
			}
			return nil, refuse(ReasonProof, 10, err)
		}
		notes[i] = n
		passed = append(passed, entries[i])
	}
	ok, err := v.Spent.AddAll(ctx, entries)
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, refuse(ReasonSpent, 7, nil)
	}
	return &Payment{Algorithm: price.Algorithm, Notes: notes, Weight: total}, nil
}
