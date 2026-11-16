package snp04

import (
	"encoding/hex"
	"errors"
	"math/big"
	"sort"

	"github.com/ohstr/nmilat/nip01"
	"github.com/soprinter/go-sharenote/v3/snp01"
)

// ErrNoNotes is returned by Split when no note is counted: nothing is split.
var ErrNoNotes = errors.New("snp04: no counted notes, nothing to split")

// ErrNoReward is returned by Split for an offer without a reward.
var ErrNoReward = errors.New("snp04: the offer has no reward")

// Contribution is one worker's total over the notes it counted: its weight, its smallest H, its notes.
type Contribution struct {
	Identity [32]byte
	tally    *snp01.Tally
}

// IdentityHex returns the identity in 64 lowercase hex.
func (c *Contribution) IdentityHex() string { return hex.EncodeToString(c.Identity[:]) }

// Weight is the exact sum of the worker's note weights.
func (c *Contribution) Weight() *big.Int { return c.tally.Weight() }

// MinH is the smallest H among the worker's notes, the split tie-breaker.
func (c *Contribution) MinH() [32]byte { h, _ := c.tally.MinH(); return h }

// Count is the number of distinct notes counted.
func (c *Contribution) Count() int { return c.tally.Count() }

// ZBit reads the weight back as a Z-bit, for display.
func (c *Contribution) ZBit() (snp01.ZBit, error) { return c.tally.ZBit() }

// Contributions groups notes that answer one offer by identity, each (algorithm, H) once (SNP-04 §Contributions).
// It does not know when the issuer first saw a note: for the reward, the issuer applies the window itself, adding
// only notes for which CountsForReward holds (first seen at or after publishing the offer and before closes). It
// keeps its state in memory; it can be rebuilt from the offer's relays.
type Contributions struct {
	offer *Offer
	by    map[[32]byte]*Contribution
	seen  map[snp01.Key]struct{}
}

// NewContributions starts an empty count for offer o.
func NewContributions(o *Offer) *Contributions {
	return &Contributions{offer: o, by: make(map[[32]byte]*Contribution), seen: make(map[snp01.Key]struct{})}
}

// Add checks that raw answers the offer (Answer) and counts it: false with no error when the note was already
// counted.
func (c *Contributions) Add(raw []byte, viaEvent *nip01.Event) (bool, error) {
	n, err := Answer(c.offer, raw, viaEvent)
	if err != nil {
		return false, err
	}
	return c.AddNote(&n)
}

// AddNote counts a note the caller has already checked answers the offer — the note Answer returned for it — without
// verifying it again: false with no error when it was already counted. The caller guarantees that verification;
// AddNote checks only that the note is in the offer's algorithm (else snp01.ErrMixedAlgorithms, nothing counted).
func (c *Contributions) AddNote(n *snp01.Note) (bool, error) {
	if n.Algorithm != c.offer.Algorithm {
		return false, snp01.ErrMixedAlgorithms
	}
	k := n.Key()
	if _, dup := c.seen[k]; dup {
		return false, nil
	}
	w, ok := c.by[n.Identity]
	if !ok {
		w = &Contribution{Identity: n.Identity, tally: snp01.NewTally(n.Algorithm)}
		c.by[n.Identity] = w
	}
	if _, err := w.tally.Add(n); err != nil {
		return false, err
	}
	c.seen[k] = struct{}{}
	return true, nil
}

// Has reports whether the note with key k is counted.
func (c *Contributions) Has(k snp01.Key) bool { _, ok := c.seen[k]; return ok }

// Keys returns the counted notes' keys, sorted by their string form.
func (c *Contributions) Keys() []snp01.Key {
	out := make([]snp01.Key, 0, len(c.seen))
	for k := range c.seen {
		out = append(out, k)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].String() < out[j].String() })
	return out
}

// Len returns the number of distinct notes counted.
func (c *Contributions) Len() int { return len(c.seen) }

// Workers returns the contributions, sorted by identity.
func (c *Contributions) Workers() []*Contribution {
	out := make([]*Contribution, 0, len(c.by))
	for _, w := range c.by {
		out = append(out, w)
	}
	sort.Slice(out, func(i, j int) bool { return string(out[i].Identity[:]) < string(out[j].Identity[:]) })
	return out
}

// Of returns the contribution of identity.
func (c *Contributions) Of(identity [32]byte) (*Contribution, bool) {
	w, ok := c.by[identity]
	return w, ok
}

// Share is one identity's amount of the reward.
type Share struct {
	Contribution *Contribution
	Amount       *big.Int
}

// Split divides the offer's reward among the counted identities with SNP-01 §Splitting a reward, each weighted by
// its contribution and tie-broken by its smallest H. The shares are sorted by identity and add up to the reward.
func (c *Contributions) Split() ([]Share, error) {
	if c.offer.Reward == nil {
		return nil, ErrNoReward
	}
	ws := c.Workers()
	if len(ws) == 0 {
		return nil, ErrNoNotes
	}
	rs := make([]snp01.Recipient, len(ws))
	for i, w := range ws {
		rs[i] = snp01.Recipient{Weight: w.Weight(), MinH: w.MinH()}
	}
	amounts, err := snp01.Split(c.offer.Reward.Amount, rs)
	if err != nil {
		return nil, err
	}
	out := make([]Share, len(ws))
	for i, w := range ws {
		out[i] = Share{Contribution: w, Amount: amounts[i]}
	}
	return out, nil
}

// CountsForReward reports whether the issuer counts a note for the reward (SNP-04 §Answering an offer,
// §Contributions): it first saw the note at or after it published the offer, and strictly before closes when the
// offer has one. Times are Unix seconds as the issuer observed them; published is when the issuer published the
// offer, which a note's or the offer's created_at does not prove.
func CountsForReward(o *Offer, firstSeen, published uint64) bool {
	return firstSeen >= published && (o.Closes == nil || firstSeen < *o.Closes)
}
