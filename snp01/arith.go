package snp01

import (
	"bytes"
	"errors"
	"math/big"
	"slices"
)

// Errors of sums and splits.
var (
	ErrMixedAlgorithms = errors.New("snp01: notes in different algorithms must not be summed")
	ErrSplitReward     = errors.New("snp01: reward must be a non-negative integer")
	ErrSplitWeights    = errors.New("snp01: split needs recipients with non-negative weights summing above 0")
	ErrSplitTie        = errors.New("snp01: two recipients share a smallest H, so the tie-break is undefined")
)

// Tally sums notes of one algorithm exactly, each (algorithm, H) once (SNP-01 §Adding notes). The zero value is not
// usable; use NewTally.
type Tally struct {
	algorithm string
	seen      map[Key]struct{}
	weight    big.Int
	minH      [32]byte
}

// NewTally returns an empty tally for notes in algorithm.
func NewTally(algorithm string) *Tally {
	return &Tally{algorithm: algorithm, seen: make(map[Key]struct{})}
}

// Algorithm returns the tally's algorithm.
func (t *Tally) Algorithm() string { return t.algorithm }

// Add counts n once: it returns false, with no change, when its key was already counted, and ErrMixedAlgorithms when
// n is in another algorithm. The caller passes only ATTRIBUTED notes (Verify).
func (t *Tally) Add(n *Note) (bool, error) {
	if n.Algorithm != t.algorithm {
		return false, ErrMixedAlgorithms
	}
	k := n.Key()
	if _, dup := t.seen[k]; dup {
		return false, nil
	}
	if len(t.seen) == 0 || bytes.Compare(n.H[:], t.minH[:]) < 0 {
		t.minH = n.H
	}
	t.seen[k] = struct{}{}
	t.weight.Add(&t.weight, n.ZBit.Weight())
	return true, nil
}

// Count returns the number of distinct notes counted.
func (t *Tally) Count() int { return len(t.seen) }

// Has reports whether the note with key k was counted.
func (t *Tally) Has(k Key) bool { _, ok := t.seen[k]; return ok }

// Weight returns the exact sum of the counted notes' weights.
func (t *Tally) Weight() *big.Int { return new(big.Int).Set(&t.weight) }

// MinH returns the smallest H counted, the split tie-breaker; ok is false for an empty tally.
func (t *Tally) MinH() (h [32]byte, ok bool) { return t.minH, len(t.seen) > 0 }

// ZBit reads the total back as a Z-bit. Compare amounts by Weight, never by the read-back Z-bit.
func (t *Tally) ZBit() (ZBit, error) { return FromWeight(&t.weight) }

// Recipient is one party of a reward split: the summed weight of its notes and the smallest H among them.
type Recipient struct {
	Weight *big.Int
	MinH   [32]byte
}

// Split divides reward among recipients in proportion to their weights (SNP-01 §Splitting a reward):
// s_i = ⌊R·w_i/W⌋, r_i = R·w_i mod W, and the L = R − Σs_i leftover units go one each to the largest r_i, ties to
// the smaller MinH read as an integer. The amounts, in recipient order, add up to exactly reward.
func Split(reward *big.Int, recipients []Recipient) ([]*big.Int, error) {
	if reward == nil || reward.Sign() < 0 {
		return nil, ErrSplitReward
	}
	var total big.Int
	for _, r := range recipients {
		if r.Weight == nil || r.Weight.Sign() < 0 {
			return nil, ErrSplitWeights
		}
		total.Add(&total, r.Weight)
	}
	if total.Sign() == 0 {
		return nil, ErrSplitWeights
	}
	amounts := make([]*big.Int, len(recipients))
	rems := make([]*big.Int, len(recipients))
	left := new(big.Int).Set(reward)
	for i, r := range recipients {
		p := new(big.Int).Mul(reward, r.Weight)
		amounts[i], rems[i] = new(big.Int).QuoRem(p, &total, new(big.Int))
		left.Sub(left, amounts[i])
	}
	order := make([]int, len(recipients))
	for i := range order {
		order[i] = i
	}
	rank := func(a, b int) int {
		if c := rems[b].Cmp(rems[a]); c != 0 {
			return c
		}
		return bytes.Compare(recipients[a].MinH[:], recipients[b].MinH[:])
	}
	slices.SortStableFunc(order, rank)
	l := int(left.Int64()) // L < number of recipients
	if l > 0 && l < len(order) && rank(order[l-1], order[l]) == 0 {
		return nil, ErrSplitTie // the last leftover unit would go to one of two indistinguishable recipients
	}
	for _, i := range order[:l] {
		amounts[i].Add(amounts[i], big.NewInt(1))
	}
	return amounts, nil
}
