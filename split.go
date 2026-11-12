package sharenote

import (
	"errors"
	"fmt"
	"math/big"
	"sort"
)

// splitHeadroomBits is the fixed-point headroom (2**128) of a proof weight. It
// is far beyond any realizable reward, so the integer weights never lose
// precision at the rounding boundary (NIP-SN §Z-Arithmetic).
const splitHeadroomBits = 128

// Weight returns the fixed-point difficulty weight of a proof hash H:
//
//	w = floor(2**256 * 2**128 / H)
//
// the integer basis of every reward apportionment (NIP-SN §Z-Arithmetic, A6). It
// is proportional to the proof's realized value D = 2**256/H, scaled by 2**128 of
// headroom. H MUST be a positive 256-bit integer — the proof hash **recomputed**
// from a note's content (§Wire Conventions), never read from a tag. A slice
// backed by several notes has weight Σ Weight(Hᵢ).
func Weight(h *big.Int) (*big.Int, error) {
	if h == nil || h.Sign() <= 0 {
		return nil, errors.New("sharenote: proof hash must be a positive integer")
	}
	// 2**256 * 2**128 = 2**384.
	w := new(big.Int).Lsh(two256, splitHeadroomBits)
	return w.Quo(w, h), nil
}

// LargestRemainderSplit apportions an integer reward across slices by their
// fixed-point integer weights using the deterministic fixed-point
// largest-remainder method of NIP-SN §Z-Arithmetic / A6, so every watchtower
// computes the identical slices and the result sums **exactly** to reward:
//
//  1. Floor — give slice i the integer ⌊reward·wᵢ / W⌋, with W = Σ wᵢ.
//  2. Remainder — distribute the leftover reward − Σ floorᵢ **one unit each** to
//     the slices with the largest remainders (reward·wᵢ mod W), breaking ties by
//     tieKeys[i] **ascending** — a slice's smallest contributing proof hash H.
//
// weights and tieKeys MUST have one entry per slice and the same length; every
// weight MUST be positive. A multi-note slice's weight is the sum of its notes'
// weights ([Weight]) and its tie-key is its smallest contributing H. Computing
// shares by string substitution, label truncation, float, or an unbounded
// exact-rational common denominator is non-compliant (A3/A6).
func LargestRemainderSplit(reward *big.Int, weights, tieKeys []*big.Int) ([]*big.Int, error) {
	if reward == nil || reward.Sign() < 0 {
		return nil, errors.New("sharenote: reward must be non-negative")
	}
	if len(weights) != len(tieKeys) {
		return nil, fmt.Errorf("sharenote: weights (%d) and tieKeys (%d) length mismatch", len(weights), len(tieKeys))
	}
	if len(weights) == 0 {
		return nil, errors.New("sharenote: split needs at least one slice")
	}

	totalWeight := new(big.Int)
	for i, w := range weights {
		if w == nil || w.Sign() <= 0 {
			return nil, fmt.Errorf("sharenote: slice %d weight must be positive", i)
		}
		totalWeight.Add(totalWeight, w)
	}

	amounts := make([]*big.Int, len(weights))
	remainders := make([]*big.Int, len(weights))
	allocated := new(big.Int)
	for i, w := range weights {
		// floor_i = (reward * w_i) / W, rem_i = (reward * w_i) mod W.
		rw := new(big.Int).Mul(reward, w)
		fl := new(big.Int)
		rem := new(big.Int)
		fl.QuoRem(rw, totalWeight, rem)
		amounts[i] = fl
		remainders[i] = rem
		allocated.Add(allocated, fl)
	}

	// leftover = reward - Σ floor_i, always in [0, len(weights)) because each
	// floor loses < 1 unit, so it is a small count.
	leftover := new(big.Int).Sub(reward, allocated)
	n := int(leftover.Int64())

	// Order the slices by (remainder desc, tie-key asc); the leftover n units go
	// to the first n (largest-remainder, ties by smallest H ascending).
	order := make([]int, len(weights))
	for i := range order {
		order[i] = i
	}
	sort.SliceStable(order, func(a, b int) bool {
		ia, ib := order[a], order[b]
		if c := remainders[ia].Cmp(remainders[ib]); c != 0 {
			return c > 0 // larger remainder first
		}
		if tieKeys[ia] == nil || tieKeys[ib] == nil {
			return false
		}
		return tieKeys[ia].Cmp(tieKeys[ib]) < 0 // smaller H first
	})
	one := big.NewInt(1)
	for k := 0; k < n && k < len(order); k++ {
		amounts[order[k]].Add(amounts[order[k]], one)
	}
	return amounts, nil
}

// SplitReward apportions reward across one-note-per-slice recipients, given each
// slice's single proof hash H. It computes every weight with [Weight] and
// tie-breaks by H ascending (NIP-SN §Z-Arithmetic), returning the per-slice
// integer amounts, which sum **exactly** to reward. For a recipient that
// contributed several notes, sum its per-note weights and call
// [LargestRemainderSplit] directly with the slice's smallest contributing H as
// its tie-key.
func SplitReward(reward *big.Int, hashes []*big.Int) ([]*big.Int, error) {
	weights := make([]*big.Int, len(hashes))
	for i, h := range hashes {
		w, err := Weight(h)
		if err != nil {
			return nil, fmt.Errorf("sharenote: slice %d: %w", i, err)
		}
		weights[i] = w
	}
	return LargestRemainderSplit(reward, weights, hashes)
}
