package types

import (
	"errors"
	"fmt"
	"math/bits"
	"slices"

	"github.com/soprinter/go-sharenote/v3/snp02"
)

// Group is a validated group of merged chains: one parent and the aux chains its coinbase commits, with the z-chain
// always in the aux tree.
type Group struct {
	Parent Chain
	Aux    []Chain // in the order configured
	// AuxHeight is the height of the aux tree holding the z-chain and the aux chains (at most snp02.MaxAuxHeight).
	AuxHeight int
	// VersionMask is the version bits a miner may roll on the group's parent headers: the parent's safe mask
	// without any bit an aux chain's node reads a chain id from (B-4).
	VersionMask uint32
	// Algorithm is the group's SNP-02 algorithm, the parent's proof of work with "-aux" ("scrypt-aux").
	Algorithm string
}

// Group refusals: CheckGroup wraps one of them with a message naming the chains.
var (
	ErrUnknownChain   = errors.New("types: chain not in the registry")
	ErrGroupRole      = errors.New("types: chain cannot take that role in a group")
	ErrParentGate     = errors.New("types: parent gated off in this build")
	ErrGroupDuplicate = errors.New("types: chain listed twice in a group")
	ErrGroupNetwork   = errors.New("types: chains of different networks in a group")
	ErrGroupAlgorithm = errors.New("types: chains of different proofs of work in a group")
	ErrChainIDAlias   = errors.New("types: a chain id reads as another chain's under a node's mask")
	ErrAuxSeparation  = errors.New("types: aux chain ids cannot be separated within the aux tree height cap")
)

// CheckGroup validates a group of merged chains at configuration time (N-6, N-14, M-11, B-4, B-7): every chain is
// known; the parent can be a parent and its parent gate, if any, is among gates (none is enabled in v1); every aux
// chain can be an aux chain (the z-chain is always in the tree and is never listed); no chain is listed twice; all
// share a network and a proof of work; no chain's id reads as another's under a node's chain-id mask; and the aux
// chain ids with the z-chain's separate in an aux tree of height at most snp02.MaxAuxHeight. A refusal names the
// chains, for the operator.
func (r *Registry) CheckGroup(parent ChainID, aux []ChainID, gates ...string) (Group, error) {
	p, ok := r.Lookup(parent)
	if !ok {
		return Group{}, fmt.Errorf("%w: %q", ErrUnknownChain, parent)
	}
	if !p.HasRole(RoleParent) {
		return Group{}, fmt.Errorf("%w: %s cannot be a parent", ErrGroupRole, p.Name)
	}
	if p.ParentGate != "" && !slices.Contains(gates, p.ParentGate) {
		return Group{}, fmt.Errorf("%w: %s as a parent needs %q, not enabled in this build", ErrParentGate, p.Name, p.ParentGate)
	}
	g := Group{Parent: p, Algorithm: p.Algorithm + "-aux"}
	if !snp02.IsAux(g.Algorithm) {
		return Group{}, fmt.Errorf("%w: no merged algorithm for %s's %q", ErrGroupAlgorithm, p.Name, p.Algorithm)
	}
	listed := map[ChainID]bool{parent: true}
	for _, id := range aux {
		c, ok := r.Lookup(id)
		switch {
		case !ok:
			return Group{}, fmt.Errorf("%w: %q", ErrUnknownChain, id)
		case id == ZChain:
			return Group{}, fmt.Errorf("%w: the z-chain is always in the aux tree and is never listed", ErrGroupRole)
		case listed[id]:
			return Group{}, fmt.Errorf("%w: %s", ErrGroupDuplicate, c.Name)
		case !c.HasRole(RoleAux):
			return Group{}, fmt.Errorf("%w: %s cannot be an aux chain", ErrGroupRole, c.Name)
		case c.Network != p.Network:
			return Group{}, fmt.Errorf("%w: %s (%v) with %s (%v)", ErrGroupNetwork, c.Name, c.Network, p.Name, p.Network)
		case c.Algorithm != p.Algorithm:
			return Group{}, fmt.Errorf("%w: %s (%s) with %s (%s)", ErrGroupAlgorithm, c.Name, c.Algorithm, p.Name, p.Algorithm)
		}
		listed[id] = true
		g.Aux = append(g.Aux, c)
	}
	members := append([]Chain{p}, g.Aux...)
	for _, reader := range members {
		for _, other := range members {
			if reader.ID != other.ID && Aliases(&reader, &other) {
				return Group{}, fmt.Errorf("%w: %s's id 0x%X reads as %s's (0x%X) under %s's %d-bit mask", ErrChainIDAlias,
					other.Name, other.AuxChainID, reader.Name, reader.AuxChainID, reader.Name, bits.OnesCount32(reader.ChainIDMask))
			}
		}
	}
	zchain, _ := r.Lookup(ZChain)
	tree := append([]Chain{zchain}, g.Aux...)
	ids := make([]uint32, len(tree))
	for i, c := range tree {
		ids[i] = c.AuxChainID
	}
	h, err := snp02.HeightFor(ids, snp02.MaxAuxHeight)
	if err != nil {
		var ce *snp02.CollisionError
		if errors.As(err, &ce) {
			// The chain listed later (the z-chain is first) is named as the one colliding.
			first, later := indexOf(tree, ce.A), indexOf(tree, ce.B)
			if first > later {
				first, later = later, first
			}
			return Group{}, fmt.Errorf("%w: %s collides with %s within height %d (the cap): %w", ErrAuxSeparation,
				tree[later].Name, tree[first].Name, ce.Max, err)
		}
		return Group{}, err
	}
	g.AuxHeight = h
	g.VersionMask = p.SafeVersionMask()
	for _, c := range g.Aux {
		g.VersionMask &^= c.ChainIDMask | c.AuxPoWFlag
	}
	return g, nil
}

// Aliases reports whether reader's node would take other's chain id for its own: other's id, in the version field
// other writes it in, read through reader's chain-id mask, equals reader's id (M-11). A node of a dogecoin-family
// chain reads 16 bits, bellscoin 5, flokicoin 6; a chain without an aux chain id, or a reader without a mask, never
// aliases. A driver reporting its node's mask at runtime is compared the same way, with ChainIDMask set from it.
func Aliases(reader, other *Chain) bool {
	if !reader.HasAuxChainID || !other.HasAuxChainID || reader.ChainIDMask == 0 || other.ChainIDMask == 0 {
		return false
	}
	return reader.ReadChainID(other.VersionField()) == reader.AuxChainID
}

func indexOf(chains []Chain, id uint32) int {
	for i, c := range chains {
		if c.AuxChainID == id {
			return i
		}
	}
	panic("types: collision names an id outside the tree")
}
