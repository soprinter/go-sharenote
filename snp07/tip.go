package snp07

import (
	"errors"
	"time"

	"github.com/soprinter/go-sharenote/v3/snp02"
	"github.com/soprinter/go-sharenote/v3/snp07/snp07v1"
	"github.com/soprinter/go-sharenote/v3/types"
)

// UnconfirmedReopen is how long a tip may stay unconfirmed before a client reopens ChainEvents (SNP-07 §Chain
// events).
const UnconfirmedReopen = 10 * time.Second

// TipTracker keeps a client's viewed tip per chain from a ChainEvents stream and answers the tip rule (TipView): a
// template is mined at once when its prev_block for a chain is the viewed tip or a block the tracker does not know,
// and never on a known block that is not the viewed tip.
type TipTracker struct {
	reg       *types.Registry
	parent    types.ChainID
	parentAlg string // the group's SNP-02 algorithm ("scrypt-aux"), for the parent's own proof of work
	chains    map[types.ChainID]*tip
}

type tip struct {
	block     [32]byte
	confirmed bool
	since     time.Time
	known     map[[32]byte]bool
}

// NewTipTracker returns a tracker for a group with parent mined under the SNP-02 algorithm alg.
func NewTipTracker(reg *types.Registry, parent types.ChainID, alg string) *TipTracker {
	return &TipTracker{reg: reg, parent: parent, parentAlg: alg, chains: map[types.ChainID]*tip{}}
}

// ErrEventShape is returned for a ChainEvent whose block or prev_block is not 32 bytes.
var ErrEventShape = errors.New("snp07: a ChainEvent's block or prev_block is not 32 bytes")

// Apply takes one event. An unknown kind, or a chain the registry lacks, is ignored (SNP-07 §Negotiation).
func (k *TipTracker) Apply(ev *snp07v1.ChainEvent, now time.Time) error {
	c, ok := k.reg.Lookup(types.ChainID(ev.GetChain()))
	if !ok {
		return nil
	}
	if ev.GetKind() != snp07v1.ChainEvent_KIND_CONNECTED && ev.GetKind() != snp07v1.ChainEvent_KIND_DISCONNECTED {
		return nil
	}
	if len(ev.GetBlock()) != 32 || len(ev.GetPrevBlock()) != 32 {
		return ErrEventShape
	}
	var block, prev [32]byte
	copy(block[:], ev.GetBlock())
	copy(prev[:], ev.GetPrevBlock())
	t := k.chains[c.ID]
	if t == nil {
		t = &tip{known: map[[32]byte]bool{}}
		k.chains[c.ID] = t
	}
	t.known[block], t.known[prev] = true, true
	if ev.GetKind() == snp07v1.ChainEvent_KIND_DISCONNECTED {
		t.block, t.confirmed, t.since = prev, true, now
		return nil
	}
	t.block, t.since = block, now
	t.confirmed = k.confirms(&c, ev.GetHeader(), block, prev)
	return nil
}

// confirms reports whether header hashes to block and links to prev — and, for the parent, meets its own bits.
func (k *TipTracker) confirms(c *types.Chain, header []byte, block, prev [32]byte) bool {
	if len(header) != snp02.HeaderSize {
		return false
	}
	h, err := c.BlockHash(header)
	if err != nil || h != block {
		return false
	}
	var hdr snp02.Header
	copy(hdr[:], header)
	if hdr.PrevBlock() != prev {
		return false
	}
	if c.ID == k.parent {
		pw, err := snp02.ParentHash(k.parentAlg, &hdr)
		return err == nil && snp02.IsBlock(pw, hdr.Bits())
	}
	return true
}

// Mineable is the tip rule (TipView).
func (k *TipTracker) Mineable(chain types.ChainID, prev [32]byte) bool {
	t := k.chains[chain]
	if t == nil || prev == t.block {
		return true
	}
	return !t.known[prev]
}

// NeedsReopen reports whether some tip has stayed unconfirmed for UnconfirmedReopen: the client reopens ChainEvents
// once, after a 0–2 s jitter, and the resync replaces the view (Reset). A quiet stream is never reopened.
func (k *TipTracker) NeedsReopen(now time.Time) bool {
	for _, t := range k.chains {
		if !t.confirmed && now.Sub(t.since) >= UnconfirmedReopen {
			return true
		}
	}
	return false
}

// Reset forgets the view, for a reopened stream whose first events are each chain's tip.
func (k *TipTracker) Reset() { clear(k.chains) }
