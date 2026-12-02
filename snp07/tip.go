package snp07

import (
	"errors"
	"time"

	"github.com/soprinter/go-sharenote/v2/snp02"
	"github.com/soprinter/go-sharenote/v2/snp07/snp07v1"
	"github.com/soprinter/go-sharenote/v2/types"
)

// UnconfirmedReopen is how long a tip may stay unconfirmed before a client reopens ChainEvents (SNP-07 §Chain
// events).
const UnconfirmedReopen = 10 * time.Second

// KnownBlocks is how many blocks a client remembers per chain for the tip rule (SNP-07 §Chain events): the last
// ones it learned from events, oldest forgotten first. A forgotten block counts as one it does not know.
const KnownBlocks = 1024

// TipTracker keeps a client's viewed tip per chain from a ChainEvents stream and answers the tip rule (TipView): a
// template is mined at once when its prev_block for a chain is the viewed tip or a block the tracker does not know,
// and never on a known block that is not the viewed tip. Its memory is bounded (KnownBlocks per chain, chains the
// registry holds), and a tip's header is checked lazily — once, when NeedsReopen first asks — so a flood of events
// costs no proof-of-work hash each.
type TipTracker struct {
	reg       *types.Registry
	parent    types.ChainID
	parentAlg string // the group's SNP-02 algorithm ("scrypt-aux"), for the parent's own proof of work
	chains    map[types.ChainID]*tip
}

type tip struct {
	// since: when the current tip, or the run of unchecked tips it ends, began.
	block     [32]byte
	height    uint64
	hasHeight bool
	prev      [32]byte
	header    []byte // the tip's header, checked when first asked (checked set)
	checked   bool
	confirmed bool
	since     time.Time
	known     map[[32]byte]uint64 // block → height
	ring      [KnownBlocks][32]byte
	next      int
	filled    int
}

func (t *tip) learn(block [32]byte, height uint64) {
	if _, ok := t.known[block]; ok {
		t.known[block] = height
		return
	}
	if t.filled == KnownBlocks {
		delete(t.known, t.ring[t.next])
	} else {
		t.filled++
	}
	t.ring[t.next] = block
	t.next = (t.next + 1) % KnownBlocks
	t.known[block] = height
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
		t = &tip{known: make(map[[32]byte]uint64)}
		k.chains[c.ID] = t
	}
	h := ev.GetHeight()
	if h > 0 {
		t.learn(prev, h-1)
	}
	t.learn(block, h)
	if ev.GetKind() == snp07v1.ChainEvent_KIND_DISCONNECTED {
		t.block, t.prev, t.header, t.checked, t.confirmed, t.since = prev, [32]byte{}, nil, true, true, now
		t.height, t.hasHeight = h-1, h > 0
		return nil
	}
	// since is when the chain's view became unchecked: set when a tip replaces a checked one (or is the first), and
	// not moved by later unchecked tips — so a churning stream of fabricated tips still ages into the lazy check, at
	// most one proof-of-work hash per chain per UnconfirmedReopen (P3R2-LAT-06).
	if t.checked || t.since.IsZero() {
		t.since = now
	}
	t.block, t.prev = block, prev
	t.height, t.hasHeight = h, true
	t.header, t.checked, t.confirmed = append(t.header[:0], ev.GetHeader()...), false, false
	return nil
}

// confirms reports whether header hashes to block and links to prev — and, for the parent, meets its own bits.
func (k *TipTracker) confirms(id types.ChainID, header []byte, block, prev [32]byte) bool {
	if len(header) != snp02.HeaderSize {
		return false
	}
	c, ok := k.reg.Lookup(id)
	if !ok {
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
	_, known := t.known[prev]
	return !known
}

// NextHeight is the height a template on prev must carry for chain (TipHeights): the viewed tip's height + 1 when
// prev is the viewed tip; false when the tracker cannot tell.
func (k *TipTracker) NextHeight(chain types.ChainID, prev [32]byte) (uint64, bool) {
	t := k.chains[chain]
	if t == nil || prev != t.block || !t.hasHeight {
		return 0, false
	}
	return t.height + 1, true
}

// NeedsReopen reports whether some tip has stayed unconfirmed for UnconfirmedReopen: the client reopens ChainEvents
// once, after a 0–2 s jitter, and the resync replaces the view (Reset). A quiet stream is never reopened. A tip's
// header is checked here, once per tip, and only when the tip is old enough to matter.
func (k *TipTracker) NeedsReopen(now time.Time) bool {
	for id, t := range k.chains {
		if now.Sub(t.since) < UnconfirmedReopen {
			continue
		}
		if !t.checked {
			t.confirmed, t.checked, t.header = k.confirms(id, t.header, t.block, t.prev), true, nil
		}
		if !t.confirmed {
			return true
		}
	}
	return false
}

// Reset forgets the view, for a reopened stream whose first events are each chain's tip.
func (k *TipTracker) Reset() { clear(k.chains) }
