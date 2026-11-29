package snp07

import (
	"bytes"
	"errors"
	"time"

	"github.com/soprinter/go-sharenote/v3/snp02"
	"github.com/soprinter/go-sharenote/v3/snp07/snp07v1"
	"github.com/soprinter/go-sharenote/v3/types"
	"google.golang.org/protobuf/encoding/protowire"
)

// Heartbeat timing (SNP-07 §Heartbeat).
const (
	// HeartbeatEvery is when an NSP sends a Heartbeat: this long after the stream's last Full or Heartbeat, never
	// sooner (an AuxDelta does not count).
	HeartbeatEvery = 10 * time.Second
	// StaleAfter is how long a stream may go without a Full or Heartbeat, or owe a template, before it is stale.
	StaleAfter = 30 * time.Second
	// TipAgeIntervals and TipAgeFloor make a chain's normal tip-age bound: max(TipAgeIntervals × its target interval,
	// TipAgeFloor).
	TipAgeIntervals = 12
	TipAgeFloor     = 600 * time.Second
)

// Delivery errors of the heartbeat and of a repeated template (SNP-07 §Templates, §Heartbeat): the client discards
// the message and reopens the stream (Reopens).
var (
	// ErrRepeat: a template with the id of the template last written on the stream — every template is new work.
	ErrRepeat = errors.New("snp07: a template repeats the id of the template last written on the stream")
	// ErrHeartbeat: a heartbeat with an id or token on its Template, a tip not of 32 bytes, or a template_id other
	// than the last written template's.
	ErrHeartbeat = errors.New("snp07: a heartbeat with an id or token, a tip not of 32 bytes, or another template_id than the last written")
)

// ErrNotTemplate is Stream.Apply's answer to a heartbeat: it carries no template (Stream.Read reads both). It is no
// delivery error and leaves the stream as it was.
var ErrNotTemplate = errors.New("snp07: a heartbeat is not a template (Stream.Read reads it)")

// Stale verdicts (SNP-07 §Heartbeat, Stale): the first that holds, in this order.
var (
	ErrStreamSilent = errors.New("snp07: no Full or Heartbeat on the stream for 30 s")
	ErrStreamOwed   = errors.New("snp07: the stream has owed a template on another parent tip for 30 s")
	ErrTipAge       = errors.New("snp07: the NSP's parent tip is older than the chain's normal bound")
	// ErrStreamUnproven (Freshness.Unproven, not a stale verdict): no heartbeat with a tip age within the bound since
	// the stream opened — the source has not shown yet that its node follows the chain.
	ErrStreamUnproven = errors.New("snp07: no heartbeat within the tip-age bound since the stream opened")
)

// ErrTipWork is a reported tip whose header is not an 80-byte header (Tips.Report).
var ErrTipWork = errors.New("snp07: a reported tip's header is not an 80-byte header")

// Heartbeat is a decoded SNP-07 Heartbeat: the template the stream serves and the NSP's parent tip, with its age on
// the NSP's node in seconds.
type Heartbeat struct {
	TemplateID []byte
	Height     uint64
	Tip        [32]byte
	TipAge     uint32
}

// IsHeartbeat reports whether a stream message is a heartbeat.
func IsHeartbeat(m *snp07v1.Template) bool {
	_, ok := m.GetBody().(*snp07v1.Template_Heartbeat)
	return ok
}

// Proto returns the heartbeat as its stream message.
func (h *Heartbeat) Proto() *snp07v1.Template {
	return &snp07v1.Template{Body: &snp07v1.Template_Heartbeat{Heartbeat: &snp07v1.Heartbeat{
		TemplateId: h.TemplateID, Height: h.Height, Tip: h.Tip[:], TipAge: h.TipAge}}}
}

// AppendHeartbeat appends the stream message of h — a Template whose only field is the heartbeat — in its canonical
// protobuf (field order, no default written) to dst: the bytes proto.Marshal writes for h.Proto(), with no
// allocation when dst has room (an NSP sends one per quiet stream every 10 s).
func AppendHeartbeat(dst []byte, h *Heartbeat) []byte {
	n := heartbeatSize(h)
	dst = protowire.AppendTag(dst, 5, protowire.BytesType)
	dst = protowire.AppendVarint(dst, uint64(n))
	if len(h.TemplateID) > 0 {
		dst = protowire.AppendTag(dst, 1, protowire.BytesType)
		dst = protowire.AppendBytes(dst, h.TemplateID)
	}
	if h.Height != 0 {
		dst = protowire.AppendTag(dst, 2, protowire.VarintType)
		dst = protowire.AppendVarint(dst, h.Height)
	}
	dst = protowire.AppendTag(dst, 3, protowire.BytesType)
	dst = protowire.AppendBytes(dst, h.Tip[:])
	if h.TipAge != 0 {
		dst = protowire.AppendTag(dst, 4, protowire.VarintType)
		dst = protowire.AppendVarint(dst, uint64(h.TipAge))
	}
	return dst
}

func heartbeatSize(h *Heartbeat) int {
	n := 1 + protowire.SizeBytes(32)
	if len(h.TemplateID) > 0 {
		n += 1 + protowire.SizeBytes(len(h.TemplateID))
	}
	if h.Height != 0 {
		n += 1 + protowire.SizeVarint(h.Height)
	}
	if h.TipAge != 0 {
		n += 1 + protowire.SizeVarint(uint64(h.TipAge))
	}
	return n
}

// Read reads the next message of the stream: a template, as Apply decodes it, or a heartbeat, checked against the
// template last written (SNP-07 §Heartbeat). A heartbeat changes nothing of the stream; a delivery error
// (Reopens) asks the client to reopen it.
func (s *Stream) Read(m *snp07v1.Template) (*Template, *Heartbeat, error) {
	b, ok := m.GetBody().(*snp07v1.Template_Heartbeat)
	if !ok {
		t, err := s.Apply(m)
		return t, nil, err
	}
	h, err := s.heartbeat(m, b.Heartbeat)
	if err != nil {
		s.last = nil
		return nil, nil, err
	}
	return nil, h, nil
}

func (s *Stream) heartbeat(m *snp07v1.Template, b *snp07v1.Heartbeat) (*Heartbeat, error) {
	if !s.wrote {
		return nil, ErrFirstNotFull
	}
	if len(m.GetId()) > 0 || len(m.GetToken()) > 0 || len(b.GetTip()) != 32 || !bytes.Equal(b.GetTemplateId(), s.lastID) {
		return nil, ErrHeartbeat
	}
	h := &Heartbeat{TemplateID: b.GetTemplateId(), Height: b.GetHeight(), TipAge: b.GetTipAge()}
	copy(h.Tip[:], b.GetTip())
	return h, nil
}

// TipAgeBound is a chain's normal tip-age bound: max(TipAgeIntervals × its target interval, TipAgeFloor).
func TipAgeBound(interval time.Duration) time.Duration {
	return max(TipAgeIntervals*interval, TipAgeFloor)
}

// TipWindow is how many of each NSP's latest headers a Tips view keeps (an NSP sends its last ChainEventsBackfill on
// open and after a resync; the client keeps more, past the tip-age bound's 12 block intervals).
const TipWindow = 16

// ChainEventsBackfill is how many of each chain's last blocks an NSP sends, oldest first, when a ChainEvents stream
// opens and after a resync (SNP-07 §Chain events).
const ChainEventsBackfill = 6

// TipQuorum is how many distinct NSPs' latest tips must pass through one block before it counts against a source.
const TipQuorum = 2

type nspTips struct {
	headers [][]byte   // oldest first, at most TipWindow
	hashes  [][32]byte // their block hashes
}

// Tips is the client's view of the parent headers other NSPs report (their ChainEvents), shared by every source's
// Freshness on one parent chain (SNP-07 §Heartbeat, rule 2). It keeps one entry per NSP (by its announcer): its last
// TipWindow headers, the last one its latest tip — a flood only overwrites the flooder's own entry. A height is never
// read from a report: it is derived by linking. A block B counts against a source serving a template on prev_block P
// when B's prev_block is P and the latest tips of TipQuorum distinct NSPs are B or descend from it (by prev_block
// links through the reported headers), and B carries the served bits (checked first) and meets them (hashed once per
// block, cached). A header that links to nothing the source serves is ignored, at no cost.
type Tips struct {
	chain     types.Chain
	algorithm string
	nsps      map[string]*nspTips
	order     []string // NSPs in first-report order
	pool      map[[32]byte]*pooled
	work      map[[32]byte]bool
	powChecks int
	children  []childCount // scratch of ahead
}

type pooled struct {
	header []byte
	refs   int // NSP windows holding it
}

type childCount struct {
	hash [32]byte
	n    int
}

func (t *Tips) hold(b [32]byte, h []byte) {
	if p, ok := t.pool[b]; ok {
		p.refs++
		return
	}
	t.pool[b] = &pooled{header: h, refs: 1}
}

func (t *Tips) drop(b [32]byte) {
	if p, ok := t.pool[b]; ok {
		if p.refs--; p.refs == 0 {
			delete(t.pool, b)
		}
	}
}

// NewTips starts an empty view for the parent chain c (its block hash) of a group mined under the -aux algorithm
// algorithm (the work of a counted block).
func NewTips(c types.Chain, algorithm string) *Tips {
	return &Tips{chain: c, algorithm: algorithm, nsps: map[string]*nspTips{}, pool: map[[32]byte]*pooled{}, work: map[[32]byte]bool{}}
}

// Report records a KIND_CONNECTED header of the NSP nsp (its announcer): a backfilled one or a new tip; its latest
// report is its latest tip. ErrTipWork for a header not of 80 bytes. Call Refresh on every source's Freshness after.
func (t *Tips) Report(nsp string, header []byte) error {
	if len(header) != snp02.HeaderSize {
		return ErrTipWork
	}
	b, err := t.chain.BlockHash(header)
	if err != nil {
		return ErrTipWork
	}
	n, ok := t.nsps[nsp]
	if !ok {
		n = &nspTips{}
		t.nsps[nsp] = n
		t.order = append(t.order, nsp)
	}
	for i, h := range n.hashes { // a block reported again moves to the top
		if h == b {
			n.headers = append(n.headers[:i:i], n.headers[i+1:]...)
			n.hashes = append(n.hashes[:i:i], n.hashes[i+1:]...)
			t.drop(b)
			break
		}
	}
	if len(n.headers) == TipWindow {
		t.drop(n.hashes[0])
		n.headers, n.hashes = n.headers[1:], n.hashes[1:]
	}
	h := bytes.Clone(header)
	n.headers = append(n.headers, h)
	n.hashes = append(n.hashes, b)
	t.hold(b, h)
	return nil
}

// Disconnect records nsp's KIND_DISCONNECTED of block: the header leaves its entry (its latest tip is then the one
// reported before).
func (t *Tips) Disconnect(nsp string, block [32]byte) {
	n, ok := t.nsps[nsp]
	if !ok {
		return
	}
	for i, h := range n.hashes {
		if h == block {
			n.headers = append(n.headers[:i:i], n.headers[i+1:]...)
			n.hashes = append(n.hashes[:i:i], n.hashes[i+1:]...)
			t.drop(block)
			return
		}
	}
}

// PowChecks is how many proofs of work the view has hashed (each block at most once).
func (t *Tips) PowChecks() int { return t.powChecks }

func headerPrev(h []byte) (p [32]byte) { copy(p[:], h[4:36]); return }

// ahead reports whether a block on prev with the served bits and their work has its quorum (see Tips).
func (t *Tips) ahead(prev [32]byte, bits uint32) bool {
	children := t.children[:0] // in order of the first NSP naming each
	for _, name := range t.order {
		n := t.nsps[name]
		if len(n.hashes) == 0 {
			continue
		}
		cur, hdr := n.hashes[len(n.hashes)-1], n.headers[len(n.headers)-1]
		for steps := 0; steps <= len(t.pool); steps++ {
			p := headerPrev(hdr)
			if p == prev {
				found := false
				for i := range children {
					if children[i].hash == cur {
						children[i].n++
						found = true
					}
				}
				if !found {
					children = append(children, childCount{cur, 1})
				}
				break
			}
			next, ok := t.pool[p]
			if !ok {
				break
			}
			cur, hdr = p, next.header
		}
	}
	t.children = children
	for _, cc := range children {
		c := cc.hash
		if cc.n < TipQuorum {
			continue
		}
		var h snp02.Header
		copy(h[:], t.pool[c].header)
		if h.Bits() != bits {
			continue
		}
		met, ok := t.work[c]
		if !ok {
			t.powChecks++
			pw, err := snp02.ParentHash(t.algorithm, &h)
			met = err == nil && snp02.IsBlock(pw, bits)
			t.work[c] = met
		}
		if met {
			return true
		}
	}
	return false
}

// Freshness applies SNP-07 §Heartbeat's stale rules to one source (an endpoint): one per source, kept across the
// source's reopens (Reopen). Feed it every Full (Template) and Heartbeat of the source's stream in arrival order, and
// Refresh after the shared Tips view changed; ask Stale (leave the source), Proven (the failover rank) and Clean
// (return to it). It is pure: every time is the caller's. An AuxDelta needs no call.
type Freshness struct {
	chain     types.Chain
	algorithm string    // the group's -aux algorithm (the Tips view it watches hashes with its own, the same)
	tips      *Tips     // other NSPs' tips (Watch); nil: none
	live      time.Time // the stream's open, or its last Full or Heartbeat
	served    uint64    // the served template's height; 0 before the first Full
	prev      [32]byte  // the served template's prev_block
	bits      uint32    // the served template's bits
	own       *Heartbeat
	ownFresh  bool   // the own heartbeat came after the served template
	proven    bool   // a heartbeat within the tip-age bound since the (re)open
	aged      bool   // the last heartbeat's tip_age passed the bound
	agedAt    uint64 // that heartbeat's tip height
	owedSince time.Time
}

// NewFreshness starts the rules for a source whose stream opened at opened, on the parent chain c (its target
// interval) of a group mined under the -aux algorithm algorithm. The stream is unproven until its first heartbeat
// within the tip-age bound.
func NewFreshness(c types.Chain, algorithm string, opened time.Time) *Freshness {
	return &Freshness{chain: c, algorithm: algorithm, live: opened}
}

// Watch shares the view t of other NSPs' tips with this source's rules (rule 2's cross-source part), at at.
func (f *Freshness) Watch(t *Tips, at time.Time) {
	f.tips = t
	f.update(at)
}

// Reopen records a new stream to the same source at at: it is unproven again and silent from at; every debt and tip
// age is kept — a reopen cures neither (SNP-07 §Heartbeat: a client reopens only a silent stream).
func (f *Freshness) Reopen(at time.Time) {
	f.live, f.proven = at, false
}

// owes reports whether the served template is behind what is known: the stream's own heartbeat, sent after the
// template, names another tip than its parent (any height, any block), or other NSPs' tips counted ahead of it.
func (f *Freshness) owes() bool {
	if f.served == 0 {
		return false
	}
	if h := f.own; h != nil && f.ownFresh && (h.Height+1 != f.served || h.Tip != f.prev) {
		return true
	}
	return f.tips != nil && f.tips.ahead(f.prev, f.bits)
}

func (f *Freshness) update(at time.Time) {
	switch {
	case !f.owes():
		f.owedSince = time.Time{}
	case f.owedSince.IsZero():
		f.owedSince = at
	}
}

// Template records a Full of height height (Full.height: its parent's + 1) on prev_block prev with bits bits, at at.
func (f *Freshness) Template(height uint64, prev [32]byte, bits uint32, at time.Time) {
	if height != f.served || prev != f.prev { // a template on another tip: the old heartbeat no longer speaks for it
		f.ownFresh = false
	} // a fee refresh on the same tip keeps the heartbeat and its debt (SPEC1R3-03)
	f.live, f.served, f.prev, f.bits = at, height, prev, bits
	if f.aged && height > f.agedAt+1 {
		f.aged = false
	}
	f.update(at)
}

// Heartbeat records the stream's heartbeat at at: its tip is compared with the served template's parent, and a tip
// age within the bound proves the stream.
func (f *Freshness) Heartbeat(h *Heartbeat, at time.Time) {
	c := *h
	f.live, f.own, f.ownFresh = at, &c, true
	f.aged = time.Duration(h.TipAge)*time.Second > TipAgeBound(f.chain.TargetInterval)
	f.agedAt = h.Height
	if !f.aged {
		f.proven = true
	}
	f.update(at)
}

// Refresh re-reads the shared Tips view at at (after a Report or Disconnect).
func (f *Freshness) Refresh(at time.Time) { f.update(at) }

// Stale returns why the client leaves the source at now — ErrStreamSilent, ErrStreamOwed, ErrTipAge, the first that
// holds — or nil.
func (f *Freshness) Stale(now time.Time) error {
	switch {
	case now.Sub(f.live) >= StaleAfter:
		return ErrStreamSilent
	case !f.owedSince.IsZero() && now.Sub(f.owedSince) >= StaleAfter:
		return ErrStreamOwed
	case f.aged:
		return ErrTipAge
	}
	return nil
}

// Unproven returns ErrStreamUnproven while no heartbeat within the tip-age bound came since the stream opened, else
// nil. An unproven source is not stale: for failover it ranks below a fresh one and above a stale one; it blocks only
// the return to it (Clean).
func (f *Freshness) Unproven() error {
	if f.proven {
		return nil
	}
	return ErrStreamUnproven
}

// Clean reports whether the client may return to the source at now (the failback rule): not stale, proven, and
// owing nothing at all. The proof needs a heartbeat, 10 s after the stream's first Full at the earliest, so a
// recovered source is out for at least one heartbeat interval.
func (f *Freshness) Clean(now time.Time) bool {
	return f.Stale(now) == nil && f.proven && f.owedSince.IsZero()
}
