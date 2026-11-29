package snp07

import (
	"bytes"
	"errors"
	"math/big"
	"slices"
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

// TipQuorum is how many distinct other NSPs' latest tips must be one block before it counts against a source.
const TipQuorum = 2

type nspTips struct {
	headers [][]byte   // oldest first, at most TipWindow
	hashes  [][32]byte // their block hashes
}

// Tips is the client's view of the parent headers the NSPs it follows report (their ChainEvents), shared by every
// source's Freshness on one parent chain (SNP-07 §Heartbeat, rule 2). It keeps one entry per NSP (by its announcer):
// its last TipWindow headers, the last one its latest tip — a flood only overwrites the flooder's own entry, and the
// view holds at most TipWindow headers per NSP. No height is read. A source serving a template on prev_block P owes
// when the latest tips of TipQuorum distinct other NSPs are one block B ≠ P that is not in the source's own known
// ancestry (P and the ancestors of P its own NSP's entry links, Freshness.Self), with the served bits (compared first)
// and their work (hashed once per header, the verdict kept with the header and gone with it). An NSP whose tip at
// quorum carries the served bits without their work lies: it never counts again (until Forget).
type Tips struct {
	chain     types.Chain
	algorithm string
	step      uint32 // the chain's per-block retarget factor: a tip's target is at most the served one × step
	nsps      map[string]*nspTips
	order     []string // NSPs in first-report order
	pool      map[[32]byte]*pooled
	liars     map[string]bool
	powChecks int
	cands     []candidate // scratch of ahead
}

type pooled struct {
	header  []byte
	refs    int  // NSP windows holding it
	checked bool // its work was hashed (once)
	met     bool // and met its bits
}

type candidate struct {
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
// The view takes the chain's per-block retarget factor DefaultRetargetStep; SetRetargetStep sets the chain's own.
func NewTips(c types.Chain, algorithm string) *Tips {
	return &Tips{chain: c, algorithm: algorithm, step: DefaultRetargetStep, nsps: map[string]*nspTips{}, pool: map[[32]byte]*pooled{}, liars: map[string]bool{}}
}

// SetRetargetStep sets the chain's per-block retarget factor (at least 1): a tip's target may be at most the served
// target × step.
func (t *Tips) SetRetargetStep(step uint32) { t.step = max(step, 1) }

// DefaultRetargetStep is the per-block retarget factor a chain's tip may differ from the served target by when its
// registry gives none (SNP-07 §Heartbeat).
const DefaultRetargetStep = 4

// Report records a KIND_CONNECTED header of the NSP nsp (its announcer): a backfilled one or a new tip; its latest
// report is its latest tip, and a block reported again moves to the top. ErrTipWork for a header not of 80 bytes.
// Call Refresh on every source's Freshness after.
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
	t.remove(n, b)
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

func (t *Tips) remove(n *nspTips, b [32]byte) {
	for i, h := range n.hashes {
		if h == b {
			n.headers = append(n.headers[:i:i], n.headers[i+1:]...)
			n.hashes = append(n.hashes[:i:i], n.hashes[i+1:]...)
			t.drop(b)
			return
		}
	}
}

// Disconnect records nsp's KIND_DISCONNECTED of block: the header leaves its entry (its latest tip is then the one
// reported before).
func (t *Tips) Disconnect(nsp string, block [32]byte) {
	if n, ok := t.nsps[nsp]; ok {
		t.remove(n, block)
	}
}

// Forget drops nsp's entry: its ChainEvents stream closed or the NSP is no longer followed.
func (t *Tips) Forget(nsp string) {
	n, ok := t.nsps[nsp]
	if !ok {
		return
	}
	for _, h := range n.hashes {
		t.drop(h)
	}
	delete(t.nsps, nsp)
	delete(t.liars, nsp)
	for i, o := range t.order {
		if o == nsp {
			t.order = append(t.order[:i:i], t.order[i+1:]...)
			break
		}
	}
}

// PowChecks is how many proofs of work the view has hashed (each header at most once while it is held).
func (t *Tips) PowChecks() int { return t.powChecks }

// Pooled is how many distinct headers the view holds (at most TipWindow per NSP).
func (t *Tips) Pooled() int { return len(t.pool) }

func headerPrev(h []byte) (p [32]byte) { copy(p[:], h[4:36]); return }

// worked reports whether the pooled header b meets its own bits and is no AuxPoW header (its work, if any, is not
// in the header): hashed once while held, the verdict kept with the header.
func (t *Tips) worked(b [32]byte) bool {
	p, ok := t.pool[b]
	if !ok {
		return false
	}
	var h snp02.Header
	copy(h[:], p.header)
	if t.chain.AuxPoWFlag != 0 && h.Version()&int32(t.chain.AuxPoWFlag) != 0 {
		return false
	}
	if !p.checked {
		p.checked = true
		t.powChecks++
		pw, err := snp02.ParentHash(t.algorithm, &h)
		p.met = err == nil && snp02.IsBlock(pw, h.Bits())
	}
	return p.met
}

// auxPoW reports whether the pooled header b carries the chain's AuxPoW version flag.
func (t *Tips) auxPoW(b [32]byte) bool {
	var h snp02.Header
	copy(h[:], t.pool[b].header)
	return t.chain.AuxPoWFlag != 0 && h.Version()&int32(t.chain.AuxPoWFlag) != 0
}

// plausible reports whether bits' target is no easier than the served bits' target × the chain's step.
func (t *Tips) plausible(bits, served uint32) bool {
	bt, st := snp02.CompactTarget(bits), snp02.CompactTarget(served)
	if bt.Sign() <= 0 || st.Sign() <= 0 {
		return false
	}
	return bt.Cmp(new(big.Int).Mul(st, big.NewInt(int64(t.step)))) <= 0
}

// inAncestry reports whether b is the served prev or an ancestor of it that self's own entry links through headers
// that meet their own bits: a header without its work ends the ancestry there.
func (t *Tips) inAncestry(self string, prev, b [32]byte) bool {
	if b == prev {
		return true
	}
	n, ok := t.nsps[self]
	if !ok {
		return false
	}
	cur := prev
	for steps := 0; steps < len(n.hashes); steps++ {
		i := slices.Index(n.hashes, cur)
		if i < 0 || !t.worked(cur) {
			return false
		}
		cur = headerPrev(n.headers[i])
		if cur == b {
			return true
		}
	}
	return false
}

// ahead reports whether TipQuorum other NSPs' latest tips are one block outside the source's ancestry that meets
// its own plausible bits (see Tips). A source with no own entry is never owed by it.
func (t *Tips) ahead(self string, prev [32]byte, bits uint32) bool {
	if _, ok := t.nsps[self]; !ok {
		return false
	}
	cands := t.cands[:0]
	for _, name := range t.order {
		n := t.nsps[name]
		if name == self || t.liars[name] || len(n.hashes) == 0 {
			continue
		}
		tip := n.hashes[len(n.hashes)-1]
		found := false
		for i := range cands {
			if cands[i].hash == tip {
				cands[i].n++
				found = true
			}
		}
		if !found {
			cands = append(cands, candidate{tip, 1})
		}
	}
	t.cands = cands
	owed := false
	for _, c := range cands {
		if c.n < TipQuorum || t.inAncestry(self, prev, c.hash) || t.auxPoW(c.hash) {
			continue
		}
		var h snp02.Header
		copy(h[:], t.pool[c.hash].header)
		if !t.plausible(h.Bits(), bits) {
			continue
		}
		if t.worked(c.hash) {
			owed = true
			continue
		}
		for _, name := range t.order { // a tip without the work of its own bits: its NSPs lie
			if n := t.nsps[name]; name != self && len(n.hashes) > 0 && n.hashes[len(n.hashes)-1] == c.hash {
				t.liars[name] = true
			}
		}
	}
	return owed
}

// has reports whether nsp has an entry.
func (t *Tips) has(nsp string) bool {
	_, ok := t.nsps[nsp]
	return ok
}

// empty reports whether no NSP reported anything.
func (t *Tips) empty() bool { return len(t.nsps) == 0 }

// Freshness applies SNP-07 §Heartbeat's stale rules to one source (an endpoint): one per source, kept across the
// source's reopens (Reopen). Feed it every Full (Template) and Heartbeat of the source's stream in arrival order, and
// Refresh after the shared Tips view changed; ask Stale (leave the source), Proven (the failover rank) and Clean
// (return to it). It is pure: every time is the caller's. An AuxDelta needs no call.
type Freshness struct {
	chain     types.Chain
	algorithm string    // the group's -aux algorithm (the Tips view it watches hashes with its own, the same)
	tips      *Tips     // the NSPs' tips (Watch); nil: none
	self      string    // the source's own NSP in tips ("" none: its ancestry is its prev_block alone)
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

// Self names the source's own NSP (its announcer) in the watched Tips: its entry gives the known ancestry of the
// served prev_block, and its tip never counts against it.
func (f *Freshness) Self(nsp string) { f.self = nsp }

// Watch shares the view t of the NSPs' tips with this source's rules (rule 2's cross-source part), at at.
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
	return f.tips != nil && f.tips.ahead(f.self, f.prev, f.bits)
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
	if f.proven && (f.tips == nil || f.tips.empty() || f.tips.has(f.self)) {
		return nil
	}
	return ErrStreamUnproven // no heartbeat proof yet, or no own ChainEvents entry while others report
}

// Clean reports whether the client may return to the source at now (the failback rule): not stale, proven, and
// owing nothing at all. The proof needs a heartbeat, 10 s after the stream's first Full at the earliest, so a
// recovered source is out for at least one heartbeat interval.
func (f *Freshness) Clean(now time.Time) bool {
	return f.Stale(now) == nil && f.Unproven() == nil && f.owedSince.IsZero()
}
