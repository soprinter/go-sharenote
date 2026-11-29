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
	// ErrStreamUnproven: no heartbeat with a tip age within the bound since the stream opened — the source has not
	// shown yet that its node follows the chain.
	ErrStreamUnproven = errors.New("snp07: no heartbeat within the tip-age bound since the stream opened")
)

// Tip verdicts (Freshness.Tip): a tip of another source counts only with the chain's work on a block the client
// knows.
var (
	// ErrTipWork: the header is not 80 bytes, its bits are not the served template's, or its proof of work does not
	// meet them.
	ErrTipWork = errors.New("snp07: a tip's header does not carry the served template's bits and their work")
	// ErrTipUnlinked: the header's prev_block is no block the client knows on the served chain.
	ErrTipUnlinked = errors.New("snp07: a tip's prev_block is no block the client knows on the served chain")
)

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

// MaxKnownBlocks bounds the blocks Freshness keeps to link another source's tip to (served parents and counted
// tips), oldest forgotten first.
const MaxKnownBlocks = 16

type knownBlock struct {
	hash   [32]byte
	height uint64
}

// Freshness applies SNP-07 §Heartbeat's stale rules to one source (an endpoint): one per source, kept across the
// source's reopens (Reopen). Feed it every Full (Template), Heartbeat, tip of another source (Tip, checked here) and
// disconnected block (Disconnect), in arrival order, and ask Stale (leave the source) and Clean (return to it). It is
// pure: every time is the caller's. An AuxDelta needs no call — it neither proves liveness nor moves the parent.
type Freshness struct {
	chain     types.Chain
	algorithm string    // the group's -aux algorithm: a tip's work is the parent work of the block check
	live      time.Time // the stream's open, or its last Full or Heartbeat
	served    uint64    // the served template's height; 0 before the first Full
	prev      [32]byte  // the served template's prev_block
	bits      uint32    // the served template's bits: the work another source's tip must carry
	own       *Heartbeat
	proven    bool         // a heartbeat within the tip-age bound since the (re)open
	aged      bool         // the last heartbeat's tip_age passed the bound
	agedAt    uint64       // that heartbeat's tip height
	known     []knownBlock // served parents and counted tips, to link a tip to
	tips      []knownBlock // counted tips of other sources, current (a disconnect removes one)
	owedSince time.Time    // zero: nothing owed
}

// NewFreshness starts the rules for a source whose stream opened at opened, on the parent chain c (its target
// interval and block hash) of a group mined under the -aux algorithm algorithm (a tip's work). The stream is
// unproven until its first heartbeat within the tip-age bound.
func NewFreshness(c types.Chain, algorithm string, opened time.Time) *Freshness {
	return &Freshness{chain: c, algorithm: algorithm, live: opened}
}

// Reopen records a new stream to the same source at at: it is unproven again and silent from at; every debt, tip and
// tip age is kept — a reopen cures none of them (SNP-07 §Heartbeat: a client reopens only a silent stream).
func (f *Freshness) Reopen(at time.Time) {
	f.live, f.proven = at, false
}

func (f *Freshness) know(b knownBlock) {
	for _, k := range f.known {
		if k.hash == b.hash {
			return
		}
	}
	if len(f.known) == MaxKnownBlocks {
		f.known = f.known[1:]
	}
	f.known = append(f.known, b)
}

// owes reports whether the served template is behind what is known: the stream's own heartbeat names a tip at or
// above the template's height, or at its parent's height but another block than its prev_block, or a counted tip
// of another source is at or above the template's height.
func (f *Freshness) owes() bool {
	if f.served == 0 {
		return false
	}
	if h := f.own; h != nil && (h.Height >= f.served || (h.Height+1 == f.served && h.Tip != f.prev)) {
		return true
	}
	for _, t := range f.tips {
		if t.height >= f.served {
			return true
		}
	}
	return false
}

// update starts or settles the owed timer after an event at at.
func (f *Freshness) update(at time.Time) {
	switch {
	case !f.owes():
		f.owedSince = time.Time{}
	case f.owedSince.IsZero():
		f.owedSince = at
	}
}

// Template records a Full of height height (Full.height: its parent's + 1) on prev_block prev with bits bits, at
// at. A template on the tip every source names, or a newer one, settles the debt; one on a tip newer than an aged
// heartbeat's clears the tip age; one on an older tip settles nothing.
func (f *Freshness) Template(height uint64, prev [32]byte, bits uint32, at time.Time) {
	f.live, f.served, f.prev, f.bits = at, height, prev, bits
	if height > 0 {
		f.know(knownBlock{prev, height - 1})
	}
	if f.aged && height > f.agedAt+1 {
		f.aged = false
	}
	f.update(at)
}

// Heartbeat records the stream's heartbeat at at: its tip replaces the last one (a reorg to a shorter branch lowers
// it), and a tip age within the bound proves the stream.
func (f *Freshness) Heartbeat(h *Heartbeat, at time.Time) {
	c := *h
	f.live, f.own = at, &c
	f.aged = time.Duration(h.TipAge)*time.Second > TipAgeBound(f.chain.TargetInterval)
	f.agedAt = h.Height
	if !f.aged {
		f.proven = true
	}
	f.update(at)
}

// Tip records a parent tip of another source (another endpoint or NSP, or the client's own node) at at, by its
// 80-byte header. It counts — and may make the stream owe — only when the header carries the served template's bits
// and meets them (ErrTipWork) and its prev_block is a block the client knows on the served chain (ErrTipUnlinked):
// its height is that block's + 1, never a claimed one, so a lie costs a block of the chain's own work.
func (f *Freshness) Tip(header []byte, at time.Time) error {
	if len(header) != snp02.HeaderSize || f.served == 0 {
		return ErrTipWork
	}
	var h snp02.Header
	copy(h[:], header)
	if h.Bits() != f.bits {
		return ErrTipWork
	}
	pw, err := snp02.ParentHash(f.algorithm, &h)
	if err != nil || !snp02.IsBlock(pw, f.bits) {
		return ErrTipWork
	}
	prev := h.PrevBlock()
	var parent *knownBlock
	for i := range f.known {
		if f.known[i].hash == prev {
			parent = &f.known[i]
		}
	}
	if parent == nil {
		return ErrTipUnlinked
	}
	b, err := f.chain.BlockHash(header)
	if err != nil {
		return ErrTipWork
	}
	t := knownBlock{b, parent.height + 1}
	f.know(t)
	for _, x := range f.tips {
		if x.hash == b {
			return nil
		}
	}
	if len(f.tips) == MaxKnownBlocks {
		f.tips = f.tips[1:]
	}
	f.tips = append(f.tips, t)
	f.update(at)
	return nil
}

// Disconnect records that block was disconnected (a ChainEvent KIND_DISCONNECTED of the source that sent it, or the
// client's own node) at at: a tip of it no longer counts.
func (f *Freshness) Disconnect(block [32]byte, at time.Time) {
	for i, t := range f.tips {
		if t.hash == block {
			f.tips = append(f.tips[:i:i], f.tips[i+1:]...)
			break
		}
	}
	for i, k := range f.known {
		if k.hash == block {
			f.known = append(f.known[:i:i], f.known[i+1:]...)
			break
		}
	}
	f.update(at)
}

// Stale returns why the client leaves the source at now — ErrStreamSilent, ErrStreamOwed, ErrTipAge,
// ErrStreamUnproven, the first that holds — or nil.
func (f *Freshness) Stale(now time.Time) error {
	switch {
	case now.Sub(f.live) >= StaleAfter:
		return ErrStreamSilent
	case !f.owedSince.IsZero() && now.Sub(f.owedSince) >= StaleAfter:
		return ErrStreamOwed
	case f.aged:
		return ErrTipAge
	case !f.proven:
		return ErrStreamUnproven
	}
	return nil
}

// Clean reports whether the client may return to the source at now (the failback rule): not stale and owing
// nothing at all. The proof needs a heartbeat, which comes 10 s after the stream's first Full at the earliest, so a
// recovered source is out for at least one heartbeat interval.
func (f *Freshness) Clean(now time.Time) bool {
	return f.Stale(now) == nil && f.owedSince.IsZero()
}
