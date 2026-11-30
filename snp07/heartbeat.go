package snp07

import (
	"bytes"
	"errors"
	"time"

	"github.com/soprinter/go-sharenote/v3/snp07/snp07v1"
	"github.com/soprinter/go-sharenote/v3/types"
	"google.golang.org/protobuf/encoding/protowire"
)

// Heartbeat timing (SNP-07 §Heartbeat).
const (
	// HeartbeatEvery is when an NSP sends a Heartbeat: this long after the stream's last Heartbeat, its first Full or
	// a Full on a new tip, never sooner (a fee refresh on the same tip and an AuxDelta do not count, SPEC1-22).
	HeartbeatEvery = 10 * time.Second
	// StaleAfter is how long a stream may go without a Heartbeat, its first Full or a Full on a new tip, or owe a
	// template, before it is stale.
	StaleAfter = 30 * time.Second
	// TipAgeIntervals and TipAgeFloor make a chain's normal tip-age bound: max(TipAgeIntervals × its target interval,
	// TipAgeFloor).
	TipAgeIntervals = 12
	TipAgeFloor     = 600 * time.Second
	// FailbackFloor is the least failback hold: a source that was stream-owed is returned to only after
	// max(its target interval, FailbackFloor) owing nothing (FailbackHold).
	FailbackFloor = 60 * time.Second
	// BlindReopens, ReopenBackoffFloor and ReopenBackoffCap: after BlindReopens reopens of a source with no proof
	// since, the client waits ReopenBackoffFloor before the next, doubling per reopen up to ReopenBackoffCap; a
	// proof resets it (Freshness.ReopenBackoff).
	BlindReopens       = 3
	ReopenBackoffFloor = 30 * time.Second
	ReopenBackoffCap   = 10 * time.Minute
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
	ErrStreamSilent = errors.New("snp07: no Heartbeat, first Full nor Full on a new tip on the stream for 30 s")
	ErrStreamOwed   = errors.New("snp07: the stream has owed a template on another parent tip for 30 s")
	ErrTipAge       = errors.New("snp07: the NSP's parent tip is older than the chain's normal bound")
	// ErrStreamUnproven: no heartbeat within the tip-age bound nor a template on a new tip within StaleAfter of the
	// stream's first Full while unproven — a rank (Freshness.Unproven) until then, then a stale verdict.
	ErrStreamUnproven = errors.New("snp07: no heartbeat within the tip-age bound nor a template on a new tip for 30 s")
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

// FailbackHold is how long a source that was stream-owed must owe nothing before the client returns to it:
// max(interval, FailbackFloor). A block comes about once an interval, so a builder late on every block owes again
// before the hold ends and the group stays on its failover source instead of moving back and forth on every block.
func FailbackHold(interval time.Duration) time.Duration {
	return max(interval, FailbackFloor)
}

// Freshness applies SNP-07 §Heartbeat's stale rules to one source (an endpoint): one per source, kept across the
// source's reopens (Reopen). Feed it every Full (Template) and Heartbeat of the source's stream in arrival order; ask
// Stale (leave the source), Unproven (the failover rank: fresh, then unproven, then stale) and Clean (return to it).
// It is pure: every time is the caller's. An AuxDelta needs no call. v1 checks the source's own stream only: a source
// whose heartbeats and templates lie consistently is not caught (a source sending only Fulls on one tip, never a
// heartbeat, is stream-unproven); the independent tip check is SPEC-2's header follower in the family drivers.
type Freshness struct {
	chain     types.Chain
	since     time.Time // the unproven clock: the first Full while unproven, kept across an unproven reopen; zero: not started
	live      time.Time // the stream's open, or its last Heartbeat, first Full or Full on a new tip (a fee refresh does not count)
	opening   bool      // a new stream: its first Full is life even on the served tip
	served    uint64    // the served template's height; 0 before the first Full
	prev      [32]byte  // the served template's prev_block
	own       *Heartbeat
	ownFresh  bool   // the own heartbeat speaks for the served tip
	proven    bool   // since the (re)open: a heartbeat within the tip-age bound, or a template on a new tip
	aged      bool   // the last heartbeat's tip_age passed the bound
	agedAt    uint64 // that heartbeat's tip height
	owedSince time.Time
	held      time.Time // the end of a debt that reached StaleAfter: failback waits FailbackHold from it
	blind     int       // reopens since the last proof (ReopenBackoff)
}

// NewFreshness starts the rules for a source whose stream opened at opened, on the parent chain c (its target
// interval). The stream is unproven until a heartbeat within the tip-age bound, or a template on a new tip; the
// unproven clock starts at its first Full (an honest NSP's heartbeat is due HeartbeatEvery after it).
func NewFreshness(c types.Chain, opened time.Time) *Freshness {
	return &Freshness{chain: c, live: opened, opening: true}
}

// Reopen records every new stream to the same source at at — after stream-silent, or after the stream ended: it is
// unproven again and silent from at, and its first Full is life even on the served tip (the NSP's heartbeat timer
// starts there); every debt, tip age and failback hold is kept — a reopen cures none. The unproven clock restarts (at
// the next Full) only when the stream was proven: a source still unproven keeps its clock, so reopening it never
// postpones stream-unproven.
func (f *Freshness) Reopen(at time.Time) {
	if f.proven {
		f.since = time.Time{}
	}
	f.live, f.proven, f.opening = at, false, true
	f.blind++
}

// ReopenBackoff is how long the client waits, once the source is stream-silent, before it reopens the stream: none
// for the first BlindReopens reopens with no proof since, then ReopenBackoffFloor doubling per reopen up to
// ReopenBackoffCap. A proof resets it, so an honest source that reconnects is reopened at once.
func (f *Freshness) ReopenBackoff() time.Duration {
	if f.blind < BlindReopens {
		return 0
	}
	d := ReopenBackoffFloor
	for i := BlindReopens; i < f.blind && d < ReopenBackoffCap; i++ {
		d *= 2
	}
	return min(d, ReopenBackoffCap)
}

// owes reports whether the stream's own heartbeat, speaking for the served template, names another tip than its
// parent: (height, tip) ≠ (template height − 1, prev_block), any height, any branch.
func (f *Freshness) owes() bool {
	h := f.own
	return f.served != 0 && h != nil && f.ownFresh && (h.Height+1 != f.served || h.Tip != f.prev)
}

func (f *Freshness) update(at time.Time) {
	switch {
	case !f.owes():
		if !f.owedSince.IsZero() && at.Sub(f.owedSince) >= StaleAfter {
			f.held = at
		}
		f.owedSince = time.Time{}
	case f.owedSince.IsZero():
		f.owedSince = at
	}
}

// Template records a Full of height height (Full.height: its parent's + 1) on prev_block prev at at. A template on
// another tip than the one served proves the stream (its node follows the chain) and leaves the old heartbeat behind;
// a fee refresh on the same tip keeps the heartbeat and its debt, and is no sign of life: the NSP's heartbeat timer
// runs through it (SPEC1-22), so a refresh-only stream without heartbeats is stream-silent. A stream's first Full is
// life even on the served tip (the NSP's timer starts there, SPEC1-22b).
func (f *Freshness) Template(height uint64, prev [32]byte, at time.Time) {
	if height != f.served || prev != f.prev {
		if f.served != 0 {
			f.proven, f.blind = true, 0
		}
		f.ownFresh = false
		f.live = at
	}
	if f.opening {
		f.live, f.opening = at, false
	}
	if !f.proven && f.since.IsZero() {
		f.since = at
	}
	f.served, f.prev = height, prev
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
		f.proven, f.blind = true, 0
	}
	f.update(at)
}

// Stale returns why the client leaves the source at now — ErrStreamSilent, ErrStreamOwed, ErrTipAge,
// ErrStreamUnproven (unproven for StaleAfter since its first Full: never a steady state), the first that holds —
// or nil.
func (f *Freshness) Stale(now time.Time) error {
	switch {
	case now.Sub(f.live) >= StaleAfter:
		return ErrStreamSilent
	case !f.owedSince.IsZero() && now.Sub(f.owedSince) >= StaleAfter:
		return ErrStreamOwed
	case f.aged:
		return ErrTipAge
	case !f.proven && !f.since.IsZero() && now.Sub(f.since) >= StaleAfter:
		return ErrStreamUnproven
	}
	return nil
}

// Unproven returns ErrStreamUnproven while the stream has no proof since it (re)opened, else nil. For failover an
// unproven source ranks below a fresh one and above a stale one; it blocks the return to it (Clean), and StaleAfter
// after its first Full it is stale.
func (f *Freshness) Unproven() error {
	if f.proven {
		return nil
	}
	return ErrStreamUnproven
}

// Clean reports whether the client may return to the source at now (the failback rule): not stale, proven, owing
// nothing at all, and — after a debt that reached stream-owed — owing nothing for FailbackHold. The proof needs a
// heartbeat (10 s after the stream's first Full at the earliest) or a template on a new tip; the hold keeps a builder
// late on every block from moving the group back and forth on every block (it moves once and stays).
func (f *Freshness) Clean(now time.Time) bool {
	return f.Stale(now) == nil && f.proven && f.owedSince.IsZero() &&
		(f.held.IsZero() || now.Sub(f.held) >= FailbackHold(f.chain.TargetInterval))
}
