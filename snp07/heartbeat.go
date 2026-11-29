package snp07

import (
	"bytes"
	"errors"
	"time"

	"github.com/soprinter/go-sharenote/v3/snp07/snp07v1"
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
	ErrStreamOwed   = errors.New("snp07: the stream has owed a template on a newer parent tip for 30 s")
	ErrTipAge       = errors.New("snp07: the NSP's parent tip is older than the chain's normal bound")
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
	if s.lastID == nil {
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

// Freshness applies SNP-07 §Heartbeat's stale rules to one stream: feed it every Full (Template), Heartbeat and
// confirmed parent tip learned from another source (Tip), in arrival order, and ask Stale. It is pure: every time
// is the caller's. An AuxDelta needs no call — it neither proves liveness nor moves the parent.
type Freshness struct {
	interval  time.Duration // the parent's target interval (the registry)
	live      time.Time     // the stream's open, or its last Full or Heartbeat
	served    uint64        // the served template's height; 0 before the first Full
	known     uint64        // the highest parent tip height known, from any source
	owedSince time.Time     // zero: no template owed
	aged      bool          // the last heartbeat's tip_age passed the bound
	agedAt    uint64        // that heartbeat's tip height
}

// NewFreshness starts the rules for a stream opened at opened on a parent of target interval interval.
func NewFreshness(interval time.Duration, opened time.Time) *Freshness {
	return &Freshness{interval: interval, live: opened}
}

// owe starts the owed timer at at when a tip above the served template's parent is known.
func (f *Freshness) owe(at time.Time) {
	if f.served > 0 && f.known >= f.served && f.owedSince.IsZero() {
		f.owedSince = at
	}
}

// Template records a Full of height height (Full.height: the parent tip it builds on + 1) at at: a template on every
// known tip or a newer one settles the debt, one on a tip newer than an aged heartbeat's clears the tip age; one on
// an older tip settles nothing.
func (f *Freshness) Template(height uint64, at time.Time) {
	f.live, f.served = at, height
	if height > f.known {
		f.owedSince = time.Time{}
	}
	if f.aged && height > f.agedAt+1 { // a template on a newer tip than the aged one
		f.aged = false
	}
	f.owe(at)
}

// Heartbeat records a heartbeat at at.
func (f *Freshness) Heartbeat(h *Heartbeat, at time.Time) {
	f.live = at
	f.known = max(f.known, h.Height)
	f.aged = time.Duration(h.TipAge)*time.Second > TipAgeBound(f.interval)
	f.agedAt = h.Height
	f.owe(at)
}

// Tip records a confirmed parent tip (SNP-07 §Chain events) at height that the client learned at at from another
// source: another endpoint or NSP, or its own node.
func (f *Freshness) Tip(height uint64, at time.Time) {
	f.known = max(f.known, height)
	f.owe(at)
}

// Stale returns why the stream is stale at now — ErrStreamSilent, ErrStreamOwed, ErrTipAge, the first that holds —
// or nil while it is fresh.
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
