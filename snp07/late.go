package snp07

import (
	"errors"
	"time"

	"github.com/soprinter/go-sharenote/v3/snp07/snp07v1"
	"github.com/soprinter/go-sharenote/v3/types"
)

// Late timing (SNP-07 §Late).
const (
	// LateGrace is how long a source may be late before the client may leave it for one on the same tip; it doubles
	// per flap of the source, up to LateGraceCap (LateGraceFor).
	LateGrace    = time.Second
	LateGraceCap = 30 * time.Second
)

// ErrTemplateLate is the stale verdict of a source late for StaleAfter (SNP-07 §Late).
var ErrTemplateLate = errors.New("snp07: the source named a parent tip and has served no template on it for 30 s")

// LateGraceFor is the late grace of a source with flaps flaps in the client's memory: LateGrace doubling per flap, at
// most LateGraceCap.
func LateGraceFor(flaps int) time.Duration {
	d := LateGrace
	for ; flaps > 0 && d < LateGraceCap; flaps-- {
		d *= 2
	}
	return min(d, LateGraceCap)
}

// Lateness applies SNP-07 §Late to one source (an endpoint): one per source, kept across its reopens. A source is late
// from the moment its own ChainEvents make the newest template it served unmineable (the tip rule: its prev_block is a
// block it named, and no longer its viewed tip) until it serves a template the tip rule lets be mined. Only the source's
// own parent events and templates are read: no other source makes one late. A template ahead of its event is not late.
// Feed it every parent ChainEvent and every Full taken, in arrival order; it is pure: every time is the caller's. Its
// memory is the tip rule's (KnownBlocks of one chain).
type Lateness struct {
	parent types.ChainID
	tips   *TipTracker
	viewed bool     // the stream's ChainEvents named a tip since the (re)open or resync
	served bool     // the stream served a template
	prev   [32]byte // its newest template's prev_block
	due    bool     // a template the tip rule lets be mined, or could not judge yet, came since the debt began

	since time.Time
	grace time.Duration
	tip   [32]byte // the tip it is late on, the newest it named meanwhile
}

// NewLateness starts the rule for a source whose streams mine the parent chain parent, in reg (nil: types.Default()).
func NewLateness(reg *types.Registry, parent types.ChainID) *Lateness {
	if reg == nil {
		reg = types.Default()
	}
	return &Lateness{parent: parent, tips: NewTipTracker(reg, parent, "")}
}

// Reopen records a new session of the source (both streams): its view and templates start anew, the debt is kept — a
// reopen cures none; a template on the new session's own view ends it.
func (l *Lateness) Reopen() {
	l.Resync()
	l.served, l.due = false, false
}

// Resync records that the source's ChainEvents alone were reopened: the view is forgotten, the resync's events replace
// it; the debt is kept.
func (l *Lateness) Resync() {
	l.tips.Reset()
	l.viewed = false
}

// Event takes one ChainEvent at at, flaps the source's flaps then; another chain's, or an unknown kind, is ignored.
func (l *Lateness) Event(ev *snp07v1.ChainEvent, flaps int, at time.Time) error {
	if types.ChainID(ev.GetChain()) != l.parent || (ev.GetKind() != snp07v1.ChainEvent_KIND_CONNECTED && ev.GetKind() != snp07v1.ChainEvent_KIND_DISCONNECTED) {
		return nil
	}
	if err := l.tips.Apply(ev, at); err != nil {
		return err
	}
	l.viewed = l.tips.chains[l.parent] != nil
	l.update(flaps, at)
	return nil
}

// Template takes a Full on prev_block prev at at (an AuxDelta keeps its base's parent: no call).
func (l *Lateness) Template(prev [32]byte, flaps int, at time.Time) {
	l.served, l.prev = true, prev
	l.due = !l.viewed || l.tips.Mineable(l.parent, prev)
	l.update(flaps, at)
}

func (l *Lateness) update(flaps int, at time.Time) {
	if !l.served || !l.viewed {
		return
	}
	mineable := l.tips.Mineable(l.parent, l.prev)
	switch {
	case !mineable:
		if l.since.IsZero() {
			l.since, l.grace = at, LateGraceFor(flaps)
		}
		l.due = false // a later return of the view to it brings no work back: the client dropped it
		l.tip = l.tips.chains[l.parent].block
	case !l.since.IsZero() && l.due:
		l.since, l.grace, l.tip = time.Time{}, 0, [32]byte{}
	case !l.since.IsZero():
		l.tip = l.tips.chains[l.parent].block
	}
}

// Late reports whether the source is late, since when, and the tip it named without a template on it.
func (l *Lateness) Late() (since time.Time, tip [32]byte, ok bool) {
	return l.since, l.tip, !l.since.IsZero()
}

// Grace is the running debt's grace (0: none runs): fixed when it began, so a flap counted meanwhile moves nothing.
func (l *Lateness) Grace() time.Duration { return l.grace }

// Overdue reports whether the source is late past its grace at now: the client may leave it for a source on the tip
// it named, or on a child of it.
func (l *Lateness) Overdue(now time.Time) bool {
	return !l.since.IsZero() && now.Sub(l.since) >= l.grace
}

// Stale returns ErrTemplateLate once the source has been late for StaleAfter at now, else nil.
func (l *Lateness) Stale(now time.Time) error {
	if !l.since.IsZero() && now.Sub(l.since) >= StaleAfter {
		return ErrTemplateLate
	}
	return nil
}

// Work is the tip of the source's own view, that tip's parent (zero: unknown) and its newest template's prev_block, as
// its present streams say them: ok once both streams said theirs and the source is not late.
func (l *Lateness) Work() (tip, tipPrev, prev [32]byte, ok bool) {
	if !l.viewed || !l.served || !l.since.IsZero() {
		return tip, tipPrev, prev, false
	}
	t := l.tips.chains[l.parent]
	return t.block, t.prev, l.prev, true
}
