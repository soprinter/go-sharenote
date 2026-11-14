package snp08

import (
	"bytes"
	"errors"
	"fmt"
	"math/big"
	"slices"

	"github.com/ohstr/nmilat/nip01"
	"github.com/soprinter/go-sharenote/v3/internal/evt"
	"github.com/soprinter/go-sharenote/v3/snp01"
)

// Config is a rig's operator settings.
type Config struct {
	// Owners maps each owner key (hex) to its rank; a higher rank is served first.
	Owners map[string]int
	// Algorithms are the ids the rig mines; with more than one, an ask without g is refused.
	Algorithms []string
	// DefaultZ is the rig's share size, the Z-bit of asks without z.
	DefaultZ snp01.ZBit
	// MaxQueue bounds the live asks (queued or running); 0 means unbounded.
	MaxQueue int
	// MaxAhead is the furthest expiration ahead of now the rig accepts, in seconds; 0 means no limit.
	MaxAhead int64
}

// Entry is the rig's record of one ask: (Owner, D), the version applied, the resolved fields and the progress.
type Entry struct {
	Owner, D string
	Arrival  uint64
	State    State
	Reason   Reason // of a failed ask, or of a refused first version
	Version  Ask    // the version applied
	G        string
	Z        snp01.ZBit
	Identity string
	Want     *big.Int // weight of want; nil mines until expiration
	Progress Progress
}

func (e *Entry) live() bool { return e.State == Queued || e.State == Running }

// Effect is what Apply decided for one received ask rumor.
type Effect int

// The effects.
const (
	// Silent: the rumor is dropped without answer — not from an owner, received expired for no held ask, or not
	// newer than the version applied.
	Silent Effect = iota
	// AnswerFinal: the ask is final; the rig answers with its final status again.
	AnswerFinal
	// Refuse: the version is refused with Reason. A refused first version becomes a final entry (Next), except
	// queue-full, which is not kept so the owner may send the ask again; a refused later version leaves the ask as
	// it was (Next is nil).
	Refuse
	// Accept: the version is applied; Next is the updated or new entry.
	Accept
	// Cancel: the version is applied and its expiration has passed: the ask ends expired.
	Cancel
)

// Decision is Apply's result.
type Decision struct {
	Effect  Effect
	Reason  Reason
	Version Ask    // the received version (partial when its tags are invalid)
	Next    *Entry // the entry after the decision, for Refuse (first version), Accept and Cancel
}

// Apply decides what one received kind:1728 rumor does to the ask it names — SNP-08 §Versions, §Lifecycle and
// §Expiration, without the queue: the author must be an owner; a rumor without a valid d (64 lowercase hex) or
// expiration (ParseExpiration) is dropped, since no status could name it and nothing would bound keeping it; a rumor
// received expired is dropped unless it
// updates a held ask; a final ask answers with its final status again; an older or equal version is ignored; tags
// must be valid; g resolves against the rig's algorithms; b, g and identity are fixed; expiration may be bounded
// (over-limit); a new ask is refused queue-full when live already holds MaxQueue asks. cur is the held entry or nil.
// Apply is pure: it never modifies cur.
func Apply(cfg *Config, cur *Entry, rumor *nip01.Event, now int64, live int) Decision {
	if rumor.Kind != KindAsk {
		return Decision{Effect: Silent}
	}
	if _, owner := cfg.Owners[rumor.PubKey]; !owner {
		return Decision{Effect: Silent}
	}
	d, exp, hasExp := peek(rumor)
	if !evt.IsHex64(d) || !hasExp {
		return Decision{Effect: Silent}
	}
	v, perr := ParseAsk(rumor)
	v.D, v.Expiration = d, exp // a refused first version is kept until its expiration
	if exp <= now && cur == nil {
		return Decision{Effect: Silent, Version: v}
	}
	if cur != nil && cur.State.Final() {
		return Decision{Effect: AnswerFinal, Version: v}
	}
	if cur != nil && !v.Newer(cur.Version) {
		return Decision{Effect: Silent, Version: v}
	}
	refuse := func(r Reason) Decision {
		dec := Decision{Effect: Refuse, Reason: r, Version: v}
		if cur == nil && r != ReasonQueueFull {
			dec.Next = &Entry{Owner: v.Owner, D: d, State: Refused, Reason: r, Version: v}
		}
		return dec
	}
	if perr != nil {
		return refuse(ReasonInvalidTag)
	}
	g := v.G
	if g == "" {
		if len(cfg.Algorithms) != 1 {
			return refuse(ReasonAmbiguousAlgorithm)
		}
		g = cfg.Algorithms[0]
	}
	if !slices.Contains(cfg.Algorithms, g) {
		return refuse(ReasonUnsupportedAlgorithm)
	}
	next := Entry{Owner: v.Owner, D: v.D, State: Queued, Version: v, G: g, Z: cfg.DefaultZ, Identity: v.Identity}
	if next.Identity == "" {
		next.Identity = v.Owner
	}
	if v.Z != nil {
		next.Z = *v.Z
	}
	if v.Want != nil {
		next.Want = v.Want.Weight()
	}
	if cur != nil && (!bytes.Equal(v.Binding, cur.Version.Binding) || g != cur.G || next.Identity != cur.Identity) {
		return refuse(ReasonImmutable)
	}
	if cfg.MaxAhead > 0 && v.Expiration-now > cfg.MaxAhead {
		return refuse(ReasonOverLimit)
	}
	if cur != nil {
		next.Arrival, next.State, next.Progress = cur.Arrival, cur.State, cur.Progress
	} else if cfg.MaxQueue > 0 && live >= cfg.MaxQueue {
		return refuse(ReasonQueueFull)
	}
	if v.Expiration <= now {
		next.State = Expired
		return Decision{Effect: Cancel, Version: v, Next: &next}
	}
	return Decision{Effect: Accept, Version: v, Next: &next}
}

// peek reads d and expiration before the other tags: the rig needs them to find the ask, to drop a rumor received
// expired whatever its other tags, and to keep a refused first version until its expiration.
func peek(r *nip01.Event) (d string, exp int64, ok bool) {
	d, _ = evt.Value(r, "d")
	if v, has := evt.Value(r, "expiration"); has {
		if n, valid := ParseExpiration(v); valid {
			return d, n, true
		}
	}
	return d, 0, false
}

type askKey struct{ owner, d string }

// Rig is the rig's ask engine (SNP-08 §Lifecycle, §Queue): it applies received versions, keeps one queue ordered by
// owner rank, then priority, then arrival, runs its head, preempts, expires and ends asks, and returns the statuses
// to send after each input. It is deterministic and does no I/O; it is not safe for concurrent use.
type Rig struct {
	cfg      Config
	asks     map[askKey]*Entry
	arrivals uint64
	head     *Entry
}

// NewRig returns an engine for cfg.
func NewRig(cfg Config) (*Rig, error) {
	if len(cfg.Algorithms) == 0 {
		return nil, errors.New("snp08: a rig mines at least one algorithm")
	}
	if !cfg.DefaultZ.Valid() {
		return nil, fmt.Errorf("snp08: invalid default Z-bit %v", cfg.DefaultZ)
	}
	return &Rig{cfg: cfg, asks: make(map[askKey]*Entry)}, nil
}

func (r *Rig) queue() []*Entry {
	var q []*Entry
	for _, a := range r.asks {
		if a.live() {
			q = append(q, a)
		}
	}
	slices.SortFunc(q, func(a, b *Entry) int {
		if ra, rb := r.cfg.Owners[a.Owner], r.cfg.Owners[b.Owner]; ra != rb {
			return rb - ra
		}
		if a.Version.Priority != b.Version.Priority {
			if a.Version.Priority > b.Version.Priority {
				return -1
			}
			return 1
		}
		if a.Arrival < b.Arrival {
			return -1
		}
		return 1
	})
	return q
}

// status is a status for a: g and z while queued or running, queue while queued, and progress on every status
// once a has notes (SNP-08 §The status).
func (r *Rig) status(a *Entry, versionID string, state State, reason Reason) Status {
	st := Status{D: a.D, E: versionID, State: state, Reason: reason}
	if state == Queued || state == Running {
		st.G, st.Z = a.G, a.Z.String()
	}
	if state == Queued {
		st.Queue = slices.Index(r.queue(), a) + 1
	}
	if a.Progress.Notes > 0 {
		st.Progress = &Progress{Notes: a.Progress.Notes, Weight: new(big.Int).Set(a.Progress.Weight)}
	}
	return st
}

func (r *Rig) reschedule(out []Status) []Status {
	q := r.queue()
	var next *Entry
	if len(q) > 0 {
		next = q[0]
	}
	if next == r.head {
		return out
	}
	if r.head != nil && r.head.State == Running {
		r.head.State = Queued
		out = append(out, r.status(r.head, r.head.Version.ID, Queued, ""))
	}
	r.head = next
	if next != nil {
		next.State = Running
		out = append(out, r.status(next, next.Version.ID, Running, ""))
	}
	return out
}

func (r *Rig) end(a *Entry, state State, reason Reason, out []Status) []Status {
	return r.reschedule(r.finish(a, state, reason, out))
}

// finish ends a without rescheduling.
func (r *Rig) finish(a *Entry, state State, reason Reason, out []Status) []Status {
	a.State, a.Reason = state, reason
	out = append(out, r.status(a, a.Version.ID, state, reason))
	if r.head == a {
		r.head = nil
	}
	return out
}

// Ask applies a received kind:1728 rumor (already unwrapped, its seal author checked) at time now. Asks whose
// expiration has come end first (Tick), so an expired ask is never started or resumed.
func (r *Rig) Ask(rumor *nip01.Event, now int64) []Status {
	out := r.Tick(now)
	d, _, _ := peek(rumor)
	k := askKey{rumor.PubKey, d}
	cur := r.asks[k]
	live := len(r.queue())
	dec := Apply(&r.cfg, cur, rumor, now, live)
	switch dec.Effect {
	case Silent:
		return out
	case AnswerFinal:
		return append(out, r.status(cur, cur.Version.ID, cur.State, cur.Reason))
	case Refuse:
		if dec.Next != nil {
			r.asks[k] = dec.Next
			return append(out, r.status(dec.Next, dec.Version.ID, Refused, dec.Reason))
		}
		if cur != nil { // a refused later version leaves the ask as it was; its status carries the ask's progress
			return append(out, r.status(cur, dec.Version.ID, Refused, dec.Reason))
		}
		return append(out, Status{D: d, E: dec.Version.ID, State: Refused, Reason: dec.Reason})
	case Accept, Cancel: // applied below
	}
	a := cur
	if a == nil {
		r.arrivals++
		a = dec.Next
		a.Arrival = r.arrivals
		r.asks[k] = a
	} else {
		*a = *dec.Next
	}
	if dec.Effect == Cancel {
		return r.end(a, Expired, "", out)
	}
	out = append(out, r.status(a, a.Version.ID, a.State, ""))
	return r.reschedule(out)
}

// Tick ends, at time now, every live ask whose expiration has come — done when it has no want, else expired — and
// only then puts the queue's head on the hardware, so an expired ask is never started or resumed.
func (r *Rig) Tick(now int64) []Status {
	var out []Status
	ended := false
	for _, a := range r.byArrival() {
		if a.live() && a.Version.Expiration <= now {
			state := Expired
			if a.Want == nil {
				state = Done
			}
			out, ended = r.finish(a, state, "", out), true
		}
	}
	if ended {
		out = r.reschedule(out)
	}
	return out
}

// Mined adds one new note's SNP-01 weight to the running ask's progress (the caller counts each proof once); the ask
// is done when its progress reaches the weight of want. A weight below 1z00's is no note's and adds nothing (SNP-01:
// z ≥ 1). Expired asks end first (Tick).
func (r *Rig) Mined(weight *big.Int, now int64) []Status {
	out := r.Tick(now)
	a := r.head
	if a == nil || weight == nil || weight.Cmp(minNoteWeight) < 0 {
		return out
	}
	if a.Progress.Weight == nil {
		a.Progress.Weight = new(big.Int)
	}
	a.Progress.Notes++
	a.Progress.Weight.Add(a.Progress.Weight, weight)
	if a.Want != nil && a.Progress.Weight.Cmp(a.Want) >= 0 {
		return r.end(a, Done, "", out)
	}
	return out
}

// Stop is the operator stopping an ask: it ends failed with reason stopped.
func (r *Rig) Stop(owner, d string, now int64) []Status { return r.Fail(owner, d, ReasonStopped, now) }

// Fail ends a live ask failed with reason (unavailable or stopped). Expired asks end first (Tick).
func (r *Rig) Fail(owner, d string, reason Reason, now int64) []Status {
	out := r.Tick(now)
	a := r.asks[askKey{owner, d}]
	if a == nil || !a.live() || !reason.valid(Failed) {
		return out
	}
	return r.end(a, Failed, reason, out)
}

// Head returns the running ask, or nil when the rig is on its usual work.
func (r *Rig) Head() *Entry {
	if r.head == nil {
		return nil
	}
	c := *r.head
	return &c
}

// Queue returns the live asks in queue order (the head first).
func (r *Rig) Queue() []Entry {
	q := r.queue()
	out := make([]Entry, len(q))
	for i, a := range q {
		out[i] = *a
	}
	return out
}

// Get returns the entry of (owner, d).
func (r *Rig) Get(owner, d string) (Entry, bool) {
	a, ok := r.asks[askKey{owner, d}]
	if !ok {
		return Entry{}, false
	}
	return *a, true
}

// Progress returns the running ask's status for the periodic progress a rig sends while running; like every status,
// it carries progress once the ask has notes.
func (r *Rig) Progress() (Status, bool) {
	a := r.head
	if a == nil {
		return Status{}, false
	}
	return r.status(a, a.Version.ID, Running, ""), true
}

// Prune forgets final asks whose expiration has come (at or before now): a rig keeps each ask's state until its
// expiration and may forget it from then on.
func (r *Rig) Prune(now int64) {
	for k, a := range r.asks {
		if a.State.Final() && a.Version.Expiration <= now {
			delete(r.asks, k)
		}
	}
}

func (r *Rig) byArrival() []*Entry {
	var all []*Entry
	for _, a := range r.asks {
		all = append(all, a)
	}
	slices.SortFunc(all, func(a, b *Entry) int {
		if a.Arrival < b.Arrival {
			return -1
		}
		if a.Arrival > b.Arrival {
			return 1
		}
		return 0
	})
	return all
}
