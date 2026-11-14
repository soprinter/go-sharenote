package snp08

import (
	"errors"
	"fmt"
	"math/big"
	"strconv"

	"github.com/nbd-wtf/go-nostr"
	"github.com/soprinter/go-sharenote/v2/internal/evt"
	"github.com/soprinter/go-sharenote/v2/snp01"
)

// State is an ask's lifecycle state (SNP-08 §Lifecycle).
type State string

// The states.
const (
	Queued  State = "queued"
	Running State = "running"
	Done    State = "done"
	Expired State = "expired"
	Failed  State = "failed"
	Refused State = "refused"
)

// Final reports whether s never changes again: done, expired and failed — and refused, for a refused first version.
func (s State) Final() bool { return s == Done || s == Expired || s == Failed || s == Refused }

func (s State) valid() bool {
	switch s {
	case Queued, Running, Done, Expired, Failed, Refused:
		return true
	}
	return false
}

// Reason is the code of a refused or failed status.
type Reason string

// The reasons.
const (
	ReasonUnsupportedAlgorithm Reason = "unsupported-algorithm"
	ReasonAmbiguousAlgorithm   Reason = "ambiguous-algorithm"
	ReasonImmutable            Reason = "immutable"
	ReasonInvalidTag           Reason = "invalid-tag"
	ReasonQueueFull            Reason = "queue-full"
	ReasonOverLimit            Reason = "over-limit"
	ReasonUnavailable          Reason = "unavailable" // failed: the rig can no longer mine it
	ReasonStopped              Reason = "stopped"     // failed: its operator stopped it
)

func (r Reason) valid(s State) bool {
	switch r {
	case ReasonUnsupportedAlgorithm, ReasonAmbiguousAlgorithm, ReasonImmutable, ReasonInvalidTag, ReasonQueueFull, ReasonOverLimit:
		return s == Refused
	case ReasonUnavailable, ReasonStopped:
		return s == Failed
	}
	return false
}

// Progress is the work mined so far: the number of distinct notes and their summed weight.
type Progress struct {
	Notes  uint64
	Weight *big.Int
}

// Status is a kind:1729 status. G and Z are set for queued and running asks (defaults resolved), Queue (1 = next) for
// queued ones, Reason for refused and failed ones; Progress and Rate are optional.
type Status struct {
	D        string
	E        string // rumor id of the version applied
	State    State
	G        string
	Z        string
	Queue    int
	Progress *Progress
	Rate     *big.Int
	Reason   Reason
}

// Rumor returns the status as a kind:1729 rumor from rig.
func (s Status) Rumor(rig string, createdAt nostr.Timestamp) nostr.Event {
	r := nostr.Event{PubKey: rig, CreatedAt: createdAt, Kind: KindStatus, Content: "",
		Tags: nostr.Tags{{"d", s.D}, {"e", s.E}, {"state", string(s.State)}}}
	if s.G != "" {
		r.Tags = append(r.Tags, nostr.Tag{"g", s.G})
	}
	if s.Z != "" {
		r.Tags = append(r.Tags, nostr.Tag{"z", s.Z})
	}
	if s.Queue > 0 {
		r.Tags = append(r.Tags, nostr.Tag{"queue", strconv.Itoa(s.Queue)})
	}
	if s.Progress != nil {
		z := ""
		if zb, err := snp01.FromWeight(s.Progress.Weight); err == nil {
			z = zb.String()
		}
		r.Tags = append(r.Tags, nostr.Tag{"progress", strconv.FormatUint(s.Progress.Notes, 10), z})
	}
	if s.Rate != nil {
		r.Tags = append(r.Tags, nostr.Tag{"rate", s.Rate.String()})
	}
	if s.Reason != "" {
		r.Tags = append(r.Tags, nostr.Tag{"reason", string(s.Reason)})
	}
	r.ID = r.GetID()
	return r
}

// ErrStatus is wrapped by every ParseStatus failure.
var ErrStatus = errors.New("snp08: malformed status")

// ParsedStatus is a status as an owner reads it: progress is the read-back Z-bit the rig wrote, not a weight.
type ParsedStatus struct {
	Status
	ProgressNotes uint64
	ProgressZ     string
}

// ParseStatus reads a kind:1729 rumor: d, e, state required; g and z required for queued and running; queue for
// queued; reason for refused and failed, from the state's codes.
func ParseStatus(r *nostr.Event) (ParsedStatus, error) {
	var p ParsedStatus
	if r.Kind != KindStatus {
		return p, ErrKind
	}
	bad := func(why string) (ParsedStatus, error) { return p, fmt.Errorf("%w: %s", ErrStatus, why) }
	one := func(name string) (string, bool) {
		if evt.Count(r, name) != 1 {
			return "", false
		}
		return evt.Value(r, name)
	}
	for _, name := range []string{"g", "z", "queue", "progress", "rate", "reason"} {
		if evt.Count(r, name) > 1 {
			return bad(name + " repeated")
		}
	}
	var ok bool
	if p.D, ok = one("d"); !ok {
		return bad("d")
	}
	if p.E, ok = one("e"); !ok || !evt.IsHex64(p.E) {
		return bad("e")
	}
	st, ok := one("state")
	if p.State = State(st); !ok || !p.State.valid() {
		return bad("state")
	}
	p.G, _ = one("g")
	p.Z, _ = one("z")
	if p.State == Queued || p.State == Running {
		if p.G == "" || !snp01.ValidAlgorithmID(p.G) {
			return bad("g")
		}
		if _, err := snp01.ParseZBit(p.Z); err != nil {
			return bad("z")
		}
	}
	if q, has := one("queue"); has {
		n, ok := evt.ParseDecimal(q)
		if !ok || n == 0 || n > 1<<31 {
			return bad("queue")
		}
		p.Queue = int(n)
	}
	if p.State == Queued && p.Queue == 0 {
		return bad("queue missing")
	}
	if t, has := evt.First(r, "progress"); has {
		n, ok := evt.ParseDecimal(t[min(1, len(t)-1)])
		if len(t) < 3 || !ok {
			return bad("progress")
		}
		if _, err := snp01.ParseZBit(t[2]); err != nil && t[2] != "" {
			return bad("progress Z-bit")
		}
		p.ProgressNotes, p.ProgressZ = n, t[2]
	}
	if v, has := one("rate"); has {
		if !evt.IsDecimal(v) {
			return bad("rate")
		}
		p.Rate, _ = new(big.Int).SetString(v, 10)
	}
	rs, has := one("reason")
	p.Reason = Reason(rs)
	needReason := p.State == Refused || p.State == Failed
	if needReason != has || has && !p.Reason.valid(p.State) {
		return bad("reason")
	}
	return p, nil
}
