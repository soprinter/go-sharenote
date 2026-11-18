package snp08

import (
	"errors"
	"fmt"
	"math/big"
	"strconv"

	"github.com/ohstr/nmilat/nip01"
	"github.com/soprinter/go-sharenote/v3/internal/evt"
	"github.com/soprinter/go-sharenote/v3/snp01"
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
	ReasonCreatedAtRange       Reason = "created-at-range" // refused: the ask's created_at is above 2^53 - 1
	ReasonQueueFull            Reason = "queue-full"
	ReasonOverLimit            Reason = "over-limit"
	ReasonUnavailable          Reason = "unavailable" // failed: the rig can no longer mine it
	ReasonStopped              Reason = "stopped"     // failed: its operator stopped it
)

func (r Reason) valid(s State) bool {
	switch r {
	case ReasonUnsupportedAlgorithm, ReasonAmbiguousAlgorithm, ReasonImmutable, ReasonInvalidTag, ReasonCreatedAtRange,
		ReasonQueueFull, ReasonOverLimit:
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

// minNoteWeight is the weight of 1z00, the smallest note (SNP-01: z ≥ 1).
var minNoteWeight = snp01.ZBit{Z: 1}.Weight()

// ZBit is the progress tag's Z-bit: the weight read back (SNP-01 §Adding notes). It is false when the progress has
// no notes, or a weight no sum of notes has — below 1z00's — or beyond the read-back range; such progress is no tag.
func (p Progress) ZBit() (snp01.ZBit, bool) {
	if p.Notes == 0 || p.Weight == nil || p.Weight.Cmp(minNoteWeight) < 0 {
		return snp01.ZBit{}, false
	}
	z, err := snp01.FromWeight(p.Weight)
	return z, err == nil
}

// Status is a kind:1729 status. G and Z are set exactly for queued and running asks (defaults resolved), Queue for
// queued ones (its place in the queue order, the running ask being 1), Reason for refused and failed ones; Progress
// is set on every status once the ask has notes, Rate only while running, optional.
type Status struct {
	D        string
	E        string // rumor id of the version applied; empty (no e tag) exactly for a created-at-range refusal
	State    State
	G        string
	Z        string
	Queue    int
	Progress *Progress
	Rate     *big.Int
	Reason   Reason
}

// Rumor returns the status as a kind:1729 rumor from rig, checked as every owner reads it (P3F12-2, P3R12-UX-01): a
// status ParseStatus refuses — a rate of more than 20 digits (SNP-01 §Decimals) among the rest — is an error wrapping
// ErrStatus (or ErrCreatedAt), never a rumor no reader reads. A Progress that reads back as no Z-bit (Progress.ZBit)
// is no progress tag.
func (s Status) Rumor(rig string, createdAt uint64) (nip01.Event, error) {
	r := s.rumor(rig, createdAt)
	if _, err := ParseStatus(&r); err != nil {
		return nip01.Event{}, err
	}
	return r, nil
}

// rumor writes the status's tags as they stand, unchecked.
func (s Status) rumor(rig string, createdAt uint64) nip01.Event {
	r := nip01.Event{PubKey: rig, CreatedAt: createdAt, Kind: KindStatus, Content: "",
		Tags: [][]string{{"d", s.D}}}
	if s.E != "" {
		r.Tags = append(r.Tags, []string{"e", s.E})
	}
	r.Tags = append(r.Tags, []string{"state", string(s.State)})
	if s.G != "" {
		r.Tags = append(r.Tags, []string{"g", s.G})
	}
	if s.Z != "" {
		r.Tags = append(r.Tags, []string{"z", s.Z})
	}
	if s.Queue > 0 {
		r.Tags = append(r.Tags, []string{"queue", strconv.Itoa(s.Queue)})
	}
	if s.Progress != nil {
		if z, ok := s.Progress.ZBit(); ok {
			r.Tags = append(r.Tags, []string{"progress", strconv.FormatUint(s.Progress.Notes, 10), z.String()})
		}
	}
	if s.Rate != nil {
		r.Tags = append(r.Tags, []string{"rate", s.Rate.String()})
	}
	if s.Reason != "" {
		r.Tags = append(r.Tags, []string{"reason", string(s.Reason)})
	}
	r.ID = evt.ID(&r)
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

// ParseStatus reads a kind:1729 rumor: d and state required, e required except on a created-at-range refusal, which
// has none; g and z present exactly for queued and running; queue
// exactly for queued; progress (at least one note, a Z-bit) in any state; rate only for running; reason exactly for
// refused and failed, from the state's codes. A d, e, state, g, z, queue, rate or reason tag without its value, or a
// progress tag without both, makes the status malformed.
func ParseStatus(r *nip01.Event) (ParsedStatus, error) {
	var p ParsedStatus
	if r.Kind != KindStatus {
		return p, ErrKind
	}
	if evt.CheckCreatedAt(r) != nil {
		return p, ErrCreatedAt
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
	// A status tag without its value is malformed (P3R3-PAR-04): never read as the tag left out.
	for _, t := range r.Tags {
		if len(t) == 0 {
			continue
		}
		switch t[0] {
		case "d", "e", "state", "g", "z", "queue", "rate", "reason":
			if len(t) < 2 {
				return bad(t[0] + " without a value")
			}
		case "progress":
			if len(t) < 3 {
				return bad("progress without notes and Z-bit")
			}
		}
	}
	var ok bool
	if p.D, ok = one("d"); !ok {
		return bad("d")
	}
	var hasE bool
	if p.E, hasE = one("e"); evt.Count(r, "e") > 1 || hasE && !evt.IsHex64(p.E) {
		return bad("e")
	}
	st, ok := one("state")
	if p.State = State(st); !ok || !p.State.valid() {
		return bad("state")
	}
	live := p.State == Queued || p.State == Running
	var hasG, hasZ bool
	p.G, hasG = one("g")
	p.Z, hasZ = one("z")
	if hasG != live || hasZ != live {
		return bad("g and z are sent exactly while queued or running")
	}
	if live {
		if p.G == "" || !snp01.ValidAlgorithmID(p.G) {
			return bad("g")
		}
		if _, err := snp01.ParseZBit(p.Z); err != nil {
			return bad("z")
		}
	}
	q, hasQ := one("queue")
	if hasQ != (p.State == Queued) {
		return bad("queue is sent exactly while queued")
	}
	if hasQ {
		n, ok := evt.ParseNumber(q)
		if !ok || n == 0 {
			return bad("queue")
		}
		p.Queue = int(n)
	}
	if t, has := evt.First(r, "progress"); has {
		if len(t) < 3 {
			return bad("progress")
		}
		n, ok := evt.ParseNumber(t[1])
		if !ok || n == 0 {
			return bad("progress: at least one note, at most 2^53 - 1")
		}
		if _, err := snp01.ParseZBit(t[2]); err != nil {
			return bad("progress Z-bit")
		}
		p.ProgressNotes, p.ProgressZ = n, t[2]
	}
	if evt.Count(r, "rate") > 0 && p.State != Running {
		return bad("rate is sent only while running")
	}
	if v, has := one("rate"); has {
		if !evt.IsDecimal(v) {
			return bad("rate")
		}
		p.Rate, _ = evt.ParseBig(v, evt.MaxDigits) // IsDecimal above: at most 20 digits
	}
	rs, has := one("reason")
	p.Reason = Reason(rs)
	needReason := p.State == Refused || p.State == Failed
	if needReason != has || has && !p.Reason.valid(p.State) {
		return bad("reason")
	}
	// SNP-08 §The status: e names the version applied, except for a created-at-range refusal, which names none (no
	// id is computed over such a created_at).
	if hasE == (p.Reason == ReasonCreatedAtRange) {
		return bad("e")
	}
	return p, nil
}
