package snp06

import (
	"encoding/hex"
	"errors"
	"fmt"
	"strconv"

	"github.com/ohstr/nmilat/nip01"
	"github.com/soprinter/go-sharenote/v3/internal/evt"
)

// State is an order's state (SNP-06 §Statuses).
type State string

// The states.
const (
	Queued State = "queued" // taken — paid, or nothing was due — and waiting for hashrate
	Mining State = "mining" // being mined
	Done   State = "done"   // count notes delivered
	Failed State = "failed" // not taken, unpaid, or stopped
)

// Final reports whether s never changes again.
func (s State) Final() bool { return s == Done || s == Failed }

func (s State) valid() bool { return s == Queued || s == Mining || s == Done || s == Failed }

// rank orders states for a customer: a status never moves an order back.
func (s State) rank() int {
	switch s {
	case Queued:
		return 1
	case Mining:
		return 2
	case Done, Failed:
		return 3
	}
	return 0
}

// Status is a kind:1731 rumor: an order's state, its reason when failed, and the order's notes from index From on
// (record hex, in delivery order; From 0: every note delivered so far — SNP-06 §Statuses). A final status, unsplit
// or as its first part, has From 0. Part and Parts are set (1 ≤ Part ≤ Parts) on one of several statuses split for
// size, each part's From the index of its own first note.
type Status struct {
	ID          string // the rumor id, set by ParseStatus and Rumor
	Provider    string
	CreatedAt   uint64
	Order       string
	State       State
	Reason      Reason
	Notes       []string
	From        uint64
	Part, Parts int
}

// End is the index after the status's last note: From plus its notes.
func (s *Status) End() uint64 { return s.From + uint64(len(s.Notes)) }

// ErrMerge is returned by Merge for statuses that cannot be one: another order, state or reason, or notes that
// leave a gap between them.
var ErrMerge = errors.New("snp06: the statuses do not merge")

// Merge returns the status that replaces s, not yet sent, and the later status of the same order in the same state
// (SNP-06 §Statuses): it lists every note either lists — from the smaller From to the larger End, a note listed by
// both taken from later — so it lists every note s listed. later's ID and CreatedAt are kept; it is unsplit. Two
// statuses whose notes leave a gap between them, or of another order, state or reason, give ErrMerge.
func (s Status) Merge(later Status) (Status, error) {
	if s.Order != later.Order || s.State != later.State || s.Reason != later.Reason || s.Provider != later.Provider ||
		max(s.From, later.From) > min(s.End(), later.End()) {
		return Status{}, ErrMerge
	}
	m := later
	m.Part, m.Parts, m.ID = 0, 0, ""
	m.From = min(s.From, later.From)
	m.Notes = make([]string, 0, max(s.End(), later.End())-m.From)
	for i := m.From; i < max(s.End(), later.End()); i++ {
		if i >= later.From && i < later.End() {
			m.Notes = append(m.Notes, later.Notes[i-later.From])
		} else {
			m.Notes = append(m.Notes, s.Notes[i-s.From])
		}
	}
	return m, nil
}

// Rumor returns the status as a kind:1731 rumor, its ID computed (and set on s).
func (s *Status) Rumor() nip01.Event {
	tags := [][]string{{"e", s.Order}, {"state", string(s.State)}}
	if s.Reason != "" {
		tags = append(tags, []string{"reason", string(s.Reason)})
	}
	for _, n := range s.Notes {
		tags = append(tags, []string{"note", n})
	}
	if s.From > 0 {
		tags = append(tags, []string{"from", strconv.FormatUint(s.From, 10)})
	}
	if s.Parts > 0 {
		tags = append(tags, []string{"part", strconv.Itoa(s.Part), strconv.Itoa(s.Parts)})
	}
	r := nip01.Event{PubKey: s.Provider, CreatedAt: s.CreatedAt, Kind: KindStatus, Tags: tags, Content: ""}
	r.ID = evt.ID(&r)
	s.ID = r.ID
	return r
}

// Rumors returns the status as kind:1731 rumors: one when its JSON fits maxBytes (0: no limit), else split into
// parts with the same e and state, the notes in order across them, each with ["part", i, n] and the from of its own
// first note.
func (s Status) Rumors(maxBytes int) ([]nip01.Event, error) {
	one := s
	one.Part, one.Parts = 0, 0
	r := one.Rumor()
	if maxBytes == 0 || evt.RumorSize(&r) <= maxBytes {
		return []nip01.Event{r}, nil
	}
	var groups [][]string
	cur := []string{}
	from := s.From // the from of the part being filled
	for _, n := range s.Notes {
		try := s
		try.Notes, try.From, try.Part, try.Parts = append(append([]string{}, cur...), n), from, len(s.Notes), len(s.Notes)
		if tr := try.Rumor(); evt.RumorSize(&tr) > maxBytes {
			if len(cur) == 0 {
				return nil, fmt.Errorf("snp06: one note does not fit %d bytes", maxBytes)
			}
			groups, from, cur = append(groups, cur), from+uint64(len(cur)), []string{n}
			continue
		}
		cur = append(cur, n)
	}
	groups = append(groups, cur)
	out := make([]nip01.Event, len(groups))
	from = s.From
	for i, g := range groups {
		p := s
		p.Notes, p.From, p.Part, p.Parts = g, from, i+1, len(groups)
		out[i] = p.Rumor()
		from += uint64(len(g))
	}
	return out, nil
}

// ErrStatus is wrapped by every ParseStatus failure.
var ErrStatus = errors.New("snp06: not a valid status")

// ParseStatus reads a kind:1731 rumor: exactly one e (64 lowercase hex) and one state; exactly one reason SNP-06
// defines when failed and none otherwise; note tags of non-empty lowercase hex of even length; at most one
// ["from", i], a decimal (absent: 0), which is 0 on a final status unsplit or as its first part; at most one
// ["part", i, n], decimals with 1 ≤ i ≤ n.
func ParseStatus(r *nip01.Event) (Status, error) {
	if r.Kind != KindStatus {
		return Status{}, ErrKind
	}
	if evt.CheckCreatedAt(r) != nil {
		return Status{}, ErrCreatedAt
	}
	e, okE := oneValue(r, "e")
	st, okS := oneValue(r, "state")
	if !okE || !evt.IsHex64(e) || !okS || !State(st).valid() {
		return Status{}, fmt.Errorf("%w: e and state", ErrStatus)
	}
	s := Status{ID: evt.ID(r), Provider: r.PubKey, CreatedAt: r.CreatedAt, Order: e, State: State(st)}
	rs := evt.All(r, "reason")
	if s.State == Failed {
		if len(rs) != 1 || len(rs[0]) < 2 || !Reason(rs[0][1]).Valid() {
			return Status{}, fmt.Errorf("%w: a failed status has one known reason", ErrStatus)
		}
		s.Reason = Reason(rs[0][1])
	} else if len(rs) != 0 {
		return Status{}, fmt.Errorf("%w: a reason only when failed", ErrStatus)
	}
	for _, t := range evt.All(r, "note") {
		if len(t) < 2 || t[1] == "" || !evt.IsLowerHex(t[1]) {
			return Status{}, fmt.Errorf("%w: a note is record hex", ErrStatus)
		}
		s.Notes = append(s.Notes, t[1])
	}
	ps := evt.All(r, "part")
	if len(ps) > 1 {
		return Status{}, fmt.Errorf("%w: at most one part", ErrStatus)
	}
	if len(ps) == 1 {
		if len(ps[0]) < 3 {
			return Status{}, fmt.Errorf("%w: part i n", ErrStatus)
		}
		i, okI := ParseNumber(ps[0][1])
		n, okN := ParseNumber(ps[0][2])
		if !okI || !okN || i < 1 || i > n {
			return Status{}, fmt.Errorf("%w: part 1 ≤ i ≤ n", ErrStatus)
		}
		s.Part, s.Parts = int(i), int(n)
	}
	fs := evt.All(r, "from")
	if len(fs) > 1 {
		return Status{}, fmt.Errorf("%w: at most one from", ErrStatus)
	}
	if len(fs) == 1 {
		if len(fs[0]) < 2 {
			return Status{}, fmt.Errorf("%w: from i", ErrStatus)
		}
		f, ok := ParseNumber(fs[0][1])
		if !ok {
			return Status{}, fmt.Errorf("%w: from a decimal", ErrStatus)
		}
		s.From = f
	}
	if s.State.Final() && s.From != 0 && s.Part <= 1 {
		return Status{}, fmt.Errorf("%w: a final status lists every note (from 0)", ErrStatus)
	}
	return s, nil
}

// Records returns the status's notes as bytes.
func (s *Status) Records() [][]byte {
	out := make([][]byte, len(s.Notes))
	for i, n := range s.Notes {
		out[i], _ = hex.DecodeString(n)
	}
	return out
}
