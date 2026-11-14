package snp06

import (
	"encoding/hex"
	"errors"
	"fmt"
	"strconv"

	"github.com/nbd-wtf/go-nostr"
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

// Status is a kind:1731 rumor: an order's state, its reason when failed, and every note delivered so far (record
// hex, in delivery order). Part and Parts are set (1 ≤ Part ≤ Parts) on one of several statuses split for size.
type Status struct {
	ID          string // the rumor id, set by ParseStatus and Rumor
	Provider    string
	CreatedAt   nostr.Timestamp
	Order       string
	State       State
	Reason      Reason
	Notes       []string
	Part, Parts int
}

// Rumor returns the status as a kind:1731 rumor, its ID computed (and set on s).
func (s *Status) Rumor() nostr.Event {
	tags := nostr.Tags{{"e", s.Order}, {"state", string(s.State)}}
	if s.Reason != "" {
		tags = append(tags, nostr.Tag{"reason", string(s.Reason)})
	}
	for _, n := range s.Notes {
		tags = append(tags, nostr.Tag{"note", n})
	}
	if s.Parts > 0 {
		tags = append(tags, nostr.Tag{"part", strconv.Itoa(s.Part), strconv.Itoa(s.Parts)})
	}
	r := nostr.Event{PubKey: s.Provider, CreatedAt: s.CreatedAt, Kind: KindStatus, Tags: tags, Content: ""}
	r.ID = r.GetID()
	s.ID = r.ID
	return r
}

// Rumors returns the status as kind:1731 rumors: one when its JSON fits maxBytes (0: no limit), else split into
// parts with the same e and state, the notes in order across them, each with ["part", i, n].
func (s Status) Rumors(maxBytes int) ([]nostr.Event, error) {
	one := s
	one.Part, one.Parts = 0, 0
	r := one.Rumor()
	if maxBytes == 0 || len(r.String()) <= maxBytes {
		return []nostr.Event{r}, nil
	}
	var groups [][]string
	cur := []string{}
	for _, n := range s.Notes {
		try := s
		try.Notes, try.Part, try.Parts = append(append([]string{}, cur...), n), len(s.Notes), len(s.Notes)
		if tr := try.Rumor(); len(tr.String()) > maxBytes {
			if len(cur) == 0 {
				return nil, fmt.Errorf("snp06: one note does not fit %d bytes", maxBytes)
			}
			groups, cur = append(groups, cur), []string{n}
			continue
		}
		cur = append(cur, n)
	}
	groups = append(groups, cur)
	out := make([]nostr.Event, len(groups))
	for i, g := range groups {
		p := s
		p.Notes, p.Part, p.Parts = g, i+1, len(groups)
		out[i] = p.Rumor()
	}
	return out, nil
}

// ErrStatus is wrapped by every ParseStatus failure.
var ErrStatus = errors.New("snp06: not a valid status")

// ParseStatus reads a kind:1731 rumor: exactly one e (64 lowercase hex) and one state; exactly one reason SNP-06
// defines when failed and none otherwise; note tags of non-empty lowercase hex of even length; at most one
// ["part", i, n], decimals with 1 ≤ i ≤ n.
func ParseStatus(r *nostr.Event) (Status, error) {
	if r.Kind != KindStatus {
		return Status{}, ErrKind
	}
	e, okE := oneValue(r, "e")
	st, okS := oneValue(r, "state")
	if !okE || !evt.IsHex64(e) || !okS || !State(st).valid() {
		return Status{}, fmt.Errorf("%w: e and state", ErrStatus)
	}
	s := Status{ID: r.GetID(), Provider: r.PubKey, CreatedAt: r.CreatedAt, Order: e, State: State(st)}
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
