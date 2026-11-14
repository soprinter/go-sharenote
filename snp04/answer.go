package snp04

import (
	"bytes"
	"encoding/hex"
	"slices"

	"github.com/ohstr/nmilat/nip01"
	"github.com/soprinter/go-sharenote/v3/internal/evt"
	"github.com/soprinter/go-sharenote/v3/snp01"
)

// Check is one of the checks a note must pass to answer an offer (SNP-04 §Answering an offer), named as the vectors
// name them.
type Check string

// The answer checks, in the order Answer runs them.
const (
	CheckAttributed    Check = "verifies ATTRIBUTED"
	CheckAlgorithm     Check = "algorithm equals g"
	CheckBindingOffer  Check = "binding is the offer id"
	CheckBindingTarget Check = "binding is the target id"
	CheckBindingVia    Check = "binding is an event of a via kind"
	CheckZ             Check = "target at most the z target"
	CheckEventSigned   Check = "event signed by the note's identity"
	CheckEventKind     Check = "event kind in via"
	CheckEventTarget   Check = "event references the target"
)

// AnswerError is a note that does not answer an offer: the first check it fails. Err is the SNP-01 verification
// error for CheckAttributed.
type AnswerError struct {
	Check Check
	Err   error
}

func (e *AnswerError) Error() string {
	s := "snp04: note does not answer the offer: " + string(e.Check)
	if e.Err != nil {
		s += ": " + e.Err.Error()
	}
	return s
}

func (e *AnswerError) Unwrap() error { return e.Err }

// CheckOf returns the failed check of an Answer error, or "" for nil or another error.
func CheckOf(err error) Check {
	if e, ok := err.(*AnswerError); ok {
		return e.Check
	}
	return ""
}

// Answer checks whether the record raw answers offer o and returns the verified note: it verifies ATTRIBUTED, its
// algorithm equals g, its binding is the one the offer rewards, and its target is at most the z target. For an offer
// with via, viaEvent is the event the note is bound to (nil when the caller has none), which must be signed by the
// note's identity, of a via kind, and carry an e tag to the target.
func Answer(o *Offer, raw []byte, viaEvent *nip01.Event) (snp01.Note, error) {
	n, err := snp01.Verify(raw)
	if err != nil {
		return snp01.Note{}, &AnswerError{Check: CheckAttributed, Err: err}
	}
	if n.Algorithm != o.Algorithm {
		return snp01.Note{}, &AnswerError{Check: CheckAlgorithm}
	}
	switch o.Rewards() {
	case ModeOffer, ModeTarget:
		want, _ := o.Binding()
		if !bytes.Equal(n.Binding, want) {
			c := CheckBindingOffer
			if o.Rewards() == ModeTarget {
				c = CheckBindingTarget
			}
			return snp01.Note{}, &AnswerError{Check: c}
		}
	case ModeVia:
		if viaEvent == nil || hex.EncodeToString(n.Binding) != viaEvent.ID {
			return snp01.Note{}, &AnswerError{Check: CheckBindingVia}
		}
	}
	if !n.ZBit.AtLeast(o.Min) {
		return snp01.Note{}, &AnswerError{Check: CheckZ}
	}
	if o.Rewards() == ModeVia {
		if c := checkViaEvent(o, viaEvent, hex.EncodeToString(n.Identity[:])); c != "" {
			return snp01.Note{}, &AnswerError{Check: c}
		}
	}
	return n, nil
}

// CheckViaEvent runs the checks of SNP-04 §Events of a via kind on ev, for a note credited to identity (64 hex):
// id and signature valid and pubkey the identity, a via kind, and an e tag to the target. It returns the first
// failing check, or "".
func CheckViaEvent(o *Offer, ev *nip01.Event, identity string) Check {
	if o.Rewards() != ModeVia {
		return CheckBindingVia
	}
	return checkViaEvent(o, ev, identity)
}

func checkViaEvent(o *Offer, ev *nip01.Event, identity string) Check {
	if evt.CheckSigned(ev) != nil || ev.PubKey != identity {
		return CheckEventSigned
	}
	if !slices.Contains(o.Via, ev.Kind) {
		return CheckEventKind
	}
	for _, t := range evt.All(ev, "e") {
		if len(t) >= 2 && t[1] == o.Target {
			return ""
		}
	}
	return CheckEventTarget
}

// NotesFilter is the query for the offer's notes on each of its relays (SNP-04 §Contributions) when it rewards work
// bound to itself or its target. For an offer with via, query EventsFilter first, then NotesFilterFor the events.
func (o *Offer) NotesFilter() nip01.SubscriptionFilter {
	if o.Rewards() == ModeVia {
		return nip01.SubscriptionFilter{}
	}
	b, _ := o.Binding()
	return NotesFilterFor(hex.EncodeToString(b))
}

// EventsFilter is the query for the events of a via kind referencing the target.
func (o *Offer) EventsFilter() nip01.SubscriptionFilter {
	return nip01.SubscriptionFilter{Kinds: slices.Clone(o.Via), Tags: map[string][]string{"e": {o.Target}}}
}

// NotesFilterFor is the query for kind:1723 notes bound to any of the given ids (lowercase hex).
func NotesFilterFor(ids ...string) nip01.SubscriptionFilter {
	return nip01.SubscriptionFilter{Kinds: []int{snp01.KindNote}, Tags: map[string][]string{"b": ids}}
}
