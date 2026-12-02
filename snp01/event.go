package snp01

import (
	"encoding/hex"

	"github.com/ohstr/nmilat/nip01"
	"github.com/soprinter/go-sharenote/v2/internal/evt"
)

// KindNote is the kind of the unsigned event a note travels in.
const KindNote = 1723

// Check 6 failures (the event envelope); each is REJECT.
var (
	ErrEventKind    = &Error{Verdict: Reject, Check: 6, Reason: "kind is not 1723"}
	ErrEventContent = &Error{Verdict: Reject, Check: 6, Reason: "content is not the record in lowercase hex"}
	ErrEventTags    = &Error{Verdict: Reject, Check: 6, Reason: "tags are not exactly the g/z/b tags of the record"}
	ErrEventPubKey  = &Error{Verdict: Reject, Check: 6, Reason: "pubkey is not the record's identity"}
	ErrEventID      = &Error{Verdict: Reject, Check: 6, Reason: "id is not the NIP-01 hash of the event"}
	ErrEventCreated = &Error{Verdict: Reject, Check: 6, Reason: "created_at is above 2^53 - 1 (created-at-range)"}
)

// Tags returns the note's mirrored tags: exactly one g, one z, and one b when the binding is non-empty.
func (n *Note) Tags() [][]string { return recordTags(&n.Record) }

func recordTags(r *Record) [][]string {
	tags := [][]string{{"g", r.Algorithm}, {"z", r.ZBit.String()}}
	if len(r.Binding) > 0 {
		tags = append(tags, []string{"b", hex.EncodeToString(r.Binding)})
	}
	return tags
}

// Event returns the note's unsigned kind:1723 event (SNP-01 §The event): pubkey the identity, content the record in
// lowercase hex, the g/z/b tags, and the NIP-01 id. It has no sig.
func (n *Note) Event(createdAt uint64) nip01.Event {
	ev := nip01.Event{
		PubKey:    hex.EncodeToString(n.Identity[:]),
		CreatedAt: createdAt,
		Kind:      KindNote,
		Tags:      n.Tags(),
		Content:   hex.EncodeToString(n.Raw),
	}
	ev.ID = evt.ID(&ev)
	return ev
}

// NoteEvent verifies raw and returns its kind:1723 event. Only an ATTRIBUTED note is published.
func NoteEvent(raw []byte, createdAt uint64) (nip01.Event, error) {
	n, err := Verify(raw)
	if err != nil {
		return nip01.Event{}, err
	}
	return n.Event(createdAt), nil
}

// AcceptEvent is a relay's admission of a kind:1723 event: record checks 1–5 over the content, then the envelope
// (check 6): pubkey equals identity, and the tags are exactly one g, one z and — iff the binding is non-empty — one
// b, each with two elements, matching the record; the id must be the event's NIP-01 hash. A sig, if any, is ignored.
func AcceptEvent(ev *nip01.Event) (Note, error) {
	if ev.Kind != KindNote {
		return Note{}, ErrEventKind
	}
	if !IsLowerHex(ev.Content) {
		return Note{}, ErrEventContent
	}
	raw, _ := hex.DecodeString(ev.Content)
	n, err := Verify(raw)
	if err != nil {
		return Note{}, err
	}
	want := n.Tags()
	if len(ev.Tags) != len(want) {
		return Note{}, ErrEventTags
	}
	for _, w := range want {
		found := 0
		for _, t := range ev.Tags {
			if len(t) == 2 && t[0] == w[0] {
				if t[1] != w[1] {
					return Note{}, ErrEventTags
				}
				found++
			}
		}
		if found != 1 {
			return Note{}, ErrEventTags
		}
	}
	if ev.PubKey != hex.EncodeToString(n.Identity[:]) {
		return Note{}, ErrEventPubKey
	}
	if evt.CheckCreatedAt(ev) != nil {
		return Note{}, ErrEventCreated
	}
	if !evt.CheckID(ev) {
		return Note{}, ErrEventID
	}
	return n, nil
}

// ErrMalformedEvent is an event text ReadEvent refuses for any reason but the created_at bound.
var ErrMalformedEvent = evt.ErrMalformed

// ErrCreatedAtRange is an event text that is well formed but has created_at above 2^53 − 1.
var ErrCreatedAtRange = evt.ErrCreatedAt

// ReadEvent reads an event or rumor from its JSON text under SNP-01 §Reading an event — the one reading every SNP
// reader uses, so one text is never two events: keys exact and each once (id and sig optional, "" read as absent),
// integer literals only, kind 0…65535, tags an array of arrays of strings (an empty tag allowed), pubkey/id/sig
// lowercase hex of their length, nesting at most 64, at most 65 536 values, the whole text valid UTF-8 (no replacement
// characters). A text breaking any rule returns ErrMalformedEvent; a well-formed
// one with created_at above 2^53 − 1 returns the event with ErrCreatedAtRange (CreatedAt saturated at 2^64 − 1), and
// no id may be computed from it.
//
// Every typed reader of the SDK takes a *nip01.Event: an event from a relay or any other wire is read here first,
// from its text, never taken from a lenient decoder (one that folds key case or keeps the last of two keys).
func ReadEvent(text []byte) (nip01.Event, error) { return evt.Read(text) }

// ReadPlaintext reads a seal or rumor from a NIP-44 plaintext (SNP-01 §Reading JSON, P3F4-10): ReadEvent, and then a
// content or tag element holding U+FFFD — as bytes, as the escape \ufffd or as an unpaired surrogate escape — makes it
// ErrMalformedEvent, before the created_at bound. A remote signer (NIP-46) returns a plaintext it already decoded with
// its own replacement policy, so a U+FFFD may stand for invalid bytes: dropping every such text makes every reader,
// local key or remote signer, drop the same wraps. snp08.UnwrapWith reads both layers with it.
func ReadPlaintext(text []byte) (nip01.Event, error) { return evt.ReadPlaintext(text) }
