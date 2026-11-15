package snp06

import (
	"errors"
	"reflect"
	"testing"

	"github.com/ohstr/nmilat/nip01"
	"github.com/soprinter/go-sharenote/v3/internal/evt"
)

// TestR4B04ProviderDeltas: a status after a note lists only that note, From its index; the done status and the
// answer to a resend list every note (SNP-06 §Statuses), so a long order costs O(N) bytes, not O(N²).
func TestR4B04ProviderDeltas(t *testing.T) {
	v := load(t)
	p, err := NewProvider(config(t, v))
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range v.ProviderScript.Steps {
		providerStep(t, p, s)
		if s.Input.Kind == "start" {
			break // O is being mined
		}
	}
	id := v.OrderID
	var sent int
	for i, d := range v.Delivered {
		out, err := p.Mined(id, unhex(t, d.Record), 1731000002)
		if err != nil || len(out) != 1 {
			t.Fatal(out, err)
		}
		s := out[0].Status
		sent += len(s.Notes)
		if i < 2 {
			if s.State != Mining || s.From != uint64(i) || !reflect.DeepEqual(s.Notes, []string{d.Record}) {
				t.Fatalf("note %d: %+v", i, s)
			}
			rr := s.Rumor()
			if back, err := ParseStatus(&rr); err != nil || back.From != uint64(i) {
				t.Fatal(back, err)
			}
			continue
		}
		if s.State != Done || s.From != 0 || len(s.Notes) != 3 {
			t.Fatalf("done: %+v", s)
		}
	}
	if sent != 1+1+3 {
		t.Fatalf("%d notes sent", sent)
	}
	out, _ := p.Receive(&v.Order, 1731000041, nil)
	if len(out) != 1 || out[0].Status.From != 0 || len(out[0].Status.Notes) != 3 {
		t.Fatal("an answer lists every note", out)
	}
}

// TestR4B04CustomerGap: the customer holds notes by index; a status past them applies nothing and asks for a resend,
// across a restart over the same store.
func TestR4B04CustomerGap(t *testing.T) {
	v := load(t)
	o := order(t, v.Order)
	store := &MemoryCustomerStore{}
	recv := &MemoryReceived{}
	open := func() *Customer {
		c, err := NewCustomer(&o, termsOf(t, v.Announcement), recv, "lnbc", 60, store)
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	st := func(state State, from uint64, notes ...string) *nip01.Event {
		s := Status{Provider: v.Provider, CreatedAt: 1731000000, Order: o.ID, State: state, Notes: notes, From: from}
		r := s.Rumor()
		return &r
	}
	n := []string{v.Delivered[0].Record, v.Delivered[1].Record, v.Delivered[2].Record}
	c := open()
	if res, ok, err := c.Status(st(Mining, 0, n[0])); err != nil || !ok || res.Resend || c.Held() != 1 {
		t.Fatal(res, err)
	}
	res, ok, err := open().Status(st(Mining, 2, n[2]))
	if err != nil || !ok || !res.Resend || len(res.Notes) != 0 || res.Phase != Phase(Mining) {
		t.Fatal("a gap", res, err)
	}
	c = open()
	if c.Held() != 1 || len(c.Passed()) != 1 {
		t.Fatal("a gap applies nothing", c.Held(), len(c.Passed()))
	}
	c2 := open()
	if res, _, _ := c2.Status(st(Mining, 1, n[1], n[2])); res.Resend || c2.Held() != 3 {
		t.Fatal(res, c2.Held())
	}
	if open().Held() != 3 {
		t.Fatal("held is stored")
	}
}

// TestR4B04StatusParts: each part of a split status carries the from of its own first note, so each part is placed
// alone; a final status's first part has from 0, and a final status or first part with another from is not valid.
func TestR4B04StatusParts(t *testing.T) {
	v := load(t)
	var notes []string
	for _, d := range v.Delivered {
		notes = append(notes, d.Record)
	}
	s := Status{Provider: v.Provider, CreatedAt: 1, Order: v.OrderID, State: Mining, Notes: notes, From: 5}
	one, _ := s.Rumors(0)
	parts, err := s.Rumors(evt.RumorSize(&one[0]) - 100)
	if err != nil || len(parts) < 2 {
		t.Fatal(err, len(parts))
	}
	want := s.From
	for _, r := range parts {
		p, err := ParseStatus(&r)
		if err != nil || p.From != want {
			t.Fatal(err, p.From, want)
		}
		want = p.End()
	}
	if want != s.End() {
		t.Fatal("parts cover the notes")
	}
	for _, bad := range []Status{
		{Order: v.OrderID, State: Done, Notes: notes[:1], From: 1},
		{Order: v.OrderID, State: Failed, Reason: ReasonStopped, From: 2},
		{Order: v.OrderID, State: Done, Notes: notes[:1], From: 1, Part: 1, Parts: 2},
	} {
		r := bad.Rumor()
		if _, err := ParseStatus(&r); !errors.Is(err, ErrStatus) {
			t.Fatal("a final status lists every note", bad)
		}
	}
	ok := Status{Order: v.OrderID, State: Done, Notes: notes[1:], From: 1, Part: 2, Parts: 2}
	r := ok.Rumor()
	if p, err := ParseStatus(&r); err != nil || p.From != 1 {
		t.Fatal(err)
	}
}

// TestR4B04Merge: a status not yet sent is replaced by a later one of the same state listing every note it listed.
func TestR4B04Merge(t *testing.T) {
	a := Status{Order: "o", State: Mining, Notes: []string{"aa", "bb"}, From: 3}
	b := Status{Order: "o", State: Mining, Notes: []string{"cc"}, From: 5, CreatedAt: 9}
	m, err := a.Merge(b)
	if err != nil || m.From != 3 || !reflect.DeepEqual(m.Notes, []string{"aa", "bb", "cc"}) || m.CreatedAt != 9 {
		t.Fatal(m, err)
	}
	full := Status{Order: "o", State: Mining, Notes: []string{"00", "11", "22", "aa", "bb", "cc"}}
	if m, err := a.Merge(full); err != nil || m.From != 0 || len(m.Notes) != 6 {
		t.Fatal(m, err)
	}
	if m, err := b.Merge(a); err != nil || m.From != 3 || !reflect.DeepEqual(m.Notes, []string{"aa", "bb", "cc"}) {
		t.Fatal("an earlier range", m, err)
	}
	for _, bad := range []Status{
		{Order: "o", State: Mining, Notes: []string{"ee"}, From: 6},
		{Order: "p", State: Mining, Notes: []string{"cc"}, From: 5},
		{Order: "o", State: Queued, From: 5},
	} {
		if _, err := a.Merge(bad); !errors.Is(err, ErrMerge) {
			t.Fatal("no merge", bad)
		}
	}
}
