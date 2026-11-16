package snp06

import (
	"errors"
	"reflect"
	"testing"
)

// TestR5D11StatusMerge: Merge is the replacement rule of SNP-06 §Statuses — the status replacing an unsent one lists
// every note either lists (a note both list being the later's), and statuses of another order, state or reason, or
// with a gap between their notes, do not merge — as in sharenotejs and sharenotelib.
func TestR5D11StatusMerge(t *testing.T) {
	v := load(t)
	if len(v.StatusMerge) < 10 {
		t.Fatalf("%d status_merge cases", len(v.StatusMerge))
	}
	for _, c := range v.StatusMerge {
		a, err := ParseStatus(&c.Earlier)
		if err != nil {
			t.Fatal(c.Case, err)
		}
		b, err := ParseStatus(&c.Later)
		if err != nil {
			t.Fatal(c.Case, err)
		}
		m, err := a.Merge(b)
		if c.Expect == nil {
			if !errors.Is(err, ErrMerge) {
				t.Errorf("%s: %v, want ErrMerge", c.Case, err)
			}
			continue
		}
		reason := Reason("")
		if c.Expect.Reason != nil {
			reason = *c.Expect.Reason
		}
		if err != nil || m.State != c.Expect.State || m.Reason != reason || m.From != c.Expect.From || m.Parts != 0 ||
			len(m.Notes) != len(c.Expect.Notes) || len(m.Notes) > 0 && !reflect.DeepEqual(m.Notes, c.Expect.Notes) {
			t.Errorf("%s: %+v %v, want %+v", c.Case, m, err, *c.Expect)
		}
	}
}

// TestR5D11StatusSplit: Rumors splits a status over the size limit into parts, the notes in order across them, each
// part's from that of its own first note (the first part of a final status from 0); one note too large is an error.
func TestR5D11StatusSplit(t *testing.T) {
	v := load(t)
	if len(v.StatusSplit) < 7 {
		t.Fatalf("%d status_split cases", len(v.StatusSplit))
	}
	for _, c := range v.StatusSplit {
		s, err := ParseStatus(&c.Rumor)
		if err != nil {
			t.Fatal(c.Case, err)
		}
		limit := 0
		if c.MaxBytes != nil {
			limit = *c.MaxBytes
		}
		rs, err := s.Rumors(limit)
		if c.Expect == nil {
			if err == nil {
				t.Errorf("%s: %d parts, want an error", c.Case, len(rs))
			}
			continue
		}
		if err != nil || len(rs) != len(c.Expect) {
			t.Fatalf("%s: %d parts %v, want %d", c.Case, len(rs), err, len(c.Expect))
		}
		for i, r := range rs {
			p, err := ParseStatus(&r)
			want := c.Expect[i]
			part := []int(nil)
			if p.Parts > 0 {
				part = []int{p.Part, p.Parts}
			}
			if err != nil || p.From != want.From || len(p.Notes) != want.Notes || !reflect.DeepEqual(part, want.Part) {
				t.Errorf("%s part %d: from %d, %d notes, part %v (%v); want %+v", c.Case, i+1, p.From, len(p.Notes), part, err, want)
			}
		}
	}
}
