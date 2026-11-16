package snp04

import (
	"errors"
	"testing"

	"github.com/soprinter/go-sharenote/v3/snp01"
)

// TestR5D13AddNote: AddNote counts a note Answer already checked, without verifying it again, to the same
// contributions as Add; a note counted already is not counted twice, and a note in another algorithm than the
// offer's is refused (ErrMixedAlgorithms) and leaves nothing counted.
func TestR5D13AddNote(t *testing.T) {
	v := load(t)
	o := mustOffer(t, v.Offer)
	viaAdd, viaNote := NewContributions(o), NewContributions(o)
	for _, n := range v.Notes {
		if ok, err := viaAdd.Add(unhex(t, n.Record), nil); !ok || err != nil {
			t.Fatal(err)
		}
		note, err := Answer(o, unhex(t, n.Record), nil)
		if err != nil {
			t.Fatal(err)
		}
		if ok, err := viaNote.AddNote(&note); !ok || err != nil {
			t.Fatal(ok, err)
		}
	}
	dup, err := Answer(o, unhex(t, v.Duplicate.Record), nil)
	if err != nil {
		t.Fatal(err)
	}
	if ok, err := viaNote.AddNote(&dup); ok || err != nil {
		t.Fatalf("duplicate counted: %v %v", ok, err)
	}
	if viaNote.Len() != viaAdd.Len() || len(viaNote.Workers()) != len(viaAdd.Workers()) {
		t.Fatalf("%d notes, %d workers; want %d, %d", viaNote.Len(), len(viaNote.Workers()), viaAdd.Len(), len(viaAdd.Workers()))
	}
	for i, w := range viaAdd.Workers() {
		g := viaNote.Workers()[i]
		if g.Identity != w.Identity || g.Weight().Cmp(w.Weight()) != 0 || g.MinH() != w.MinH() || g.Count() != w.Count() {
			t.Errorf("worker %s differs", w.IdentityHex())
		}
	}
	// a verified note in another algorithm than the offer's g (the vector's algorithm failure)
	other, err := snp01.Verify(unhex(t, v.NotAnswering[1].Record))
	if err != nil {
		t.Fatal(err)
	}
	if other.Algorithm == o.Algorithm {
		t.Fatal("the case is no longer another algorithm")
	}
	c := NewContributions(o)
	if ok, err := c.AddNote(&other); ok || !errors.Is(err, snp01.ErrMixedAlgorithms) || c.Len() != 0 || c.Has(other.Key()) {
		t.Fatalf("another algorithm: %v %v, %d counted", ok, err, c.Len())
	}
}
