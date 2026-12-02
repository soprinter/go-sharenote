package snp03

import (
	"errors"
	"testing"

	"github.com/ohstr/nmilat/nip01"
	"github.com/soprinter/go-sharenote/v2/internal/vectors"
)

type versionsFile struct {
	Versions []struct {
		Case    string
		Address string
		Events  []nip01.Event
		Newest  *string
		Valid   bool
	}
}

// The newest signed version of an address is the announcement; an invalid newest leaves the address with none, never
// an older version (R2-A-06).
func TestVectorVersions(t *testing.T) {
	var v versionsFile
	vectors.Load(t, "snp03.json", &v)
	if len(v.Versions) == 0 {
		t.Fatal("no versions")
	}
	for _, c := range v.Versions {
		a, err := ParseAddress(c.Address)
		if err != nil {
			t.Fatal(c.Case, err)
		}
		ev, ok := Newest(c.Events, a)
		got := (*string)(nil)
		if ok {
			got = &ev.ID
		}
		if (got == nil) != (c.Newest == nil) || (got != nil && *got != *c.Newest) {
			t.Errorf("%s: newest %v, want %v", c.Case, got, c.Newest)
		}
		cur, err := Current(c.Events, a)
		if (err == nil) != c.Valid {
			t.Errorf("%s: current %v, want valid %v", c.Case, err, c.Valid)
		}
		if c.Newest == nil && !errors.Is(err, ErrNoVersion) {
			t.Errorf("%s: %v, want ErrNoVersion", c.Case, err)
		}
		if err == nil && cur.ID != *c.Newest {
			t.Errorf("%s: current %s is not the newest", c.Case, cur.ID)
		}
	}
}

func TestValidateKinds(t *testing.T) {
	v := load(t)
	for _, ev := range []nip01.Event{v.Provider, sampleNSPEvent(t, 1), v.Pay} {
		if err := Validate(&ev); err != nil {
			t.Fatal(ev.Kind, err)
		}
	}
	ev := v.Pay
	ev.Kind = 1
	if err := Validate(&ev); !errors.Is(err, ErrKind) {
		t.Fatal(err)
	}
}
