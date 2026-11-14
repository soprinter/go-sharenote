package snp09

import (
	"context"
	"encoding/hex"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/soprinter/go-sharenote/v2/internal/vectors"
)

type vecFile struct {
	PriceHeader string `json:"price_header"`
	Origin      string
	Binding     struct {
		Origin string
		Epoch  uint32
		Hex    string
	}
	Payments []struct {
		Case     string
		Check    *int
		Notes    []string
		Status   int
		Error    *string
		NowEpoch uint32 `json:"now_epoch"`
		Size     uint64
	}
}

// memSpent is an in-memory SpentSet.
type memSpent struct {
	mu sync.Mutex
	m  map[[32]byte]bool
}

func (s *memSpent) ContainsAny(_ context.Context, keys [][32]byte) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, k := range keys {
		if s.m[k] {
			return true, nil
		}
	}
	return false, nil
}

func (s *memSpent) AddAll(_ context.Context, keys [][32]byte) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.m == nil {
		s.m = map[[32]byte]bool{}
	}
	for _, k := range keys {
		if s.m[k] {
			return false, nil
		}
	}
	for _, k := range keys {
		s.m[k] = true
	}
	return true, nil
}

func load(t *testing.T) vecFile {
	var v vecFile
	vectors.Load(t, "snp09.json", &v)
	return v
}

func TestVectorsPrice(t *testing.T) {
	v := load(t)
	o, err := ParsePrice(v.PriceHeader)
	if err != nil {
		t.Fatal(err)
	}
	if o.String() != v.PriceHeader || o.Epoch != 7 || o.Max != 16 || o.Size != 256 || len(o.Prices) != 1 {
		t.Fatalf("%+v → %s", o, o.String())
	}
	b := Binding(v.Binding.Origin, v.Binding.Epoch)
	if hex.EncodeToString(b[:]) != v.Binding.Hex {
		t.Fatalf("%x", b)
	}
	if got, err := Origin(v.Origin + "/v1/call?x=1"); err != nil || got != v.Origin {
		t.Fatal(got, err)
	}
}

// TestVectorsPayments runs every payment case in order against one spent-set.
func TestVectorsPayments(t *testing.T) {
	v := load(t)
	base, _ := ParsePrice(v.PriceHeader)
	ver := &Verifier{Origin: v.Origin, Spent: &memSpent{}}
	for _, c := range v.Payments {
		o := base
		o.Size = c.Size
		o.Epoch = c.NowEpoch
		w := Window{Epoch: c.NowEpoch, Accepting: true}
		_, err := ver.Pay(context.Background(), &o, w, &Call{Notes: c.Notes}, time.Unix(1731000000, 0))
		if c.Status == 200 {
			if err != nil {
				t.Errorf("%s: %v", c.Case, err)
			}
			continue
		}
		var r *Refusal
		if !errors.As(err, &r) || r.Reason != *c.Error || c.Check == nil || r.Check != *c.Check {
			t.Errorf("%s: %v, want %s at check %v", c.Case, err, *c.Error, *c.Check)
		}
	}
}
