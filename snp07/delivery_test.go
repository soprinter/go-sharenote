package snp07_test

import (
	"math/rand/v2"
	"reflect"
	"testing"

	"github.com/soprinter/go-sharenote/v3/snp02"
	"github.com/soprinter/go-sharenote/v3/snp07"
	"github.com/soprinter/go-sharenote/v3/snp07/snp07test"
	"github.com/soprinter/go-sharenote/v3/snp07/snp07v1"
	"google.golang.org/protobuf/proto"
)

func same(a, b *snp07.Template) bool {
	return reflect.DeepEqual(snp07test.TemplateToJSON(a), snp07test.TemplateToJSON(b))
}

// TestDeliveryProperty: whatever sequence of parent tips, aux tips, aux removals and re-adds an NSP writes through an
// Encoder, a client's Stream rebuilds every template exactly, over the wire.
func TestDeliveryProperty(t *testing.T) {
	f := honest(t)
	r := rand.New(rand.NewPCG(5, 6))
	for run := range 50 {
		var enc snp07.Encoder
		var s snp07.Stream
		cur := snp07test.TemplateFromJSON(snp07test.TemplateToJSON(f.Template))
		withAux := cur.Aux
		for step := range 30 {
			next := snp07test.TemplateFromJSON(snp07test.TemplateToJSON(cur))
			next.ID = []byte{byte(run), byte(step), 1}
			next.Token = []byte{byte(step), 2}
			var m *snp07v1.Template
			k := r.IntN(4)
			if step == 0 {
				k = 0 // a stream opens with a Full
			}
			switch k {
			case 0: // a parent tip: a Full
				next.PrevBlock[0]++
				next.Clean = true
				m = enc.Full(next)
			case 1: // an aux tip
				if len(next.Aux) == 0 {
					next.Aux = snp07test.TemplateFromJSON(snp07test.TemplateToJSON(&snp07.Template{Aux: withAux})).Aux
				} else {
					h := next.Aux[0].Header
					next.Aux[0].Header = snp02.NewHeader(h.Version(), h.PrevBlock(), h.MerkleRoot(), h.Time(), h.Bits(), h.Nonce()+1)
				}
				snp07test.Rebranch(f.Registry, next)
				var err error
				if m, err = enc.Delta(next); err != nil {
					t.Fatal(err)
				}
				next.Clean = false
			case 2: // the aux chain degrades
				next.Aux = nil
				next.Omitted = []snp07.Omitted{{Chain: snp07test.Aux, Code: "degraded", Reason: "tip-stale", Since: uint64(step)}}
				snp07test.Rebranch(f.Registry, next)
				var err error
				if m, err = enc.Delta(next); err != nil {
					t.Fatal(err)
				}
				next.Clean = false
			default: // a fee refresh: a Full with clean = false
				next.Clean = false
				m = enc.Full(next)
			}
			raw, _ := proto.Marshal(m)
			var back snp07v1.Template
			if err := proto.Unmarshal(raw, &back); err != nil {
				t.Fatal(err)
			}
			got, err := s.Apply(&back)
			if err != nil {
				t.Fatalf("run %d step %d: %v", run, step, err)
			}
			if !same(got, next) {
				t.Fatalf("run %d step %d: rebuilt template differs", run, step)
			}
			cur = next
		}
	}
}

// TestDeliveryRefs: after the first Full, an unchanged AuxCommit travels as an AuxRef.
func TestDeliveryRefs(t *testing.T) {
	f := honest(t)
	var enc snp07.Encoder
	first := enc.Full(f.Template)
	if first.GetFull().GetAux()[0].GetCommit() == nil {
		t.Fatal("first Full without the commit in full")
	}
	second := enc.Full(f.Template)
	if second.GetFull().GetAux()[0].GetRef() == nil {
		t.Fatal("unchanged AuxCommit not sent as a reference")
	}
	if _, err := enc.Delta(&snp07.Template{}); err == nil {
		t.Fatal("a delta changing the parent")
	}
}

// FuzzStreamApply: any sequence of messages leaves a Stream consistent: Apply never panics, and after an error the
// next message must be a Full to rebuild.
func FuzzStreamApply(f *testing.F) {
	fx := snp07test.New(snp07test.Default)
	var enc snp07.Encoder
	a, _ := proto.Marshal(enc.Full(fx.Template))
	b, _ := proto.Marshal(enc.Full(fx.Template))
	f.Add(a, b)
	f.Add(b, a)
	f.Add([]byte{0x2a, 0x00}, a)
	f.Fuzz(func(t *testing.T, x, y []byte) {
		var s snp07.Stream
		for _, raw := range [][]byte{x, y} {
			var m snp07v1.Template
			if proto.Unmarshal(raw, &m) != nil {
				continue
			}
			tpl, err := s.Apply(&m)
			if err == nil {
				if len(tpl.ID) > snp07.MaxTemplateID || len(tpl.Token) == 0 || len(tpl.Token) > snp07.MaxToken {
					t.Fatal("a template outside its shapes decoded")
				}
				_, _ = snp07.Check(tpl, fx.Terms)
			} else if s.Last() != nil {
				t.Fatal("an error left a last template")
			}
		}
	})
}

func TestReopenBudget(t *testing.T) {
	var b snp07.ReopenBudget
	at := nowT()
	for i := range 3 {
		if b.Reopen(at.Add(snp07.ReopenWindow / 10 * dur(i))) {
			t.Fatal("fault after", i+1)
		}
	}
	if !b.Reopen(at.Add(snp07.ReopenWindow / 2)) {
		t.Fatal("a fourth reopen within 10 min is no fault")
	}
	var c snp07.ReopenBudget
	for i := range 6 {
		if c.Reopen(at.Add(snp07.ReopenWindow / 3 * dur(i+1))) {
			t.Fatal("spread reopens counted as a fault")
		}
	}
}
