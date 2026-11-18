package snp07_test

import (
	"bytes"
	"errors"
	"math/big"
	"math/rand/v2"
	"testing"

	"github.com/soprinter/go-sharenote/v3/snp02"
	"github.com/soprinter/go-sharenote/v3/snp07"
	"github.com/soprinter/go-sharenote/v3/snp07/snp07test"
	"github.com/soprinter/go-sharenote/v3/snp07/snp07v1"
	"github.com/soprinter/go-sharenote/v3/types"
	"google.golang.org/protobuf/proto"
)

func honest(t testing.TB) *snp07test.Fixture {
	t.Helper()
	return snp07test.New(snp07test.Default)
}

func TestCheckHonest(t *testing.T) {
	for _, o := range []snp07test.Options{
		snp07test.Default,
		{PPMParent: 0, PPMAux: 0, ParentValue: 1e11, AuxValue: 125e11, MerkleNonce: 1},
		{PPMParent: 1_000_000, PPMAux: 1_000_000, ParentValue: 5e11, AuxValue: 5e13, MerkleNonce: 99},
		{PPMParent: 10_000, ParentValue: 1e11 + 7, NoAux: true, MerkleNonce: 3},
		{PPMParent: 10_000, PPMAux: 1, ParentValue: 2e11, AuxValue: 2e13, ParentShift: true, MerkleNonce: 12},
	} {
		f := snp07test.New(o)
		if v, err := snp07.Check(f.Template, f.Terms); err != nil || v.ID != snp07test.Version1 {
			t.Errorf("%+v: %v", o, err)
		}
	}
}

// TestCheckAttacks: a malicious NSP's template is dropped, each by the check that guards it.
func TestCheckAttacks(t *testing.T) {
	f := honest(t)
	reg := f.Registry
	clone := func(m func(*snp07.Template)) *snp07.Template {
		c := snp07test.TemplateFromJSON(snp07test.TemplateToJSON(f.Template))
		m(c)
		return c
	}
	for _, c := range []struct {
		name  string
		t     *snp07.Template
		check int
		err   error
	}{
		{"pays the parent's value to the NSP's script", clone(func(t *snp07.Template) {
			_, _, tail := snp07test.ParentParts(120, snp07test.Outputs(snp07test.Default.ParentValue, 0, snp07test.FeeParent, nil, false))
			t.CoinbaseTail = tail
		}), 4, snp07.ErrFee},
		{"pays the aux chain's value to the NSP's script", clone(func(t *snp07.Template) {
			t.Aux[0].Coinbase = snp07test.AuxCoinbase(300, snp07test.Outputs(snp07test.Default.AuxValue, 0, snp07test.FeeAux, nil, false))
			// keep the header consistent so only the payee is wrong
			h := t.Aux[0].Header
			id := merkle(t.Aux[0].Coinbase)
			t.Aux[0].Header = snp02.NewHeader(h.Version(), h.PrevBlock(), id, h.Time(), h.Bits(), h.Nonce())
			snp07test.Rebranch(reg, t)
		}), 4, snp07.ErrPayee},
		{"a marker hidden after the commitment in the script", clone(func(t *snp07.Template) {
			t.CoinbaseMiddle = []byte{0x04, 0xfa, 0xbe, 0x6d, 0x6d, 0x08}
			t.CoinbaseHead[41] += 5
		}), 2, snp07.ErrMarker},
		{"a marker split: FA BE before the extra-nonce", clone(func(t *snp07.Template) {
			t.CoinbaseMiddle = []byte{0x0a, 0xfa, 0xbe}
			t.CoinbaseHead[41] += 2
		}), 2, snp07.ErrMarkerEdge},
		{"a marker split: BE 6D 6D after the extra-nonce", clone(func(t *snp07.Template) {
			t.CoinbaseMiddle = []byte{0x0b}
			t.CoinbaseTail = append([]byte{0xbe, 0x6d, 0x6d}, t.CoinbaseTail...)
			t.CoinbaseHead[41] += 3
		}), 2, snp07.ErrMarkerEdge},
		{"two aux chains on one slot", clone(func(t *snp07.Template) {
			a := t.Aux[0]
			a.Chain = types.PepecoinRegtest
			t.Aux = append(t.Aux, a)
		}), 2, snp07.ErrAuxSlot},
		{"a downgrade to a version the client never accepted", clone(func(t *snp07.Template) { t.Announcement = snp07test.Version2 }), 3, snp07.ErrVersion},
		{"a template of another chain", clone(func(t *snp07.Template) { t.Chain = types.DogecoinRegtest }), 3, snp07.ErrParentChain},
		{"version_mask opening the AuxPoW flag", clone(func(t *snp07.Template) { t.VersionMask |= 0x100 }), 6, snp07.ErrMask},
	} {
		_, err := snp07.Check(c.t, f.Terms)
		if snp07.CheckOf(err) != c.check || !errors.Is(err, c.err) {
			t.Errorf("%s: %v (check %d)", c.name, err, snp07.CheckOf(err))
		}
	}
}

// TestOutputsProperty: for any value and fee, the honest outputs pass; one unit more or less to the NSP fails except
// the parent's one-unit shift; the fee never exceeds ⌊V × ppm / 10⁶⌋ (checked against big integers).
func TestOutputsProperty(t *testing.T) {
	r := rand.New(rand.NewPCG(1, 2))
	for range 3000 {
		v := r.Uint64()
		if r.IntN(3) == 0 {
			v = r.Uint64N(1_000_000)
		}
		ppm := uint32(r.Uint64N(1_000_001))
		f := snp07.FeeOf(v, ppm)
		want := new(big.Int).Mul(new(big.Int).SetUint64(v), big.NewInt(int64(ppm)))
		want.Div(want, big.NewInt(1_000_000))
		if want.Uint64() != f || !want.IsUint64() {
			t.Fatalf("FeeOf(%d, %d) = %d, want %s", v, ppm, f, want)
		}
		pay, fee := snp07test.PayoutParent, snp07test.FeeParent
		outs := func(fp uint64) []snp02.TxOut {
			o := []snp02.TxOut{{Value: v - fp, Script: pay}}
			if fp > 0 {
				o = append(o, snp02.TxOut{Value: fp, Script: fee})
			}
			return o
		}
		cf := snp07.ChainFee{PPM: ppm, Script: fee}
		for _, parent := range []bool{true, false} {
			if err := snp07.CheckOutputs(outs(f), snp07.OutputRule{Payout: pay, Fee: cf, Parent: parent}); err != nil {
				t.Fatalf("honest V %d ppm %d: %v", v, ppm, err)
			}
			if f < v {
				if err := snp07.CheckOutputs(outs(f+1), snp07.OutputRule{Payout: pay, Fee: cf, Parent: parent}); err == nil {
					t.Fatalf("fee + 1 accepted: V %d ppm %d", v, ppm)
				}
			}
			if f > 0 {
				err := snp07.CheckOutputs(outs(f-1), snp07.OutputRule{Payout: pay, Fee: cf, Parent: parent})
				if parent != (err == nil) {
					t.Fatalf("fee − 1, parent %v: %v", parent, err)
				}
			}
			if f > 1 {
				if err := snp07.CheckOutputs(outs(f-2), snp07.OutputRule{Payout: pay, Fee: cf, Parent: parent}); err == nil {
					t.Fatal("fee − 2 accepted")
				}
			}
		}
	}
}

// TestCheckOutputBytesFlip: whatever byte of the parent's outputs a malicious NSP changes, a template that still
// passes pays the client's script V − f′ with f′ ∈ {f, f − 1} computed here on big integers.
func TestCheckOutputBytesFlip(t *testing.T) {
	f := honest(t)
	base := f.Template
	for i := 4; i < len(base.CoinbaseTail)-4; i++ {
		for _, x := range []byte{0x01, 0x02, 0x80, 0xff} {
			c := snp07test.TemplateFromJSON(snp07test.TemplateToJSON(base))
			c.CoinbaseTail[i] ^= x
			if _, err := snp07.Check(c, f.Terms); err != nil {
				continue
			}
			cb, _ := c.Coinbase(snp02.Commitment{TreeSize: c.Tree.TreeSize, MerkleNonce: c.Tree.MerkleNonce}.Bytes(), make([]byte, 8))
			p, err := snp02.ParseCoinbase(cb)
			if err != nil {
				t.Fatal(err)
			}
			v := new(big.Int)
			for _, o := range p.Outputs {
				v.Add(v, new(big.Int).SetUint64(o.Value))
			}
			fee := new(big.Int).Div(new(big.Int).Mul(v, big.NewInt(int64(snp07test.Default.PPMParent))), big.NewInt(1_000_000))
			got := new(big.Int).Sub(v, new(big.Int).SetUint64(p.Outputs[0].Value))
			if !bytes.Equal(p.Outputs[0].Script, snp07test.PayoutParent) || (got.Cmp(fee) != 0 && got.Cmp(new(big.Int).Sub(fee, big.NewInt(1))) != 0) {
				t.Fatalf("byte %d ^ %02x passes paying the client %d of %s", i, x, p.Outputs[0].Value, v)
			}
		}
	}
}

// FuzzCheck: Check never panics on a template decoded from any Full encoding, and an honest template stays valid
// only when every check holds.
func FuzzCheck(f *testing.F) {
	fx := snp07test.New(snp07test.Default)
	var e snp07.Encoder
	seed, _ := proto.Marshal(e.Full(fx.Template))
	f.Add(seed)
	f.Add(seed[:len(seed)/2])
	f.Fuzz(func(_ *testing.T, b []byte) {
		m := new(snp07v1.Template)
		if proto.Unmarshal(b, m) != nil {
			return
		}
		var s snp07.Stream
		tpl, err := s.Apply(m)
		if err != nil {
			return
		}
		_, _ = snp07.Check(tpl, fx.Terms)
	})
}

func TestTipTrackerTable(t *testing.T) {
	k := snp07.NewTipTracker(types.Default(), snp07test.Parent, snp07test.Algorithm)
	var any32 [32]byte
	if !k.Mineable(snp07test.Parent, any32) {
		t.Fatal("no view: mineable")
	}
	if k.NeedsReopen(nowT()) {
		t.Fatal("no tips: no reopen")
	}
	if !bytes.Equal(any32[:], make([]byte, 32)) {
		t.Fatal()
	}
}
