package types

import (
	"errors"
	"math/big"
	"math/rand/v2"
	"strings"
	"testing"

	"github.com/soprinter/go-sharenote/v3/types/typesv1"
	"google.golang.org/protobuf/proto"
)

func TestAmounts(t *testing.T) {
	a, err := Sat(Dogecoin, 1500)
	if err != nil || a.String() != "1500 sat of dogecoin" || a.Unit() != UnitChainSat || a.Chain() != Dogecoin {
		t.Fatal(a, err)
	}
	b, _ := Sat(Dogecoin, 500)
	sum, err := a.Add(b)
	if v, _ := sum.Uint64(); err != nil || v != 2000 {
		t.Fatal(sum, err)
	}
	if d, err := b.Sub(a); !errors.Is(err, ErrAmountRange) || d.Valid() {
		t.Fatal("below zero")
	}
	if c, err := a.Cmp(b); err != nil || c != 1 {
		t.Fatal(c, err)
	}
	// Different (unit, chain) never meet.
	pepe, _ := Sat(Pepecoin, 1)
	msat, _ := ChainMsat(Dogecoin, 1)
	ln := LightningMsat(1)
	for _, other := range []Amount{pepe, msat, ln, {}} {
		if _, err := a.Add(other); err == nil {
			t.Fatal("mixed add", other)
		}
		if _, err := a.Cmp(other); err == nil {
			t.Fatal("mixed cmp", other)
		}
	}
	if !errors.Is(func() error { _, err := a.Add(pepe); return err }(), ErrAmountMixed) {
		t.Fatal("ErrAmountMixed")
	}
	// sat → chain msat → whole sat + remainder.
	m, err := a.ToChainMsat()
	if v, _ := m.Uint64(); err != nil || v != 1_500_000 || m.Unit() != UnitChainMsat || m.Chain() != Dogecoin {
		t.Fatal(m, err)
	}
	if again, _ := m.ToChainMsat(); again.String() != m.String() {
		t.Fatal("msat stays msat")
	}
	if _, err := ln.ToChainMsat(); !errors.Is(err, ErrAmountMixed) {
		t.Fatal("Lightning msat is not chain msat")
	}
	odd, _ := ChainMsat(Dogecoin, 123_456)
	s, rem, err := odd.FloorSat()
	if sv, _ := s.Uint64(); err != nil || sv != 123 || rem.String() != "456 msat of dogecoin" || s.Unit() != UnitChainSat {
		t.Fatal(s, rem, err)
	}
	if _, _, err := a.FloorSat(); err == nil {
		t.Fatal("FloorSat takes msat")
	}
	// Beyond 64 bits: dogecoin's supply in msat.
	huge, _ := new(big.Int).SetString("15000000000000000000000", 10)
	h, err := NewAmount(UnitChainMsat, Dogecoin, huge)
	if err != nil || h.Value().Cmp(huge) != 0 {
		t.Fatal(err)
	}
	if _, ok := h.Uint64(); ok {
		t.Fatal("does not fit 64 bits")
	}
	h.Value().SetInt64(0)
	if h.IsZero() {
		t.Fatal("Value returns a copy")
	}
	top, _ := NewAmount(UnitChainMsat, Dogecoin, maxAmount)
	one, _ := ChainMsat(Dogecoin, 1)
	if _, err := top.Add(one); !errors.Is(err, ErrAmountRange) {
		t.Fatal("past 40 digits")
	}
	var zero Amount
	if zero.Valid() || !zero.IsZero() || zero.String() != "an invalid amount" || zero.Value().Sign() != 0 {
		t.Fatal("zero Amount")
	}
	if _, ok := zero.Uint64(); ok {
		t.Fatal("zero Uint64")
	}
}

func TestNewAmountRefuses(t *testing.T) {
	one := big.NewInt(1)
	cases := []struct {
		unit  Unit
		chain ChainID
		v     *big.Int
	}{
		{0, Dogecoin, one}, {Unit(9), Dogecoin, one}, {UnitChainSat, "", one}, {UnitChainMsat, "Doge", one},
		{UnitLightningMsat, Dogecoin, one}, {UnitChainSat, Dogecoin, big.NewInt(-1)}, {UnitChainSat, Dogecoin, nil},
		{UnitChainSat, Dogecoin, new(big.Int).Add(maxAmount, one)},
	}
	for _, c := range cases {
		if _, err := NewAmount(c.unit, c.chain, c.v); err == nil {
			t.Errorf("%v %q %v accepted", c.unit, c.chain, c.v)
		}
	}
}

func TestParseAmount(t *testing.T) {
	ok := []*typesv1.Amount{
		{Unit: UnitChainSat, Chain: "dogecoin", Value: "0"},
		{Unit: UnitChainMsat, Chain: "flokicoin-regtest", Value: strings.Repeat("9", 40)},
		{Unit: UnitLightningMsat, Value: "1000"},
	}
	for _, m := range ok {
		a, err := ParseAmount(m)
		if err != nil || !proto.Equal(a.Proto(), m) {
			t.Errorf("%v: %v", m, err)
		}
	}
	bad := []*typesv1.Amount{
		nil,
		{Unit: UnitChainSat, Chain: "dogecoin", Value: ""},
		{Unit: UnitChainSat, Chain: "dogecoin", Value: "01"},
		{Unit: UnitChainSat, Chain: "dogecoin", Value: "-1"},
		{Unit: UnitChainSat, Chain: "dogecoin", Value: "+1"},
		{Unit: UnitChainSat, Chain: "dogecoin", Value: "1.5"},
		{Unit: UnitChainSat, Chain: "dogecoin", Value: " 1"},
		{Unit: UnitChainSat, Chain: "dogecoin", Value: strings.Repeat("9", 41)},
		{Unit: 0, Chain: "dogecoin", Value: "1"},
		{Unit: 77, Chain: "dogecoin", Value: "1"},
		{Unit: UnitChainSat, Value: "1"},
		{Unit: UnitLightningMsat, Chain: "dogecoin", Value: "1"},
	}
	for _, m := range bad {
		if _, err := ParseAmount(m); !errors.Is(err, ErrAmount) && !errors.Is(err, ErrAmountRange) {
			t.Errorf("%v: %v", m, err)
		}
	}
}

// TestAmountProperty: sat → msat → sat is exact, and msat = 1000 × sat + remainder with the remainder below 1000.
func TestAmountProperty(t *testing.T) {
	r := rand.New(rand.NewPCG(9, 10))
	for range 5000 {
		v := r.Uint64()
		s, _ := Sat(Litecoin, v)
		m, err := s.ToChainMsat()
		if err != nil {
			t.Fatal(err)
		}
		back, rem, _ := m.FloorSat()
		if c, _ := back.Cmp(s); c != 0 || !rem.IsZero() {
			t.Fatal("round trip", v)
		}
		mv, _ := ChainMsat(Litecoin, v)
		q, rm, _ := mv.FloorSat()
		got := new(big.Int).Add(new(big.Int).Mul(q.Value(), big.NewInt(1000)), rm.Value())
		if r, _ := rm.Uint64(); got.Uint64() != v || r >= 1000 {
			t.Fatal("split", v)
		}
	}
}

func FuzzParseAmount(f *testing.F) {
	f.Add(int32(1), "dogecoin", "123")
	f.Add(int32(3), "", "0")
	f.Add(int32(2), "a-b", "0001")
	f.Fuzz(func(t *testing.T, unit int32, chain, value string) {
		m := &typesv1.Amount{Unit: Unit(unit), Chain: chain, Value: value}
		a, err := ParseAmount(m)
		if err != nil {
			return
		}
		if !proto.Equal(a.Proto(), m) {
			t.Fatalf("not canonical: %v → %v", m, a.Proto())
		}
		if a.Unit() == UnitLightningMsat != (a.Chain() == "") {
			t.Fatal("chain rule")
		}
	})
}
