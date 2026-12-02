package types

import (
	"errors"
	"strings"
	"testing"

	"github.com/soprinter/go-sharenote/v2/snp02"
)

func TestCheckGroupV1(t *testing.T) {
	reg := Default()
	g, err := reg.CheckGroup(Flokicoin, []ChainID{Dogecoin, Pepecoin, Bellscoin, Trumpow})
	if err != nil {
		t.Fatal(err)
	}
	if g.AuxHeight != 4 || g.VersionMask != 0x0000E000 || g.Algorithm != snp02.AlgScryptAux || len(g.Aux) != 4 || g.Parent.ID != Flokicoin {
		t.Fatalf("height %d mask %08x %s", g.AuxHeight, g.VersionMask, g.Algorithm)
	}
	if g, err := reg.CheckGroup(Flokicoin, nil); err != nil || g.AuxHeight != 0 || g.VersionMask != 0x1FC0E000 {
		t.Fatal("parent alone", g, err)
	}
	if g, err := reg.CheckGroup(Flokicoin, []ChainID{Bellscoin}); err != nil || g.VersionMask != 0x1FC0E000&^bellsMask {
		t.Fatal("bellscoin narrows only its 5 bits", err)
	}
	if g, err := reg.CheckGroupRegtest(); err != nil || g.AuxHeight != 4 {
		t.Fatal("regtest", err)
	}
	// Litecoin is gated off as a parent unless the build enables mweb-parent (none in v1).
	if _, err := reg.CheckGroup(Litecoin, []ChainID{Dogecoin}); !errors.Is(err, ErrParentGate) || !strings.Contains(err.Error(), "Litecoin") {
		t.Fatal(err)
	}
	g, err = reg.CheckGroup(Litecoin, []ChainID{Flokicoin, Dogecoin, Pepecoin, Bellscoin, Trumpow}, "mweb-parent")
	if err != nil || g.AuxHeight != 4 || g.VersionMask != 0x0000E000 {
		t.Fatal("gated parent with the gate", err)
	}
}

// CheckGroupRegtest is the v1 group on regtest, for the e2e stack.
func (r *Registry) CheckGroupRegtest() (Group, error) {
	return r.CheckGroup(FlokicoinRegtest, []ChainID{DogecoinRegtest, PepecoinRegtest, BellscoinRegtest, TrumpowRegtest})
}

func TestCheckGroupRefuses(t *testing.T) {
	reg := Default()
	cases := []struct {
		parent ChainID
		aux    []ChainID
		err    error
	}{
		{"nope", nil, ErrUnknownChain},
		{Flokicoin, []ChainID{"nope"}, ErrUnknownChain},
		{Dogecoin, nil, ErrGroupRole},
		{Flokicoin, []ChainID{Litecoin}, ErrGroupRole},
		{Flokicoin, []ChainID{ZChain}, ErrGroupRole},
		{Flokicoin, []ChainID{Flokicoin}, ErrGroupDuplicate},
		{Flokicoin, []ChainID{Dogecoin, Dogecoin}, ErrGroupDuplicate},
		{Flokicoin, []ChainID{DogecoinRegtest}, ErrGroupNetwork},
	}
	for _, c := range cases {
		if _, err := reg.CheckGroup(c.parent, c.aux); !errors.Is(err, c.err) {
			t.Errorf("%s %v: %v, want %v", c.parent, c.aux, err, c.err)
		}
	}
}

// A chain set the registry would accept entry by entry but a group cannot mine.
func TestCheckGroupAliasAndSeparation(t *testing.T) {
	coop := func(id ChainID, name string, auxID uint32, alg string) Chain {
		c, _ := Default().Lookup(Dogecoin)
		c.ID, c.Name, c.AuxChainID, c.Genesis, c.Addresses.P2PKH, c.Algorithm = id, name, auxID, strings.Repeat("1", 64), 99, alg
		return c
	}
	reg, err := NewRegistry(append(builtin(), coop("coopa", "Coop A", 0x30, "scrypt"), func() Chain {
		c := coop("coopb", "Coop B", 0x524E, "scrypt")
		c.Genesis, c.Addresses.P2PKH = strings.Repeat("2", 64), 98
		return c
	}(), func() Chain {
		c := coop("coopc", "Coop C", 0x31, "sha256d")
		c.Genesis, c.Addresses.P2PKH = strings.Repeat("3", 64), 97
		return c
	}())...)
	if err != nil {
		t.Fatal(err)
	}
	_, err = reg.CheckGroup(Flokicoin, []ChainID{"coopa", Bellscoin})
	if !errors.Is(err, ErrChainIDAlias) ||
		!strings.Contains(err.Error(), "Coop A's id 0x30 reads as Bellscoin's (0x10) under Bellscoin's 5-bit mask") {
		t.Fatal(err)
	}
	_, err = reg.CheckGroup(Flokicoin, []ChainID{"coopb"})
	if !errors.Is(err, ErrAuxSeparation) || !errors.Is(err, snp02.ErrSlotsCollide) ||
		!strings.Contains(err.Error(), "Coop B collides with z-chain within height 8 (the cap)") {
		t.Fatal(err)
	}
	if _, err := reg.CheckGroup(Flokicoin, []ChainID{"coopc"}); !errors.Is(err, ErrGroupAlgorithm) {
		t.Fatal(err)
	}
	if _, err := reg.CheckGroup(Flokicoin, []ChainID{"coopa", Dogecoin}); err != nil {
		t.Fatal("0x30 with 16-bit readers only", err)
	}
}

// TestAliasesProperty: Aliases is exactly "other's id, in its field, read through the reader's mask, equals the
// reader's id".
func TestAliasesProperty(t *testing.T) {
	b, _ := Default().Lookup(Bellscoin)
	d, _ := Default().Lookup(Dogecoin)
	for id := uint32(0); id < 1<<10; id++ {
		other := d
		other.AuxChainID = id & 0xFFFF
		if Aliases(&b, &other) != (id&0x1F == 0x10) {
			t.Fatalf("bellscoin reading 0x%X", id)
		}
		if Aliases(&d, &other) != (id == 0x62) {
			t.Fatalf("dogecoin reading 0x%X", id)
		}
	}
	l, _ := Default().Lookup(Litecoin)
	if Aliases(&l, &d) || Aliases(&d, &l) {
		t.Fatal("litecoin has no chain id")
	}
}
