package types

import (
	"bytes"
	"errors"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/soprinter/go-sharenote/v3/snp02"
)

var mainSix = []ChainID{Flokicoin, Dogecoin, Pepecoin, Bellscoin, Trumpow, Litecoin}

// TestSixChains pins the facts of plan-nspd P3 / N0 and §19 (B-12+, M-11, B-7, N-11) for each chain on main net.
func TestSixChains(t *testing.T) {
	type want struct {
		auxID    uint32
		hasAux   bool
		maskBits int
		roles    []Role
		segwit   bool
		gate     string
		caps     []string
		interval time.Duration
	}
	cases := map[ChainID]want{
		Flokicoin: {0x21, true, 6, []Role{RoleParent, RoleAux}, true, "", nil, time.Minute},
		Dogecoin:  {0x62, true, 16, []Role{RoleAux}, false, "", nil, time.Minute},
		Pepecoin:  {0x3f, true, 16, []Role{RoleAux}, false, "", nil, time.Minute},
		Bellscoin: {0x10, true, 5, []Role{RoleAux}, true, "", nil, time.Minute},
		Trumpow:   {0xa8, true, 16, []Role{RoleAux}, false, "", nil, time.Minute},
		Litecoin:  {0, false, 0, []Role{RoleParent}, true, "mweb-parent", []string{"mweb"}, 150 * time.Second},
	}
	reg := Default()
	for id, w := range cases {
		c, ok := reg.Lookup(id)
		if !ok {
			t.Fatalf("%s missing", id)
		}
		maskBits := 0
		for m := c.ChainIDMask; m != 0; m &= m - 1 {
			maskBits++
		}
		switch {
		case c.HasAuxChainID != w.hasAux || c.AuxChainID != w.auxID, maskBits != w.maskBits, !slices.Equal(c.Roles, w.roles),
			c.Addresses.Segwit() != w.segwit, c.ParentGate != w.gate, !slices.Equal(c.RequiredCapabilities, w.caps),
			c.TargetInterval != w.interval, c.Decimals != 8, c.BlockHashFunc != BlockHashSHA256D, c.Algorithm != "scrypt",
			c.Network != NetworkMain:
			t.Errorf("%s: %+v", id, c)
		}
		rt, ok := reg.Lookup(id + "-regtest")
		if !ok || rt.Network != NetworkRegtest || rt.AuxChainID != c.AuxChainID || rt.ChainIDMask != c.ChainIDMask ||
			!slices.Equal(rt.Roles, c.Roles) || rt.Addresses.Segwit() != c.Addresses.Segwit() || rt.ParentGate != c.ParentGate {
			t.Errorf("%s-regtest disagrees with main net", id)
		}
	}
	z, ok := reg.Lookup(ZChain)
	if !ok || z.AuxChainID != 0x534E || !z.HasAuxChainID || z.MergeScheme != MergeAuxPoW {
		t.Fatal("z-chain", z)
	}
	if len(reg.Chains()) != 13 {
		t.Fatal(len(reg.Chains()))
	}
}

// TestAddressPrefixesDistinct: on main net, no two of the six chains share a P2PKH version or a segwit prefix, and an
// address of one never parses as another's (a typed address names one chain). Regtest chains share 0x6f by design.
func TestAddressPrefixesDistinct(t *testing.T) {
	reg := Default()
	versions, hrps := map[byte]ChainID{}, map[string]ChainID{}
	hash := []byte("0123456789abcdefghij")
	for _, a := range mainSix {
		ca, _ := reg.Lookup(a)
		if other, dup := versions[ca.Addresses.P2PKH]; dup {
			t.Errorf("%s and %s share P2PKH 0x%02x", a, other, ca.Addresses.P2PKH)
		}
		versions[ca.Addresses.P2PKH] = a
		if ca.Addresses.Segwit() {
			if other, dup := hrps[ca.Addresses.SegwitHRP]; dup {
				t.Errorf("%s and %s share %q", a, other, ca.Addresses.SegwitHRP)
			}
			hrps[ca.Addresses.SegwitHRP] = a
		}
		scripts := [][]byte{p2pkhScript(hash)}
		if ca.Addresses.Segwit() {
			scripts = append(scripts, append([]byte{0, 20}, hash...))
		}
		for _, s := range scripts {
			addr, err := ca.Address(s)
			if err != nil {
				t.Fatal(err)
			}
			for _, b := range mainSix {
				cb, _ := reg.Lookup(b)
				_, err := cb.ParseAddress(addr)
				if (a == b) != (err == nil) {
					t.Errorf("%s address %s parsed by %s: %v", a, addr, b, err)
				}
			}
		}
	}
	if len(versions) != 6 || len(hrps) != 3 {
		t.Fatal(versions, hrps)
	}
}

func TestSubsidy(t *testing.T) {
	const c = coin
	cases := []struct {
		id     ChainID
		height uint64
		sat    uint64
		ok     bool
	}{
		{Flokicoin, 0, 1000 * c, true}, {Flokicoin, 209_999, 1000 * c, true}, {Flokicoin, 210_000, 500 * c, true},
		{Flokicoin, 5 * 210_000, 3125 * c / 100, true}, {Flokicoin, 6 * 210_000, 21 * c, true}, {Flokicoin, 1 << 40, 21 * c, true},
		{FlokicoinRegtest, 150, 500 * c, true},
		{Dogecoin, 0, 0, false}, {Dogecoin, 144_999, 0, false}, {Dogecoin, 145_000, 250_000 * c, true},
		{Dogecoin, 200_000, 125_000 * c, true}, {Dogecoin, 599_999, 15_625 * c, true}, {Dogecoin, 600_000, 10_000 * c, true},
		{DogecoinRegtest, 0, 500_000 * c, true}, {DogecoinRegtest, 899, 15_625 * c, true}, {DogecoinRegtest, 900, 10_000 * c, true},
		{Pepecoin, 0, 500_000 * c, true}, {Pepecoin, 600_000, 10_000 * c, true},
		{Trumpow, 0, 1_000_000 * c, true}, {Trumpow, 699_999, 15_625 * c, true}, {Trumpow, 700_000, 10_000 * c, true},
		{TrumpowRegtest, 1050, 10_000 * c, true},
		{Litecoin, 0, 50 * c, true}, {Litecoin, 840_000, 25 * c, true}, {Litecoin, 64 * 840_000, 0, true},
		{Litecoin, 63 * 840_000, 0, true}, {Litecoin, 33 * 840_000, 0, true}, {Litecoin, 32 * 840_000, 1, true},
		{Bellscoin, 100, 2 * c, true}, {Bellscoin, 101, 0, false}, {Bellscoin, 144_000, 2 * c, true},
		{Bellscoin, 144_999, 2 * c, true}, {Bellscoin, 145_000, 0, false}, {Bellscoin, 518_400, 2 * c, true},
		{BellscoinRegtest, 0, 2 * c, true}, {BellscoinRegtest, 101, 0, false},
		{ZChain, 0, 0, false},
	}
	for _, tc := range cases {
		ch, _ := Default().Lookup(tc.id)
		if sat, ok := ch.Subsidy(tc.height); sat != tc.sat || ok != tc.ok {
			t.Errorf("%s at %d: %d %v, want %d %v", tc.id, tc.height, sat, ok, tc.sat, tc.ok)
		}
	}
	// Property: within the registry, a halving era never grows with the height.
	for _, ch := range Default().Chains() {
		for i, e := range ch.SubsidyEras {
			if e.Kind != EraHalving {
				continue
			}
			end := e.From + 70*e.Interval
			if i+1 < len(ch.SubsidyEras) {
				end = ch.SubsidyEras[i+1].From
			}
			prev, _ := ch.Subsidy(e.From)
			for h := e.From; h < end; h += max(1, (end-e.From)/997) {
				if v, _ := ch.Subsidy(h); v > prev {
					t.Fatalf("%s grows at %d", ch.ID, h)
				} else {
					prev = v
				}
			}
		}
	}
}

func TestNewRegistryRefuses(t *testing.T) {
	good := func() Chain { c, _ := Default().Lookup(Dogecoin); return c }
	cases := map[string]func(c *Chain) []Chain{
		"bad id":             func(c *Chain) []Chain { c.ID = "Doge"; return nil },
		"no name":            func(c *Chain) []Chain { c.Name = ""; return nil },
		"decimals 6":         func(c *Chain) []Chain { c.Decimals = 6; return nil },
		"genesis uppercase":  func(c *Chain) []Chain { c.Genesis = strings.ToUpper(c.Genesis); return nil },
		"fork block hash":    func(c *Chain) []Chain { c.ForkBlock = &BlockRef{1, "xx"}; return nil },
		"no interval":        func(c *Chain) []Chain { c.TargetInterval = 0; return nil },
		"no role":            func(c *Chain) []Chain { c.Roles = nil; return nil },
		"repeated role":      func(c *Chain) []Chain { c.Roles = []Role{RoleAux, RoleAux}; return nil },
		"unknown role":       func(c *Chain) []Chain { c.Roles = []Role{Role(7)}; return nil },
		"aux without id":     func(c *Chain) []Chain { c.HasAuxChainID = false; return nil },
		"aux without auxpow": func(c *Chain) []Chain { c.MergeScheme = 0; return nil },
		"unknown scheme":     func(c *Chain) []Chain { c.MergeScheme = 9; return nil },
		"z-chain id":         func(c *Chain) []Chain { c.AuxChainID = snp02.ChainID; return nil },
		"id outside mask":    func(c *Chain) []Chain { c.ChainIDMask = bellsMask; c.AuxChainID = 0x40; return nil },
		"id without mask":    func(c *Chain) []Chain { c.ChainIDMask = 0; return nil },
		"gate on aux":        func(c *Chain) []Chain { c.ParentGate = "x"; return nil },
		"main suffix":        func(c *Chain) []Chain { c.Network = NetworkRegtest; return nil },
		"unknown network":    func(c *Chain) []Chain { c.Network = 9; return nil },
		"aux algorithm":      func(c *Chain) []Chain { c.Algorithm = "scrypt-aux"; return nil },
		"unknown algorithm":  func(c *Chain) []Chain { c.Algorithm = "x11"; return nil },
		"block hash":         func(c *Chain) []Chain { c.BlockHashFunc = 0; return nil },
		"hrp":                func(c *Chain) []Chain { c.Addresses.SegwitHRP = "Doge"; return nil },
		"P2PKH is P2SH":      func(c *Chain) []Chain { c.Addresses.P2SHVersions = []byte{30}; return nil },
		"no subsidy":         func(c *Chain) []Chain { c.SubsidyEras = nil; return nil },
		"subsidy from 1":     func(c *Chain) []Chain { c.SubsidyEras = []SubsidyEra{fixed(1, 1)}; return nil },
		"subsidy order": func(c *Chain) []Chain {
			c.SubsidyEras = []SubsidyEra{fixed(0, 1), fixed(5, 1), fixed(5, 1)}
			return nil
		},
		"halving interval": func(c *Chain) []Chain { c.SubsidyEras = []SubsidyEra{halving(0, 1, 0, 0)}; return nil },
		"era kind":         func(c *Chain) []Chain { c.SubsidyEras = []SubsidyEra{{Kind: 9}}; return nil },
		"z-chain shape":    func(c *Chain) []Chain { z, _ := Default().Lookup(ZChain); z.Genesis = c.Genesis; return []Chain{z} },
		"twice":            func(c *Chain) []Chain { return []Chain{*c, *c} },
		"genesis twice": func(c *Chain) []Chain {
			d := *c
			d.ID, d.AuxChainID, d.Addresses.P2PKH = "dogecoin2", 0x70, 31
			return []Chain{*c, d}
		},
		"aux id twice": func(c *Chain) []Chain {
			d := *c
			d.ID, d.Genesis, d.Addresses.P2PKH = "dogecoin2", strings.Repeat("0", 64), 31
			return []Chain{*c, d}
		},
		"header format":   func(c *Chain) []Chain { c.HeaderFormat = 0; return nil },
		"header format 9": func(c *Chain) []Chain { c.HeaderFormat = 9; return nil },
		"z-chain network unspecified": func(c *Chain) []Chain {
			z, _ := Default().Lookup(ZChain)
			z.Network = NetworkUnspecified
			return []Chain{z}
		},
		"any network on a chain": func(c *Chain) []Chain { c.Network = NetworkAny; return nil },
	}
	for name, mut := range cases {
		c := good()
		set := mut(&c)
		if set == nil {
			set = []Chain{c}
		}
		if _, err := NewRegistry(set...); !errors.Is(err, ErrRegistry) {
			t.Errorf("%s: %v", name, err)
		}
	}
	// P3R1-EXT-06: chains may share address prefixes, main net included (Dingocoin uses Dogecoin's P2PKH 0x1E; two
	// segwit chains one HRP): an address is always read for a named chain.
	shared := good()
	shared.ID, shared.Name, shared.Genesis, shared.AuxChainID = "dingocoin", "Dingocoin", strings.Repeat("0", 64), 0x70
	l, _ := Default().Lookup(Litecoin)
	l2 := l
	l2.ID, l2.Name, l2.Genesis = "litecoin2", "Litecoin 2", strings.Repeat("1", 64)
	r, err := NewRegistry(good(), shared, l, l2)
	if err != nil {
		t.Fatalf("shared prefixes on main: %v", err)
	}
	// The same address is the same script on both, and each chain reads it for itself.
	dc, _ := r.Lookup(Dogecoin)
	dg, _ := r.Lookup("dingocoin")
	script := append(append([]byte{0x76, 0xa9, 0x14}, bytes.Repeat([]byte{7}, 20)...), 0x88, 0xac)
	addr, err := dc.Address(script)
	if err != nil {
		t.Fatal(err)
	}
	s1, err1 := dc.ParseAddress(addr)
	s2, err2 := dg.ParseAddress(addr)
	if err1 != nil || err2 != nil || !bytes.Equal(s1, script) || !bytes.Equal(s2, script) {
		t.Fatalf("shared prefix read differently: %x %v / %x %v", s1, err1, s2, err2)
	}
	// Regtest chains may share P2PKH versions; a test-net entry with its suffix is fine.
	d := good()
	d.ID, d.Network = "dogecoin-testnet", NetworkTest
	if _, err := NewRegistry(builtin()[1:]...); err != nil {
		t.Fatal(err)
	}
	if _, err := NewRegistry(d); err != nil {
		t.Fatal(err)
	}
}

func TestRegistryLookups(t *testing.T) {
	reg := Default()
	c, _ := reg.Lookup(Dogecoin)
	c.Roles[0] = RoleParent
	c.SubsidyEras[0].Kind = EraFixed
	if again, _ := reg.Lookup(Dogecoin); again.Roles[0] != RoleAux || again.SubsidyEras[0].Kind != EraUnmodelled {
		t.Fatal("Lookup returns copies")
	}
	if _, ok := reg.Lookup("nope"); ok {
		t.Fatal("unknown")
	}
	for _, ch := range reg.Chains() {
		if ch.ID == ZChain {
			if _, ok := reg.ByGenesis("", nil); ok {
				t.Fatal("the z-chain has no genesis")
			}
			continue
		}
		got, ok := reg.ByGenesis(ch.Genesis, nil)
		if !ok || got.ID != ch.ID {
			t.Fatal("ByGenesis", ch.ID)
		}
		if _, ok := reg.ByGenesis(ch.Genesis, &BlockRef{1, ch.Genesis}); ok {
			t.Fatal("fork block must match")
		}
	}
	forked, _ := reg.Lookup(Bellscoin)
	forked.ID, forked.Network, forked.AuxChainID = "bellscoin-testnet", NetworkTest, 0x11
	forked.ForkBlock = &BlockRef{144_000, strings.Repeat("ab", 32)}
	r2, err := NewRegistry(append(builtin(), forked)...)
	if err != nil {
		t.Fatal(err)
	}
	if got, ok := r2.ByGenesis(forked.Genesis, forked.ForkBlock); !ok || got.ID != "bellscoin-testnet" {
		t.Fatal("fork block")
	}
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			if c, _ := Default().Lookup(Flokicoin); c.AuxChainID != 0x21 {
				t.Error("concurrent")
			}
		})
	}
	wg.Wait()
}

func TestBlockHashAndMasks(t *testing.T) {
	f, _ := Default().Lookup(Flokicoin)
	if _, err := f.BlockHash(make([]byte, 79)); !errors.Is(err, ErrHeaderSize) {
		t.Fatal(err)
	}
	bad := f
	bad.BlockHashFunc = 0
	if _, err := bad.BlockHash(make([]byte, 80)); !errors.Is(err, ErrBlockHashFunc) {
		t.Fatal(err)
	}
	if f.SafeVersionMask() != 0x1FC0E000 || f.VersionField() != 0x00210000 || f.ReadChainID(0x20210000|0x100) != 0x21 {
		t.Fatalf("%08x %08x", f.SafeVersionMask(), f.VersionField())
	}
	b, _ := Default().Lookup(Bellscoin)
	if b.ReadChainID(0x00300000) != 0x10 || b.SafeVersionMask() != 0x1FE0E000 {
		t.Fatal("bellscoin reads 5 bits")
	}
	d, _ := Default().Lookup(Dogecoin)
	if d.ReadChainID(0x20210000) != 0x2021 || d.SafeVersionMask() != 0x0000E000 {
		t.Fatal("dogecoin reads 16 bits")
	}
	l, _ := Default().Lookup(Litecoin)
	if l.ReadChainID(0xffffffff) != 0 || l.VersionField() != 0 || l.SafeVersionMask() != BIP320VersionMask {
		t.Fatal("litecoin has no chain id")
	}
}
