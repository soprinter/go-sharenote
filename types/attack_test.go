package types

import (
	"bytes"
	"errors"
	"fmt"
	"math/big"
	"math/bits"
	"math/rand/v2"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/soprinter/go-sharenote/v3/snp02"
	"github.com/soprinter/go-sharenote/v3/types/typesv1"
	"google.golang.org/protobuf/proto"
)

// Attack and bypass cases of plan-nspd P3.5 (Definition of done): what an operator, a client or an insider can paste
// or craft into a configuration, and what the package does with it.

func lookup(t testing.TB, id ChainID) *Chain {
	t.Helper()
	c, ok := Default().Lookup(id)
	if !ok {
		t.Fatalf("%s missing", id)
	}
	return &c
}

// TestCrossChainPasteUndetectable pins the one main-net cross-chain paste no parser can catch: bellscoin's P2SH
// version (30) is dogecoin's P2PKH version, so a bellscoin P2SH address and a dogecoin P2PKH address of the same hash
// are the same 25 characters. Bellscoin refuses it (a P2SH); dogecoin accepts it as a P2PKH paying that hash — the
// bytes carry no chain, so this is the behaviour, and a payout configured from it pays a key hash, not the bellscoin
// script. Every other pair of main-net formats is disjoint (the second half of the test), so every other paste is
// refused.
func TestCrossChainPasteUndetectable(t *testing.T) {
	doge, bells := lookup(t, Dogecoin), lookup(t, Bellscoin)
	hash := bytes.Repeat([]byte{0x42}, 20)
	addr := base58CheckEncode(append([]byte{30}, hash...))
	if !strings.HasPrefix(addr, "D") {
		t.Fatal(addr)
	}
	if _, err := bells.ParseAddress(addr); !errors.Is(err, ErrAddressType) || !strings.Contains(err.Error(), "P2SH") {
		t.Fatalf("bellscoin must refuse its own P2SH: %v", err)
	}
	script, err := doge.ParseAddress(addr)
	if err != nil || !bytes.Equal(script, p2pkhScript(hash)) {
		t.Fatalf("dogecoin reads the same bytes as its P2PKH (undetectable): %x %v", script, err)
	}

	// Every collision between one main-net chain's P2SH versions and another's P2PKH version: exactly this one.
	var main []*Chain
	for _, id := range mainSix {
		main = append(main, lookup(t, id))
	}
	var collisions []string
	for _, a := range main {
		for _, b := range main {
			if a.ID != b.ID && bytes.IndexByte(a.Addresses.P2SHVersions, b.Addresses.P2PKH) >= 0 {
				collisions = append(collisions, fmt.Sprintf("%s P2SH = %s P2PKH (%d)", a.ID, b.ID, b.Addresses.P2PKH))
			}
		}
	}
	if want := []string{"bellscoin P2SH = dogecoin P2PKH (30)"}; !slices.Equal(collisions, want) {
		t.Fatalf("main-net format collisions %v, want %v", collisions, want)
	}
}

// TestCrossChainPasteRefused: an address of any main-net chain, of any type (P2PKH, P2SH, P2WPKH, P2WSH, taproot), is
// accepted only by the chain and type it names — except the bellscoin P2SH / dogecoin P2PKH pair above. Bitcoin and
// test-network addresses are refused on main net.
func TestCrossChainPasteRefused(t *testing.T) {
	hash := bytes.Repeat([]byte{0x24}, 20)
	prog32 := bytes.Repeat([]byte{0x24}, 32)
	type addr struct {
		from ChainID
		kind string
		s    string
	}
	var all []addr
	for _, id := range mainSix {
		c := lookup(t, id)
		all = append(all, addr{id, "p2pkh", base58CheckEncode(append([]byte{c.Addresses.P2PKH}, hash...))})
		for _, v := range c.Addresses.P2SHVersions {
			all = append(all, addr{id, "p2sh", base58CheckEncode(append([]byte{v}, hash...))})
		}
		if c.Addresses.Segwit() {
			for _, w := range []struct {
				kind string
				ver  byte
				prog []byte
			}{{"p2wpkh", 0, hash}, {"p2wsh", 0, prog32}, {"taproot", 1, prog32}} {
				s, err := segwitEncode(c.Addresses.SegwitHRP, w.ver, w.prog)
				if err != nil {
					t.Fatal(err)
				}
				all = append(all, addr{id, w.kind, s})
			}
		}
	}
	// Bitcoin main and test, and every regtest chain's P2PKH.
	btcP2WPKH, _ := segwitEncode("bc", 0, hash)
	btcTest, _ := segwitEncode("tb", 0, hash)
	foreign := []string{
		base58CheckEncode(append([]byte{0x00}, hash...)), base58CheckEncode(append([]byte{0x05}, hash...)),
		btcP2WPKH, btcTest, base58CheckEncode(append([]byte{0x6f}, hash...)),
	}
	for _, id := range mainSix {
		c := lookup(t, id)
		for _, a := range all {
			_, err := c.ParseAddress(a.s)
			undetectable := a.from == Bellscoin && a.kind == "p2sh" && id == Dogecoin
			if want := (a.from == id && (a.kind == "p2pkh" || a.kind == "p2wpkh")) || undetectable; (err == nil) != want {
				t.Errorf("%s parsing %s %s %s: %v", id, a.from, a.kind, a.s, err)
			}
			if err != nil && !errors.Is(err, ErrAddress) && !errors.Is(err, ErrAddressType) {
				t.Errorf("%s: refusal %v is neither ErrAddress nor ErrAddressType", id, err)
			}
		}
		for _, s := range foreign {
			if _, err := c.ParseAddress(s); err == nil {
				t.Errorf("%s accepted foreign %s", id, s)
			}
		}
	}
}

// TestRegtestPasteUndetectable pins the regtest behaviour: every regtest chain uses P2PKH version 0x6f, so an
// address of one regtest chain is accepted by every other (the e2e stack must not rely on the parser to tell them
// apart), and bellscoin-regtest's segwit prefix is Bitcoin regtest's "bcrt".
func TestRegtestPasteUndetectable(t *testing.T) {
	hash := bytes.Repeat([]byte{0x31}, 20)
	addr := base58CheckEncode(append([]byte{0x6f}, hash...))
	for _, id := range []ChainID{FlokicoinRegtest, DogecoinRegtest, PepecoinRegtest, BellscoinRegtest, TrumpowRegtest, LitecoinRegtest} {
		if s, err := lookup(t, id).ParseAddress(addr); err != nil || !bytes.Equal(s, p2pkhScript(hash)) {
			t.Errorf("%s: %v", id, err)
		}
	}
	btcRegtest, _ := segwitEncode("bcrt", 0, hash)
	if _, err := lookup(t, BellscoinRegtest).ParseAddress(btcRegtest); err != nil {
		t.Fatal("bcrt1 is bellscoin-regtest's prefix too", err)
	}
	if _, err := lookup(t, Bellscoin).ParseAddress(addr); !errors.Is(err, ErrAddress) {
		t.Fatal("a regtest address on main net", err)
	}
}

// TestScriptHashAddressesRefused: on every chain, P2SH, P2WSH and segwit v1–v16 addresses are refused as address
// types (ErrAddressType), never accepted and never confused with a format error.
func TestScriptHashAddressesRefused(t *testing.T) {
	hash := bytes.Repeat([]byte{0x11}, 20)
	for _, c := range Default().Chains() {
		if c.ID == ZChain {
			continue
		}
		for _, v := range c.Addresses.P2SHVersions {
			if _, err := c.ParseAddress(base58CheckEncode(append([]byte{v}, hash...))); !errors.Is(err, ErrAddressType) {
				t.Errorf("%s P2SH 0x%02x: %v", c.ID, v, err)
			}
		}
		hrp := c.Addresses.SegwitHRP
		if hrp == "" {
			hrp = "fc" // a segwit address shown to a chain without segwit
		}
		for ver := byte(0); ver <= 16; ver++ {
			for _, n := range []int{20, 32, 40} {
				if ver == 0 && n == 40 {
					continue
				}
				s, _ := segwitEncode(hrp, ver, bytes.Repeat([]byte{0x11}, n))
				_, err := c.ParseAddress(s)
				accepted := ver == 0 && n == 20 && c.Addresses.Segwit()
				if accepted != (err == nil) || (!accepted && c.Addresses.Segwit() && !errors.Is(err, ErrAddressType)) {
					t.Errorf("%s segwit v%d/%d: %v", c.ID, ver, n, err)
				}
			}
		}
		// P2SH, P2WSH and taproot as scripts.
		for _, s := range [][]byte{
			append(append([]byte{0xa9, 0x14}, hash...), 0x87),
			append([]byte{0x00, 0x20}, bytes.Repeat([]byte{1}, 32)...),
			append([]byte{0x51, 0x20}, bytes.Repeat([]byte{1}, 32)...),
			append([]byte{0x51, 0x14}, hash...), // a segwit v1 program of 20 bytes, P2WPKH-sized
		} {
			if err := c.CheckPayoutScript(s); !errors.Is(err, ErrPayoutScript) {
				t.Errorf("%s script %x: %v", c.ID, s, err)
			}
		}
	}
}

// TestAddressEncodingAbuse: checksum-variant swaps, padding, whitespace, unicode and control characters, and
// truncation are refused.
func TestAddressEncodingAbuse(t *testing.T) {
	f := lookup(t, Flokicoin)
	hash := bytes.Repeat([]byte{0x5a}, 20)
	good, _ := f.Address(append([]byte{0, 20}, hash...))
	p2pkh, _ := f.Address(p2pkhScript(hash))
	// bech32m on a version-0 program, bech32 on a version-1 program.
	v0m := segwitWithConst("fc", 0, hash, bech32mConst)
	v1 := segwitWithConst("fc", 1, bytes.Repeat([]byte{0x5a}, 32), bech32Const)
	odd, _ := segwitEncode("fc", 0, hash[:19])
	for _, s := range []string{
		v0m, v1, odd,
		" " + good, good + " ", good + "\n", "\t" + p2pkh, p2pkh + "\x00", "\u200b" + p2pkh,
		strings.Replace(p2pkh, p2pkh[3:4], "0", 1), // 0 is not base58
		strings.Replace(good, "1", "١", 1),         // ARABIC-INDIC DIGIT ONE as the separator
		"ｆｃ1" + good[3:],                           // full-width prefix
		good[:len(good)-1], p2pkh[:len(p2pkh)-1], p2pkh[1:],
		"FC1" + good[3:], // mixed case
	} {
		if _, err := f.ParseAddress(s); err == nil {
			t.Errorf("%q accepted", s)
		}
	}
}

// segwitWithConst encodes a segwit address with checksum constant k, whatever the version.
func segwitWithConst(hrp string, ver byte, prog []byte, k uint32) string {
	conv, _ := convertBits(prog, 8, 5, true)
	data := append([]byte{ver}, conv...)
	mod := bech32Polymod(append(append(hrpExpand(hrp), data...), 0, 0, 0, 0, 0, 0)) ^ k
	var sb strings.Builder
	sb.WriteString(hrp + "1")
	for _, d := range data {
		sb.WriteByte(bech32Charset[d])
	}
	for i := range 6 {
		sb.WriteByte(bech32Charset[mod>>uint(5*(5-i))&31])
	}
	return sb.String()
}

// TestMarkerInPayout: FA BE 6D 6D anywhere in a payout key hash is refused at configuration time — by ParseAddress as
// well as CheckPayoutScript (ErrMarkerPayload), for P2PKH and P2WPKH, at every offset. Three marker bytes at the end
// of the hash are not a marker in the script (the script's fixed bytes follow); the assembled coinbase around them is
// SNP-07 Check's to refuse.
func TestMarkerInPayout(t *testing.T) {
	floki := lookup(t, Flokicoin)
	for off := 0; off+4 <= 20; off++ {
		hash := bytes.Repeat([]byte{0x77}, 20)
		copy(hash[off:], snp02.Marker[:])
		for _, script := range [][]byte{p2pkhScript(hash), append([]byte{0, 20}, hash...)} {
			if err := floki.CheckPayoutScript(script); !errors.Is(err, ErrMarkerPayload) {
				t.Errorf("offset %d script %x: %v", off, script, err)
			}
			addr := ""
			if len(script) == P2PKHScriptSize {
				addr = base58CheckEncode(append([]byte{floki.Addresses.P2PKH}, hash...))
			} else {
				addr, _ = segwitEncode(floki.Addresses.SegwitHRP, 0, hash)
			}
			if s, err := floki.ParseAddress(addr); !errors.Is(err, ErrMarkerPayload) || s != nil {
				t.Errorf("offset %d address %s: %x %v", off, addr, s, err)
			}
		}
	}
	for k := 1; k < 4; k++ {
		hash := bytes.Repeat([]byte{0x77}, 20)
		copy(hash[20-k:], snp02.Marker[:k])
		copy(hash[:4-k], snp02.Marker[k:])
		for _, script := range [][]byte{p2pkhScript(hash), append([]byte{0, 20}, hash...)} {
			if err := floki.CheckPayoutScript(script); err != nil {
				t.Errorf("partial marker (%d bytes at each end) %x: %v", k, script, err)
			}
		}
	}
	// Other script shapes a pasted hex script may take.
	for _, s := range [][]byte{
		append(append([]byte{0x21}, bytes.Repeat([]byte{2}, 33)...), 0xac),                   // P2PK
		{0x6a, 0x04, 0xfa, 0xbe, 0x6d, 0x6d},                                                 // OP_RETURN
		append(p2pkhScript(bytes.Repeat([]byte{1}, 20)), 0x00),                               // trailing byte
		p2pkhScript(bytes.Repeat([]byte{1}, 20))[:24],                                        // truncated
		append(append([]byte{0x76, 0xa9, 0x14}, bytes.Repeat([]byte{1}, 20)...), 0x87, 0xac), // EQUAL, not EQUALVERIFY
		append([]byte{0x00, 0x15}, bytes.Repeat([]byte{1}, 20)...),                           // push 21 of 20
	} {
		if err := floki.CheckPayoutScript(s); !errors.Is(err, ErrPayoutScript) {
			t.Errorf("%x: %v", s, err)
		}
	}
}

// TestAmountAttacks: overflow, negative results, non-canonical decimals and unit/chain mixing are refused.
func TestAmountAttacks(t *testing.T) {
	// Non-canonical or hostile value strings.
	for _, v := range []string{"00", "0000000000", "-0", "+0", "0x10", "1e3", "1E3", ".5", "5.", "1,000", "1_000", "1 000",
		"１", "١", "1\n", "\t1", "1\x00", "NaN", "Inf", strings.Repeat("0", 40), strings.Repeat("1", 41),
		"1" + strings.Repeat("0", 40)} {
		if _, err := ParseAmount(&typesv1.Amount{Unit: UnitChainSat, Chain: "dogecoin", Value: v}); !errors.Is(err, ErrAmount) {
			t.Errorf("value %q: %v", v, err)
		}
	}
	// Hostile chain ids and units.
	for _, m := range []*typesv1.Amount{
		{Unit: UnitChainSat, Chain: "Dogecoin", Value: "1"},
		{Unit: UnitChainSat, Chain: "dogecоin", Value: "1"}, // Cyrillic o
		{Unit: UnitChainSat, Chain: "dogecoin ", Value: "1"},
		{Unit: UnitChainSat, Chain: strings.Repeat("a", 33), Value: "1"},
		{Unit: UnitLightningMsat, Chain: "dogecoin", Value: "1"},
		{Unit: UnitChainMsat, Value: "1"},
		{Unit: Unit(-1), Chain: "dogecoin", Value: "1"},
		{Unit: Unit(1 << 30), Chain: "dogecoin", Value: "1"},
	} {
		if _, err := ParseAmount(m); !errors.Is(err, ErrAmount) {
			t.Errorf("%v: %v", m, err)
		}
	}
	// Grammar-valid ids the registry does not know parse: ParseAmount checks shape, the caller checks the registry.
	if a, err := ParseAmount(&typesv1.Amount{Unit: UnitChainSat, Chain: "notachain", Value: "1"}); err != nil || a.Chain() != "notachain" {
		t.Fatal(a, err)
	}

	// Overflow at the 40-digit bound, in Add and in sat → msat.
	top, _ := NewAmount(UnitChainSat, Dogecoin, maxAmount)
	one, _ := Sat(Dogecoin, 1)
	if _, err := top.Add(one); !errors.Is(err, ErrAmountRange) {
		t.Fatal("Add past 40 digits", err)
	}
	if _, err := top.ToChainMsat(); !errors.Is(err, ErrAmountRange) {
		t.Fatal("sat → msat past 40 digits", err)
	}
	e37 := new(big.Int).Exp(big.NewInt(10), big.NewInt(37), nil)
	big37, _ := NewAmount(UnitChainSat, Dogecoin, e37)
	if _, err := big37.ToChainMsat(); !errors.Is(err, ErrAmountRange) {
		t.Fatal("10^37 sat is 10^40 msat: 41 digits", err)
	}
	justBelow, _ := NewAmount(UnitChainSat, Dogecoin, new(big.Int).Sub(e37, big.NewInt(1)))
	if m, err := justBelow.ToChainMsat(); err != nil || len(m.Value().String()) != 40 {
		t.Fatal("10^37 − 1 sat fits", err)
	}
	// Negative results.
	zero, _ := Sat(Dogecoin, 0)
	if _, err := zero.Sub(one); !errors.Is(err, ErrAmountRange) {
		t.Fatal(err)
	}
	if d, err := one.Sub(one); err != nil || !d.IsZero() {
		t.Fatal("x − x = 0", err)
	}
	// The value passed in is copied: mutating it later changes nothing.
	v := big.NewInt(5)
	a, _ := NewAmount(UnitChainSat, Dogecoin, v)
	v.SetInt64(-7)
	if got, _ := a.Uint64(); got != 5 {
		t.Fatal("NewAmount aliases its argument")
	}

	// Mixed units and chains: every pair of different tags is refused by Add, Sub and Cmp.
	dogeMsat, _ := ChainMsat(Dogecoin, 1)
	dogeReg, _ := Sat(DogecoinRegtest, 1)
	pepe, _ := Sat(Pepecoin, 1)
	ln := LightningMsat(1)
	set := []Amount{one, dogeMsat, dogeReg, pepe, ln}
	for i, x := range set {
		for j, y := range set {
			_, e1 := x.Add(y)
			_, e2 := x.Sub(y)
			_, e3 := x.Cmp(y)
			if i == j {
				if e1 != nil || e2 != nil || e3 != nil {
					t.Errorf("%s with itself: %v %v %v", x, e1, e2, e3)
				}
				continue
			}
			for _, e := range []error{e1, e2, e3} {
				if !errors.Is(e, ErrAmountMixed) {
					t.Errorf("%s with %s: %v", x, y, e)
				}
			}
		}
		// The zero Amount never takes part.
		var z Amount
		for _, e := range []error{func() error { _, e := x.Add(z); return e }(), func() error { _, e := z.Sub(x); return e }(),
			func() error { _, e := z.Cmp(x); return e }()} {
			if !errors.Is(e, ErrAmount) {
				t.Errorf("zero Amount with %s: %v", x, e)
			}
		}
	}
	var z Amount
	if _, err := z.ToChainMsat(); err == nil {
		t.Fatal("zero ToChainMsat")
	}
	if _, _, err := z.FloorSat(); err == nil {
		t.Fatal("zero FloorSat")
	}
	if _, _, err := ln.FloorSat(); !errors.Is(err, ErrAmountMixed) {
		t.Fatal("Lightning msat is not chain msat", err)
	}
}

// TestAmountArithProperty: Add and Sub are inverse, Add commutes, Cmp agrees with big.Int, across the full range.
func TestAmountArithProperty(t *testing.T) {
	r := rand.New(rand.NewPCG(11, 12))
	rnd := func() *big.Int {
		b := make([]byte, 17) // 136 bits, reduced below 10^40
		for i := range b {
			b[i] = byte(r.Uint32())
		}
		v := new(big.Int).SetBytes(b)
		v.Mod(v, new(big.Int).Add(maxAmount, big.NewInt(1)))
		return v.Rsh(v, uint(r.IntN(133)))
	}
	for range 3000 {
		x, _ := NewAmount(UnitChainMsat, Bellscoin, rnd())
		y, _ := NewAmount(UnitChainMsat, Bellscoin, rnd())
		s, err := x.Add(y)
		sum := new(big.Int).Add(x.Value(), y.Value())
		if (err == nil) != (sum.Cmp(maxAmount) <= 0) {
			t.Fatal("Add range", x, y, err)
		}
		if err == nil {
			if back, err := s.Sub(y); err != nil || back.Value().Cmp(x.Value()) != 0 {
				t.Fatal("Sub inverts Add")
			}
			if s2, _ := y.Add(x); s2.Value().Cmp(s.Value()) != 0 {
				t.Fatal("Add commutes")
			}
		}
		if c, _ := x.Cmp(y); c != x.Value().Cmp(y.Value()) {
			t.Fatal("Cmp")
		}
	}
}

// TestChainIDAbuse: homoglyphs, invisible characters, full-width letters, control characters and length tricks never
// make a chain id, so never reach a registry lookup; the registry refuses a main-net entry wearing a test suffix.
func TestChainIDAbuse(t *testing.T) {
	abuse := []string{
		"dogecоin",       // Cyrillic о
		"dоgecoin",       // Cyrillic о
		"dogecοin",       // Greek ο
		"ｄｏｇｅｃｏｉｎ",       // full-width
		"doge\u200bcoin", // zero-width space
		"doge\u200dcoin", // zero-width joiner
		"dogecoiń",      // combining acute
		"\u202edogecoin", // right-to-left override
		"dogecoin\x00", "dogecoin\n", "dogecoin ", " dogecoin", "dogecoin\t", "DOGECOIN", "dogecoIn",
		"dogecoin--regtest", "dogecoin-", "-dogecoin", "dogecoin_regtest", "dogecoin.regtest", "dogecoin/regtest",
		"1dogecoin", "0", "", strings.Repeat("a", 33), strings.Repeat("a", 31) + "é", // 33 bytes, 32 characters
		strings.Repeat("a-", 16), strings.Repeat("x", 4096),
	}
	reg := Default()
	for _, s := range abuse {
		if _, err := ParseChainID(s); !errors.Is(err, ErrChainID) {
			t.Errorf("%q accepted", s)
		}
		if _, ok := reg.Lookup(ChainID(s)); ok {
			t.Errorf("%q found", s)
		}
		if _, err := reg.CheckGroup(Flokicoin, []ChainID{ChainID(s)}); !errors.Is(err, ErrUnknownChain) {
			t.Errorf("group with %q: %v", s, err)
		}
		if _, err := Sat(ChainID(s), 1); !errors.Is(err, ErrAmount) {
			t.Errorf("amount of %q: %v", s, err)
		}
	}
	if _, err := ParseChainID(strings.Repeat("a", 32)); err != nil {
		t.Fatal("32 bytes", err)
	}
	// A main-net entry named like a test network is refused; so is a regtest entry without the suffix.
	for _, id := range []ChainID{"dogecoin-regtest2", "fakecoin-regtest", "fakecoin-testnet"} {
		c := *lookup(t, Dogecoin)
		c.ID, c.Genesis = id, strings.Repeat("9", 64)
		_, err := NewRegistry(c)
		if want := strings.HasSuffix(string(id), "-regtest") || strings.HasSuffix(string(id), "-testnet"); want != errors.Is(err, ErrRegistry) {
			t.Errorf("main-net %s: %v", id, err)
		}
	}
}

// crafted returns a registry of the built-in chains plus aux chains with the given (id, aux chain id, mask), each with
// its own genesis and P2PKH version, on main net.
func crafted(t *testing.T, extra ...Chain) *Registry {
	t.Helper()
	reg, err := NewRegistry(append(builtin(), extra...)...)
	if err != nil {
		t.Fatal(err)
	}
	return reg
}

func craftedChain(t *testing.T, n int, id ChainID, auxID, mask uint32, network Network) Chain {
	c := *lookup(t, Dogecoin)
	c.ID, c.Name, c.AuxChainID, c.ChainIDMask, c.Network = id, "Crafted "+string(id), auxID, mask, network
	c.Genesis = fmt.Sprintf("%064x", 0xc0de00+n)
	c.Addresses.P2PKH = byte(100 + n)
	return c
}

// TestCraftedAliasing: chain ids crafted to read as a member's under that member's mask are refused at configuration
// time, whichever chain is the parent and in whatever order the aux chains are listed.
func TestCraftedAliasing(t *testing.T) {
	reg := crafted(t,
		craftedChain(t, 1, "alias-floki", 0x61, dogeFamilyMask, NetworkMain),   // 0x61 & 0x3F = 0x21: flokicoin's id under its 6 bits
		craftedChain(t, 2, "alias-bells", 0x0F30, dogeFamilyMask, NetworkMain), // 0x30 & 0x1F = 0x10: bellscoin's id under its 5 bits
	)
	cases := []struct {
		parent ChainID
		aux    []ChainID
		reader string
	}{
		{Flokicoin, []ChainID{"alias-floki"}, "Flokicoin"},
		{Flokicoin, []ChainID{Dogecoin, "alias-floki"}, "Flokicoin"},
		{Litecoin, []ChainID{"alias-floki", Flokicoin}, "Flokicoin"},
		{Flokicoin, []ChainID{"alias-bells", Bellscoin}, "Bellscoin"},
		{Flokicoin, []ChainID{Bellscoin, Trumpow, "alias-bells"}, "Bellscoin"},
	}
	for _, c := range cases {
		_, err := reg.CheckGroup(c.parent, c.aux, "mweb-parent")
		if !errors.Is(err, ErrChainIDAlias) || !strings.Contains(err.Error(), "under "+c.reader+"'s") {
			t.Errorf("%s %v: %v", c.parent, c.aux, err)
		}
	}
	// Flokicoin's own id on another main-net chain never registers: NewRegistry refuses two chains of one network with
	// one aux chain id, whatever their masks.
	if _, err := NewRegistry(append(builtin(), craftedChain(t, 3, "wide-floki", 0x21, flokiMask, NetworkMain))...); !errors.Is(err, ErrRegistry) {
		t.Fatal(err)
	}
}

// TestCraftedSeparation: aux chain ids crafted to share their lowest 8 bits with another member's are refused at the
// height cap; ids needing exactly height 8 are accepted at height 8.
func TestCraftedSeparation(t *testing.T) {
	reg := crafted(t,
		craftedChain(t, 1, "h8", 0xE2, dogeFamilyMask, NetworkMain),     // differs from dogecoin's 0x62 at bit 7
		craftedChain(t, 2, "h9", 0x162, dogeFamilyMask, NetworkMain),    // equals dogecoin's 0x62 in its lowest 8 bits
		craftedChain(t, 3, "zlow", 0x144E, dogeFamilyMask, NetworkMain), // equals the z-chain's 0x534E in its lowest 8 bits
		craftedChain(t, 4, "dogecoin2-testnet", 0x62, dogeFamilyMask, NetworkTest),
	)
	if g, err := reg.CheckGroup(Flokicoin, []ChainID{Dogecoin, "h8"}); err != nil || g.AuxHeight != snp02.MaxAuxHeight {
		t.Fatal("height 8 is the cap, accepted", g.AuxHeight, err)
	}
	for _, c := range []struct {
		aux   []ChainID
		names string
	}{
		{[]ChainID{Dogecoin, "h9"}, "Crafted h9 collides with Dogecoin"},
		{[]ChainID{"h9", Dogecoin}, "Dogecoin collides with Crafted h9"},
		{[]ChainID{Pepecoin, "zlow"}, "Crafted zlow collides with z-chain"},
	} {
		_, err := reg.CheckGroup(Flokicoin, c.aux)
		if !errors.Is(err, ErrAuxSeparation) || !errors.Is(err, snp02.ErrSlotsCollide) || !strings.Contains(err.Error(), c.names) {
			t.Errorf("%v: %v", c.aux, err)
		}
	}
	// A test-net chain reusing dogecoin's id registers (another network), but never joins a main-net group.
	if _, err := reg.CheckGroup(Flokicoin, []ChainID{"dogecoin2-testnet"}); !errors.Is(err, ErrGroupNetwork) {
		t.Fatal(err)
	}
}

// TestParentGateBypass: the litecoin parent needs exactly the gate's name; near misses do not open it, and the gate
// opens only that parent.
func TestParentGateBypass(t *testing.T) {
	reg := Default()
	for _, gates := range [][]string{nil, {""}, {"mweb"}, {"MWEB-PARENT"}, {" mweb-parent"}, {"mweb-parent "}, {"mweb-parent\x00"}, {"mweb_parent"}} {
		for _, p := range []ChainID{Litecoin, LitecoinRegtest} {
			if _, err := reg.CheckGroup(p, nil, gates...); !errors.Is(err, ErrParentGate) {
				t.Errorf("%s with %q: %v", p, gates, err)
			}
		}
	}
	if _, err := reg.CheckGroup(LitecoinRegtest, []ChainID{DogecoinRegtest}, "x", "mweb-parent"); err != nil {
		t.Fatal(err)
	}
	if _, err := reg.CheckGroup(Dogecoin, nil, "mweb-parent"); !errors.Is(err, ErrGroupRole) {
		t.Fatal("a gate makes no chain a parent", err)
	}
}

// TestGroupProperty: over every subset and order of the main-net aux chains under each parent, an accepted group's
// height and mask do not depend on the order; the mask stays within BIP320, holds no member's chain-id or AuxPoW bit,
// and rolling any of its bits leaves every member's node reading its own chain id.
func TestGroupProperty(t *testing.T) {
	reg := Default()
	auxes := []ChainID{Flokicoin, Dogecoin, Pepecoin, Bellscoin, Trumpow}
	r := rand.New(rand.NewPCG(13, 14))
	for _, parent := range []ChainID{Flokicoin, Litecoin} {
		for set := 0; set < 1<<len(auxes); set++ {
			var aux []ChainID
			for i, id := range auxes {
				if set>>i&1 == 1 && id != parent {
					aux = append(aux, id)
				}
			}
			g, err := reg.CheckGroup(parent, aux, "mweb-parent")
			if err != nil {
				t.Fatalf("%s %v: %v", parent, aux, err)
			}
			for range 3 {
				r.Shuffle(len(aux), func(i, j int) { aux[i], aux[j] = aux[j], aux[i] })
				g2, err := reg.CheckGroup(parent, aux, "mweb-parent")
				if err != nil || g2.AuxHeight != g.AuxHeight || g2.VersionMask != g.VersionMask {
					t.Fatalf("order changes the group: %v", aux)
				}
			}
			if g.VersionMask&^BIP320VersionMask != 0 {
				t.Fatal("mask outside BIP320")
			}
			members := append([]Chain{g.Parent}, g.Aux...)
			for _, m := range members {
				if g.VersionMask&(m.ChainIDMask|m.AuxPoWFlag) != 0 {
					t.Fatalf("%s's bits in the mask %08x", m.ID, g.VersionMask)
				}
			}
			for range 50 {
				roll := r.Uint32() & g.VersionMask
				for _, m := range members {
					if m.HasAuxChainID && m.ReadChainID(m.VersionField()|roll) != m.AuxChainID {
						t.Fatalf("rolling %08x changes %s's chain id", roll, m.ID)
					}
				}
			}
		}
	}
}

// TestConcurrentUse: the default registry, CheckGroup, Lookup, Proto and the address functions are safe for concurrent
// use (run with -race), and a caller mutating its copy does not reach another goroutine's.
func TestConcurrentUse(t *testing.T) {
	var wg sync.WaitGroup
	want, _ := proto.Marshal(lookup(t, Flokicoin).Proto())
	for i := range 16 {
		wg.Go(func() {
			reg := Default()
			c, _ := reg.Lookup(Flokicoin)
			c.Roles[0], c.SubsidyEras[0].Base = RoleAux, uint64(i) // a goroutine's own copy
			f, _ := reg.Lookup(Flokicoin)
			if b, _ := proto.Marshal(f.Proto()); !bytes.Equal(b, want) {
				t.Error("Proto changed under concurrent use")
			}
			if g, err := reg.CheckGroup(Flokicoin, []ChainID{Dogecoin, Pepecoin, Bellscoin, Trumpow}); err != nil || g.AuxHeight != 4 {
				t.Error(err)
			}
			s, _ := f.Address(p2pkhScript(bytes.Repeat([]byte{byte(i)}, 20)))
			if _, err := f.ParseAddress(s); err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
}

// FuzzCheckPayoutScript: any byte string is refused or is exactly a P2PKH or P2WPKH without the marker, and an
// accepted script round-trips through Address and ParseAddress.
func FuzzCheckPayoutScript(f *testing.F) {
	f.Add(p2pkhScript(bytes.Repeat([]byte{1}, 20)))
	f.Add(append([]byte{0, 20}, bytes.Repeat([]byte{1}, 20)...))
	f.Add(append([]byte{0, 20, 0xfa, 0xbe, 0x6d, 0x6d}, bytes.Repeat([]byte{1}, 16)...))
	chains := Default().Chains()[1:]
	f.Fuzz(func(t *testing.T, script []byte) {
		for i := range chains {
			c := &chains[i]
			err := c.CheckPayoutScript(script)
			p2pkh := len(script) == 25 && bytes.HasPrefix(script, []byte{0x76, 0xa9, 0x14}) && bytes.HasSuffix(script, []byte{0x88, 0xac})
			p2wpkh := len(script) == 22 && bytes.HasPrefix(script, []byte{0, 20}) && c.Addresses.Segwit()
			if want := (p2pkh || p2wpkh) && !bytes.Contains(script, snp02.Marker[:]); want != (err == nil) {
				t.Fatalf("%s %x: %v", c.ID, script, err)
			}
			if err != nil {
				continue
			}
			s, err := c.Address(script)
			if err != nil {
				t.Fatal(err)
			}
			if back, err := c.ParseAddress(s); err != nil || !bytes.Equal(back, script) {
				t.Fatalf("%s %x → %s → %x %v", c.ID, script, s, back, err)
			}
		}
	})
}

// FuzzCheckGroup: any configured group is refused with a group error or yields a group whose members are distinct
// registry chains of one network, whose height separates the tree and whose mask is safe.
func FuzzCheckGroup(f *testing.F) {
	f.Add("flokicoin", "dogecoin,pepecoin,bellscoin,trumpow", "")
	f.Add("litecoin", "flokicoin,dogecoin", "mweb-parent")
	f.Add("flokicoin-regtest", "zchain", "")
	f.Add("dogecoin", "", "")
	reg := Default()
	f.Fuzz(func(t *testing.T, parent, aux, gate string) {
		var ids []ChainID
		if aux != "" {
			for _, s := range strings.Split(aux, ",") {
				ids = append(ids, ChainID(s))
			}
		}
		g, err := reg.CheckGroup(ChainID(parent), ids, gate)
		if err != nil {
			for _, e := range []error{ErrUnknownChain, ErrGroupRole, ErrParentGate, ErrGroupDuplicate, ErrGroupNetwork,
				ErrGroupAlgorithm, ErrChainIDAlias, ErrAuxSeparation} {
				if errors.Is(err, e) {
					return
				}
			}
			t.Fatalf("unclassified refusal: %v", err)
		}
		seen := map[ChainID]bool{g.Parent.ID: true}
		tree := []uint32{snp02.ChainID}
		for _, c := range g.Aux {
			if seen[c.ID] || c.Network != g.Parent.Network || c.ID == ZChain {
				t.Fatalf("bad member %s", c.ID)
			}
			seen[c.ID] = true
			tree = append(tree, c.AuxChainID)
		}
		if h, err := snp02.HeightFor(tree, snp02.MaxAuxHeight); err != nil || h != g.AuxHeight {
			t.Fatal("height", h, err)
		}
		if g.VersionMask&^g.Parent.SafeVersionMask() != 0 {
			t.Fatal("mask")
		}
	})
}

// FuzzAliases: Aliases is the definition, for any pair of ids and masks.
func FuzzAliases(f *testing.F) {
	f.Add(uint32(0x10), bellsMask, uint32(0x30), dogeFamilyMask)
	f.Add(uint32(0x21), flokiMask, uint32(0x61), dogeFamilyMask)
	f.Fuzz(func(t *testing.T, rid, rmask, oid, omask uint32) {
		reader := Chain{HasAuxChainID: true, AuxChainID: rid, ChainIDMask: rmask}
		other := Chain{HasAuxChainID: true, AuxChainID: oid, ChainIDMask: omask}
		want := false
		if rmask != 0 && omask != 0 {
			field := oid << bits.TrailingZeros32(omask) & omask
			want = (field&rmask)>>bits.TrailingZeros32(rmask) == rid
		}
		if Aliases(&reader, &other) != want {
			t.Fatalf("reader %x/%08x other %x/%08x", rid, rmask, oid, omask)
		}
	})
}

// FuzzAmountArith: Add, Sub and Cmp on any two parsed amounts agree with big.Int or refuse with a typed error.
func FuzzAmountArith(f *testing.F) {
	f.Add("1", "2", int32(1), int32(1), "dogecoin", "dogecoin")
	f.Add(strings.Repeat("9", 40), "1", int32(2), int32(2), "litecoin", "litecoin")
	f.Fuzz(func(t *testing.T, x, y string, ux, uy int32, cx, cy string) {
		a, err := ParseAmount(&typesv1.Amount{Unit: Unit(ux), Chain: cx, Value: x})
		if err != nil {
			return
		}
		b, err := ParseAmount(&typesv1.Amount{Unit: Unit(uy), Chain: cy, Value: y})
		if err != nil {
			return
		}
		s, err := a.Add(b)
		if a.Tag() != b.Tag() {
			if !errors.Is(err, ErrAmountMixed) {
				t.Fatal("mixed", err)
			}
			return
		}
		sum := new(big.Int).Add(a.Value(), b.Value())
		if (err == nil) != (sum.Cmp(maxAmount) <= 0) || err == nil && s.Value().Cmp(sum) != 0 {
			t.Fatal("Add", err)
		}
		d, err := a.Sub(b)
		diff := new(big.Int).Sub(a.Value(), b.Value())
		if (err == nil) != (diff.Sign() >= 0) || err == nil && d.Value().Cmp(diff) != 0 {
			t.Fatal("Sub", err)
		}
		if c, _ := a.Cmp(b); c != a.Value().Cmp(b.Value()) {
			t.Fatal("Cmp")
		}
	})
}
