package snp08

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/ohstr/nmilat/nip01"
	"github.com/soprinter/go-sharenote/v3/internal/foundtest"
	"github.com/soprinter/go-sharenote/v3/snp02"
	"github.com/soprinter/go-sharenote/v3/types"
)

var (
	rigSecret    = fmt.Sprintf("%064x", 0x919)
	forgerSecret = fmt.Sprintf("%064x", 0xbad)
	reg          = types.Default()
)

func chainOf(t testing.TB, id types.ChainID) types.Chain {
	c, ok := reg.Lookup(id)
	if !ok {
		t.Fatal(id)
	}
	return c
}

func parentFound(t testing.TB, mine bool) Found {
	c := chainOf(t, types.FlokicoinRegtest)
	h := foundtest.ParentHeader(&c, foundtest.RegtestBits, 0x10, mine)
	if !mine {
		h = foundtest.MineFails(c.Algorithm, h, foundtest.RegtestBits)
	}
	return Found{CreatedAt: 1731000000, Chain: c.ID, Block: foundtest.BlockHash(h[:]), Header: h[:]}
}

func auxParts(t testing.TB, opt foundtest.AuxOptions) foundtest.Aux {
	doge, parent := chainOf(t, types.DogecoinRegtest), chainOf(t, types.FlokicoinRegtest)
	opt.ParentChain = &parent
	a, err := foundtest.AuxBlock(&doge, 0x20, opt)
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func auxFound(a foundtest.Aux) Found {
	return Found{CreatedAt: 1731000000, Chain: types.DogecoinRegtest, Block: foundtest.BlockHash(a.Header[:]), Header: a.Header[:], AuxPoW: a.Proof()}
}

func signed(t testing.TB, f Found) nip01.Event {
	ev, err := f.Sign(rigSecret)
	if err != nil {
		t.Fatal(err)
	}
	return ev
}

func TestFoundParent(t *testing.T) {
	f := parentFound(t, true)
	ev := signed(t, f)
	got, err := VerifyFound(&ev, reg)
	if err != nil || got.Block != f.Block || got.Chain != types.FlokicoinRegtest || got.AuxPoW != nil || got.Rig != ev.PubKey {
		t.Fatal(got, err)
	}
	if fl := FoundFilter(ev.PubKey, types.FlokicoinRegtest); fl.Kinds[0] != KindFound || fl.Tags["c"][0] != "flokicoin-regtest" || fl.Authors[0] != ev.PubKey {
		t.Fatal("filter")
	}
}

func TestFoundAux(t *testing.T) {
	a := auxParts(t, foundtest.AuxOptions{})
	ev := signed(t, auxFound(a))
	if _, err := VerifyFound(&ev, reg); err != nil {
		t.Fatal(err)
	}
	p, err := ParseAuxPoW(a.Proof())
	if err != nil {
		t.Fatal(err)
	}
	b, err := p.MarshalBinary()
	if err != nil || hex.EncodeToString(b) != hex.EncodeToString(a.Proof()) {
		t.Fatal("AuxPoW round trip", err)
	}
}

// TestFoundAttacks: a reader ignores every event below.
func TestFoundAttacks(t *testing.T) {
	check := func(name string, ev nip01.Event, want error) {
		t.Helper()
		if _, err := VerifyFound(&ev, reg); !errors.Is(err, want) {
			t.Errorf("%s: %v, want %v", name, err, want)
		}
	}
	good := parentFound(t, true)
	// Forged signatures: another key's signature under the rig's pubkey; a changed tag after signing.
	ev := signed(t, good)
	forged, _ := good.Sign(forgerSecret)
	forged.PubKey = ev.PubKey
	check("signature by another key under the rig's pubkey", forged, ErrFoundSig)
	tampered := ev
	tampered.Tags = append([][]string{}, ev.Tags...)
	tampered.Tags[0] = []string{"c", "flokicoin"}
	check("a tag changed after signing", tampered, ErrFoundSig)
	unsigned := good.Event()
	check("unsigned", unsigned, ErrFoundSig)
	// The header and block do not match.
	other := good
	other.Block = strings.Repeat("ab", 32)
	check("block not the header's hash", signed(t, other), ErrFoundHash)
	other = good
	other.Header = append([]byte{}, good.Header...)
	other.Header[4] ^= 1
	check("header changed, block kept", signed(t, other), ErrFoundHash)
	other = good
	other.Header = good.Header[:79]
	check("header of 79 bytes", signed(t, other), ErrFoundHash)
	// The display order is the chain's: the raw order is not the block's hash.
	other = good
	raw, _ := hex.DecodeString(good.Block)
	for i, j := 0, len(raw)-1; i < j; i, j = i+1, j-1 {
		raw[i], raw[j] = raw[j], raw[i]
	}
	other.Block = hex.EncodeToString(raw)
	check("block in raw byte order", signed(t, other), ErrFoundHash)
	// Bits not met: a header whose work misses its own bits; one claiming easy bits it did not mine to.
	check("work misses its bits", signed(t, parentFound(t, false)), ErrFoundWork)
	c := chainOf(t, types.FlokicoinRegtest)
	hard := foundtest.ParentHeader(&c, foundtest.HardBits, 0x30, false)
	check("hard bits, unmined", signed(t, Found{Chain: c.ID, Block: foundtest.BlockHash(hard[:]), Header: hard[:]}), ErrFoundWork)
	// Chains a reader cannot check.
	other = good
	other.Chain = "unknowncoin"
	check("chain not in the registry", signed(t, other), ErrFoundChain)
	other.Chain = types.ZChain
	check("the z-chain (no 80-byte headers)", signed(t, other), ErrFoundChain)
	// The AuxPoW flag set with no proof.
	flagged := append([]byte{}, good.Header...)
	binary.LittleEndian.PutUint32(flagged, binary.LittleEndian.Uint32(flagged)|c.AuxPoWFlag)
	h := foundtest.Mine(c.Algorithm, snp02.Header(flagged), foundtest.RegtestBits)
	check("AuxPoW flag without auxpow", signed(t, Found{Chain: c.ID, Block: foundtest.BlockHash(h[:]), Header: h[:]}), ErrFoundAuxPoW)
	// A parent-only chain cannot carry an auxpow.
	lit := chainOf(t, types.LitecoinRegtest)
	a := auxParts(t, foundtest.AuxOptions{})
	lh := a.Header
	check("auxpow on a parent-only chain", signed(t, Found{Chain: lit.ID, Block: foundtest.BlockHash(lh[:]), Header: lh[:], AuxPoW: a.Proof()}), ErrFoundAuxPoW)
}

// TestFoundAuxAttacks: proofs that do not link the block to its parent, and parents that miss the aux bits.
func TestFoundAuxAttacks(t *testing.T) {
	doge := chainOf(t, types.DogecoinRegtest)
	for _, c := range []struct {
		name string
		mut  func(a *foundtest.Aux) Found
		want error
	}{
		{"coinbase index 1", func(a *foundtest.Aux) Found { a.CoinbaseIndex = 1; return auxFound(*a) }, ErrAuxPoWIndex},
		{"coinbase branch off the parent's merkle root", func(a *foundtest.Aux) Found {
			a.CoinbaseBranch = snp02.NewBranch([32]byte{9})
			return auxFound(*a)
		}, ErrAuxPoWBranch},
		{"coinbase changed (another commitment)", func(a *foundtest.Aux) Found {
			a.Coinbase = foundtest.Coinbase([]byte("no commitment"))
			return auxFound(*a)
		}, ErrAuxPoWBranch},
		{"aux branch hash changed", func(a *foundtest.Aux) Found {
			a.AuxBranch = append(snp02.Branch{}, a.AuxBranch...)
			a.AuxBranch[0] ^= 1
			return auxFound(*a)
		}, ErrAuxPoWRoot},
		{"aux index flipped", func(a *foundtest.Aux) Found { a.AuxIndex ^= 1; return auxFound(*a) }, ErrAuxPoWRoot},
		{"another aux block's header with this proof", func(a *foundtest.Aux) Found {
			f := auxFound(*a)
			h := a.Header
			h.SetNonce(h.Nonce() + 1)
			f.Header, f.Block = h[:], foundtest.BlockHash(h[:])
			return f
		}, ErrAuxPoWRoot},
		{"unchanged: links", func(a *foundtest.Aux) Found { return auxFound(*a) }, nil},
		{"a coinbase without the commitment, branch and parent rebuilt", func(a *foundtest.Aux) Found {
			a.Coinbase = foundtest.Coinbase([]byte("no commitment"))
			relink(a, doge.Algorithm)
			return auxFound(*a)
		}, snp02.ErrMarkerCount},
		{"a coinbase with the marker twice", func(a *foundtest.Aux) Found {
			script, _ := snp02.CoinbaseScript(a.Coinbase)
			a.Coinbase = foundtest.Coinbase(append(append([]byte{}, script[2:]...), snp02.Marker[:]...))
			relink(a, doge.Algorithm)
			return auxFound(*a)
		}, snp02.ErrMarkerCount},
		{"a coinbase committing another tree size", func(a *foundtest.Aux) Found {
			script, _ := snp02.CoinbaseScript(a.Coinbase)
			c := append([]byte{}, script[2:]...)
			binary.LittleEndian.PutUint32(c[36:], binary.LittleEndian.Uint32(c[36:])*2)
			a.Coinbase = foundtest.Coinbase(c)
			relink(a, doge.Algorithm)
			return auxFound(*a)
		}, ErrAuxPoWSize},
		{"a coinbase committing another merkle nonce (the slot moves)", func(a *foundtest.Aux) Found {
			script, _ := snp02.CoinbaseScript(a.Coinbase)
			c := append([]byte{}, script[2:]...)
			for n := uint32(1); ; n++ {
				if snp02.SlotOf(doge.AuxChainID, n, a.AuxBranch.Len()) != a.AuxIndex {
					binary.LittleEndian.PutUint32(c[40:], n)
					break
				}
			}
			a.Coinbase = foundtest.Coinbase(c)
			relink(a, doge.Algorithm)
			return auxFound(*a)
		}, ErrAuxPoWSlot},
		{"aux header without the AuxPoW flag", func(a *foundtest.Aux) Found {
			a.Header.SetVersion(a.Header.Version() &^ int32(doge.AuxPoWFlag))
			return auxFound(*a)
		}, ErrFoundAuxPoW},
		{"aux header with another chain's id", func(a *foundtest.Aux) Found {
			a.Header.SetVersion(int32(4 | doge.AuxPoWFlag | 0x21<<16))
			return auxFound(*a)
		}, ErrFoundAuxPoW},
		{"parent carries the aux chain's own id", func(a *foundtest.Aux) Found {
			a.Parent.SetVersion(int32(4 | doge.VersionField()))
			a.Remine(doge.Algorithm)
			return auxFound(*a)
		}, ErrAuxPoWParentID},
		{"truncated proof", func(a *foundtest.Aux) Found {
			f := auxFound(*a)
			f.AuxPoW = f.AuxPoW[:len(f.AuxPoW)-1]
			return f
		}, ErrAuxPoWEncoding},
		{"trailing byte", func(a *foundtest.Aux) Found { f := auxFound(*a); f.AuxPoW = append(f.AuxPoW, 0); return f }, ErrAuxPoWEncoding},
		{"parent work misses the aux bits", func(a *foundtest.Aux) Found {
			a.Parent = foundtest.MineFails(doge.Algorithm, a.Parent, foundtest.RegtestBits)
			return auxFound(*a)
		}, ErrFoundWork},
	} {
		a := auxParts(t, foundtest.AuxOptions{})
		f := c.mut(&a)
		ev := signed(t, f)
		_, err := VerifyFound(&ev, reg)
		if c.want == nil {
			if err != nil {
				t.Errorf("%s: %v", c.name, err)
			}
			continue
		}
		if !errors.Is(err, c.want) {
			t.Errorf("%s: %v, want %v", c.name, err, c.want)
		}
	}
}

// relink points the parent header at a's coinbase (its branch kept) and re-mines it.
func relink(a *foundtest.Aux, alg string) {
	var cbid [32]byte
	copy(cbid[:], sha256d(a.Coinbase))
	root := a.CoinbaseBranch.Root(cbid, 0)
	copy(a.Parent[36:68], root[:])
	a.Remine(alg)
}

func sha256d(b []byte) []byte {
	h1 := sha256.Sum256(b)
	h2 := sha256.Sum256(h1[:])
	return h2[:]
}

// TestFoundAuxBitsAreTheAuxHeaders: a parent mined to its own easy bits does not make an aux block of hard bits.
func TestFoundAuxBitsAreTheAuxHeaders(t *testing.T) {
	doge := chainOf(t, types.DogecoinRegtest)
	a := auxParts(t, foundtest.AuxOptions{Bits: foundtest.HardBits, NoMine: true})
	binary.LittleEndian.PutUint32(a.Parent[72:], foundtest.RegtestBits)
	a.Parent = foundtest.Mine(doge.Algorithm, a.Parent, foundtest.RegtestBits)
	if foundtest.Clears(doge.Algorithm, a.Parent[:], foundtest.HardBits) {
		t.Skip("parent cleared the hard bits by chance")
	}
	f := auxFound(a)
	ev := signed(t, f)
	if _, err := VerifyFound(&ev, reg); !errors.Is(err, ErrFoundWork) {
		t.Fatal(err)
	}
}

func TestParseFoundRules(t *testing.T) {
	good := parentFound(t, true)
	base := good.Event()
	for _, c := range []struct {
		name string
		tags [][]string
		want error
	}{
		{"no c", without(base.Tags, "c"), ErrFound},
		{"two c", append(base.Tags, []string{"c", "dogecoin"}), ErrFound},
		{"c not a ChainId", append(without(base.Tags, "c"), []string{"c", "Floki coin"}), ErrFound},
		{"no block", without(base.Tags, "block"), ErrFound},
		{"block uppercase", append(without(base.Tags, "block"), []string{"block", strings.ToUpper(good.Block)}), ErrFound},
		{"no header", without(base.Tags, "header"), ErrFound},
		{"header odd hex", append(without(base.Tags, "header"), []string{"header", "abc"}), ErrFound},
		{"header uppercase", append(without(base.Tags, "header"), []string{"header", strings.ToUpper(hex.EncodeToString(good.Header))}), ErrFound},
		{"two auxpow", append(base.Tags, []string{"auxpow", "00"}, []string{"auxpow", "00"}), ErrFound},
		{"empty auxpow", append(base.Tags, []string{"auxpow", ""}), ErrFound},
		{"unknown tag ignored", append(base.Tags, []string{"alt", "a block"}), nil},
	} {
		ev := nip01.Event{CreatedAt: 1, Kind: KindFound, Tags: c.tags}
		if err := ev.Sign(rigSecret); err != nil {
			t.Fatal(err)
		}
		_, err := VerifyFound(&ev, reg)
		if c.want == nil && err != nil || c.want != nil && !errors.Is(err, c.want) {
			t.Errorf("%s: %v", c.name, err)
		}
	}
	if _, err := ParseFound(&nip01.Event{Kind: KindReport}); !errors.Is(err, ErrKind) {
		t.Fatal("kind")
	}
	for err, code := range map[error]string{nil: "", ErrFound: "malformed", ErrFoundSig: "signature", ErrFoundChain: "chain",
		ErrFoundHash: "hash", ErrFoundWork: "work", fmt.Errorf("%w: %w", ErrFoundAuxPoW, ErrAuxPoWRoot): "auxpow", errors.New("x"): "malformed"} {
		if FoundErrorCode(err) != code {
			t.Errorf("%v: %s", err, FoundErrorCode(err))
		}
	}
}

func TestCompactSize(t *testing.T) {
	for _, c := range []struct {
		in []byte
		v  uint64
		ok bool
	}{
		{[]byte{0xfc}, 0xfc, true},
		{[]byte{0xfd, 0xfc, 0x00}, 0, false}, // not minimal
		{[]byte{0xfd, 0xfd, 0x00}, 0xfd, true},
		{[]byte{0xfe, 0xff, 0xff, 0, 0}, 0, false},
		{[]byte{0xfe, 0, 0, 1, 0}, 0x10000, true},
		{[]byte{0xff, 0xff, 0xff, 0xff, 0xff, 0, 0, 0, 0}, 0, false},
		{[]byte{0xff, 0, 0, 0, 0, 1, 0, 0, 0}, 1 << 32, true},
		{[]byte{0xfd, 0}, 0, false},
		{nil, 0, false},
	} {
		v, _, ok := compactSize(c.in)
		if ok != c.ok || ok && v != c.v {
			t.Errorf("% x: %d %v", c.in, v, ok)
		}
	}
	// A branch longer than 30 hashes.
	if _, _, _, err := auxBranch(append([]byte{31}, make([]byte, 31*32+4)...)); !errors.Is(err, ErrAuxPoWEncoding) {
		t.Fatal(err)
	}
}

func BenchmarkVerifyFoundAux(b *testing.B) {
	a := auxParts(b, foundtest.AuxOptions{})
	ev := signed(b, auxFound(a))
	for b.Loop() {
		if _, err := VerifyFound(&ev, reg); err != nil {
			b.Fatal(err)
		}
	}
}

// TestFoundAuxPoWCap: a proof of exactly MaxAuxPoW bytes verifies; one byte more is refused as auxpow-size, at parse,
// at marshal and in the event — a megabyte proof before it is decoded.
func TestFoundAuxPoWCap(t *testing.T) {
	at := auxParts(t, foundtest.AuxOptions{ProofSize: MaxAuxPoW})
	if len(at.Proof()) != MaxAuxPoW {
		t.Fatal(len(at.Proof()))
	}
	ev := signed(t, auxFound(at))
	if _, err := VerifyFound(&ev, reg); err != nil {
		t.Fatal("proof at the cap:", err)
	}
	over := auxParts(t, foundtest.AuxOptions{ProofSize: MaxAuxPoW + 1})
	if _, err := ParseAuxPoW(over.Proof()); !errors.Is(err, ErrAuxPoWTooLarge) {
		t.Fatal(err)
	}
	ev = signed(t, auxFound(over))
	if _, err := VerifyFound(&ev, reg); !errors.Is(err, ErrAuxPoWTooLarge) || !errors.Is(err, ErrFoundAuxPoW) || FoundErrorCode(err) != "auxpow-size" {
		t.Fatal(err)
	}
	p, _ := ParseAuxPoW(at.Proof())
	p.Coinbase = foundtest.PaddedCoinbase([]byte("x"), MaxAuxPoW)
	if _, err := p.MarshalBinary(); !errors.Is(err, ErrAuxPoWTooLarge) {
		t.Fatal("marshal past the cap", err)
	}
	huge := auxFound(at)
	huge.AuxPoW = make([]byte, 1<<20)
	ev = signed(t, huge)
	if _, err := ParseFound(&ev); !errors.Is(err, ErrAuxPoWTooLarge) {
		t.Fatal(err)
	}
}
