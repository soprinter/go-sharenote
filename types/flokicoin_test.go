package types

import (
	"bytes"
	"encoding/hex"
	"math/rand/v2"
	"testing"

	"github.com/flokiorg/go-flokicoin/chaincfg"
	"github.com/flokiorg/go-flokicoin/chainutil"
	"github.com/flokiorg/go-flokicoin/wire"
)

// TestFlokicoinAgainstNode checks the flokicoin entries against the node's own Go packages (go-flokicoin chaincfg
// and wire): genesis (hashed from the genesis header with BlockHash), address formats, aux chain id, chain-id mask,
// AuxPoW flag, target interval and subsidy halving.
func TestFlokicoinAgainstNode(t *testing.T) {
	for id, p := range map[ChainID]*chaincfg.Params{Flokicoin: &chaincfg.MainNetParams, FlokicoinRegtest: &chaincfg.RegressionNetParams} {
		c, _ := Default().Lookup(id)
		var hdr bytes.Buffer
		if err := p.GenesisBlock.Header.Serialize(&hdr); err != nil {
			t.Fatal(err)
		}
		h, err := c.BlockHash(hdr.Bytes()[:HeaderSize])
		if err != nil {
			t.Fatal(err)
		}
		if d := displayHex(h); d != c.Genesis || d != p.GenesisHash.String() {
			t.Errorf("%s genesis: hashed %s, registry %s, node %s", id, d, c.Genesis, p.GenesisHash)
		}
		switch {
		case c.Addresses.P2PKH != p.PubKeyHashAddrID, c.Addresses.SegwitHRP != p.Bech32HRPSegwit,
			int32(c.AuxChainID) != p.AuxpowChainId, int32(c.ChainIDMask) != wire.ChainIDMask,
			int32(c.AuxPoWFlag) != wire.VersionAuxPow, c.TargetInterval != p.TargetTimePerBlock,
			c.SubsidyEras[0].Interval != uint64(p.SubsidyReductionInterval):
			t.Errorf("%s differs from go-flokicoin chaincfg", id)
		}
		if !bytes.Contains(c.Addresses.P2SHVersions, []byte{p.ScriptHashAddrID}) {
			t.Errorf("%s P2SH version", id)
		}
	}
}

// TestAddressesAgainstNode encodes random hashes with go-flokicoin's chainutil (an independent base58check and
// bech32) under each segwit and non-segwit chain's prefixes and parses them back.
func TestAddressesAgainstNode(t *testing.T) {
	r := rand.New(rand.NewPCG(7, 8))
	for _, c := range Default().Chains() {
		if c.ID == ZChain {
			continue
		}
		p := chaincfg.MainNetParams
		p.PubKeyHashAddrID = c.Addresses.P2PKH
		p.Bech32HRPSegwit = c.Addresses.SegwitHRP
		for range 50 {
			hash := make([]byte, 20)
			for i := range hash {
				hash[i] = byte(r.Uint32())
			}
			a, err := chainutil.NewAddressPubKeyHash(hash, &p)
			if err != nil {
				t.Fatal(err)
			}
			want := p2pkhScript(hash)
			if got, err := c.ParseAddress(a.EncodeAddress()); err != nil && !bytes.Contains(want, []byte{0xFA, 0xBE, 0x6D, 0x6D}) || err == nil && !bytes.Equal(got, want) {
				t.Fatalf("%s P2PKH %s: %x %v", c.ID, a.EncodeAddress(), got, err)
			}
			if s, err := c.Address(want); err == nil && s != a.EncodeAddress() {
				t.Fatalf("%s encode %s, node %s", c.ID, s, a.EncodeAddress())
			}
			if !c.Addresses.Segwit() {
				continue
			}
			w, err := chainutil.NewAddressWitnessPubKeyHash(hash, &p)
			if err != nil {
				t.Fatal(err)
			}
			if got, err := c.ParseAddress(w.EncodeAddress()); err != nil || !bytes.Equal(got, append([]byte{0, 20}, hash...)) {
				t.Fatalf("%s P2WPKH %s: %v", c.ID, w.EncodeAddress(), err)
			}
			if s, _ := c.Address(append([]byte{0, 20}, hash...)); s != w.EncodeAddress() {
				t.Fatalf("%s encode %s, node %s", c.ID, s, w.EncodeAddress())
			}
			tr, _ := chainutil.NewAddressTaproot(append(hash, hash[:12]...), &p)
			if _, err := c.ParseAddress(tr.EncodeAddress()); err == nil {
				t.Fatalf("%s taproot accepted", c.ID)
			}
			ws, _ := chainutil.NewAddressWitnessScriptHash(append(hash, hash[:12]...), &p)
			if _, err := c.ParseAddress(ws.EncodeAddress()); err == nil {
				t.Fatalf("%s P2WSH accepted", c.ID)
			}
		}
	}
}

func displayHex(raw [32]byte) string {
	for i, j := 0, 31; i < j; i, j = i+1, j-1 {
		raw[i], raw[j] = raw[j], raw[i]
	}
	return hex.EncodeToString(raw[:])
}
