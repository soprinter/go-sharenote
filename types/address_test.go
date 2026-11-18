package types

import (
	"bytes"
	"encoding/hex"
	"errors"
	"strings"
	"testing"

	"github.com/soprinter/go-sharenote/v3/snp02"
)

func TestAddressKnown(t *testing.T) {
	// The first Bitcoin address (P2PKH version 0): a known base58check vector.
	btc := Chain{Name: "Bitcoin", Addresses: AddressFormats{P2PKH: 0, SegwitHRP: "bc"}}
	hash, _ := hex.DecodeString("62e907b15cbf27d5425399ebf6f0fb50ebb88f18")
	script, err := btc.ParseAddress("1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa")
	if err != nil || !bytes.Equal(script, p2pkhScript(hash)) {
		t.Fatal(script, err)
	}
	if s, _ := btc.Address(script); s != "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa" {
		t.Fatal(s)
	}
	if _, err := btc.ParseAddress("1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNb"); !errors.Is(err, ErrAddress) {
		t.Fatal("checksum", err)
	}
}

func TestAddressRefusals(t *testing.T) {
	reg := Default()
	doge, _ := reg.Lookup(Dogecoin)
	floki, _ := reg.Lookup(Flokicoin)
	bells, _ := reg.Lookup(Bellscoin)
	hash := bytes.Repeat([]byte{7}, 20)
	segwitFloki, _ := floki.Address(append([]byte{0, 20}, hash...))
	_, err := doge.ParseAddress(segwitFloki)
	if !errors.Is(err, ErrAddressType) || !strings.Contains(err.Error(), "Dogecoin has no segwit — use a D… address") {
		t.Fatal(err)
	}
	p2sh := base58CheckEncode(append([]byte{22}, hash...))
	if _, err := doge.ParseAddress(p2sh); !errors.Is(err, ErrAddressType) || !strings.Contains(err.Error(), "P2SH") {
		t.Fatal(err)
	}
	bellsP2SH := base58CheckEncode(append([]byte{30}, hash...)) // also a dogecoin P2PKH: refused by bellscoin only
	if _, err := bells.ParseAddress(bellsP2SH); !errors.Is(err, ErrAddressType) {
		t.Fatal(err)
	}
	ltcSegwit, _ := segwitEncode("ltc", 0, hash)
	if _, err := floki.ParseAddress(ltcSegwit); !errors.Is(err, ErrAddress) || !strings.Contains(err.Error(), `"ltc"`) {
		t.Fatal(err)
	}
	upper := strings.ToUpper(segwitFloki)
	if s, err := floki.ParseAddress(upper); err != nil || !bytes.Equal(s, append([]byte{0, 20}, hash...)) {
		t.Fatal("upper case bech32", err)
	}
	mixed := strings.ToUpper(segwitFloki[:5]) + segwitFloki[5:]
	for _, bad := range []string{"", strings.Repeat("1", 91), mixed, segwitFloki[:len(segwitFloki)-1] + "q", "fc1", "fc1qqqqqqq",
		base58CheckEncode(append([]byte{0x23}, hash[:19]...)), "0OIl"} {
		if _, err := floki.ParseAddress(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
	if s, err := segwitEncode("fc", 1, append(hash, hash[:12]...)); err != nil {
		t.Fatal(err)
	} else if _, err := floki.ParseAddress(s); !errors.Is(err, ErrAddressType) || !strings.Contains(err.Error(), "taproot") {
		t.Fatal(err)
	}
	if s, _ := segwitEncode("fc", 0, append(hash, hash[:12]...)); true {
		if _, err := floki.ParseAddress(s); !errors.Is(err, ErrAddressType) || !strings.Contains(err.Error(), "P2WSH") {
			t.Fatal(err)
		}
	}
}

// TestBase58LikeSegwitPrefix: a P2PKH address that happens to start with the chain's segwit prefix and "1" is still
// a P2PKH address.
func TestBase58LikeSegwitPrefix(t *testing.T) {
	floki, _ := Default().Lookup(Flokicoin)
	h := make([]byte, 20)
	for i := 0; i < 1_000_000; i++ {
		h[0], h[1], h[2] = byte(i), byte(i>>8), byte(i>>16)
		s, _ := floki.Address(p2pkhScript(h))
		if !strings.HasPrefix(strings.ToLower(s), "fc1") {
			continue
		}
		if got, err := floki.ParseAddress(s); err != nil || !bytes.Equal(got, p2pkhScript(h)) {
			t.Fatalf("%s: %v", s, err)
		}
		return
	}
	t.Fatal("no address with the prefix found")
}

func TestCheckPayoutScript(t *testing.T) {
	doge, _ := Default().Lookup(Dogecoin)
	floki, _ := Default().Lookup(Flokicoin)
	h := bytes.Repeat([]byte{1}, 20)
	marked := append(append([]byte{1, 2}, snp02.Marker[:]...), bytes.Repeat([]byte{3}, 14)...)
	cases := []struct {
		c      *Chain
		script []byte
		err    error
	}{
		{&doge, p2pkhScript(h), nil},
		{&floki, append([]byte{0, 20}, h...), nil},
		{&doge, append([]byte{0, 20}, h...), ErrPayoutScript},
		{&doge, append([]byte{0xa9, 0x14}, append(h, 0x87)...), ErrPayoutScript},            // P2SH
		{&floki, append([]byte{0, 32}, bytes.Repeat([]byte{1}, 32)...), ErrPayoutScript},    // P2WSH
		{&floki, append([]byte{0x51, 32}, bytes.Repeat([]byte{1}, 32)...), ErrPayoutScript}, // P2TR
		{&doge, p2pkhScript(marked), ErrMarkerPayload},
		{&floki, append([]byte{0, 20}, marked...), ErrMarkerPayload},
		{&doge, nil, ErrPayoutScript},
	}
	for i, c := range cases {
		if err := c.c.CheckPayoutScript(c.script); !errors.Is(err, c.err) && !(c.err == nil && err == nil) {
			t.Errorf("case %d: %v, want %v", i, err, c.err)
		}
	}
	if _, err := doge.Address(p2pkhScript(marked)); !errors.Is(err, ErrMarkerPayload) {
		t.Fatal(err)
	}
}

// FuzzParseAddress: no input panics; an accepted address round-trips through Address to the same script.
func FuzzParseAddress(f *testing.F) {
	for _, c := range Default().Chains() {
		if c.ID == ZChain {
			continue
		}
		s, _ := c.Address(p2pkhScript(bytes.Repeat([]byte{5}, 20)))
		f.Add(s)
		if c.Addresses.Segwit() {
			s, _ = c.Address(append([]byte{0, 20}, bytes.Repeat([]byte{5}, 20)...))
			f.Add(s)
		}
	}
	f.Add("1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa")
	chains := Default().Chains()[1:]
	f.Fuzz(func(t *testing.T, s string) {
		for i := range chains {
			c := &chains[i]
			script, err := c.ParseAddress(s)
			if err != nil {
				continue
			}
			if c.CheckPayoutScript(script) != nil {
				t.Fatalf("%s accepted %q with a script it refuses", c.ID, s)
			}
			back, err := c.Address(script)
			if err != nil || !strings.EqualFold(back, s) {
				t.Fatalf("%s: %q → %q %v", c.ID, s, back, err)
			}
		}
	})
}
