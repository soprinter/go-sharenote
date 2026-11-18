package snp04

import (
	"bytes"
	"errors"
	"math/rand/v2"
	"testing"

	"github.com/flokiorg/go-flokicoin/chainutil/base58"
	"github.com/flokiorg/go-flokicoin/chainutil/bech32"
)

// TestPoolUsernameAddresses (P3R3-UX-04, P3F3-8): coin addresses of any chain, encoded by go-flokicoin's chainutil (an
// independent base58check and bech32), are refused pool-username; a rig name differing in one character (a broken
// checksum) is still a rig name.
func TestPoolUsernameAddresses(t *testing.T) {
	r := rand.New(rand.NewPCG(7, 8))
	isPool := func(s string) bool {
		_, err := ParseUsername(s)
		var ue *UsernameError
		return errors.As(err, &ue) && ue.Why == WhyPoolUsername
	}
	for range 300 {
		h := make([]byte, 20)
		for i := range h {
			h[i] = byte(r.UintN(256))
		}
		ver := byte(r.UintN(256))
		a := base58.CheckEncode(h, ver)
		if !isPool(a) || !isPool(a+"/w1") {
			t.Fatalf("base58check %s (version %d) not pool-username", a, ver)
		}
		prog, err := bech32.ConvertBits(append(bytes.Repeat([]byte{h[0]}, 12), h...), 8, 5, true)
		if err != nil {
			t.Fatal(err)
		}
		for _, hrp := range []string{"bc", "fc", "ltc", "doge", "tb", "bcrt"} {
			b32, err := bech32.Encode(hrp, append([]byte{0}, prog[:32]...))
			if err != nil {
				t.Fatal(err)
			}
			b32m, err := bech32.EncodeM(hrp, append([]byte{1}, prog...))
			if err != nil {
				t.Fatal(err)
			}
			if !isPool(b32) || !isPool(b32m) {
				t.Fatalf("bech32 %s / bech32m %s not pool-username", b32, b32m)
			}
		}
		// One character changed: the checksum breaks; a name of row 4's alphabet stays a rig name.
		if bad := flip(a); !isPool(bad) {
			if u, err := ParseUsername(bad); err != nil || u.Kind != IdentityRig {
				t.Fatalf("%s: %v %v", bad, u, err)
			}
		} else {
			t.Fatalf("%s: a broken checksum still reads as an address", bad)
		}
	}
	// Ordinary rig names never are.
	for _, s := range []string{"rig-7", "antminer1", "s19-rack2_slot3", "bc1", "bc1qqqqqq", "1111111111111111111111111"} {
		if isPool(s) {
			t.Errorf("%q read as a pool username", s)
		}
	}
}

func flip(s string) string {
	b := []byte(s)
	i := len(b) - 1
	if b[i] == 'z' {
		b[i] = 'y'
	} else {
		b[i] = 'z'
	}
	return string(b)
}

// FuzzPoolUsername: never panics; a refusal always names a why of the closed list; an accepted rig name never holds
// a "." and is never an address.
func FuzzPoolUsername(f *testing.F) {
	for _, s := range []string{"rig-7", "bob.rig1", "bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq", "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa", "ln:a@b.co", "a@b.co/w", "example.com", "a@1.2.3.4"} {
		f.Add(s)
	}
	whys := map[string]bool{WhyWorker: true, WhyLength: true, WhyWhitespace: true, WhyForbiddenChar: true, WhyKey: true,
		WhyNIP05Domain: true, WhyScheme: true, WhyNIP05Local: true, WhyLnAddress: true, WhyNIP05Root: true, WhyPoolUsername: true, WhyRigName: true}
	f.Fuzz(func(t *testing.T, s string) {
		u, err := ParseUsername(s)
		var ue *UsernameError
		switch {
		case err == nil && u.Kind == IdentityRig:
			if !isRigName(u.Name) || looksLikePoolUsername(u.Name) {
				t.Fatalf("rig name %q", u.Name)
			}
		case err != nil && (!errors.As(err, &ue) || !whys[ue.Why]):
			t.Fatalf("%q: %v", s, err)
		}
	})
}
