package event

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"math/big"
	"os"
	"testing"

	"github.com/ohstr/nmilat/utils"
)

// generatePrivateKey returns a fresh, valid 32-byte secp256k1 private key as hex.
// nmilat exposes no generator (keys come from the wallet layer), so the tests
// draw random bytes and keep the ones utils.GetPublicKey accepts (it rejects a
// zero key or one at/above the curve order — a ~2**-128 event).
func generatePrivateKey(t *testing.T) string {
	t.Helper()
	for {
		var b [32]byte
		if _, err := rand.Read(b[:]); err != nil {
			t.Fatalf("rand: %v", err)
		}
		sk := hex.EncodeToString(b[:])
		if _, err := utils.GetPublicKey(sk); err == nil {
			return sk
		}
	}
}

// loadVector unmarshals a conformance vector from event/testdata into v. The
// vectors are byte-identical copies of nips/vectors/*.json.
func loadVector(t *testing.T, name string, v any) {
	t.Helper()
	data, err := os.ReadFile("testdata/" + name)
	if err != nil {
		t.Fatalf("read vector %s: %v", name, err)
	}
	if err := json.Unmarshal(data, v); err != nil {
		t.Fatalf("unmarshal vector %s: %v", name, err)
	}
}

func mustHexBytes(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatalf("bad hex %q: %v", s, err)
	}
	return b
}

func hashInt(t *testing.T, hexstr string) *big.Int {
	t.Helper()
	n, ok := new(big.Int).SetString(hexstr, 16)
	if !ok {
		t.Fatalf("bad hash hex %q", hexstr)
	}
	return n
}
